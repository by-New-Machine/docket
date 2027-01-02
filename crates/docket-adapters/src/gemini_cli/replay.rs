use std::collections::{BTreeMap, BTreeSet};

use docket_pipeline::AdapterError;
use serde_json::{Map, Value};

use super::non_blank;

#[derive(Default)]
pub(super) struct Conversation {
    pub(super) metadata: Map<String, Value>,
    order: Vec<String>,
    messages: BTreeMap<String, Value>,
    retained_bytes: u64,
}

fn json_value_bytes(value: &Value) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        total = total.saturating_add(32);
        match current {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(s) => {
                total = total.saturating_add(s.len() as u64);
            }
            Value::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    total = total.saturating_add(k.len() as u64);
                    stack.push(v);
                }
            }
        }
    }
    total
}

impl Conversation {
    pub(super) fn apply_line(&mut self, line: &[u8]) {
        if !line.iter().all(u8::is_ascii_whitespace)
            && let Ok(Value::Object(record)) = serde_json::from_slice(line)
        {
            self.apply(record);
        }
    }

    pub(super) fn apply_line_bounded(
        &mut self,
        line: &[u8],
        limit: u64,
    ) -> Result<(), AdapterError> {
        self.apply_line(line);
        if self.retained_bytes > limit {
            return Err(AdapterError::OversizedRecord(format!(
                "Gemini CLI session extracted events exceed {limit} byte limit"
            )));
        }
        Ok(())
    }

    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        let mut state = Self::default();
        for line in bytes.split(|byte| *byte == b'\n') {
            if !line.iter().all(u8::is_ascii_whitespace)
                && let Ok(Value::Object(record)) = serde_json::from_slice(line)
            {
                state.apply(record);
            }
        }
        if state.field("sessionId").is_none() {
            let Value::Object(legacy) = serde_json::from_slice(bytes).ok()? else {
                return None;
            };
            legacy.get("sessionId").and_then(non_blank)?;
            state = Self::default();
            state.merge(legacy, true);
        }
        Some(state)
    }

    pub(super) fn field(&self, key: &str) -> Option<&str> {
        self.metadata.get(key).and_then(non_blank)
    }

    pub(super) fn messages(&self) -> impl DoubleEndedIterator<Item = &Value> {
        self.order.iter().filter_map(|id| self.messages.get(id))
    }

    fn apply(&mut self, mut record: Map<String, Value>) {
        if let Some(id) = record.get("$rewindTo").and_then(Value::as_str) {
            let start = self
                .order
                .iter()
                .position(|key| key == id)
                .unwrap_or_default();
            for key in self.order.drain(start..) {
                if let Some(old) = self.messages.remove(&key) {
                    let removed = (key.len() as u64)
                        .saturating_mul(2)
                        .saturating_add(json_value_bytes(&old));
                    self.retained_bytes = self.retained_bytes.saturating_sub(removed);
                }
            }
        } else if let Some(Value::Object(patch)) = record.get_mut("$patch") {
            self.patch(patch);
        } else if record.get("id").is_some_and(Value::is_string) && !record.contains_key("$patch") {
            self.upsert(Value::Object(record));
        } else if let Some(Value::Object(update)) = record.remove("$set") {
            self.merge(update, true);
        } else if record.get("sessionId").is_some_and(Value::is_string)
            && record.get("projectHash").is_some_and(Value::is_string)
        {
            self.merge(record, false);
        }
    }

    fn merge(&mut self, mut fields: Map<String, Value>, replace: bool) {
        if let Some(Value::Array(messages)) = fields.remove("messages") {
            if replace {
                for (id, old) in std::mem::take(&mut self.messages) {
                    let removed = (id.len() as u64)
                        .saturating_mul(2)
                        .saturating_add(json_value_bytes(&old));
                    self.retained_bytes = self.retained_bytes.saturating_sub(removed);
                }
                self.order.clear();
            }
            for message in messages {
                self.upsert(message);
            }
        }
        for (key, value) in fields {
            let new_bytes = json_value_bytes(&value);
            let key_bytes = key.len() as u64;
            if let Some(old) = self.metadata.insert(key, value) {
                self.retained_bytes = self
                    .retained_bytes
                    .saturating_sub(json_value_bytes(&old))
                    .saturating_add(new_bytes);
            } else {
                self.retained_bytes = self
                    .retained_bytes
                    .saturating_add(key_bytes)
                    .saturating_add(new_bytes);
            }
        }
    }

    fn upsert(&mut self, message: Value) {
        let Some(id) = message.get("id").and_then(Value::as_str) else {
            return;
        };
        if message.get("$patch").is_some() {
            return;
        }
        let id = id.to_owned();
        let id_bytes = id.len() as u64;
        let msg_bytes = json_value_bytes(&message);
        if let Some(old) = self.messages.insert(id.clone(), message) {
            self.retained_bytes = self
                .retained_bytes
                .saturating_sub(json_value_bytes(&old))
                .saturating_add(msg_bytes);
        } else {
            self.order.push(id);
            self.retained_bytes = self
                .retained_bytes
                .saturating_add(id_bytes.saturating_mul(2))
                .saturating_add(msg_bytes);
        }
    }

    fn patch(&mut self, patch: &mut Map<String, Value>) {
        self.update(patch);
        if let Some(Value::Array(updates)) = patch.get_mut("updates") {
            for update in updates.iter_mut().filter_map(Value::as_object_mut) {
                self.update(update);
            }
        }
        if let Some(Value::Array(ids)) = patch.get("removeIds") {
            for id in ids.iter().filter_map(Value::as_str) {
                if let Some(old) = self.messages.remove(id) {
                    let removed = (id.len() as u64)
                        .saturating_mul(2)
                        .saturating_add(json_value_bytes(&old));
                    self.retained_bytes = self.retained_bytes.saturating_sub(removed);
                }
            }
            self.order.retain(|id| self.messages.contains_key(id));
        }
        if let Some(Value::Array(ids)) = patch.get("orderIds") {
            let mut moved = BTreeSet::new();
            let tail: Vec<_> = ids
                .iter()
                .filter_map(Value::as_str)
                .filter(|&id| self.messages.contains_key(id) && moved.insert(id))
                .map(str::to_owned)
                .collect();
            self.order.retain(|id| !moved.contains(id.as_str()));
            self.order.extend(tail);
        }
    }

    fn update(&mut self, update: &mut Map<String, Value>) {
        let Some(message) = update
            .get("id")
            .and_then(Value::as_str)
            .and_then(|id| self.messages.get_mut(id))
            .and_then(Value::as_object_mut)
        else {
            return;
        };
        let mut removed = 0u64;
        let mut added = 0u64;
        if let Some(content) = update.remove("content") {
            let new_bytes = json_value_bytes(&content);
            if let Some(old) = message.insert("content".to_owned(), content) {
                removed = removed.saturating_add(json_value_bytes(&old));
                added = added.saturating_add(new_bytes);
            } else {
                added = added.saturating_add("content".len() as u64 + new_bytes);
            }
        }
        if message.get("type").and_then(Value::as_str) == Some("gemini")
            && let Some(Value::Array(calls)) = message.get_mut("toolCalls")
            && let Some(Value::Array(changes)) = update.get_mut("toolCalls")
        {
            let (call_removed, call_added) = patch_results(calls, changes);
            removed = removed.saturating_add(call_removed);
            added = added.saturating_add(call_added);
        }
        self.retained_bytes = self
            .retained_bytes
            .saturating_sub(removed)
            .saturating_add(added);
    }
}

fn patch_results(calls: &mut [Value], changes: &mut [Value]) -> (u64, u64) {
    let mut results = BTreeMap::new();
    for change in changes.iter_mut().filter_map(Value::as_object_mut) {
        if let Some(result) = change.remove("result")
            && let Some(id) = change.get("id").and_then(Value::as_str)
        {
            results.insert(id, result);
        }
    }
    let mut removed = 0u64;
    let mut added = 0u64;
    for call in calls.iter_mut().filter_map(Value::as_object_mut) {
        if let Some(id) = call.get("id").and_then(Value::as_str)
            && let Some(result) = results.remove(id)
        {
            let new_bytes = json_value_bytes(&result);
            if let Some(old) = call.insert("result".to_owned(), result) {
                removed = removed.saturating_add(json_value_bytes(&old));
                added = added.saturating_add(new_bytes);
            } else {
                added = added.saturating_add("result".len() as u64 + new_bytes);
            }
        }
    }
    (removed, added)
}
