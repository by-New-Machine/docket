use std::collections::{BTreeSet, HashSet};
use std::num::NonZeroU64;

use docket_spec::{Actor, CaseId, EventType, RevisionNumber};
use rusqlite::{OptionalExtension, Transaction, params, params_from_iter, types::Value};

use super::reader::SEARCHABLE;
use super::{ReadOnlySqliteIndex, str_to_link_conf};
use crate::{
    DistilledRevisionWrite, EventSearchHit, EventSearchQuery, IndexError, IndexedEventInput,
    MAX_EVENT_SEARCH_OFFSET, MAX_FTS_QUERY_BYTES, MAX_FTS_QUERY_TERMS,
    MAX_INDEXED_EVENT_BYTES_PER_CASE, MAX_INDEXED_EVENT_CHARS, MAX_INDEXED_EVENTS_PER_CASE,
    MAX_INDEXED_TOOL_NAME_CHARS, SearchHit, SearchQuery,
};

fn build_fts_match_expr(raw: &str, strict: bool) -> Result<Option<String>, IndexError> {
    if strict && raw.len() > MAX_FTS_QUERY_BYTES {
        return Err(IndexError::Storage(
            "search query exceeds maximum length".into(),
        ));
    }
    let mut expr = String::new();
    let mut seen = HashSet::new();
    for term in raw
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|s| !s.is_empty())
    {
        if !seen.insert(term) {
            continue;
        }
        if seen.len() > MAX_FTS_QUERY_TERMS {
            if strict {
                return Err(IndexError::Storage(
                    "search query exceeds maximum term count".into(),
                ));
            }
            // Fail closed (0 matches) without expanding results on total case-search queries.
            return Ok(Some("\"\"".to_owned()));
        }
        if !expr.is_empty() {
            expr.push_str(" AND ");
        }
        expr.push('"');
        for ch in term.chars() {
            if ch == '"' {
                expr.push('"');
            }
            expr.push(ch);
        }
        expr.push('"');
    }
    if expr.is_empty() && !raw.trim().is_empty() {
        expr.push_str("\"\"");
    }
    Ok((!expr.is_empty()).then_some(expr))
}

fn actor_to_str(actor: Actor) -> &'static str {
    match actor {
        Actor::User => "user",
        Actor::Assistant => "assistant",
        Actor::Tool => "tool",
        Actor::System => "system",
    }
}

fn str_to_actor(raw: &str) -> Result<Actor, IndexError> {
    match raw {
        "user" => Ok(Actor::User),
        "assistant" => Ok(Actor::Assistant),
        "tool" => Ok(Actor::Tool),
        "system" => Ok(Actor::System),
        other => Err(IndexError::Storage(format!("invalid actor: {other}"))),
    }
}

fn event_type_to_str(event_type: EventType) -> &'static str {
    match event_type {
        EventType::Message => "message",
        EventType::ToolCall => "tool_call",
        EventType::ToolResult => "tool_result",
        EventType::Error => "error",
        EventType::Compaction => "compaction",
    }
}

fn str_to_event_type(raw: &str) -> Result<EventType, IndexError> {
    match raw {
        "message" => Ok(EventType::Message),
        "tool_call" => Ok(EventType::ToolCall),
        "tool_result" => Ok(EventType::ToolResult),
        "error" => Ok(EventType::Error),
        "compaction" => Ok(EventType::Compaction),
        other => Err(IndexError::Storage(format!("invalid event_type: {other}"))),
    }
}

fn truncate_chars_and_bytes(text: &str, max_chars: usize, max_bytes: usize) -> &str {
    let mut end = 0;
    for (count, (idx, ch)) in text.char_indices().enumerate() {
        let next = idx + ch.len_utf8();
        if count >= max_chars || next > max_bytes {
            break;
        }
        end = next;
    }
    &text[..end]
}

pub(super) fn remove_event_search_data(
    tx: &Transaction<'_>,
    case_id: &CaseId,
) -> Result<(), IndexError> {
    let id = case_id.as_str();
    tx.execute(
        "DELETE FROM events_fts WHERE rowid IN (SELECT fts_rowid FROM event_fts_map WHERE case_id = ?1)",
        [id],
    )?;
    tx.execute("DELETE FROM event_fts_map WHERE case_id = ?1", [id])?;
    Ok(())
}

pub(super) fn remove_search_data(tx: &Transaction<'_>, case_id: &CaseId) -> Result<(), IndexError> {
    let id = case_id.as_str();
    let rowid: Option<i64> = tx
        .query_row(
            "DELETE FROM case_fts_map WHERE case_id = ?1 RETURNING fts_rowid",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(rowid) = rowid {
        tx.execute("DELETE FROM cases_fts WHERE rowid = ?1", [rowid])?;
    }
    tx.execute("DELETE FROM case_error_tags WHERE case_id = ?1", [id])?;
    remove_event_search_data(tx, case_id)?;
    Ok(())
}

pub(super) fn insert_event_search_data(
    tx: &Transaction<'_>,
    case_id: &CaseId,
    events: &[IndexedEventInput],
) -> Result<usize, IndexError> {
    if events.is_empty() {
        return Ok(0);
    }
    let id = case_id.as_str();
    let mut map_stmt = tx.prepare(
        "INSERT INTO event_fts_map (case_id, seq, actor, event_type, tool_name)
         VALUES (?1, ?2, ?3, ?4, ?5) RETURNING fts_rowid",
    )?;
    let mut fts_stmt = tx.prepare(
        "INSERT INTO events_fts (rowid, case_id, seq, tool_name, content)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    let mut seen_seq = BTreeSet::new();
    let mut indexed = 0usize;
    let mut remaining_bytes = MAX_INDEXED_EVENT_BYTES_PER_CASE;
    for event in events {
        if indexed >= MAX_INDEXED_EVENTS_PER_CASE || remaining_bytes == 0 {
            break;
        }
        if !seen_seq.insert(event.seq.get()) {
            continue;
        }
        let tool = event
            .tool_name
            .as_deref()
            .map(str::trim)
            .map(|t| truncate_chars_and_bytes(t, MAX_INDEXED_TOOL_NAME_CHARS, remaining_bytes))
            .filter(|s| !s.is_empty());
        let tool_bytes = tool.map_or(0, str::len);
        let body_budget = remaining_bytes.saturating_sub(tool_bytes);
        let body =
            truncate_chars_and_bytes(event.content.trim(), MAX_INDEXED_EVENT_CHARS, body_budget);
        if body.is_empty() && tool.is_none() {
            continue;
        }
        let seq_i64 = i64::try_from(event.seq.get()).map_err(|_| {
            IndexError::Storage("event sequence exceeds SQLite integer range".into())
        })?;
        let rowid: i64 = map_stmt.query_row(
            params![
                id,
                seq_i64,
                actor_to_str(event.actor),
                event_type_to_str(event.event_type),
                tool,
            ],
            |row| row.get(0),
        )?;
        fts_stmt.execute(params![rowid, id, seq_i64, tool.unwrap_or(""), body])?;
        remaining_bytes = remaining_bytes.saturating_sub(tool_bytes + body.len());
        indexed += 1;
    }
    Ok(indexed)
}

pub(super) fn insert_search_data(
    tx: &Transaction<'_>,
    write: &DistilledRevisionWrite,
) -> Result<(), IndexError> {
    let id = write.manifest.case_id().as_str();
    let card = &write.card;
    let rowid: i64 = tx.query_row(
        "INSERT INTO case_fts_map (case_id) VALUES (?1) RETURNING fts_rowid",
        [id],
        |row| row.get(0),
    )?;
    tx.execute(
        "INSERT INTO cases_fts (rowid, case_id, title, goal, what_worked, dead_ends,
                               error_tags, sanitized_excerpt)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            rowid,
            id,
            card.title,
            card.goal,
            card.what_worked.join("\n"),
            card.dead_ends.join("\n"),
            card.error_tags.join(" "),
            write.sanitized_excerpt
        ],
    )?;
    let mut tags = tx.prepare(
        "INSERT INTO case_error_tags(tag, case_id) VALUES (?1, ?2)
         ON CONFLICT(tag, case_id) DO NOTHING",
    )?;
    for tag in &card.error_tags {
        tags.execute([tag.as_str(), id])?;
    }
    Ok(())
}

fn search_statement(query: &SearchQuery) -> Result<(String, Vec<Value>), IndexError> {
    let mut values = Vec::new();
    let (snippet, source, order) = if let Some(expr) = build_fts_match_expr(&query.query, false)? {
        values.push(Value::Text(expr));
        (
            "snippet(cases_fts, -1, '[', ']', '...', 16)",
            "cases_fts JOIN cases c ON c.case_id = cases_fts.case_id WHERE cases_fts MATCH ? AND",
            "bm25(cases_fts), ",
        )
    } else {
        ("substr(c.sanitized_excerpt, 1, 160)", "cases c WHERE", "")
    };
    let mut sql = format!(
        "SELECT c.case_id, c.latest_revision, c.title, c.repo_id, c.outcome,
                c.link_confidence, c.error_tags_json, {snippet}, c.updated_at
         FROM {source} {SEARCHABLE}"
    );
    for (field, clause) in [
        (&query.repo_id, " AND c.repo_id = ?"),
        (&query.outcome, " AND c.outcome = ?"),
        (
            &query.error_tag,
            " AND c.case_id IN (SELECT case_id FROM case_error_tags WHERE tag = ?)",
        ),
        (&query.date_from, " AND c.updated_at >= ?"),
        (&query.date_to, " AND c.updated_at <= ?"),
    ] {
        if let Some(value) = field.as_ref().filter(|s| !s.is_empty()) {
            sql.push_str(clause);
            values.push(Value::Text(value.clone()));
        }
    }
    sql.push_str(" ORDER BY ");
    sql.push_str(order);
    sql.push_str("c.updated_at DESC, c.case_id ASC LIMIT ? OFFSET ?");
    values.push(Value::Integer(i64::from(query.limit.clamp(1, 100))));
    values.push(Value::Integer(i64::from(query.offset)));
    Ok((sql, values))
}

fn event_search_statement(query: &EventSearchQuery) -> Result<(String, Vec<Value>), IndexError> {
    let mut values = Vec::new();
    let (snippet, source, order) = if let Some(expr) = build_fts_match_expr(&query.query, true)? {
        values.push(Value::Text(expr));
        (
            "snippet(events_fts, -1, '[', ']', '...', 20)",
            "events_fts JOIN event_fts_map m ON m.fts_rowid = events_fts.rowid \
             JOIN cases c ON c.case_id = m.case_id WHERE events_fts MATCH ? AND",
            "bm25(events_fts), ",
        )
    } else {
        (
            "substr(events_fts.content, 1, 160)",
            "event_fts_map m JOIN events_fts ON events_fts.rowid = m.fts_rowid \
             JOIN cases c ON c.case_id = m.case_id WHERE",
            "",
        )
    };
    let mut sql = format!(
        "SELECT m.case_id, c.latest_revision, m.seq, m.actor, m.event_type, m.tool_name,
                {snippet}, c.updated_at
         FROM {source} {SEARCHABLE}"
    );
    if let Some(case_id) = &query.case_id {
        sql.push_str(" AND m.case_id = ?");
        values.push(Value::Text(case_id.as_str().to_owned()));
    }
    if let Some(repo) = query.repo_id.as_ref().filter(|s| !s.is_empty()) {
        sql.push_str(" AND c.repo_id = ?");
        values.push(Value::Text(repo.clone()));
    }
    if let Some(actor) = query.actor {
        sql.push_str(" AND m.actor = ?");
        values.push(Value::Text(actor_to_str(actor).to_owned()));
    }
    if let Some(event_type) = query.event_type {
        sql.push_str(" AND m.event_type = ?");
        values.push(Value::Text(event_type_to_str(event_type).to_owned()));
    }
    if let Some(tool) = query.tool_name.as_ref().filter(|s| !s.is_empty()) {
        sql.push_str(" AND m.tool_name = ?");
        values.push(Value::Text(tool.clone()));
    }
    sql.push_str(" ORDER BY ");
    sql.push_str(order);
    sql.push_str("c.updated_at DESC, m.case_id ASC, m.seq ASC LIMIT ? OFFSET ?");
    values.push(Value::Integer(i64::from(query.limit.clamp(1, 100))));
    values.push(Value::Integer(i64::from(
        query.offset.min(MAX_EVENT_SEARCH_OFFSET),
    )));
    Ok((sql, values))
}

impl ReadOnlySqliteIndex {
    pub(super) fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError> {
        let (sql, values) = search_statement(query)?;
        self.lock_conn()?
            .prepare(&sql)?
            .query_and_then(params_from_iter(values), |row| {
                Ok(SearchHit {
                    case_id: CaseId::parse(row.get::<_, String>(0)?)?,
                    revision: RevisionNumber::new(row.get(1)?)?,
                    title: row.get(2)?,
                    repo_id: row.get(3)?,
                    outcome: row.get(4)?,
                    link_confidence: str_to_link_conf(&row.get::<_, String>(5)?)?,
                    error_tags: serde_json::from_str(&row.get::<_, String>(6)?)?,
                    snippet: row.get(7)?,
                    updated_at: row.get(8)?,
                })
            })?
            .collect()
    }

    pub(super) fn search_events_fts(
        &self,
        query: &EventSearchQuery,
    ) -> Result<Vec<EventSearchHit>, IndexError> {
        let conn = self.lock_conn()?;
        if !conn.table_exists(None, "events_fts")? || !conn.table_exists(None, "event_fts_map")? {
            return Ok(Vec::new());
        }
        let (sql, values) = event_search_statement(query)?;
        conn.prepare(&sql)?
            .query_and_then(params_from_iter(values), |row| {
                let raw_seq: i64 = row.get(2)?;
                let seq_u64 = u64::try_from(raw_seq)
                    .map_err(|_| IndexError::Storage(format!("invalid event seq: {raw_seq}")))?;
                let seq = NonZeroU64::new(seq_u64)
                    .ok_or_else(|| IndexError::Storage("event seq must be non-zero".into()))?;
                Ok(EventSearchHit {
                    case_id: CaseId::parse(row.get::<_, String>(0)?)?,
                    revision: RevisionNumber::new(row.get(1)?)?,
                    seq,
                    actor: str_to_actor(&row.get::<_, String>(3)?)?,
                    event_type: str_to_event_type(&row.get::<_, String>(4)?)?,
                    tool_name: row.get(5)?,
                    snippet: row.get(6)?,
                    updated_at: row.get(7)?,
                })
            })?
            .collect()
    }
}
