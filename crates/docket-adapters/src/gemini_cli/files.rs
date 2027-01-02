use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use chrono::{DateTime, SecondsFormat, Utc};
use docket_spec::HexDigest64;
use serde_json::Value;

use super::non_blank;
use super::replay::Conversation;
use docket_pipeline::hash::sha256_digest;
use docket_pipeline::jsonl_stream::load_jsonl_stream;
use docket_pipeline::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, RawArtifactData, RolloutLimits,
};

const HEADER_BYTES: u64 = 64 * 1024;
const TAIL_BYTES: u64 = 64 * 1024;

pub(super) enum Transcript {
    Complete {
        raw_data: RawArtifactData,
        raw_sha256: HexDigest64,
        record: Conversation,
    },
    Oversized(String),
}

fn root_error(error: &io::Error) -> AdapterError {
    AdapterError::SourceIo(format!("read Gemini CLI root failed: {error}"))
}

fn session_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|ext| ext.to_str()),
        Some("jsonl" | "json")
    ) && path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| !name.contains(".tmp-") && !name.contains(".unreadable-"))
}

pub(super) fn visit(
    root: &Path,
    requested: Option<&str>,
    limits: RolloutLimits,
    mut accept: impl FnMut(PathBuf, Transcript),
) -> Result<(), AdapterError> {
    let root = root.components().as_path();
    let direct = root.file_name().is_some_and(|name| name == "chats");
    if direct && root.parent().is_some_and(Path::is_symlink) {
        return Ok(());
    }
    let mut pending = vec![(root.to_path_buf(), direct)];
    while let Some((dir, in_chats)) = pending.pop() {
        let metadata = match fs::symlink_metadata(&dir) {
            Ok(meta) => meta,
            Err(e) if dir == root && e.kind() != io::ErrorKind::NotFound => {
                return Err(root_error(&e));
            }
            Err(_) => continue,
        };
        if metadata.is_symlink() {
            continue;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if dir == root => return Err(root_error(&e)),
            Err(_) => continue,
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) if dir == root => return Err(root_error(&e)),
                Err(_) => continue,
            };
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                let subdir = if in_chats || entry.file_name() == "chats" {
                    path
                } else {
                    path.join("chats")
                };
                pending.push((subdir, true));
            } else if in_chats
                && meta.is_file()
                && session_file(&path)
                && let Some(data) = read(&path, &meta, requested, limits)
            {
                accept(path, data);
            }
        }
    }
    Ok(())
}

fn prefix_matches_session_id(prefix: &[u8], requested: &str) -> bool {
    if let Some(Ok(header)) = serde_json::Deserializer::from_slice(prefix)
        .into_iter::<Value>()
        .next()
        && header.get("sessionId").and_then(Value::as_str) == Some(requested)
    {
        return true;
    }
    let Ok(expected) = serde_json::to_string(requested) else {
        return false;
    };
    let text = String::from_utf8_lossy(prefix);
    let mut rest = text.as_ref();
    while let Some(pos) = rest.find("\"sessionId\"") {
        rest = &rest[pos + "\"sessionId\"".len()..];
        let trimmed = rest.trim_start_matches([' ', '\t', '\r', '\n']);
        if let Some(after_colon) = trimmed.strip_prefix(':')
            && after_colon
                .trim_start_matches([' ', '\t', '\r', '\n'])
                .starts_with(&expected)
        {
            return true;
        }
    }
    false
}

fn is_jsonl(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
}

fn oversized_reason(path: &Path, limits: RolloutLimits, single_limit: u64) -> String {
    if is_jsonl(path) {
        format!(
            "Gemini CLI session exceeds {} byte limit",
            limits.max_raw_bytes
        )
    } else if single_limit == DEFAULT_MAX_DECOMPRESSED_BYTES {
        "Gemini CLI session exceeds 128 MiB single-object limit".to_owned()
    } else {
        format!("Gemini CLI session exceeds {single_limit} byte single-object limit")
    }
}

fn read_jsonl_spooled(path: &Path, limits: RolloutLimits) -> Option<Transcript> {
    let mut state = Conversation::default();
    let res = load_jsonl_stream(path, limits, "Gemini CLI session", |_line_no, line| {
        state.apply_line_bounded(line, limits.max_extracted_events_bytes)
    });
    match res {
        Ok((raw_data, raw_sha256)) => {
            state.field("sessionId")?;
            Some(Transcript::Complete {
                raw_data,
                raw_sha256,
                record: state,
            })
        }
        Err(AdapterError::OversizedRecord(reason)) => Some(Transcript::Oversized(reason)),
        Err(_) => None,
    }
}

fn discover_large_jsonl(
    file: &mut File,
    meta: &Metadata,
    header_prefix: &[u8],
) -> Option<Transcript> {
    // During discovery, do not spool multi-hundred-MiB files; parse the header plus a bounded
    // tail window (with file mtime RFC3339 fallback) so `updated_at` / `lastUpdated` stay accurate.
    let mut record = Conversation::default();
    for line in header_prefix.split(|b| *b == b'\n') {
        record.apply_line(line);
    }
    let _ = record.field("sessionId")?;

    let mut tail_last_updated: Option<String> = None;
    let mut tail_message_ts: Option<String> = None;
    let mut tail_summary: Option<String> = None;
    let tail_start = meta.len().saturating_sub(TAIL_BYTES + 1);
    if file.seek(SeekFrom::Start(tail_start)).is_ok() {
        let mut tail = Vec::new();
        if file.take(TAIL_BYTES + 1).read_to_end(&mut tail).is_ok() {
            let complete = if tail_start == 0 {
                tail.as_slice()
            } else {
                tail.splitn(2, |byte| *byte == b'\n')
                    .nth(1)
                    .unwrap_or_default()
            };
            for line in complete.rsplit(|byte| *byte == b'\n') {
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(line) else {
                    continue;
                };
                if let Some(Value::Object(update)) = obj.get("$set") {
                    if tail_last_updated.is_none() {
                        tail_last_updated = update
                            .get("lastUpdated")
                            .and_then(non_blank)
                            .map(str::to_owned);
                    }
                    if tail_summary.is_none() {
                        tail_summary = update.get("summary").and_then(non_blank).map(str::to_owned);
                    }
                } else if obj.get("id").is_some_and(Value::is_string) && !obj.contains_key("$patch")
                {
                    if tail_message_ts.is_none() {
                        tail_message_ts =
                            obj.get("timestamp").and_then(non_blank).map(str::to_owned);
                    }
                } else if obj.get("sessionId").is_some_and(Value::is_string)
                    && obj.get("projectHash").is_some_and(Value::is_string)
                {
                    if tail_last_updated.is_none() {
                        tail_last_updated = obj
                            .get("lastUpdated")
                            .and_then(non_blank)
                            .map(str::to_owned);
                    }
                    if tail_summary.is_none() {
                        tail_summary = obj.get("summary").and_then(non_blank).map(str::to_owned);
                    }
                }
                if tail_last_updated.is_some() && tail_summary.is_some() {
                    break;
                }
            }
        }
    }

    if let Some(summary) = tail_summary {
        record
            .metadata
            .insert("summary".to_owned(), Value::String(summary));
    }
    if let Some(ts) = tail_last_updated {
        record
            .metadata
            .insert("lastUpdated".to_owned(), Value::String(ts));
    } else if record.field("lastUpdated").is_none() {
        if let Some(ts) = tail_message_ts {
            record
                .metadata
                .insert("lastUpdated".to_owned(), Value::String(ts));
        } else if let Ok(modified) = meta.modified() {
            let ts = DateTime::<Utc>::from(modified).to_rfc3339_opts(SecondsFormat::Secs, true);
            record
                .metadata
                .insert("lastUpdated".to_owned(), Value::String(ts));
        }
    }

    let raw_sha256 = sha256_digest(&[]).ok()?;
    Some(Transcript::Complete {
        raw_data: RawArtifactData::Single(Bytes::new()),
        raw_sha256,
        record,
    })
}

fn read(
    path: &Path,
    before: &Metadata,
    requested: Option<&str>,
    limits: RolloutLimits,
) -> Option<Transcript> {
    let mut file = File::open(path).ok()?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
            return None;
        }
    }
    let size = before.len().max(opened.len());
    let single_limit = limits
        .single_object_bytes
        .min(DEFAULT_MAX_DECOMPRESSED_BYTES);
    if size > single_limit {
        let mut prefix = Vec::new();
        (&mut file)
            .take(HEADER_BYTES)
            .read_to_end(&mut prefix)
            .ok()?;
        if is_jsonl(path) && size <= limits.max_raw_bytes {
            if let Some(id) = requested {
                if !prefix_matches_session_id(&prefix, id) {
                    return None;
                }
                return read_jsonl_spooled(path, limits);
            }
            return discover_large_jsonl(&mut file, &opened, &prefix);
        }
        let id = requested?;
        return prefix_matches_session_id(&prefix, id)
            .then(|| Transcript::Oversized(oversized_reason(path, limits, single_limit)));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).ok()?);
    (&mut file)
        .take(single_limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > single_limit {
        let cap = usize::try_from(HEADER_BYTES).unwrap_or(usize::MAX);
        let header = &bytes[..bytes.len().min(cap)];
        if is_jsonl(path) {
            let current = file.metadata().ok()?;
            if current.len() <= limits.max_raw_bytes {
                if let Some(id) = requested {
                    if !prefix_matches_session_id(header, id) {
                        return None;
                    }
                    return read_jsonl_spooled(path, limits);
                }
                return discover_large_jsonl(&mut file, &current, header);
            }
        }
        let id = requested?;
        return prefix_matches_session_id(header, id)
            .then(|| Transcript::Oversized(oversized_reason(path, limits, single_limit)));
    }
    let raw_bytes = Bytes::from(bytes);
    let record = Conversation::parse(&raw_bytes)?;
    let raw_sha256 = sha256_digest(&raw_bytes).ok()?;
    Some(Transcript::Complete {
        raw_data: RawArtifactData::Single(raw_bytes),
        raw_sha256,
        record,
    })
}
