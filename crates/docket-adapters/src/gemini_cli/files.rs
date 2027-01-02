use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use docket_spec::HexDigest64;
use serde_json::Value;

use super::replay::Conversation;
use docket_pipeline::hash::sha256_digest;
use docket_pipeline::jsonl_stream::load_jsonl_stream;
use docket_pipeline::{
    AdapterError, DEFAULT_MAX_DECOMPRESSED_BYTES, RawArtifactData, RolloutLimits,
};

const HEADER_BYTES: u64 = 64 * 1024;

pub(super) enum Transcript {
    Complete {
        raw_data: RawArtifactData,
        raw_sha256: HexDigest64,
        record: Conversation,
    },
    Oversized,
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

fn read_jsonl_spooled(path: &Path, limits: RolloutLimits) -> Option<Transcript> {
    let mut state = Conversation::default();
    let res = load_jsonl_stream(path, limits, "Gemini CLI session", |_line_no, line| {
        state.apply_line(line);
        Ok(())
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
        Err(AdapterError::OversizedRecord(_)) => Some(Transcript::Oversized),
        Err(_) => None,
    }
}

fn read(
    path: &Path,
    before: &Metadata,
    requested: Option<&str>,
    limits: RolloutLimits,
) -> Option<Transcript> {
    let file = File::open(path).ok()?;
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
        if is_jsonl(path) && size <= limits.max_raw_bytes {
            let mut prefix = Vec::new();
            file.take(HEADER_BYTES).read_to_end(&mut prefix).ok()?;
            if let Some(id) = requested {
                if !prefix_matches_session_id(&prefix, id) {
                    return None;
                }
                return read_jsonl_spooled(path, limits);
            }
            // During discovery, do not spool multi-hundred-MiB files; parse the header only.
            let mut record = Conversation::default();
            for line in prefix.split(|b| *b == b'\n') {
                record.apply_line(line);
            }
            let _ = record.field("sessionId")?;
            let raw_sha256 = sha256_digest(&[]).ok()?;
            return Some(Transcript::Complete {
                raw_data: RawArtifactData::Single(Bytes::new()),
                raw_sha256,
                record,
            });
        }
        let id = requested?;
        let mut prefix = Vec::new();
        file.take(HEADER_BYTES).read_to_end(&mut prefix).ok()?;
        return prefix_matches_session_id(&prefix, id).then_some(Transcript::Oversized);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).ok()?);
    file.take(single_limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > single_limit {
        if is_jsonl(path) && requested.is_some() {
            let cap = usize::try_from(HEADER_BYTES).unwrap_or(usize::MAX);
            let header = &bytes[..bytes.len().min(cap)];
            if let Some(id) = requested
                && !prefix_matches_session_id(header, id)
            {
                return None;
            }
            return read_jsonl_spooled(path, limits);
        }
        let id = requested?;
        let cap = usize::try_from(HEADER_BYTES).unwrap_or(usize::MAX);
        let header = &bytes[..bytes.len().min(cap)];
        return prefix_matches_session_id(header, id).then_some(Transcript::Oversized);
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
