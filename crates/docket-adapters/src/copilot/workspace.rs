use std::io::Read;
use std::path::Path;

use docket_pipeline::{AdapterError, open_regular_source_file};

pub(super) const MAX_WORKSPACE_YAML_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct WorkspaceMeta {
    pub(super) id: Option<String>,
    pub(super) cwd: Option<String>,
    pub(super) git_root: Option<String>,
    pub(super) repository: Option<String>,
    pub(super) host_type: Option<String>,
    pub(super) branch: Option<String>,
    pub(super) name: Option<String>,
    pub(super) created_at: Option<String>,
    pub(super) updated_at: Option<String>,
}

pub(super) fn load_optional(path: &Path) -> Result<Option<WorkspaceMeta>, AdapterError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(AdapterError::SourceIo(
                    "refusing symlink or non-regular Copilot workspace.yaml".to_owned(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(AdapterError::SourceIo(format!(
                "stat Copilot workspace.yaml failed: {e}"
            )));
        }
    }
    let (file, len) = open_regular_source_file(path)
        .map_err(|e| AdapterError::SourceIo(format!("open Copilot workspace.yaml failed: {e}")))?;
    if len > MAX_WORKSPACE_YAML_BYTES {
        return Err(AdapterError::OversizedRecord(
            "Copilot workspace.yaml exceeds 1 MiB limit".to_owned(),
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    file.take(MAX_WORKSPACE_YAML_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| AdapterError::SourceIo(format!("read Copilot workspace.yaml failed: {e}")))?;
    if buf.len() as u64 > MAX_WORKSPACE_YAML_BYTES {
        return Err(AdapterError::OversizedRecord(
            "Copilot workspace.yaml exceeds 1 MiB limit".to_owned(),
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        AdapterError::MalformedRecord("Copilot workspace.yaml is not valid UTF-8".to_owned())
    })?;
    Ok(Some(parse_workspace_yaml(&text)))
}

pub(super) fn parse_workspace_yaml(input: &str) -> WorkspaceMeta {
    let mut meta = WorkspaceMeta::default();
    let trimmed_bom = input.strip_prefix('\u{feff}').unwrap_or(input);
    for raw_line in trimmed_bom.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty()
            || line.starts_with([' ', '\t', '#'])
            || matches!(line.trim(), "---" | "...")
        {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        if !raw_val.is_empty() && !raw_val.starts_with([' ', '\t']) {
            continue;
        }
        let key = raw_key.trim();
        let Some(value) = parse_scalar(raw_val) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        match key {
            "id" => meta.id = Some(value),
            "cwd" => meta.cwd = Some(value),
            "git_root" => meta.git_root = Some(value),
            "repository" => meta.repository = Some(value),
            "host_type" => meta.host_type = Some(value),
            "branch" => meta.branch = Some(value),
            "name" => meta.name = Some(value),
            "created_at" => meta.created_at = Some(value),
            "updated_at" => meta.updated_at = Some(value),
            _ => {}
        }
    }
    meta
}

fn parse_scalar(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        return parse_single_quoted(rest);
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        return parse_double_quoted(rest);
    }
    let unquoted = strip_inline_comment(trimmed).trim_end_matches([' ', '\t']);
    if matches!(
        unquoted,
        "" | "~" | "null" | "NULL" | "Null" | "|" | ">" | "|-" | ">-" | "|+" | ">+"
    ) {
        return None;
    }
    Some(unquoted.to_owned())
}

fn strip_inline_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'#' && idx > 0 && matches!(bytes[idx - 1], b' ' | b'\t') {
            return &value[..idx];
        }
    }
    value
}

fn valid_quoted_trailer(rest: &str) -> bool {
    if rest.is_empty() {
        return true;
    }
    let after_ws = rest.trim_start_matches([' ', '\t']);
    after_ws.is_empty() || (after_ws.len() < rest.len() && after_ws.starts_with('#'))
}

fn parse_single_quoted(input: &str) -> Option<String> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            if chars.clone().next() == Some('\'') {
                chars.next();
                out.push('\'');
            } else {
                return valid_quoted_trailer(chars.as_str()).then_some(out);
            }
        } else {
            out.push(ch);
        }
    }
    None
}

fn parse_double_quoted(input: &str) -> Option<String> {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return valid_quoted_trailer(chars.as_str()).then_some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    '0' => out.push('\0'),
                    'a' => out.push('\u{0007}'),
                    'v' => out.push('\u{000b}'),
                    'e' => out.push('\u{001b}'),
                    ' ' => out.push(' '),
                    'x' => out.push(parse_hex_escape(&mut chars, 2)?),
                    'u' => out.push(parse_hex_escape(&mut chars, 4)?),
                    'U' => out.push(parse_hex_escape(&mut chars, 8)?),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn parse_hex_escape(chars: &mut std::str::Chars<'_>, digits: usize) -> Option<char> {
    let mut hex = String::with_capacity(digits);
    for _ in 0..digits {
        hex.push(chars.next()?);
    }
    let code = u32::from_str_radix(&hex, 16).ok()?;
    char::from_u32(code)
}
