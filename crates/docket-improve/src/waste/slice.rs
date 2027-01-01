use serde_json::Value;

use super::paths::{
    SeparatorKind, ShellToken, collapse_bounded, normalize_shell_path, segment_words,
};

/// Normalized slice of a file read by a tool or shell pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReadSlice {
    /// Whole file (no line/byte/filter slice specified).
    Whole,
    /// 1-based inclusive line window `[start, end]`, or `[start, ∞)` when `end` is `None`.
    Lines { start: u64, end: Option<u64> },
    /// Tail window (`tail` / `tail -n N`).
    Tail(Option<u64>),
    /// Filtered read keyed by normalized downstream filter or byte offset.
    Filter(String),
}

/// One normalized file read target with its slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReadTarget {
    pub(crate) path: String,
    pub(crate) slice: ReadSlice,
}

impl ReadSlice {
    /// Returns whether a new `incoming` read overlaps a previously covered slice.
    pub(crate) fn covers_or_overlaps(&self, incoming: &Self) -> bool {
        // Reading a whole file already covers any subsequent slice, whereas peeking a slice
        // and then loading the whole file once is intentional pagination and starts a new cluster.
        match (self, incoming) {
            (Self::Whole, _) | (Self::Tail(_), Self::Tail(_)) => true,
            (Self::Lines { start: a1, end: a2 }, Self::Lines { start: b1, end: b2 }) => {
                *a1 <= b2.unwrap_or(u64::MAX) && *b1 <= a2.unwrap_or(u64::MAX)
            }
            (Self::Filter(a), Self::Filter(b)) => a == b,
            _ => false,
        }
    }

    /// Merges an overlapping `incoming` slice into `self`.
    pub(crate) fn merge_overlapping(&mut self, incoming: &Self) {
        if matches!(self, Self::Whole) || matches!(incoming, Self::Whole) {
            *self = Self::Whole;
            return;
        }
        if let (Self::Lines { start: a1, end: a2 }, Self::Lines { start: b1, end: b2 }) =
            (self, incoming)
        {
            *a1 = (*a1).min(*b1);
            *a2 = match (*a2, *b2) {
                (Some(x), Some(y)) => Some(x.max(y)),
                _ => None,
            };
        }
    }
}

fn json_u64(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(val) = obj.get(*key) {
            if let Some(n) = val.as_u64() {
                return Some(n);
            }
            if let Some(n) = val.as_i64().filter(|n| *n >= 0) {
                return u64::try_from(n).ok();
            }
            if let Some(s) = val.as_str()
                && let Ok(n) = s.trim().parse::<u64>()
            {
                return Some(n);
            }
        }
    }
    None
}

fn with_byte_offset(slice: ReadSlice, byte_off: Option<u64>) -> ReadSlice {
    let Some(off) = byte_off else {
        return slice;
    };
    match slice {
        ReadSlice::Whole => ReadSlice::Filter(format!("byte_offset:{off}")),
        ReadSlice::Lines { start, end } => {
            let range = end.map_or_else(|| format!("{start}+"), |e| format!("{start}-{e}"));
            ReadSlice::Filter(format!("{range}|byte_offset:{off}"))
        }
        ReadSlice::Tail(n) => {
            let tail = n.map_or_else(|| "tail".to_owned(), |v| format!("tail:{v}"));
            ReadSlice::Filter(format!("{tail}|byte_offset:{off}"))
        }
        ReadSlice::Filter(f) => ReadSlice::Filter(format!("{f}|byte_offset:{off}")),
    }
}

/// Extracts a [`ReadSlice`] from structured JSON read-tool arguments.
pub(crate) fn extract_json_read_slice(arguments: &str) -> ReadSlice {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(arguments) else {
        return ReadSlice::Whole;
    };
    let byte_off = json_u64(&obj, &["ByteOffset", "byte_offset"]);

    if let Some(arr) = obj.get("view_range").and_then(Value::as_array)
        && arr.len() >= 2
        && let Some(start_raw) = arr[0].as_i64().filter(|n| *n > 0)
        && let Ok(start) = u64::try_from(start_raw)
    {
        let end = match arr[1].as_i64() {
            Some(-1) | None => None,
            Some(n) => Some(u64::try_from(n).unwrap_or(start).max(start)),
        };
        return with_byte_offset(ReadSlice::Lines { start, end }, byte_off);
    }

    let start = json_u64(
        &obj,
        &["StartLine", "start_line", "line_start", "from_line"],
    );
    let end = json_u64(&obj, &["EndLine", "end_line", "line_end", "to_line"]);
    if start.is_some() || end.is_some() {
        let s = start.unwrap_or(1).max(1);
        let e = end.map(|val| val.max(s));
        return with_byte_offset(ReadSlice::Lines { start: s, end: e }, byte_off);
    }

    let offset = json_u64(&obj, &["offset", "line_offset"]);
    let limit = json_u64(&obj, &["limit", "max_lines", "line_limit"]);
    if offset.is_some() || limit.is_some() {
        // Keep `offset` exact without clamping 0 -> 1 so both 0-based (0, 50, 100) and
        // 1-based (1, 51, 101) paginated reads stay disjoint.
        let s = offset.unwrap_or(1);
        if limit == Some(0) {
            return with_byte_offset(ReadSlice::Filter(format!("empty_read:{s}")), byte_off);
        }
        let e = limit.map(|count| s.saturating_add(count.saturating_sub(1)));
        return with_byte_offset(ReadSlice::Lines { start: s, end: e }, byte_off);
    }

    with_byte_offset(ReadSlice::Whole, byte_off)
}

/// Parses a `sed` print-range script such as `1,100p`, `10,20p;21q`, or `42p`.
pub(crate) fn parse_sed_slice(script: &str) -> ReadSlice {
    let trimmed = script.trim().trim_matches(['\'', '"']);
    if trimmed.is_empty() {
        return ReadSlice::Whole;
    }
    let stmts: Vec<&str> = trimmed
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let is_single_range = match stmts.as_slice() {
        [_] => true,
        [_, second] => second.ends_with('q'),
        _ => false,
    };
    if is_single_range
        && let Some(first_cmd) = stmts.first()
        && let Some(addr) = first_cmd.strip_suffix('p').map(str::trim)
    {
        if let Some((left, right)) = addr.split_once(',') {
            if let Ok(start) = left.trim().parse::<u64>() {
                let start = start.max(1);
                let right = right.trim();
                if right == "$" {
                    return ReadSlice::Lines { start, end: None };
                }
                if let Ok(end) = right.parse::<u64>() {
                    return ReadSlice::Lines {
                        start,
                        end: Some(end.max(start)),
                    };
                }
            }
        } else if let Ok(line) = addr.parse::<u64>() {
            let line = line.max(1);
            return ReadSlice::Lines {
                start: line,
                end: Some(line),
            };
        }
    }
    ReadSlice::Filter(format!("sed:{}", collapse_bounded(trimmed)))
}

fn parse_head_slice(words: &[&str]) -> ReadSlice {
    let mut expect_lines = false;
    let mut expect_bytes = false;
    for token in words.iter().skip(1) {
        if expect_lines {
            return ReadSlice::Lines {
                start: 1,
                end: token
                    .trim_start_matches('+')
                    .parse::<u64>()
                    .ok()
                    .map(|n| n.max(1)),
            };
        }
        if expect_bytes {
            return ReadSlice::Filter(format!("head_bytes:{}", collapse_bounded(token)));
        }
        if *token == "--" {
            break;
        }
        if *token == "-n" || *token == "--lines" {
            expect_lines = true;
            continue;
        }
        if *token == "-c" || *token == "--bytes" {
            expect_bytes = true;
            continue;
        }
        if let Some(rest) = token.strip_prefix("--lines=") {
            return ReadSlice::Lines {
                start: 1,
                end: rest
                    .trim_start_matches('+')
                    .parse::<u64>()
                    .ok()
                    .map(|n| n.max(1)),
            };
        }
        if let Some(rest) = token.strip_prefix("--bytes=") {
            return ReadSlice::Filter(format!("head_bytes:{}", collapse_bounded(rest)));
        }
        if let Some(rest) = token.strip_prefix("-n")
            && !rest.is_empty()
        {
            return ReadSlice::Lines {
                start: 1,
                end: rest
                    .trim_start_matches('+')
                    .parse::<u64>()
                    .ok()
                    .map(|n| n.max(1)),
            };
        }
        if let Some(rest) = token.strip_prefix("-c")
            && !rest.is_empty()
        {
            return ReadSlice::Filter(format!("head_bytes:{}", collapse_bounded(rest)));
        }
        if let Some(rest) = token.strip_prefix('-')
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return ReadSlice::Lines {
                start: 1,
                end: rest.parse::<u64>().ok().map(|n| n.max(1)),
            };
        }
    }
    ReadSlice::Lines {
        start: 1,
        end: Some(10),
    }
}

fn parse_tail_slice(words: &[&str]) -> ReadSlice {
    let mut expect_lines = false;
    let mut expect_bytes = false;
    for token in words.iter().skip(1) {
        if expect_lines {
            return parse_tail_spec(token);
        }
        if expect_bytes {
            return ReadSlice::Filter(format!("tail_bytes:{}", collapse_bounded(token)));
        }
        if *token == "--" {
            break;
        }
        if *token == "-n" || *token == "--lines" {
            expect_lines = true;
            continue;
        }
        if *token == "-c" || *token == "--bytes" {
            expect_bytes = true;
            continue;
        }
        if let Some(rest) = token.strip_prefix("--lines=") {
            return parse_tail_spec(rest);
        }
        if let Some(rest) = token.strip_prefix("--bytes=") {
            return ReadSlice::Filter(format!("tail_bytes:{}", collapse_bounded(rest)));
        }
        if let Some(rest) = token.strip_prefix("-n")
            && !rest.is_empty()
        {
            return parse_tail_spec(rest);
        }
        if let Some(rest) = token.strip_prefix("-c")
            && !rest.is_empty()
        {
            return ReadSlice::Filter(format!("tail_bytes:{}", collapse_bounded(rest)));
        }
        if let Some(rest) = token.strip_prefix('-')
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return ReadSlice::Tail(rest.parse::<u64>().ok());
        }
    }
    ReadSlice::Tail(Some(10))
}

fn parse_tail_spec(spec: &str) -> ReadSlice {
    let trimmed = spec.trim();
    if let Some(rest) = trimmed.strip_prefix('+')
        && let Ok(start) = rest.parse::<u64>()
    {
        return ReadSlice::Lines {
            start: start.max(1),
            end: None,
        };
    }
    ReadSlice::Tail(trimmed.parse::<u64>().ok())
}

/// Returns whether a `sed` invocation includes an in-place edit flag (`-i`, `--in-place`, `-ni`, `-Ei`).
pub(super) fn is_sed_in_place_flag(words: &[&str]) -> bool {
    let mut skip_next = false;
    for token in words.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if *token == "--" {
            break;
        }
        if *token == "--in-place" || token.starts_with("--in-place=") {
            return true;
        }
        if matches!(*token, "-e" | "-f" | "--expression" | "--file") {
            skip_next = true;
            continue;
        }
        if token.starts_with("--") {
            continue;
        }
        if let Some(short) = token.strip_prefix('-') {
            for ch in short.chars() {
                if ch == 'i' {
                    return true;
                }
                if ch == 'e' || ch == 'f' {
                    break;
                }
            }
        }
    }
    false
}

fn sed_has_quiet_flag(words: &[&str]) -> bool {
    let mut skip_next = false;
    for token in words.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if *token == "--" {
            break;
        }
        if matches!(*token, "--quiet" | "--silent") {
            return true;
        }
        if matches!(*token, "-e" | "-f" | "--expression" | "--file") {
            skip_next = true;
            continue;
        }
        if token.starts_with("--") {
            continue;
        }
        if let Some(short) = token.strip_prefix('-') {
            for ch in short.chars() {
                if ch == 'n' {
                    return true;
                }
                if ch == 'e' || ch == 'f' || ch == 'i' {
                    break;
                }
            }
        }
    }
    false
}

fn extract_sed_slice(words: &[&str]) -> ReadSlice {
    if !sed_has_quiet_flag(words) {
        return ReadSlice::Whole;
    }
    let mut scripts: Vec<String> = Vec::new();
    let mut has_script_file = false;
    let mut expect_e = false;
    let mut expect_f = false;
    let mut first_positional: Option<&str> = None;
    let mut after_double_dash = false;
    for token in words.iter().skip(1) {
        if expect_e {
            scripts.push((*token).to_owned());
            expect_e = false;
            continue;
        }
        if expect_f {
            has_script_file = true;
            expect_f = false;
            continue;
        }
        if !after_double_dash {
            if *token == "--" {
                after_double_dash = true;
                continue;
            }
            if *token == "-e" || *token == "--expression" {
                expect_e = true;
                continue;
            }
            if *token == "-f" || *token == "--file" {
                expect_f = true;
                continue;
            }
            if let Some(rest) = token.strip_prefix("--expression=") {
                scripts.push(rest.to_owned());
                continue;
            }
            if token.starts_with("--file=") {
                has_script_file = true;
                continue;
            }
            if let Some(rest) = token.strip_prefix("-e")
                && !rest.is_empty()
            {
                scripts.push(rest.to_owned());
                continue;
            }
            if let Some(rest) = token.strip_prefix("-f")
                && !rest.is_empty()
            {
                has_script_file = true;
                continue;
            }
            if token.starts_with('-') {
                continue;
            }
        }
        if first_positional.is_none() {
            first_positional = Some(token);
        }
    }
    if has_script_file {
        return ReadSlice::Filter(format!("sed:{}", collapse_bounded(&words[1..].join(" "))));
    }
    if scripts.len() == 1 {
        return parse_sed_slice(&scripts[0]);
    }
    if scripts.len() > 1 {
        return ReadSlice::Filter(format!("sed:{}", collapse_bounded(&scripts.join(";"))));
    }
    first_positional.map_or(ReadSlice::Whole, parse_sed_slice)
}

/// Extracts normalized file paths from a `sed` invocation (excluding script/option args).
pub(super) fn extract_sed_file_paths(words: &[&str]) -> Vec<String> {
    let mut has_script_flag = false;
    let mut skip_next = false;
    let mut after_double_dash = false;
    let mut positional: Vec<&str> = Vec::new();
    for token in words.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if !after_double_dash {
            if *token == "--" {
                after_double_dash = true;
                continue;
            }
            if matches!(*token, "-e" | "-f" | "--expression" | "--file") {
                has_script_flag = true;
                skip_next = true;
                continue;
            }
            if token.starts_with("--expression=") || token.starts_with("--file=") {
                has_script_flag = true;
                continue;
            }
            if (token.starts_with("-e") || token.starts_with("-f")) && token.len() > 2 {
                has_script_flag = true;
                continue;
            }
            if token.starts_with('-') {
                continue;
            }
        }
        if token.is_empty() {
            continue;
        }
        positional.push(token);
    }
    let file_tokens = if has_script_flag {
        positional.as_slice()
    } else if positional.len() >= 2 {
        &positional[1..]
    } else {
        &[]
    };
    file_tokens
        .iter()
        .filter_map(|raw| normalize_shell_path(raw))
        .collect()
}

/// Computes the [`ReadSlice`] of the first shell command pipeline (up to any `;`/`&&`/`||`).
pub(crate) fn extract_shell_read_slice(tokens: &[ShellToken]) -> ReadSlice {
    let first_cmd = tokens
        .split(|tok| matches!(tok, ShellToken::Separator(SeparatorKind::Command)))
        .next()
        .unwrap_or(tokens);
    let pipe_stages: Vec<&[ShellToken]> = first_cmd
        .split(|tok| matches!(tok, ShellToken::Separator(SeparatorKind::Pipe)))
        .collect();
    let Some(first_stage) = pipe_stages.first() else {
        return ReadSlice::Whole;
    };
    let words = segment_words(first_stage);
    let Some(&program) = words.first() else {
        return ReadSlice::Whole;
    };
    let bin = program.rsplit('/').next().unwrap_or(program);

    let primary = match bin {
        "head" => parse_head_slice(&words),
        "tail" => parse_tail_slice(&words),
        "sed" => extract_sed_slice(&words),
        _ => ReadSlice::Whole,
    };

    if pipe_stages.len() <= 1 {
        return primary;
    }

    // Refine with the downstream pipeline (e.g. `nl -ba f | sed -n '1,100p'`, `cat f | rg foo`).
    if primary == ReadSlice::Whole
        && pipe_stages.len() == 2
        && let Some(second) = pipe_stages.get(1)
    {
        let second_words = segment_words(second);
        if let Some(&second_prog) = second_words.first() {
            let second_bin = second_prog.rsplit('/').next().unwrap_or(second_prog);
            match second_bin {
                "sed" => return extract_sed_slice(&second_words),
                "head" => return parse_head_slice(&second_words),
                "tail" => return parse_tail_slice(&second_words),
                _ => {}
            }
        }
    }

    let downstream = pipe_stages[1..]
        .iter()
        .map(|stage| segment_words(stage).join(" "))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    if downstream.is_empty() {
        return primary;
    }
    let key = match primary {
        ReadSlice::Whole => collapse_bounded(&downstream),
        ReadSlice::Lines { start, end } => {
            let range = end.map_or_else(|| format!("{start}+"), |e| format!("{start}-{e}"));
            collapse_bounded(&format!("{range}|{downstream}"))
        }
        ReadSlice::Tail(n) => {
            let tail = n.map_or_else(|| "tail".to_owned(), |v| format!("tail:{v}"));
            collapse_bounded(&format!("{tail}|{downstream}"))
        }
        ReadSlice::Filter(f) => collapse_bounded(&format!("{f}|{downstream}")),
    };
    ReadSlice::Filter(key)
}
