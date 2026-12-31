use serde_json::Value;

use super::paths::{SeparatorKind, ShellToken, collapse_bounded, segment_words};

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

/// Extracts a [`ReadSlice`] from structured JSON read-tool arguments.
pub(crate) fn extract_json_read_slice(arguments: &str) -> ReadSlice {
    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(arguments) else {
        return ReadSlice::Whole;
    };

    if let Some(arr) = obj.get("view_range").and_then(Value::as_array)
        && arr.len() >= 2
        && let Some(start_raw) = arr[0].as_i64().filter(|n| *n > 0)
        && let Ok(start) = u64::try_from(start_raw)
    {
        let end = arr[1]
            .as_i64()
            .filter(|n| *n >= start_raw)
            .and_then(|n| u64::try_from(n).ok());
        return ReadSlice::Lines { start, end };
    }

    let start = json_u64(
        &obj,
        &["StartLine", "start_line", "line_start", "from_line"],
    );
    let end = json_u64(&obj, &["EndLine", "end_line", "line_end", "to_line"]);
    if start.is_some() || end.is_some() {
        let s = start.unwrap_or(1).max(1);
        let e = end.map(|val| val.max(s));
        return ReadSlice::Lines { start: s, end: e };
    }

    let offset = json_u64(&obj, &["offset", "line_offset"]);
    let limit = json_u64(&obj, &["limit", "max_lines", "line_limit"]);
    if offset.is_some() || limit.is_some() {
        // Keep `offset` exact without clamping 0 -> 1 so both 0-based (0, 50, 100) and
        // 1-based (1, 51, 101) paginated reads stay disjoint.
        let s = offset.unwrap_or(1);
        let e = limit.map(|count| s.saturating_add(count.saturating_sub(1)));
        return ReadSlice::Lines { start: s, end: e };
    }

    if let Some(byte_off) = json_u64(&obj, &["ByteOffset", "byte_offset"]) {
        return ReadSlice::Filter(format!("byte_offset:{byte_off}"));
    }

    ReadSlice::Whole
}

/// Parses a `sed` print-range script such as `1,100p`, `10,20p;21q`, or `42p`.
pub(crate) fn parse_sed_slice(script: &str) -> ReadSlice {
    let trimmed = script.trim().trim_matches(['\'', '"']);
    if trimmed.is_empty() {
        return ReadSlice::Whole;
    }
    let first_cmd = trimmed.split(';').next().unwrap_or(trimmed).trim();
    if let Some(addr) = first_cmd.strip_suffix('p').map(str::trim) {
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

fn parse_head_count(words: &[&str]) -> Option<u64> {
    let mut skip_flag = false;
    for token in words.iter().skip(1) {
        if skip_flag {
            return token.trim_start_matches('+').parse::<u64>().ok();
        }
        if *token == "-n" {
            skip_flag = true;
            continue;
        }
        if let Some(rest) = token.strip_prefix("-n")
            && !rest.is_empty()
        {
            return rest.trim_start_matches('+').parse::<u64>().ok();
        }
        if let Some(rest) = token.strip_prefix('-')
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            return rest.parse::<u64>().ok();
        }
    }
    Some(10)
}

fn parse_tail_slice(words: &[&str]) -> ReadSlice {
    let mut expect_val = false;
    for token in words.iter().skip(1) {
        if expect_val {
            return parse_tail_spec(token);
        }
        if *token == "-n" {
            expect_val = true;
            continue;
        }
        if let Some(rest) = token.strip_prefix("-n")
            && !rest.is_empty()
        {
            return parse_tail_spec(rest);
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

fn extract_sed_script(words: &[&str]) -> Option<String> {
    let mut idx = 1;
    while idx < words.len() {
        let token = words[idx];
        if token == "-e" {
            return words.get(idx + 1).map(|s| (*s).to_owned());
        }
        if let Some(rest) = token.strip_prefix("-e")
            && !rest.is_empty()
        {
            return Some(rest.to_owned());
        }
        if token.starts_with('-') {
            idx += 1;
            continue;
        }
        return Some(token.to_owned());
    }
    None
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
        "head" => ReadSlice::Lines {
            start: 1,
            end: parse_head_count(&words).map(|n| n.max(1)),
        },
        "tail" => parse_tail_slice(&words),
        "sed" => {
            extract_sed_script(&words).map_or(ReadSlice::Whole, |script| parse_sed_slice(&script))
        }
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
                "sed" => {
                    if let Some(script) = extract_sed_script(&second_words) {
                        return parse_sed_slice(&script);
                    }
                }
                "head" => {
                    return ReadSlice::Lines {
                        start: 1,
                        end: parse_head_count(&second_words).map(|n| n.max(1)),
                    };
                }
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
