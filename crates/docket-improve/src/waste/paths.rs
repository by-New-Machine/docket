use std::collections::BTreeSet;

use serde_json::Value;

use super::slice::{ReadSlice, ReadTarget, extract_json_read_slice, extract_shell_read_slice};

const MAX_KEY_CHARS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SeparatorKind {
    Pipe,
    Command,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ShellToken {
    Word(String),
    OutputRedirect { dup_fd: bool },
    InputRedirect,
    Separator(SeparatorKind),
}

pub(crate) fn normalize_tool_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .rsplit_once(':')
        .map_or(trimmed, |(_, suffix)| suffix);
    stripped.trim().to_ascii_lowercase()
}

pub(super) fn collapse_bounded(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = 0usize;
    for part in raw.split_whitespace() {
        if !out.is_empty() {
            if chars + 1 > MAX_KEY_CHARS {
                break;
            }
            out.push(' ');
            chars += 1;
        }
        for ch in part.chars() {
            if chars >= MAX_KEY_CHARS {
                return out;
            }
            out.push(ch);
            chars += 1;
        }
    }
    out
}

enum ShellCommandInput {
    Line(String),
    Argv(Vec<String>),
}

fn extract_shell_input(arguments: &str) -> Option<ShellCommandInput> {
    if let Ok(value) = serde_json::from_str::<Value>(arguments) {
        if let Some(obj) = value.as_object() {
            for key in ["cmd", "command", "CommandLine", "script", "shell_command"] {
                if let Some(val) = obj.get(key) {
                    if let Some(text) = val.as_str() {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            return Some(ShellCommandInput::Line(trimmed.to_owned()));
                        }
                    } else if let Some(arr) = val.as_array() {
                        let args: Vec<String> = arr
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect();
                        if !args.is_empty() {
                            return Some(ShellCommandInput::Argv(args));
                        }
                    }
                }
            }
        } else if let Some(text) = value.as_str() {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(ShellCommandInput::Line(trimmed.to_owned()));
            }
        }
    }
    let first_line = arguments
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    let stripped = first_line.strip_prefix("$ ").unwrap_or(first_line).trim();
    (!stripped.is_empty()).then(|| ShellCommandInput::Line(stripped.to_owned()))
}

fn extract_shell_command(arguments: &str) -> Option<String> {
    match extract_shell_input(arguments)? {
        ShellCommandInput::Line(line) => {
            let cleaned = collapse_bounded(&line);
            (!cleaned.is_empty()).then_some(cleaned)
        }
        ShellCommandInput::Argv(args) => {
            let cleaned = collapse_bounded(&args.join(" "));
            (!cleaned.is_empty()).then_some(cleaned)
        }
    }
}

pub(crate) fn extract_target_key(arguments: &str) -> String {
    if let Ok(value) = serde_json::from_str::<Value>(arguments)
        && let Some(obj) = value.as_object()
    {
        for key in ["cmd", "command", "CommandLine", "script", "shell_command"] {
            if let Some(val) = obj.get(key) {
                if let Some(text) = val.as_str() {
                    return collapse_bounded(text);
                }
                if let Some(arr) = val.as_array() {
                    let joined = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ");
                    return collapse_bounded(&joined);
                }
            }
        }
        for key in [
            "file_path",
            "path",
            "Path",
            "target_file",
            "TargetFile",
            "file",
            "filename",
            "AbsolutePath",
            "target",
            "uri",
            "url",
            "query",
            "pattern",
        ] {
            if let Some(text) = obj.get(key).and_then(Value::as_str) {
                if let Some(norm) = normalize_path(text) {
                    return norm;
                }
                return collapse_bounded(text);
            }
        }
    }
    extract_shell_command(arguments).unwrap_or_else(|| collapse_bounded(arguments))
}

pub(crate) fn normalize_path(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';'));
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
    {
        return None;
    }
    let replaced = trimmed.replace('\\', "/");
    let mut normalized = replaced.as_str();
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest;
    }
    let mut collapsed = String::with_capacity(normalized.len());
    let mut prev_slash = false;
    for ch in normalized.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            prev_slash = false;
            collapsed.push(ch);
        }
    }
    let cleaned = collapsed.trim_end_matches('/');
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return None;
    }
    Some(cleaned.chars().take(MAX_KEY_CHARS).collect())
}

fn extract_json_paths(arguments: &str) -> Vec<String> {
    let Ok(value) = serde_json::from_str::<Value>(arguments) else {
        return Vec::new();
    };
    let Some(obj) = value.as_object() else {
        return Vec::new();
    };
    let mut out = BTreeSet::new();
    for key in [
        "file_path",
        "path",
        "Path",
        "target_file",
        "TargetFile",
        "file",
        "filename",
        "AbsolutePath",
    ] {
        if let Some(text) = obj.get(key).and_then(Value::as_str)
            && let Some(path) = normalize_path(text)
        {
            out.insert(path);
        }
    }
    for key in ["paths", "files"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array) {
            for item in arr.iter().filter_map(Value::as_str) {
                if let Some(path) = normalize_path(item) {
                    out.insert(path);
                }
            }
        }
    }
    if let Some(arr) = obj.get("changes").and_then(Value::as_array) {
        for item in arr {
            if let Some(text) = item.as_object().and_then(|entry| {
                entry
                    .get("path")
                    .or_else(|| entry.get("file_path"))
                    .and_then(Value::as_str)
            }) && let Some(path) = normalize_path(text)
            {
                out.insert(path);
            }
        }
    }
    out.into_iter().collect()
}

fn is_shell_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "shell"
            | "bash"
            | "sh"
            | "zsh"
            | "exec_command"
            | "run_command"
            | "command_execution"
            | "terminal"
            | "execute_command"
    )
}

fn is_read_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "read_file"
            | "read"
            | "view_file"
            | "open_file"
            | "view_file_outline"
            | "get_file"
            | "get_file_contents"
            | "read_text_file"
            | "file_read"
            | "cat"
            | "head"
            | "tail"
            | "less"
            | "nl"
    )
}

fn is_write_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "write_file"
            | "write"
            | "edit_file"
            | "edit"
            | "multi_edit"
            | "multiedit"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "write_to_file"
            | "create_file"
            | "patch"
            | "apply_patch"
            | "apply_diff"
            | "str_replace"
            | "str_replace_editor"
            | "str_replace_based_edit_tool"
            | "update_file"
            | "notebook_edit"
            | "file_write"
            | "file_edit"
            | "file_change"
            | "insert_code"
            | "delete_file"
    )
}

fn extract_patch_paths(text: &str) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        for prefix in [
            "*** Update File:",
            "*** Add File:",
            "*** Delete File:",
            "+++ b/",
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix)
                && let Some(path) = normalize_path(rest)
            {
                paths.insert(path);
            }
        }
    }
    paths.into_iter().collect()
}

fn flush_word(tokens: &mut Vec<ShellToken>, current: &mut String, has_quoted: &mut bool) {
    if !current.is_empty() || *has_quoted {
        tokens.push(ShellToken::Word(std::mem::take(current)));
        *has_quoted = false;
    }
}

fn consume_fd_or_flush(tokens: &mut Vec<ShellToken>, current: &mut String, has_quoted: &mut bool) {
    let is_fd_prefix =
        !*has_quoted && current.len() == 1 && current.bytes().all(|b| b.is_ascii_digit());
    if is_fd_prefix {
        current.clear();
    } else {
        flush_word(tokens, current, has_quoted);
    }
}

fn push_output_redirect(
    tokens: &mut Vec<ShellToken>,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) {
    let mut dup_fd = false;
    match chars.peek() {
        Some(&'>' | &'|') => {
            chars.next();
        }
        Some(&'&') => {
            chars.next();
            dup_fd = true;
        }
        _ => {}
    }
    tokens.push(ShellToken::OutputRedirect { dup_fd });
}

fn push_input_redirect(
    tokens: &mut Vec<ShellToken>,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) {
    if matches!(chars.peek(), Some(&'<' | &'&' | &'>')) {
        let next = chars.next();
        if next == Some('<') && chars.peek() == Some(&'<') {
            chars.next();
        }
    }
    tokens.push(ShellToken::InputRedirect);
}

fn tokenize_shell(cmd: &str) -> Vec<ShellToken> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_quoted = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    if let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`' | '\n')
                    {
                        chars.next();
                        current.push(next);
                    } else {
                        current.push('\\');
                    }
                }
                _ => current.push(ch),
            }
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                has_quoted = true;
            }
            '"' => {
                in_double = true;
                has_quoted = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_whitespace() => flush_word(&mut tokens, &mut current, &mut has_quoted),
            ';' => {
                flush_word(&mut tokens, &mut current, &mut has_quoted);
                tokens.push(ShellToken::Separator(SeparatorKind::Command));
            }
            '|' => {
                flush_word(&mut tokens, &mut current, &mut has_quoted);
                let kind = if chars.peek() == Some(&'|') {
                    chars.next();
                    SeparatorKind::Command
                } else {
                    SeparatorKind::Pipe
                };
                tokens.push(ShellToken::Separator(kind));
            }
            '&' => match chars.peek() {
                Some(&'&') => {
                    flush_word(&mut tokens, &mut current, &mut has_quoted);
                    chars.next();
                    tokens.push(ShellToken::Separator(SeparatorKind::Command));
                }
                Some(&'>') => {
                    flush_word(&mut tokens, &mut current, &mut has_quoted);
                    chars.next();
                    if chars.peek() == Some(&'>') {
                        chars.next();
                    }
                    tokens.push(ShellToken::OutputRedirect { dup_fd: false });
                }
                _ => current.push('&'),
            },
            '>' => {
                consume_fd_or_flush(&mut tokens, &mut current, &mut has_quoted);
                push_output_redirect(&mut tokens, &mut chars);
            }
            '<' => {
                consume_fd_or_flush(&mut tokens, &mut current, &mut has_quoted);
                push_input_redirect(&mut tokens, &mut chars);
            }
            _ => current.push(ch),
        }
    }
    flush_word(&mut tokens, &mut current, &mut has_quoted);
    tokens
}

fn unwrap_shell_tokens(tokens: Vec<ShellToken>) -> Vec<ShellToken> {
    if tokens.len() >= 3
        && let ShellToken::Word(prog) = &tokens[0]
        && let ShellToken::Word(flag) = &tokens[1]
        && let ShellToken::Word(script) = &tokens[2]
        && matches!(
            prog.rsplit('/').next().unwrap_or(prog.as_str()),
            "bash" | "sh" | "zsh"
        )
        && matches!(flag.as_str(), "-c" | "-lc" | "-cl")
    {
        let mut inner = tokenize_shell(script);
        if tokens.len() > 3 {
            inner.extend_from_slice(&tokens[3..]);
        }
        return inner;
    }
    tokens
}

fn tokenize_shell_input(input: ShellCommandInput) -> Vec<ShellToken> {
    match input {
        ShellCommandInput::Line(line) => unwrap_shell_tokens(tokenize_shell(&line)),
        ShellCommandInput::Argv(args) => {
            let tokens = args.into_iter().map(ShellToken::Word).collect();
            unwrap_shell_tokens(tokens)
        }
    }
}

fn is_ignored_redirect_target(target: &str) -> bool {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.starts_with('&') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "/dev/null" | "/dev/stderr" | "/dev/stdout" | "/dev/stdin" | "/dev/tty" | "nul"
    )
}

fn is_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(super) fn segment_words(segment: &[ShellToken]) -> Vec<&str> {
    let mut words = Vec::new();
    let mut idx = 0;
    while idx < segment.len() {
        match &segment[idx] {
            ShellToken::OutputRedirect { .. } | ShellToken::InputRedirect => {
                idx += if matches!(segment.get(idx + 1), Some(ShellToken::Word(_))) {
                    2
                } else {
                    1
                };
            }
            ShellToken::Word(w) => {
                words.push(w.as_str());
                idx += 1;
            }
            ShellToken::Separator(_) => {
                idx += 1;
            }
        }
    }
    let start = words
        .iter()
        .position(|w| !is_env_assignment(w))
        .unwrap_or(words.len());
    words.split_off(start)
}

fn has_file_output_redirect(tokens: &[ShellToken]) -> bool {
    let mut idx = 0;
    while idx < tokens.len() {
        if let ShellToken::OutputRedirect { dup_fd } = tokens[idx] {
            if dup_fd {
                idx += if matches!(tokens.get(idx + 1), Some(ShellToken::Word(_))) {
                    2
                } else {
                    1
                };
                continue;
            }
            match tokens.get(idx + 1) {
                Some(ShellToken::Word(target)) if is_ignored_redirect_target(target) => {
                    idx += 2;
                    continue;
                }
                _ => return true,
            }
        }
        idx += 1;
    }
    false
}

fn normalize_shell_path(raw: &str) -> Option<String> {
    let path = normalize_path(raw)?;
    if path.contains(['$', '*', '?', '[', ']', '(', ')', '{', '}'])
        || matches!(
            path.as_str(),
            "/dev/null" | "/dev/stdin" | "/dev/stdout" | "/dev/stderr" | "/dev/tty"
        )
    {
        return None;
    }
    Some(path)
}

fn extract_sed_file_paths(words: &[&str]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut has_script = false;
    let mut skip_next = false;
    let mut positional: Vec<&str> = Vec::new();
    let mut after_double_dash = false;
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
            if matches!(*token, "-e" | "-f") {
                has_script = true;
                skip_next = true;
                continue;
            }
            if (token.starts_with("-e") || token.starts_with("-f")) && token.len() > 2 {
                has_script = true;
                continue;
            }
            if token.starts_with('-') {
                continue;
            }
        }
        positional.push(token);
    }
    let file_args = if has_script {
        positional.as_slice()
    } else if positional.len() >= 2 {
        &positional[1..]
    } else {
        &[]
    };
    for arg in file_args {
        if let Some(path) = normalize_shell_path(arg) {
            out.insert(path);
        }
    }
    out
}

fn is_read_bin(bin: &str) -> bool {
    matches!(bin, "cat" | "bat" | "less" | "nl" | "head" | "tail" | "sed")
}

fn is_benign_read_prefix_bin(bin: &str) -> bool {
    matches!(bin, "cd" | "echo" | "printf" | "pwd" | "true")
}

fn resolve_with_cwd(cwd: Option<&str>, path: String) -> String {
    let Some(dir) = cwd else {
        return path;
    };
    if path.starts_with('/') || path.starts_with("~/") {
        return path;
    }
    normalize_path(&format!("{dir}/{path}")).unwrap_or(path)
}

fn extract_pipeline_read_paths(bin: &str, words: &[&str], cwd: Option<&str>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    match bin {
        "cat" | "bat" | "less" | "nl" => {
            for token in words.iter().skip(1) {
                if !token.starts_with('-')
                    && let Some(path) = normalize_shell_path(token)
                {
                    out.insert(resolve_with_cwd(cwd, path));
                }
            }
        }
        "head" | "tail" => {
            let mut skip_next = false;
            for token in words.iter().skip(1) {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if matches!(*token, "-n" | "-c") {
                    skip_next = true;
                    continue;
                }
                if !token.starts_with('-')
                    && let Some(path) = normalize_shell_path(token)
                {
                    out.insert(resolve_with_cwd(cwd, path));
                }
            }
        }
        "sed" => {
            for path in extract_sed_file_paths(words) {
                out.insert(resolve_with_cwd(cwd, path));
            }
        }
        _ => {}
    }
    out
}

fn extract_shell_read_targets(tokens: &[ShellToken]) -> Vec<ReadTarget> {
    if has_file_output_redirect(tokens) {
        return Vec::new();
    }
    let segments: Vec<&[ShellToken]> = tokens
        .split(|tok| matches!(tok, ShellToken::Separator(_)))
        .collect();
    for seg in &segments {
        let words = segment_words(seg);
        if let Some(&program) = words.first() {
            let bin = program.rsplit('/').next().unwrap_or(program);
            if matches!(bin, "tee" | "touch" | "rm" | "cp" | "mv")
                || (bin == "sed"
                    && words
                        .iter()
                        .skip(1)
                        .any(|w| *w == "-i" || w.starts_with("-i")))
            {
                return Vec::new();
            }
        }
    }

    let pipelines: Vec<&[ShellToken]> = tokens
        .split(|tok| matches!(tok, ShellToken::Separator(SeparatorKind::Command)))
        .collect();
    // Only treat a compound shell command as file-reading when every command stage is either
    // a file reader or a benign framing helper (`cd`, `echo`, `printf`, `pwd`, `true`).
    // Commands like `cargo test && tail -n 20 log` or `for ...; do cat ...; done` are not
    // pure file-read calls.
    for pipeline in &pipelines {
        let Some(first_stage) = pipeline
            .split(|tok| matches!(tok, ShellToken::Separator(SeparatorKind::Pipe)))
            .next()
        else {
            continue;
        };
        let words = segment_words(first_stage);
        let Some(&program) = words.first() else {
            continue;
        };
        let bin = program.rsplit('/').next().unwrap_or(program);
        if !is_read_bin(bin) && !is_benign_read_prefix_bin(bin) {
            return Vec::new();
        }
    }

    let mut targets = Vec::new();
    let mut cwd: Option<String> = None;
    for pipeline in pipelines {
        let Some(first_stage) = pipeline
            .split(|tok| matches!(tok, ShellToken::Separator(SeparatorKind::Pipe)))
            .next()
        else {
            continue;
        };
        let words = segment_words(first_stage);
        let Some(&program) = words.first() else {
            continue;
        };
        let bin = program.rsplit('/').next().unwrap_or(program);
        if bin == "cd" {
            cwd = words
                .iter()
                .skip(1)
                .find(|w| !w.starts_with('-'))
                .and_then(|dir| normalize_shell_path(dir));
            continue;
        }
        let out = extract_pipeline_read_paths(bin, &words, cwd.as_deref());
        if !out.is_empty() {
            let slice = extract_shell_read_slice(pipeline);
            for path in out {
                targets.push(ReadTarget {
                    path,
                    slice: slice.clone(),
                });
            }
        }
    }
    targets
}

fn extract_shell_write_paths(tokens: &[ShellToken]) -> Vec<String> {
    let mut out = BTreeSet::new();
    let mut idx = 0;
    while idx < tokens.len() {
        if let ShellToken::OutputRedirect { dup_fd } = tokens[idx] {
            let next_is_word = matches!(tokens.get(idx + 1), Some(ShellToken::Word(_)));
            if !dup_fd
                && let Some(ShellToken::Word(target)) = tokens.get(idx + 1)
                && !is_ignored_redirect_target(target)
                && let Some(path) = normalize_path(target)
            {
                out.insert(path);
            }
            idx += if next_is_word { 2 } else { 1 };
            continue;
        }
        idx += 1;
    }

    for segment in tokens.split(|tok| matches!(tok, ShellToken::Separator(_))) {
        let words = segment_words(segment);
        let Some(&first) = words.first() else {
            continue;
        };
        let bin = first.rsplit('/').next().unwrap_or(first);
        if bin == "tee" {
            for token in words.iter().skip(1) {
                if !token.starts_with('-')
                    && !is_ignored_redirect_target(token)
                    && let Some(path) = normalize_path(token)
                {
                    out.insert(path);
                }
            }
        } else if bin == "sed"
            && words
                .iter()
                .skip(1)
                .any(|t| *t == "-i" || t.starts_with("-i"))
            && let Some(last) = words.last()
            && let Some(path) = normalize_path(last)
        {
            out.insert(path);
        } else if matches!(bin, "touch" | "rm") {
            for token in words.iter().skip(1) {
                if !token.starts_with('-')
                    && let Some(path) = normalize_path(token)
                {
                    out.insert(path);
                }
            }
        } else if matches!(bin, "cp" | "mv")
            && words.len() >= 3
            && let Some(last) = words.last()
            && let Some(path) = normalize_path(last)
        {
            out.insert(path);
        }
    }
    out.into_iter().collect()
}

pub(crate) fn extract_read_targets(tool_name: &str, arguments: &str) -> Vec<ReadTarget> {
    if is_read_tool(tool_name) {
        let json_paths = extract_json_paths(arguments);
        if !json_paths.is_empty() {
            let slice = extract_json_read_slice(arguments);
            return json_paths
                .into_iter()
                .map(|path| ReadTarget {
                    path,
                    slice: slice.clone(),
                })
                .collect();
        }
        if let Some(input) = extract_shell_input(arguments) {
            let fallback = match &input {
                ShellCommandInput::Line(line) => Some(line.clone()),
                ShellCommandInput::Argv(args) => Some(args.join(" ")),
            };
            let tokens = tokenize_shell_input(input);
            let shell_targets = extract_shell_read_targets(&tokens);
            if !shell_targets.is_empty() {
                return shell_targets;
            }
            if let Some(cmd) = fallback
                && let Some(path) = normalize_path(&cmd)
            {
                return vec![ReadTarget {
                    path,
                    slice: ReadSlice::Whole,
                }];
            }
        }
        return Vec::new();
    }
    if is_shell_tool(tool_name)
        && let Some(input) = extract_shell_input(arguments)
    {
        let tokens = tokenize_shell_input(input);
        return extract_shell_read_targets(&tokens);
    }
    Vec::new()
}

pub(crate) fn extract_read_paths(tool_name: &str, arguments: &str) -> Vec<String> {
    extract_read_targets(tool_name, arguments)
        .into_iter()
        .map(|target| target.path)
        .collect()
}

pub(crate) fn extract_write_paths(tool_name: &str, arguments: &str) -> Vec<String> {
    if is_write_tool(tool_name) {
        let mut paths: BTreeSet<String> = extract_json_paths(arguments).into_iter().collect();
        if matches!(tool_name, "apply_patch" | "patch" | "apply_diff") {
            paths.extend(extract_patch_paths(arguments));
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(arguments) {
                for key in ["patch", "input", "diff", "content"] {
                    if let Some(text) = obj.get(key).and_then(Value::as_str) {
                        paths.extend(extract_patch_paths(text));
                    }
                }
            }
        }
        return paths.into_iter().collect();
    }
    if is_shell_tool(tool_name)
        && let Some(input) = extract_shell_input(arguments)
    {
        let tokens = tokenize_shell_input(input);
        return extract_shell_write_paths(&tokens);
    }
    Vec::new()
}
