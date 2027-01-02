use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use docket_index::directory::{MissingDirectory, checked_directory};

use crate::protected::open_regular;
use crate::surface::SurfaceError;

const MAX_GITDIR_FILE_BYTES: u64 = 4096;
const MAX_GIT_CONFIG_BYTES: u64 = 1024 * 1024;

pub(super) struct GitDirs {
    pub(super) git_dir: PathBuf,
    pub(super) common_dir: PathBuf,
}

fn read_bounded_text(path: &Path, limit: u64) -> Result<String, io::Error> {
    let file = open_regular(path, limit)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("file exceeds size limit"));
    }
    String::from_utf8(bytes).map_err(|_| io::Error::other("file is not valid UTF-8"))
}

fn parse_single_line(text: &str) -> Result<&str, SurfaceError> {
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if trimmed.is_empty() || trimmed.contains(['\n', '\r', '\0']) {
        return Err(SurfaceError::UnsafeGitEntry(
            "expected a single non-empty line in git pointer file".into(),
        ));
    }
    Ok(trimmed)
}

fn resolve_checked_git_path(base_canonical: &Path, raw: &str) -> Result<PathBuf, SurfaceError> {
    let candidate = Path::new(raw);
    if candidate.is_absolute() {
        return checked_directory(candidate, MissingDirectory::Reject)
            .map_err(|e| SurfaceError::UnsafeGitEntry(format!("invalid git directory path: {e}")));
    }
    let mut current = base_canonical.to_path_buf();
    for comp in candidate.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !current.pop() {
                    return Err(SurfaceError::UnsafeGitEntry(
                        "git pointer escapes filesystem root".into(),
                    ));
                }
                current = checked_directory(&current, MissingDirectory::Reject).map_err(|e| {
                    SurfaceError::UnsafeGitEntry(format!("invalid git directory ancestor: {e}"))
                })?;
            }
            Component::Normal(seg) => {
                current.push(seg);
                let meta = fs::symlink_metadata(&current).map_err(|e| {
                    SurfaceError::UnsafeGitEntry(format!("cannot inspect git directory: {e}"))
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(SurfaceError::UnsafeGitEntry(
                        "git directory component is not a real directory".into(),
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(SurfaceError::UnsafeGitEntry(
                    "unexpected root component in relative git pointer".into(),
                ));
            }
        }
    }
    checked_directory(&current, MissingDirectory::Reject)
        .map_err(|e| SurfaceError::UnsafeGitEntry(format!("invalid git directory: {e}")))
}

pub(super) fn resolve_git_dirs(canonical_root: &Path) -> Result<GitDirs, SurfaceError> {
    let dot_git = canonical_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git)
        .map_err(|e| SurfaceError::GitFailed(format!("cannot inspect .git: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(SurfaceError::UnsafeGitEntry(
            ".git must not be a symlink".into(),
        ));
    }
    if meta.is_dir() {
        let git_dir = checked_directory(&dot_git, MissingDirectory::Reject)
            .map_err(|e| SurfaceError::UnsafeGitEntry(format!("invalid .git directory: {e}")))?;
        return Ok(GitDirs {
            common_dir: git_dir.clone(),
            git_dir,
        });
    }
    if !meta.is_file() {
        return Err(SurfaceError::UnsafeGitEntry(
            ".git must be a directory or regular file".into(),
        ));
    }

    let text = read_bounded_text(&dot_git, MAX_GITDIR_FILE_BYTES)
        .map_err(|e| SurfaceError::UnsafeGitEntry(format!("cannot read .git file: {e}")))?;
    let line = parse_single_line(&text)?;
    let Some(raw_gitdir) = line.strip_prefix("gitdir: ") else {
        return Err(SurfaceError::UnsafeGitEntry(
            ".git file must begin with `gitdir: `".into(),
        ));
    };
    if raw_gitdir.is_empty() {
        return Err(SurfaceError::UnsafeGitEntry(
            ".git file has empty gitdir".into(),
        ));
    }
    let git_dir = resolve_checked_git_path(canonical_root, raw_gitdir)?;

    let commondir_path = git_dir.join("commondir");
    let common_dir = match fs::symlink_metadata(&commondir_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => git_dir.clone(),
        Err(e) => {
            return Err(SurfaceError::UnsafeGitEntry(format!(
                "cannot inspect git commondir: {e}"
            )));
        }
        Ok(common_meta) => {
            if common_meta.file_type().is_symlink() || !common_meta.is_file() {
                return Err(SurfaceError::UnsafeGitEntry(
                    "git commondir must be a regular file".into(),
                ));
            }
            let common_text =
                read_bounded_text(&commondir_path, MAX_GITDIR_FILE_BYTES).map_err(|e| {
                    SurfaceError::UnsafeGitEntry(format!("cannot read git commondir: {e}"))
                })?;
            let raw_common = parse_single_line(&common_text)?;
            resolve_checked_git_path(&git_dir, raw_common)?
        }
    };

    Ok(GitDirs {
        git_dir,
        common_dir,
    })
}

fn require_regular_git_file(path: &Path, required: bool, label: &str) -> Result<(), SurfaceError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if required {
                Err(SurfaceError::UnsafeGitEntry(format!(
                    "missing required git metadata file {label}"
                )))
            } else {
                Ok(())
            }
        }
        Err(e) => Err(SurfaceError::UnsafeGitEntry(format!(
            "cannot inspect {label}: {e}"
        ))),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                Err(SurfaceError::UnsafeGitEntry(format!(
                    "{label} must be a regular non-symlink file"
                )))
            } else {
                Ok(())
            }
        }
    }
}

fn is_forbidden_config_section(section: &str) -> bool {
    matches!(
        section,
        "filter" | "include" | "includeif" | "diff" | "attr" | "sparse"
    )
}

fn is_forbidden_config_key(section: &str, key: &str) -> bool {
    matches!(
        key,
        "worktreeconfig"
            | "fsmonitor"
            | "hookspath"
            | "excludesfile"
            | "attributesfile"
            | "clean"
            | "smudge"
            | "process"
            | "textconv"
            | "command"
            | "external"
            | "sshcommand"
            | "askpass"
            | "editor"
            | "pager"
            | "replaceobjects"
            | "tree"
            | "checkstat"
            | "trustctime"
            | "untrackedcache"
            | "sparsecheckout"
            | "sparsecheckoutcone"
            | "sparse"
    ) || (section == "core" && key == "worktree")
        || (section == "credential" && key == "helper")
}

struct ConfigLexer<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ConfigLexer<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn advance(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(
            self.peek(),
            Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
        ) {
            self.pos += 1;
        }
    }

    fn skip_horizontal_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn skip_comment_to_eol(&mut self) {
        while let Some(byte) = self.advance() {
            if byte == b'\n' {
                break;
            }
        }
    }

    fn parse_section_header(&mut self) -> Result<String, SurfaceError> {
        // Consume '['.
        self.advance();

        let mut section = String::new();
        while let Some(byte) = self.peek() {
            if byte.is_ascii_alphanumeric() || byte == b'-' {
                section.push(char::from(byte.to_ascii_lowercase()));
                self.pos += 1;
            } else {
                break;
            }
        }
        if section.is_empty() {
            return Err(SurfaceError::UnsafeGitConfig(
                "empty section name in git config".into(),
            ));
        }

        match self.peek() {
            Some(b']') => {
                self.pos += 1;
            }
            Some(b'.') => {
                self.pos += 1;
                let mut sub_len = 0usize;
                while let Some(byte) = self.peek() {
                    if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' {
                        sub_len += 1;
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                if sub_len == 0 || self.peek() != Some(b']') {
                    return Err(SurfaceError::UnsafeGitConfig(
                        "malformed dotted section header in git config".into(),
                    ));
                }
                self.pos += 1;
            }
            Some(b' ' | b'\t') => {
                self.skip_horizontal_ws();
                if self.peek() != Some(b'"') {
                    return Err(SurfaceError::UnsafeGitConfig(
                        "expected quoted subsection in git config header".into(),
                    ));
                }
                self.pos += 1;
                loop {
                    match self.advance() {
                        None | Some(b'\n' | b'\r') => {
                            return Err(SurfaceError::UnsafeGitConfig(
                                "unterminated subsection header in git config".into(),
                            ));
                        }
                        Some(b'"') => break,
                        Some(b'\\') => match self.advance() {
                            None | Some(b'\n' | b'\r') => {
                                return Err(SurfaceError::UnsafeGitConfig(
                                    "invalid escape in git config subsection".into(),
                                ));
                            }
                            Some(_) => {}
                        },
                        Some(_) => {}
                    }
                }
                if self.peek() != Some(b']') {
                    return Err(SurfaceError::UnsafeGitConfig(
                        "expected closing `]` after git config subsection".into(),
                    ));
                }
                self.pos += 1;
            }
            _ => {
                return Err(SurfaceError::UnsafeGitConfig(
                    "malformed or unterminated section header in git config".into(),
                ));
            }
        }

        if is_forbidden_config_section(&section) {
            return Err(SurfaceError::UnsafeGitConfig(format!(
                "forbidden git config section [{section}]"
            )));
        }
        Ok(section)
    }

    fn parse_key(&mut self) -> Result<String, SurfaceError> {
        let Some(first) = self.peek() else {
            return Err(SurfaceError::UnsafeGitConfig(
                "unexpected end of git config while reading key".into(),
            ));
        };
        if !first.is_ascii_alphabetic() {
            return Err(SurfaceError::UnsafeGitConfig(format!(
                "invalid git config key start `{}`",
                char::from(first)
            )));
        }
        let mut key = String::new();
        key.push(char::from(first.to_ascii_lowercase()));
        self.pos += 1;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_alphanumeric() || byte == b'-' {
                key.push(char::from(byte.to_ascii_lowercase()));
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(key)
    }

    fn parse_value(&mut self) -> Result<(), SurfaceError> {
        let mut in_quotes = false;
        loop {
            match self.peek() {
                None => {
                    if in_quotes {
                        return Err(SurfaceError::UnsafeGitConfig(
                            "unterminated quoted value in git config".into(),
                        ));
                    }
                    return Ok(());
                }
                Some(b'\n') => {
                    if in_quotes {
                        return Err(SurfaceError::UnsafeGitConfig(
                            "unterminated quoted value before newline in git config".into(),
                        ));
                    }
                    self.pos += 1;
                    return Ok(());
                }
                Some(b'\r') => {
                    if self.peek_at(1) == Some(b'\n') {
                        if in_quotes {
                            return Err(SurfaceError::UnsafeGitConfig(
                                "unterminated quoted value before CRLF in git config".into(),
                            ));
                        }
                        self.pos += 2;
                        return Ok(());
                    }
                    return Err(SurfaceError::UnsafeGitConfig(
                        "unexpected bare carriage return in git config value".into(),
                    ));
                }
                Some(b'"') => {
                    in_quotes = !in_quotes;
                    self.pos += 1;
                }
                Some(b'#' | b';') if !in_quotes => {
                    self.skip_comment_to_eol();
                    return Ok(());
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(b'\r') if self.peek_at(1) == Some(b'\n') => {
                            self.pos += 2;
                        }
                        Some(b'\n' | b'"' | b'\\' | b'n' | b't' | b'b') => {
                            self.pos += 1;
                        }
                        _ => {
                            return Err(SurfaceError::UnsafeGitConfig(
                                "invalid escape sequence in git config value".into(),
                            ));
                        }
                    }
                }
                Some(_) => {
                    self.pos += 1;
                }
            }
        }
    }
}

fn inspect_git_config_file(path: &Path) -> Result<(), SurfaceError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(SurfaceError::UnsafeGitConfig(format!(
                "cannot inspect git config: {e}"
            )));
        }
        Ok(_) => {}
    }
    let text = read_bounded_text(path, MAX_GIT_CONFIG_BYTES)
        .map_err(|e| SurfaceError::UnsafeGitConfig(format!("cannot read git config: {e}")))?;
    if text.contains('\0') {
        return Err(SurfaceError::UnsafeGitConfig(
            "git config contains NUL byte".into(),
        ));
    }

    let body = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut lexer = ConfigLexer::new(body);
    let mut current_section: Option<String> = None;

    loop {
        lexer.skip_ws();
        let Some(byte) = lexer.peek() else {
            break;
        };
        match byte {
            b'#' | b';' => lexer.skip_comment_to_eol(),
            b'[' => {
                current_section = Some(lexer.parse_section_header()?);
            }
            _ => {
                let Some(section) = current_section.as_deref() else {
                    return Err(SurfaceError::UnsafeGitConfig(
                        "git config key outside section".into(),
                    ));
                };
                let key = lexer.parse_key()?;
                if is_forbidden_config_key(section, &key) {
                    return Err(SurfaceError::UnsafeGitConfig(format!(
                        "forbidden git config key {section}.{key}"
                    )));
                }
                lexer.skip_horizontal_ws();
                match lexer.peek() {
                    None => break,
                    Some(b'\n') => {
                        lexer.advance();
                    }
                    Some(b'\r') if lexer.peek_at(1) == Some(b'\n') => {
                        lexer.advance();
                        lexer.advance();
                    }
                    Some(b'#' | b';') => lexer.skip_comment_to_eol(),
                    Some(b'=') => {
                        lexer.advance();
                        lexer.parse_value()?;
                    }
                    _ => {
                        return Err(SurfaceError::UnsafeGitConfig(
                            "unexpected token after git config key".into(),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn inspect_info_attributes(dir: &Path) -> Result<(), SurfaceError> {
    let info_dir = dir.join("info");
    checked_directory(&info_dir, MissingDirectory::Allow)
        .map_err(|e| SurfaceError::UnsafeGitConfig(format!("invalid git info directory: {e}")))?;
    let attr_path = info_dir.join("attributes");
    match fs::symlink_metadata(&attr_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(SurfaceError::UnsafeGitConfig(format!(
                "cannot inspect git info/attributes: {e}"
            )));
        }
        Ok(_) => {}
    }
    let text = read_bounded_text(&attr_path, MAX_GIT_CONFIG_BYTES).map_err(|e| {
        SurfaceError::UnsafeGitConfig(format!("cannot read git info/attributes: {e}"))
    })?;
    if text.contains('\0') {
        return Err(SurfaceError::UnsafeGitConfig(
            "git info/attributes contains NUL byte".into(),
        ));
    }
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return Err(SurfaceError::UnsafeGitConfig(
                "non-empty git info/attributes is forbidden".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn inspect_git_metadata(dirs: &GitDirs) -> Result<(), SurfaceError> {
    require_regular_git_file(&dirs.git_dir.join("HEAD"), true, ".git/HEAD")?;
    require_regular_git_file(&dirs.git_dir.join("index"), false, ".git/index")?;
    require_regular_git_file(&dirs.git_dir.join("packed-refs"), false, ".git/packed-refs")?;
    inspect_git_config_file(&dirs.git_dir.join("config"))?;
    inspect_git_config_file(&dirs.git_dir.join("config.worktree"))?;
    inspect_info_attributes(&dirs.git_dir)?;
    if dirs.common_dir != dirs.git_dir {
        require_regular_git_file(
            &dirs.common_dir.join("packed-refs"),
            false,
            "common packed-refs",
        )?;
        inspect_git_config_file(&dirs.common_dir.join("config"))?;
        inspect_git_config_file(&dirs.common_dir.join("config.worktree"))?;
        inspect_info_attributes(&dirs.common_dir)?;
    }
    Ok(())
}
