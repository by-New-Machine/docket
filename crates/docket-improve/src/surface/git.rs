use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

use docket_index::directory::{MissingDirectory, checked_directory};

use crate::ProtectedPaths;
use crate::protected::{open_regular, valid_path};
use crate::surface::{
    EditableSurface, MAX_DIFF_PATHS, SurfaceAttribution, SurfaceError, is_forbidden_git_segment,
};

const MAX_BASE_REF_LEN: usize = 256;
const MAX_GITDIR_FILE_BYTES: u64 = 4096;
const MAX_GIT_CONFIG_BYTES: u64 = 1024 * 1024;
const STDOUT_LIMIT: u64 = 16 * 1024 * 1024;
const STDERR_LIMIT: u64 = 64 * 1024;

#[cfg(windows)]
const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
const NULL_DEVICE: &str = "/dev/null";

#[derive(Debug, Default, Clone, Copy)]
struct PathPresence {
    has_add_or_modify: bool,
}

struct GitDirs {
    git_dir: PathBuf,
    common_dir: PathBuf,
}

fn validate_base_ref(base_ref: &str) -> Result<(), SurfaceError> {
    if base_ref.is_empty() || base_ref.len() > MAX_BASE_REF_LEN {
        return Err(SurfaceError::InvalidBaseRef(
            "base_ref must be 1..=256 bytes".into(),
        ));
    }
    if !base_ref
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Err(SurfaceError::InvalidBaseRef(format!(
            "base_ref contains forbidden characters: `{base_ref}`"
        )));
    }
    if base_ref.starts_with(['-', '/', '.'])
        || base_ref.ends_with(['/', '.'])
        || base_ref.contains("..")
        || base_ref.contains("//")
        || base_ref.contains("/.")
        || base_ref.split('/').any(|seg| {
            Path::new(seg)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
        })
    {
        return Err(SurfaceError::InvalidBaseRef(format!(
            "base_ref violates ref grammar: `{base_ref}`"
        )));
    }
    Ok(())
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

fn resolve_git_dirs(canonical_root: &Path) -> Result<GitDirs, SurfaceError> {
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

fn join_continued_lines(text: &str) -> Vec<String> {
    let mut joined = Vec::new();
    let mut current = String::new();
    let mut continuing = false;

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if !continuing && line.trim_start().starts_with(['#', ';']) {
            continue;
        }
        if continuing {
            current.push_str(line);
        } else {
            current.clear();
            current.push_str(line);
        }
        let trailing_backslashes = current.bytes().rev().take_while(|&b| b == b'\\').count();
        if trailing_backslashes % 2 == 1 {
            current.pop();
            continuing = true;
        } else {
            joined.push(std::mem::take(&mut current));
            continuing = false;
        }
    }
    if continuing {
        joined.push(current);
    }
    joined
}

fn find_section_close(after_open: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in after_open.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ']' {
            return Some(idx);
        }
    }
    None
}

fn is_forbidden_config_section(section: &str) -> bool {
    matches!(section, "filter" | "include" | "includeif" | "diff")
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
    ) || (section == "core" && key == "worktree")
        || (section == "credential" && key == "helper")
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

    let mut current_section: Option<String> = None;
    for line in join_continued_lines(&text) {
        let mut rest = line.trim_start();
        if rest.is_empty() || rest.starts_with(['#', ';']) {
            continue;
        }
        if let Some(after_open) = rest.strip_prefix('[') {
            let Some(close_idx) = find_section_close(after_open) else {
                return Err(SurfaceError::UnsafeGitConfig(
                    "unterminated section header in git config".into(),
                ));
            };
            let header = &after_open[..close_idx];
            let sec_end = header
                .find(|c: char| c.is_ascii_whitespace() || c == '.' || c == '"')
                .unwrap_or(header.len());
            let section = header[..sec_end].trim().to_ascii_lowercase();
            if section.is_empty() {
                return Err(SurfaceError::UnsafeGitConfig(
                    "empty section name in git config".into(),
                ));
            }
            if is_forbidden_config_section(&section) {
                return Err(SurfaceError::UnsafeGitConfig(format!(
                    "forbidden git config section [{section}]"
                )));
            }
            current_section = Some(section);
            rest = after_open[close_idx + 1..].trim_start();
            if rest.is_empty() || rest.starts_with(['#', ';']) {
                continue;
            }
        }

        let Some(section) = current_section.as_deref() else {
            return Err(SurfaceError::UnsafeGitConfig(
                "git config key outside section".into(),
            ));
        };
        let key_end = rest.find(['=', '#', ';']).unwrap_or(rest.len());
        let key = rest[..key_end].trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err(SurfaceError::UnsafeGitConfig(
                "empty key in git config".into(),
            ));
        }
        if is_forbidden_config_key(section, &key) {
            return Err(SurfaceError::UnsafeGitConfig(format!(
                "forbidden git config key {section}.{key}"
            )));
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

fn inspect_git_metadata(dirs: &GitDirs) -> Result<(), SurfaceError> {
    inspect_git_config_file(&dirs.git_dir.join("config"))?;
    inspect_git_config_file(&dirs.git_dir.join("config.worktree"))?;
    inspect_info_attributes(&dirs.git_dir)?;
    if dirs.common_dir != dirs.git_dir {
        inspect_git_config_file(&dirs.common_dir.join("config"))?;
        inspect_git_config_file(&dirs.common_dir.join("config.worktree"))?;
        inspect_info_attributes(&dirs.common_dir)?;
    }
    Ok(())
}

fn build_sanitized_git_command(canonical_root: &Path, git_dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(canonical_root);
    for (key, _) in std::env::vars_os() {
        let encoded = key.as_encoded_bytes();
        if encoded.len() >= 4 && encoded[..4].eq_ignore_ascii_case(b"GIT_") {
            cmd.env_remove(&key);
        }
    }
    cmd.env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
        .env("GIT_CONFIG_SYSTEM", NULL_DEVICE)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");

    let hooks_arg = format!("core.hooksPath={NULL_DEVICE}");
    cmd.arg("--git-dir")
        .arg(git_dir)
        .arg("--work-tree")
        .arg(canonical_root)
        .arg("--no-replace-objects")
        .arg("--no-optional-locks")
        .arg("--no-lazy-fetch")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            &hooks_arg,
            "-c",
            "diff.external=",
            "-c",
            "diff.relative=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.ignoreSubmodules=none",
            "-c",
            "core.ignoreStat=false",
            "-c",
            "core.pager=cat",
            "-c",
            "core.quotepath=false",
            "-c",
            "core.excludesFile=",
            "-c",
            "core.attributesFile=",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn run_sanitized_git(
    canonical_root: &Path,
    git_dir: &Path,
    args: &[&str],
) -> Result<Vec<u8>, SurfaceError> {
    let mut cmd = build_sanitized_git_command(canonical_root, git_dir, args);

    let mut child = cmd
        .spawn()
        .map_err(|e| SurfaceError::GitFailed(format!("failed to spawn git: {e}")))?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(SurfaceError::GitFailed("missing git stdout pipe".into()));
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(SurfaceError::GitFailed("missing git stderr pipe".into()));
    };

    let stderr_handle = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stderr_pipe.take(STDERR_LIMIT + 1).read_to_end(&mut buf)?;
        Ok(buf)
    });

    let mut stdout = Vec::new();
    let stdout_res = stdout_pipe.take(STDOUT_LIMIT + 1).read_to_end(&mut stdout);

    if stdout_res.is_err() || stdout.len() as u64 > STDOUT_LIMIT {
        let _ = child.kill();
        let _ = child.wait();
        let _ = stderr_handle.join();
        return match stdout_res {
            Err(e) => Err(SurfaceError::GitFailed(format!(
                "failed reading git stdout: {e}"
            ))),
            Ok(_) => Err(SurfaceError::GitFailed(
                "git stdout exceeded 16 MiB cap".into(),
            )),
        };
    }

    let stderr = match stderr_handle.join() {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SurfaceError::GitFailed(format!(
                "failed reading git stderr: {e}"
            )));
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SurfaceError::GitFailed("git stderr reader failed".into()));
        }
    };

    if stderr.len() as u64 > STDERR_LIMIT {
        let _ = child.kill();
        let _ = child.wait();
        return Err(SurfaceError::GitFailed(
            "git stderr exceeded 64 KiB cap".into(),
        ));
    }

    let status = child
        .wait()
        .map_err(|e| SurfaceError::GitFailed(format!("failed waiting on git: {e}")))?;
    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr).trim().to_owned();
        return Err(SurfaceError::GitFailed(format!(
            "git {:?} failed ({status}): {msg}",
            args.first().copied().unwrap_or_default()
        )));
    }
    Ok(stdout)
}

fn check_index_entries(stdout: &[u8]) -> Result<(), SurfaceError> {
    if stdout.is_empty() {
        return Ok(());
    }
    let Some(body) = stdout.strip_suffix(&[0]) else {
        return Err(SurfaceError::GitFailed(
            "unterminated git ls-files -v output".into(),
        ));
    };
    for record in body.split(|&b| b == 0) {
        if record.len() < 3 || record[1] != b' ' {
            return Err(SurfaceError::UnsafeGitEntry(
                "malformed git ls-files -v entry".into(),
            ));
        }
        if record[0] != b'H' {
            let path = String::from_utf8_lossy(&record[2..]);
            return Err(SurfaceError::UnsafeGitEntry(format!(
                "non-standard git index flag `{}` on `{path}`",
                char::from(record[0])
            )));
        }
    }
    Ok(())
}

fn insert_collected(
    collected: &mut BTreeMap<String, PathPresence>,
    path: String,
    add_or_modify: bool,
) -> Result<(), SurfaceError> {
    if !collected.contains_key(&path) && collected.len() >= MAX_DIFF_PATHS {
        return Err(SurfaceError::InvalidPath(format!(
            "git diff path count exceeds {MAX_DIFF_PATHS}"
        )));
    }
    let entry = collected.entry(path).or_default();
    if add_or_modify {
        entry.has_add_or_modify = true;
    }
    Ok(())
}

fn parse_raw_diff(
    stdout: &[u8],
    collected: &mut BTreeMap<String, PathPresence>,
) -> Result<(), SurfaceError> {
    if stdout.is_empty() {
        return Ok(());
    }
    let Some(body) = stdout.strip_suffix(&[0]) else {
        return Err(SurfaceError::GitFailed(
            "unterminated git diff --raw -z output".into(),
        ));
    };
    let mut fields = body.split(|&b| b == 0);
    while let Some(meta_bytes) = fields.next() {
        let Some(path_bytes) = fields.next() else {
            return Err(SurfaceError::UnsafeGitEntry(
                "truncated git diff --raw record".into(),
            ));
        };
        let meta = std::str::from_utf8(meta_bytes)
            .map_err(|_| SurfaceError::UnsafeGitEntry("non-UTF8 git diff metadata".into()))?;
        let Some(rest) = meta.strip_prefix(':') else {
            return Err(SurfaceError::UnsafeGitEntry(format!(
                "malformed git diff header `{meta}`"
            )));
        };
        let parts: Vec<&str> = rest.split(' ').collect();
        let [old_mode, new_mode, _old_oid, _new_oid, status] = parts.as_slice() else {
            return Err(SurfaceError::UnsafeGitEntry(format!(
                "unexpected git diff header `{meta}`"
            )));
        };
        let valid_mode = |m: &str| matches!(m, "000000" | "100644" | "100755");
        if !valid_mode(old_mode) || !valid_mode(new_mode) {
            return Err(SurfaceError::UnsafeGitEntry(format!(
                "disallowed git mode transition {old_mode} -> {new_mode}"
            )));
        }
        if !matches!(*status, "A" | "M" | "D") {
            return Err(SurfaceError::UnsafeGitEntry(format!(
                "disallowed git diff status `{status}`"
            )));
        }
        let path = std::str::from_utf8(path_bytes)
            .map_err(|_| SurfaceError::InvalidPath("non-UTF8 path in git diff".into()))?
            .to_owned();
        insert_collected(collected, path, *status != "D")?;
    }
    Ok(())
}

fn parse_untracked(
    stdout: &[u8],
    collected: &mut BTreeMap<String, PathPresence>,
) -> Result<(), SurfaceError> {
    if stdout.is_empty() {
        return Ok(());
    }
    let Some(body) = stdout.strip_suffix(&[0]) else {
        return Err(SurfaceError::GitFailed(
            "unterminated git ls-files --others output".into(),
        ));
    };
    for path_bytes in body.split(|&b| b == 0) {
        let path = std::str::from_utf8(path_bytes)
            .map_err(|_| SurfaceError::InvalidPath("non-UTF8 untracked path".into()))?;
        if path.ends_with('/') {
            return Err(SurfaceError::UnsafeGitEntry(format!(
                "untracked directory or nested git repository `{path}`"
            )));
        }
        insert_collected(collected, path.to_owned(), true)?;
    }
    Ok(())
}

fn verify_on_disk_entry(
    canonical_root: &Path,
    rel_path: &str,
    presence: PathPresence,
) -> Result<(), SurfaceError> {
    if !rel_path.is_ascii() || rel_path.contains('\\') || !valid_path(rel_path) {
        return Err(SurfaceError::InvalidPath(rel_path.to_owned()));
    }
    if rel_path.split('/').any(is_forbidden_git_segment) {
        return Err(SurfaceError::UnsafeGitEntry(rel_path.to_owned()));
    }
    let full_path = canonical_root.join(rel_path);
    let parent = full_path.parent().unwrap_or(canonical_root);
    let resolved_parent = checked_directory(parent, MissingDirectory::Allow).map_err(|e| {
        SurfaceError::UnsafeGitEntry(format!("invalid parent directory for `{rel_path}`: {e}"))
    })?;
    if !resolved_parent.starts_with(canonical_root) {
        return Err(SurfaceError::UnsafeGitEntry(format!(
            "parent directory escapes repository root for `{rel_path}`"
        )));
    }

    match fs::symlink_metadata(&full_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if presence.has_add_or_modify {
                return Err(SurfaceError::UnsafeGitEntry(format!(
                    "expected on-disk file for `{rel_path}`"
                )));
            }
            Ok(())
        }
        Err(e) => Err(SurfaceError::UnsafeGitEntry(format!(
            "cannot inspect `{rel_path}`: {e}"
        ))),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(SurfaceError::UnsafeGitEntry(format!(
                    "non-regular file `{rel_path}`"
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 {
                    return Err(SurfaceError::UnsafeGitEntry(format!(
                        "hardlinked file `{rel_path}`"
                    )));
                }
            }
            Ok(())
        }
    }
}

pub(super) fn attribute_git_diff(
    surface: &EditableSurface,
    repo_root: &Path,
    base_ref: &str,
    protected: &ProtectedPaths,
) -> Result<SurfaceAttribution, SurfaceError> {
    validate_base_ref(base_ref)?;
    let canonical_root = checked_directory(repo_root, MissingDirectory::Reject)
        .map_err(|e| SurfaceError::GitFailed(format!("invalid repo root: {e}")))?;
    let dirs = resolve_git_dirs(&canonical_root)?;
    inspect_git_metadata(&dirs)?;

    // 1. Verify git agrees on toplevel.
    let toplevel_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        &["rev-parse", "--show-toplevel"],
    )?;
    let toplevel_raw = std::str::from_utf8(&toplevel_bytes)
        .map_err(|_| SurfaceError::GitFailed("non-UTF8 git toplevel".into()))?;
    let toplevel = toplevel_raw
        .strip_suffix("\r\n")
        .or_else(|| toplevel_raw.strip_suffix('\n'))
        .unwrap_or(toplevel_raw);
    let canonical_toplevel = checked_directory(Path::new(toplevel), MissingDirectory::Reject)
        .map_err(|e| SurfaceError::GitFailed(format!("invalid git toplevel: {e}")))?;
    if canonical_toplevel != canonical_root {
        return Err(SurfaceError::GitFailed(
            "git toplevel does not match repo_root".into(),
        ));
    }

    // 2. Resolve base_ref to a verified commit OID.
    let commit_spec = format!("{base_ref}^{{commit}}");
    let oid_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        &["rev-parse", "--verify", "--end-of-options", &commit_spec],
    )?;
    let oid_raw = std::str::from_utf8(&oid_bytes)
        .map_err(|_| SurfaceError::GitFailed("non-UTF8 base commit OID".into()))?;
    let base_oid = oid_raw
        .strip_suffix("\r\n")
        .or_else(|| oid_raw.strip_suffix('\n'))
        .unwrap_or(oid_raw)
        .to_owned();
    if !matches!(base_oid.len(), 40 | 64)
        || !base_oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SurfaceError::GitFailed(format!(
            "unexpected base commit OID `{base_oid}`"
        )));
    }

    // 3. Reject assume-unchanged, skip-worktree, or other non-H index entries.
    let index_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        &["ls-files", "-v", "--full-name", "-z"],
    )?;
    check_index_entries(&index_bytes)?;

    // 4. Collect worktree and staged diffs against base_oid.
    let mut collected = BTreeMap::new();
    let diff_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        &[
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--ignore-submodules=none",
            "--raw",
            "-z",
            &base_oid,
            "--",
        ],
    )?;
    parse_raw_diff(&diff_bytes, &mut collected)?;

    let cached_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        &[
            "diff",
            "--cached",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--ignore-submodules=none",
            "--raw",
            "-z",
            &base_oid,
            "--",
        ],
    )?;
    parse_raw_diff(&cached_bytes, &mut collected)?;

    // 5. Collect all untracked files (including ignored/excluded ones).
    let untracked_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        &["ls-files", "--others", "--full-name", "-z"],
    )?;
    parse_untracked(&untracked_bytes, &mut collected)?;

    // 6. Verify every collected path on disk before allowlist/denylist attribution.
    for (rel_path, presence) in &collected {
        verify_on_disk_entry(&canonical_root, rel_path, *presence)?;
    }

    let paths: Vec<String> = collected.into_keys().collect();
    let mut attribution = surface.attribute_paths(&paths, protected)?;
    attribution.base_oid = Some(base_oid);
    Ok(attribution)
}
