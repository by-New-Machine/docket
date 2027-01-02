use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use docket_index::directory::{MissingDirectory, checked_directory};
use docket_spec::join_rel_components;

use crate::ProtectedPaths;
use crate::protected::valid_path;
use crate::surface::git_config::{inspect_git_metadata, resolve_git_dirs};
use crate::surface::{
    EditableSurface, MAX_DIFF_PATHS, SurfaceAttribution, SurfaceError, is_forbidden_git_segment,
};

const MAX_BASE_REF_LEN: usize = 256;
const STDOUT_LIMIT: u64 = 16 * 1024 * 1024;
const STDERR_LIMIT: u64 = 64 * 1024;
const GIT_TIMEOUT: Duration = Duration::from_secs(30);
const GIT_POLL_INTERVAL: Duration = Duration::from_millis(5);
const MAX_TEMP_INDEX_ATTEMPTS: u64 = 64;

#[cfg(windows)]
const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
const NULL_DEVICE: &str = "/dev/null";

static TEMP_INDEX_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Default, Clone, Copy)]
struct PathPresence {
    worktree_live: bool,
    worktree_deleted: bool,
}

struct TempGitIndex {
    dir: PathBuf,
    index_path: PathBuf,
}

impl TempGitIndex {
    fn new() -> Result<Self, SurfaceError> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());

        for _ in 0..MAX_TEMP_INDEX_ATTEMPTS {
            let seq = TEMP_INDEX_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("docket-git-idx-{pid}-{nanos}-{seq}"));
            let builder = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = DirBuilder::new();
                    builder.mode(0o700);
                    builder
                }
                #[cfg(not(unix))]
                {
                    DirBuilder::new()
                }
            };
            match builder.create(&dir) {
                Ok(()) => {
                    let index_path = dir.join("index");
                    return Ok(Self { dir, index_path });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(SurfaceError::GitFailed(format!(
                        "failed to create private temporary git index directory: {e}"
                    )));
                }
            }
        }
        Err(SurfaceError::GitFailed(
            "exhausted attempts creating private temporary git index directory".into(),
        ))
    }

    fn path(&self) -> &Path {
        &self.index_path
    }
}

impl Drop for TempGitIndex {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.index_path);
        let _ = fs::remove_file(self.dir.join("index.lock"));
        let _ = fs::remove_dir(&self.dir);
    }
}

pub(crate) fn validate_base_ref(base_ref: &str) -> Result<(), SurfaceError> {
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

fn sanitize_path_env() -> Result<OsString, SurfaceError> {
    let raw = std::env::var_os("PATH")
        .ok_or_else(|| SurfaceError::GitFailed("PATH environment variable is missing".into()))?;
    let abs_paths: Vec<PathBuf> = std::env::split_paths(&raw)
        .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
        .collect();
    if abs_paths.is_empty() {
        return Err(SurfaceError::GitFailed(
            "PATH contains no absolute directories".into(),
        ));
    }
    std::env::join_paths(abs_paths)
        .map_err(|e| SurfaceError::GitFailed(format!("invalid sanitized PATH: {e}")))
}

fn build_sanitized_git_command(
    canonical_root: &Path,
    git_dir: &Path,
    index_file: Option<&Path>,
    args: &[&str],
) -> Result<Command, SurfaceError> {
    let sanitized_path = sanitize_path_env()?;
    let mut cmd = Command::new("git");
    cmd.current_dir(canonical_root);
    for (key, _) in std::env::vars_os() {
        let encoded = key.as_encoded_bytes();
        if encoded.len() >= 4 && encoded[..4].eq_ignore_ascii_case(b"GIT_") {
            cmd.env_remove(&key);
        }
    }
    cmd.env("PATH", sanitized_path)
        .env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
        .env("GIT_CONFIG_SYSTEM", NULL_DEVICE)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    if let Some(index_path) = index_file {
        cmd.env("GIT_INDEX_FILE", index_path);
    }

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
            "core.checkStat=default",
            "-c",
            "core.trustctime=true",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.sparseCheckout=false",
            "-c",
            "core.ignoreCase=false",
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
    Ok(cmd)
}

fn spawn_capped_reader<R: Read + Send + 'static>(
    pipe: R,
    limit: u64,
    cap_exceeded: Arc<AtomicBool>,
) -> thread::JoinHandle<io::Result<Vec<u8>>> {
    thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        pipe.take(limit + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > limit {
            cap_exceeded.store(true, Ordering::Release);
        }
        Ok(buf)
    })
}

fn run_sanitized_git(
    canonical_root: &Path,
    git_dir: &Path,
    index_file: Option<&Path>,
    args: &[&str],
) -> Result<Vec<u8>, SurfaceError> {
    let mut cmd = build_sanitized_git_command(canonical_root, git_dir, index_file, args)?;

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

    let cap_exceeded = Arc::new(AtomicBool::new(false));
    let stdout_handle = spawn_capped_reader(stdout_pipe, STDOUT_LIMIT, Arc::clone(&cap_exceeded));
    let stderr_handle = spawn_capped_reader(stderr_pipe, STDERR_LIMIT, Arc::clone(&cap_exceeded));

    let deadline = Instant::now() + GIT_TIMEOUT;
    let status = loop {
        if cap_exceeded.load(Ordering::Acquire) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(SurfaceError::GitFailed(
                "git output exceeded size limit".into(),
            ));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(SurfaceError::GitFailed("git subprocess timed out".into()));
                }
                thread::sleep(GIT_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(SurfaceError::GitFailed(format!(
                    "failed waiting on git: {e}"
                )));
            }
        }
    };

    let stdout = match stdout_handle.join() {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            return Err(SurfaceError::GitFailed(format!(
                "failed reading git stdout: {e}"
            )));
        }
        Err(_) => return Err(SurfaceError::GitFailed("git stdout reader failed".into())),
    };
    if stdout.len() as u64 > STDOUT_LIMIT {
        return Err(SurfaceError::GitFailed(
            "git stdout exceeded 16 MiB cap".into(),
        ));
    }

    let stderr = match stderr_handle.join() {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => {
            return Err(SurfaceError::GitFailed(format!(
                "failed reading git stderr: {e}"
            )));
        }
        Err(_) => return Err(SurfaceError::GitFailed("git stderr reader failed".into())),
    };
    if stderr.len() as u64 > STDERR_LIMIT {
        return Err(SurfaceError::GitFailed(
            "git stderr exceeded 64 KiB cap".into(),
        ));
    }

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

fn entry_for_path(
    collected: &mut BTreeMap<String, PathPresence>,
    path: String,
) -> Result<&mut PathPresence, SurfaceError> {
    if !collected.contains_key(&path) && collected.len() >= MAX_DIFF_PATHS {
        return Err(SurfaceError::InvalidPath(format!(
            "git diff path count exceeds {MAX_DIFF_PATHS}"
        )));
    }
    Ok(collected.entry(path).or_default())
}

fn parse_raw_diff(
    stdout: &[u8],
    is_worktree_diff: bool,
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
        let entry = entry_for_path(collected, path)?;
        if is_worktree_diff {
            if *status == "D" {
                entry.worktree_deleted = true;
            } else {
                entry.worktree_live = true;
            }
        }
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
        let entry = entry_for_path(collected, path.to_owned())?;
        entry.worktree_live = true;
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
    let full_path = join_rel_components(canonical_root, rel_path);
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
        Ok(meta) => {
            if presence.worktree_deleted && !presence.worktree_live {
                return Err(SurfaceError::UnsafeGitEntry(format!(
                    "deleted path `{rel_path}` unexpectedly exists on disk"
                )));
            }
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
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if presence.worktree_live {
                return Err(SurfaceError::UnsafeGitEntry(format!(
                    "expected on-disk file for `{rel_path}`"
                )));
            }
            Ok(())
        }
        Err(err) => Err(SurfaceError::GitFailed(format!(
            "cannot inspect `{rel_path}`: {err}"
        ))),
    }
}

fn verify_toplevel_and_resolve_base(
    canonical_root: &Path,
    git_dir: &Path,
    base_ref: &str,
) -> Result<String, SurfaceError> {
    let toplevel_bytes = run_sanitized_git(
        canonical_root,
        git_dir,
        None,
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

    let commit_spec = format!("{base_ref}^{{commit}}");
    let oid_bytes = run_sanitized_git(
        canonical_root,
        git_dir,
        None,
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
    Ok(base_oid)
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

    // 1-2. Verify git agrees on toplevel and resolve base_ref to a verified commit OID.
    let base_oid = verify_toplevel_and_resolve_base(&canonical_root, &dirs.git_dir, base_ref)?;

    // 3. Inspect real index for assume-unchanged/skip-worktree flags and staged edits.
    let index_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        None,
        &["ls-files", "-v", "--full-name", "-z"],
    )?;
    check_index_entries(&index_bytes)?;

    let mut collected = BTreeMap::new();
    let cached_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        None,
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
    parse_raw_diff(&cached_bytes, false, &mut collected)?;

    // 4. Populate a clean private temporary index from base_oid to defeat stat-cache
    //    and untracked-cache poisoning without mutating the repository's real index.
    let temp_index = TempGitIndex::new()?;
    run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        Some(temp_index.path()),
        &["read-tree", &base_oid],
    )?;

    let diff_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        Some(temp_index.path()),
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
    parse_raw_diff(&diff_bytes, true, &mut collected)?;

    // 5. Collect all untracked files (including ignored/excluded ones) against the clean index.
    let untracked_bytes = run_sanitized_git(
        &canonical_root,
        &dirs.git_dir,
        Some(temp_index.path()),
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
