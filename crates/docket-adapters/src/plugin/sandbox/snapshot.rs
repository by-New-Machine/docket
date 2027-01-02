use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use docket_spec::{has_parent_dir_segment, is_allowed_local_disk_path};
use tempfile::Builder;

use super::{PluginSandboxConfig, cleanup::Stage};
use crate::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, canonicalize_deepest_ancestor, plugin::is_executable_file,
};

pub(super) struct Prepared {
    pub stage: Stage,
    pub denied: Vec<PathBuf>,
}

fn require(condition: bool) -> io::Result<()> {
    condition
        .then_some(())
        .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
}

fn local(path: &Path) -> io::Result<PathBuf> {
    require(
        path.to_str()
            .is_some_and(|p| !p.is_empty() && !p.chars().any(char::is_control)),
    )?;
    let absolute = std::path::absolute(path)?;
    require(is_allowed_local_disk_path(&absolute))?;
    Ok(absolute)
}

struct Exclusions {
    paths: Vec<PathBuf>,
    ids: BTreeSet<(u64, u64)>,
}

fn exclusions(config: &PluginSandboxConfig) -> io::Result<Exclusions> {
    let mut paths = config.deny_read_paths.clone();
    let value = |name| {
        env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    // ADR-0002: exclude both current docket and legacy tracevault archive paths from plugins.
    paths.extend(
        ["DOCKET_HOME", "TRACEVAULT_HOME", "CASE_VAULT_HOME"]
            .into_iter()
            .filter_map(value),
    );
    let default_home = value("HOME")
        .filter(|p| is_allowed_local_disk_path(p))
        .or_else(|| env::current_dir().ok());
    if let Some(home) = default_home {
        paths.extend([
            home.join(".local/share/docket"),
            home.join(".config/docket"),
            home.join(".local/share/tracevault"),
            home.join(".config/tracevault"),
        ]);
    }
    paths.extend(
        ["XDG_DATA_HOME", "XDG_CONFIG_HOME"]
            .into_iter()
            .filter_map(value)
            .flat_map(|p| [p.join("docket"), p.join("tracevault")]),
    );
    let mut unique = BTreeSet::new();
    for path in paths {
        let abs = local(&path)?;
        unique.insert(canonicalize_deepest_ancestor(&abs).ok_or(io::ErrorKind::PermissionDenied)?);
        unique.insert(abs);
    }
    let mut ids = BTreeSet::new();
    for path in &unique {
        match fs::metadata(path) {
            Ok(meta) => {
                ids.insert((meta.dev(), meta.ino()));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(Exclusions {
        paths: unique.into_iter().collect(),
        ids,
    })
}

fn executable(binary: &Path, has_inputs: bool) -> io::Result<PathBuf> {
    require(!binary.as_os_str().as_encoded_bytes().starts_with(b"-"))?;
    let resolved = if binary.parent() == Some(Path::new("")) {
        require(!has_inputs)?;
        let path = env::var_os("PATH").ok_or(io::ErrorKind::NotFound)?;
        env::split_paths(&path)
            .filter(|dir| is_allowed_local_disk_path(dir))
            .map(|dir| dir.join(binary))
            .find(|p| is_executable_file(p))
            .ok_or(io::ErrorKind::NotFound)?
    } else {
        local(binary)?
    };
    // Keep the original name through snapshot's final-component and identity
    // checks when the caller granted data. Only ungranted plugins may be links.
    if has_inputs {
        Ok(resolved)
    } else {
        fs::canonicalize(resolved)
    }
}

fn allowed_source(path: &Path, denied: &Exclusions) -> io::Result<()> {
    require(
        !["/proc", "/dev", "/sys"]
            .iter()
            .any(|root| path.starts_with(root)),
    )?;
    require(!denied.paths.iter().any(|root| path.starts_with(root)))?;
    let name = path
        .file_name()
        .ok_or(io::ErrorKind::PermissionDenied)?
        .as_encoded_bytes();
    require(
        !name.eq_ignore_ascii_case(b"raw.agekey")
            && !name.eq_ignore_ascii_case(b"sanitized.agekey"),
    )
}

// On macOS an APFS firmlink can provide two canonical names for one file.
// Compare the object itself and each directory to the protected objects.
fn check_aliases(path: &Path, object: &Metadata, denied: &Exclusions) -> io::Result<()> {
    require(!denied.ids.contains(&(object.dev(), object.ino())))?;
    for ancestor in path.ancestors().skip(1) {
        let meta = fs::metadata(ancestor)?;
        require(!denied.ids.contains(&(meta.dev(), meta.ino())))?;
    }
    Ok(())
}

// Darwin fcntl.h and Linux uapi asm/fcntl.h. Never wait on a substituted FIFO or
// follow a substituted final symlink. Darwin also rejects symlinks in ancestors.
fn open_regular(path: &Path) -> io::Result<File> {
    let flags = if cfg!(target_os = "macos") {
        0x2000_0000 | 0x0004 // O_NOFOLLOW_ANY | O_NONBLOCK
    } else if cfg!(target_arch = "aarch64") {
        0x8000 | 0x0800 // O_NOFOLLOW | O_NONBLOCK
    } else if cfg!(target_arch = "x86_64") {
        0x2_0000 | 0x0800
    } else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    OpenOptions::new().read(true).custom_flags(flags).open(path)
}

fn identity(m: &Metadata) -> (u64, u64, u64, u64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.nlink(),
        m.ctime(),
        m.ctime_nsec(),
    )
}

fn copy_exact(reader: impl Read, writer: &mut impl Write, expected: u64) -> io::Result<()> {
    let n = io::copy(&mut reader.take(expected + 1), writer)?;
    require(n == expected)
}

fn check_execute(file: &File, path: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let mut command = {
        // The helper sees the opened file as fd 0 even if a parent was renamed.
        let mut cmd = std::process::Command::new("/bin/test");
        cmd.args(["-x", "/proc/self/fd/0"]);
        let _ = path;
        cmd
    };
    #[cfg(target_os = "macos")]
    let mut command = super::macos::check_execute(path)?;
    let status = command
        .env_clear()
        .stdin(Stdio::from(file.try_clone()?))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    require(status.success())
}

fn snapshot(
    source: &Path,
    destination: &Path,
    denied: &Exclusions,
    limit: u64,
    mode: u32,
) -> io::Result<u64> {
    let path = local(source)?;
    allowed_source(&path, denied)?;
    let before = fs::symlink_metadata(&path)?;
    require(before.is_file() && before.nlink() == 1 && before.len() <= limit)?;
    let canonical = fs::canonicalize(&path)?;
    allowed_source(&canonical, denied)?;
    check_aliases(&canonical, &before, denied)?;
    let file = open_regular(&canonical)?;
    let opened = file.metadata()?;
    require(identity(&before) == identity(&opened))?;
    if mode & 0o100 != 0 {
        check_execute(&file, &canonical)?;
    }
    let mut copy = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(destination)?;
    copy_exact(&file, &mut copy, before.len())?;
    require(identity(&before) == identity(&file.metadata()?))?;
    require(canonical == fs::canonicalize(&path)?)?;
    check_aliases(&canonical, &opened, denied)?;
    require(identity(&before) == identity(&fs::symlink_metadata(&path)?))?;
    Ok(before.len())
}

pub(super) fn prepare(binary: &Path, config: &PluginSandboxConfig) -> io::Result<Prepared> {
    let denied = exclusions(config)?;
    let binary = executable(binary, !config.inputs.is_empty())?;
    let base = if cfg!(target_os = "macos") {
        "/private/tmp"
    } else {
        "/tmp"
    };
    let stage = Builder::new()
        .prefix("docket-plugin-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(base)?;
    let stage = Stage::start(stage, config.inputs.len()).map_err(|_| io::ErrorKind::Unsupported)?;
    require(stage.path() == fs::canonicalize(stage.path())?)?;
    allowed_source(stage.path(), &denied)?;
    check_aliases(stage.path(), &fs::metadata(stage.path())?, &denied)?;
    snapshot(
        &binary,
        &stage.path().join("adapter"),
        &denied,
        DEFAULT_MAX_DECOMPRESSED_BYTES,
        0o500,
    )?;
    let mut budget = DEFAULT_MAX_DECOMPRESSED_BYTES;
    for (i, input) in config.inputs.iter().enumerate() {
        require(!has_parent_dir_segment(input))?;
        budget -= snapshot(
            input,
            &stage.path().join(format!("input-{i}")),
            &denied,
            budget,
            0o400,
        )?;
    }
    Ok(Prepared {
        stage,
        denied: denied.paths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_owner_survives_abrupt_exit_between_operations() -> io::Result<()> {
        const CHILD: &str = "TV_TEST_ABANDON_SYNTHETIC_STAGE";
        if env::var_os(CHILD).is_some() {
            let stages = env::current_dir()?.join("stages");
            let dir = tempfile::tempdir_in(&stages)?;
            let stage = Stage::start(dir, 1)?;
            fs::write(stage.path().join("input-0"), "synthetic")?;
            let stage_name = stage
                .path()
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .ok_or(io::ErrorKind::InvalidData)?;
            fs::write("stage-name", stage_name)?;
            // Leave no Rust destructor to clean the snapshot when this test process exits.
            std::mem::forget(stage);
            return Ok(());
        }
        let parent = tempfile::tempdir()?;
        let stages = parent.path().join("stages");
        fs::create_dir(&stages)?;
        // Keep stage dirs in a dedicated subdirectory and preserve LLVM_PROFILE_FILE so
        // coverage-instrumented child binaries never write default*.profraw into the watched dir.
        let mut command = std::process::Command::new(env::current_exe()?);
        command
            .arg("stage_owner_survives_abrupt_exit_between_operations")
            .current_dir(parent.path())
            .env_clear()
            .env(CHILD, "1");
        if let Some(profile) = env::var_os("LLVM_PROFILE_FILE") {
            command.env("LLVM_PROFILE_FILE", profile);
        }
        let status = command.status()?;
        assert!(status.success());
        let stage_name = fs::read_to_string(parent.path().join("stage-name"))?;
        assert_ne!(stage_name, "");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while fs::read_dir(&stages)?.next().is_some() {
            assert!(
                std::time::Instant::now() < deadline,
                "abandoned snapshot survived its owner"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(stages.is_dir());
        assert!(!stages.join(&stage_name).try_exists()?);
        Ok(())
    }

    #[test]
    fn executable_access_follows_the_open_file_across_a_directory_swap() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let original = parent.path().join("original");
        let live = parent.path().join("live");
        let exe = live.join("probe");
        fs::create_dir(&live)?;
        fs::write(&exe, "original")?;
        fs::set_permissions(&exe, Permissions::from_mode(0o600))?;
        let opened = File::open(&exe)?;
        let before = identity(&opened.metadata()?);
        assert!(check_execute(&opened, &exe).is_err());
        fs::rename(&live, &original)?;
        fs::create_dir(&live)?;
        fs::write(&exe, "replacement")?;
        fs::set_permissions(&exe, Permissions::from_mode(0o700))?;
        check_execute(&File::open(&exe)?, &exe)?;
        let result = check_execute(&opened, &exe);
        fs::rename(&live, parent.path().join("replacement"))?;
        fs::rename(&original, &live)?;
        assert_eq!(identity(&fs::metadata(&exe)?), before);
        assert!(result.is_err(), "a different file granted execute access");
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn executable_access_respects_a_deny_acl() -> io::Result<()> {
        let parent = tempfile::tempdir()?;
        let exe = parent.path().join("probe");
        fs::write(&exe, "synthetic")?;
        fs::set_permissions(&exe, Permissions::from_mode(0o700))?;
        let file = File::open(&exe)?;
        check_execute(&file, &exe)?;
        let acl = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone deny execute"])
            .arg(&exe)
            .status()?;
        assert!(acl.success());
        assert!(check_execute(&file, &exe).is_err());
        Ok(())
    }

    #[test]
    fn snapshot_requires_exact_byte_count_even_when_metadata_is_stable() {
        let mut data = Vec::new();
        for expected in [2, 4] {
            assert!(super::copy_exact(&b"abc"[..], &mut data, expected).is_err());
            data.clear();
        }
        assert!(super::copy_exact(&b"abc"[..], &mut data, 3).is_ok());
        assert_eq!(data, b"abc");
    }
}
