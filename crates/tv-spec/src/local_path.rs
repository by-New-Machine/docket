#[cfg(any(windows, test))]
use std::path::Prefix;
use std::path::{Component, Path, PathBuf};

/// Returns true if `segment` contains any glob metacharacter supported by `globset`.
#[must_use]
pub fn has_glob_meta(segment: &str) -> bool {
    segment.contains(['*', '?', '[', ']', '{', '}'])
}

/// Returns true if `path` starts with an ASCII Windows drive root (`C:/...`).
#[must_use]
pub fn is_windows_drive_abs(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

/// Returns true if `path` is a bare Windows drive root (`C:` or `C:/`).
#[must_use]
pub fn is_windows_drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'/')
}

/// Returns true if `path` contains an NTFS Alternate Data Stream colon outside a drive prefix.
#[must_use]
pub fn has_ntfs_ads(path: &str) -> bool {
    let rest = if let Some(after) = path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix("//?/"))
    {
        let bytes = after.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            &after[2..]
        } else {
            after
        }
    } else {
        let bytes = path.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            &path[2..]
        } else {
            path
        }
    };
    rest.contains(':')
}

/// Returns true if `segment` resembles an NTFS 8.3 short filename (`PREFIX~1` or `PREFIX~1.EXT`),
/// stripping Win32-ignored trailing dots and spaces first.
#[must_use]
pub fn looks_like_short_8_3_name(segment: &str) -> bool {
    let clean = strip_win32_trailing_dots_spaces(segment);
    let stem = clean.split('.').next().unwrap_or(clean);
    if stem.len() > 8 {
        return false;
    }
    let Some((prefix, suffix)) = stem.rsplit_once('~') else {
        return false;
    };
    !prefix.is_empty() && !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// Strips Win32-ignored trailing dots and spaces from a normal path segment.
#[must_use]
pub fn strip_win32_trailing_dots_spaces(segment: &str) -> &str {
    if segment == "." || segment == ".." {
        return segment;
    }
    segment.trim_end_matches(['.', ' '])
}

/// Returns true if `path` is an allowed local-disk absolute path (rejects UNC, `DeviceNS`,
/// non-disk verbatim prefixes, drive-relative `C:foo`, and root-relative `\foo` on Windows).
#[must_use]
pub fn is_allowed_local_disk_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut comps = path.components();
        let Some(Component::Prefix(prefix)) = comps.next() else {
            return false;
        };
        windows_disk_root(prefix.kind(), comps.next())
    }
    #[cfg(not(windows))]
    {
        path.is_absolute() && !path.to_string_lossy().starts_with("//")
    }
}

#[cfg(any(windows, test))]
fn windows_disk_root(prefix: Prefix<'_>, next: Option<Component<'_>>) -> bool {
    matches!(prefix, Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        && matches!(next, Some(Component::RootDir))
}

/// Returns true if `path` contains a `..` segment, including literal `..` or embedded `/`
/// inside a Windows `\\?\` verbatim path where `Path::components` skips normalization.
#[must_use]
pub fn has_parent_dir_segment(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if let Some(after_verbatim) = raw.strip_prefix(r"\\?\")
        && (after_verbatim.contains('/')
            || after_verbatim
                .split('\\')
                .any(|seg| seg == "." || seg == ".."))
    {
        return true;
    }
    path.components().any(|c| {
        matches!(c, Component::ParentDir) || matches!(c, Component::Normal(seg) if seg == "..")
    })
}

#[cfg(any(windows, test))]
fn is_relative_prefix_or_root<'a>(
    is_absolute: bool,
    mut components: impl Iterator<Item = Component<'a>>,
) -> bool {
    !is_absolute && components.any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
}

/// Returns true if a non-absolute path carries a drive prefix (`C:foo`) or root (`\foo`).
#[must_use]
pub fn has_relative_prefix_or_root(path: &Path) -> bool {
    #[cfg(windows)]
    {
        is_relative_prefix_or_root(path.is_absolute(), path.components())
    }
    #[cfg(not(windows))]
    {
        // On Unix, `Path::components` has no `Prefix` and any `RootDir` implies `is_absolute()`.
        let _ = path;
        false
    }
}

/// Appends a forward-slash relative path to `base` component-by-component so Windows `\\?\`
/// verbatim prefixes never receive embedded `/` characters inside a single path component.
#[must_use]
pub fn join_rel_components(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for comp in Path::new(rel).components() {
        out.push(comp);
    }
    out
}

#[cfg(any(windows, test))]
fn is_reserved_dos_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            upper.as_bytes(),
            [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
        )
}

#[cfg(any(windows, test))]
fn short_verbatim_disk(text: &str) -> Option<&str> {
    let rest = text.strip_prefix(r"\\?\")?;
    let bytes = rest.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || bytes[2] != b'\\'
        || rest.len() >= 240
    {
        return None;
    }
    Some(rest)
}

#[cfg(any(windows, test))]
fn win32_normal_component(segment: &str) -> bool {
    !segment.ends_with(['.', ' ']) && !is_reserved_dos_name(segment)
}

/// Converts a Windows `\\?\D:\...` verbatim disk path back to `D:\...` when safe for standard
/// Win32 APIs (< 240 UTF-8 bytes, no reserved DOS device names, no trailing dots/spaces).
#[must_use]
pub fn strip_verbatim_disk(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let Some(rest) = path.to_str().and_then(short_verbatim_disk) else {
            return path;
        };
        let normal_ok = Path::new(rest).components().all(|comp| match comp {
            Component::Normal(seg) => seg.to_str().is_some_and(win32_normal_component),
            Component::Prefix(_) | Component::RootDir => true,
            Component::CurDir | Component::ParentDir => false,
        });
        if normal_ok {
            return PathBuf::from(rest);
        }
        path
    }
    #[cfg(not(windows))]
    {
        path
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Component, Prefix, is_relative_prefix_or_root, short_verbatim_disk, win32_normal_component,
        windows_disk_root,
    };

    #[test]
    fn relative_prefix_or_root_requires_non_absolute_and_root_or_prefix_component() {
        assert!(is_relative_prefix_or_root(
            false,
            [Component::RootDir, Component::Normal("dir".as_ref())].into_iter()
        ));
        assert!(!is_relative_prefix_or_root(
            true,
            [Component::RootDir, Component::Normal("dir".as_ref())].into_iter()
        ));
        assert!(!is_relative_prefix_or_root(
            false,
            [Component::CurDir, Component::Normal("dir".as_ref())].into_iter()
        ));
        assert!(!is_relative_prefix_or_root(
            true,
            [Component::CurDir, Component::Normal("dir".as_ref())].into_iter()
        ));
    }

    #[test]
    fn only_rooted_windows_disks_are_local() {
        let root = Some(Component::RootDir);
        for prefix in [Prefix::Disk(b'C'), Prefix::VerbatimDisk(b'D')] {
            assert!(windows_disk_root(prefix, root));
            assert!(!windows_disk_root(prefix, None));
            assert!(!windows_disk_root(
                prefix,
                Some(Component::Normal("dir".as_ref()))
            ));
        }
        for prefix in [
            Prefix::UNC("host".as_ref(), "share".as_ref()),
            Prefix::VerbatimUNC("host".as_ref(), "share".as_ref()),
            Prefix::DeviceNS("pipe".as_ref()),
            Prefix::Verbatim("volume".as_ref()),
        ] {
            assert!(!windows_disk_root(prefix, root), "{prefix:?}");
        }
    }

    #[test]
    fn verbatim_conversion_requires_a_short_absolute_disk_path() {
        assert_eq!(short_verbatim_disk(r"\\?\C:\"), Some(r"C:\"));
        for path in [
            r"C:\dir",
            r"\\?\",
            r"\\?\C:",
            r"\\?\C:dir",
            r"\\?\C:/dir",
            r"\\?\1:\dir",
            r"\\?\C_\dir",
            r"\\?\UNC\host\share",
        ] {
            assert_eq!(short_verbatim_disk(path), None, "{path}");
        }
        let disk = format!(r"c:\{}", "é".repeat(118));
        let path = format!(r"\\?\{disk}");
        assert_eq!(short_verbatim_disk(&path), Some(disk.as_str()));
        assert_eq!(short_verbatim_disk(&format!("{path}a")), None);
    }

    #[test]
    fn verbatim_conversion_rejects_devices_and_lossy_components() {
        for name in [
            "con.txt", "PrN", "aux.log", "NUL", "com1", "LPT9.tmp", "dir.", "dir ",
        ] {
            assert!(!win32_normal_component(name), "{name}");
        }
        for name in ["console", "archive.nul", "COM0", "LPT10", "log"] {
            assert!(win32_normal_component(name), "{name}");
        }
    }
}
