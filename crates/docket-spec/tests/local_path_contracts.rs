use std::path::Path;

use docket_spec::{
    has_glob_meta, has_ntfs_ads, has_parent_dir_segment, has_relative_prefix_or_root,
    is_allowed_local_disk_path, is_windows_drive_abs, is_windows_drive_root, join_rel_components,
    looks_like_short_8_3_name, strip_verbatim_disk, strip_win32_trailing_dots_spaces,
};

#[test]
fn drive_roots_and_absolute_policy_patterns_are_distinct() {
    for (path, root, absolute) in [
        ("", false, false),
        ("C", false, false),
        ("C:", true, false),
        ("z:/", true, true),
        ("C:/work", false, true),
        ("C:work", false, false),
        (r"C:\", false, false),
        ("1:", false, false),
        ("1:/", false, false),
        ("C/", false, false),
        ("C//", false, false),
        ("/", false, false),
    ] {
        assert_eq!(is_windows_drive_root(path), root, "{path:?}");
        assert_eq!(is_windows_drive_abs(path), absolute, "{path:?}");
    }
}

#[test]
fn only_the_initial_drive_colon_is_exempt_from_stream_detection() {
    for prefix in ["", r"\\?\", "//?/"] {
        for (tail, ads) in [
            ("", false),
            ("C:", false),
            ("c:/archive", false),
            ("C:/archive:stream", true),
            (r"C:\file::$DATA", true),
            ("1:/file", true),
            (":stream", true),
            ("dir/file:stream", true),
        ] {
            let path = format!("{prefix}{tail}");
            assert_eq!(has_ntfs_ads(&path), ads, "{path:?}");
        }
    }
}

#[test]
fn glob_delimiters_are_never_literal_directory_names() {
    for symbol in ['*', '?', '[', ']', '{', '}'] {
        assert!(has_glob_meta(&format!("dir{symbol}")), "{symbol}");
    }
    assert!(!has_glob_meta("archive-1.0"));
}

#[test]
fn win32_trimming_preserves_navigation_segments() {
    for (path, expected) in [
        (".", "."),
        ("..", ".."),
        (" ...", ""),
        ("archive. . ", "archive"),
        (".hidden", ".hidden"),
    ] {
        assert_eq!(strip_win32_trailing_dots_spaces(path), expected, "{path:?}");
    }
}

#[test]
fn short_names_need_a_prefix_and_numeric_suffix_within_eight_bytes() {
    for name in ["A~1", "PROGRA~1.exe", "ABCD~123. "] {
        assert!(looks_like_short_8_3_name(name), "{name}");
    }
    for name in ["~1", "DIR~", "DIR~X", "DIR~1a", "ARCHIVE~1.txt", "a.txt~1"] {
        assert!(!looks_like_short_8_3_name(name), "{name}");
    }
}

#[test]
fn traversal_includes_verbatim_dot_segments_and_embedded_separators() {
    for path in [
        "..",
        "repo/../notes",
        r"\\?\C:\work\.\notes",
        r"\\?\C:\work\..\notes",
        r"\\?\C:\work/notes",
    ] {
        assert!(has_parent_dir_segment(Path::new(path)), "{path}");
    }
    for path in ["repo/..notes", "repo/.git", r"\\?\C:\work\..notes"] {
        assert!(!has_parent_dir_segment(Path::new(path)), "{path}");
    }
}

#[test]
fn local_absolute_roots_exclude_relative_and_network_paths() {
    let root = Path::new(if cfg!(windows) { r"C:\vault" } else { "/vault" });
    assert!(is_allowed_local_disk_path(root));
    assert!(!has_relative_prefix_or_root(root));
    let joined = join_rel_components(root, "cases/one");
    assert_eq!(joined, root.join("cases").join("one"));
    assert_eq!(strip_verbatim_disk(joined.clone()), joined);
    for path in [
        "vault",
        "smb://host/share",
        "//host/share",
        r"\\host\share",
        r"\\.\pipe\vault",
    ] {
        assert!(!is_allowed_local_disk_path(Path::new(path)), "{path}");
    }
    assert!(!has_relative_prefix_or_root(Path::new("cases/one")));
}

#[cfg(windows)]
#[test]
fn windows_requires_a_disk_prefix_and_root_together() {
    for path in [r"C:cases", r"\cases"] {
        assert!(has_relative_prefix_or_root(Path::new(path)), "{path}");
        assert!(!is_allowed_local_disk_path(Path::new(path)), "{path}");
    }
    assert!(!is_allowed_local_disk_path(Path::new(
        r"\\?\UNC\host\share"
    )));
    let root = Path::new(r"\\?\C:\vault");
    assert!(is_allowed_local_disk_path(root));
    let joined = join_rel_components(root, "cases/one");
    assert_eq!(joined.as_os_str(), r"\\?\C:\vault\cases\one");
    assert_eq!(
        strip_verbatim_disk(joined),
        Path::new(r"C:\vault\cases\one")
    );
}

#[cfg(windows)]
#[test]
fn verbatim_conversion_preserves_special_names_and_long_paths() {
    for path in [
        r"\\?\UNC\host\share",
        r"\\?\C:relative",
        r"\\?\C:\vault\AUX.txt",
        r"\\?\C:\vault\file.",
        r"\\?\C:\vault\dir ",
        r"\\?\C:\vault\..\file",
    ] {
        assert_eq!(strip_verbatim_disk(path.into()).as_os_str(), path);
    }
    for len in [239, 240] {
        let disk = format!(r"C:\{}", "a".repeat(len - 3));
        let verbatim = format!(r"\\?\{disk}");
        let expected = if len == 239 { &disk } else { &verbatim };
        assert_eq!(strip_verbatim_disk((&verbatim).into()), Path::new(expected));
    }
}
