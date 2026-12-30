use docket_improve::ProtectedPaths;
use std::fs;
use tempfile::tempdir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn rejects_ambiguous_paths_and_matches_globs_by_component() -> TestResult {
    let policy = ProtectedPaths::new(&["tests/", "**/fixtures/**", "grade-?.sh", "policy/*.toml"])?;
    for path in [
        "", " ", "/root", "../x", "a/../x", "a/./b", "a//b", "x\ny", "a\\b", "C:/file", "a.",
        "a/[b]", "x/**x", "café/*", "Σ.sh",
    ] {
        assert!(ProtectedPaths::new(&[path]).is_err(), "{path:?}");
    }
    for path in [
        "",
        "/tmp/file",
        "../tests",
        "a/../b",
        "tests\\t.rs",
        "src\\ok",
        "tests",
        "TESTS/a",
        "fixtures/t",
        "a/b/fixtures/t",
        "grade-a.sh",
        "policy/a.toml",
        "C:/test",
        "tests./a",
        "foo:bar",
        "a\0b",
    ] {
        assert!(
            policy.check_candidate_paths(&[path.into()]).is_err(),
            "{path:?}"
        );
    }
    policy.check_candidate_paths(&[
        "tests2/test".into(),
        "policy/a/b.toml".into(),
        "grade-aa.sh".into(),
    ])?;
    Ok(())
}

#[test]
fn baseline_detects_file_set_and_content_changes() -> TestResult {
    let dir = tempdir()?;
    let root = dir.path();
    let policy = ProtectedPaths::new(&["*.rs", "nested"])?;
    fs::write(root.join("a.rs"), "before")?;
    fs::create_dir(root.join("nested"))?;
    let base = policy.capture_baseline(root)?;
    fs::write(root.join("readme"), "fine")?;
    policy.verify_baseline(root, &base)?;
    fs::write(root.join("a.rs"), "AFTER!")?;
    assert!(policy.verify_baseline(root, &base).is_err());
    fs::write(root.join("a.rs"), "before")?;
    fs::write(root.join("nested/new"), "new")?;
    assert!(policy.verify_baseline(root, &base).is_err());
    let updated = policy.capture_baseline(root)?;
    fs::create_dir(root.join("nested/empty_sub"))?;
    assert!(policy.verify_baseline(root, &updated).is_err());
    fs::remove_dir(root.join("nested/empty_sub"))?;
    policy.verify_baseline(root, &updated)?;
    fs::remove_file(root.join("a.rs"))?;
    assert!(policy.verify_baseline(root, &updated).is_err());
    fs::File::create(root.join("large.rs"))?.set_len(1 << 30)?;
    assert!(policy.capture_baseline(root).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_symlink_roots_directories_and_files() -> TestResult {
    use std::os::unix::fs::symlink;
    let dir = tempdir()?;
    let outside = tempdir()?;
    let root = dir.path();
    let policy = ProtectedPaths::new(&["tests"])?;
    let base = policy.capture_baseline(root)?;
    symlink(outside.path(), root.join("tests"))?;
    assert!(policy.verify_baseline(root, &base).is_err());
    assert!(policy.capture_baseline(&root.join("tests")).is_err());
    fs::remove_file(root.join("tests"))?;
    fs::write(outside.path().join("file"), "text")?;
    symlink(outside.path().join("file"), root.join("tests"))?;
    assert!(policy.capture_baseline(root).is_err());
    Ok(())
}
