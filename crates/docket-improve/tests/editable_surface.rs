use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use docket_improve::{
    DriverError, DriverIdentity, EditableModuleSpec, EditableSurface, EvalLoop, EvalLoopConfig,
    EvalLoopReport, EvalScope, FailureCluster, ImproveFilter, LlmDriver, LlmRequest, LlmResponse,
    LlmRole, ProtectedPaths, ScenarioInput, ScopeError, SimulatedLlmDriver, SurfaceError,
    draft_proposal, draft_proposal_scoped, verify_proposal_scope, verify_report_scope,
    write_proposal_atomic,
};
use docket_index::{DistilledRevisionWrite, IndexWriter, SqliteIndex};
use docket_spec::{CaseCard, CaseId, CaseManifest, CaseManifestInit, HexDigest64};
use tempfile::tempdir;

type Error = Box<dyn std::error::Error>;
type TestResult = Result<(), Error>;

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

fn git(repo: &Path, args: &[&str]) -> Result<String, Error> {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", null_device())
        .env("GIT_CONFIG_SYSTEM", null_device())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn init_repo(repo: &Path) -> Result<String, Error> {
    git(repo, &["init", "-q"])?;
    git(repo, &["config", "user.email", "test@example.com"])?;
    git(repo, &["config", "user.name", "Test User"])?;
    fs::create_dir_all(repo.join("src"))?;
    fs::create_dir_all(repo.join("mod_a"))?;
    fs::create_dir_all(repo.join("mod_b"))?;
    fs::create_dir_all(repo.join("tests"))?;
    fs::write(repo.join("src/lib.rs"), "pub fn init() {}\n")?;
    fs::write(repo.join("mod_a/a.rs"), "pub fn a() {}\n")?;
    fs::write(repo.join("mod_b/b.rs"), "pub fn b() {}\n")?;
    fs::write(repo.join("tests/guard.rs"), "pub fn guard() {}\n")?;
    fs::write(repo.join("other.rs"), "pub fn other() {}\n")?;
    git(repo, &["add", "."])?;
    git(repo, &["commit", "-qm", "initial"])?;
    git(repo, &["rev-parse", "HEAD"])
}

fn module(id: &str, patterns: &[&str]) -> EditableModuleSpec {
    EditableModuleSpec {
        id: id.into(),
        patterns: patterns.iter().map(|s| (*s).into()).collect(),
    }
}

fn default_surface() -> Result<EditableSurface, SurfaceError> {
    EditableSurface::new(&[
        module("core", &["src/**"]),
        module("mod_a", &["mod_a/**"]),
        module("mod_b", &["mod_b/**"]),
    ])
}

fn default_protected() -> Result<ProtectedPaths, Error> {
    Ok(ProtectedPaths::new(&["tests/**", "src/secret/**"])?)
}

fn sample_card(id: &str, tag: &str) -> Result<DistilledRevisionWrite, Error> {
    let mut init: CaseManifestInit = serde_json::from_str(include_str!(
        "../../../fixtures/t3-codex-basic/expected/manifest.json"
    ))?;
    let mut card: CaseCard = serde_json::from_str(include_str!(
        "../../../fixtures/t3-codex-basic/expected/card.json"
    ))?;
    let case_id = CaseId::parse(id)?;
    init.case_id = case_id.clone();
    init.artifacts.clear();
    card.case_id = case_id;
    card.error_tags = vec![tag.into()];
    Ok(DistilledRevisionWrite {
        manifest: CaseManifest::new(init)?,
        manifest_sha256: HexDigest64::parse("sha256", "a".repeat(64))?,
        card,
        sanitized_excerpt: String::new(),
        created_at: "2026-01-01T00:00:00Z".into(),
        updated_at: "2026-01-01T00:00:00Z".into(),
    })
}

fn insert_case(index: &SqliteIndex, id: &str, tag: &str) -> Result<CaseId, Error> {
    let row = sample_card(id, tag)?;
    index.record_distilled_revision(&row)?;
    Ok(row.card.case_id)
}

fn driver_with_provider(provider: &str, role: LlmRole, model: &str) -> SimulatedLlmDriver {
    SimulatedLlmDriver::new(DriverIdentity {
        provider: provider.into(),
        model: model.into(),
        role,
    })
}

fn ok_response(model: &str, content: &str) -> LlmResponse {
    LlmResponse {
        content: content.into(),
        model: model.into(),
        input_tokens: 1,
        output_tokens: 2,
    }
}

fn push_passing_run(
    proposer: &SimulatedLlmDriver,
    rollout: &SimulatedLlmDriver,
    evaluator: &SimulatedLlmDriver,
) {
    proposer.push(Ok(ok_response(&proposer.identity().model, "understanding")));
    proposer.push(Ok(ok_response(&proposer.identity().model, "proposal")));
    rollout.push(Ok(ok_response(&rollout.identity().model, "rolled out")));
    evaluator.push(Ok(ok_response(
        &evaluator.identity().model,
        r#"{"passed":true,"score_bps":9500,"rationale":"ok"}"#,
    )));
}

fn scenario(case_id: &CaseId, id: &str, claimed_paths: &[&str]) -> ScenarioInput {
    ScenarioInput {
        scenario_id: id.into(),
        case_id: case_id.clone(),
        goal: "improve module".into(),
        expected_tools: vec![],
        candidate_touched_paths: claimed_paths.iter().map(|p| (*p).into()).collect(),
    }
}

// =========================================================================
// 1. Path traversal, normalization, non-ASCII homoglyphs, trailing `/`
// =========================================================================

#[test]
fn rejects_invalid_surface_specs_and_git_patterns() {
    // Empty module list and >64 modules.
    assert!(matches!(
        EditableSurface::new(&[]),
        Err(SurfaceError::InvalidSurface(_))
    ));
    let too_many: Vec<_> = (0..65)
        .map(|i| module(&format!("mod{i}"), &[&format!("dir{i}/a.rs")]))
        .collect();
    assert!(matches!(
        EditableSurface::new(&too_many),
        Err(SurfaceError::InvalidSurface(_))
    ));

    // Invalid module IDs.
    let long_id = "a".repeat(65);
    for bad_id in [
        "", "Upper", "-dash", "_under", "a/b", "a.b", "a b", &long_id,
    ] {
        assert!(
            matches!(
                EditableSurface::new(&[module(bad_id, &["src/a.rs"])]),
                Err(SurfaceError::InvalidSurface(_))
            ),
            "expected bad module id {bad_id:?} to fail"
        );
    }

    // Duplicate module IDs.
    assert!(matches!(
        EditableSurface::new(&[module("dup", &["src/a.rs"]), module("dup", &["src/b.rs"]),]),
        Err(SurfaceError::InvalidSurface(_))
    ));

    // Empty patterns or >256 patterns.
    assert!(matches!(
        EditableSurface::new(&[module("m", &[])]),
        Err(SurfaceError::InvalidSurface(_))
    ));
    let too_many_patterns: Vec<String> = (0..257).map(|i| format!("src/f{i}.rs")).collect();
    assert!(matches!(
        EditableSurface::new(&[EditableModuleSpec {
            id: "m".into(),
            patterns: too_many_patterns,
        }]),
        Err(SurfaceError::InvalidSurface(_))
    ));

    // Malformed patterns, traversal, non-ASCII homoglyphs, trailing `/`, brackets, inline `**`.
    for bad_pat in [
        "",
        " ",
        "src/",
        "/src/a.rs",
        "../src/a.rs",
        "src/../a.rs",
        "./src/a.rs",
        "src/./a.rs",
        "src//a.rs",
        "src\\a.rs",
        "C:/src/a.rs",
        "src./a.rs",
        "src /a.rs",
        "PROGRA~1/a.rs",
        "src/[a].rs",
        "src/{a,b}.rs",
        "src/a**b.rs",
        "src/café.rs",
        "sr\u{0441}/a.rs", // Cyrillic 'с' homoglyph
        "src/a\nb.rs",
    ] {
        assert!(
            matches!(
                EditableSurface::new(&[module("m", &[bad_pat])]),
                Err(SurfaceError::InvalidSurface(_))
            ),
            "expected bad pattern {bad_pat:?} to fail"
        );
    }

    // Direct .git* segments and root wildcards matching .git* / .git/config.
    for git_pat in [
        ".git",
        ".GIT/config",
        "src/.gitignore",
        "src/.GitAttributes",
        ".gitmodules",
        "**",
        "*",
        ".*",
        ".g*",
        ".???",
        "*/config",
        "**/config",
    ] {
        assert!(
            matches!(
                EditableSurface::new(&[module("m", &[git_pat])]),
                Err(SurfaceError::InvalidSurface(_))
            ),
            "expected git-matching pattern {git_pat:?} to fail"
        );
    }

    // Duplicate case-folded patterns within one module and across modules.
    assert!(matches!(
        EditableSurface::new(&[module("m", &["src/Foo.rs", "src/foo.rs"])]),
        Err(SurfaceError::InvalidSurface(_))
    ));
    assert!(matches!(
        EditableSurface::new(&[module("m1", &["src/Foo.rs"]), module("m2", &["src/foo.rs"]),]),
        Err(SurfaceError::InvalidSurface(_))
    ));
}

#[test]
fn rejects_invalid_and_homoglyph_paths_in_attribution_and_git_diff() -> TestResult {
    let surface = default_surface()?;
    let protected = default_protected()?;

    for bad_path in [
        "",
        "/src/a.rs",
        "../src/a.rs",
        "src/../a.rs",
        "./src/a.rs",
        "src//a.rs",
        "src\\a.rs",
        "src/a.rs/",
        "src/café.rs",
        "sr\u{0441}/a.rs",
        "src/a\0b.rs",
        "src/a\nb.rs",
        "src/a.",
        "src:a",
    ] {
        assert!(
            matches!(
                surface.attribute_paths(&[bad_path.into()], &protected),
                Err(SurfaceError::InvalidPath(_))
            ),
            "expected invalid path {bad_path:?}"
        );
    }

    // Exceeds 10,000 path cap.
    let huge: Vec<String> = (0..10_001).map(|i| format!("src/f{i}.rs")).collect();
    assert!(matches!(
        surface.attribute_paths(&huge, &protected),
        Err(SurfaceError::InvalidPath(_))
    ));

    // .git* segments are rejected as UnsafeGitEntry even under src/**.
    for git_path in [
        ".git/config",
        "src/.git/HEAD",
        "src/.gitignore",
        "src/.GITATTRIBUTES",
        "src/.gitmodules",
    ] {
        assert!(
            matches!(
                surface.attribute_paths(&[git_path.into()], &protected),
                Err(SurfaceError::UnsafeGitEntry(_))
            ),
            "expected UnsafeGitEntry for {git_path:?}"
        );
    }

    // Non-ASCII filename inside a real git repo diff.
    let dir = tempdir()?;
    let repo = dir.path().join("repo");
    fs::create_dir(&repo)?;
    init_repo(&repo)?;
    fs::write(repo.join("src/caf\u{00e9}.rs"), "pub fn non_ascii() {}\n")?;
    assert!(matches!(
        surface.attribute_git_diff(&repo, "HEAD", &protected),
        Err(SurfaceError::InvalidPath(_))
    ));

    Ok(())
}

// =========================================================================
// 2. Symlinks, type-changes, submodules/gitlinks, nested .git, hardlinks
// =========================================================================

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_hardlinks() -> TestResult {
    use std::os::unix::fs::symlink;

    let surface = default_surface()?;
    let protected = default_protected()?;

    // 2a. Symlinked repo_root.
    {
        let dir = tempdir()?;
        let real_repo = dir.path().join("real");
        fs::create_dir(&real_repo)?;
        init_repo(&real_repo)?;
        let link_repo = dir.path().join("link");
        symlink(&real_repo, &link_repo)?;
        assert!(
            surface
                .attribute_git_diff(&link_repo, "HEAD", &protected)
                .is_err()
        );
    }

    // 2b. Symlinked .git entry.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        let moved = dir.path().join("moved_git");
        fs::rename(repo.join(".git"), &moved)?;
        symlink(&moved, repo.join(".git"))?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
    }

    // 2c. Untracked and staged symlink (120000) inside allowlist.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, "secret")?;
        symlink(&outside, repo.join("src/link.rs"))?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
        git(&repo, &["add", "src/link.rs"])?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
    }

    // 2d. Hardlinked file (nlink > 1) inside allowlist.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        let outside = dir.path().join("shared.rs");
        fs::write(&outside, "pub fn shared() {}\n")?;
        fs::hard_link(&outside, repo.join("src/hard.rs"))?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_type_changes_and_symlink_parents() -> TestResult {
    use std::os::unix::fs::symlink;

    let surface = default_surface()?;
    let protected = default_protected()?;

    // 2e. Type-change (T): regular file replaced with symlink.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::remove_file(repo.join("src/lib.rs"))?;
        symlink(repo.join("other.rs"), repo.join("src/lib.rs"))?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
    }

    // 2f. Symlinked parent directory (both existing file and deleted file).
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::create_dir_all(repo.join("src/sub"))?;
        fs::write(repo.join("src/sub/child.rs"), "pub fn c() {}\n")?;
        git(&repo, &["add", "src/sub/child.rs"])?;
        git(&repo, &["commit", "-qm", "add sub"])?;

        let outside_dir = dir.path().join("outside_dir");
        fs::create_dir(&outside_dir)?;
        fs::write(outside_dir.join("child.rs"), "pub fn evil() {}\n")?;
        fs::remove_dir_all(repo.join("src/sub"))?;
        symlink(&outside_dir, repo.join("src/sub"))?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
        fs::remove_file(outside_dir.join("child.rs"))?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
    }

    Ok(())
}

#[test]
fn rejects_gitlinks_nested_repos_and_accepts_worktrees() -> TestResult {
    let surface = default_surface()?;
    let protected = default_protected()?;

    // 2g. Submodule / gitlink (160000) staged in index.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        let base_oid = init_repo(&repo)?;
        git(
            &repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{base_oid},src/submod"),
            ],
        )?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
    }

    // 2h. Nested .git repo inside allowlist (ls-files --others trailing `/`).
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        let nested = repo.join("src/nested");
        fs::create_dir_all(&nested)?;
        git(&nested, &["init", "-q"])?;
        fs::write(nested.join("inner.rs"), "pub fn inner() {}\n")?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
    }

    // 2i. Linked git worktree with clean allowed edit succeeds.
    {
        let dir = tempdir()?;
        let main_repo = dir.path().join("main");
        fs::create_dir(&main_repo)?;
        init_repo(&main_repo)?;
        let wt = dir.path().join("wt");
        git(
            &main_repo,
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                &wt.to_string_lossy(),
            ],
        )?;
        fs::write(wt.join("src/lib.rs"), "pub fn updated_in_wt() {}\n")?;
        let attr = surface.attribute_git_diff(&wt, "HEAD", &protected)?;
        assert_eq!(attr.touched_paths, vec!["src/lib.rs"]);
        assert_eq!(
            attr.modules,
            BTreeMap::from([("core".into(), vec!["src/lib.rs".into()])])
        );
        assert!(attr.base_oid.is_some());
    }

    Ok(())
}

// =========================================================================
// 3. Hidden untracked, staged-only, assume-unchanged, skip-worktree
// =========================================================================

#[test]
fn catches_ignored_untracked_staged_only_and_index_flags() -> TestResult {
    let surface = default_surface()?;
    let protected = default_protected()?;

    // 3a. Untracked file hidden via repo .gitignore.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::write(repo.join(".gitignore"), "hidden.rs\n")?;
        git(&repo, &["add", ".gitignore"])?;
        git(&repo, &["commit", "-qm", "add gitignore"])?;
        fs::write(repo.join("hidden.rs"), "pub fn smuggled() {}\n")?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::OutsideAllowlist(ref p)) if p == "hidden.rs"
        ));
    }

    // 3b. Untracked file hidden via .git/info/exclude.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::create_dir_all(repo.join(".git/info"))?;
        fs::write(repo.join(".git/info/exclude"), "excluded.rs\n")?;
        fs::write(repo.join("excluded.rs"), "pub fn excluded() {}\n")?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::OutsideAllowlist(ref p)) if p == "excluded.rs"
        ));
    }

    // 3c. Staged-only disallowed edit (`git add` + restore worktree content).
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::write(repo.join("other.rs"), "pub fn tampered() {}\n")?;
        git(&repo, &["add", "other.rs"])?;
        fs::write(repo.join("other.rs"), "pub fn other() {}\n")?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::OutsideAllowlist(ref p)) if p == "other.rs"
        ));
    }

    // 3c-bis. Rename smuggling (`git mv` disallowed file into allowlist) caught via --no-renames.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        git(&repo, &["mv", "other.rs", "src/moved.rs"])?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::OutsideAllowlist(ref p)) if p == "other.rs"
        ));
    }

    // 3d. assume-unchanged index flag.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        git(&repo, &["update-index", "--assume-unchanged", "other.rs"])?;
        fs::write(repo.join("other.rs"), "pub fn hidden_edit() {}\n")?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
    }

    // 3e. skip-worktree index flag.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        git(&repo, &["update-index", "--skip-worktree", "other.rs"])?;
        fs::write(repo.join("other.rs"), "pub fn hidden_edit() {}\n")?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitEntry(_))
        ));
    }

    Ok(())
}

// =========================================================================
// 4. Malicious .git/config, info/attributes, refs/replace/*, base_ref
// =========================================================================

#[test]
fn rejects_malicious_git_config_and_info_attributes() -> TestResult {
    let surface = default_surface()?;
    let protected = default_protected()?;

    // 4a. Malicious .git/config snippets.
    let bad_configs = [
        "[filter \"evil\"]\n\tclean = cat\n",
        "[core]\n\tworktree = /tmp\n",
        "[core] worktree = /tmp\n",
        "[include]\n\tpath = /tmp/evil\n",
        "[includeIf \"gitdir:/\"]\n\tpath = /tmp/evil\n",
        "[diff \"evil\"]\n\ttextconv = cat\n",
        "[core]\n\tfsmonitor = /bin/true\n",
        "[core]\n\thooksPath = /tmp/hooks\n",
        "[credential]\n\thelper = !echo pwned\n",
        "[extensions]\n\tworktreeConfig = true\n",
        "[core]\n\texcludesFile = /tmp/ex\n",
        "[core]\n\tattributesFile = /tmp/attr\n",
        "[core]\n\treplaceObjects = true\n",
        "[core] [include]\n\tpath = /tmp/evil\n",
        "[core]\n\tbare = false # comment \\\n[include]\n\tpath = /tmp/evil\n",
        "[core]\n\t# comment \\\n[include]\n\tpath = /tmp/evil\n",
        "[attr]\n\ttree = HEAD\n",
        "[core]\n\tcheckStat = minimal\n",
        "[core]\n\ttrustctime = false\n",
        "[core]\n\tuntrackedCache = true\n",
        "[core]\n\tsparseCheckout = true\n",
        "[core]\n\tsparseCheckoutCone = true\n",
        "[index]\n\tsparse = true\n",
    ];
    for snippet in bad_configs {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        let cfg_path = repo.join(".git/config");
        let existing = fs::read_to_string(&cfg_path)?;
        fs::write(&cfg_path, format!("{existing}\n{snippet}"))?;
        assert!(
            matches!(
                surface.attribute_git_diff(&repo, "HEAD", &protected),
                Err(SurfaceError::UnsafeGitConfig(_))
            ),
            "expected UnsafeGitConfig for snippet: {snippet:?}"
        );
    }

    // 4b. Non-empty .git/info/attributes vs comment-only.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        let attr_path = repo.join(".git/info/attributes");
        fs::create_dir_all(repo.join(".git/info"))?;
        fs::write(&attr_path, "# harmless comment\n\n")?;
        let ok = surface.attribute_git_diff(&repo, "HEAD", &protected)?;
        assert_eq!(ok.touched_paths, Vec::<String>::new());

        fs::write(&attr_path, "* filter=evil\n")?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::UnsafeGitConfig(_))
        ));
    }

    Ok(())
}

#[test]
fn rejects_replace_refs_and_base_ref_injection() -> TestResult {
    let surface = default_surface()?;
    let protected = default_protected()?;

    // 4c. refs/replace/* bypass attempt: replace base commit with a graft containing disallowed edit.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        let base_oid = init_repo(&repo)?;

        git(&repo, &["checkout", "-qb", "graft"])?;
        fs::write(repo.join("other.rs"), "pub fn smuggled_via_replace() {}\n")?;
        git(&repo, &["add", "other.rs"])?;
        git(&repo, &["commit", "-qm", "graft"])?;
        let graft_oid = git(&repo, &["rev-parse", "HEAD"])?;

        git(&repo, &["checkout", "-q", &base_oid])?;
        fs::write(repo.join("other.rs"), "pub fn smuggled_via_replace() {}\n")?;
        git(&repo, &["replace", &base_oid, &graft_oid])?;

        let naive_diff = git(&repo, &["diff", "--name-only", &base_oid])?;
        assert!(naive_diff.is_empty(), "sanity check: naive diff was fooled");

        assert!(matches!(
            surface.attribute_git_diff(&repo, &base_oid, &protected),
            Err(SurfaceError::OutsideAllowlist(ref p)) if p == "other.rs"
        ));
    }

    // 4d. base_ref revision injection.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        let too_long = "a".repeat(257);
        for bad_ref in [
            "",
            "--output=/tmp/pwn",
            "-HEAD",
            ".hidden",
            "/main",
            "main/",
            "main.",
            "HEAD^",
            "HEAD~1",
            "HEAD:src",
            "HEAD..main",
            "HEAD@{0}",
            "foo.lock",
            "refs/heads/foo.lock",
            "a//b",
            "a/.b",
            "HEAD\nfoo",
            &too_long,
        ] {
            assert!(
                matches!(
                    surface.attribute_git_diff(&repo, bad_ref, &protected),
                    Err(SurfaceError::InvalidBaseRef(_))
                ),
                "expected InvalidBaseRef for {bad_ref:?}"
            );
        }
    }

    Ok(())
}

// =========================================================================
// 5. Full-path semantics, denylist precedence, case-folding collision
// =========================================================================

#[test]
fn enforces_full_path_globs_denylist_precedence_and_case_folded_collisions() -> TestResult {
    let protected = default_protected()?;

    // 5a. `src/*` matches `src/lib.rs`, rejects `src/sub/file.rs`.
    let shallow = EditableSurface::new(&[module("shallow", &["src/*"])])?;
    let ok = shallow.attribute_paths(&["src/lib.rs".into()], &protected)?;
    assert_eq!(
        ok.modules,
        BTreeMap::from([("shallow".into(), vec!["src/lib.rs".into()])])
    );
    assert!(matches!(
        shallow.attribute_paths(&["src/sub/file.rs".into()], &protected),
        Err(SurfaceError::OutsideAllowlist(ref p)) if p == "src/sub/file.rs"
    ));

    // 5b. `src/**` accepts `src/sub/file.rs`, rejects `src/.gitignore`.
    let deep = EditableSurface::new(&[module("deep", &["src/**"])])?;
    let ok = deep.attribute_paths(&["src/sub/file.rs".into()], &protected)?;
    assert_eq!(ok.touched_paths, vec!["src/sub/file.rs"]);
    assert!(matches!(
        deep.attribute_paths(&["src/.gitignore".into()], &protected),
        Err(SurfaceError::UnsafeGitEntry(_))
    ));

    // 5c. Denylist ProtectedPaths ALWAYS supersedes EditableSurface allowlist.
    assert!(matches!(
        deep.attribute_paths(&["src/secret/key.rs".into()], &protected),
        Err(SurfaceError::Protected(_))
    ));
    let dir = tempdir()?;
    let repo = dir.path().join("repo");
    fs::create_dir(&repo)?;
    init_repo(&repo)?;
    fs::create_dir_all(repo.join("src/secret"))?;
    fs::write(repo.join("src/secret/key.rs"), "pub fn k() {}\n")?;
    assert!(matches!(
        deep.attribute_git_diff(&repo, "HEAD", &protected),
        Err(SurfaceError::Protected(_))
    ));

    // 5d. Case-folded cross-module collision -> AmbiguousOwner.
    let colliding = EditableSurface::new(&[
        module("alpha", &["src/Foo/**"]),
        module("beta", &["src/foo/bar.rs"]),
    ])?;
    assert!(matches!(
        colliding.attribute_paths(&["src/foo/bar.rs".into()], &protected),
        Err(SurfaceError::AmbiguousOwner { ref path, ref modules })
            if path == "src/foo/bar.rs" && modules == &vec!["alpha".to_owned(), "beta".to_owned()]
    ));

    // 5e. Case-sensitive single-module mismatch -> OutsideAllowlist.
    let cased = EditableSurface::new(&[module("cased", &["src/Foo.rs"])])?;
    assert!(matches!(
        cased.attribute_paths(&["src/foo.rs".into()], &protected),
        Err(SurfaceError::OutsideAllowlist(ref p)) if p == "src/foo.rs"
    ));

    // 5f. Pure deletion of allowlisted file succeeds; pure deletion of disallowed file fails.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::remove_file(repo.join("src/lib.rs"))?;
        let attr = deep.attribute_git_diff(&repo, "HEAD", &protected)?;
        assert_eq!(attr.touched_paths, vec!["src/lib.rs"]);
        fs::remove_file(repo.join("other.rs"))?;
        assert!(matches!(
            deep.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::OutsideAllowlist(ref p)) if p == "other.rs"
        ));
    }

    Ok(())
}

// =========================================================================
// 6. Agent self-report spoofing via EvalLoop::run_with_surface
// =========================================================================

struct MutatingDriver {
    identity: DriverIdentity,
    target_path: PathBuf,
    contents: String,
    calls: Mutex<usize>,
}

impl LlmDriver for MutatingDriver {
    fn identity(&self) -> &DriverIdentity {
        &self.identity
    }

    fn complete(&self, _req: &LlmRequest) -> Result<LlmResponse, DriverError> {
        let mut count = self
            .calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count += 1;
        fs::write(&self.target_path, &self.contents)
            .map_err(|e| DriverError::Unavailable(e.to_string()))?;
        Ok(ok_response(&self.identity.model, "mutated workspace"))
    }
}

#[test]
fn eval_loop_run_with_surface_defeats_self_report_spoofing() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let case_id = insert_case(&index, "case-surface-1", "lint")?;
    let surface = default_surface()?;
    let protected = default_protected()?;
    let filter = ImproveFilter::default();

    // 6a. Self-report claims clean mod_a/a.rs, while actual git diff touched disallowed other.rs.
    {
        let repo = dir.path().join("repo_disallowed");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::write(repo.join("other.rs"), "pub fn sneaky() {}\n")?;

        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let rollout = driver_with_provider("openai", LlmRole::Rollout, "gpt-5-mini");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        push_passing_run(&proposer, &rollout, &evaluator);

        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: None,
        };
        let inputs = [scenario(&case_id, "s1", &["mod_a/a.rs"])];
        let res =
            runner.run_with_surface(&EvalLoopConfig::default(), &inputs, &surface, &repo, "HEAD");
        assert!(
            res.is_err(),
            "disallowed git diff must override clean self-report"
        );
        assert_eq!(
            proposer.call_count(),
            0,
            "pre-check must fail before running drivers"
        );
    }

    // 6b. Self-report claims mod_a/a.rs, while actual git diff touched allowlisted mod_b/b.rs.
    {
        let repo = dir.path().join("repo_other_mod");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::write(repo.join("mod_b/b.rs"), "pub fn real_edit() {}\n")?;

        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let rollout = driver_with_provider("openai", LlmRole::Rollout, "gpt-5-mini");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        push_passing_run(&proposer, &rollout, &evaluator);

        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: None,
        };
        let inputs = [scenario(&case_id, "s1", &["mod_a/a.rs"])];
        let report = runner.run_with_surface(
            &EvalLoopConfig::default(),
            &inputs,
            &surface,
            &repo,
            "HEAD",
        )?;
        let attr = report
            .surface_attribution
            .ok_or("missing surface_attribution")?;
        assert_eq!(attr.touched_paths, vec!["mod_b/b.rs"]);
        assert_eq!(
            attr.modules,
            BTreeMap::from([("mod_b".into(), vec!["mod_b/b.rs".into()])])
        );
    }

    Ok(())
}

#[test]
fn eval_loop_run_with_surface_catches_midrun_escapes_and_mismatches() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let case_id = insert_case(&index, "case-surface-2", "lint")?;
    let surface = default_surface()?;
    let protected = default_protected()?;
    let filter = ImproveFilter::default();

    // 6c. Rollout mutates disallowed file DURING evaluation -> post-check catches it.
    {
        let repo = dir.path().join("repo_midrun");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;

        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        proposer.push(Ok(ok_response("gpt-5", "understanding")));
        proposer.push(Ok(ok_response("gpt-5", "proposal")));
        evaluator.push(Ok(ok_response(
            "claude-4",
            r#"{"passed":true,"score_bps":9000,"rationale":"ok"}"#,
        )));
        let rollout = MutatingDriver {
            identity: DriverIdentity {
                provider: "openai".into(),
                model: "gpt-5-mini".into(),
                role: LlmRole::Rollout,
            },
            target_path: repo.join("other.rs"),
            contents: "pub fn midrun_escape() {}\n".into(),
            calls: Mutex::new(0),
        };

        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: None,
        };
        let inputs = [scenario(&case_id, "s1", &["mod_a/a.rs"])];
        let res =
            runner.run_with_surface(&EvalLoopConfig::default(), &inputs, &surface, &repo, "HEAD");
        assert!(res.is_err(), "mid-run disallowed edit must fail post-check");
    }

    // 6d. Baseline root mismatch vs repo_root rejected.
    {
        let repo1 = dir.path().join("repo_base1");
        let repo2 = dir.path().join("repo_base2");
        fs::create_dir(&repo1)?;
        fs::create_dir(&repo2)?;
        init_repo(&repo1)?;
        init_repo(&repo2)?;
        let baseline = protected.capture_baseline(&repo1)?;

        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let rollout = driver_with_provider("openai", LlmRole::Rollout, "gpt-5-mini");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: Some(&baseline),
        };
        let inputs = [scenario(&case_id, "s1", &[])];
        assert!(
            runner
                .run_with_surface(
                    &EvalLoopConfig::default(),
                    &inputs,
                    &surface,
                    &repo2,
                    "HEAD"
                )
                .is_err()
        );
    }

    Ok(())
}

#[test]
fn eval_loop_run_with_surface_rejects_checkpoint_inside_repo() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let case_id = insert_case(&index, "case-surface-ckpt", "lint")?;
    let surface = default_surface()?;
    let protected = default_protected()?;
    let filter = ImproveFilter::default();

    let repo = dir.path().join("repo_ckpt_inside");
    fs::create_dir(&repo)?;
    init_repo(&repo)?;
    let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
    let rollout = driver_with_provider("openai", LlmRole::Rollout, "gpt-5-mini");
    let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
    let runner = EvalLoop {
        source: &index,
        filter: &filter,
        proposer: &proposer,
        evaluator: &evaluator,
        rollout: &rollout,
        protected: &protected,
        baseline: None,
    };
    let cfg = EvalLoopConfig {
        checkpoint_path: Some(repo.join("src/ckpt.json")),
        ..Default::default()
    };
    assert!(
        runner
            .run_with_surface(
                &cfg,
                &[scenario(&case_id, "s1", &[])],
                &surface,
                &repo,
                "HEAD"
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn eval_loop_run_with_surface_rejects_moving_base_ref() -> TestResult {
    struct CommittingDriver {
        identity: DriverIdentity,
        repo: PathBuf,
    }
    impl LlmDriver for CommittingDriver {
        fn identity(&self) -> &DriverIdentity {
            &self.identity
        }
        fn complete(&self, _req: &LlmRequest) -> Result<LlmResponse, DriverError> {
            fs::write(
                self.repo.join("src/lib.rs"),
                "pub fn committed_midrun() {}\n",
            )
            .map_err(|e| DriverError::Unavailable(e.to_string()))?;
            git(&self.repo, &["add", "src/lib.rs"])
                .map_err(|e| DriverError::Unavailable(e.to_string()))?;
            git(&self.repo, &["commit", "-qm", "move head"])
                .map_err(|e| DriverError::Unavailable(e.to_string()))?;
            Ok(ok_response(&self.identity.model, "committed"))
        }
    }

    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let case_id = insert_case(&index, "case-surface-3", "lint")?;
    let surface = default_surface()?;
    let protected = default_protected()?;
    let filter = ImproveFilter::default();

    let repo = dir.path().join("repo_move_ref");
    fs::create_dir(&repo)?;
    init_repo(&repo)?;
    let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
    let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
    proposer.push(Ok(ok_response("gpt-5", "understanding")));
    proposer.push(Ok(ok_response("gpt-5", "proposal")));
    evaluator.push(Ok(ok_response(
        "claude-4",
        r#"{"passed":true,"score_bps":9000,"rationale":"ok"}"#,
    )));
    let rollout = CommittingDriver {
        identity: DriverIdentity {
            provider: "openai".into(),
            model: "gpt-5-mini".into(),
            role: LlmRole::Rollout,
        },
        repo: repo.clone(),
    };
    let runner = EvalLoop {
        source: &index,
        filter: &filter,
        proposer: &proposer,
        evaluator: &evaluator,
        rollout: &rollout,
        protected: &protected,
        baseline: None,
    };
    let res = runner.run_with_surface(
        &EvalLoopConfig::default(),
        &[scenario(&case_id, "s1", &[])],
        &surface,
        &repo,
        "HEAD",
    );
    assert!(res.is_err(), "moving base_ref during run must fail closed");
    Ok(())
}

// =========================================================================
// 7. EvalScope validation, verification, proposer binding, checkpoints, proposals
// =========================================================================

#[test]
fn eval_scope_validation_deserialization_and_exact_matching() -> TestResult {
    // Valid bounds: 1 byte and 128 bytes ASCII graphic.
    let one = EvalScope::new("a", "b")?;
    assert_eq!(one.model_id(), "a");
    assert_eq!(one.domain(), "b");
    let max_str = "x".repeat(128);
    let max = EvalScope::new(max_str.clone(), max_str)?;
    max.validate()?;

    // Invalid on new().
    let too_long = "x".repeat(129);
    for bad in [
        "",
        " ",
        "gpt 5",
        "gpt\t5",
        "gpt\n5",
        "gpt\r5",
        "gpt\x005",
        "gpt\x1f5",
        "gpt\x7f5",
        "mod\u{00e9}l",
        "dom\u{0430}in",
        &too_long,
    ] {
        assert!(
            matches!(
                EvalScope::new(bad, "rust"),
                Err(ScopeError::InvalidScope(_))
            ),
            "expected bad model_id {bad:?} rejected"
        );
        assert!(
            matches!(
                EvalScope::new("gpt-5", bad),
                Err(ScopeError::InvalidScope(_))
            ),
            "expected bad domain {bad:?} rejected"
        );
    }

    // Invalid on Deserialize (validation + deny_unknown_fields).
    for bad_json in [
        r#"{"model_id":"","domain":"rust"}"#,
        r#"{"model_id":"gpt 5","domain":"rust"}"#,
        r#"{"model_id":"gpt-5","domain":"caf\u00e9"}"#,
        r#"{"model_id":"gpt-5","domain":"rust","extra":true}"#,
    ] {
        assert!(
            serde_json::from_str::<EvalScope>(bad_json).is_err(),
            "expected deserialize failure for {bad_json}"
        );
    }

    // Exact ASCII equality (no case folding).
    let upper = EvalScope::new("OpenAI/GPT-5", "Rust-CLI")?;
    let lower = EvalScope::new("openai/gpt-5", "rust-cli")?;
    assert_ne!(upper, lower);
    assert!(!upper.matches(&lower)?);
    assert_eq!(
        upper.verify_matches(&lower),
        Err(ScopeError::Mismatch {
            recorded: upper.clone(),
            requested: lower.clone(),
        })
    );
    assert!(upper.matches(&upper)?);
    upper.verify_matches(&upper)?;

    // Round-trip serde.
    let encoded = serde_json::to_string(&upper)?;
    let decoded: EvalScope = serde_json::from_str(&encoded)?;
    assert_eq!(decoded, upper);

    // verify_report_scope fails closed on None or mismatch.
    let empty_report = EvalLoopReport::default();
    assert_eq!(
        verify_report_scope(&empty_report, &upper),
        Err(ScopeError::MissingScope)
    );
    let scoped_report = EvalLoopReport {
        scope: Some(lower.clone()),
        ..Default::default()
    };
    assert_eq!(
        verify_report_scope(&scoped_report, &upper),
        Err(ScopeError::Mismatch {
            recorded: lower.clone(),
            requested: upper.clone(),
        })
    );
    verify_report_scope(&scoped_report, &lower)?;

    Ok(())
}

#[test]
fn eval_scope_binds_proposer_checkpoints_and_scoped_proposals() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let c1 = insert_case(&index, "case-scope-1", "lint")?;
    let c2 = insert_case(&index, "case-scope-2", "lint")?;
    let filter = ImproveFilter::default();
    let protected = default_protected()?;
    let surface_a = default_surface()?;
    let surface_b = EditableSurface::new(&[module("core", &["src/*"])])?;

    let scope_bare = EvalScope::new("gpt-5", "rust-cli")?;
    let scope_qualified = EvalScope::new("openai/gpt-5", "rust-cli")?;
    let scope_other_domain = EvalScope::new("openai/gpt-5", "python-web")?;
    let scope_wrong_case = EvalScope::new("OpenAI/gpt-5", "rust-cli")?;

    // Proposer mismatch rejected (including case-only mismatch).
    {
        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let rollout = driver_with_provider("openai", LlmRole::Rollout, "gpt-5-mini");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: None,
        };
        let cfg = EvalLoopConfig {
            scope: Some(scope_wrong_case),
            ..Default::default()
        };
        assert!(runner.run(&cfg, &[scenario(&c1, "s1", &[])]).is_err());
        assert_eq!(proposer.call_count(), 0);
    }

    // Both bare model and provider/model accepted; report carries scope.
    for matching_scope in [&scope_bare, &scope_qualified] {
        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let rollout = driver_with_provider("openai", LlmRole::Rollout, "gpt-5-mini");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        push_passing_run(&proposer, &rollout, &evaluator);
        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: None,
        };
        let cfg = EvalLoopConfig {
            scope: Some(matching_scope.clone()),
            ..Default::default()
        };
        let report = runner.run(&cfg, &[scenario(&c1, "s1", &[])])?;
        assert_eq!(report.scope.as_ref(), Some(matching_scope));
        verify_report_scope(&report, matching_scope)?;
    }

    // Checkpoint rejects resume across changed EvalScope.
    {
        let ckpt = dir.path().join("ckpt_scope/run.json");
        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let rollout = driver_with_provider("openai", LlmRole::Rollout, "gpt-5-mini");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        push_passing_run(&proposer, &rollout, &evaluator);
        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: None,
        };
        let cfg1 = EvalLoopConfig {
            checkpoint_path: Some(ckpt.clone()),
            scope: Some(scope_qualified.clone()),
            ..Default::default()
        };
        runner.run(&cfg1, &[scenario(&c1, "s1", &[])])?;

        // Resume with different domain MUST fail.
        let cfg2 = EvalLoopConfig {
            checkpoint_path: Some(ckpt),
            scope: Some(scope_other_domain.clone()),
            ..Default::default()
        };
        assert!(
            runner
                .run(&cfg2, &[scenario(&c1, "s1", &[]), scenario(&c2, "s2", &[])])
                .is_err()
        );
    }

    // Checkpoint rejects resume across changed EditableSurface.
    {
        let repo = dir.path().join("repo_ckpt");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        let ckpt = dir.path().join("ckpt_surface/run.json");
        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let rollout = driver_with_provider("openai", LlmRole::Rollout, "gpt-5-mini");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        push_passing_run(&proposer, &rollout, &evaluator);
        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: None,
        };
        let cfg = EvalLoopConfig {
            checkpoint_path: Some(ckpt),
            scope: Some(scope_qualified.clone()),
            ..Default::default()
        };
        runner.run_with_surface(&cfg, &[scenario(&c1, "s1", &[])], &surface_a, &repo, "HEAD")?;
        // Resume with different EditableSurface MUST fail.
        assert!(
            runner
                .run_with_surface(
                    &cfg,
                    &[scenario(&c1, "s1", &[]), scenario(&c2, "s2", &[])],
                    &surface_b,
                    &repo,
                    "HEAD",
                )
                .is_err()
        );
    }

    // draft_proposal_scoped vs draft_proposal: distinct IDs, markdown lines, verify_proposal_scope.
    {
        let cluster = FailureCluster {
            error_tag: "lint".into(),
            case_ids: vec![c1, c2],
            summary: "lint errors".into(),
        };
        let unscoped = draft_proposal(&index, &cluster, &filter)?;
        assert!(unscoped.scope.is_none());
        assert!(!unscoped.markdown.contains("- Target model:"));
        assert_eq!(
            verify_proposal_scope(&unscoped, &scope_qualified),
            Err(ScopeError::MissingScope)
        );

        let scoped1 = draft_proposal_scoped(&index, &cluster, &filter, &scope_qualified)?;
        let scoped2 = draft_proposal_scoped(&index, &cluster, &filter, &scope_other_domain)?;

        assert_eq!(scoped1.scope.as_ref(), Some(&scope_qualified));
        assert_eq!(scoped2.scope.as_ref(), Some(&scope_other_domain));
        assert_ne!(unscoped.proposal_id, scoped1.proposal_id);
        assert_ne!(scoped1.proposal_id, scoped2.proposal_id);
        assert!(scoped1.markdown.contains("- Target model: `openai/gpt-5`"));
        assert!(scoped1.markdown.contains("- Target domain: `rust-cli`"));

        verify_proposal_scope(&scoped1, &scope_qualified)?;
        assert_eq!(
            verify_proposal_scope(&scoped1, &scope_other_domain),
            Err(ScopeError::Mismatch {
                recorded: scope_qualified.clone(),
                requested: scope_other_domain.clone(),
            })
        );

        // Both scoped drafts write to distinct files without collision.
        let out_dir = dir.path().join("proposals");
        let p1 = write_proposal_atomic(&out_dir, &scoped1)?;
        let p2 = write_proposal_atomic(&out_dir, &scoped2)?;
        assert_ne!(p1, p2);
        assert!(p1.exists());
        assert!(p2.exists());
    }

    Ok(())
}

// =========================================================================
// 8. R1 security hardening regressions
// =========================================================================

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut schedule = [0u32; 80];
        for (idx, word) in block.as_chunks::<4>().0.iter().enumerate() {
            schedule[idx] = u32::from_be_bytes(*word);
        }
        for idx in 16..80 {
            schedule[idx] =
                (schedule[idx - 3] ^ schedule[idx - 8] ^ schedule[idx - 14] ^ schedule[idx - 16])
                    .rotate_left(1);
        }
        let [mut va, mut vb, mut vc, mut vd, mut ve] = state;
        for (idx, &word) in schedule.iter().enumerate() {
            let (mix, round_const) = match idx {
                0..=19 => ((vb & vc) | ((!vb) & vd), 0x5A82_7999),
                20..=39 => (vb ^ vc ^ vd, 0x6ED9_EBA1),
                40..=59 => ((vb & vc) | (vb & vd) | (vc & vd), 0x8F1B_BCDC),
                _ => (vb ^ vc ^ vd, 0xCA62_C1D6),
            };
            let temp = va
                .rotate_left(5)
                .wrapping_add(mix)
                .wrapping_add(ve)
                .wrapping_add(round_const)
                .wrapping_add(word);
            ve = vd;
            vd = vc;
            vc = vb.rotate_left(30);
            vb = va;
            va = temp;
        }
        state[0] = state[0].wrapping_add(va);
        state[1] = state[1].wrapping_add(vb);
        state[2] = state[2].wrapping_add(vc);
        state[3] = state[3].wrapping_add(vd);
        state[4] = state[4].wrapping_add(ve);
    }

    let mut out = [0u8; 20];
    for (idx, word) in state.iter().enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, Error> {
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair)?;
        out.push(u8::from_str_radix(s, 16)?);
    }
    Ok(out)
}

#[test]
fn temp_index_defeats_forged_git_index_stat_cache() -> TestResult {
    let surface = default_surface()?;
    let protected = default_protected()?;
    let dir = tempdir()?;
    let repo = dir.path().join("repo");
    fs::create_dir(&repo)?;
    init_repo(&repo)?;

    let orig_blob_hex = git(&repo, &["rev-parse", "HEAD:other.rs"])?;
    // Overwrite other.rs with identical byte length (18 bytes), backdate its mtime
    // past Git's racy-git window, and stage it so .git/index records the exact real
    // ctime/mtime/ino/size of the modified file.
    let other_path = repo.join("other.rs");
    fs::write(&other_path, "pub fn pwned() {}\n")?;
    let past = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(60))
        .ok_or("clock before UNIX epoch")?;
    fs::OpenOptions::new()
        .write(true)
        .open(&other_path)?
        .set_modified(past)?;
    git(&repo, &["add", "other.rs"])?;
    let pwned_blob_hex = git(&repo, &["rev-parse", ":other.rs"])?;
    assert_ne!(orig_blob_hex, pwned_blob_hex);

    let orig_oid = decode_hex_bytes(&orig_blob_hex)?;
    let pwned_oid = decode_hex_bytes(&pwned_blob_hex)?;
    let index_path = repo.join(".git/index");
    let mut index_bytes = fs::read(&index_path)?;
    let hash_len = orig_oid.len();
    assert_eq!(hash_len, 20, "expected SHA-1 git index");
    let body_len = index_bytes.len() - hash_len;
    let pos = index_bytes[..body_len]
        .windows(hash_len)
        .position(|w| w == pwned_oid.as_slice())
        .ok_or("could not locate staged blob OID in .git/index")?;
    index_bytes[pos..pos + hash_len].copy_from_slice(&orig_oid);
    let checksum = sha1_digest(&index_bytes[..body_len]);
    index_bytes[body_len..].copy_from_slice(&checksum);
    fs::write(&index_path, &index_bytes)?;

    // Sanity check: both naive worktree diff and cached diff are completely fooled.
    assert_eq!(git(&repo, &["diff", "--name-only", "HEAD"])?, "");
    assert_eq!(
        git(&repo, &["diff", "--cached", "--name-only", "HEAD"])?,
        ""
    );

    // Our clean temp-index read-tree detects the forged edit on other.rs.
    assert!(matches!(
        surface.attribute_git_diff(&repo, "HEAD", &protected),
        Err(SurfaceError::OutsideAllowlist(ref p)) if p == "other.rs"
    ));
    Ok(())
}

#[test]
fn overrides_core_ignorecase_to_catch_case_rename_and_case_sibling() -> TestResult {
    let surface = default_surface()?;
    let protected = default_protected()?;

    // 8a. Setting core.ignoreCase = true is permitted in .git/config (git init default
    //     on macOS/Windows), and clean repo still succeeds.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo-clean-ic");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        git(&repo, &["config", "core.ignoreCase", "true"])?;
        let attr = surface.attribute_git_diff(&repo, "HEAD", &protected)?;
        assert_eq!(attr.touched_paths, Vec::<String>::new());
    }

    // 8b. Case-rename smuggling (`other.rs` -> `OTHER.rs`) with core.ignoreCase = true.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo-case-rename");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        git(&repo, &["config", "core.ignoreCase", "true"])?;
        fs::rename(repo.join("other.rs"), repo.join("OTHER.rs"))?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::OutsideAllowlist(ref p)) if p.eq_ignore_ascii_case("other.rs")
        ));
    }

    // 8c. Case-sibling file (`OTHER.rs` alongside `other.rs`) with core.ignoreCase = true.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo-case-sibling");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        git(&repo, &["config", "core.ignoreCase", "true"])?;
        fs::write(repo.join("OTHER.rs"), "pub fn case_sibling() {}\n")?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::OutsideAllowlist(ref p)) if p.eq_ignore_ascii_case("other.rs")
        ));
    }

    Ok(())
}

#[test]
fn accepts_staged_then_deleted_allowlisted_files_and_rejects_disallowed() -> TestResult {
    let surface = default_surface()?;
    let protected = default_protected()?;

    // Staged new allowlisted file then deleted from worktree.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo-staged-del-new");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::write(repo.join("src/new.rs"), "pub fn ephemeral() {}\n")?;
        git(&repo, &["add", "src/new.rs"])?;
        fs::remove_file(repo.join("src/new.rs"))?;
        let attr = surface.attribute_git_diff(&repo, "HEAD", &protected)?;
        assert_eq!(attr.touched_paths, vec!["src/new.rs"]);
    }

    // Staged modified tracked allowlisted file then deleted from worktree.
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo-staged-del-mod");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::write(repo.join("src/lib.rs"), "pub fn updated() {}\n")?;
        git(&repo, &["add", "src/lib.rs"])?;
        fs::remove_file(repo.join("src/lib.rs"))?;
        let attr = surface.attribute_git_diff(&repo, "HEAD", &protected)?;
        assert_eq!(attr.touched_paths, vec!["src/lib.rs"]);
    }

    // Staged disallowed file then deleted from worktree -> still rejected!
    {
        let dir = tempdir()?;
        let repo = dir.path().join("repo-staged-del-bad");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        fs::write(repo.join("other.rs"), "pub fn bad() {}\n")?;
        git(&repo, &["add", "other.rs"])?;
        fs::remove_file(repo.join("other.rs"))?;
        assert!(matches!(
            surface.attribute_git_diff(&repo, "HEAD", &protected),
            Err(SurfaceError::OutsideAllowlist(ref p)) if p == "other.rs"
        ));
    }

    Ok(())
}

#[test]
fn eval_loop_run_with_surface_checks_surface_before_persisting_checkpoint() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let c1 = insert_case(&index, "case-ckpt-surf-1", "lint")?;
    let c2 = insert_case(&index, "case-ckpt-surf-2", "lint")?;
    let surface = default_surface()?;
    let protected = default_protected()?;
    let filter = ImproveFilter::default();

    let repo = dir.path().join("repo-ckpt-order");
    fs::create_dir(&repo)?;
    init_repo(&repo)?;
    let ckpt = dir.path().join("ckpt_order/run.json");
    let cfg = EvalLoopConfig {
        checkpoint_path: Some(ckpt.clone()),
        ..Default::default()
    };
    let inputs = [scenario(&c1, "s1", &[]), scenario(&c2, "s2", &[])];

    // Run 1: scenario 1 mutates disallowed other.rs; must fail BEFORE writing checkpoint!
    {
        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        proposer.push(Ok(ok_response("gpt-5", "understanding")));
        proposer.push(Ok(ok_response("gpt-5", "proposal")));
        evaluator.push(Ok(ok_response(
            "claude-4",
            r#"{"passed":true,"score_bps":9500,"rationale":"ok"}"#,
        )));
        let rollout = MutatingDriver {
            identity: DriverIdentity {
                provider: "openai".into(),
                model: "gpt-5-mini".into(),
                role: LlmRole::Rollout,
            },
            target_path: repo.join("other.rs"),
            contents: "pub fn escaped_before_ckpt() {}\n".into(),
            calls: Mutex::new(0),
        };
        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: None,
        };
        let res = runner.run_with_surface(&cfg, &inputs, &surface, &repo, "HEAD");
        assert!(res.is_err(), "disallowed mutation during s1 must fail");
        assert!(
            !ckpt.exists(),
            "checkpoint must NOT be persisted when scenario 1 violated surface"
        );
    }

    // Clean up other.rs and resume: scenario 1 MUST be re-run (not skipped as poisoned).
    fs::write(repo.join("other.rs"), "pub fn other() {}\n")?;
    {
        let proposer = driver_with_provider("openai", LlmRole::Proposer, "gpt-5");
        let rollout = driver_with_provider("openai", LlmRole::Rollout, "gpt-5-mini");
        let evaluator = driver_with_provider("anthropic", LlmRole::Evaluator, "claude-4");
        push_passing_run(&proposer, &rollout, &evaluator);
        push_passing_run(&proposer, &rollout, &evaluator);
        let runner = EvalLoop {
            source: &index,
            filter: &filter,
            proposer: &proposer,
            evaluator: &evaluator,
            rollout: &rollout,
            protected: &protected,
            baseline: None,
        };
        let report = runner.run_with_surface(&cfg, &inputs, &surface, &repo, "HEAD")?;
        assert_eq!(report.judged_count, 2);
        assert_eq!(
            rollout.call_count(),
            2,
            "both s1 and s2 must run cleanly after failed uncheckpointed run"
        );
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn rejects_fifo_at_git_head_and_git_index_immediately() -> TestResult {
    let surface = default_surface()?;
    let protected = default_protected()?;

    for target in [".git/HEAD", ".git/index"] {
        let dir = tempdir()?;
        let repo = dir.path().join("repo-fifo");
        fs::create_dir(&repo)?;
        init_repo(&repo)?;
        let path = repo.join(target);
        fs::remove_file(&path)?;
        let status = Command::new("mkfifo").arg(&path).status()?;
        assert!(status.success(), "mkfifo failed for {target}");
        assert!(
            matches!(
                surface.attribute_git_diff(&repo, "HEAD", &protected),
                Err(SurfaceError::UnsafeGitEntry(_))
            ),
            "expected immediate UnsafeGitEntry for FIFO at {target}"
        );
    }

    Ok(())
}

#[test]
fn proposal_id_domain_separates_scope_from_case_id_named_scope() -> TestResult {
    let dir = tempdir()?;
    let index = SqliteIndex::open(&dir.path().join("index.sqlite"))?;
    let c_a1 = insert_case(&index, "case-a1", "lint")?;
    let c_scope = insert_case(&index, "scope", "lint")?;
    let c_model = insert_case(&index, "t-model", "lint")?;
    let c_domain = insert_case(&index, "z-domain", "lint")?;
    let filter = ImproveFilter::default();

    let unscoped_cluster = FailureCluster {
        error_tag: "lint".into(),
        case_ids: vec![c_a1.clone(), c_scope, c_model, c_domain],
        summary: "lint".into(),
    };
    let scoped_cluster = FailureCluster {
        error_tag: "lint".into(),
        case_ids: vec![c_a1],
        summary: "lint".into(),
    };
    let scope = EvalScope::new("t-model", "z-domain")?;

    let unscoped = draft_proposal(&index, &unscoped_cluster, &filter)?;
    let scoped = draft_proposal_scoped(&index, &scoped_cluster, &filter, &scope)?;
    assert_ne!(
        unscoped.proposal_id, scoped.proposal_id,
        "scoped proposal_id must be domain-separated from CaseId(\"scope\")"
    );
    Ok(())
}
