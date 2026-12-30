use docket_improve::{CatalogRefreshOutcome, ModelCatalog, TokenUsage, format_usd_micros};
use sha2::{Digest, Sha256};
use std::fs;

type TestResult = Result<(), Box<dyn std::error::Error>>;
const DATA: &[u8] = include_bytes!("../src/catalog/models_snapshot.json");
fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[test]
fn rejects_untrusted_catalog_before_replacement() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let path = dir.join("catalog.json");
    fs::write(&path, b"original")?;
    for hash in [digest(DATA).to_uppercase(), digest(b"x"), String::new()] {
        assert!(ModelCatalog::verify_and_save_refresh(dir, DATA, &hash, None, None).is_err());
    }
    for field in [
        "canonical_id",
        "aliases",
        "context_window_tokens",
        "max_output_tokens",
    ] {
        let mut doc: serde_json::Value = serde_json::from_slice(DATA)?;
        doc["models"][1][field] = match field {
            "canonical_id" | "aliases" => doc["models"][0][field].clone(),
            _ => 0.into(),
        };
        let bytes = serde_json::to_vec(&doc)?;
        assert!(
            ModelCatalog::verify_and_save_refresh(dir, &bytes, &digest(&bytes), None, None)
                .is_err()
        );
    }
    assert_eq!(fs::read(path)?, b"original");
    Ok(())
}

#[test]
fn refresh_round_trip_and_bounds() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("private");
    let hash = digest(DATA);
    assert_eq!(
        ModelCatalog::verify_and_save_refresh(&dir, b"", "", Some("v1"), Some("v1"))?,
        CatalogRefreshOutcome::NotModified
    );
    assert!(!dir.exists());
    assert!(ModelCatalog::verify_and_save_refresh(&dir, b"", "", Some(""), Some("")).is_err());
    let result = ModelCatalog::verify_and_save_refresh(&dir, DATA, &hash, Some("v2"), Some("v1"))?;
    assert!(
        matches!(result,CatalogRefreshOutcome::Updated(state) if state.sha256==hash && state.etag.as_deref()==Some("v2"))
    );
    let path = dir.join("catalog.json");
    assert_eq!(
        ModelCatalog::load_override_file(&path, &hash)?.file(),
        ModelCatalog::embedded()?.file()
    );
    assert!(ModelCatalog::load_override_file(&path, &digest(b"x")).is_err());
    assert!(ModelCatalog::load_override_file(&dir, &hash).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    }
    let mut huge = DATA.to_vec();
    huge.resize(4 * 1024 * 1024 + 1, b' ');
    fs::write(&path, &huge)?;
    assert!(ModelCatalog::load_override_file(&path, &digest(&huge)).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn refuses_linked_target_and_parent() -> TestResult {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let real = dir.join("real");
    fs::write(&real, DATA)?;
    let hash = digest(DATA);
    symlink(&real, dir.join("catalog.json"))?;
    symlink(dir, dir.join("linked"))?;
    for path in [dir.join("catalog.json"), dir.join("linked/real")] {
        assert!(ModelCatalog::load_override_file(&path, &hash).is_err());
    }
    for parent in [dir.to_owned(), dir.join("linked")] {
        assert!(ModelCatalog::verify_and_save_refresh(&parent, DATA, &hash, None, None).is_err());
    }
    assert_eq!(fs::read(real)?, DATA);
    Ok(())
}

#[test]
fn normalization_round_trips_aliases_and_preserves_unknowns() -> TestResult {
    let catalog = ModelCatalog::embedded()?;
    for model in &catalog.file().models {
        for alias in std::iter::once(&model.canonical_id).chain(&model.aliases) {
            for suffix in [
                "",
                "-xhigh",
                "-tiered-high",
                "-high",
                "-medium",
                "-low",
                "-minimal",
                "-build-fast",
            ] {
                let raw = format!(" OPENROUTER/{alias}{suffix}:FREE ");
                let resolved = catalog.normalize_model_id(&raw);
                assert_eq!(resolved.entry, Some(model));
                assert!(resolved.is_free_tier);
                assert_eq!(
                    catalog.normalize_model_id(&resolved.canonical_id).entry,
                    Some(model)
                );
            }
        }
    }
    for (raw, expected) in [
        ("google-ai-plan/gemini-4-neon", "google/gemini-4-neon"),
        (
            "opencode/deepseek-v4.1-flash-free",
            "deepseek/deepseek-v4.1-flash",
        ),
        ("grok-4.7-build-fast", "xai/grok-4.7"),
        ("claude-opus-5-5-high", "anthropic/claude-opus-5-5"),
        (" OTHER/Unknown-high ", "other/unknown-high"),
        ("gpt-4.1\n", ""),
        ("gpt-4.1\u{202e}", ""),
        ("  ", ""),
    ] {
        assert_eq!(catalog.normalize_model_id(raw).canonical_id, expected);
    }
    let dir = tempfile::tempdir()?;
    let payload = br#"{"schema_version":"1.0","source":"x","license":"MIT","updated_at":"2026-12-29T00:00:00Z","models":[]}"#;
    let fake_sha = "0".repeat(64);
    for bad_etag in ["\r\n", "\t", "ok\u{202e}", &"a".repeat(1025)] {
        assert!(
            ModelCatalog::verify_and_save_refresh(
                dir.path(),
                payload,
                &fake_sha,
                Some(bad_etag),
                None,
            )
            .is_err()
        );
    }
    Ok(())
}

#[test]
fn integer_costs_and_rounding() -> TestResult {
    let catalog = ModelCatalog::embedded()?;
    let usage = TokenUsage {
        input_tokens: 1,
        output_tokens: 2,
        cache_read_tokens: 1,
    };
    assert_eq!(
        catalog.estimate_usage_cost_micros("gpt-4.1", usage),
        Some(19)
    );
    assert_eq!(
        catalog.estimate_usage_cost_micros("gpt-4.1-free", usage),
        Some(0)
    );
    assert_eq!(
        catalog.estimate_usage_cost_micros("unknown:free", usage),
        None
    );
    assert_eq!(
        catalog.estimate_usage_cost_micros(
            "gpt-4.1",
            TokenUsage {
                input_tokens: u64::MAX,
                ..usage
            }
        ),
        Some(u64::MAX)
    );
    assert_eq!(format_usd_micros(125_000), "$0.1250");
    assert_eq!(format_usd_micros(1_500_000), "$1.5000");
    assert_eq!(format_usd_micros(999_950), "$1.0000");
    assert_eq!(format_usd_micros(u64::MAX), "$18446744073709.5516");
    Ok(())
}
