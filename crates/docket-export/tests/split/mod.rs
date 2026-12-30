use std::fs;

use docket_export::{
    ExportError, ExportFilter, ExportFormat, ExportSplit, SplitConfig, VaultTrajectoryExporter,
};
use docket_index::SqliteIndex;
use docket_spec::CaseId;
use serde_json::Value;
use tempfile::TempDir;

use crate::support::{EscalatingKeys, Fixture, OPEN, Result, Seed};
use crate::{enabled, explicit, request, rlvr};

fn config(split: ExportSplit) -> SplitConfig {
    SplitConfig {
        split,
        eval_ratio_ppm: 500_000,
        seed: 0,
    }
}

#[tokio::test]
async fn disjoint_repositories_cover_the_full_export_using_verified_cards() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    for (id, repo) in [
        ("a-1", Some("alpha")),
        ("a-2", Some("alpha")),
        ("g-1", Some("gamma")),
        ("g-2", Some("gamma")),
        ("alpha", None),
        ("gamma", Some("")),
    ] {
        fixture
            .seed(Seed {
                repo,
                ..Seed::open(id)
            })
            .await?;
    }
    fixture
        .seed(Seed {
            repo: Some("gamma"),
            revision: 2,
            verified: false,
            ..Seed::open("a-1")
        })
        .await?;
    let (exporter, cases) = fixture.exporter()?;
    let live = cases
        .iter()
        .find(|case| case.case_id.as_str() == "a-1")
        .ok_or("missing a-1")?;
    assert_eq!(live.repo_id.as_deref(), Some("gamma"));
    let req = request(&dir, ExportFormat::SftJsonl);
    let read = || -> Result<Vec<String>> {
        Ok(fs::read_to_string(&req.output_path)?
            .lines()
            .map(str::to_owned)
            .collect())
    };
    let mut exporter = exporter.with_filter(enabled());
    let full = exporter.export_report(&req).await?;
    assert!(full.split.is_none());
    let mut expected = read()?;
    let mut union = Vec::new();
    for (split, ids) in [
        (ExportSplit::Train, ["a-1", "a-2", "alpha"]),
        (ExportSplit::Eval, ["g-1", "g-2", "gamma"]),
    ] {
        exporter = exporter.with_split(config(split));
        let report = exporter.export_report(&req).await?;
        assert_eq!((report.exported_cases, report.skipped_cases), (3, 0));
        let summary = report.split.ok_or("missing split")?;
        assert_eq!((summary.train_cases, summary.eval_cases), (3, 3));
        assert_eq!(
            (
                summary.train_repos,
                summary.eval_repos,
                summary.cases_without_repo
            ),
            (1, 1, 2)
        );
        let rows = read()?;
        let values = rows
            .iter()
            .map(|line| serde_json::from_str::<Value>(line))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(
            values
                .iter()
                .map(|row| row["case_id"].as_str())
                .collect::<Vec<_>>(),
            ids.map(Some)
        );
        union.extend(rows);
    }
    expected.sort();
    union.sort();
    assert_eq!(union, expected);
    Ok(())
}

#[tokio::test]
async fn only_eligible_cases_count_even_at_zero_limit() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::new(&dir).await?;
    fixture
        .seed(Seed {
            dead_ends: vec![],
            ..Seed::open("no-pair")
        })
        .await?;
    fixture
        .seed(Seed {
            allow_export: false,
            ..Seed::open("denied")
        })
        .await?;
    fixture
        .seed(Seed {
            verified: false,
            ..Seed::open("pending")
        })
        .await?;
    let records = rlvr::fixture_assessments(&fixture)?;
    let (exporter, cases) = fixture.exporter()?;
    let exporter = exporter
        .with_assessments(records)
        .with_split(config(ExportSplit::Eval));
    for (format, unassessed) in [
        (ExportFormat::DpoJsonl, None),
        (ExportFormat::RlvrJsonl, Some(1)),
    ] {
        let mut req = request(&dir, format);
        req.output_path.set_extension(format!("{format:?}"));
        let filter = ExportFilter {
            limit: Some(0),
            ..enabled()
        };
        let report = exporter.export_filtered(&req, &cases, &filter).await?;
        let summary = report.split.ok_or("missing split")?;
        assert_eq!((report.exported_cases, report.skipped_cases), (0, 5));
        assert_eq!(report.skipped_unassessed, unassessed);
        assert_eq!(summary.train_cases + summary.eval_cases, 2);
        assert_eq!(summary.train_repos + summary.eval_repos, 2);
        assert_eq!(fs::read(&req.output_path)?, b"");
        if unassessed.is_some() {
            assert!(
                exporter
                    .export_filtered(&req, &cases, &filter)
                    .await
                    .is_err()
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn limit_only_caps_writes_in_the_requested_split() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    for (id, repo) in [("first", "alpha"), ("second", "gamma"), ("third", "gamma")] {
        fixture
            .seed(Seed {
                repo: Some(repo),
                ..Seed::open(id)
            })
            .await?;
    }
    let req = request(&dir, ExportFormat::SftJsonl);
    let (exporter, _) = fixture.exporter()?;
    let exporter = exporter
        .with_filter(ExportFilter {
            limit: Some(1),
            ..enabled()
        })
        .with_split(config(ExportSplit::Eval));
    let report = exporter.export_report(&req).await?;
    let summary = report.split.ok_or("missing split")?;
    assert_eq!((report.exported_cases, report.skipped_cases), (1, 0));
    assert_eq!(
        (summary.train_cases, summary.eval_cases, summary.eval_repos),
        (1, 2, 1)
    );
    let row: Value = serde_json::from_slice(&fs::read(&req.output_path)?)?;
    assert_eq!(row["case_id"], "second");
    Ok(())
}

#[tokio::test]
async fn recheck_even_when_the_selected_split_is_empty() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    fixture.seed(Seed::open(OPEN)).await?;
    let reader = SqliteIndex::open_readonly(&dir.path().join("index.sqlite"))?;
    let keys = EscalatingKeys {
        keys: fixture.keys,
        index: fixture.index,
        id: CaseId::parse(OPEN)?,
    };
    let req = request(&dir, ExportFormat::SftJsonl);
    let exporter = VaultTrajectoryExporter::new(reader, fixture.vault, keys)
        .with_filter(explicit(OPEN)?)
        .with_split(config(ExportSplit::Train));
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::RightsViolation)
    ));
    assert!(!req.output_path.exists());
    Ok(())
}

#[tokio::test]
async fn invalid_programmatic_ratio_is_refused_before_publication() -> Result {
    let dir = TempDir::new()?;
    let req = request(&dir, ExportFormat::SftJsonl);
    let (mut exporter, _) = Fixture::empty(&dir)?.exporter()?;
    for eval_ratio_ppm in [0, 1_000_000, u32::MAX] {
        exporter = exporter.with_filter(enabled()).with_split(SplitConfig {
            eval_ratio_ppm,
            ..config(ExportSplit::Train)
        });
        assert!(matches!(
            exporter.export_report(&req).await,
            Err(ExportError::InvalidEvalRatio)
        ));
        assert!(!req.output_path.exists());
    }
    Ok(())
}

#[tokio::test]
async fn single_repo_stays_together_and_a_historical_veto_precedes_split() -> Result {
    let dir = TempDir::new()?;
    let fixture = Fixture::empty(&dir)?;
    for id in ["one", "two"] {
        fixture
            .seed(Seed {
                repo: Some("alpha"),
                ..Seed::open(id)
            })
            .await?;
    }
    fixture
        .seed(Seed {
            repo: Some("gamma"),
            revision: 2,
            verified: false,
            ..Seed::open("one")
        })
        .await?;
    let (mut exporter, _) = fixture.exporter()?;
    let req = request(&dir, ExportFormat::SftJsonl);
    for (split, count) in [(ExportSplit::Train, 2), (ExportSplit::Eval, 0)] {
        exporter = exporter.with_filter(enabled()).with_split(config(split));
        let report = exporter.export_report(&req).await?;
        assert_eq!((report.exported_cases, report.skipped_cases), (count, 0));
        let stats = report.split.ok_or("missing summary")?;
        assert_eq!(
            (
                stats.train_cases,
                stats.train_repos,
                stats.eval_cases,
                stats.eval_repos
            ),
            (2, 1, 0, 0)
        );
        assert_eq!(fs::read_to_string(&req.output_path)?.lines().count(), count);
    }
    let exporter = exporter
        .with_repo_export_veto(|repo| repo == Some("alpha"))
        .with_filter(explicit("one")?);
    fs::write(&req.output_path, b"previous")?;
    assert!(matches!(
        exporter.export_report(&req).await,
        Err(ExportError::RightsViolation)
    ));
    assert_eq!(fs::read(&req.output_path)?, b"previous");
    Ok(())
}
