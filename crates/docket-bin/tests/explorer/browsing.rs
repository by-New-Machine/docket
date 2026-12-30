use super::{
    CliFixture, DetailTab, KeyCode, KeyEvent, KeyModifiers, Refresh, TestResult, TestValue, TuiApp,
    gateway, press, screen,
};
use docket_gateway::Gateway;
use docket_index::{DistilledRevisionWrite, IndexWriter, SearchQuery, SqliteIndex};
use docket_spec::{
    CaseCard, CaseId, CaseManifest, CaseManifestInit, DataRights, HexDigest64, Sensitivity,
};

pub(super) fn library(count: usize) -> TestValue<CliFixture> {
    let cli = CliFixture::new()?;
    cli.run(&["init"], 0)?;
    let index = SqliteIndex::open(&cli.path("home/index.sqlite"))?;
    let init: CaseManifestInit = serde_json::from_str(include_str!(
        "../../../../fixtures/t3-codex-basic/expected/manifest.json"
    ))?;
    let card: CaseCard = serde_json::from_str(include_str!(
        "../../../../fixtures/t3-codex-basic/expected/card.json"
    ))?;
    for n in 0..=count {
        let mut init = init.clone();
        let mut card = card.clone();
        let repo = if n % 2 == 0 {
            "atelier"
        } else {
            "atelier-tools"
        };
        init.artifacts.clear();
        init.case_id = CaseId::parse(format!("sample-{n:03}"))?;
        init.project.repo_id = Some(repo.into());
        card.case_id = init.case_id.clone();
        card.repo_id.clone_from(&init.project.repo_id);
        card.title = format!("Prototype {n:03}");
        if n == 0 {
            init.data_rights = DataRights::ClientNda;
            init.sensitivity = Sensitivity::Secret;
            card.title = "Restricted sample".into();
        }
        index.record_distilled_revision(&DistilledRevisionWrite {
            manifest: CaseManifest::new(init)?,
            manifest_sha256: HexDigest64::parse("sha256", "a".repeat(64))?,
            card,
            sanitized_excerpt: "Atlas sizing trial".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        })?;
    }
    Ok(cli)
}

pub(super) fn key(app: &mut TuiApp, code: KeyCode) -> Refresh {
    app.handle_key(KeyEvent::new(code, KeyModifiers::NONE))
}

#[tokio::test]
async fn browse_past_the_first_hundred_in_both_directions_and_cancel_a_search() -> TestResult {
    let cli = library(107)?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    app.refresh_from_gateway(&reader).await;
    for n in 1..=107 {
        assert_eq!(
            app.selected_hit().ok_or("lost hit")?.case_id.as_str(),
            format!("sample-{n:03}")
        );
        let action = press(&mut app, 'j');
        app.refresh(&reader, action).await;
    }
    assert_eq!(
        app.selected_hit().ok_or("last")?.case_id.as_str(),
        "sample-107"
    );
    let last = screen(&app, 120, 25)?;
    assert!(
        last.contains("107/107") && !last.contains("Restricted"),
        "{last}"
    );
    let action = press(&mut app, '2');
    app.refresh(&reader, action).await;
    press(&mut app, '/');
    let action = press(&mut app, 'x');
    app.refresh(&reader, action).await;
    assert_eq!(app.hits.len(), 0);
    let undo = key(&mut app, KeyCode::Esc);
    app.refresh(&reader, undo).await;
    assert_eq!(app.tab, DetailTab::Outline);
    for n in (1..=107).rev() {
        assert_eq!(
            app.selected_hit()
                .ok_or("lost hit going back")?
                .case_id
                .as_str(),
            format!("sample-{n:03}")
        );
        let action = press(&mut app, 'k');
        app.refresh(&reader, action).await;
    }
    assert_eq!(press(&mut app, 'k'), Refresh::None);
    Ok(())
}

#[tokio::test]
async fn project_scope_and_page_jumps_use_the_index_and_keep_an_exact_last_page() -> TestResult {
    let cli = library(200)?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    app.query = "Atlas".into();
    app.refresh_from_gateway(&reader).await;
    for ch in ['j', 'f', 'J'] {
        let action = press(&mut app, ch);
        app.refresh(&reader, action).await;
    }
    assert_eq!(
        app.selected_hit()
            .ok_or("first of second page")?
            .case_id
            .as_str(),
        "sample-102"
    );
    assert_eq!(app.hits.len(), 50);
    assert!(
        app.hits
            .iter()
            .all(|h| h.repo_id.as_deref() == Some("atelier"))
    );
    assert_eq!(press(&mut app, 'J'), Refresh::None);
    let shown = screen(&app, 80, 24)?;
    assert!(
        shown.contains("51/100") && shown.contains("atelier") && shown.contains("[Atlas]"),
        "{shown}"
    );
    for ch in ['K', 'K'] {
        let action = press(&mut app, ch);
        app.refresh(&reader, action).await;
    }
    assert_eq!(
        app.selected_hit().ok_or("first")?.case_id.as_str(),
        "sample-002"
    );
    press(&mut app, '/');
    let action = press(&mut app, 'x');
    app.refresh(&reader, action).await;
    let action = key(&mut app, KeyCode::Enter);
    app.refresh(&reader, action).await;
    assert_eq!(app.hits.len(), 0);
    assert_eq!(press(&mut app, 'f'), Refresh::Search);
    let clear = app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
    app.refresh(&reader, clear).await;
    assert_eq!(
        app.selected_hit().ok_or("unfiltered")?.case_id.as_str(),
        "sample-001"
    );
    Ok(())
}

#[tokio::test]
async fn typing_previews_the_match_without_opening_a_vault_object_until_enter() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(
        reader.index().stats()?,
        reader.search_cases(&SearchQuery::default())?,
    );
    let cached = cli.path(&format!(
        "home/cache/{}/rev-1/distilled/card.json",
        super::CASE
    ));
    assert!(!cached.exists());
    press(&mut app, '/');
    for ch in "upgrade".chars() {
        let action = press(&mut app, ch);
        app.refresh(&reader, action).await;
    }
    assert!(!cached.exists(), "incremental search fetched the full card");
    let shown = screen(&app, 100, 24)?;
    assert!(
        shown.contains("[upgrade]") && shown.contains("Preview"),
        "{shown}"
    );
    let action = key(&mut app, KeyCode::Enter);
    app.refresh(&reader, action).await;
    assert!(cached.is_file());
    let shown = screen(&app, 120, 30)?;
    assert!(
        shown.contains("Session status") && shown.contains("No recognized checks"),
        "{shown}"
    );
    Ok(())
}

#[tokio::test]
async fn preview_moves_with_arrow_keys_and_never_opens_unselected_cases() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let staged = super::collect_failure(&cli, "second", "own-private", "normal")?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(
        reader.index().stats()?,
        reader.search_cases(&SearchQuery::default())?,
    );
    assert_eq!(app.hits.len(), 2);
    let initial = app.selected_hit().ok_or("first item")?.case_id.clone();
    press(&mut app, '/');
    for code in [KeyCode::Down, KeyCode::Up] {
        let action = key(&mut app, code);
        assert_eq!(action, Refresh::Detail);
        app.refresh(&reader, action).await;
        assert!(screen(&app, 120, 25)?.contains("Preview"));
        assert!(!cli.path(&format!("home/cache/{}", super::CASE)).exists());
    }
    let step = key(&mut app, KeyCode::Down);
    app.refresh(&reader, step).await;
    assert_ne!(app.selected_hit().ok_or("next")?.case_id, initial);
    let cancel = key(&mut app, KeyCode::Esc);
    app.refresh(&reader, cancel).await;
    assert_eq!(app.selected_hit().ok_or("restored")?.case_id, initial);
    assert!(!screen(&app, 120, 25)?.contains("Preview"));
    assert!(app.hits.iter().any(|h| h.case_id.as_str() == staged));
    Ok(())
}

#[tokio::test]
async fn calls_are_counted_from_the_displayed_events_even_for_existing_cards() -> TestResult {
    let cli = CliFixture::uploaded()?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(
        reader.index().stats()?,
        reader.search_cases(&SearchQuery::default())?,
    );
    for tab in ['2', '3'] {
        let action = press(&mut app, tab);
        app.refresh(&reader, action).await;
        let shown = screen(&app, 120, 30)?;
        assert!(shown.contains("2 calls on page"), "{shown}");
    }
    Ok(())
}

#[tokio::test]
async fn shortcut_hints_fit_small_windows_and_match_the_active_mode() -> TestResult {
    let cli = library(2)?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    app.refresh_from_gateway(&reader).await;
    press(&mut app, '?');
    for (width, height) in [(34, 10), (40, 18), (80, 24)] {
        let help = screen(&app, width, height)?;
        for hint in ["Toggle repo filter", "Open / cancel", "Close help"] {
            assert!(help.contains(hint), "{help}");
        }
    }
    press(&mut app, '?');
    let scope = press(&mut app, 'f');
    app.refresh(&reader, scope).await;
    assert!(screen(&app, 80, 24)?.contains("f clear"));
    press(&mut app, '/');
    let editing = screen(&app, 80, 24)?;
    assert!(
        editing.contains("atelier-tools") && !editing.contains("f clear"),
        "{editing}"
    );
    Ok(())
}

#[tokio::test]
async fn preview_keeps_the_match_visible_before_a_long_title_in_a_small_window() -> TestResult {
    let cli = library(2)?;
    rusqlite::Connection::open(cli.path("home/index.sqlite"))?.execute(
        "UPDATE cases SET title=?1 WHERE case_id='sample-001'",
        ["A long case title ".repeat(20)],
    )?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    press(&mut app, '/');
    for ch in "atlas".chars() {
        let edit = press(&mut app, ch);
        app.refresh(&reader, edit).await;
    }
    assert_eq!(
        app.selected_hit().ok_or("hit")?.case_id.as_str(),
        "sample-001"
    );
    for (width, height) in [(34, 10), (40, 18)] {
        let shown = screen(&app, width, height)?;
        assert!(shown.contains("[Atlas] sizing trial"), "{shown}");
    }
    let cancel = key(&mut app, KeyCode::Esc);
    app.refresh(&reader, cancel).await;
    let gc = press(&mut app, '4');
    app.refresh(&reader, gc).await;
    let shown = screen(&app, 40, 18)?;
    assert!(
        !shown.contains("j/k move") && shown.contains("scroll"),
        "{shown}"
    );
    Ok(())
}
