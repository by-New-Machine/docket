use super::{
    KeyCode, Refresh, TestResult, TuiApp,
    browsing::{key, library},
    gateway, press, screen,
};
use docket_gateway::Gateway;
use docket_index::{IndexWriter, SearchQuery, SqliteIndex};
use docket_spec::{CaseId, Classification, DataRights, Sensitivity};

#[tokio::test]
async fn navigating_a_preview_rechecks_the_selected_hit_after_access_changes() -> TestResult {
    let cli = library(2)?;
    let writer = SqliteIndex::open(&cli.path("home/index.sqlite"))?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    app.refresh_from_gateway(&reader).await;
    press(&mut app, '/');
    let edit = press(&mut app, 'a');
    app.refresh(&reader, edit).await;
    // Clear the query without leaving preview mode.
    let clear = key(&mut app, KeyCode::Backspace);
    app.refresh(&reader, clear).await;
    let second = app
        .hits
        .get(1)
        .ok_or("expected second hit")?
        .case_id
        .clone();
    writer.ratchet_classification(
        &second,
        Classification::new(DataRights::ClientNda, Sensitivity::Secret),
    )?;
    let action = key(&mut app, KeyCode::Down);
    app.refresh(&reader, action).await;
    let shown = screen(&app, 120, 25)?;
    assert!(
        !shown.contains("Prototype 002") && !shown.contains(second.as_str()),
        "{shown}"
    );
    Ok(())
}

#[tokio::test]
async fn a_disappearing_last_page_returns_to_the_first_permitted_match() -> TestResult {
    let cli = library(51)?;
    let writer = SqliteIndex::open(&cli.path("home/index.sqlite"))?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    app.refresh_from_gateway(&reader).await;
    let next = press(&mut app, 'J');
    app.refresh(&reader, next).await;
    let last = app.selected_hit().ok_or("last page")?.case_id.clone();
    assert_eq!(last.as_str(), "sample-051");
    writer.ratchet_classification(
        &last,
        Classification::new(DataRights::OwnOpen, Sensitivity::Secret),
    )?;
    let reload = press(&mut app, 'r');
    app.refresh(&reader, reload).await;
    assert_eq!(
        app.selected_hit().ok_or("first page")?.case_id.as_str(),
        "sample-001"
    );
    let shown = screen(&app, 120, 25)?;
    assert!(
        shown.contains("1/50 ") && !shown.contains("Prototype 051"),
        "{shown}"
    );
    Ok(())
}

#[tokio::test]
async fn stale_enter_does_not_open_a_neighbor_and_escape_reloads_the_previous_search() -> TestResult
{
    let cli = library(3)?;
    let writer = SqliteIndex::open(&cli.path("home/index.sqlite"))?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    app.refresh_from_gateway(&reader).await;
    for (n, keycode) in [(1, KeyCode::Enter), (2, KeyCode::Esc)] {
        press(&mut app, '/');
        for ch in "Atlas".chars() {
            let edit = press(&mut app, ch);
            app.refresh(&reader, edit).await;
        }
        let id = CaseId::parse(format!("sample-{n:03}"))?;
        assert_eq!(app.selected_hit().ok_or("match before change")?.case_id, id);
        writer.ratchet_classification(
            &id,
            Classification::new(DataRights::ClientNda, Sensitivity::Secret),
        )?;
        let action = key(&mut app, keycode);
        app.refresh(&reader, action).await;
        let shown = screen(&app, 120, 25)?;
        assert!(!shown.contains(id.as_str()), "{shown}");
        if n == 1 {
            assert!(
                app.hits.is_empty()
                    && shown.contains("reload")
                    && !shown.contains("Prototype")
                    && !shown.contains("3 searchable"),
                "{shown}"
            );
            let clear = app.handle_key(super::KeyEvent::new(
                KeyCode::Char('u'),
                super::KeyModifiers::CONTROL,
            ));
            app.refresh(&reader, clear).await;
        }
    }
    assert_eq!(app.query, "");
    assert_eq!(
        app.selected_hit().ok_or("remaining")?.case_id.as_str(),
        "sample-003"
    );
    Ok(())
}

#[tokio::test]
async fn redraw_and_reader_replacement_cannot_display_stale_neighbors() -> TestResult {
    let cli = library(3)?;
    let writer = SqliteIndex::open(&cli.path("home/index.sqlite"))?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    app.refresh_from_gateway(&reader).await;
    let seed = reader.search_cases(&SearchQuery::default())?;
    writer.ratchet_classification(
        &CaseId::parse("sample-002")?,
        Classification::new(DataRights::OwnOpen, Sensitivity::Secret),
    )?;
    app.refresh(&reader, Refresh::None).await;
    let shown = screen(&app, 120, 25)?;
    assert!(
        !shown.contains("Prototype") && shown.contains("reload"),
        "{shown}"
    );
    let mut app = TuiApp::new(reader.index().stats()?, seed);
    app.refresh_detail(&reader).await;
    let shown = screen(&app, 120, 25)?;
    assert!(
        shown.contains("Prototype 001") && !shown.contains("Prototype 002"),
        "{shown}"
    );
    let empty = library(0)?;
    let other = gateway(&empty.path("home"))?;
    app.refresh(&other, Refresh::None).await;
    let shown = screen(&app, 120, 25)?;
    assert!(
        !shown.contains("Prototype") && !shown.contains("2 searchable"),
        "{shown}"
    );
    Ok(())
}

#[tokio::test]
async fn v2_previews_escape_terminal_controls_without_migrating_the_index() -> TestResult {
    let cli = library(51)?;
    let path = cli.path("home/index.sqlite");
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch("DROP TABLE events_fts; DROP TABLE event_fts_map; PRAGMA user_version=2;")?;
    db.execute(
        "UPDATE cases SET sanitized_excerpt=?1 WHERE case_id='sample-051'",
        ["Atlas\x1b[2J\u{202e}end\nnext"],
    )?;
    drop(db);
    let before = std::fs::read(&path)?;
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    app.refresh_from_gateway(&reader).await;
    press(&mut app, '/');
    let next = key(&mut app, KeyCode::PageDown);
    app.refresh(&reader, next).await;
    let shown = screen(&app, 120, 25)?;
    assert!(
        shown.contains("51/51") && shown.contains("Atlas�[2J�end next"),
        "{shown}"
    );
    assert!(!shown.contains(['\x1b', '\u{202e}']) && !shown.contains("Restricted sample"));
    drop(reader);
    assert!(
        std::fs::read(&path)? == before,
        "v2 index changed while browsing"
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn replacing_the_index_invalidates_cached_rows_and_future_reads() -> TestResult {
    let cli = super::CliFixture::uploaded()?;
    let path = cli.path("home/index.sqlite");
    let replacement = path.with_extension("next");
    // Match the file length and timestamp to rule out accidental change detection.
    rusqlite::Connection::open(&path)?.pragma_update(None, "journal_mode", "DELETE")?;
    std::fs::copy(&path, &replacement)?;
    let db = rusqlite::Connection::open(&replacement)?;
    db.execute("UPDATE revisions SET sensitivity='secret'", [])?;
    drop(db);
    let meta = path.metadata()?;
    std::fs::File::options()
        .write(true)
        .open(&replacement)?
        .set_modified(meta.modified()?)?;
    assert_eq!(meta.len(), replacement.metadata()?.len());
    assert_eq!(meta.modified()?, replacement.metadata()?.modified()?);
    let reader = gateway(&cli.path("home"))?;
    let mut app = TuiApp::new(reader.index().stats()?, Vec::new());
    press(&mut app, '/');
    let edit = press(&mut app, 'T');
    app.refresh(&reader, edit).await;
    let clear = key(&mut app, KeyCode::Backspace);
    app.refresh(&reader, clear).await;
    assert!(screen(&app, 120, 25)?.contains(super::CASE));
    std::fs::rename(replacement, &path)?;
    for code in [KeyCode::Home, KeyCode::Enter, KeyCode::Char('r')] {
        let action = key(&mut app, code);
        app.refresh(&reader, action).await;
        let shown = screen(&app, 120, 25)?;
        assert!(
            app.hits.is_empty()
                && !shown.contains(super::CASE)
                && !shown.contains("Fix TLS")
                && shown.contains("reopen"),
            "{shown}"
        );
    }
    assert!(!cli.path(&format!("home/cache/{}", super::CASE)).exists());
    let fresh = gateway(&cli.path("home"))?;
    assert_eq!(fresh.search_cases(&SearchQuery::default())?.len(), 0);
    Ok(())
}
