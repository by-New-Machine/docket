use docket_index::{IndexReader, IndexWriter, SearchQuery, SqliteIndex};
use docket_spec::{DataRights, Sensitivity};
use rusqlite::Connection;
use tempfile::TempDir;

use super::{TestResult, sample_write};

#[test]
fn stable_pages_apply_after_filters_for_ranked_unranked_and_list_queries() -> TestResult {
    let temp = TempDir::new()?;
    let path = temp.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let old: SearchQuery = serde_json::from_str(r#"{"query":"matching","limit":1}"#)?;
    assert_eq!(old.offset, 0);
    for id in ["case-d", "case-c", "case-a", "case-b"] {
        // The excluded row ranks first, so limiting before filtering would
        // also drop the first valid hit from the page.
        let (title, tags) = if id == "case-a" {
            ("matching matching matching", &["other", "other"])
        } else {
            ("matching", &["tls", "tls"])
        };
        index.record_distilled_revision(&sample_write(
            id,
            1,
            DataRights::OwnOpen,
            Sensitivity::Normal,
            title,
            tags,
        )?)?;
    }
    assert_eq!(index.list_cases(2)?, index.list_cases_paged(2, 0)?);
    let second = index.list_cases_paged(2, 2)?;
    assert_eq!(second.len(), 2);
    assert_eq!(second[0].case_id.as_str(), "case-c");
    assert_eq!(second[1].case_id.as_str(), "case-d");
    for query in ["matching", ""] {
        let mut q = SearchQuery {
            query: query.into(),
            error_tag: Some("tls".into()),
            outcome: Some("success".into()),
            repo_id: Some("github.com/acme/demo".into()),
            date_from: Some("2026-12-03".into()),
            date_to: Some("2026-12-04".into()),
            ..old.clone()
        };
        for (page, id) in ["case-b", "case-c", "case-d"].into_iter().enumerate() {
            q.offset = u32::try_from(page)?;
            let hits = index.search_fts(&q)?;
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].case_id.as_str(), id);
        }
        q.offset = u32::MAX;
        assert_eq!(index.search_fts(&q)?, []);
    }
    Ok(())
}

#[test]
fn normalized_tags_drive_search_and_newer_cards_replace_only_their_own_terms() -> TestResult {
    let temp = TempDir::new()?;
    let path = temp.path().join("index.sqlite");
    let index = SqliteIndex::open(&path)?;
    let db = Connection::open(&path)?;
    for (id, revision, tag) in [
        ("alpha", 2, "old"),
        ("bravo", 1, "keep"),
        ("alpha", 3, "new"),
        ("alpha", 1, "older"),
    ] {
        index.record_distilled_revision(&sample_write(
            id,
            revision,
            DataRights::OwnOpen,
            Sensitivity::Normal,
            tag,
            &[tag, tag],
        )?)?;
    }
    db.execute_batch("UPDATE cases SET error_tags_json='[]' WHERE case_id='alpha'")?;
    for query in ["", "new"] {
        let hits = index.search_fts(&SearchQuery {
            query: query.into(),
            error_tag: Some("new".into()),
            ..SearchQuery::default()
        })?;
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].case_id.as_str(), "alpha");
    }
    for old in ["old", "older"] {
        let hits = index.search_fts(&SearchQuery {
            query: old.into(),
            ..SearchQuery::default()
        })?;
        assert_eq!(hits, []);
    }
    let tags = db
        .prepare("SELECT tag FROM case_error_tags ORDER BY tag")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(tags, ["keep", "new"]);
    Ok(())
}

fn seed_keyset_fixture(index: &SqliteIndex) -> TestResult {
    for i in (0..17_u32).rev() {
        let id = format!("case-{i:02}");
        let rights = if i % 5 == 0 {
            DataRights::ClientNda
        } else if i % 2 == 0 {
            DataRights::OwnPrivate
        } else {
            DataRights::OwnOpen
        };
        let sensitivity = if rights == DataRights::ClientNda {
            Sensitivity::Secret
        } else {
            Sensitivity::Normal
        };
        let rev_count = if i % 3 == 0 { 2 } else { 1 };
        for rev in 1..=rev_count {
            index.record_distilled_revision(&sample_write(
                &id,
                rev,
                rights,
                sensitivity,
                &format!("title-{i}-{rev}"),
                &["tag"],
            )?)?;
        }
    }
    Ok(())
}

#[test]
fn keyset_case_and_revision_queries_match_full_listings() -> TestResult {
    use docket_spec::{CaseId, RevisionNumber};

    let temp = TempDir::new()?;
    let index = SqliteIndex::open(&temp.path().join("index.sqlite"))?;
    seed_keyset_fixture(&index)?;

    let mut expected_cases = index.list_cases(100)?;
    expected_cases.sort_by(|a, b| a.case_id.cmp(&b.case_id));
    let mut keyset_cases = Vec::new();
    let mut cursor: Option<CaseId> = None;
    loop {
        let page = index.list_cases_after(cursor.as_ref(), 4)?;
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 4);
        cursor = page.last().map(|c| c.case_id.clone());
        keyset_cases.extend(page);
    }
    assert_eq!(keyset_cases, expected_cases);

    let expected_revs = index.list_all_revisions()?;
    let mut keyset_revs = Vec::new();
    let mut rev_cursor: Option<(CaseId, RevisionNumber)> = None;
    loop {
        let cursor_ref = rev_cursor.as_ref().map(|(c, r)| (c, *r));
        let page = index.list_revisions_after(cursor_ref, 5)?;
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 5);
        rev_cursor = page.last().map(|r| (r.case_id.clone(), r.revision));
        keyset_revs.extend(page);
    }
    assert_eq!(keyset_revs, expected_revs);

    let multi = CaseId::parse("case-03")?;
    let revs_for_multi = index.list_revisions_for_case(&multi)?;
    assert_eq!(
        revs_for_multi
            .iter()
            .map(|r| r.revision.get())
            .collect::<Vec<_>>(),
        [1, 2]
    );
    assert!(index.has_revision(&multi, RevisionNumber::new(1)?)?);
    assert!(index.has_revision(&multi, RevisionNumber::new(2)?)?);
    assert!(!index.has_revision(&multi, RevisionNumber::new(3)?)?);
    Ok(())
}

#[test]
fn keyset_card_watermark_and_policy_queries_match_full_listings() -> TestResult {
    use docket_index::SearchableCardSource;
    use docket_spec::CaseId;

    let temp = TempDir::new()?;
    let index = SqliteIndex::open(&temp.path().join("index.sqlite"))?;
    seed_keyset_fixture(&index)?;

    let open_only = [DataRights::OwnOpen];
    let expected_cards =
        index.list_searchable_cards(Some(&open_only), Some("github.com/acme/demo"))?;
    let mut keyset_cards = Vec::new();
    let mut card_cursor: Option<CaseId> = None;
    loop {
        let page = index.list_searchable_cards_after(
            card_cursor.as_ref(),
            3,
            Some(&open_only),
            Some("github.com/acme/demo"),
        )?;
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 3);
        card_cursor = page.last().map(|c| c.case_id.clone());
        keyset_cards.extend(page);
    }
    assert_eq!(keyset_cards, expected_cards);
    assert_ne!(keyset_cards.len(), 0);
    let first_id = &keyset_cards[0].case_id;
    assert_eq!(
        index.get_searchable_card_for_repo(
            first_id,
            Some(&open_only),
            Some("github.com/acme/demo")
        )?,
        Some(keyset_cards[0].clone())
    );
    assert_eq!(
        index.get_searchable_card_for_repo(first_id, Some(&open_only), Some("other/repo"))?,
        None
    );

    let expected_watermarks = index.list_latest_artifact_watermarks()?;
    let mut keyset_watermarks = Vec::new();
    let mut wm_cursor: Option<CaseId> = None;
    loop {
        let page = index.list_latest_artifact_watermarks_after(wm_cursor.as_ref(), 3)?;
        if page.is_empty() {
            break;
        }
        wm_cursor = page.last().map(|w| w.case_id.clone());
        keyset_watermarks.extend(page);
    }
    assert_eq!(keyset_watermarks, expected_watermarks);

    let expected_policies = index.list_case_policies()?;
    let mut keyset_policies = std::collections::BTreeMap::new();
    let mut pol_cursor: Option<CaseId> = None;
    loop {
        let page = index.list_case_policies_after(pol_cursor.as_ref(), 4)?;
        if page.is_empty() {
            break;
        }
        pol_cursor = page.keys().next_back().cloned();
        keyset_policies.extend(page);
    }
    assert_eq!(keyset_policies, expected_policies);
    Ok(())
}
