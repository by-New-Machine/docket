use docket_gateway::{ReadCaseRequest, ReadCaseResponse};
use docket_improve::{ModelCatalog, format_usd_micros};
use docket_index::{IndexReader, IndexedRevisionRecord, ReadOnlySqliteIndex, SearchHit};
use docket_spec::{
    Actor, CaseCard, EventSpan, EventType, HexDigest64, OutcomeOrigin, ReadView, RevisionNumber,
};
use docket_vault::SanitizedVaultReader;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use std::fmt::Write;
use std::sync::OnceLock;

use super::render::{ACCENT, ALERT, DIM, GOOD, TEXT};
use super::{DetailState, DetailTab, Reader, TuiApp};
use crate::commands::classification_label;
use crate::gc::visible_gc;
use crate::terminal_field as clean;

impl DetailTab {
    pub(super) const fn page_size(self) -> u32 {
        match self {
            Self::Blob => 8192,
            _ => 40,
        }
    }
}

fn tag(text: &str, color: Color) -> Span<'static> {
    Span::styled(clean(text), Style::new().fg(color).bold())
}

fn row(label: &str, value: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<11}"), DIM),
        Span::styled(clean(value), TEXT),
    ])
}

fn section(lines: &mut Vec<Line<'static>>, title: &str, items: &[String], color: Color) {
    if items.is_empty() {
        return;
    }
    lines.push(Line::default());
    lines.push(Line::from(tag(title, color)));
    for item in items {
        lines.push(Line::from(vec![
            Span::styled("• ", color),
            Span::raw(clean(item)),
        ]));
    }
}

fn embedded_catalog() -> Option<&'static ModelCatalog> {
    static CATALOG: OnceLock<Option<ModelCatalog>> = OnceLock::new();
    CATALOG
        .get_or_init(|| ModelCatalog::embedded().ok())
        .as_ref()
}

fn preview(hit: &SearchHit, staged: bool) -> DetailState {
    let mut lines = Vec::new();
    // Search owns the scroll keys. Keep the match above a long title.
    if !hit.snippet.trim().is_empty() {
        lines.push(Line::from(clean(&hit.snippet)));
        lines.push(Line::default());
    }
    lines.extend([
        Line::from(tag(&hit.title, TEXT)),
        row("Case", hit.case_id.as_str()),
        row("Repository", hit.repo_id.as_deref().unwrap_or("—")),
        row("Updated", &hit.updated_at),
        Line::default(),
    ]);
    let label = if staged {
        lines.push(Line::from(format!(
            "Staged only. Run docket upload-and-verify {} to read this case.",
            hit.case_id
        )));
        "Staged"
    } else {
        "Preview"
    };
    DetailState::Card {
        caption: format!("{label} · r{}", hit.revision.get()),
        lines,
    }
}

fn observations(case: &CaseCard) -> Vec<Line<'static>> {
    let Some(evidence) = &case.evidence else {
        return vec![
            row("Label", &case.outcome),
            row("Checks", "Not recorded in this card"),
        ];
    };
    let source = match evidence.outcome_origin {
        OutcomeOrigin::SessionStatus => "Session status",
        OutcomeOrigin::AdapterInferred => "Inferred by adapter",
        OutcomeOrigin::PluginReported => "Plugin report",
        OutcomeOrigin::PluginDefault => "Plugin default",
        OutcomeOrigin::Unknown => "Source unknown",
    };
    let label = row("Label", &format!("{} · {source}", case.outcome));
    let checks = &evidence.checks;
    let Some(links) = crate::commands::checked_recent_links(checks)
        .filter(|_| checks.attempts <= case.metrics.event_count)
    else {
        return vec![label, row("Checks", "Unavailable (inconsistent card)")];
    };
    if checks.attempts == 0 {
        return vec![label, row("Checks", "No recognized checks")];
    }

    let results = format!(
        "{} passed · {} failed · {} unknown",
        checks.passed, checks.failed, checks.unknown
    );
    let unit = if links.retries == 1 {
        "retry"
    } else {
        "retries"
    };
    let retries = format!("{} {unit} · {} recovered", links.retries, links.recoveries);
    let retained = checks.recent.len();
    if checks.attempts > retained as u64 {
        return vec![
            label,
            row(
                "Checks",
                &format!("{} attempts · {results}", checks.attempts),
            ),
            row(&format!("Last {retained}"), &retries),
        ];
    }
    let summary = if links.retries > 0 {
        format!("{results} · {retries}")
    } else {
        results
    };
    vec![label, row("Checks", &summary)]
}

fn card(
    body: &str,
    record: &IndexedRevisionRecord,
    matched: Option<&str>,
) -> Result<Vec<Line<'static>>, String> {
    let case: CaseCard = serde_json::from_str(body).map_err(|_| "Invalid sanitized card.")?;
    let badge = classification_label(record.classification);
    let mut lines = vec![
        Line::from(tag(&case.title, TEXT)),
        Line::from(vec![
            tag(&format!("[{badge}]"), ACCENT),
            Span::raw(format!("   {}", case.case_id)),
        ]),
    ];
    if let Some(snippet) = matched.filter(|text| !text.trim().is_empty()) {
        lines.push(row("Match", snippet));
    }
    lines.extend(observations(&case));
    lines.push(row("Repository", case.repo_id.as_deref().unwrap_or("—")));
    if !case.stack.is_empty() {
        lines.push(row("Stack", &case.stack.join(" · ")));
    }
    if !case.error_tags.is_empty() {
        lines.push(row("Errors", &case.error_tags.join(" · ")));
    }
    let metrics = &case.metrics;
    let duration = if metrics.duration_sec >= 60 {
        format!(
            "{}m {:02}s",
            metrics.duration_sec / 60,
            metrics.duration_sec % 60
        )
    } else {
        format!("{}s", metrics.duration_sec)
    };
    lines.push(row(
        "Activity",
        &format!("{} events · {duration}", metrics.event_count),
    ));
    let estimate = embedded_catalog().map(|catalog| catalog.estimate_card_cost(&case));
    let models_display = estimate
        .as_ref()
        .filter(|e| !e.canonical_models.is_empty())
        .map(|e| e.canonical_models.join(" · "))
        .or_else(|| (!case.metrics.models.is_empty()).then(|| case.metrics.models.join(" · ")));
    if let Some(models) = models_display {
        let mut label = models;
        if let Some(ctx) = estimate.as_ref().and_then(|e| e.min_context_window_tokens) {
            let _ = write!(label, " ({}k ctx)", ctx / 1_000);
        }
        lines.push(row("Models", &label));
    }
    if let Some(cost) = estimate.as_ref().and_then(|e| e.estimated_cost_micros) {
        let mut summary = format_usd_micros(cost);
        if let Some(tokens) = case.metrics.total_tokens {
            let _ = write!(summary, " · {tokens} tokens");
        }
        lines.push(row("Est. cost", &summary));
    }
    if !case.goal.is_empty() && case.goal != case.title {
        lines.push(row("Goal", &case.goal));
    }
    section(&mut lines, "Recorded answer", &case.what_worked, ACCENT);
    section(&mut lines, "Dead ends", &case.dead_ends, ALERT);
    section(
        &mut lines,
        "Recorded commands",
        &case.verification_commands,
        ACCENT,
    );
    Ok(lines)
}

fn heading(event: &EventSpan) -> Line<'static> {
    let (actor, color) = match event.actor {
        Actor::Assistant => ("Assistant", ACCENT),
        Actor::User => ("User", GOOD),
        Actor::Tool => ("Tool", Color::LightMagenta),
        Actor::System => ("System", DIM),
    };
    let kind = match event.event_type {
        EventType::Message => "",
        EventType::ToolCall => "call",
        EventType::ToolResult => "result",
        EventType::Error => "error",
        EventType::Compaction => "compaction",
    };
    let time = event
        .ts
        .split_once('T')
        .and_then(|(_, clock)| clock.get(..8))
        .unwrap_or(&event.ts);
    let mut parts = vec![
        Span::styled(format!("{:>3}  {}  ", event.seq, clean(time)), DIM),
        tag(actor, color),
    ];
    for field in [kind, event.tool_name.as_deref().unwrap_or("")] {
        if !field.is_empty() {
            parts.push(Span::raw(format!("  {}", clean(field))));
        }
    }
    if let Some(code) = event.exit_code {
        parts.push(tag(
            &format!("  exit {code}"),
            if code == 0 { GOOD } else { ALERT },
        ));
    }
    if let Some(digest) = &event.blob_ref {
        parts.push(tag(
            &format!("  5 Blob · {}", &digest.as_str()[..10]),
            ACCENT,
        ));
    }
    Line::from(parts)
}

fn timeline(body: &str, compact: bool, caption: &mut String) -> Result<Vec<Line<'static>>, String> {
    let mut lines = Vec::new();
    // Historical cards could include tool replies. Count only the visible page.
    let mut calls = 0_usize;
    for line in body.lines() {
        let event: EventSpan =
            serde_json::from_str(line).map_err(|_| "Invalid sanitized event.")?;
        calls += usize::from(event.is_tool_invocation());
        lines.push(heading(&event));
        if compact {
            let mut chars = event.content.chars();
            let preview = clean(&chars.by_ref().take(120).collect::<String>());
            let more = if chars.next().is_some() { "…" } else { "" };
            lines.push(Line::from(format!("  │  {preview}{more}")));
        } else {
            lines.extend(event.content.lines().map(|line| Line::from(clean(line))));
            lines.push(Line::default());
        }
    }
    let label = if calls == 1 { "call" } else { "calls" };
    let _ = write!(caption, " · {calls} {label} on page");
    Ok(lines)
}

fn gc(index: &ReadOnlySqliteIndex) -> Result<DetailState, String> {
    let report = visible_gc(index)?;
    let mut lines = vec![
        Line::from(tag("Dry run · deletion locked", ALERT)),
        Line::from(format!(
            "{} visible artifacts · {} bytes · 0 eligible",
            report.candidate_count, report.total_bytes_inspected
        )),
    ];
    for item in report.candidates {
        lines.push(Line::default());
        lines.push(Line::from(tag(
            &format!("{} · r{} · {}", item.case_id, item.revision, item.source),
            ACCENT,
        )));
        lines.push(row("State", &item.state));
        lines.push(row("Blockers", &item.block_reasons.join(" · ")));
    }
    Ok(DetailState::GcPreview(lines))
}

fn blobs(record: &IndexedRevisionRecord) -> Vec<HexDigest64> {
    record
        .sanitized_objects
        .keys()
        .filter_map(|path| {
            let raw = path
                .as_str()
                .strip_prefix("sanitized/blobs/")?
                .strip_suffix(".txt")?;
            HexDigest64::parse("sha256", raw).ok()
        })
        .collect()
}

fn page_detail(
    app: &TuiApp,
    response: &ReadCaseResponse,
    record: &IndexedRevisionRecord,
    blob: usize,
    refs: &[HexDigest64],
    hit: &SearchHit,
) -> Result<DetailState, String> {
    let tab = app.tab;
    let mut caption = format!("Archived r{}", response.revision.get());
    if response.revision != hit.revision {
        let _ = write!(caption, " · indexed r{}", hit.revision.get());
    }
    let lines = match tab {
        DetailTab::Card => {
            let matched = (!app.query.trim().is_empty() && hit.revision == response.revision)
                .then_some(hit.snippet.as_str());
            card(&response.content, record, matched)?
        }
        DetailTab::Events | DetailTab::Outline => {
            timeline(&response.content, tab == DetailTab::Outline, &mut caption)?
        }
        DetailTab::Blob => {
            let _ = write!(
                caption,
                " · Blob {}/{} · {}",
                blob + 1,
                refs.len(),
                &refs[blob].as_str()[..10]
            );
            response
                .content
                .lines()
                .map(|line| Line::from(clean(line)))
                .collect()
        }
        DetailTab::GcDryRun => return Err("Use the GC preview instead.".into()),
    };
    if let Some(page) = &response.page
        && page.total > 0
    {
        let _ = write!(
            caption,
            " · {}–{} of {}",
            page.offset + 1,
            page.offset + page.returned,
            page.total
        );
        if page.has_more || page.offset > 0 {
            caption.push_str(" · ← →");
        }
    }
    match (tab, response.page) {
        (DetailTab::Blob, Some(page)) => Ok(DetailState::Blob {
            caption,
            lines,
            page,
            blob_count: refs.len(),
        }),
        (DetailTab::Blob, None) => Err("Blob view response is missing pagination metadata.".into()),
        (_, Some(page)) => Ok(DetailState::Paged {
            caption,
            lines,
            page,
        }),
        (_, None) => Ok(DetailState::Card { caption, lines }),
    }
}

pub(super) async fn load<V: SanitizedVaultReader + 'static>(
    app: &TuiApp,
    reader: &Reader<V>,
) -> Result<DetailState, String> {
    let view = match app.tab {
        DetailTab::GcDryRun => return gc(reader.index()),
        DetailTab::Card => ReadView::Card,
        DetailTab::Outline | DetailTab::Events => ReadView::Events,
        DetailTab::Blob => ReadView::Blob,
    };
    let Some(hit) = app.selected_hit() else {
        return Ok(if app.stats.total_cases == 0 {
            DetailState::Onboarding
        } else {
            DetailState::EmptySearch
        });
    };
    let case = reader
        .index()
        .get_case(&hit.case_id)
        .map_err(|_| "Cannot read the case index.")?
        .filter(|case| case.latest_revision == hit.revision && !case.classification.is_vault_only())
        .ok_or("Case is no longer searchable. Press r to reload.")?;
    if app.is_searching() {
        return Ok(preview(hit, false));
    }
    let Some(number) = case.latest_verified_revision else {
        return Ok(preview(hit, true));
    };
    let revision = RevisionNumber::new(number).map_err(|_| "Invalid revision number.")?;
    let record = reader
        .index()
        .get_revision(&hit.case_id, Some(revision))
        .map_err(|_| "Cannot read revision metadata.")?
        .filter(|r| !r.classification.is_vault_only())
        .ok_or("This revision is unavailable.")?;
    let refs = if view == ReadView::Blob {
        let refs = blobs(&record);
        if refs.is_empty() {
            return Ok(DetailState::Card {
                caption: String::new(),
                lines: vec![Line::from("No offloaded text blobs in this revision.")],
            });
        }
        refs
    } else {
        Vec::new()
    };
    let blob = app.blob.min(refs.len().saturating_sub(1));
    let response = reader
        .read_case_unframed(&ReadCaseRequest {
            case_id: hit.case_id.clone(),
            revision: Some(revision),
            view,
            offset: app.offset,
            limit: app.tab.page_size(),
            blob_ref: refs.get(blob).cloned(),
        })
        .await
        .map_err(|_| "Unable to read verified content. Check the vault with docket doctor.")?;
    page_detail(app, &response, &record, blob, &refs, hit)
}

#[cfg(test)]
mod tests {
    use super::{CaseCard, observations};
    use serde_json::json;

    #[test]
    fn inconsistent_check_counts_do_not_present_a_pass_or_failure()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut card: CaseCard = serde_json::from_str(include_str!(
            "../../../../fixtures/t3-codex-basic/expected/card.json"
        ))?;
        card.evidence = Some(serde_json::from_value(json!({
            "outcome_origin": "plugin_reported",
            "checks": {"attempts": 1, "passed": 1, "failed": 0, "unknown": 0,
                "retries": 0, "recoveries": 0, "last_result": "passed", "tests_passed": true,
                "recent": [{"call_seq": 1, "result_seq": 2, "basis": "plugin_exit_code",
                            "result": "passed", "retry_of": null}]}
        }))?);
        let lines = observations(&card);
        let (label, checks) = (&lines[0], &lines[1]);
        assert!(label.to_string().contains("Plugin report"));
        assert!(checks.to_string().contains("1 passed"));
        for (passed, failed, events) in [(2, 0, 2), (0, 1, 2), (1, 0, 0)] {
            let counts = &mut card.evidence.as_mut().ok_or("missing evidence")?.checks;
            counts.passed = passed;
            counts.failed = failed;
            card.metrics.event_count = events;
            let lines = observations(&card);
            let (label, checks) = (&lines[0], &lines[1]);
            assert!(label.to_string().contains("Plugin report"));
            assert!(checks.to_string().contains("Unavailable"), "{checks}");
        }
        card.evidence = None;
        assert!(observations(&card)[1].to_string().contains("Not recorded"));
        Ok(())
    }

    fn chain(attempts: u64) -> Result<CaseCard, Box<dyn std::error::Error>> {
        let mut card: CaseCard = serde_json::from_str(include_str!(
            "../../../../fixtures/t3-codex-basic/expected/card.json"
        ))?;
        let start = attempts.saturating_sub(docket_spec::RECENT_CHECK_LIMIT as u64) + 1;
        let recent = (start..=attempts)
            .map(|seq| {
                json!({"call_seq": seq, "result_seq": seq, "basis": "exit_code",
                       "result": if seq == 1 { "failed" } else { "passed" },
                       "retry_of": (seq > 1).then_some(seq - 1)})
            })
            .collect::<Vec<_>>();
        card.metrics.event_count = attempts;
        card.evidence = Some(serde_json::from_value(json!({
            "outcome_origin": "session_status",
            "checks": {"attempts": attempts, "passed": attempts - 1, "failed": 1, "unknown": 0,
                "retries": attempts - 1, "recoveries": 1, "last_result": "passed",
                "tests_passed": false, "recent": recent}
        }))?);
        Ok(card)
    }

    fn displayed(card: &CaseCard) -> String {
        observations(card)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn only_links_with_both_attempts_in_the_last_sixteen_are_shown()
    -> Result<(), Box<dyn std::error::Error>> {
        let exact = displayed(&chain(16)?);
        assert!(exact.contains("15 retries · 1 recovered"), "{exact}");
        assert!(!exact.contains("Last 16"));
        for attempts in [17, 35] {
            let text = displayed(&chain(attempts)?);
            assert!(
                text.contains(&format!(
                    "{attempts} attempts · {} passed · 1 failed · 0 unknown",
                    attempts - 1
                )),
                "{text}"
            );
            assert!(text.contains("Last 16 15 retries · 0 recovered"), "{text}");
            assert!(!text.contains("1 recovered"), "{text}");
        }
        Ok(())
    }

    #[test]
    fn a_claim_about_hidden_recoveries_is_never_displayed_as_an_observed_link()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut card = chain(19)?;
        let c = &mut card.evidence.as_mut().ok_or("missing evidence")?.checks;
        c.passed = 16;
        c.failed = 3;
        c.retries = 3;
        c.recoveries = 2;
        for check in &mut c.recent {
            check.retry_of = None;
        }
        // 4 retries 1 and fails, 5 retries 3 and passes. The only possible
        // earlier retry is 2 -> 3. It cannot recover along with 3 -> 5.
        c.recent[0].result = docket_spec::CheckResult::Failed;
        c.recent[0].retry_of = std::num::NonZeroU64::new(1);
        c.recent[1].retry_of = std::num::NonZeroU64::new(3);
        let text = displayed(&card);
        assert!(
            text.contains("19 attempts · 16 passed · 3 failed · 0 unknown"),
            "{text}"
        );
        assert!(text.contains("Last 16 0 retries · 0 recovered"), "{text}");
        assert!(!text.contains("2 recovered"), "{text}");
        // A visible failed predecessor changes the displayed count.
        card.evidence
            .as_mut()
            .ok_or("missing evidence")?
            .checks
            .recent[1]
            .retry_of = std::num::NonZeroU64::new(4);
        let text = displayed(&card);
        assert!(text.contains("Last 16 1 retry · 1 recovered"), "{text}");
        Ok(())
    }
}
