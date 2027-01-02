use bytes::Bytes;
use docket_index::{
    EventSearchHit, EventSearchQuery, IndexReader, IndexedRevisionRecord, SearchHit, SearchQuery,
    SecureCache,
};
use docket_spec::{
    CaseId, Classification, EventSpan, HexDigest64, ReadView, RevisionNumber, SafeRelPath,
    UntrustedFramePage, wrap_untrusted_case_data, wrap_untrusted_case_data_paged,
};
use docket_vault::{
    BoxFuture, DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedKeyRing, SanitizedVaultReader,
    open_sanitized_object,
};

use crate::{FetchSource, Gateway, GatewayDeps, GatewayError, ReadCaseRequest, ReadCaseResponse};

const MAX_EVENTS_LIMIT: u32 = 200;
pub(crate) const MAX_BLOB_CHARS: u32 = 64 * 1024;

#[derive(Debug)]
pub struct AgentReadGateway<I, V, K>
where
    I: IndexReader,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    deps: GatewayDeps<I, V, K>,
    cache: SecureCache,
}

impl<I, V, K> AgentReadGateway<I, V, K>
where
    I: IndexReader,
    V: SanitizedVaultReader,
    K: SanitizedKeyRing,
{
    #[must_use]
    pub fn new(deps: GatewayDeps<I, V, K>, cache: SecureCache) -> Self {
        Self { deps, cache }
    }

    #[must_use]
    pub fn index(&self) -> &I {
        &self.deps.index
    }

    #[must_use]
    pub fn cache(&self) -> &SecureCache {
        &self.cache
    }

    fn check_access(
        &self,
        case_id: &CaseId,
        classification: Classification,
    ) -> Result<(), GatewayError> {
        if classification.is_vault_only() {
            let _ = self.cache.purge_case(case_id);
            return Err(GatewayError::AccessDenied(
                "case is restricted to vault_only (client_nda or secret)",
            ));
        }
        Ok(())
    }

    fn authorized_revision(
        &self,
        request: &ReadCaseRequest,
    ) -> Result<IndexedRevisionRecord, GatewayError> {
        let case_id = &request.case_id;
        let not_found = || GatewayError::NotFound(case_id.as_str().to_owned());
        let index = &self.deps.index;
        let case = index.get_case(case_id)?.ok_or_else(not_found)?;
        self.check_access(case_id, case.classification)?;

        let number = match (request.revision, case.latest_verified_revision) {
            (Some(explicit), _) => explicit,
            (None, Some(verified)) => RevisionNumber::new(verified)?,
            (None, None) => case.latest_revision,
        };
        let revision = index
            .get_revision(case_id, Some(number))?
            .ok_or_else(not_found)?;
        let effective = case
            .classification
            .ratchet(revision.classification)
            .ratchet(revision.original_classification);
        self.check_access(case_id, effective)?;
        Ok(revision)
    }

    fn reverify_access(
        &self,
        case_id: &CaseId,
        revision: RevisionNumber,
    ) -> Result<(), GatewayError> {
        let index = &self.deps.index;
        let Some(case) = index.get_case(case_id)? else {
            let _ = self.cache.purge_case(case_id);
            return Err(GatewayError::NotFound(case_id.as_str().to_owned()));
        };
        self.check_access(case_id, case.classification)?;
        let Some(rev) = index.get_revision(case_id, Some(revision))? else {
            let _ = self.cache.purge_case(case_id);
            return Err(GatewayError::NotFound(case_id.as_str().to_owned()));
        };
        let effective = case
            .classification
            .ratchet(rev.classification)
            .ratchet(rev.original_classification);
        self.check_access(case_id, effective)
    }

    async fn verified_payload(
        &self,
        record: &IndexedRevisionRecord,
        rel: &SafeRelPath,
        expected_sha: Option<&HexDigest64>,
    ) -> Result<(Bytes, FetchSource), GatewayError> {
        if !rel.is_agent_readable_layer() {
            return Err(GatewayError::AccessDenied(
                "path outside agent-readable sanitized/distilled layers is forbidden",
            ));
        }

        let Some(expected_b3) = record.sanitized_objects.get(rel) else {
            return Err(GatewayError::NotFound(format!(
                "{} missing {}",
                record.case_id.as_str(),
                rel.as_str()
            )));
        };

        if let Some(cached) = self.cache.read_verified(
            &record.case_id,
            record.revision,
            rel,
            Some(expected_b3),
            expected_sha,
        )? {
            return Ok((cached, FetchSource::CacheHit));
        }

        let ciphertext = self.deps.vault.get_sanitized_object(expected_b3).await?;
        let plain = open_sanitized_object(
            expected_b3,
            &ciphertext,
            &self.deps.key_ring,
            DEFAULT_MAX_DECOMPRESSED_BYTES,
        )?;
        self.reverify_access(&record.case_id, record.revision)?;
        self.cache.write_verified_atomic(
            &record.case_id,
            record.revision,
            rel,
            &plain,
            Some(expected_b3),
            expected_sha,
        )?;
        Ok((plain, FetchSource::VaultObject))
    }

    /// Returns the bounded sanitized body for a human UI. Use [`Gateway::read_case`] for agents.
    pub async fn read_case_unframed(
        &self,
        request: &ReadCaseRequest,
    ) -> Result<ReadCaseResponse, GatewayError> {
        let (rel, expected_sha) = target_rel_path(request)?;
        let record = self.authorized_revision(request)?;
        let (payload, fetch_source) = self.verified_payload(&record, &rel, expected_sha).await?;
        let (content, page) = render_view(request, &payload)?;

        Ok(ReadCaseResponse {
            case_id: record.case_id,
            revision: record.revision,
            view: request.view,
            fetch_source,
            redacted: true,
            page,
            content,
        })
    }
}

fn target_rel_path(
    req: &ReadCaseRequest,
) -> Result<(SafeRelPath, Option<&HexDigest64>), GatewayError> {
    if !matches!(req.view, ReadView::Blob) && req.blob_ref.is_some() {
        return Err(GatewayError::InvalidRequest(
            "blob_ref is only valid for blob view".to_owned(),
        ));
    }
    match req.view {
        ReadView::Card => Ok((SafeRelPath::parse("distilled/card.json")?, None)),
        ReadView::Outline | ReadView::Events => {
            Ok((SafeRelPath::parse("sanitized/events.jsonl")?, None))
        }
        ReadView::Blob => {
            let Some(blob_ref) = req.blob_ref.as_ref() else {
                return Err(GatewayError::InvalidRequest(
                    "blob view requires blob_ref sha256 digest".to_owned(),
                ));
            };
            let rel = SafeRelPath::parse(format!("sanitized/blobs/{}.txt", blob_ref.as_str()))?;
            Ok((rel, Some(blob_ref)))
        }
    }
}

fn format_outline_line(line: &str) -> Result<String, GatewayError> {
    let ev: EventSpan = serde_json::from_str(line)
        .map_err(|e| GatewayError::InvalidRequest(format!("corrupt event span json: {e}")))?;
    let preview = ev
        .content
        .chars()
        .take(140)
        .collect::<String>()
        .replace('\n', " ");
    let tool = ev
        .tool_name
        .as_deref()
        .map_or_else(String::new, |t| format!(" tool={t}"));
    let code = ev
        .exit_code
        .map_or_else(String::new, |c| format!(" exit={c}"));
    let blob = ev
        .blob_ref
        .as_ref()
        .map_or_else(String::new, |b| format!(" blob={}", &b.as_str()[..12]));
    Ok(format!(
        "#{} [{}] {}/{:?}/{:?}{}{}{} | {}",
        ev.seq, ev.ts, ev.source, ev.actor, ev.event_type, tool, code, blob, preview
    ))
}

fn collect_page<I: Iterator, C: FromIterator<I::Item>>(
    mut items: I,
    request: &ReadCaseRequest,
    max_limit: u32,
) -> (C, UntrustedFramePage) {
    let offset = usize::try_from(request.offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(request.limit.clamp(1, max_limit)).unwrap_or(usize::MAX);
    let skipped = items.by_ref().take(offset).count();
    let mut returned = 0;
    let body = items
        .by_ref()
        .take(limit)
        .inspect(|_| returned += 1)
        .collect();
    let remaining = items.count();
    let page = UntrustedFramePage {
        offset,
        returned,
        total: skipped + returned + remaining,
        has_more: remaining > 0,
    };
    (body, page)
}

fn is_non_blank_line(text: &str, start: usize, end: usize) -> bool {
    let bytes = &text.as_bytes()[start..end];
    let Some(&first) = bytes.first() else {
        return false;
    };
    // Fast path for typical JSONL lines starting with `{` or any printable ASCII byte.
    if first > b' ' && first < 0x80 {
        return true;
    }
    text.get(start..end)
        .is_some_and(|line| !line.trim().is_empty())
}

fn collect_event_page<'a>(
    text: &'a str,
    request: &ReadCaseRequest,
) -> (Vec<&'a str>, UntrustedFramePage) {
    let offset = usize::try_from(request.offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(request.limit.clamp(1, MAX_EVENTS_LIMIT)).unwrap_or(usize::MAX);
    let end_index = offset.saturating_add(limit);
    let bytes = text.as_bytes();
    let mut lines = Vec::with_capacity(limit.min(MAX_EVENTS_LIMIT as usize));
    let mut total = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let line_end = bytes[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(bytes.len(), |rel| pos + rel);
        if is_non_blank_line(text, pos, line_end) {
            if total >= offset && total < end_index {
                let slice_end = if line_end > pos && bytes[line_end - 1] == b'\r' {
                    line_end - 1
                } else {
                    line_end
                };
                if let Some(line) = text.get(pos..slice_end) {
                    lines.push(line);
                }
            }
            total += 1;
        }
        pos = if line_end < bytes.len() {
            line_end + 1
        } else {
            bytes.len()
        };
    }

    let returned = lines.len();
    let page = UntrustedFramePage {
        offset,
        returned,
        total,
        has_more: offset.saturating_add(returned) < total,
    };
    (lines, page)
}

fn collect_blob_page(text: &str, request: &ReadCaseRequest) -> (String, UntrustedFramePage) {
    if text.is_ascii() {
        let offset = usize::try_from(request.offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(request.limit.clamp(1, MAX_BLOB_CHARS)).unwrap_or(usize::MAX);
        let total = text.len();
        let start = offset.min(total);
        let end = start.saturating_add(limit).min(total);
        let body = text.get(start..end).unwrap_or_default().to_owned();
        let returned = end - start;
        let page = UntrustedFramePage {
            offset,
            returned,
            total,
            has_more: end < total,
        };
        return (body, page);
    }
    collect_page(text.chars(), request, MAX_BLOB_CHARS)
}

fn render_view(
    request: &ReadCaseRequest,
    payload: &[u8],
) -> Result<(String, Option<UntrustedFramePage>), GatewayError> {
    let text = std::str::from_utf8(payload)
        .map_err(|_| GatewayError::InvalidRequest("invalid UTF-8 in sanitized view".to_owned()))?;
    match request.view {
        ReadView::Card => Ok((text.to_owned(), None)),
        ReadView::Blob => {
            let (body, page) = collect_blob_page(text, request);
            Ok((body, Some(page)))
        }
        ReadView::Outline | ReadView::Events => {
            let (lines, page) = collect_event_page(text, request);
            let body = if request.view == ReadView::Outline {
                lines
                    .into_iter()
                    .map(format_outline_line)
                    .collect::<Result<Vec<_>, _>>()?
                    .join("\n")
            } else {
                lines.join("\n")
            };
            Ok((body, Some(page)))
        }
    }
}

impl<I, V, K> Gateway for AgentReadGateway<I, V, K>
where
    I: IndexReader + 'static,
    V: SanitizedVaultReader + 'static,
    K: SanitizedKeyRing + 'static,
{
    fn search_cases(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, GatewayError> {
        Ok(self.deps.index.search_fts(query)?)
    }

    fn search_events(&self, query: &EventSearchQuery) -> Result<Vec<EventSearchHit>, GatewayError> {
        Ok(self.deps.index.search_events(query)?)
    }

    fn read_case<'a>(
        &'a self,
        request: &'a ReadCaseRequest,
    ) -> BoxFuture<'a, Result<ReadCaseResponse, GatewayError>> {
        Box::pin(async move {
            let mut response = self.read_case_unframed(request).await?;
            response.content = match response.page {
                Some(page) => wrap_untrusted_case_data_paged(
                    &response.case_id,
                    response.revision,
                    response.view,
                    &response.content,
                    Some(page),
                ),
                None => wrap_untrusted_case_data(
                    &response.case_id,
                    response.revision,
                    response.view,
                    &response.content,
                ),
            };
            Ok(response)
        })
    }
}
