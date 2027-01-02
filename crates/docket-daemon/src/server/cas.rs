use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use bytes::Bytes;
use docket_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use docket_vault::{RefKey, ReplicationOutcome, StagedVaultFile, StagedVaultPath, VaultMeta};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;

use crate::{
    DaemonError, OpaqueCasStore,
    cas_store::{AGE_HEADER, MAX_META, MAX_PROOF_BYTES, check_key_binding},
    replicator,
};

use super::Shared;

type ObjectPath = Path<(KeyDomain, Blake3Digest)>;
type RevisionPath = Path<(CaseId, RevisionNumber)>;

const DEFAULT_REFS_PAGE_LIMIT: usize = 1_000;
const MAX_REFS_PAGE_LIMIT: usize = 10_000;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/v1/objects/{domain}/{digest}",
            get(get_object).head(head_object).put(put_object),
        )
        .route("/v1/refs/{case_id}/{revision}", get(get_ref).put(put_ref))
        .route("/v1/refs", get(list_refs))
        .route(
            "/v1/proofs/{case_id}/{revision}",
            get(get_proof).put(put_proof),
        )
        .route("/v1/replicate/{case_id}/{revision}", post(replicate))
        .route("/v1/{*unknown}", any(|| async { StatusCode::NOT_FOUND }))
        .route(
            "/v1/vault/meta",
            get(get_meta)
                .put(put_meta)
                .layer(DefaultBodyLimit::max(MAX_META)),
        )
}

async fn get_meta(State(state): State<Shared>) -> Result<Json<VaultMeta>, DaemonError> {
    state.run(OpaqueCasStore::get_vault_meta).await.map(Json)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataUpload {
    format_version: String,
    hash_algorithm: String,
    raw_recipient: String,
    sanitized_recipient: String,
}

async fn put_meta(State(state): State<Shared>, body: Bytes) -> Result<StatusCode, DaemonError> {
    let keys = state.sanitized_keys.clone();
    state
        .run(move |store| {
            if !body.trim_ascii_start().starts_with(b"{") {
                return Err(DaemonError::Invalid);
            }
            let upload: MetadataUpload =
                serde_json::from_slice(&body).map_err(DaemonError::Json)?;
            let meta = VaultMeta {
                format_version: upload.format_version,
                hash_algorithm: upload.hash_algorithm,
                raw_recipient: upload.raw_recipient,
                sanitized_recipient: upload.sanitized_recipient,
            };
            if let Some(keys) = keys {
                check_key_binding(&meta, &keys.recipient_string())?;
            }
            store.put_vault_meta(&meta)
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn stream_file(
    state: &Shared,
    open: impl FnOnce(&OpaqueCasStore) -> Result<(std::fs::File, u64), DaemonError> + Send + 'static,
) -> Result<Response, DaemonError> {
    let permit = state
        .transfers
        .clone()
        .try_acquire_owned()
        .map_err(|_| DaemonError::Unavailable)?;
    let (file, len) = state.run(open).await?;
    let file = tokio::fs::File::from_std(file).take(len);
    let stream = ReaderStream::with_capacity(file, 64 * 1024).map(move |chunk| {
        let _hold_until_body_drop = &permit;
        chunk
    });
    let headers = [
        (header::CONTENT_LENGTH, len.to_string()),
        (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
    ];
    Ok((headers, Body::from_stream(stream)).into_response())
}

async fn get_object(
    State(state): State<Shared>,
    Path((domain, digest)): ObjectPath,
) -> Result<Response, DaemonError> {
    stream_file(&state, move |s| s.open_object(domain, &digest)).await
}

async fn head_object(
    State(state): State<Shared>,
    Path((domain, digest)): ObjectPath,
) -> Result<Response, DaemonError> {
    let len = state.run(move |s| s.head_object(domain, &digest)).await?;
    Ok(match len {
        Some(size) => [(header::CONTENT_LENGTH, size.to_string())].into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    })
}

async fn stream_ciphertext_to_temp(
    state: &Shared,
    request: Request,
    cap: usize,
) -> Result<StagedVaultFile, DaemonError> {
    if let Some(len) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<u64>().ok())
        && len > cap as u64
    {
        return Err(DaemonError::TooLarge);
    }

    let mut stream = request.into_body().into_data_stream();
    let mut header_buf = [0_u8; AGE_HEADER.len()];
    let mut header_len = 0_usize;
    let mut total_len = 0_usize;
    // Tuple order `(File, StagedVaultPath)` ensures the file closes before unlink on drop.
    let mut staged: Option<(tokio::fs::File, StagedVaultPath)> = None;
    let mut deadline = tokio::time::Instant::now() + state.chunk_idle_timeout;

    loop {
        let next = tokio::time::timeout_at(deadline, stream.next())
            .await
            .map_err(|_| DaemonError::Timeout)?;
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|_| DaemonError::Invalid)?;
        if chunk.is_empty() {
            if tokio::time::Instant::now() >= deadline {
                return Err(DaemonError::Timeout);
            }
            continue;
        }
        deadline = tokio::time::Instant::now() + state.chunk_idle_timeout;
        let next_total = total_len
            .checked_add(chunk.len())
            .ok_or(DaemonError::TooLarge)?;
        if next_total > cap {
            return Err(DaemonError::TooLarge);
        }
        let mut remaining = chunk.as_ref();
        if header_len < AGE_HEADER.len() {
            let need = AGE_HEADER.len() - header_len;
            let take = need.min(remaining.len());
            if remaining[..take] != AGE_HEADER[header_len..header_len + take] {
                return Err(DaemonError::Invalid);
            }
            header_buf[header_len..header_len + take].copy_from_slice(&remaining[..take]);
            header_len += take;
            remaining = &remaining[take..];
        }
        total_len = next_total;
        if header_len == AGE_HEADER.len() && total_len > AGE_HEADER.len() {
            let (file, _) = if let Some(pair) = staged.as_mut() {
                pair
            } else {
                let created = state.run(OpaqueCasStore::create_staging_file).await?;
                let (std_file, path) = created.into_parts();
                let mut async_file = tokio::fs::File::from_std(std_file);
                async_file.write_all(&header_buf).await?;
                staged.insert((async_file, path))
            };
            if !remaining.is_empty() {
                file.write_all(remaining).await?;
            }
        }
    }

    let Some(mut pair) = staged else {
        return Err(DaemonError::Invalid);
    };
    pair.0.flush().await?;
    let staged_path = pair.1;
    let std_file = pair.0.into_std().await;
    Ok(StagedVaultFile::from_parts(std_file, staged_path))
}

async fn put_object(
    State(state): State<Shared>,
    Path((domain, digest)): ObjectPath,
    request: Request,
) -> Result<StatusCode, DaemonError> {
    let staged = stream_ciphertext_to_temp(&state, request, state.store.max_object_bytes).await?;
    state
        .run(move |s| s.publish_object_file(domain, &digest, staged))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_ref(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
) -> Result<Response, DaemonError> {
    stream_file(&state, move |s| s.open_ref(&id, rev)).await
}

async fn put_ref(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
    request: Request,
) -> Result<StatusCode, DaemonError> {
    let staged = stream_ciphertext_to_temp(&state, request, state.store.max_object_bytes).await?;
    state
        .run(move |s| s.publish_ref_file(&id, rev, staged))
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListRefsQuery {
    limit: Option<usize>,
    after: Option<String>,
    case_id: Option<String>,
}

fn parse_after_cursor(raw: &str) -> Result<RefKey, DaemonError> {
    let (case_str, rev_str) = raw.split_once('/').ok_or(DaemonError::Invalid)?;
    if rev_str.contains('/') {
        return Err(DaemonError::Invalid);
    }
    let case_id = CaseId::parse(case_str)?;
    let rev_num: u32 = rev_str.parse().map_err(|_| DaemonError::Invalid)?;
    if rev_num.to_string() != rev_str {
        return Err(DaemonError::Invalid);
    }
    let revision = RevisionNumber::new(rev_num)?;
    Ok(RefKey { case_id, revision })
}

async fn list_refs(
    State(state): State<Shared>,
    Query(query): Query<ListRefsQuery>,
) -> Result<Response, DaemonError> {
    if query.limit.is_none() && query.after.is_none() && query.case_id.is_none() {
        let refs = state.run(OpaqueCasStore::list_refs).await?;
        return Ok(Json(refs).into_response());
    }
    let case_id = query.case_id.as_deref().map(CaseId::parse).transpose()?;
    let after = query.after.as_deref().map(parse_after_cursor).transpose()?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_REFS_PAGE_LIMIT)
        .clamp(1, MAX_REFS_PAGE_LIMIT);
    let page = state
        .run(move |store| store.list_refs_page(case_id.as_ref(), after.as_ref(), limit))
        .await?;
    Ok(Json(page).into_response())
}

async fn get_proof(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
) -> Result<Response, DaemonError> {
    let bytes = state.run(move |s| s.get_proof(&id, rev)).await?;
    Ok(([(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}

async fn put_proof(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
    request: Request,
) -> Result<StatusCode, DaemonError> {
    let body = to_bytes(request.into_body(), MAX_PROOF_BYTES)
        .await
        .map_err(|_| DaemonError::Invalid)?;
    state.run(move |s| s.put_proof(&id, rev, &body)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn replicate(
    State(state): State<Shared>,
    Path((id, rev)): RevisionPath,
) -> Result<Json<Value>, DaemonError> {
    let (Some(secondary), Some(keys)) = (state.secondary.clone(), state.sanitized_keys.clone())
    else {
        return Err(DaemonError::Unavailable);
    };
    // Serialize duplicate requests for the same (case_id, revision) while letting unrelated
    // cases replicate concurrently up to MAX_CONCURRENT_REPLICATIONS without starving BlockingPool.
    let rev_lock = state.replication_lock(&id, rev).lock_owned().await;
    let rep_permit = tokio::time::timeout(
        super::BLOCKING_QUEUE_TIMEOUT,
        state.replications.clone().acquire_owned(),
    )
    .await
    .map_err(|_| DaemonError::Unavailable)?
    .map_err(|_| DaemonError::Unavailable)?;
    let ReplicationOutcome { report, proof } = state
        .run(move |store| {
            let _rev_lock = rev_lock;
            let _rep_permit = rep_permit;
            tokio::runtime::Handle::current()
                .block_on(replicator::replicate(store, &secondary, &keys, &id, rev))
        })
        .await?;
    Ok(Json(json!({
        "report": report,
        "proof": {
            "case_id": proof.case_id(),
            "revision": proof.revision(),
            "primary_backend_id": proof.primary_backend_id(),
            "secondary_backend_id": proof.secondary_backend_id(),
            "verified_objects": proof.verified_objects()
        }
    })))
}
