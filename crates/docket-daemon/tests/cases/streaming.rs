use std::{
    fs, io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    body::Body,
    extract::Request,
    http::{StatusCode, header},
};
use bytes::Bytes;
use docket_daemon::{DaemonState, OpaqueCasStore, build_router};
use docket_spec::{CaseId, KeyDomain, RevisionNumber};
use docket_vault::blake3_of;
use futures_util::{FutureExt, StreamExt, stream};
use tempfile::TempDir;
use tower::ServiceExt;

use crate::{CASE, Result, TOKEN, config};

const AGE: &[u8] = b"age-encryption.org/v1\n";

fn request(method: &str, path: &str, body: Body) -> Result<Request> {
    Ok(Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(body)?)
}

fn chunks(bytes: &[u8]) -> Body {
    let chunks = bytes
        .chunks(13)
        .map(Bytes::copy_from_slice)
        .collect::<Vec<_>>();
    Body::from_stream(stream::iter(chunks.into_iter().map(Ok::<_, io::Error>)))
}

#[tokio::test]
async fn fragmented_uploads_enforce_the_cap_and_get_streams_from_disk() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.max_object_bytes = 160 * 1024;
    let app = build_router(Arc::new(DaemonState::from_config(&cfg)?));
    let path = format!("/v1/objects/raw/{}", blake3_of(b"chunked")?);
    let mut bytes = AGE.to_vec();
    bytes.resize(cfg.max_object_bytes + 1, 0xab);
    let too_large = app
        .clone()
        .oneshot(request("PUT", &path, chunks(&bytes))?)
        .await?;
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let broken = Body::from_stream(stream::iter([
        Ok(Bytes::from_static(b"age-encryption.org/v1\npartial")),
        Err(io::Error::other("stream ended early")),
    ]));
    let aborted = app.clone().oneshot(request("PUT", &path, broken)?).await?;
    assert_eq!(aborted.status(), StatusCode::BAD_REQUEST);
    let absent = app
        .clone()
        .oneshot(request("HEAD", &path, Body::empty())?)
        .await?;
    assert_eq!(absent.status(), StatusCode::NOT_FOUND);
    bytes.pop();
    let saved = app
        .clone()
        .oneshot(request("PUT", &path, chunks(&bytes))?)
        .await?;
    assert_eq!(saved.status(), StatusCode::NO_CONTENT);
    let response = app.oneshot(request("GET", &path, Body::empty())?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_LENGTH],
        bytes.len().to_string()
    );
    let mut stream = response.into_body().into_data_stream();
    let mut received = Vec::new();
    let mut frames = 0;
    while let Some(frame) = stream.next().await {
        let frame = frame?;
        assert!(frame.len() <= 64 * 1024);
        received.extend_from_slice(&frame);
        frames += 1;
    }
    assert!(frames >= 3);
    assert_eq!(received, bytes);
    Ok(())
}

#[tokio::test]
async fn router_admits_64_requests_total_across_routes_and_releases_cancelled_slots() -> Result {
    let tmp = TempDir::new()?;
    let app = build_router(Arc::new(DaemonState::from_config(&config(&tmp)?)?));
    let path = format!("/v1/objects/raw/{}", blake3_of(b"pending")?);
    let entered = Arc::new(AtomicUsize::new(0));
    let mut active = Vec::new();
    for _ in 0..64 {
        let count = Arc::clone(&entered);
        let pending = Body::from_stream(stream::once(async move {
            count.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<io::Result<Bytes>>().await
        }));
        let mut upload = Box::pin(app.clone().oneshot(request("PUT", &path, pending)?));
        assert!(upload.as_mut().now_or_never().is_none());
        active.push(upload);
    }
    assert_eq!(entered.load(Ordering::SeqCst), 64);
    let health = app
        .clone()
        .oneshot(request("GET", "/healthz", Body::empty())?)
        .await?;
    assert_eq!(health.status(), StatusCode::OK);
    let mut blocked = Box::pin(app.oneshot(request("GET", "/v1/refs", Body::empty())?));
    assert!(blocked.as_mut().now_or_never().is_none());
    drop(active.pop());
    let response = tokio::time::timeout(Duration::from_secs(2), blocked).await??;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn unconsumed_get_bodies_cannot_hold_unbounded_file_handles() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let digest = blake3_of(b"download")?;
    let store = OpaqueCasStore::new(&cfg.vault_dir, cfg.max_object_bytes)?;
    store.put_object(KeyDomain::Raw, &digest, b"age-encryption.org/v1\nfile")?;
    let app = build_router(Arc::new(DaemonState::from_config(&cfg)?));
    let path = format!("/v1/objects/raw/{digest}");
    let get = || request("GET", &path, Body::empty());
    let mut bodies = Vec::new();
    for _ in 0..64 {
        let response = app.clone().oneshot(get()?).await?;
        assert_eq!(response.status(), StatusCode::OK);
        bodies.push(response.into_body());
    }
    assert_eq!(
        app.clone().oneshot(get()?).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(bodies.pop());
    assert_eq!(app.oneshot(get()?).await?.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn streaming_put_enforces_chunk_idle_timeout_and_cleans_staging() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.chunk_idle_timeout = Duration::from_millis(120);
    let app = build_router(Arc::new(DaemonState::from_config(&cfg)?));

    for path in [
        format!("/v1/objects/raw/{}", blake3_of(b"slowloris-obj")?),
        format!("/v1/refs/{CASE}/1"),
    ] {
        let stalled = Body::from_stream(
            stream::iter([Ok::<_, io::Error>(Bytes::from_static(
                b"age-encryption.org/v1\npartial-chunk-before-stall",
            ))])
            .chain(stream::once(std::future::pending::<io::Result<Bytes>>())),
        );

        let response = tokio::time::timeout(
            Duration::from_secs(2),
            app.clone().oneshot(request("PUT", &path, stalled)?),
        )
        .await??;
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        let check = app
            .clone()
            .oneshot(request("GET", &path, Body::empty())?)
            .await?;
        assert_eq!(check.status(), StatusCode::NOT_FOUND);
        assert_eq!(fs::read_dir(cfg.vault_dir.join(".tmp"))?.count(), 0);
    }
    Ok(())
}

#[tokio::test]
async fn streaming_put_replays_conflicts_and_get_ref_streams_from_disk() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.max_object_bytes = 200 * 1024;
    let app = build_router(Arc::new(DaemonState::from_config(&cfg)?));

    let mut payload = AGE.to_vec();
    payload.resize(180 * 1024 + 13, 0x5c);

    let ref_path = format!("/v1/refs/{CASE}/1");
    let first = app
        .clone()
        .oneshot(request("PUT", &ref_path, chunks(&payload))?)
        .await?;
    assert_eq!(first.status(), StatusCode::NO_CONTENT);

    // Byte-exact idempotent replay across multiple 64 KiB compare blocks returns 204.
    let replay = app
        .clone()
        .oneshot(request("PUT", &ref_path, chunks(&payload))?)
        .await?;
    assert_eq!(replay.status(), StatusCode::NO_CONTENT);

    // Flipping the last byte returns 409 Conflict and preserves original bytes.
    let mut mutated = payload.clone();
    if let Some(last) = mutated.last_mut() {
        *last ^= 0xff;
    }
    let conflict = app
        .clone()
        .oneshot(request("PUT", &ref_path, chunks(&mutated))?)
        .await?;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(fs::read_dir(cfg.vault_dir.join(".tmp"))?.count(), 0);

    // GET /v1/refs/{case_id}/{revision} streams in <= 64 KiB chunks.
    let response = app
        .clone()
        .oneshot(request("GET", &ref_path, Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_LENGTH],
        payload.len().to_string()
    );
    let mut stream = response.into_body().into_data_stream();
    let mut received = Vec::new();
    let mut frames = 0;
    while let Some(frame) = stream.next().await {
        let frame = frame?;
        assert!(frame.len() <= 64 * 1024);
        received.extend_from_slice(&frame);
        frames += 1;
    }
    assert!(frames >= 3);
    assert_eq!(received, payload);

    // Verify stored ref matches on disk.
    let store = OpaqueCasStore::new(&cfg.vault_dir, cfg.max_object_bytes)?;
    assert_eq!(
        store.get_ref(&CaseId::parse(CASE)?, RevisionNumber::new(1)?)?,
        payload
    );
    Ok(())
}
