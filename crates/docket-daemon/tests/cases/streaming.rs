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
use docket_spec::{CaseCard, CaseId, CaseManifest, KeyDomain, RevisionNumber};
use docket_vault::{SanitizedKeyRing, blake3_of, seal_sanitized_object};
use futures_util::{FutureExt, StreamExt, stream};
use serde_json::json;
use tempfile::TempDir;
use tower::ServiceExt;

use crate::{
    CASE, NDA, Result, TOKEN, config, manifest, seed,
    support::{Server, mcp_session, rpc},
};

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

#[tokio::test]
async fn streaming_put_empty_chunks_cannot_reset_chunk_idle_timeout() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.chunk_idle_timeout = Duration::from_millis(120);
    let app = build_router(Arc::new(DaemonState::from_config(&cfg)?));

    for path in [
        format!(
            "/v1/objects/raw/{}",
            blake3_of(b"zero-chunk-slowloris-obj")?
        ),
        format!("/v1/refs/{CASE}/1"),
    ] {
        let trickle_empty = Body::from_stream(
            stream::iter([Ok::<_, io::Error>(Bytes::from_static(
                b"age-encryption.org/v1\npartial-before-empty-chunks",
            ))])
            .chain(stream::unfold((), |()| async {
                tokio::time::sleep(Duration::from_millis(25)).await;
                Some((Ok::<_, io::Error>(Bytes::new()), ()))
            })),
        );

        let response = tokio::time::timeout(
            Duration::from_secs(2),
            app.clone().oneshot(request("PUT", &path, trickle_empty)?),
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

const EXTRA_REPLICATION_CASES: [&str; 4] = [
    "2026-12-03_t3_rep00001",
    "2026-12-03_t3_rep00002",
    "2026-12-03_t3_rep00003",
    "2026-12-03_t3_rep00004",
];

fn seed_extra_replication_cases(
    cfg: &docket_daemon::DaemonConfig,
    keys: &docket_vault::AgeSanitizedKeyRing,
) -> Result {
    let store = OpaqueCasStore::new(&cfg.vault_dir, cfg.max_object_bytes)?;
    for id in EXTRA_REPLICATION_CASES {
        let card: CaseCard = serde_json::from_value(json!({
            "case_id":id,"title":"Replicate concurrency","stack":["rust"],"goal":"Verify cap",
            "outcome":"success","what_worked":[],"dead_ends":[],"error_tags":[],
            "verification_commands":[],"metrics":{"event_count":1,"tool_calls":0,"duration_sec":1,"models":[]}
        }))?;
        let (digest, ciphertext) = seal_sanitized_object(&serde_json::to_vec(&card)?, keys)?;
        store.put_object(KeyDomain::Sanitized, &digest, &ciphertext)?;
        let case_manifest: CaseManifest = serde_json::from_value(manifest(id, &digest)?)?;
        let encrypted = keys.encrypt_sanitized(&serde_json::to_vec(&case_manifest)?)?;
        store.put_ref(
            case_manifest.case_id(),
            case_manifest.revision(),
            &encrypted,
        )?;
    }
    Ok(())
}

#[cfg(unix)]
fn replication_stripe(case_id: &str, rev: u32) -> usize {
    let mut hasher = blake3::Hasher::new();
    hasher.update(case_id.as_bytes());
    hasher.update(&rev.to_le_bytes());
    usize::from(hasher.finalize().as_bytes()[0]) % 64
}

#[cfg(unix)]
async fn assert_replication_cap_blocks_third_without_starving_reads(
    vault_dir: &std::path::Path,
    server: &Arc<Server>,
    headers: &str,
    raw_object_path: &str,
) -> Result {
    let mut selected = Vec::new();
    let mut seen_stripes = Vec::new();
    for id in [CASE, NDA]
        .into_iter()
        .chain(EXTRA_REPLICATION_CASES.iter().copied())
    {
        let stripe = replication_stripe(id, 1);
        if !seen_stripes.contains(&stripe) {
            seen_stripes.push(stripe);
            selected.push(id);
            if selected.len() == 3 {
                break;
            }
        }
    }
    assert_eq!(
        selected.len(),
        3,
        "expected 3 cases on distinct lock stripes"
    );
    let (case_a, case_b, case_c) = (selected[0], selected[1], selected[2]);

    let lock_a = fs::File::open(vault_dir.join("refs").join(case_a))?;
    let lock_b = fs::File::open(vault_dir.join("refs").join(case_b))?;
    lock_a.lock()?;
    lock_b.lock()?;

    let mut rep_a = tokio::spawn({
        let server = Arc::clone(server);
        let path = format!("/v1/replicate/{case_a}/1");
        async move {
            server
                .request("POST", &path, b"")
                .await
                .map_err(|e| e.to_string())
        }
    });
    let mut rep_b = tokio::spawn({
        let server = Arc::clone(server);
        let path = format!("/v1/replicate/{case_b}/1");
        async move {
            server
                .request("POST", &path, b"")
                .await
                .map_err(|e| e.to_string())
        }
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(!rep_a.is_finished());
    assert!(!rep_b.is_finished());

    let mut rep_c = tokio::spawn({
        let server = Arc::clone(server);
        let path = format!("/v1/replicate/{case_c}/1");
        async move {
            server
                .request("POST", &path, b"")
                .await
                .map_err(|e| e.to_string())
        }
    });

    // Case C is unlocked but must wait behind MAX_CONCURRENT_REPLICATIONS = 2.
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut rep_c)
            .await
            .is_err(),
        "third concurrent replication bypassed MAX_CONCURRENT_REPLICATIONS = 2"
    );

    let obj = tokio::time::timeout(
        Duration::from_secs(2),
        server.request("GET", raw_object_path, b""),
    )
    .await??;
    assert_eq!(obj.status, 200);

    let mcp_res = tokio::time::timeout(
        Duration::from_secs(2),
        rpc(
            server,
            headers,
            50,
            "tools/call",
            json!({"name":"search_cases","arguments":{"query":"provenance"}}),
        ),
    )
    .await??;
    assert!(mcp_res.get("error").is_none(), "MCP starved: {mcp_res}");
    let text = mcp_res["result"]["content"][0]["text"]
        .as_str()
        .ok_or("missing MCP text")?;
    assert!(text.contains(CASE));

    drop(lock_a);
    drop(lock_b);
    for task in [&mut rep_a, &mut rep_b, &mut rep_c] {
        let res = tokio::time::timeout(Duration::from_secs(5), task).await???;
        assert_eq!(res.status, 200);
        assert_eq!(res.json()?["proof"]["verified_objects"], 2);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_replications_are_bounded_and_do_not_starve_mcp_or_object_reads() -> Result {
    use tokio::task::JoinSet;

    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.secondary_dir = Some(cfg.vault_home.join("secondary"));
    let keys = seed(&cfg)?;
    seed_extra_replication_cases(&cfg, &keys)?;

    let server = Arc::new(Server::start(&cfg).await?);
    let headers = Arc::new(mcp_session(&server).await?);
    let raw_object_path = format!("/v1/objects/raw/{}", blake3_of(b"archive")?);

    #[cfg(unix)]
    assert_replication_cap_blocks_third_without_starving_reads(
        &cfg.vault_dir,
        &server,
        &headers,
        &raw_object_path,
    )
    .await?;

    // Across all platforms, fire concurrent replications alongside GET /v1/objects and /mcp.
    let mut tasks = JoinSet::new();
    for id in [CASE, NDA]
        .into_iter()
        .chain(EXTRA_REPLICATION_CASES.iter().copied())
    {
        let server = Arc::clone(&server);
        let path = format!("/v1/replicate/{id}/1");
        tasks.spawn(async move {
            let res = server
                .request("POST", &path, b"")
                .await
                .map_err(|e| e.to_string())?;
            assert_eq!(res.status, 200);
            Ok::<(), String>(())
        });
    }
    for i in 0..4_u32 {
        let server = Arc::clone(&server);
        let path = raw_object_path.clone();
        tasks.spawn(async move {
            let res = server
                .request("GET", &path, b"")
                .await
                .map_err(|e| e.to_string())?;
            assert_eq!(res.status, 200, "object read {i} failed");
            Ok::<(), String>(())
        });
    }
    for i in 0..4_u32 {
        let server = Arc::clone(&server);
        let headers = Arc::clone(&headers);
        tasks.spawn(async move {
            let res = rpc(
                &server,
                &headers,
                100 + i,
                "tools/call",
                json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}}),
            )
            .await
            .map_err(|e| e.to_string())?;
            assert!(res.get("error").is_none(), "MCP read {i} failed: {res}");
            Ok::<(), String>(())
        });
    }
    while let Some(joined) = tasks.join_next().await {
        joined??;
    }
    Ok(())
}
