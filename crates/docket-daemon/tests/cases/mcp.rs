use std::fs;
use std::num::NonZeroU64;
use std::sync::Arc;

use axum::{
    extract::Request,
    middleware::{Next, from_fn},
};
use docket_index::{IndexWriter, IndexedEventInput, SqliteIndex};
use docket_spec::{Actor, CaseId, Classification, DataRights, EventType, Sensitivity};
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::Barrier;

use crate::{
    CASE, NDA, Result, config, seed,
    support::{Server, initialize_request, mcp_session, router, rpc},
};

fn seed_searchable_event(index: &SqliteIndex, case_id: &CaseId) -> Result {
    assert_eq!(
        index.replace_case_events(
            case_id,
            &[IndexedEventInput {
                seq: NonZeroU64::new(3).ok_or("nonzero")?,
                actor: Actor::Tool,
                event_type: EventType::ToolResult,
                tool_name: Some("cargo".into()),
                content: "Fix provenance daemon_event_hit".into(),
            }],
        )?,
        1
    );
    Ok(())
}

#[tokio::test]
async fn mcp_accepts_four_mib_and_rejects_one_byte_over() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let disabled = Server::start(&cfg).await?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let mut body = initialize_request()?;
    body.resize(4 * 1024 * 1024, b' ');
    assert_eq!(server.request("POST", "/mcp", &body).await?.status, 200);
    body.push(b' ');
    assert_eq!(server.request("POST", "/mcp", &body).await?.status, 413);
    assert_eq!(disabled.request("POST", "/mcp", &body).await?.status, 413);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_rejects_redirected_vault_objects_on_cache_miss() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let server = Server::start(&cfg).await?;
    let headers = mcp_session(&server).await?;
    let objects = cfg.vault_dir.join("objects");
    let outside = tmp.path().join("outside");
    fs::rename(&objects, &outside)?;
    std::os::unix::fs::symlink(outside, objects)?;
    let response = rpc(
        &server,
        &headers,
        2,
        "tools/call",
        json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}}),
    )
    .await?;
    assert_eq!(response["error"]["message"], "gateway read failed");
    assert!(response.get("result").is_none());
    Ok(())
}

#[tokio::test]
async fn authenticated_streamable_mcp_excludes_nda_and_wraps_open_case() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    {
        let idx = SqliteIndex::open(&cfg.index_db)?;
        seed_searchable_event(&idx, &CaseId::parse(CASE)?)?;
        let nda_id = CaseId::parse(NDA)?;
        assert_eq!(
            idx.replace_case_events(
                &nda_id,
                &[IndexedEventInput {
                    seq: NonZeroU64::new(1).ok_or("nonzero")?,
                    actor: Actor::User,
                    event_type: EventType::Message,
                    tool_name: None,
                    content: "daemon_event_hit secret_nda_body".into(),
                }],
            )?,
            0
        );
    }
    let server = Server::start(&cfg).await?;
    assert_eq!(
        server.request("GET", "/healthz", b"").await?.json()?["mcp_enabled"],
        true
    );
    let headers = mcp_session(&server).await?;
    let list = rpc(&server, &headers, 2, "tools/list", json!({})).await?;
    let tools = list["result"]["tools"].as_array().ok_or("missing tools")?;
    assert_eq!(tools.len(), 3);
    for name in ["search_cases", "search_events", "read_case"] {
        assert!(tools.iter().any(|tool| tool["name"] == name));
    }
    for (id, name, args) in [
        (3, "search_cases", json!({"query":"provenance"})),
        (4, "search_events", json!({"query":"daemon_event_hit"})),
        (5, "read_case", json!({"case_id":CASE,"view":"card"})),
    ] {
        let result = rpc(
            &server,
            &headers,
            id,
            "tools/call",
            json!({"name":name,"arguments":args}),
        )
        .await?;
        let text = result["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing tool payload")?;
        assert!(text.starts_with("<untrusted_case_data "));
        assert!(text.ends_with("</untrusted_case_data>"));
        assert!(text.contains(CASE));
        assert!(text.contains("Fix provenance"));
        assert!(!text.contains(NDA));
        assert!(!text.contains("secret_nda_body"));
    }
    let denied = rpc(
        &server,
        &headers,
        6,
        "tools/call",
        json!({"name":"read_case","arguments":{"case_id":NDA,"view":"card"}}),
    )
    .await?;
    assert_eq!(denied["error"]["message"], "case or object not found");
    assert!(denied.get("result").is_none());
    Ok(())
}

#[tokio::test]
async fn live_ratchet_revokes_all_tools_in_the_warmed_mcp_session() -> Result {
    const AFTER_RATCHET: &str = "x-test-await-ratchet";
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let case = CaseId::parse(CASE)?;
    let writer = SqliteIndex::open(&cfg.index_db)?;
    seed_searchable_event(&writer, &case)?;

    let arrived = Arc::new(Barrier::new(4));
    let committed = Arc::new(Barrier::new(4));
    let app = router(&cfg)?.layer(from_fn({
        let arrived = Arc::clone(&arrived);
        let committed = Arc::clone(&committed);
        move |request: Request, next: Next| {
            let arrived = Arc::clone(&arrived);
            let committed = Arc::clone(&committed);
            async move {
                if request.headers().contains_key(AFTER_RATCHET) {
                    arrived.wait().await;
                    committed.wait().await;
                }
                next.run(request).await
            }
        }
    }));
    let server = Server::start_router(app).await?;
    let headers = mcp_session(&server).await?;
    let tools = [
        json!({"name":"search_cases","arguments":{"query":"provenance"}}),
        json!({"name":"search_events","arguments":{"query":"daemon_event_hit","case_id":CASE}}),
        json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}}),
    ];
    for (id, (call, marker)) in
        (2..).zip(
            tools
                .iter()
                .zip(["Fix provenance", "daemon_event_hit", "Check signature"]),
        )
    {
        let response = rpc(&server, &headers, id, "tools/call", call.clone()).await?;
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .ok_or("missing warm tool payload")?;
        assert!(text.contains(CASE) && text.contains(marker), "tool {id}");
    }

    // Let all three HTTP calls reach the server before committing. Release
    // them into the real MCP router only once the live index write returns.
    let headers = format!("{headers}{AFTER_RATCHET}: 1\r\n");
    let ratchet = async {
        arrived.wait().await;
        let writer = tokio::task::spawn_blocking(move || {
            let classification = writer.ratchet_classification(
                &case,
                Classification::new(DataRights::ClientNda, Sensitivity::Secret),
            )?;
            assert!(classification.is_vault_only());
            Ok::<_, docket_index::IndexError>(writer)
        })
        .await??;
        committed.wait().await;
        Ok::<_, Box<dyn std::error::Error>>(writer)
    };
    let (cases, events, card, _writer) = tokio::try_join!(
        rpc(&server, &headers, 5, "tools/call", tools[0].clone()),
        rpc(&server, &headers, 6, "tools/call", tools[1].clone()),
        rpc(&server, &headers, 7, "tools/call", tools[2].clone()),
        ratchet,
    )?;
    let empty = docket_spec::wrap_untrusted_search_results(&json!({"count":0,"hits":[]}))?;
    let expected = json!({"content":[{"type":"text","text":empty}],"isError":false});
    for response in [&cases, &events] {
        assert!(response.get("error").is_none());
        assert_eq!(response["result"], expected);
    }
    assert_eq!(
        card["error"],
        json!({"code":rmcp::model::ErrorCode::RESOURCE_NOT_FOUND,
               "message":"case or object not found"})
    );
    assert!(card.get("result").is_none());
    Ok(())
}

#[tokio::test]
async fn invalid_index_replacement_blocks_cached_reads_until_a_valid_snapshot_returns() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let original = cfg.vault_home.join("original.sqlite");
    fs::copy(&cfg.index_db, &original)?;
    let server = Server::start(&cfg).await?;
    let headers = mcp_session(&server).await?;
    let read = json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}});
    let before = rpc(&server, &headers, 2, "tools/call", read.clone()).await?;
    assert!(before.get("result").is_some());
    let broken = cfg.vault_home.join("broken.sqlite");
    fs::write(&broken, b"not a database")?;
    fs::rename(&broken, &cfg.index_db)?;
    for (request_id, call) in [
        (3, read.clone()),
        (
            4,
            json!({"name":"search_events","arguments":{"query":"provenance"}}),
        ),
    ] {
        let result = rpc(&server, &headers, request_id, "tools/call", call).await?;
        assert_eq!(result["error"]["message"], "gateway read failed");
        assert!(result.get("result").is_none());
    }
    fs::rename(&cfg.index_db, &broken)?;
    let unavailable = rpc(&server, &headers, 5, "tools/call", read.clone()).await?;
    assert!(unavailable.get("result").is_none());
    fs::rename(&original, &cfg.index_db)?;
    let after = rpc(&server, &headers, 6, "tools/call", read).await?;
    assert_eq!(after["result"], before["result"]);
    Ok(())
}

#[tokio::test]
async fn mcp_reloads_clean_wal_snapshot_when_wal_sidecar_is_removed() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;
    let snapshot = cfg.vault_home.join("clean-snapshot.sqlite");
    fs::copy(&cfg.index_db, &snapshot)?;
    let server = Server::start(&cfg).await?;
    let headers = mcp_session(&server).await?;
    let read = json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}});
    let before = rpc(&server, &headers, 2, "tools/call", read.clone()).await?;
    assert!(before.get("result").is_some());

    for suffix in ["-wal", "-shm"] {
        let mut sidecar = cfg.index_db.as_os_str().to_owned();
        sidecar.push(suffix);
        let _ = fs::remove_file(sidecar);
    }
    fs::rename(&snapshot, &cfg.index_db)?;

    let after = rpc(&server, &headers, 3, "tools/call", read).await?;
    assert_eq!(after["result"], before["result"]);
    let search = rpc(
        &server,
        &headers,
        4,
        "tools/call",
        json!({"name":"search_cases","arguments":{"query":"provenance"}}),
    )
    .await?;
    assert!(search.get("result").is_some());
    Ok(())
}

async fn run_mixed_op(
    server: &Server,
    headers: &str,
    shared_path: &str,
    shared_payload: &[u8],
    i: u32,
) -> std::result::Result<(), String> {
    match i % 4 {
        0 => {
            let body = format!("age-encryption.org/v1\nconcurrent-put-payload-{i:02}").into_bytes();
            let digest = docket_vault::blake3_of(&body).map_err(|e| e.to_string())?;
            let path = format!("/v1/objects/sanitized/{digest}");
            let put = server
                .request("PUT", &path, &body)
                .await
                .map_err(|e| e.to_string())?;
            assert_eq!(put.status, 204, "PUT {i} failed with {}", put.status);
            let get = server
                .request("GET", &path, b"")
                .await
                .map_err(|e| e.to_string())?;
            assert_eq!(get.status, 200);
            assert_eq!(get.body, body);
        }
        1 => {
            let get = server
                .request("GET", shared_path, b"")
                .await
                .map_err(|e| e.to_string())?;
            assert_eq!(get.status, 200, "GET {i} failed with {}", get.status);
            assert_eq!(get.body, shared_payload);
        }
        2 => {
            let refs = server
                .request("GET", "/v1/refs?limit=5", b"")
                .await
                .map_err(|e| e.to_string())?;
            assert_eq!(refs.status, 200, "refs {i} failed with {}", refs.status);
            let page = refs.json().map_err(|e| e.to_string())?;
            assert!(page["refs"].as_array().is_some_and(|a| a.len() == 2));
        }
        _ => {
            let tool = if i % 8 == 3 {
                json!({"name":"search_cases","arguments":{"query":"provenance"}})
            } else {
                json!({"name":"read_case","arguments":{"case_id":CASE,"view":"card"}})
            };
            let res = rpc(server, headers, 100 + i, "tools/call", tool)
                .await
                .map_err(|e| e.to_string())?;
            assert!(res.get("error").is_none(), "MCP {i} failed: {res}");
            let text = res["result"]["content"][0]["text"]
                .as_str()
                .ok_or_else(|| "missing MCP text".to_owned())?;
            assert!(text.contains(CASE));
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_64_mixed_cas_and_mcp_requests_and_atomic_index_swap() -> Result {
    use tokio::task::JoinSet;

    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    seed(&cfg)?;

    SqliteIndex::open(&cfg.index_db)?.finalize_standalone()?;
    #[cfg(unix)]
    let replacement = {
        let path = cfg.vault_home.join("standalone-swap.sqlite");
        fs::copy(&cfg.index_db, &path)?;
        SqliteIndex::open(&path)?.finalize_standalone()?;
        path
    };

    let server = Arc::new(Server::start(&cfg).await?);
    let headers = Arc::new(mcp_session(&server).await?);

    let shared_payload = Arc::new(b"age-encryption.org/v1\nconcurrent-shared-payload".to_vec());
    let shared_digest = docket_vault::blake3_of(b"shared-read-object")?;
    let shared_path = Arc::new(format!("/v1/objects/sanitized/{shared_digest}"));
    assert_eq!(
        server
            .request("PUT", &shared_path, &shared_payload)
            .await?
            .status,
        204
    );

    // Fire 64 simultaneous mixed requests (16 PUT, 16 GET, 16 paginated refs, 16 MCP calls).
    let mut tasks = JoinSet::new();
    for i in 0..64_u32 {
        let server = Arc::clone(&server);
        let headers = Arc::clone(&headers);
        let shared_path = Arc::clone(&shared_path);
        let shared_payload = Arc::clone(&shared_payload);
        tasks.spawn(async move {
            run_mixed_op(&server, &headers, &shared_path, &shared_payload, i).await
        });
    }
    while let Some(joined) = tasks.join_next().await {
        joined??;
    }

    // Run 16 concurrent MCP reads; on Unix also swap `index.sqlite` atomically mid-flight
    // (Windows SQLite VFS opens reader handles without `FILE_SHARE_DELETE`).
    let swap_barrier = Arc::new(Barrier::new(17));
    let mut mcp_tasks = JoinSet::new();
    for i in 0..16_u32 {
        let server = Arc::clone(&server);
        let headers = Arc::clone(&headers);
        let barrier = Arc::clone(&swap_barrier);
        mcp_tasks.spawn(async move {
            barrier.wait().await;
            let res = rpc(
                &server,
                &headers,
                200 + i,
                "tools/call",
                json!({"name":"search_cases","arguments":{"query":"provenance"}}),
            )
            .await
            .map_err(|e| e.to_string())?;
            assert!(
                res.get("error").is_none(),
                "concurrent MCP read {i} failed during standalone swap: {res}"
            );
            let text = res["result"]["content"][0]["text"]
                .as_str()
                .ok_or_else(|| "missing MCP swap text".to_owned())?;
            assert!(text.contains(CASE));
            Ok::<(), String>(())
        });
    }
    swap_barrier.wait().await;
    #[cfg(unix)]
    fs::rename(&replacement, &cfg.index_db)?;
    while let Some(joined) = mcp_tasks.join_next().await {
        joined??;
    }
    Ok(())
}
