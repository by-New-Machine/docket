use std::fs;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use axum::{
    Router,
    extract::Request,
    http::StatusCode,
    middleware::{Next, from_fn},
    serve::Listener,
};
use docket_spec::{CaseId, CaseManifest, KeyDomain, RevisionNumber};
use docket_vault::{SanitizedKeyRing, domain_for_staged_path, object_rel_path, ref_rel_path};
use serde_json::json;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::timeout,
};
use turmoil::net::{TcpListener, TcpStream};

use crate::{
    CASE, Result, TOKEN, config, manifest, seed,
    support::{Response, request_bytes, router},
};

const DAEMON: &str = "daemon";
const CLIENT: &str = "client";
const PORT: u16 = 8080;
const LOSE_REPLY: &str = "x-test-lose-reply";

struct SimulatedListener(TcpListener);

impl SimulatedListener {
    async fn serve(app: Router) -> Result {
        let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], PORT))).await?;
        axum::serve(Self(listener), app).await?;
        Ok(())
    }
}

impl Listener for SimulatedListener {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.0.accept().await {
            Ok(connection) => connection,
            Err(_) => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

async fn send(method: &str, path: &str, body: &[u8], lose_reply: bool) -> Result<TcpStream> {
    let addr = SocketAddr::new(turmoil::lookup(DAEMON), PORT);
    let mut socket = TcpStream::connect(addr).await?;
    let mut headers = format!("Authorization: Bearer {TOKEN}\r\n");
    if lose_reply {
        headers.push_str(LOSE_REPLY);
        headers.push_str(": 1\r\n");
    }
    socket
        .write_all(&request_bytes(addr, method, path, &headers, body))
        .await?;
    Ok(socket)
}

async fn request(method: &str, path: &str, body: &[u8]) -> Result<Response> {
    let mut bytes = Vec::new();
    send(method, path, body, false)
        .await?
        .take(2 * 1024 * 1024)
        .read_to_end(&mut bytes)
        .await?;
    Response::parse(bytes)
}

async fn lose_committed_reply(
    method: &str,
    path: &str,
    body: &[u8],
    committed: &mut mpsc::Receiver<StatusCode>,
    expected: StatusCode,
) -> Result {
    let mut socket = send(method, path, body, true).await?;
    assert_eq!(committed.recv().await, Some(expected));
    // Start the client's deadline after the handler returns, so a slow disk
    // cannot satisfy the assertion by delaying the write itself.
    let mut first_byte = [0];
    assert!(
        timeout(Duration::from_millis(50), socket.read(&mut first_byte))
            .await
            .is_err(),
        "the client received bytes or a close over the partition"
    );
    drop(socket);
    turmoil::repair_oneway(DAEMON, CLIENT);
    Ok(())
}

#[test]
fn committed_writes_survive_lost_tcp_replies_and_reconnect() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    let secondary = cfg.vault_home.join("secondary");
    cfg.secondary_dir = Some(secondary.clone());
    let keys = seed(&cfg)?;
    let (digest, original) = docket_vault::seal_sanitized_object(b"simulated upload", &keys)?;
    let (_, conflict) = docket_vault::seal_sanitized_object(b"conflicting upload", &keys)?;
    let revision = RevisionNumber::new(2)?;
    let mut revision_manifest = manifest(CASE, &digest)?;
    revision_manifest["revision"] = json!(revision.get());
    let revision_manifest: CaseManifest = serde_json::from_value(revision_manifest)?;
    let encrypted = keys.encrypt_sanitized(&serde_json::to_vec(&revision_manifest)?)?;
    let conflicting_ref = keys.encrypt_sanitized(b"conflicting reference")?;

    let (commit_tx, mut commit_rx) = mpsc::channel(1);
    let app = router(&cfg)?.layer(from_fn(move |request: Request, next: Next| {
        let commit_tx = commit_tx.clone();
        async move {
            let lose_reply = request.headers().contains_key(LOSE_REPLY);
            let response = next.run(request).await;
            if lose_reply {
                turmoil::partition_oneway(DAEMON, CLIENT);
                let _ = commit_tx.send(response.status()).await;
            }
            response
        }
    }));
    let mut sim = turmoil::Builder::new()
        .rng_seed(0)
        .min_message_latency(Duration::from_millis(1))
        .max_message_latency(Duration::from_millis(1))
        .simulation_duration(Duration::from_secs(60))
        .build();
    sim.host(DAEMON, move || SimulatedListener::serve(app.clone()));
    sim.client(CLIENT, async move {
        let reference = ref_rel_path(&CaseId::parse(CASE)?, revision);
        for (path, file, original, conflict) in [
            (
                format!("/v1/objects/sanitized/{digest}"),
                object_rel_path(KeyDomain::Sanitized, &digest),
                &original,
                &conflict,
            ),
            (
                format!("/v1/refs/{CASE}/{}", revision.get()),
                reference.clone(),
                &encrypted,
                &conflicting_ref,
            ),
        ] {
            assert_eq!(request("GET", &path, b"").await?.status, 404);
            lose_committed_reply(
                "PUT",
                &path,
                original,
                &mut commit_rx,
                StatusCode::NO_CONTENT,
            )
            .await?;
            assert_eq!(fs::read(cfg.vault_dir.join(file))?, *original);
            let recovered = request("GET", &path, b"").await?;
            assert_eq!(recovered.status, 200);
            assert_eq!(recovered.body, *original);
            assert_eq!(request("PUT", &path, original).await?.status, 204);
            assert_eq!(request("PUT", &path, conflict).await?.status, 409);
            let after_conflict = request("GET", &path, b"").await?;
            assert_eq!(after_conflict.status, 200);
            assert_eq!(after_conflict.body, *original);
        }

        let path = format!("/v1/replicate/{CASE}/{}", revision.get());
        assert!(!secondary.join(&reference).try_exists()?);
        lose_committed_reply("POST", &path, b"", &mut commit_rx, StatusCode::OK).await?;
        assert_eq!(fs::read(secondary.join(reference))?, encrypted);
        for (staged, digest) in revision_manifest.files_blake3() {
            let object = object_rel_path(domain_for_staged_path(staged)?, digest);
            assert_eq!(
                fs::read(secondary.join(&object))?,
                fs::read(cfg.vault_dir.join(object))?
            );
        }

        let retry = request("POST", &path, b"").await?;
        assert_eq!(retry.status, 200);
        let result = retry.json()?;
        assert_eq!(
            result["proof"],
            json!({"case_id":CASE,"revision":revision.get(),"primary_backend_id":"primary",
                   "secondary_backend_id":"secondary","verified_objects":2})
        );
        assert_eq!(result["report"]["replicated_objects"], 0);
        assert_eq!(result["report"]["deduplicated_objects"], 2);
        assert_eq!(result["report"]["verified_objects"], 2);
        Ok(())
    });
    sim.run()?;
    Ok(())
}
