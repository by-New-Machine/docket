use std::fs;

use docket_daemon::OpaqueCasStore;
use docket_spec::{CaseId, KeyDomain, RevisionNumber};
use docket_vault::{AgeSanitizedKeyRing, VaultMeta, blake3_of};
use serde_json::json;
use tempfile::TempDir;

use crate::{CASE, Result, config, meta, support::Server};

#[tokio::test]
async fn metadata_enforces_split_recipients_and_independent_limit() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.max_object_bytes = 32;
    let server = Server::start(&cfg).await?;
    let path = "/v1/vault/meta";
    let array = br#"["0.2","blake3","first","second"]"#;
    assert_eq!(server.request("PUT", path, array).await?.status, 400);
    let initial = meta();
    let mut extra = json!(initial);
    extra["unknown"] = json!("invalid");
    assert_eq!(
        server
            .request("PUT", path, &serde_json::to_vec(&extra)?)
            .await?
            .status,
        400
    );
    let mut invalid = initial.clone();
    invalid
        .raw_recipient
        .clone_from(&invalid.sanitized_recipient);
    for (value, status) in [
        (invalid, 400),
        (initial.clone(), 204),
        (initial.clone(), 204),
        (
            VaultMeta {
                raw_recipient: String::new(),
                ..meta()
            },
            400,
        ),
        (
            VaultMeta {
                sanitized_recipient: "changed".into(),
                ..meta()
            },
            409,
        ),
    ] {
        assert_eq!(
            server
                .request("PUT", path, &serde_json::to_vec(&value)?)
                .await?
                .status,
            status
        );
    }
    assert_eq!(
        server.request("GET", path, b"").await?.json()?,
        json!(initial)
    );
    assert_eq!(
        server
            .request("PUT", path, &vec![0; 1024 * 1024 + 1])
            .await?
            .status,
        413
    );
    Ok(())
}

#[tokio::test]
async fn metadata_rejects_padding_and_pins_format_and_hash() -> Result {
    let tmp = TempDir::new()?;
    let server = Server::start(&config(&tmp)?).await?;
    let path = "/v1/vault/meta";
    for (field, input) in [
        ("raw_recipient", " first"),
        ("sanitized_recipient", "second\n"),
        ("format_version", ""),
        ("format_version", "  "),
        ("hash_algorithm", ""),
        ("hash_algorithm", "\t"),
    ] {
        let mut bad = json!(meta());
        bad[field] = json!(input);
        let response = server
            .request("PUT", path, &serde_json::to_vec(&bad)?)
            .await?;
        assert_eq!(response.status, 400, "{field}");
    }
    let original = serde_json::to_vec(&meta())?;
    assert_eq!(server.request("PUT", path, &original).await?.status, 204);
    for field in ["format_version", "hash_algorithm"] {
        let mut changed = json!(meta());
        changed[field] = json!("different");
        let body = serde_json::to_vec(&changed)?;
        assert_eq!(server.request("PUT", path, &body).await?.status, 409);
    }
    assert_eq!(server.request("GET", path, b"").await?.body, original);
    Ok(())
}

#[tokio::test]
async fn metadata_upload_binds_both_recipients_to_loaded_key() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let keys = AgeSanitizedKeyRing::generate();
    keys.save_file_0600(&cfg.sanitized_key)?;
    let server = Server::start(&cfg).await?;
    let path = "/v1/vault/meta";
    let recipient = keys.recipient_string();
    for (raw, sanitized) in [
        ("other", "wrong"),
        (&recipient, "wrong"),
        (&recipient, &recipient),
    ] {
        let value = VaultMeta {
            raw_recipient: raw.into(),
            sanitized_recipient: sanitized.into(),
            ..meta()
        };
        let response = server
            .request("PUT", path, &serde_json::to_vec(&value)?)
            .await?;
        assert!(matches!(response.status, 400 | 409));
        assert!(!cfg.vault_dir.join("vault.meta.json").try_exists()?);
    }
    let good = VaultMeta {
        sanitized_recipient: recipient,
        ..meta()
    };
    assert_eq!(
        server
            .request("PUT", path, &serde_json::to_vec(&good)?)
            .await?
            .status,
        204
    );
    Ok(())
}

#[tokio::test]
async fn empty_uploads_do_not_overwrite_existing_payloads() -> Result {
    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let server = Server::start(&cfg).await?;
    let id = CaseId::parse(CASE)?;
    let rev = RevisionNumber::new(1)?;
    let digest = blake3_of(b"file")?;
    let original = b"age-encryption.org/v1\noriginal".as_slice();
    for (path, file, payload) in [
        (
            format!("/v1/objects/raw/{digest}"),
            docket_vault::object_rel_path(KeyDomain::Raw, &digest),
            original,
        ),
        (
            format!("/v1/refs/{CASE}/1"),
            docket_vault::ref_rel_path(&id, rev),
            original,
        ),
        (
            format!("/v1/proofs/{CASE}/1"),
            docket_vault::proof_rel_path(&id, rev),
            br#"{"original":true}"#,
        ),
    ] {
        assert_eq!(server.request("PUT", &path, payload).await?.status, 204);
        assert_eq!(server.request("PUT", &path, b"").await?.status, 400);
        assert_eq!(fs::read(cfg.vault_dir.join(file))?, payload);
    }
    Ok(())
}

#[tokio::test]
async fn authenticated_cas_lifecycle_and_limits() -> Result {
    let tmp = TempDir::new()?;
    let mut cfg = config(&tmp)?;
    cfg.max_object_bytes = 32;
    let server = Server::start(&cfg).await?;
    let digest = blake3_of(b"same plaintext")?;
    for domain in ["raw", "sanitized"] {
        let path = format!("/v1/objects/{domain}/{digest}");
        let bytes = format!("age-encryption.org/v1\n{domain}");
        assert_eq!(server.request("HEAD", &path, b"").await?.status, 404);
        assert_eq!(
            server.request("PUT", &path, bytes.as_bytes()).await?.status,
            204
        );
        let head = server.request("HEAD", &path, b"").await?;
        assert_eq!(head.status, 200);
        assert!(
            head.headers
                .to_lowercase()
                .contains(&format!("content-length: {}", bytes.len()))
        );
        assert_eq!(head.body, b"");
        assert_eq!(server.request("PUT", &path, &[0; 33]).await?.status, 413);
        assert_eq!(
            server.request("GET", &path, b"").await?.body,
            bytes.as_bytes()
        );
    }
    for path in [
        "/v1/objects/raw/not-a-digest",
        "/v1/refs/%2Fetc/1",
        "/v1/refs/abc/0",
        &format!("/v1/objects/plain/{digest}"),
    ] {
        assert_eq!(server.request("PUT", path, b"x").await?.status, 400);
    }
    let path = format!("/v1/refs/{CASE}/1");
    let reference = b"age-encryption.org/v1\nref";
    assert_eq!(server.request("PUT", &path, reference).await?.status, 204);
    assert_eq!(server.request("GET", &path, b"").await?.body, reference);
    assert_eq!(
        server.request("GET", "/v1/refs", b"").await?.json()?,
        json!([{"case_id":CASE,"revision":1}])
    );
    let proof = br#"{"verified":true}"#;
    assert_eq!(
        server
            .request("PUT", &format!("/v1/proofs/{CASE}/1"), proof)
            .await?
            .status,
        204
    );
    let store = OpaqueCasStore::new(&cfg.vault_dir, 32)?;
    assert_eq!(
        store
            .get_proof(&CaseId::parse(CASE)?, RevisionNumber::new(1)?)?
            .as_ref(),
        proof
    );
    Ok(())
}

#[tokio::test]
async fn concurrent_metadata_initialization_has_one_winner() -> Result {
    let tmp = TempDir::new()?;
    let server = Server::start(&config(&tmp)?).await?;
    let path = "/v1/vault/meta";
    let first = serde_json::to_vec(&meta())?;
    let second = serde_json::to_vec(&VaultMeta {
        raw_recipient: "third".into(),
        ..meta()
    })?;
    let (a, b) = tokio::try_join!(
        server.request("PUT", path, &first),
        server.request("PUT", path, &second)
    )?;
    assert!(matches!((a.status, b.status), (204, 409) | (409, 204)));
    let stored = server.request("GET", path, b"").await?;
    assert_eq!(stored.body, if a.status == 204 { first } else { second });
    Ok(())
}

async fn walk_ref_pages(
    server: &Server,
    limit: usize,
) -> Result<(Vec<docket_vault::RefKey>, usize)> {
    use docket_vault::{RefKey, RefPage};

    let mut collected = Vec::new();
    let mut after: Option<RefKey> = None;
    let mut page_count = 0;
    loop {
        let uri = match &after {
            Some(cursor) => format!(
                "/v1/refs?limit={limit}&after={}%2F{}",
                cursor.case_id.as_str(),
                cursor.revision.get()
            ),
            None => format!("/v1/refs?limit={limit}"),
        };
        let resp = server.request("GET", &uri, b"").await?;
        assert_eq!(resp.status, 200);
        assert!(
            resp.headers
                .to_ascii_lowercase()
                .contains("cache-control: no-store")
        );
        let batch: RefPage = serde_json::from_slice(&resp.body)?;
        page_count += 1;
        collected.extend(batch.refs);
        after = batch.next_cursor;
        if after.is_none() {
            break;
        }
    }
    Ok((collected, page_count))
}

#[tokio::test]
async fn paginated_refs_endpoint_preserves_legacy_array_and_supports_cursor_pagination() -> Result {
    use docket_daemon::DaemonAuthMode;
    use docket_vault::{RefKey, RefPage};

    let tmp = TempDir::new()?;
    let cfg = config(&tmp)?;
    let server = Server::start(&cfg).await?;
    let payload = b"age-encryption.org/v1\nref-body";
    let case_c = "2026-12-03_t3_33333333";
    for (case_id, rev) in [
        (case_c, 1_u32),
        (CASE, 10),
        (CASE, 2),
        (CASE, 1),
        (crate::NDA, 1),
    ] {
        let put = server
            .request("PUT", &format!("/v1/refs/{case_id}/{rev}"), payload)
            .await?;
        assert_eq!(put.status, 204);
    }

    // Legacy mode (no query params) returns a bare JSON array.
    let legacy_resp = server.request("GET", "/v1/refs", b"").await?;
    assert_eq!(legacy_resp.status, 200);
    assert!(
        legacy_resp
            .headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store")
    );
    let legacy: Vec<RefKey> = serde_json::from_slice(&legacy_resp.body)?;
    assert_eq!(legacy.len(), 5);

    let (collected, page_count) = walk_ref_pages(&server, 2).await?;
    assert_eq!(page_count, 3);
    assert_eq!(collected, legacy);

    // case_id filter returns only that case's revisions in numeric order (1, 2, 10).
    let first_resp = server
        .request("GET", &format!("/v1/refs?case_id={CASE}&limit=2"), b"")
        .await?;
    assert_eq!(first_resp.status, 200);
    let first_batch: RefPage = serde_json::from_slice(&first_resp.body)?;
    assert_eq!(
        first_batch
            .refs
            .iter()
            .map(|k| k.revision.get())
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    let cursor = first_batch.next_cursor.ok_or("expected next_cursor")?;
    let second_resp = server
        .request(
            "GET",
            &format!(
                "/v1/refs?case_id={CASE}&after={}%2F{}",
                cursor.case_id.as_str(),
                cursor.revision.get()
            ),
            b"",
        )
        .await?;
    assert_eq!(second_resp.status, 200);
    let second_batch: RefPage = serde_json::from_slice(&second_resp.body)?;
    assert_eq!(
        second_batch
            .refs
            .iter()
            .map(|k| k.revision.get())
            .collect::<Vec<_>>(),
        vec![10]
    );
    assert!(second_batch.next_cursor.is_none());

    for bad in [
        "/v1/refs?after=not-a-cursor",
        "/v1/refs?after=abc/0",
        "/v1/refs?after=abc/01",
        "/v1/refs?case_id=../escape",
        "/v1/refs?unknown=1",
    ] {
        assert_eq!(server.request("GET", bad, b"").await?.status, 400, "{bad}");
    }

    let mut scoped_cfg = config(&tmp)?;
    scoped_cfg.auth = DaemonAuthMode::Scoped {
        write: Some(crate::TOKEN.into()),
        mcp_read: Some("mcp-read-token-0123456789abcdef0123456789abcdef".into()),
    };
    let scoped = Server::start(&scoped_cfg).await?;
    let forbidden = scoped
        .send(
            "GET",
            "/v1/refs?limit=2",
            "Authorization: Bearer mcp-read-token-0123456789abcdef0123456789abcdef\r\n",
            b"",
        )
        .await?;
    assert_eq!(forbidden.status, 403);
    Ok(())
}
