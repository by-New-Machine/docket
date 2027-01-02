#[path = "suite/observed.rs"]
mod observed;
#[path = "suite/workflow.rs"]
mod workflow;

use std::collections::BTreeMap;

use bytes::Bytes;
use docket_spec::{
    CaseId, CaseManifest, CaseManifestInit, CaseSignals, DataRights, HexDigest64, LinkConfidence,
    ProjectMetadata, ProvenanceMetadata, RevisionNumber, SafeRelPath, Sensitivity,
};
use docket_vault::{
    AgeSanitizedKeyRing, DEFAULT_MAX_DECOMPRESSED_BYTES, OpenDalVault, blake3_of,
    open_sanitized_object,
};
use docket_vault_raw::{
    AgeRawKeyRing, open_raw_object, scrub_revision, seal_raw_object, upload_and_verify_revision,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn split_key_manifest(
    files: &BTreeMap<SafeRelPath, Bytes>,
) -> Result<CaseManifest, Box<dyn std::error::Error>> {
    let mut files_sha256 = BTreeMap::new();
    let mut files_blake3 = BTreeMap::new();
    for (rel, data) in files {
        let sha_hex = Sha256::digest(data)
            .iter()
            .fold(String::with_capacity(64), |mut acc, b| {
                use std::fmt::Write;
                let _ = write!(&mut acc, "{b:02x}");
                acc
            });
        files_sha256.insert(rel.clone(), HexDigest64::parse("sha256", sha_hex)?);
        files_blake3.insert(rel.clone(), blake3_of(data)?);
    }

    Ok(CaseManifest::new(CaseManifestInit {
        schema_version: "0.2".to_owned(),
        case_id: CaseId::parse("2026-12-03_t3_10483c2e")?,
        revision: RevisionNumber::new(1)?,
        data_rights: DataRights::OwnPrivate,
        sensitivity: Sensitivity::Normal,
        allow_export: true,
        link_confidence: LinkConfidence::Exact,
        project: ProjectMetadata {
            repo_id: Some("github.com/acme/demo".to_owned()),
            cwd_hash: None,
            branch: None,
            base_commit: None,
            final_commit: None,
        },
        provenance: ProvenanceMetadata {
            clients: vec!["t3".to_owned()],
            models: Some(vec!["gpt-5".to_owned()]),
            home_rules_sha: None,
            dotfiles_sha: None,
            parent_session_id: None,
        },
        signals: CaseSignals {
            outcome: "success".to_owned(),
            verification_ran: true,
            tests_passed: true,
            human_corrections: 0,
            benchmark_candidate: false,
        },
        artifacts: Vec::new(),
        files_sha256,
        files_blake3,
    })?)
}

#[tokio::test]
async fn split_key_isolation_prevents_sanitized_key_from_decrypting_raw_and_verifies_upload()
-> TestResult {
    let san_keys = AgeSanitizedKeyRing::generate();
    let raw_keys = AgeRawKeyRing::generate();
    assert_ne!(san_keys.recipient_string(), raw_keys.recipient_string());

    let raw_secret = concat!(r#"{"raw_secret":"sk-"#, r#"proj-supersecret1234567890"}"#).as_bytes();
    let (raw_digest, raw_ct) = seal_raw_object(raw_secret, &raw_keys)?;
    assert!(
        open_sanitized_object(
            &raw_digest,
            &raw_ct,
            &san_keys,
            DEFAULT_MAX_DECOMPRESSED_BYTES
        )
        .is_err()
    );
    let ok_raw = open_raw_object(
        &raw_digest,
        &raw_ct,
        &raw_keys,
        DEFAULT_MAX_DECOMPRESSED_BYTES,
    )?;
    assert_eq!(ok_raw.as_ref(), raw_secret);

    let san_bytes = Bytes::from_static(b"{\"case_id\":\"2026-12-03_t3_10483c2e\"}\n");
    let raw_bytes = Bytes::from_static(raw_secret);
    let mut files = BTreeMap::new();
    let raw_rel = SafeRelPath::parse("raw/t3_session.json")?;
    let san_rel = SafeRelPath::parse("distilled/card.json")?;
    files.insert(raw_rel.clone(), raw_bytes.clone());
    files.insert(san_rel.clone(), san_bytes.clone());

    let manifest = split_key_manifest(&files)?;

    let tmp = TempDir::new()?;
    let vault = OpenDalVault::fs("primary", tmp.path().join("vault"))?;
    let (report, proof) =
        upload_and_verify_revision(&vault, &san_keys, &raw_keys, &manifest, &files).await?;
    assert_eq!(report.uploaded_objects, 2);
    assert_eq!(report.verified_objects, 2);
    assert_eq!(report.sanitized_objects.len(), 1);
    assert!(report.sanitized_objects.contains_key(&san_rel));
    assert!(!report.sanitized_objects.contains_key(&raw_rel));
    assert_eq!(proof.verified_files(), 2);

    let (report2, _) =
        upload_and_verify_revision(&vault, &san_keys, &raw_keys, &manifest, &files).await?;
    assert_eq!(report2.uploaded_objects, 0);
    assert_eq!(report2.deduplicated_objects, 2);

    let scrubbed = scrub_revision(&vault, &san_keys, &raw_keys, &manifest).await?;
    assert_eq!(scrubbed, 2);
    Ok(())
}
