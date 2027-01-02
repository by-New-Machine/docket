use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use docket_spec::{CaseManifest, KeyDomain, SafeRelPath};
use docket_vault::{
    AgeSanitizedKeyRing, DEFAULT_MAX_DECOMPRESSED_BYTES, SanitizedVaultReader, VaultBackend,
    VaultError, blake3_of, seal_sanitized_object,
};
use docket_vault_raw::{
    AgeRawKeyRing, scrub_revision, seal_raw_object, upload_and_verify_revision,
};

use super::{TestResult, observed::Observed, split_key_manifest};

fn files() -> Result<BTreeMap<SafeRelPath, Bytes>, docket_spec::SpecError> {
    let same = Bytes::from_static(b"same plaintext");
    Ok(BTreeMap::from([
        (SafeRelPath::parse("raw/source")?, same.clone()),
        (SafeRelPath::parse("distilled/card")?, same.clone()),
        (SafeRelPath::parse("sanitized/card-copy")?, same),
    ]))
}

#[tokio::test]
async fn corrupt_upload_never_commits_a_ref_or_proof() -> TestResult {
    let mut vault = Observed::new("primary")?;
    vault.corrupt_object = true;
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    let files = files()?;
    let manifest = split_key_manifest(&files)?;
    assert!(
        upload_and_verify_revision(&vault, &san, &raw, &manifest, &files)
            .await
            .is_err()
    );
    assert_eq!(vault.ref_writes.load(Ordering::SeqCst), 0);
    assert_eq!(vault.proof_writes.load(Ordering::SeqCst), 0);
    assert!(matches!(
        vault.get_ref(manifest.case_id(), manifest.revision()).await,
        Err(VaultError::NotFound(_))
    ));
    Ok(())
}

#[tokio::test]
async fn retries_verify_each_domain_and_digest_once_and_can_repair_corruption() -> TestResult {
    let vault = Observed::new("primary")?;
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    let files = files()?;
    let manifest = split_key_manifest(&files)?;
    let (fresh, proof) = upload_and_verify_revision(&vault, &san, &raw, &manifest, &files).await?;
    assert_eq!(fresh.uploaded_objects, 2);
    assert_eq!(fresh.sanitized_objects.len(), 2);
    assert_eq!(proof.verified_files(), 3);
    assert_eq!(vault.object_reads(), 2);
    let (again, _) = upload_and_verify_revision(&vault, &san, &raw, &manifest, &files).await?;
    assert_eq!(again.uploaded_objects, 0);
    assert_eq!(again.verified_objects, 3);
    assert_eq!(again.deduplicated_objects, 3);
    assert_eq!(vault.object_reads(), 2);

    let digest = blake3_of(b"same plaintext")?;
    vault
        .store
        .put_object(KeyDomain::Raw, &digest, Bytes::from_static(b"broken"))
        .await?;
    let (repaired, _) = upload_and_verify_revision(&vault, &san, &raw, &manifest, &files).await?;
    assert_eq!(repaired.uploaded_objects, 1);
    assert_eq!(repaired.deduplicated_objects, 2);
    assert_eq!(vault.object_reads(), 3);
    assert_eq!(scrub_revision(&vault, &san, &raw, &manifest).await?, 3);
    assert_eq!(vault.object_reads(), 2);
    Ok(())
}

#[tokio::test]
async fn mismatched_sha256_cannot_publish_even_when_blake3_matches() -> TestResult {
    let vault = Observed::new("primary")?;
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    let files = files()?;
    let manifest = split_key_manifest(&files)?;
    upload_and_verify_revision(&vault, &san, &raw, &manifest, &files).await?;
    let mut altered = serde_json::to_value(&manifest)?;
    altered["files_sha256"]["raw/source"] = serde_json::json!("0".repeat(64));
    let wrong: CaseManifest = serde_json::from_value(altered)?;
    assert!(matches!(
        upload_and_verify_revision(&vault, &san, &raw, &wrong, &files).await,
        Err(VaultError::IntegrityMismatch { .. })
    ));
    assert_eq!(vault.ref_writes.load(Ordering::SeqCst), 1);
    assert_eq!(vault.proof_writes.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn oversized_last_file_stops_before_first_write() -> TestResult {
    let vault = Observed::new("primary")?;
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    let mut files = files()?;
    let manifest = split_key_manifest(&files)?;
    let huge = Bytes::from(vec![
        0;
        usize::try_from(DEFAULT_MAX_DECOMPRESSED_BYTES)? + 1
    ]);
    files.insert(SafeRelPath::parse("sanitized/card-copy")?, huge.clone());
    assert!(
        upload_and_verify_revision(&vault, &san, &raw, &manifest, &files)
            .await
            .is_err()
    );
    assert_eq!(vault.writes.load(Ordering::SeqCst), 0);
    assert_eq!(vault.ref_writes.load(Ordering::SeqCst), 0);
    assert!(seal_sanitized_object(&huge, &san).is_err());
    assert!(seal_raw_object(&huge, &raw).is_err());
    Ok(())
}

#[tokio::test]
async fn chunked_raw_parts_upload_verify_and_scrub_under_raw_domain() -> TestResult {
    let vault = Observed::new("primary")?;
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    let files = BTreeMap::from([
        (
            SafeRelPath::parse("raw/codex_large.jsonl.part-0001")?,
            Bytes::from_static(b"part-one-raw-payload"),
        ),
        (
            SafeRelPath::parse("raw/codex_large.jsonl.part-0002")?,
            Bytes::from_static(b"part-two-raw-payload"),
        ),
        (
            SafeRelPath::parse("distilled/card.json")?,
            Bytes::from_static(b"{\"ok\":true}"),
        ),
    ]);
    let manifest = split_key_manifest(&files)?;
    let (report, proof) = upload_and_verify_revision(&vault, &san, &raw, &manifest, &files).await?;
    assert_eq!(report.uploaded_objects, 3);
    assert_eq!(report.sanitized_objects.len(), 1);
    assert_eq!(proof.verified_files(), 3);
    assert_eq!(scrub_revision(&vault, &san, &raw, &manifest).await?, 3);
    Ok(())
}

#[tokio::test]
async fn staged_bytes_define_the_ref_and_retries_accept_only_an_identical_manifest() -> TestResult {
    use docket_vault::{LocalFsVault, SanitizedKeyRing};
    use docket_vault_raw::upload_and_verify_revision_with_manifest_bytes;

    let tmp = tempfile::TempDir::new()?;
    let vault = LocalFsVault::open_or_create(tmp.path())?.with_noclobber_writes(true);
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    let files = files()?;
    let manifest = split_key_manifest(&files)?;
    let bytes = format!("  {}\r\n", serde_json::to_string(&manifest)?).into_bytes();
    let wrong = serde_json::to_vec(&serde_json::json!({"revision": 2}))?;
    assert!(
        upload_and_verify_revision_with_manifest_bytes(
            &vault, &san, &raw, &manifest, &wrong, &files
        )
        .await
        .is_err()
    );
    assert!(!tmp.path().join("objects").exists());

    for uploaded in [2, 0] {
        let (report, _) = upload_and_verify_revision_with_manifest_bytes(
            &vault, &san, &raw, &manifest, &bytes, &files,
        )
        .await?;
        assert_eq!(report.uploaded_objects, uploaded);
        assert_eq!(report.snapshot_id, &blake3_of(&bytes)?.as_str()[..16]);
        let ct = vault
            .get_ref(manifest.case_id(), manifest.revision())
            .await?;
        assert_eq!(san.decrypt_sanitized(&ct)?.as_ref(), bytes);
    }
    assert!(matches!(
        upload_and_verify_revision(&vault, &san, &raw, &manifest, &files).await,
        Err(VaultError::Conflict(_))
    ));
    Ok(())
}

#[tokio::test]
async fn corrupt_ref_prevents_restore_proof() -> TestResult {
    let mut vault = Observed::new("primary")?;
    vault.corrupt_ref = true;
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    let files = files()?;
    let manifest = split_key_manifest(&files)?;
    assert!(
        upload_and_verify_revision(&vault, &san, &raw, &manifest, &files)
            .await
            .is_err()
    );
    assert_eq!(vault.ref_writes.load(Ordering::SeqCst), 1);
    assert_eq!(vault.ref_reads.load(Ordering::SeqCst), 1);
    assert_eq!(vault.proof_writes.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
async fn write_once_replica_restores_exact_staged_bytes_and_both_domains() -> TestResult {
    use docket_vault::{LocalFsVault, SanitizedKeyRing, VaultMeta, replicate_revision_opaque};
    use docket_vault_raw::upload_and_verify_revision_with_manifest_bytes;

    let tmp = tempfile::TempDir::new()?;
    let primary =
        LocalFsVault::open_or_create(tmp.path().join("primary"))?.with_noclobber_writes(true);
    let secondary =
        LocalFsVault::open_or_create(tmp.path().join("secondary"))?.with_noclobber_writes(true);
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    primary
        .put_vault_meta(&VaultMeta {
            format_version: "0.2".into(),
            hash_algorithm: "blake3".into(),
            raw_recipient: raw.recipient_string(),
            sanitized_recipient: san.recipient_string(),
        })
        .await?;
    let files = files()?;
    let manifest = split_key_manifest(&files)?;
    let bytes = serde_json::to_vec(&manifest)?;
    let id = manifest.case_id();
    let rev = manifest.revision();
    upload_and_verify_revision_with_manifest_bytes(&primary, &san, &raw, &manifest, &bytes, &files)
        .await?;
    for replicated in [2, 0] {
        let outcome =
            replicate_revision_opaque(&primary, &secondary, &san, id, rev, "replica").await?;
        assert_eq!(outcome.report.replicated_objects, replicated);
        assert_eq!(outcome.proof.verified_objects(), files.len());
    }
    let restored = LocalFsVault::open_existing(secondary.root())?;
    let remote_ref = restored.get_ref(id, rev).await?;
    assert_eq!(remote_ref, primary.get_ref(id, rev).await?);
    let remote_bytes = san.decrypt_sanitized(&remote_ref)?;
    assert_eq!(remote_bytes.as_ref(), bytes);
    let remote_manifest = serde_json::from_slice(&remote_bytes)?;
    assert_eq!(
        scrub_revision(&restored, &san, &raw, &remote_manifest).await?,
        files.len()
    );
    Ok(())
}

#[tokio::test]
async fn streaming_source_reads_one_file_at_a_time_across_two_passes() -> TestResult {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use docket_vault_raw::{StagedFileSource, upload_and_verify_revision_from_source};

    struct CountingSource {
        active: AtomicUsize,
        max_active: AtomicUsize,
        reads: Mutex<BTreeMap<String, usize>>,
    }

    impl StagedFileSource for CountingSource {
        fn read_file(&self, rel: &SafeRelPath) -> Result<Bytes, VaultError> {
            let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(now, Ordering::SeqCst);
            let mut counts = self
                .reads
                .lock()
                .map_err(|_| VaultError::Backend("counting source lock poisoned".into()))?;
            *counts.entry(rel.as_str().to_owned()).or_default() += 1;
            drop(counts);
            let bytes = match rel.as_str() {
                "raw/source" | "distilled/card" | "sanitized/card-copy" => {
                    Bytes::from_static(b"same plaintext")
                }
                other => {
                    self.active.fetch_sub(1, Ordering::SeqCst);
                    return Err(VaultError::NotFound(other.to_owned()));
                }
            };
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(bytes)
        }
    }

    let vault = Observed::new("primary")?;
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    let fixture = files()?;
    let manifest = split_key_manifest(&fixture)?;
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let source = CountingSource {
        active: AtomicUsize::new(0),
        max_active: AtomicUsize::new(0),
        reads: Mutex::new(BTreeMap::new()),
    };

    let (report, proof) = upload_and_verify_revision_from_source(
        &vault,
        &san,
        &raw,
        &manifest,
        &manifest_bytes,
        &source,
    )
    .await?;
    assert_eq!(report.uploaded_objects, 2);
    assert_eq!(report.deduplicated_objects, 1);
    assert_eq!(report.verified_objects, 3);
    assert_eq!(proof.verified_files(), 3);
    assert_eq!(source.max_active.load(Ordering::SeqCst), 1);

    let counts = source
        .reads
        .lock()
        .map_err(|_| "counting source lock poisoned")?;
    assert_eq!(counts.get("distilled/card").copied(), Some(2));
    assert_eq!(counts.get("raw/source").copied(), Some(2));
    assert_eq!(counts.get("sanitized/card-copy").copied(), Some(1));
    assert_eq!(counts.values().sum::<usize>(), 5);
    Ok(())
}

#[tokio::test]
async fn mid_upload_toctou_tampering_fails_before_put_object() -> TestResult {
    use std::sync::Mutex;

    use docket_vault_raw::{StagedFileSource, upload_and_verify_revision_from_source};

    struct TamperingSource {
        target: String,
        reads: Mutex<BTreeMap<String, usize>>,
    }

    impl StagedFileSource for TamperingSource {
        fn read_file(&self, rel: &SafeRelPath) -> Result<Bytes, VaultError> {
            let mut counts = self
                .reads
                .lock()
                .map_err(|_| VaultError::Backend("tampering source lock poisoned".into()))?;
            let count = counts.entry(rel.as_str().to_owned()).or_default();
            *count += 1;
            let current = *count;
            drop(counts);
            if rel.as_str() == self.target && current == 2 {
                return Ok(Bytes::from_static(b"tampered mid-upload bytes"));
            }
            match rel.as_str() {
                "distilled/card" => Ok(Bytes::from_static(b"{\"card\":1}")),
                "raw/source" => Ok(Bytes::from_static(b"raw session payload")),
                other => Err(VaultError::NotFound(other.to_owned())),
            }
        }
    }

    let vault = Observed::new("primary")?;
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();
    let fixture = BTreeMap::from([
        (
            SafeRelPath::parse("distilled/card")?,
            Bytes::from_static(b"{\"card\":1}"),
        ),
        (
            SafeRelPath::parse("raw/source")?,
            Bytes::from_static(b"raw session payload"),
        ),
    ]);
    let raw_digest = blake3_of(b"raw session payload")?;
    let manifest = split_key_manifest(&fixture)?;
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let source = TamperingSource {
        target: "raw/source".to_owned(),
        reads: Mutex::new(BTreeMap::new()),
    };

    let err = upload_and_verify_revision_from_source(
        &vault,
        &san,
        &raw,
        &manifest,
        &manifest_bytes,
        &source,
    )
    .await;
    assert!(matches!(err, Err(VaultError::IntegrityMismatch { .. })));
    assert!(matches!(
        vault.get_object(KeyDomain::Raw, &raw_digest).await,
        Err(VaultError::NotFound(_))
    ));
    assert_eq!(vault.ref_writes.load(Ordering::SeqCst), 0);
    assert_eq!(vault.proof_writes.load(Ordering::SeqCst), 0);
    Ok(())
}

struct SlowTrackingVault {
    inner: docket_vault::OpenDalVault,
    put_in_flight: std::sync::atomic::AtomicUsize,
    put_peak: std::sync::atomic::AtomicUsize,
    get_in_flight: std::sync::atomic::AtomicUsize,
    get_peak: std::sync::atomic::AtomicUsize,
}

impl SlowTrackingVault {
    fn new(id: &str) -> Result<Self, VaultError> {
        use std::sync::atomic::AtomicUsize;

        Ok(Self {
            inner: docket_vault::OpenDalVault::memory(id)?,
            put_in_flight: AtomicUsize::new(0),
            put_peak: AtomicUsize::new(0),
            get_in_flight: AtomicUsize::new(0),
            get_peak: AtomicUsize::new(0),
        })
    }

    fn reset_peaks(&self) {
        self.put_peak.store(0, Ordering::SeqCst);
        self.get_peak.store(0, Ordering::SeqCst);
    }
}

impl SanitizedVaultReader for SlowTrackingVault {
    fn backend_id(&self) -> &str {
        self.inner.backend_id()
    }

    fn get_sanitized_object<'a>(
        &'a self,
        digest: &'a docket_spec::Blake3Digest,
    ) -> docket_vault::BoxFuture<'a, Result<Bytes, VaultError>> {
        self.get_object(KeyDomain::Sanitized, digest)
    }

    fn head_sanitized_object<'a>(
        &'a self,
        digest: &'a docket_spec::Blake3Digest,
    ) -> docket_vault::BoxFuture<'a, Result<Option<u64>, VaultError>> {
        self.head_object(KeyDomain::Sanitized, digest)
    }

    fn get_ref<'a>(
        &'a self,
        case_id: &'a docket_spec::CaseId,
        revision: docket_spec::RevisionNumber,
    ) -> docket_vault::BoxFuture<'a, Result<Bytes, VaultError>> {
        self.inner.get_ref(case_id, revision)
    }

    fn get_proof<'a>(
        &'a self,
        case_id: &'a docket_spec::CaseId,
        revision: docket_spec::RevisionNumber,
    ) -> docket_vault::BoxFuture<'a, Result<Bytes, VaultError>> {
        self.inner.get_proof(case_id, revision)
    }

    fn list_refs<'a>(
        &'a self,
        case_id: Option<&'a docket_spec::CaseId>,
    ) -> docket_vault::BoxFuture<'a, Result<Vec<docket_vault::RefKey>, VaultError>> {
        self.inner.list_refs(case_id)
    }

    fn get_vault_meta(
        &self,
    ) -> docket_vault::BoxFuture<'_, Result<docket_vault::VaultMeta, VaultError>> {
        self.inner.get_vault_meta()
    }

    fn health_check(
        &self,
    ) -> docket_vault::BoxFuture<'_, Result<docket_vault::BackendHealth, VaultError>> {
        self.inner.health_check()
    }
}

impl VaultBackend for SlowTrackingVault {
    fn put_vault_meta<'a>(
        &'a self,
        meta: &'a docket_vault::VaultMeta,
    ) -> docket_vault::BoxFuture<'a, Result<(), VaultError>> {
        self.inner.put_vault_meta(meta)
    }

    fn put_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a docket_spec::Blake3Digest,
        ciphertext: Bytes,
    ) -> docket_vault::BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move {
            let active = self.put_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.put_peak.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let res = self.inner.put_object(domain, digest, ciphertext).await;
            self.put_in_flight.fetch_sub(1, Ordering::SeqCst);
            res
        })
    }

    fn get_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a docket_spec::Blake3Digest,
    ) -> docket_vault::BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move {
            let active = self.get_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.get_peak.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            let res = self.inner.get_object(domain, digest).await;
            self.get_in_flight.fetch_sub(1, Ordering::SeqCst);
            res
        })
    }

    fn head_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a docket_spec::Blake3Digest,
    ) -> docket_vault::BoxFuture<'a, Result<Option<u64>, VaultError>> {
        self.inner.head_object(domain, digest)
    }

    fn put_ref<'a>(
        &'a self,
        case_id: &'a docket_spec::CaseId,
        revision: docket_spec::RevisionNumber,
        ciphertext: Bytes,
    ) -> docket_vault::BoxFuture<'a, Result<(), VaultError>> {
        self.inner.put_ref(case_id, revision, ciphertext)
    }

    fn put_proof<'a>(
        &'a self,
        case_id: &'a docket_spec::CaseId,
        revision: docket_spec::RevisionNumber,
        proof_json: Bytes,
    ) -> docket_vault::BoxFuture<'a, Result<(), VaultError>> {
        self.inner.put_proof(case_id, revision, proof_json)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_upload_verify_and_scrub_bound_object_concurrency() -> TestResult {
    let vault = SlowTrackingVault::new("parallel-primary")?;
    let san = AgeSanitizedKeyRing::generate();
    let raw = AgeRawKeyRing::generate();

    let mut staged = BTreeMap::new();
    let mut keys = Vec::new();
    for i in 0..16_u32 {
        let (layer, domain) = if i % 2 == 0 {
            ("raw", KeyDomain::Raw)
        } else {
            ("sanitized", KeyDomain::Sanitized)
        };
        let path = SafeRelPath::parse(format!("{layer}/item-{i:02}"))?;
        let data = Bytes::from(format!("object-payload-{i:02}"));
        keys.push((domain, blake3_of(&data)?));
        staged.insert(path, data);
    }
    let manifest = split_key_manifest(&staged)?;

    let (first, proof) = upload_and_verify_revision(&vault, &san, &raw, &manifest, &staged).await?;
    assert_eq!(first.uploaded_objects, 16);
    assert_eq!(first.deduplicated_objects, 0);
    assert_eq!(first.verified_objects, 16);
    assert_eq!(proof.verified_files(), 16);
    let put_peak = vault.put_peak.load(Ordering::SeqCst);
    let get_peak = vault.get_peak.load(Ordering::SeqCst);
    assert!(
        (2..=4).contains(&put_peak),
        "expected bounded upload concurrency 2..=4, got {put_peak}"
    );
    assert!(
        (2..=4).contains(&get_peak),
        "expected bounded verify concurrency 2..=4, got {get_peak}"
    );

    // Repeating upload deduplicates all 16 objects.
    let (second, _) = upload_and_verify_revision(&vault, &san, &raw, &manifest, &staged).await?;
    assert_eq!(second.uploaded_objects, 0);
    assert_eq!(second.deduplicated_objects, 16);
    assert_eq!(second.verified_objects, 16);

    // Corrupting one raw and one sanitized object repairs only those 2.
    for (domain, digest) in keys.iter().take(2) {
        vault
            .inner
            .put_object(*domain, digest, Bytes::from_static(b"corrupted"))
            .await?;
    }
    let (repaired, _) = upload_and_verify_revision(&vault, &san, &raw, &manifest, &staged).await?;
    assert_eq!(repaired.uploaded_objects, 2);
    assert_eq!(repaired.deduplicated_objects, 14);
    assert_eq!(repaired.verified_objects, 16);

    // Scrubbing also runs concurrently within the same bound.
    vault.reset_peaks();
    let scrubbed = scrub_revision(&vault, &san, &raw, &manifest).await?;
    assert_eq!(scrubbed, 16);
    let scrub_peak = vault.get_peak.load(Ordering::SeqCst);
    assert!(
        (2..=4).contains(&scrub_peak),
        "expected bounded scrub concurrency 2..=4, got {scrub_peak}"
    );
    Ok(())
}
