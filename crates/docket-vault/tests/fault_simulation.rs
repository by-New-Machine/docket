#![cfg(feature = "raw-custody")]

mod fault_sim;
use bytes::Bytes;
use docket_spec::{
    CaseManifest, CaseManifestInit, HexDigest64, KeyDomain, RestoreProof, SafeRelPath,
    SecondaryReplicationProof, SnapshotId,
};
use docket_vault::{
    AgeRawKeyRing, AgeSanitizedKeyRing, LocalFsVault, OpenDalVault, RawKeyRing, ReplicationOutcome,
    SanitizedKeyRing, SanitizedVaultReader, UploadVerifyReport, VaultBackend, VaultError,
    VaultMeta, blake3_of, domain_for_staged_path, replicate_revision_opaque, scrub_revision,
    upload_and_verify_revision,
};
use fault_sim::{Fault, FaultInjectingVault, Op, damage};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Duration;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const PUBLICATION_TIMEOUT: Duration = Duration::from_secs(10);

enum RefState {
    Unpublished,
    Committed,
}

impl RefState {
    fn after_fault(op: Op) -> Self {
        match op {
            Op::GetRef | Op::Proof => Self::Committed,
            _ => Self::Unpublished,
        }
    }
}

struct Revision<S = AgeSanitizedKeyRing, R = AgeRawKeyRing> {
    sanitized: S,
    raw: R,
    meta: VaultMeta,
    manifest: CaseManifest,
    files: BTreeMap<SafeRelPath, Bytes>,
    encoded: Vec<u8>,
}

impl Revision {
    fn new() -> TestResult<Self> {
        let raw = AgeRawKeyRing::generate();
        let recipient = raw.recipient_string();
        Self::stage(AgeSanitizedKeyRing::generate(), raw, recipient)
    }
}

impl<S: SanitizedKeyRing, R: RawKeyRing> Revision<S, R> {
    fn stage(sanitized: S, raw: R, raw_recipient: String) -> TestResult<Self> {
        let mut init: CaseManifestInit = serde_json::from_str(include_str!(
            "../../../fixtures/t3-codex-basic/expected/manifest.json"
        ))?;
        init.schema_version = "0.2".into();
        init.artifacts.clear();
        init.files_sha256.clear();
        init.files_blake3.clear();
        let mut files = BTreeMap::new();
        for path in [
            "raw/session",
            "raw/large.part-0001",
            "raw/large.part-0002",
            "sanitized/events.jsonl",
            "distilled/card.json",
            "sanitized/blobs/a",
            "sanitized/blobs/b",
        ] {
            let data = Bytes::from_static(path.as_bytes());
            let rel = SafeRelPath::parse(path)?;
            init.files_sha256.insert(
                rel.clone(),
                HexDigest64::parse(
                    "sha256",
                    format!("{:x}", Bytes::copy_from_slice(&Sha256::digest(&data))),
                )?,
            );
            init.files_blake3.insert(rel.clone(), blake3_of(&data)?);
            files.insert(rel, data);
        }
        let manifest = CaseManifest::new(init)?;
        let mut encoded = serde_json::to_vec_pretty(&manifest)?;
        encoded.push(b'\n');
        let meta = VaultMeta {
            format_version: "0.2".into(),
            hash_algorithm: "blake3".into(),
            raw_recipient,
            sanitized_recipient: sanitized.recipient_string(),
        };
        Ok(Self {
            sanitized,
            raw,
            meta,
            manifest,
            files,
            encoded,
        })
    }
    async fn upload(
        &self,
        v: &impl VaultBackend,
    ) -> Result<(UploadVerifyReport, RestoreProof), VaultError> {
        upload_and_verify_revision(v, &self.sanitized, &self.raw, &self.manifest, &self.files).await
    }
    async fn replicate(
        &self,
        p: &impl VaultBackend,
        s: &impl VaultBackend,
    ) -> Result<ReplicationOutcome, VaultError> {
        replicate_revision_opaque(
            p,
            s,
            &self.sanitized,
            self.manifest.case_id(),
            self.manifest.revision(),
            s.backend_id(),
        )
        .await
    }
    async fn reference(&self, v: &impl VaultBackend) -> Result<Bytes, VaultError> {
        v.get_ref(self.manifest.case_id(), self.manifest.revision())
            .await
    }
    async fn scrub(&self, v: &impl VaultBackend) -> Result<usize, VaultError> {
        scrub_revision(v, &self.sanitized, &self.raw, &self.manifest).await
    }
    async fn verify(&self, v: &impl VaultBackend) -> TestResult<Bytes> {
        assert_eq!(v.get_vault_meta().await?, self.meta);
        let reference = self.reference(v).await?;
        assert_eq!(
            self.sanitized.decrypt_sanitized(&reference)?.as_ref(),
            self.encoded
        );
        assert_eq!(self.scrub(v).await?, self.files.len());
        Ok(reference)
    }
    async fn assert_unpublished(&self, v: &impl VaultBackend, checkpoint: &str) -> TestResult {
        assert!(
            matches!(self.reference(v).await, Err(VaultError::NotFound(_))),
            "{checkpoint}: ref was visible or returned an unexpected error before publication"
        );
        assert!(
            v.list_refs(Some(self.manifest.case_id())).await?.is_empty(),
            "{checkpoint}: ref was listed before publication"
        );
        Ok(())
    }
    async fn assert_durable_prefix(
        &self,
        store: &impl VaultBackend,
        count: usize,
        checkpoint: &str,
    ) -> TestResult {
        for (index, (path, digest)) in self.manifest.files_blake3().iter().enumerate() {
            let domain = domain_for_staged_path(path)?;
            assert_eq!(
                store.head_object(domain, digest).await?.is_some(),
                index < count,
                "{checkpoint}: unexpected object presence at {path:?}"
            );
        }
        Ok(())
    }
    async fn assert_failed_upload(
        &self,
        store: &impl VaultBackend,
        op: Op,
        checkpoint: &str,
    ) -> TestResult {
        match RefState::after_fault(op) {
            RefState::Unpublished => self.assert_unpublished(store, checkpoint).await?,
            RefState::Committed => {
                self.verify(store).await?;
            }
        }
        Ok(())
    }
    async fn assert_failed_copy(
        &self,
        primary: &impl VaultBackend,
        secondary: &FaultInjectingVault<impl VaultBackend>,
        op: Op,
        checkpoint: &str,
    ) -> TestResult {
        assert_eq!(secondary.proof_attempts(), 0, "{checkpoint}: proof write");
        match RefState::after_fault(op) {
            RefState::Unpublished => {
                self.assert_unpublished(&secondary.store, checkpoint)
                    .await?;
            }
            RefState::Committed => {
                assert_eq!(
                    self.reference(&secondary.store).await?,
                    self.reference(primary).await?,
                    "{checkpoint}: committed ref differs from source"
                );
                for (path, digest) in self.manifest.files_blake3() {
                    let domain = domain_for_staged_path(path)?;
                    assert_eq!(
                        secondary.store.get_object(domain, digest).await?,
                        primary.get_object(domain, digest).await?,
                        "{checkpoint}: committed ciphertext differs from source at {path:?}"
                    );
                }
            }
        }
        Ok(())
    }
    fn check_upload(
        &self,
        (report, proof): (UploadVerifyReport, RestoreProof),
        reused: usize,
    ) -> TestResult {
        let n = self.files.len();
        assert_eq!(report.deduplicated_objects, reused);
        assert_eq!(report.uploaded_objects, n - reused);
        assert_eq!(report.verified_objects, n);
        let snapshot = SnapshotId::parse(&blake3_of(&self.encoded)?.as_str()[..16])?;
        assert_eq!(
            proof,
            RestoreProof::new(
                self.manifest.case_id().clone(),
                self.manifest.revision(),
                snapshot,
                n
            )?
        );
        Ok(())
    }
    fn check_copy(&self, out: &ReplicationOutcome, reused: usize) -> TestResult {
        let n = self.files.len();
        assert_eq!(out.report.deduplicated_objects, reused);
        assert_eq!(out.report.replicated_objects, n - reused);
        assert_eq!(out.report.verified_objects, n);
        assert_eq!(
            out.proof,
            SecondaryReplicationProof::new(
                self.manifest.case_id().clone(),
                self.manifest.revision(),
                "primary",
                "secondary",
                n
            )?
        );
        Ok(())
    }
    async fn primary(&self) -> TestResult<OpenDalVault> {
        let p = OpenDalVault::memory("primary")?;
        p.put_vault_meta(&self.meta).await?;
        self.check_upload(self.upload(&p).await?, 0)?;
        Ok(p)
    }
}

fn assert_injected<T>(result: Result<T, VaultError>) {
    assert!(matches!(result,Err(VaultError::Backend(message)) if message=="injected fault"));
}

#[tokio::test]
async fn crash_before_publication_reuses_only_durable_objects() -> TestResult {
    let r = Revision::new()?;
    let n = r.files.len();
    let writes = (1..=n).map(|i| (Op::Put, i, Fault::AfterWrite, i));
    for (op, i, fault, reused) in
        writes.chain([(Op::PutRef, 1, Fault::Io, n), (Op::Proof, 1, Fault::Io, n)])
    {
        let checkpoint = format!("primary {op:?} #{i} {fault:?}");
        let dir = tempfile::tempdir()?;
        let v = FaultInjectingVault::new(LocalFsVault::open_or_create(dir.path())?, op, i, fault);
        v.put_vault_meta(&r.meta).await?;
        assert_injected(r.upload(&v).await);
        assert!(v.fired());
        assert_eq!(
            v.proof_attempts(),
            usize::from(op == Op::Proof),
            "{checkpoint}"
        );
        let reopened = LocalFsVault::open_existing(dir.path())?;
        r.assert_failed_upload(&reopened, op, &checkpoint).await?;
        r.assert_durable_prefix(&reopened, reused, &checkpoint)
            .await?;
        let id = r.manifest.case_id();
        let rev = r.manifest.revision();
        assert!(
            matches!(
                reopened.open_proof_file(id, rev),
                Err(VaultError::NotFound(_))
            ),
            "{checkpoint}: proof was visible or returned an unexpected error"
        );
        r.check_upload(r.upload(&reopened).await?, reused)?;
        reopened.open_proof_file(id, rev)?;
        r.verify(&reopened).await?;
    }
    Ok(())
}

#[tokio::test]
async fn partial_secondary_copy_rechecks_each_durable_prefix() -> TestResult {
    let r = Revision::new()?;
    let p = r.primary().await?;
    let n = r.files.len();
    let objects = (1..=n).flat_map(|i| [(Op::Put, i, i - 1), (Op::Get, i, i)]);
    for (op, i, reused) in objects.chain([
        (Op::Meta, 1, 0),
        (Op::Init, 1, 0),
        (Op::Head, 1, 0),
        (Op::PutRef, 1, n),
        (Op::GetRef, 1, n),
    ]) {
        let checkpoint = format!("secondary {op:?} #{i}");
        let s = FaultInjectingVault::new(OpenDalVault::memory("secondary")?, op, i, Fault::Io);
        assert_injected(r.replicate(&p, &s).await);
        assert!(s.fired());
        r.assert_failed_copy(&p, &s, op, &checkpoint).await?;
        r.assert_durable_prefix(&s.store, reused, &checkpoint)
            .await?;
        r.check_copy(&r.replicate(&p, &s).await?, reused)?;
        r.check_copy(&r.replicate(&p, &s).await?, n)?;
        assert_eq!(r.verify(&p).await?, r.verify(&s).await?);
    }
    Ok(())
}

#[tokio::test]
async fn authenticated_reads_and_secondary_readback_reject_tampering() -> TestResult {
    let r = Revision::new()?;
    let p = r.primary().await?;
    for fault in [Fault::Flip, Fault::Truncate] {
        // Manifest iteration is ordered by path, with card first and raw session fourth.
        for (op, i) in [(Op::Get, 1), (Op::Get, 4), (Op::GetRef, 1)] {
            let checkpoint = format!("{op:?} #{i} {fault:?}");
            let v = FaultInjectingVault::new(OpenDalVault::memory("primary")?, op, i, fault);
            v.put_vault_meta(&r.meta).await?;
            assert!(matches!(r.upload(&v).await, Err(VaultError::Crypto(_))));
            assert!(v.fired());
            assert_eq!(v.proof_attempts(), 0, "{checkpoint}: proof write");
            r.assert_failed_upload(&v.store, op, &checkpoint).await?;

            let s = FaultInjectingVault::new(OpenDalVault::memory("secondary")?, op, i, fault);
            assert!(matches!(
                r.replicate(&p, &s).await,
                Err(VaultError::IntegrityMismatch { .. })
            ));
            assert!(s.fired());
            r.assert_failed_copy(&p, &s, op, &checkpoint).await?;
            let source = FaultInjectingVault::new(r.primary().await?, op, i, fault);
            if op == Op::GetRef {
                let destination = OpenDalVault::memory("secondary")?;
                assert!(matches!(
                    r.replicate(&source, &destination).await,
                    Err(VaultError::Crypto(_))
                ));
                r.assert_unpublished(&destination, &checkpoint).await?;
            } else {
                assert!(matches!(r.scrub(&source).await, Err(VaultError::Crypto(_))));
            }
            assert!(source.fired());
            assert_eq!(
                source.proof_attempts(),
                0,
                "{checkpoint}: source proof write"
            );
            r.verify(&source.store).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn staging_repairs_damaged_source_and_opaque_copy() -> TestResult {
    let r = Revision::new()?;
    let p = r.primary().await?;
    for path in ["raw/session", "sanitized/events.jsonl"] {
        let path = SafeRelPath::parse(path)?;
        let domain = domain_for_staged_path(&path)?;
        let digest = &r.manifest.files_blake3()[&path];
        for fault in [Fault::Flip, Fault::Truncate] {
            let bytes = p.get_object(domain, digest).await?;
            let broken = damage(bytes, Some(fault));
            p.put_object(domain, digest, broken.clone()).await?;
            assert!(matches!(r.scrub(&p).await, Err(VaultError::Crypto(_))));
            // An opaque proof only binds a copy to the bytes read from the source.
            // Full custody must still reject those bytes on the secondary.
            let s = OpenDalVault::memory("secondary")?;
            r.check_copy(&r.replicate(&p, &s).await?, 0)?;
            assert_eq!(s.get_object(domain, digest).await?, broken);
            assert!(matches!(r.scrub(&s).await, Err(VaultError::Crypto(_))));
            r.check_upload(r.upload(&p).await?, r.files.len() - 1)?;
            r.check_copy(&r.replicate(&p, &s).await?, r.files.len() - 1)?;
            assert_eq!(r.verify(&p).await?, r.verify(&s).await?);
        }
    }
    Ok(())
}

#[tokio::test]
async fn metadata_races_do_not_publish_refs() -> TestResult {
    let r = Revision::new()?;
    let p = r.primary().await?;
    for (op, nth, fault) in [(Op::Meta, 2, Fault::Stale), (Op::Init, 1, Fault::Race)] {
        let checkpoint = format!("secondary {op:?} #{nth} {fault:?}");
        let s = FaultInjectingVault::new(OpenDalVault::memory("secondary")?, op, nth, fault);
        assert!(matches!(
            r.replicate(&p, &s).await,
            Err(VaultError::Conflict(_))
        ));
        assert!(s.fired());
        r.assert_failed_copy(&p, &s, op, &checkpoint).await?;
        if fault == Fault::Race {
            assert_ne!(s.get_vault_meta().await?, r.meta);
            assert!(matches!(
                r.replicate(&p, &s).await,
                Err(VaultError::Conflict(_))
            ));
            r.assert_failed_copy(&p, &s, op, &checkpoint).await?;
        } else {
            r.check_copy(&r.replicate(&p, &s).await?, 0)?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn overlapping_publication_and_replication_preserve_raw_isolation() -> TestResult {
    let r = Revision::new()?;
    let p = FaultInjectingVault::new(r.primary().await?, Op::PutRef, 1, Fault::PausePublication);
    let original_ref = r.reference(&p.store).await?;
    let s = FaultInjectingVault::new(
        OpenDalVault::memory("secondary")?,
        Op::Put,
        2,
        Fault::AfterWrite,
    );
    let upload = r.upload(&p);
    tokio::pin!(upload);
    tokio::time::timeout(PUBLICATION_TIMEOUT, async {
        tokio::select! {
            () = p.wait_for_publication() => Ok(()),
            _ = &mut upload => Err("upload completed before the publication checkpoint"),
        }
    })
    .await
    .map_err(|_| "upload did not reach the publication checkpoint")??;
    assert!(p.fired());
    assert_eq!(p.proof_attempts(), 0);
    assert_eq!(r.reference(&p.store).await?, original_ref);

    // Keep publication pending through the failed copy, retry and custody checks.
    assert_injected(r.replicate(&p, &s).await);
    assert!(s.fired());
    r.assert_failed_copy(&p, &s, Op::Put, "overlapping secondary write")
        .await?;
    r.assert_durable_prefix(&s.store, 2, "overlapping secondary write")
        .await?;
    r.check_copy(&r.replicate(&p, &s).await?, 2)?;
    for (path, digest) in r.manifest.files_blake3() {
        if domain_for_staged_path(path)? == KeyDomain::Raw {
            let bytes = p.get_object(KeyDomain::Raw, digest).await?;
            assert_eq!(s.get_object(KeyDomain::Raw, digest).await?, bytes);
            for fault in [None, Some(Fault::Flip), Some(Fault::Truncate)] {
                assert!(matches!(
                    r.sanitized.decrypt_sanitized(&damage(bytes.clone(), fault)),
                    Err(VaultError::Crypto(_))
                ));
            }
        }
    }
    assert_eq!(r.verify(&p).await?, r.verify(&s).await?);
    assert_eq!(p.proof_attempts(), 0);
    p.resume_publication();
    let uploaded = tokio::time::timeout(PUBLICATION_TIMEOUT, upload)
        .await
        .map_err(|_| "upload did not finish after publication resumed")??;
    r.check_upload(uploaded, r.files.len())?;
    assert_eq!(p.proof_attempts(), 1);
    assert_eq!(r.reference(&p).await?, original_ref);
    Ok(())
}

// The sweep exercises retry logic with deterministic domain tags. The corruption
// and custody tests above use real age keys and authenticated ciphertext.
struct TaggedRaw;
struct TaggedSanitized;

fn untag(bytes: &[u8], tag: u8) -> Result<Bytes, VaultError> {
    bytes
        .strip_prefix(&[tag])
        .map(Bytes::copy_from_slice)
        .ok_or(VaultError::KeyDomainViolation("wrong tag"))
}

impl RawKeyRing for TaggedRaw {
    fn encrypt_raw(&self, bytes: &[u8]) -> Result<Bytes, VaultError> {
        Ok([b"R".as_slice(), bytes].concat().into())
    }
    fn decrypt_raw(&self, bytes: &[u8]) -> Result<Bytes, VaultError> {
        untag(bytes, b'R')
    }
}
impl SanitizedKeyRing for TaggedSanitized {
    fn recipient_string(&self) -> String {
        "sanitized".into()
    }
    fn encrypt_sanitized(&self, bytes: &[u8]) -> Result<Bytes, VaultError> {
        Ok([b"S".as_slice(), bytes].concat().into())
    }
    fn decrypt_sanitized(&self, bytes: &[u8]) -> Result<Bytes, VaultError> {
        untag(bytes, b'S')
    }
}

struct Random(u64);
impl Random {
    fn index(&mut self, len: usize) -> TestResult<usize> {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let x = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d);
        Ok(usize::try_from(x % u64::try_from(len)?)?)
    }

    fn schedule(
        &mut self,
        primary: bool,
        n: usize,
    ) -> TestResult<(FaultInjectingVault<OpenDalVault>, Op, usize)> {
        let ops: &[Op] = if primary {
            &[
                Op::Put,
                Op::Head,
                Op::Get,
                Op::PutRef,
                Op::GetRef,
                Op::Proof,
            ]
        } else {
            &[
                Op::Meta,
                Op::Init,
                Op::Put,
                Op::Head,
                Op::Get,
                Op::PutRef,
                Op::GetRef,
            ]
        };
        let op = ops[self.index(ops.len())?];
        let i = 1 + self.index(n)?;
        let after = op == Op::Put && self.index(2)? == 1;
        let fault = if after { Fault::AfterWrite } else { Fault::Io };

        let (nth, reused) = match op {
            Op::Put => (i, i - 1 + usize::from(after)),
            Op::Head => (i, i - 1),
            Op::Get if !primary => (i, i),
            Op::Get => (i, n),
            Op::Meta | Op::Init => (1, 0),
            Op::PutRef | Op::GetRef | Op::Proof => (1, n),
        };
        let store = OpenDalVault::memory(if primary { "primary" } else { "secondary" })?;
        Ok((FaultInjectingVault::new(store, op, nth, fault), op, reused))
    }
}

#[tokio::test]
async fn seeded_retries_converge_within_two_attempts_per_phase() -> TestResult {
    let r = Revision::stage(TaggedSanitized, TaggedRaw, "raw".into())?;
    let n = r.files.len();
    for seed in 1..=64 {
        let mut rng = Random(seed);
        let (p, upload_op, uploaded) = rng.schedule(true, n)?;
        let (s, copy_op, copied) = rng.schedule(false, n)?;
        let primary_checkpoint = format!("primary seed {seed} {upload_op:?}");
        let secondary_checkpoint = format!("secondary seed {seed} {copy_op:?}");
        p.put_vault_meta(&r.meta).await?;
        assert_injected(r.upload(&p).await);
        assert!(p.fired(), "primary seed {seed}");
        assert_eq!(
            p.proof_attempts(),
            usize::from(upload_op == Op::Proof),
            "{primary_checkpoint}: proof write"
        );
        r.assert_failed_upload(&p.store, upload_op, &primary_checkpoint)
            .await?;
        r.assert_durable_prefix(&p.store, uploaded, &primary_checkpoint)
            .await?;
        r.check_upload(r.upload(&p).await?, uploaded)?;
        assert_injected(r.replicate(&p, &s).await);
        assert!(s.fired(), "secondary seed {seed}");
        r.assert_failed_copy(&p, &s, copy_op, &secondary_checkpoint)
            .await?;
        r.assert_durable_prefix(&s.store, copied, &secondary_checkpoint)
            .await?;
        r.check_copy(&r.replicate(&p, &s).await?, copied)?;
        assert_eq!(r.verify(&p).await?, r.verify(&s).await?, "seed {seed}");
    }
    Ok(())
}

#[tokio::test]
async fn competing_manifest_and_empty_source_do_not_yield_proofs() -> TestResult {
    let r = Revision::new()?;
    let p = FaultInjectingVault::new(OpenDalVault::memory("primary")?, Op::PutRef, 1, Fault::Race);
    let winner = r
        .sanitized
        .encrypt_sanitized(&serde_json::to_vec(&r.manifest)?)?;
    p.store
        .put_ref(r.manifest.case_id(), r.manifest.revision(), winner.clone())
        .await?;
    assert!(matches!(r.upload(&p).await, Err(VaultError::Conflict(_))));
    assert!(p.fired());
    assert_eq!(r.reference(&p).await?, winner);
    assert_eq!(p.proof_attempts(), 0);

    let source = FaultInjectingVault::new(r.primary().await?, Op::Get, 4, Fault::Empty);
    let s = OpenDalVault::memory("secondary")?;
    assert!(
        matches!(r.replicate(&source,&s).await,Err(VaultError::Backend(message)) if message=="invalid ciphertext length")
    );
    assert!(source.fired());
    assert_eq!(source.proof_attempts(), 0);
    r.assert_unpublished(&s, "empty source ciphertext").await?;
    r.verify(&source.store).await?;
    Ok(())
}
