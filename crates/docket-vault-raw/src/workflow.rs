use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use chrono::{SecondsFormat, Utc};
use docket_spec::{
    Blake3Digest, CaseManifest, HexDigest64, KeyDomain, RestoreProof, SafeRelPath, SnapshotId,
};
use docket_vault::cas::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, blake3_of, check_size, domain_for_staged_path,
    open_sanitized_object,
};
use docket_vault::{BoxFuture, MAX_CIPHERTEXT_BYTES, SanitizedKeyRing, VaultBackend, VaultError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::RawKeyRing;
use crate::cas::open_raw_object;

const MAX_OBJECT_CONCURRENCY: usize = 4;

struct BoundedTryMap<'a, I, R, F> {
    pending: I,
    in_flight: Vec<BoxFuture<'a, Result<R, VaultError>>>,
    make: F,
    concurrency: usize,
    results: Vec<R>,
}

impl<'a, I, R, F> BoundedTryMap<'a, I, R, F>
where
    I: Iterator,
    F: FnMut(I::Item) -> BoxFuture<'a, Result<R, VaultError>>,
{
    fn new(pending: I, concurrency: usize, make: F) -> Self {
        let cap = concurrency.max(1);
        Self {
            pending,
            in_flight: Vec::with_capacity(cap),
            make,
            concurrency: cap,
            results: Vec::new(),
        }
    }
}

impl<'a, I, R, F> Future for BoundedTryMap<'a, I, R, F>
where
    I: Iterator + Unpin,
    F: FnMut(I::Item) -> BoxFuture<'a, Result<R, VaultError>> + Unpin,
    R: Unpin,
{
    type Output = Result<Vec<R>, VaultError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            while this.in_flight.len() < this.concurrency {
                if let Some(item) = this.pending.next() {
                    this.in_flight.push((this.make)(item));
                } else {
                    break;
                }
            }
            if this.in_flight.is_empty() {
                return Poll::Ready(Ok(std::mem::take(&mut this.results)));
            }
            let mut made_progress = false;
            let mut idx = 0;
            while idx < this.in_flight.len() {
                match this.in_flight[idx].as_mut().poll(cx) {
                    Poll::Ready(Ok(val)) => {
                        this.results.push(val);
                        drop(this.in_flight.remove(idx));
                        made_progress = true;
                    }
                    Poll::Ready(Err(err)) => {
                        this.in_flight.clear();
                        return Poll::Ready(Err(err));
                    }
                    Poll::Pending => {
                        idx += 1;
                    }
                }
            }
            if !made_progress {
                return Poll::Pending;
            }
        }
    }
}

#[derive(Clone, Copy)]
struct RevisionObject<'a> {
    domain: KeyDomain,
    digest: &'a Blake3Digest,
    path: &'a SafeRelPath,
    sha256: &'a HexDigest64,
}

fn revision_objects(manifest: &CaseManifest) -> Result<Vec<RevisionObject<'_>>, VaultError> {
    let hashes = manifest.files_blake3();
    if hashes.is_empty() || hashes.keys().ne(manifest.files_sha256().keys()) {
        return Err(VaultError::Backend(
            "empty or inconsistent manifest file digest sets".into(),
        ));
    }
    let mut objects = Vec::with_capacity(hashes.len());
    let mut seen = HashMap::<_, &HexDigest64>::with_capacity(hashes.len());
    for ((path, digest), sha256) in hashes.iter().zip(manifest.files_sha256().values()) {
        let domain = domain_for_staged_path(path)?;
        match seen.entry((domain, digest)) {
            Entry::Occupied(prior) => {
                if *prior.get() != sha256 {
                    return Err(VaultError::IntegrityMismatch {
                        expected: prior.get().as_str().to_owned(),
                        actual: sha256.as_str().to_owned(),
                    });
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(sha256);
                objects.push(RevisionObject {
                    domain,
                    digest,
                    path,
                    sha256,
                });
            }
        }
    }
    Ok(objects)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadVerifyReport {
    pub case_id: String,
    pub revision: u32,
    pub snapshot_id: String,
    pub uploaded_objects: usize,
    pub deduplicated_objects: usize,
    pub verified_objects: usize,
    pub sanitized_objects: BTreeMap<SafeRelPath, Blake3Digest>,
}

pub trait StagedFileSource: Sync {
    fn read_file(&self, rel: &SafeRelPath) -> Result<Bytes, VaultError>;
}

impl StagedFileSource for BTreeMap<SafeRelPath, Bytes> {
    fn read_file(&self, rel: &SafeRelPath) -> Result<Bytes, VaultError> {
        self.get(rel)
            .cloned()
            .ok_or_else(|| VaultError::NotFound(rel.as_str().to_owned()))
    }
}

fn verify_plaintext(
    plaintext: &[u8],
    expected_b3: &Blake3Digest,
    expected_sha256: &HexDigest64,
) -> Result<(), VaultError> {
    check_size(plaintext)?;
    let actual_b3 = blake3_of(plaintext)?;
    if &actual_b3 != expected_b3 {
        return Err(VaultError::IntegrityMismatch {
            expected: expected_b3.as_str().to_owned(),
            actual: actual_b3.as_str().to_owned(),
        });
    }
    verify_sha256(expected_sha256, plaintext)?;
    Ok(())
}

fn check_staging_source<F: StagedFileSource + ?Sized>(
    manifest: &CaseManifest,
    manifest_bytes: &[u8],
    source: &F,
) -> Result<BTreeMap<SafeRelPath, Blake3Digest>, VaultError> {
    check_size(manifest_bytes)?;
    let staged: CaseManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|_| VaultError::Backend("invalid staged manifest".into()))?;
    if &staged != manifest {
        return Err(VaultError::Backend(
            "staging does not match the manifest".into(),
        ));
    }
    let hashes = manifest.files_blake3();
    let sha256s = manifest.files_sha256();
    if hashes.is_empty() || hashes.keys().ne(sha256s.keys()) {
        return Err(VaultError::Backend(
            "empty or inconsistent manifest file digest sets".into(),
        ));
    }
    let mut sanitized = BTreeMap::new();
    for ((path, expected_b3), expected_sha256) in hashes.iter().zip(sha256s.values()) {
        let bytes = source.read_file(path)?;
        verify_plaintext(&bytes, expected_b3, expected_sha256)?;
        drop(bytes);
        if domain_for_staged_path(path)? == KeyDomain::Sanitized {
            sanitized.insert(path.clone(), expected_b3.clone());
        }
    }
    Ok(sanitized)
}

struct Custody<'a> {
    sanitized: &'a dyn SanitizedKeyRing,
    raw: &'a dyn RawKeyRing,
}

impl Custody<'_> {
    fn open(&self, object: RevisionObject<'_>, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        match object.domain {
            KeyDomain::Raw => open_raw_object(
                object.digest,
                ciphertext,
                self.raw,
                DEFAULT_MAX_DECOMPRESSED_BYTES,
            ),
            KeyDomain::Sanitized => open_sanitized_object(
                object.digest,
                ciphertext,
                self.sanitized,
                DEFAULT_MAX_DECOMPRESSED_BYTES,
            ),
        }
    }

    fn seal(&self, domain: KeyDomain, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        match domain {
            KeyDomain::Raw => self.raw.encrypt_raw_zstd(plaintext),
            KeyDomain::Sanitized => self.sanitized.encrypt_sanitized_zstd(plaintext),
        }
    }
}

fn verify_sha256(expected: &HexDigest64, plaintext: &[u8]) -> Result<(), VaultError> {
    use std::fmt::Write;
    let mut actual = String::with_capacity(64);
    for byte in Sha256::digest(plaintext) {
        let _ = write!(&mut actual, "{byte:02x}");
    }
    if expected.as_str() != actual {
        return Err(VaultError::IntegrityMismatch {
            expected: expected.as_str().to_owned(),
            actual,
        });
    }
    Ok(())
}

async fn existing_object_is_valid(
    backend: &impl VaultBackend,
    keys: &Custody<'_>,
    object: RevisionObject<'_>,
) -> Result<bool, VaultError> {
    let size = backend.head_object(object.domain, object.digest).await?;
    if !matches!(size, Some(1..=MAX_CIPHERTEXT_BYTES)) {
        return Ok(false);
    }
    let ciphertext = match backend.get_object(object.domain, object.digest).await {
        Err(VaultError::NotFound(_)) => return Ok(false),
        result => result?,
    };
    let Ok(restored) = keys.open(object, &ciphertext) else {
        return Ok(false);
    };
    verify_sha256(object.sha256, &restored)?;
    Ok(true)
}

async fn verify_uploaded_objects(
    backend: &impl VaultBackend,
    keys: &Custody<'_>,
    objects: &[RevisionObject<'_>],
) -> Result<(), VaultError> {
    BoundedTryMap::new(objects.iter().copied(), MAX_OBJECT_CONCURRENCY, |object| {
        Box::pin(async move {
            let bytes = backend.get_object(object.domain, object.digest).await?;
            let restored = keys.open(object, &bytes)?;
            verify_sha256(object.sha256, &restored)?;
            Ok(())
        })
    })
    .await?;
    Ok(())
}

async fn upload_object_if_needed<'m, B, F>(
    backend: &B,
    keys: &Custody<'_>,
    source: &F,
    object: RevisionObject<'m>,
) -> Result<Option<RevisionObject<'m>>, VaultError>
where
    B: VaultBackend,
    F: StagedFileSource + ?Sized,
{
    if existing_object_is_valid(backend, keys, object).await? {
        return Ok(None);
    }
    let plaintext = source.read_file(object.path)?;
    verify_plaintext(&plaintext, object.digest, object.sha256)?;
    let ciphertext = keys.seal(object.domain, &plaintext)?;
    drop(plaintext);
    backend
        .put_object(object.domain, object.digest, ciphertext)
        .await?;
    Ok(Some(object))
}

async fn publish_and_verify_ref(
    backend: &impl VaultBackend,
    sanitized_keys: &impl SanitizedKeyRing,
    manifest: &CaseManifest,
    manifest_bytes: &[u8],
) -> Result<SnapshotId, VaultError> {
    let manifest_b3 = blake3_of(manifest_bytes)?;
    let snapshot_id = SnapshotId::parse(&manifest_b3.as_str()[..16])?;
    let encrypted_ref = sanitized_keys.encrypt_sanitized(manifest_bytes)?;
    let conflict = match backend
        .put_ref(manifest.case_id(), manifest.revision(), encrypted_ref)
        .await
    {
        Ok(()) => None,
        Err(e @ VaultError::Conflict(_)) => Some(e),
        Err(e) => return Err(e),
    };
    let fetched = backend
        .get_ref(manifest.case_id(), manifest.revision())
        .await?;
    let restored = sanitized_keys.decrypt_sanitized(&fetched)?;
    if restored.as_ref() != manifest_bytes {
        if let Some(e) = conflict {
            return Err(e);
        }
        return Err(VaultError::IntegrityMismatch {
            expected: manifest_b3.as_str().to_owned(),
            actual: blake3_of(&restored)?.as_str().to_owned(),
        });
    }
    Ok(snapshot_id)
}

pub async fn upload_and_verify_revision<B, S, R>(
    backend: &B,
    sanitized_keys: &S,
    raw_keys: &R,
    manifest: &CaseManifest,
    files: &BTreeMap<SafeRelPath, Bytes>,
) -> Result<(UploadVerifyReport, RestoreProof), VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
    R: RawKeyRing,
{
    let mut bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|e| VaultError::Backend(format!("serialize manifest ref: {e}")))?;
    bytes.push(b'\n');
    upload_and_verify_revision_with_manifest_bytes(
        backend,
        sanitized_keys,
        raw_keys,
        manifest,
        &bytes,
        files,
    )
    .await
}

/// Publishes the exact staged encoding after validating it against the supplied manifest.
pub async fn upload_and_verify_revision_with_manifest_bytes<B, S, R>(
    backend: &B,
    sanitized_keys: &S,
    raw_keys: &R,
    manifest: &CaseManifest,
    manifest_bytes: &[u8],
    files: &BTreeMap<SafeRelPath, Bytes>,
) -> Result<(UploadVerifyReport, RestoreProof), VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
    R: RawKeyRing,
{
    if files.keys().ne(manifest.files_blake3().keys()) {
        return Err(VaultError::Backend(
            "staging does not match the manifest".into(),
        ));
    }
    upload_and_verify_revision_from_source(
        backend,
        sanitized_keys,
        raw_keys,
        manifest,
        manifest_bytes,
        files,
    )
    .await
}

/// Validates staged files one at a time, then uploads and verifies objects with bounded
/// concurrency without holding the full revision in memory.
pub async fn upload_and_verify_revision_from_source<B, S, R, F>(
    backend: &B,
    sanitized_keys: &S,
    raw_keys: &R,
    manifest: &CaseManifest,
    manifest_bytes: &[u8],
    source: &F,
) -> Result<(UploadVerifyReport, RestoreProof), VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
    R: RawKeyRing,
    F: StagedFileSource + ?Sized,
{
    let sanitized_objects = check_staging_source(manifest, manifest_bytes, source)?;
    let keys = Custody {
        sanitized: sanitized_keys,
        raw: raw_keys,
    };
    let total_files = manifest.files_blake3().len();
    let uploaded: Vec<RevisionObject<'_>> = BoundedTryMap::new(
        revision_objects(manifest)?.into_iter(),
        MAX_OBJECT_CONCURRENCY,
        |object| Box::pin(upload_object_if_needed(backend, &keys, source, object)),
    )
    .await?
    .into_iter()
    .flatten()
    .collect();

    verify_uploaded_objects(backend, &keys, &uploaded).await?;
    let snapshot_id =
        publish_and_verify_ref(backend, sanitized_keys, manifest, manifest_bytes).await?;
    let uploaded_objects = uploaded.len();
    let verified_objects = total_files;
    let verified_at = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let proof = RestoreProof::new(
        manifest.case_id().clone(),
        manifest.revision(),
        snapshot_id.clone(),
        verified_objects,
    )?;
    let proof_payload = serde_json::json!({
        "case_id": manifest.case_id().as_str(),
        "revision": manifest.revision().get(),
        "snapshot_id": snapshot_id.as_str(),
        "verified_files": verified_objects,
        "verified_at": verified_at,
    });
    let proof_json = serde_json::to_vec_pretty(&proof_payload)
        .map_err(|e| VaultError::Backend(format!("serialize proof: {e}")))?;
    backend
        .put_proof(
            manifest.case_id(),
            manifest.revision(),
            Bytes::from(proof_json),
        )
        .await?;

    let report = UploadVerifyReport {
        case_id: manifest.case_id().as_str().to_owned(),
        revision: manifest.revision().get(),
        snapshot_id: snapshot_id.as_str().to_owned(),
        uploaded_objects,
        deduplicated_objects: total_files - uploaded_objects,
        verified_objects,
        sanitized_objects,
    };
    Ok((report, proof))
}

pub async fn scrub_revision<B, S, R>(
    backend: &B,
    sanitized_keys: &S,
    raw_keys: &R,
    manifest: &CaseManifest,
) -> Result<usize, VaultError>
where
    B: VaultBackend,
    S: SanitizedKeyRing,
    R: RawKeyRing,
{
    let objects = revision_objects(manifest)?;
    let keys = Custody {
        sanitized: sanitized_keys,
        raw: raw_keys,
    };
    verify_uploaded_objects(backend, &keys, &objects).await?;
    Ok(manifest.files_blake3().len())
}
