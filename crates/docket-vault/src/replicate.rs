use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use docket_spec::{CaseId, CaseManifest, RevisionNumber, SecondaryReplicationProof};
use serde::{Deserialize, Serialize};

use crate::revision::{RevisionObject, revision_objects};
use crate::store::MAX_CIPHERTEXT_BYTES;
use crate::{BoxFuture, SanitizedKeyRing, VaultBackend, VaultError, VaultMeta};

const REPLICATION_OBJECT_CONCURRENCY: usize = 4;

/// Counts manifest paths. Aliases of the same domain and digest share one verified copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicationReport {
    pub case_id: String,
    pub revision: u32,
    pub primary_backend_id: String,
    pub secondary_backend_id: String,
    pub replicated_objects: usize,
    pub deduplicated_objects: usize,
    pub verified_objects: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicationOutcome {
    pub report: ReplicationReport,
    pub proof: SecondaryReplicationProof,
}

fn check_separation<P, S>(primary: &P, secondary: &S, secondary_id: &str) -> Result<(), VaultError>
where
    P: VaultBackend + ?Sized,
    S: VaultBackend + ?Sized,
{
    let primary_id = primary.backend_id().trim();
    if primary_id.is_empty()
        || secondary_id.is_empty()
        || primary_id == secondary_id
        || std::ptr::addr_eq(std::ptr::from_ref(primary), std::ptr::from_ref(secondary))
    {
        return Err(VaultError::Conflict(
            "replication requires two distinct backends".into(),
        ));
    }
    if let (Some(a), Some(b)) = (
        primary.storage_fingerprint(),
        secondary.storage_fingerprint(),
    ) && a == b
    {
        return Err(VaultError::Conflict(
            "replication endpoints coincide".into(),
        ));
    }
    if let (Some(a), Some(b)) = (primary.local_root(), secondary.local_root()) {
        let a = a.canonicalize()?;
        let b = b.canonicalize()?;
        if a.starts_with(&b) || b.starts_with(&a) {
            return Err(VaultError::Conflict("vault directories overlap".into()));
        }
    }
    Ok(())
}

async fn ensure_meta<S: VaultBackend + ?Sized>(
    secondary: &S,
    expected: &VaultMeta,
) -> Result<(), VaultError> {
    let stored = match secondary.get_vault_meta().await {
        Err(VaultError::NotFound(_)) => {
            match secondary.initialize_vault_meta(expected).await {
                Ok(()) | Err(VaultError::Conflict(_)) => {}
                Err(e) => return Err(e),
            }
            secondary.get_vault_meta().await?
        }
        result => result?,
    };
    if stored != *expected {
        return Err(VaultError::Conflict(
            "secondary vault metadata differs".into(),
        ));
    }
    Ok(())
}

struct Ciphertext {
    len: u64,
    hash: blake3::Hash,
}

impl Ciphertext {
    fn identify(bytes: &[u8]) -> Result<Self, VaultError> {
        let len = bytes.len() as u64;
        if !(1..=MAX_CIPHERTEXT_BYTES).contains(&len) {
            return Err(VaultError::Backend("invalid ciphertext length".into()));
        }
        Ok(Self {
            len,
            hash: blake3::hash(bytes),
        })
    }

    fn verify(&self, bytes: &[u8]) -> Result<(), VaultError> {
        let actual = blake3::hash(bytes);
        if self.len != bytes.len() as u64 || self.hash != actual {
            return Err(VaultError::IntegrityMismatch {
                expected: self.hash.to_hex().to_string(),
                actual: actual.to_hex().to_string(),
            });
        }
        Ok(())
    }
}

struct TryJoin2<'a, A, B> {
    left: Option<BoxFuture<'a, Result<A, VaultError>>>,
    right: Option<BoxFuture<'a, Result<B, VaultError>>>,
    left_val: Option<A>,
    right_val: Option<B>,
}

impl<A: Unpin, B: Unpin> Future for TryJoin2<'_, A, B> {
    type Output = Result<(A, B), VaultError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(fut) = this.left.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(val)) => {
                    this.left = None;
                    this.left_val = Some(val);
                }
                Poll::Ready(Err(err)) => {
                    this.left = None;
                    this.right = None;
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => {}
            }
        }
        if let Some(fut) = this.right.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(val)) => {
                    this.right = None;
                    this.right_val = Some(val);
                }
                Poll::Ready(Err(err)) => {
                    this.left = None;
                    this.right = None;
                    return Poll::Ready(Err(err));
                }
                Poll::Pending => {}
            }
        }
        if this.left_val.is_some() && this.right_val.is_some() {
            let (Some(a), Some(b)) = (this.left_val.take(), this.right_val.take()) else {
                return Poll::Pending;
            };
            Poll::Ready(Ok((a, b)))
        } else {
            Poll::Pending
        }
    }
}

fn try_join2<'a, A: Unpin, B: Unpin>(
    left: BoxFuture<'a, Result<A, VaultError>>,
    right: BoxFuture<'a, Result<B, VaultError>>,
) -> TryJoin2<'a, A, B> {
    TryJoin2 {
        left: Some(left),
        right: Some(right),
        left_val: None,
        right_val: None,
    }
}

struct BoundedCopyAll<'a> {
    pending: std::vec::IntoIter<BoxFuture<'a, Result<bool, VaultError>>>,
    in_flight: Vec<BoxFuture<'a, Result<bool, VaultError>>>,
    concurrency: usize,
    replicated: usize,
}

impl Future for BoundedCopyAll<'_> {
    type Output = Result<usize, VaultError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        loop {
            while this.in_flight.len() < this.concurrency {
                if let Some(fut) = this.pending.next() {
                    this.in_flight.push(fut);
                } else {
                    break;
                }
            }
            if this.in_flight.is_empty() {
                return Poll::Ready(Ok(this.replicated));
            }
            let mut made_progress = false;
            let mut idx = 0;
            while idx < this.in_flight.len() {
                match this.in_flight[idx].as_mut().poll(cx) {
                    Poll::Ready(Ok(copied)) => {
                        if copied {
                            this.replicated += 1;
                        }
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

async fn copy_object<P, S>(
    primary: &P,
    secondary: &S,
    object: RevisionObject<'_>,
) -> Result<bool, VaultError>
where
    P: VaultBackend + ?Sized,
    S: VaultBackend + ?Sized,
{
    let domain = object.domain;
    let digest = object.digest;
    let (bytes, existing_len) = try_join2(
        primary.get_object(domain, digest),
        secondary.head_object(domain, digest),
    )
    .await?;
    let expected = Ciphertext::identify(&bytes)?;
    let bytes = if existing_len == Some(expected.len) {
        // Drop the primary ciphertext before reading secondary so deduplication never holds
        // two full ciphertext buffers in memory simultaneously.
        drop(bytes);
        match secondary.get_object(domain, digest).await {
            Ok(existing) if expected.verify(&existing).is_ok() => return Ok(false),
            Ok(existing) => {
                drop(existing);
                let reloaded = primary.get_object(domain, digest).await?;
                expected.verify(&reloaded)?;
                reloaded
            }
            Err(VaultError::NotFound(_)) => {
                let reloaded = primary.get_object(domain, digest).await?;
                expected.verify(&reloaded)?;
                reloaded
            }
            Err(e) => return Err(e),
        }
    } else {
        bytes
    };
    secondary.put_object(domain, digest, bytes).await?;
    let readback = secondary.get_object(domain, digest).await?;
    expected.verify(&readback)?;
    Ok(true)
}

/// Decrypts only the manifest and verifies each copied ciphertext before publishing the ref.
pub async fn replicate_revision_opaque<P, S, K>(
    primary: &P,
    secondary: &S,
    sanitized_keys: &K,
    case_id: &CaseId,
    revision: RevisionNumber,
    secondary_backend_id: &str,
) -> Result<ReplicationOutcome, VaultError>
where
    P: VaultBackend + ?Sized,
    S: VaultBackend + ?Sized,
    K: SanitizedKeyRing + ?Sized,
{
    let secondary_id = secondary_backend_id.trim();
    check_separation(primary, secondary, secondary_id)?;
    let meta = primary.get_vault_meta().await?;
    meta.validate()?;
    if sanitized_keys.recipient_string() != meta.sanitized_recipient {
        return Err(VaultError::Conflict(
            "sanitized key does not match the primary vault".into(),
        ));
    }
    let encrypted = primary.get_ref(case_id, revision).await?;
    let expected_ref = Ciphertext::identify(&encrypted)?;
    let manifest: CaseManifest =
        serde_json::from_slice(&sanitized_keys.decrypt_sanitized(&encrypted)?)
            .map_err(|_| VaultError::Backend("invalid encrypted manifest".into()))?;
    if manifest.case_id() != case_id || manifest.revision() != revision {
        return Err(VaultError::Conflict(
            "manifest does not match the requested revision".into(),
        ));
    }
    let objects = revision_objects(&manifest)?;
    ensure_meta(secondary, &meta).await?;
    let jobs: Vec<BoxFuture<'_, Result<bool, VaultError>>> = objects
        .into_iter()
        .map(|object| -> BoxFuture<'_, Result<bool, VaultError>> {
            Box::pin(copy_object(primary, secondary, object))
        })
        .collect();
    let replicated_objects = BoundedCopyAll {
        pending: jobs.into_iter(),
        in_flight: Vec::with_capacity(REPLICATION_OBJECT_CONCURRENCY),
        concurrency: REPLICATION_OBJECT_CONCURRENCY,
        replicated: 0,
    }
    .await?;
    secondary.put_ref(case_id, revision, encrypted).await?;
    expected_ref.verify(&secondary.get_ref(case_id, revision).await?)?;
    match primary.get_proof(case_id, revision).await {
        Ok(proof_bytes) => {
            if proof_bytes.is_empty() || proof_bytes.len() as u64 > crate::store::MAX_PROOF_BYTES {
                return Err(VaultError::Backend("invalid proof length".into()));
            }
            let expected_hash = blake3::hash(&proof_bytes);
            let expected_len = proof_bytes.len();
            secondary.put_proof(case_id, revision, proof_bytes).await?;
            let readback = secondary.get_proof(case_id, revision).await?;
            let actual_hash = blake3::hash(&readback);
            if readback.len() != expected_len || actual_hash != expected_hash {
                return Err(VaultError::IntegrityMismatch {
                    expected: expected_hash.to_hex().to_string(),
                    actual: actual_hash.to_hex().to_string(),
                });
            }
        }
        Err(VaultError::NotFound(_)) => {}
        Err(err) => return Err(err),
    }

    let verified_objects = manifest.files_blake3().len();
    let proof = SecondaryReplicationProof::new(
        case_id.clone(),
        revision,
        primary.backend_id().trim(),
        secondary_id,
        verified_objects,
    )?;
    let report = ReplicationReport {
        case_id: case_id.as_str().to_owned(),
        revision: revision.get(),
        primary_backend_id: proof.primary_backend_id().to_owned(),
        secondary_backend_id: proof.secondary_backend_id().to_owned(),
        replicated_objects,
        deduplicated_objects: verified_objects - replicated_objects,
        verified_objects,
    };
    Ok(ReplicationOutcome { report, proof })
}
