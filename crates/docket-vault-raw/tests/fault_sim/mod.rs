use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use docket_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use docket_vault::{
    BackendHealth, BoxFuture, RefKey, SanitizedVaultReader, VaultBackend, VaultError, VaultMeta,
};
use tokio::sync::Notify;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Put,
    Head,
    Get,
    PutRef,
    GetRef,
    Proof,
    Meta,
    Init,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Io,
    AfterWrite,
    Flip,
    Truncate,
    Empty,
    Stale,
    Race,
    PausePublication,
}

pub fn damage(bytes: Bytes, fault: Option<Fault>) -> Bytes {
    match fault {
        Some(Fault::Empty) => Bytes::new(),
        Some(Fault::Flip) => {
            let mut data = bytes.to_vec();
            data[bytes.len() - 1] ^= 1;
            data.into()
        }
        Some(Fault::Truncate) => bytes.slice(..bytes.len() - 1),
        _ => bytes,
    }
}

pub struct FaultInjectingVault<B> {
    pub store: B,
    schedule: (Op, usize, Fault),
    calls: AtomicUsize,
    proof_attempts: AtomicUsize,
    publication_reached: Notify,
    publication_resume: Notify,
}

fn injected() -> VaultError {
    VaultError::Backend("injected fault".into())
}

impl<B> FaultInjectingVault<B> {
    pub fn new(store: B, op: Op, nth: usize, fault: Fault) -> Self {
        Self {
            store,
            schedule: (op, nth, fault),
            calls: AtomicUsize::new(0),
            proof_attempts: AtomicUsize::new(0),
            publication_reached: Notify::new(),
            publication_resume: Notify::new(),
        }
    }

    fn hit(&self, op: Op) -> Result<Option<Fault>, VaultError> {
        let (target, nth, fault) = self.schedule;
        if target != op || self.calls.fetch_add(1, Ordering::Relaxed) + 1 != nth {
            return Ok(None);
        }
        if fault == Fault::Io {
            return Err(injected());
        }
        Ok(Some(fault))
    }

    pub fn fired(&self) -> bool {
        self.calls.load(Ordering::Relaxed) >= self.schedule.1
    }

    pub fn proof_attempts(&self) -> usize {
        self.proof_attempts.load(Ordering::Relaxed)
    }

    pub async fn wait_for_publication(&self) {
        self.publication_reached.notified().await;
    }

    pub fn resume_publication(&self) {
        self.publication_resume.notify_one();
    }
}

impl<B: VaultBackend> SanitizedVaultReader for FaultInjectingVault<B> {
    fn backend_id(&self) -> &str {
        self.store.backend_id()
    }
    fn get_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        self.get_object(KeyDomain::Sanitized, digest)
    }
    fn head_sanitized_object<'a>(
        &'a self,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>> {
        self.head_object(KeyDomain::Sanitized, digest)
    }
    fn get_ref<'a>(
        &'a self,
        id: &'a CaseId,
        rev: RevisionNumber,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move {
            let fault = self.hit(Op::GetRef)?;
            Ok(damage(self.store.get_ref(id, rev).await?, fault))
        })
    }
    fn get_proof<'a>(
        &'a self,
        id: &'a CaseId,
        rev: RevisionNumber,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        self.store.get_proof(id, rev)
    }
    fn list_refs<'a>(
        &'a self,
        case: Option<&'a CaseId>,
    ) -> BoxFuture<'a, Result<Vec<RefKey>, VaultError>> {
        self.store.list_refs(case)
    }
    fn get_vault_meta(&self) -> BoxFuture<'_, Result<VaultMeta, VaultError>> {
        Box::pin(async move {
            let fault = self.hit(Op::Meta)?;
            let mut meta = self.store.get_vault_meta().await?;
            if fault == Some(Fault::Stale) {
                meta.raw_recipient = "stale".into();
            }
            Ok(meta)
        })
    }
    fn health_check(&self) -> BoxFuture<'_, Result<BackendHealth, VaultError>> {
        self.store.health_check()
    }
}

impl<B: VaultBackend> VaultBackend for FaultInjectingVault<B> {
    fn local_root(&self) -> Option<&std::path::Path> {
        self.store.local_root()
    }
    fn storage_fingerprint(&self) -> Option<[u8; 32]> {
        self.store.storage_fingerprint()
    }
    fn put_vault_meta<'a>(&'a self, meta: &'a VaultMeta) -> BoxFuture<'a, Result<(), VaultError>> {
        self.store.put_vault_meta(meta)
    }
    fn initialize_vault_meta<'a>(
        &'a self,
        meta: &'a VaultMeta,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move {
            if self.hit(Op::Init)? == Some(Fault::Race) {
                let mut other = meta.clone();
                other.raw_recipient = "competing writer".into();
                self.store.initialize_vault_meta(&other).await?;
                return Err(VaultError::Conflict("metadata race".into()));
            }
            self.store.initialize_vault_meta(meta).await
        })
    }
    fn put_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
        data: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move {
            let fault = self.hit(Op::Put)?;
            self.store.put_object(domain, digest, data).await?;
            if fault == Some(Fault::AfterWrite) {
                return Err(injected());
            }
            Ok(())
        })
    }
    fn get_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Bytes, VaultError>> {
        Box::pin(async move {
            let fault = self.hit(Op::Get)?;
            Ok(damage(self.store.get_object(domain, digest).await?, fault))
        })
    }
    fn head_object<'a>(
        &'a self,
        domain: KeyDomain,
        digest: &'a Blake3Digest,
    ) -> BoxFuture<'a, Result<Option<u64>, VaultError>> {
        Box::pin(async move {
            self.hit(Op::Head)?;
            self.store.head_object(domain, digest).await
        })
    }
    fn put_ref<'a>(
        &'a self,
        id: &'a CaseId,
        rev: RevisionNumber,
        data: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move {
            match self.hit(Op::PutRef)? {
                Some(Fault::PausePublication) => {
                    self.publication_reached.notify_one();
                    self.publication_resume.notified().await;
                }
                Some(Fault::Race) => {}
                _ => return self.store.put_ref(id, rev, data).await,
            }
            Err(VaultError::Conflict("ref race".into()))
        })
    }
    fn put_proof<'a>(
        &'a self,
        id: &'a CaseId,
        rev: RevisionNumber,
        data: Bytes,
    ) -> BoxFuture<'a, Result<(), VaultError>> {
        Box::pin(async move {
            self.proof_attempts.fetch_add(1, Ordering::Relaxed);
            self.hit(Op::Proof)?;
            self.store.put_proof(id, rev, data).await
        })
    }
}
