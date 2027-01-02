mod config;

pub use config::BackendConfig;

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use docket_spec::{Blake3Digest, CaseId, KeyDomain, RevisionNumber};
use futures_util::StreamExt;
use opendal::layers::{ConcurrentLimitLayer, RetryLayer};
use opendal::{ErrorKind, Operator};

use crate::local_fs::LocalFsVault;
use crate::store::{Entry, Store, VAULT_META_PATH, vault_meta_bytes};
use crate::{BackendHealth, RefKey, RefPage, VaultError, VaultMeta, object_rel_path};

const DEFAULT_CONCURRENCY: usize = 8;

fn map_opendal_err(err: &opendal::Error, ctx: &str) -> VaultError {
    if err.kind() == ErrorKind::NotFound {
        VaultError::NotFound(ctx.to_owned())
    } else {
        VaultError::Backend(format!("{ctx}: {}", err.kind()))
    }
}

fn apply_resilience_layers(op: Operator, max_concurrency: usize) -> Operator {
    op.layer(RetryLayer::new().with_max_times(4))
        .layer(ConcurrentLimitLayer::new(max_concurrency.max(1)))
}

async fn read_bounded(op: &Operator, path: &str, max_bytes: u64) -> Result<Bytes, VaultError> {
    let meta = op.stat(path).await.map_err(|e| map_opendal_err(&e, path))?;
    let len = meta.content_length();
    if len > max_bytes {
        return Err(VaultError::Backend(format!(
            "{path} exceeded {max_bytes} byte read cap"
        )));
    }
    if len == 0 {
        return Ok(Bytes::new());
    }
    let buf = op
        .read_with(path)
        .range(0..len)
        .await
        .map_err(|e| map_opendal_err(&e, path))?;
    let bytes = buf.to_bytes();
    if bytes.len() as u64 != len {
        return Err(VaultError::Backend(format!(
            "unexpected read length for {path}"
        )));
    }
    Ok(bytes)
}

#[derive(Clone)]
pub struct OpenDalVault {
    backend_id: String,
    scheme: &'static str,
    storage: Storage,
    fingerprint: Option<[u8; 32]>,
}

impl std::fmt::Debug for OpenDalVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenDalVault")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Storage {
    Operator(Operator),
    Local(LocalFsVault),
}

fn fs_path(path: &Path) -> Result<&str, VaultError> {
    path.to_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| VaultError::Backend("expected a nonempty UTF-8 vault path".into()))
}

impl OpenDalVault {
    pub fn from_config(config: &BackendConfig) -> Result<Self, VaultError> {
        config.build()
    }

    pub fn memory(backend_id: impl Into<String>) -> Result<Self, VaultError> {
        Self::from_config(&BackendConfig::Memory {
            backend_id: backend_id.into(),
        })
    }

    pub fn fs(backend_id: impl Into<String>, root: PathBuf) -> Result<Self, VaultError> {
        fs_path(&root)?;
        let vault = LocalFsVault::open_or_create(root)?;
        Ok(Self::local(backend_id.into(), vault))
    }

    pub fn fs_existing(backend_id: impl Into<String>, root: &Path) -> Result<Self, VaultError> {
        fs_path(root)?;
        let vault = LocalFsVault::open_existing(root)?;
        Ok(Self::local(backend_id.into(), vault))
    }

    fn local(backend_id: String, vault: LocalFsVault) -> Self {
        Self {
            storage: Storage::Local(vault.with_backend_id(backend_id.clone())),
            backend_id,
            scheme: "fs",
            fingerprint: None,
        }
    }

    async fn write_entry(
        &self,
        path: &str,
        data: Bytes,
        if_absent: bool,
    ) -> Result<bool, VaultError> {
        let op = match &self.storage {
            Storage::Local(vault) => return vault.write_legacy_entry(path, &data, if_absent),
            Storage::Operator(op) => op,
        };
        match op.write_with(path, data).if_not_exists(if_absent).await {
            Ok(_) => Ok(true),
            Err(e)
                if if_absent
                    && matches!(
                        e.kind(),
                        ErrorKind::ConditionNotMatch | ErrorKind::AlreadyExists
                    ) =>
            {
                Ok(false)
            }
            Err(e) => Err(map_opendal_err(&e, path)),
        }
    }

    pub async fn put_vault_meta_if_absent(&self, meta: &VaultMeta) -> Result<bool, VaultError> {
        if let Storage::Operator(op) = &self.storage
            && !op.info().capability().write_with_if_not_exists()
        {
            return Err(VaultError::Backend(format!(
                "{} does not support atomic metadata creation. Initialize the secondary vault before replication.",
                self.scheme
            )));
        }
        self.write_entry(VAULT_META_PATH, vault_meta_bytes(meta)?, true)
            .await
    }
}

fn parse_ref_key_from_path(path: &str) -> Option<RefKey> {
    let trimmed = path.strip_prefix("refs/")?;
    let mut parts = trimmed.split('/');
    let case_str = parts.next()?;
    let rev_file = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let rev_num = rev_file
        .strip_prefix("rev-")?
        .strip_suffix(".json.age")?
        .parse::<u32>()
        .ok()?;
    Some(RefKey {
        case_id: CaseId::parse(case_str).ok()?,
        revision: RevisionNumber::new(rev_num).ok()?,
    })
}

fn insert_bounded(
    top: &mut BTreeSet<RefKey>,
    key: RefKey,
    after: Option<&RefKey>,
    max_keep: usize,
) {
    if after.is_some_and(|cursor| &key <= cursor) {
        return;
    }
    top.insert(key);
    if top.len() > max_keep {
        top.pop_last();
    }
}

/// Returns `true` iff `path > format!("refs/{}/~", case_id.as_str())` in byte order.
fn path_past_case_refs(path: &str, case_id: &CaseId) -> bool {
    let Some(rest) = path.strip_prefix("refs/") else {
        return false;
    };
    let case_bytes = case_id.as_str().as_bytes();
    let rest_bytes = rest.as_bytes();
    let common = case_bytes.len().min(rest_bytes.len());
    match rest_bytes[..common].cmp(&case_bytes[..common]) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => rest_bytes
            .get(case_bytes.len()..)
            .is_some_and(|tail| tail > b"/~".as_slice()),
    }
}

impl Store for OpenDalVault {
    fn id(&self) -> &str {
        &self.backend_id
    }

    fn fingerprint(&self) -> Option<[u8; 32]> {
        self.fingerprint
    }

    fn root_path(&self) -> Option<&Path> {
        match &self.storage {
            Storage::Local(vault) => Some(vault.root()),
            Storage::Operator(_) => None,
        }
    }

    async fn read(&self, entry: Entry<'_>) -> Result<Bytes, VaultError> {
        match &self.storage {
            Storage::Local(vault) => vault.read(entry).await,
            Storage::Operator(op) => read_bounded(op, &entry.path(), entry.limit()).await,
        }
    }

    async fn write(&self, entry: Entry<'_>, data: Bytes) -> Result<(), VaultError> {
        self.write_entry(&entry.path(), data, false)
            .await
            .map(|_| ())
    }

    async fn initialize_meta(&self, meta: &VaultMeta) -> Result<(), VaultError> {
        self.put_vault_meta_if_absent(meta).await.map(|_| ())
    }

    async fn head(
        &self,
        domain: KeyDomain,
        digest: &Blake3Digest,
    ) -> Result<Option<u64>, VaultError> {
        let op = match &self.storage {
            Storage::Local(vault) => return vault.head(domain, digest).await,
            Storage::Operator(op) => op,
        };
        let path = object_rel_path(domain, digest);
        match op.stat(&path).await {
            Ok(meta) => Ok(Some(meta.content_length())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(map_opendal_err(&e, &path)),
        }
    }

    async fn refs(&self, case: Option<&CaseId>) -> Result<Vec<RefKey>, VaultError> {
        let op = match &self.storage {
            Storage::Local(vault) => return vault.refs(case).await,
            Storage::Operator(op) => op,
        };
        let prefix = match case {
            Some(id) => format!("refs/{}/", id.as_str()),
            None => "refs/".to_owned(),
        };
        let entries = match op.list_with(&prefix).recursive(true).await {
            Ok(list) => list,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(map_opendal_err(&e, &prefix)),
        };
        Ok(entries
            .into_iter()
            .filter_map(|e| parse_ref_key_from_path(e.path()))
            .collect())
    }

    async fn refs_page(
        &self,
        case: Option<&CaseId>,
        after: Option<&RefKey>,
        limit: usize,
    ) -> Result<RefPage, VaultError> {
        if limit == 0 {
            return Ok(RefPage {
                refs: Vec::new(),
                next_cursor: None,
            });
        }
        let op = match &self.storage {
            Storage::Local(vault) => return vault.refs_page(case, after, limit).await,
            Storage::Operator(op) => op,
        };
        let prefix = match case {
            Some(id) => format!("refs/{}/", id.as_str()),
            None => "refs/".to_owned(),
        };
        let ordered_start_after = case.is_none() && op.info().capability().list_with_start_after();
        let mut req = op.lister_with(&prefix).recursive(true);
        if ordered_start_after {
            req = req.limit(limit.clamp(1, 1_000));
            if let Some(cursor) = after {
                // Omit trailing '/' so case IDs sharing `cursor.case_id` as a prefix (e.g. `-2`,
                // where '-' < '/') are never skipped.
                let start = format!("refs/{}", cursor.case_id.as_str());
                req = req.start_after(&start);
            }
        }
        let mut lister = match req.await {
            Ok(lister) => lister,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(RefPage {
                    refs: Vec::new(),
                    next_cursor: None,
                });
            }
            Err(e) => return Err(map_opendal_err(&e, &prefix)),
        };

        let max_keep = limit.saturating_add(1);
        let mut top: BTreeSet<RefKey> = BTreeSet::new();
        let mut stopped_cutoff: Option<CaseId> = None;

        while let Some(item) = lister.next().await {
            let entry = match item {
                Ok(entry) => entry,
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                Err(e) => return Err(map_opendal_err(&e, &prefix)),
            };
            let path = entry.path();
            if ordered_start_after
                && top.len() > limit
                && let Some(cutoff) = top.last()
                && path_past_case_refs(path, &cutoff.case_id)
            {
                stopped_cutoff = Some(cutoff.case_id.clone());
                break;
            }
            if let Some(key) = parse_ref_key_from_path(path) {
                insert_bounded(&mut top, key, after, max_keep);
            }
        }
        drop(lister);

        if let Some(cutoff_case) = stopped_cutoff {
            // In lexicographic path order, `'-'` (0x2d) and `'.'` (0x2e) sort before `'/'` (0x2f),
            // so any valid strict prefix `C[..i]` where `C[i]` is `'-'` or `'.'` appears after
            // `refs/{C}/~` even though `C[..i] < C` in `CaseId` order. Check those prefixes
            // explicitly to keep early exit 100% lossless.
            let cutoff_str = cutoff_case.as_str();
            for (idx, &byte) in cutoff_str.as_bytes().iter().enumerate().skip(3) {
                if !matches!(byte, b'-' | b'.') {
                    continue;
                }
                let Ok(prefix_id) = CaseId::parse(&cutoff_str[..idx]) else {
                    continue;
                };
                if after.is_some_and(|cursor| prefix_id < cursor.case_id) {
                    continue;
                }
                let case_prefix = format!("refs/{}/", prefix_id.as_str());
                let mut prefix_lister = match op.lister_with(&case_prefix).recursive(true).await {
                    Ok(lister) => lister,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => return Err(map_opendal_err(&e, &case_prefix)),
                };
                while let Some(item) = prefix_lister.next().await {
                    let entry = match item {
                        Ok(entry) => entry,
                        Err(e) if e.kind() == ErrorKind::NotFound => break,
                        Err(e) => return Err(map_opendal_err(&e, &case_prefix)),
                    };
                    if let Some(key) = parse_ref_key_from_path(entry.path()) {
                        insert_bounded(&mut top, key, after, max_keep);
                    }
                }
            }
        }

        let has_more = top.len() > limit;
        if has_more {
            top.pop_last();
        }
        let refs: Vec<RefKey> = top.into_iter().collect();
        let next_cursor = if has_more { refs.last().cloned() } else { None };
        Ok(RefPage { refs, next_cursor })
    }

    async fn health(&self) -> Result<BackendHealth, VaultError> {
        let status = match &self.storage {
            Storage::Local(vault) => return vault.health().await,
            Storage::Operator(op) => op.exists(VAULT_META_PATH).await,
        };
        Ok(match status {
            Ok(true) => BackendHealth::ready(
                self.backend_id.clone(),
                self.scheme,
                "vault.meta.json present",
            ),
            Ok(false) => BackendHealth::uninitialized(
                self.backend_id.clone(),
                self.scheme,
                "reachable (uninitialized)",
            ),
            Err(e) => BackendHealth::unreachable(
                self.backend_id.clone(),
                self.scheme,
                format!("unreachable: {}", e.kind()),
            ),
        })
    }
}
