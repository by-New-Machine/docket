use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use docket_index::{
    EvidenceRevision,
    directory::{MissingDirectory, checked_directory},
};
use docket_spec::{Blake3Digest, CaseEvidence, CaseId, HexDigest64, RevisionNumber};
use docket_vault::SanitizedKeyRing;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::commands::{CommandResult, failure};
use crate::paths::{VaultPaths, open_regular_file, read_bounded, read_regular_bytes};

const NAME: &str = "evidence-v1.age";
const LIMIT: u64 = 64 * 1024 * 1024;
// Allow bounded zstd and age overhead even for incompressible plaintext.
const SEALED_LIMIT: u64 = LIMIT + 2 * 1024 * 1024;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    case_id: CaseId,
    revision: RevisionNumber,
    manifest_sha256: HexDigest64,
    card: Blake3Digest,
    events: Blake3Digest,
    pub evidence: CaseEvidence,
}

impl Record {
    pub fn new(row: &EvidenceRevision, evidence: CaseEvidence) -> CommandResult<Self> {
        let record = Self {
            case_id: row.case_id.clone(),
            revision: row.revision,
            manifest_sha256: row.manifest_sha256.clone(),
            card: row.card.clone(),
            events: row.events.clone(),
            evidence,
        };
        if !record.valid() {
            return Err(failure("inconsistent check observations"));
        }
        Ok(record)
    }

    fn key(&self) -> (&CaseId, u32) {
        (&self.case_id, self.revision.get())
    }

    fn valid(&self) -> bool {
        super::validate::consistent(&self.evidence.checks)
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Dataset {
    version: u8,
    records: Vec<Record>,
}

impl Dataset {
    pub fn new(records: Vec<Record>) -> Self {
        Self {
            version: 1,
            records,
        }
    }

    pub fn get(&self, row: &EvidenceRevision) -> Option<&Record> {
        let position = self
            .records
            .binary_search_by(|r| r.key().cmp(&(&row.case_id, row.revision.get())))
            .ok()?;
        let r = &self.records[position];
        (r.manifest_sha256 == row.manifest_sha256 && r.card == row.card && r.events == row.events)
            .then_some(r)
    }

    fn open(ciphertext: &[u8], keys: &dyn SanitizedKeyRing) -> CommandResult<Self> {
        let invalid = || failure("invalid encrypted evidence file, existing data left in place");
        let bytes = keys
            .decrypt_sanitized_zstd(ciphertext, LIMIT)
            .map_err(|_| invalid())?;
        let data: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if data.version != 1
            || data.records.len() > 100_000
            || !data.records.iter().all(Record::valid)
            || !data.records.windows(2).all(|w| w[0].key() < w[1].key())
        {
            return Err(invalid());
        }
        Ok(data)
    }

    // Shared by dry run and apply. Check both the size limit and a full encryption round trip.
    pub fn seal(&self, keys: &dyn SanitizedKeyRing) -> CommandResult<Vec<u8>> {
        let plaintext = serde_json::to_vec(self).map_err(|_| failure("cannot encode evidence"))?;
        if plaintext.len() as u64 > LIMIT {
            return Err(failure("evidence exceeds the 64 MiB limit"));
        }
        let ciphertext = keys
            .encrypt_sanitized_zstd(&plaintext)
            .map_err(|_| failure("cannot encrypt evidence"))?;
        if ciphertext.len() as u64 > SEALED_LIMIT || &Self::open(&ciphertext, keys)? != self {
            return Err(failure("encrypted evidence readback mismatch"));
        }
        Ok(ciphertext.to_vec())
    }
}

fn private_home(paths: &VaultPaths) -> CommandResult<PathBuf> {
    let home = checked_directory(&paths.root, MissingDirectory::Reject).map_err(failure)?;
    if home.parent().is_none() {
        return Err(failure("evidence requires a dedicated vault home"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if home
            .symlink_metadata()
            .map_err(failure)?
            .permissions()
            .mode()
            & 0o077
            != 0
        {
            return Err(failure("evidence requires a private vault home (0700)"));
        }
    }
    Ok(home)
}

fn read(path: &Path) -> CommandResult<Option<Vec<u8>>> {
    read_regular_bytes(path, NAME, true, SEALED_LIMIT).map_err(failure)
}

pub(super) struct Store {
    home: PathBuf,
    fingerprint: Option<blake3::Hash>,
    pub current: Option<Dataset>,
}

impl Store {
    pub fn load(paths: &VaultPaths, keys: &dyn SanitizedKeyRing) -> CommandResult<Self> {
        let home = private_home(paths)?;
        let sealed = read(&home.join(NAME))?;
        let fingerprint = sealed.as_deref().map(blake3::hash);
        let current = sealed
            .as_deref()
            .map(|s| Dataset::open(s, keys))
            .transpose()?;
        Ok(Self {
            home,
            fingerprint,
            current,
        })
    }

    fn lock_previous(&self, path: &Path) -> CommandResult<Option<File>> {
        let changed = || failure("evidence changed concurrently, retry");
        let Some(file) = open_regular_file(path, NAME, true).map_err(failure)? else {
            return if self.fingerprint.is_none() {
                Ok(None)
            } else {
                Err(changed())
            };
        };
        file.try_lock().map_err(|_| changed())?;
        let bytes = read_bounded(&file, NAME, SEALED_LIMIT).map_err(failure)?;
        if Some(blake3::hash(&bytes)) != self.fingerprint {
            return Err(changed());
        }
        Ok(Some(file))
    }

    pub fn publish(
        &self,
        paths: &VaultPaths,
        sealed: &[u8],
        recheck: impl FnOnce() -> CommandResult<()>,
    ) -> CommandResult<()> {
        let path = self.home.join(NAME);
        #[cfg(unix)]
        let directory = File::open(&self.home).map_err(failure)?;
        let mut temp = NamedTempFile::new_in(&self.home).map_err(failure)?;
        let staged = (|| {
            temp.write_all(sealed).map_err(failure)?;
            temp.as_file().sync_all().map_err(failure)?;
            let guard = docket_index::PublicationLock::acquire(&self.home).map_err(failure)?;
            let previous = self.lock_previous(&path)?;
            recheck()?;
            if private_home(paths)? != self.home || read(temp.path())?.as_deref() != Some(sealed) {
                return Err(failure("staged evidence changed before publication"));
            }
            if let Some(ref file) = previous {
                #[cfg(unix)]
                if !same_entry(file, &path) {
                    return Err(failure("evidence changed concurrently, retry"));
                }
                #[cfg(not(unix))]
                let _ = file;
            }
            Ok((previous, guard))
        })();
        // A replaced pathname must never be published or removed on an error path.
        #[cfg(unix)]
        if !same_entry(&directory, &self.home) || !same_entry(temp.as_file(), temp.path()) {
            temp.disable_cleanup(true);
            return Err(failure("staged evidence changed before publication"));
        }
        let (previous, _guard) = staged?;
        let replace = previous.is_some();
        // Windows MoveFileExW fails with ACCESS_DENIED if the destination still
        // has an open handle; `_guard` remains held across the rename.
        #[cfg(windows)]
        drop(previous);
        if replace {
            temp.persist(&path).map_err(|e| failure(e.error))?;
        } else {
            temp.persist_noclobber(&path)
                .map_err(|e| failure(e.error))?;
        }
        #[cfg(unix)]
        directory.sync_all().map_err(failure)?;
        #[cfg(not(windows))]
        drop(previous);
        if read(&path)?.as_deref() != Some(sealed) {
            return Err(failure("published evidence readback mismatch"));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn same_entry(opened: &File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (opened.metadata(), path.symlink_metadata()) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn a_replacement_during_policy_recheck_is_neither_published_nor_deleted()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = tempfile::tempdir()?;
        fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700))?;
        let paths = VaultPaths::resolve(Some(home.path()), None);
        let keys = docket_vault::AgeSanitizedKeyRing::generate();
        let store = Store::load(&paths, &keys).map_err(|e| e.1)?;
        let sealed = Dataset::new(Vec::new()).seal(&keys).map_err(|e| e.1)?;
        let result = store.publish(&paths, &sealed, || {
            let staging = fs::read_dir(home.path())
                .map_err(failure)?
                .next()
                .transpose()
                .map_err(failure)?
                .ok_or_else(|| failure("missing staged evidence"))?;
            fs::rename(staging.path(), home.path().join("moved")).map_err(failure)?;
            fs::write(staging.path(), b"keep").map_err(failure)?;
            Ok(())
        });
        assert!(result.is_err());
        assert!(!home.path().join(NAME).exists());
        assert_eq!(fs::read_dir(home.path())?.count(), 2);
        Ok(())
    }
}
