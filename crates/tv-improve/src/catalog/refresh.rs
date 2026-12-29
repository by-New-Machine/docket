use super::{ModelCatalog, has_unsafe_text, invalid};
use crate::{ImproveError, output::write_atomic};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, io::Read, path::Path};
use tv_index::directory::{MissingDirectory, checked_directory};

const LIMIT: u64 = 4 * 1024 * 1024;
const MAX_ETAG_BYTES: usize = 1024;

fn looks_like_short_8_3_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let Some((prefix, digits)) = stem.rsplit_once('~') else {
        return false;
    };
    !prefix.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn validate_catalog_filename(name: &str) -> Result<(), ImproveError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || has_unsafe_text(name)
        || name.contains(['/', '\\', ':'])
        || name.ends_with(['.', ' '])
        || looks_like_short_8_3_name(name)
    {
        return Err(invalid("filename"));
    }
    Ok(())
}

#[cfg(unix)]
fn reject_group_or_world_writable(path: &Path, label: &str) -> Result<(), ImproveError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = path.symlink_metadata()?.permissions().mode();
    if mode & 0o022 != 0 {
        return Err(invalid(label));
    }
    Ok(())
}

#[cfg(not(unix))]
fn reject_group_or_world_writable(_path: &Path, _label: &str) -> Result<(), ImproveError> {
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogRefreshState {
    pub etag: Option<String>,
    pub sha256: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogRefreshOutcome {
    NotModified,
    Updated(CatalogRefreshState),
}

impl ModelCatalog {
    fn verified(bytes: &[u8], expected: &str) -> Result<Self, ImproveError> {
        if bytes.len() as u64 > LIMIT {
            return Err(invalid("size limit"));
        }
        if expected
            != Sha256::digest(bytes)
                .iter()
                .fold(String::with_capacity(64), |mut s, b| {
                    use std::fmt::Write;
                    let _ = write!(s, "{b:02x}");
                    s
                })
        {
            return Err(invalid("SHA-256 mismatch"));
        }
        Self::parse(bytes)
    }

    pub fn load_override_file(path: &Path, expected_sha256: &str) -> Result<Self, ImproveError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = checked_directory(parent, MissingDirectory::Reject)?;
        reject_group_or_world_writable(&dir, "directory permissions")?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| invalid("missing filename"))?;
        validate_catalog_filename(name)?;
        let path = dir.join(name);
        let meta = path.symlink_metadata()?;
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > LIMIT {
            return Err(invalid("file type or size"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if meta.nlink() != 1 {
                return Err(invalid("hard-linked catalog"));
            }
            if meta.permissions().mode() & 0o022 != 0 {
                return Err(invalid("file permissions"));
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000);
        }
        let file = opts.open(&path)?;
        let opened = file.metadata()?;
        let after = path.symlink_metadata()?;
        if opened.file_type().is_symlink()
            || !opened.is_file()
            || after.file_type().is_symlink()
            || !after.is_file()
            || meta.len() != opened.len()
            || opened.len() != after.len()
        {
            return Err(invalid("file changed"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (meta.dev(), meta.ino()) != (opened.dev(), opened.ino())
                || (opened.dev(), opened.ino()) != (after.dev(), after.ino())
                || opened.nlink() != 1
                || after.nlink() != 1
            {
                return Err(invalid("file replaced"));
            }
        }
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        Self::verified(&bytes, expected_sha256)
    }

    /// The caller retains the returned validator alongside its pinned digest.
    pub fn verify_and_save_refresh(
        dir: &Path,
        payload: &[u8],
        expected_sha256: &str,
        incoming_etag: Option<&str>,
        prior_etag: Option<&str>,
    ) -> Result<CatalogRefreshOutcome, ImproveError> {
        if incoming_etag.is_some_and(|tag| tag.len() > MAX_ETAG_BYTES || has_unsafe_text(tag))
            || prior_etag.is_some_and(|tag| tag.len() > MAX_ETAG_BYTES || has_unsafe_text(tag))
        {
            return Err(invalid("ETag"));
        }
        let etag = incoming_etag.filter(|tag| !tag.trim().is_empty());
        if etag.is_some() && etag == prior_etag {
            return Ok(CatalogRefreshOutcome::NotModified);
        }
        let catalog = Self::verified(payload, expected_sha256)?;
        let dir = checked_directory(dir, MissingDirectory::CreatePrivate)?;
        reject_group_or_world_writable(&dir, "directory permissions")?;
        write_atomic(&dir, &dir.join("catalog.json"), payload)?;
        Ok(CatalogRefreshOutcome::Updated(CatalogRefreshState {
            etag: etag.map(str::to_owned),
            sha256: expected_sha256.to_owned(),
            updated_at: catalog.file.updated_at,
        }))
    }
}
