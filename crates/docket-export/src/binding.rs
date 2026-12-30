//! Bind the owner-selected manifest digest to the two sanitized objects in the index.
use std::fmt::Write as _;

use docket_index::EvidenceRevision;
use docket_spec::{CaseManifest, SafeRelPath};
use docket_vault::{SanitizedKeyRing, SanitizedVaultReader};
use sha2::{Digest, Sha256};

use crate::ExportError;

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Read only the sanitized-key reference. No file named by the manifest is opened here.
pub async fn verified_evidence_manifest(
    vault: &dyn SanitizedVaultReader,
    keys: &dyn SanitizedKeyRing,
    binding: &EvidenceRevision,
) -> Result<CaseManifest, ExportError> {
    let invalid =
        || ExportError::InvalidTrajectory("revision manifest or sanitized object binding");
    let ciphertext = vault
        .get_ref(&binding.case_id, binding.revision)
        .await
        .map_err(|_| invalid())?;
    let bytes = keys.decrypt_sanitized(&ciphertext).map_err(|_| invalid())?;
    if sha256_hex(&bytes) != binding.manifest_sha256.as_str() {
        return Err(invalid());
    }
    let manifest: CaseManifest = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if manifest.case_id() != &binding.case_id
        || manifest.revision() != binding.revision
        || !manifest
            .files_blake3()
            .keys()
            .eq(manifest.files_sha256().keys())
    {
        return Err(invalid());
    }
    for (name, expected) in [
        ("distilled/card.json", &binding.card),
        ("sanitized/events.jsonl", &binding.events),
    ] {
        let path = SafeRelPath::parse(name)?;
        if manifest.files_blake3().get(&path) != Some(expected) {
            return Err(invalid());
        }
    }
    Ok(manifest)
}
