use bytes::Bytes;
use docket_spec::Blake3Digest;
use docket_vault::VaultError;
use docket_vault::cas::{blake3_of, check_size, checked_plaintext};

use crate::RawKeyRing;

pub fn seal_raw_object(
    plaintext: &[u8],
    keys: &dyn RawKeyRing,
) -> Result<(Blake3Digest, Bytes), VaultError> {
    check_size(plaintext)?;
    Ok((blake3_of(plaintext)?, keys.encrypt_raw_zstd(plaintext)?))
}

pub fn open_raw_object(
    expected_digest: &Blake3Digest,
    ciphertext: &[u8],
    keys: &dyn RawKeyRing,
    max_decompressed_bytes: u64,
) -> Result<Bytes, VaultError> {
    checked_plaintext(
        expected_digest,
        keys.decrypt_raw_zstd(ciphertext, max_decompressed_bytes)?,
    )
}
