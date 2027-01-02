use std::fmt;
use std::path::Path;

use bytes::Bytes;
use docket_vault::VaultError;
use docket_vault::crypto::AgeIdentityFile;
use secrecy::SecretString;

use crate::RawKeyRing;

pub struct AgeRawKeyRing(AgeIdentityFile);

impl fmt::Debug for AgeRawKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgeRawKeyRing")
            .field("recipient", &self.recipient_string())
            .finish_non_exhaustive()
    }
}

impl AgeRawKeyRing {
    #[must_use]
    pub fn generate() -> Self {
        Self(AgeIdentityFile::generate())
    }

    pub fn from_secret(secret: &SecretString) -> Result<Self, VaultError> {
        Ok(Self(AgeIdentityFile::from_secret(secret)?))
    }

    pub fn load_file(path: &Path) -> Result<Self, VaultError> {
        Ok(Self(AgeIdentityFile::load_file(path)?))
    }

    pub fn save_file_0600(&self, path: &Path) -> Result<(), VaultError> {
        self.0.save_file_0600(path)
    }

    #[must_use]
    pub fn recipient_string(&self) -> String {
        self.0.recipient_string()
    }
}

impl RawKeyRing for AgeRawKeyRing {
    fn encrypt_raw(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.encrypt(plaintext)
    }

    fn decrypt_raw(&self, ciphertext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.decrypt(ciphertext)
    }

    fn encrypt_raw_zstd(&self, plaintext: &[u8]) -> Result<Bytes, VaultError> {
        self.0.encrypt_zstd(plaintext)
    }

    fn decrypt_raw_zstd(&self, ciphertext: &[u8], limit: u64) -> Result<Bytes, VaultError> {
        self.0.decrypt_zstd(ciphertext, limit)
    }
}
