//! Password-Encrypted Seed Vault using Argon2id and ChaCha20Poly1305

use argon2::Argon2;
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};
use rand::{CryptoRng, Rng, RngExt};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SEED_BYTES: usize = 32;
pub const SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 12;

#[derive(Error, Debug)]
pub enum VaultError {
    #[error("Key derivation failed")]
    KdfError,
    #[error("New vault passwords must contain at least 12 bytes and at most 1024 bytes")]
    WeakPassword,
    #[error("Encryption failed")]
    EncryptionError,
    #[error("Decryption failed: Incorrect password or corrupted vault")]
    DecryptionError,
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// A 32-byte master seed securely erased from memory upon drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSeed(pub [u8; SEED_BYTES]);

impl MasterSeed {
    /// Generates a new random master seed from OS entropy.
    pub fn generate<R: CryptoRng + Rng>(rng: &mut R) -> Self {
        let mut seed = [0u8; SEED_BYTES];
        rng.fill(&mut seed);
        Self(seed)
    }

    pub fn from_bytes(bytes: [u8; SEED_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; SEED_BYTES] {
        &self.0
    }
}

/// Serialized encrypted vault file stored on disk.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EncryptedVault {
    pub version: u32,
    pub kdf: String,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl EncryptedVault {
    /// Encrypts a master seed with a password using Argon2id + ChaCha20Poly1305.
    pub fn encrypt<R: CryptoRng + Rng>(
        seed: &MasterSeed,
        password: &str,
        rng: &mut R,
    ) -> Result<Self, VaultError> {
        if !(12..=1024).contains(&password.as_bytes().len()) {
            return Err(VaultError::WeakPassword);
        }
        let mut salt = [0u8; SALT_BYTES];
        rng.fill(&mut salt);

        let mut nonce_bytes = [0u8; NONCE_BYTES];
        rng.fill(&mut nonce_bytes);

        // 1. Derive 32-byte encryption key with Argon2id
        let mut derived_key = Zeroizing::new([0u8; 32]);
        let argon2 = Argon2::default();
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut *derived_key)
            .map_err(|_| VaultError::KdfError)?;

        // 2. Encrypt seed with ChaCha20Poly1305
        let cipher = ChaCha20Poly1305::new_from_slice(&derived_key[..])
            .map_err(|_| VaultError::EncryptionError)?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, seed.as_bytes().as_ref())
            .map_err(|_| VaultError::EncryptionError)?;

        Ok(Self {
            version: 1,
            kdf: "argon2id_chacha20poly1305".to_string(),
            salt_hex: hex::encode(salt),
            nonce_hex: hex::encode(nonce_bytes),
            ciphertext_hex: hex::encode(ciphertext),
        })
    }

    /// Decrypts the master seed using the user's password.
    pub fn decrypt(&self, password: &str) -> Result<MasterSeed, VaultError> {
        if password.as_bytes().is_empty() || password.as_bytes().len() > 1024 {
            return Err(VaultError::DecryptionError);
        }
        if self.version != 1 || self.kdf != "argon2id_chacha20poly1305" {
            return Err(VaultError::DecryptionError);
        }
        let salt = hex::decode(&self.salt_hex).map_err(|_| VaultError::DecryptionError)?;
        let nonce_bytes = hex::decode(&self.nonce_hex).map_err(|_| VaultError::DecryptionError)?;
        let ciphertext = hex::decode(&self.ciphertext_hex).map_err(|_| VaultError::DecryptionError)?;

        if salt.len() != SALT_BYTES || nonce_bytes.len() != NONCE_BYTES || ciphertext.len() != SEED_BYTES + 16 {
            return Err(VaultError::DecryptionError);
        }

        // 1. Re-derive encryption key
        let mut derived_key = Zeroizing::new([0u8; 32]);
        let argon2 = Argon2::default();
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut *derived_key)
            .map_err(|_| VaultError::KdfError)?;

        // 2. Decrypt with ChaCha20Poly1305
        let cipher = ChaCha20Poly1305::new_from_slice(&derived_key[..])
            .map_err(|_| VaultError::DecryptionError)?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let plaintext = Zeroizing::new(
            cipher.decrypt(nonce, ciphertext.as_ref()).map_err(|_| VaultError::DecryptionError)?,
        );

        if plaintext.len() != SEED_BYTES {
            return Err(VaultError::DecryptionError);
        }

        let mut seed = [0u8; SEED_BYTES];
        seed.copy_from_slice(&plaintext);

        Ok(MasterSeed(seed))
    }

    /// Serializes vault to a JSON string.
    pub fn to_json(&self) -> Result<String, VaultError> {
        serde_json::to_string_pretty(self).map_err(VaultError::Serialization)
    }

    /// Deserializes vault from a JSON string.
    pub fn from_json(json: &str) -> Result<Self, VaultError> {
        serde_json::from_str(json).map_err(VaultError::Serialization)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_encryption_roundtrip() {
        let mut rng = rand::rng();
        let original_seed = MasterSeed::generate(&mut rng);
        let password = "UltraSecurePassword2026!";

        // 1. Encrypt
        let vault = EncryptedVault::encrypt(&original_seed, password, &mut rng).expect("encrypt");
        let json = vault.to_json().expect("to_json");

        // 2. Deserialize & Decrypt
        let loaded_vault = EncryptedVault::from_json(&json).expect("from_json");
        let decrypted_seed = loaded_vault.decrypt(password).expect("decrypt");

        assert_eq!(original_seed.as_bytes(), decrypted_seed.as_bytes());

        // 3. Decrypt with wrong password must fail
        assert!(loaded_vault.decrypt("WrongPassword!").is_err());
        assert!(EncryptedVault::encrypt(&original_seed, "short", &mut rng).is_err());

        let mut unsupported = loaded_vault.clone();
        unsupported.version = 2;
        assert!(unsupported.decrypt(password).is_err());

    }
}
