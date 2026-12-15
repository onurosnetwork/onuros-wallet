//! Experimental Onuros wallet key and encrypted-vault library.
//!
//! Transaction construction, storage synchronization, receipts, and privacy-pool
//! operations are intentionally not exported from this package until their required
//! node/storage dependencies and production verification boundary are available.

pub mod account;
pub mod vault;

pub use account::{IncomingViewingKey, OutgoingViewingKey, WalletAccount, WatchOnlyAccount};
pub use vault::{EncryptedVault, MasterSeed, VaultError};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_vault_round_trip_and_reject_wrong_password() {
        let mut rng = rand::rng();
        let seed = MasterSeed::generate(&mut rng);
        let password = "CorrectHorseBatteryStaple2026!";
        let vault = EncryptedVault::encrypt(&seed, password, &mut rng).expect("encrypt");
        let restored = vault.decrypt(password).expect("decrypt");
        assert_eq!(restored.as_bytes(), seed.as_bytes());
        assert!(vault.decrypt("incorrect password").is_err());
    }

    #[test]
    fn account_derivation_is_deterministic_for_a_seed() {
        let mut rng = rand::rng();
        let seed = MasterSeed::generate(&mut rng);
        let first = WalletAccount::from_seed(seed.clone()).expect("first account");
        let second = WalletAccount::from_seed(seed).expect("second account");
        assert_eq!(first.address(), second.address());
    }
}
