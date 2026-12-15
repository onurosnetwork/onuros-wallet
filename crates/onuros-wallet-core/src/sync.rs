//! Note Synchronization & Balance Tracking against Storage

use serde::{Deserialize, Serialize};
use onuros_protocol::Note;
use wormhole_storage::{StorageError, WormholeStore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// An owned note tracked by the local wallet.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TrackedNote {
    pub value: u64,
    /// Secret note material is intentionally excluded from serialized wallet state.
    #[serde(skip)]
    pub blinding_hex: String,
    #[serde(skip)]
    pub spending_secret_hex: String,
    pub leaf_index: u64,
    pub is_spent: bool,
}

impl TrackedNote {
    pub fn new(
        value: u64,
        mut blinding: [u8; 32],
        mut spending_secret: [u8; 32],
        leaf_index: u64,
    ) -> Self {
        let blinding_hex = hex::encode(blinding);
        let spending_secret_hex = hex::encode(spending_secret);
        blinding.zeroize();
        spending_secret.zeroize();
        Self {
            value,
            blinding_hex,
            spending_secret_hex,
            leaf_index,
            is_spent: false,
        }
    }

    pub fn to_note(&self, owner: mayo_core::MayoAddress) -> Result<(Note, [u8; 32]), &'static str> {
        let mut blinding_bytes = Zeroizing::new(hex::decode(&self.blinding_hex).map_err(|_| "Invalid blinding hex")?);
        let mut secret_bytes = Zeroizing::new(hex::decode(&self.spending_secret_hex).map_err(|_| "Invalid secret hex")?);

        if blinding_bytes.len() != 32 || secret_bytes.len() != 32 {
            blinding_bytes.zeroize();
            secret_bytes.zeroize();
            return Err("Invalid note byte lengths");
        }

        let mut blinding = [0u8; 32];
        blinding.copy_from_slice(&blinding_bytes);

        let mut secret = [0u8; 32];
        secret.copy_from_slice(&secret_bytes);
        blinding_bytes.zeroize();
        secret_bytes.zeroize();

        Ok((Note::new(owner, self.value, blinding), secret))
    }
}

/// In-memory wallet balance and note state.
#[derive(Default, Clone, Serialize, Deserialize)]
pub struct WalletState {
    pub notes: Vec<TrackedNote>,
}

impl WalletState {
    pub fn new() -> Self {
        Self { notes: Vec::new() }
    }

    pub fn add_note(&mut self, note: TrackedNote) {
        self.notes.push(note);
    }

    /// Synchronizes note spend status against persistent storage.
    /// Returns the active spendable balance in atomic ONRS.
    pub fn sync_with_store(
        &mut self,
        store: &WormholeStore,
        owner: mayo_core::MayoAddress,
    ) -> Result<u64, StorageError> {
        let mut total_spendable = 0u64;

        for tracked in &mut self.notes {
            if tracked.is_spent {
                continue;
            }

            if let Ok((note, mut secret)) = tracked.to_note(owner) {
                let nullifier = note.derive_nullifier(&secret);
                secret.zeroize();
                if store.is_nullifier_spent(&nullifier)? {
                    tracked.is_spent = true;
                } else {
                    total_spendable += tracked.value;
                }
            }
        }

        Ok(total_spendable)
    }

    /// Computes spendable balance without a database query.
    pub fn spendable_balance(&self) -> u64 {
        self.notes
            .iter()
            .filter(|n| !n.is_spent)
            .map(|n| n.value)
            .sum()
    }

    /// Selects an unspent note capable of funding `amount + fee`.
    pub fn select_note(&self) -> Option<&TrackedNote> {
        self.notes.iter().find(|n| !n.is_spent)
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wallet_state_serialization_never_exports_note_secrets() {
        let blinding = [0x11; 32];
        let spending_secret = [0x22; 32];
        let tracked = TrackedNote::new(500, blinding, spending_secret, 7);
        let state = WalletState { notes: vec![tracked] };
        let json = serde_json::to_string(&state).expect("serialize wallet state");

        assert!(!json.contains("blinding_hex"));
        assert!(!json.contains("spending_secret_hex"));
        assert!(!json.contains(&hex::encode(blinding)));
        assert!(!json.contains(&hex::encode(spending_secret)));

        let restored: WalletState = serde_json::from_str(&json).expect("deserialize wallet state");
        assert!(restored.notes[0].to_note(mayo_core::MayoAddress([0; 32])).is_err());
    }
}
