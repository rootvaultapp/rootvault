//! Travel Mode re-entry slot (design.md §6 Implementation).
//!
//! The slot is a fixed-size, headerless field of the keystore: random bytes until a vault
//! enters Travel Mode, then `salt ‖ Seal(Argon2id(master password, salt), aad, contents)`.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, Hash, KdfCost, KdfParams, Key};
use crate::encoding::{self, b64_bytes};
use crate::error::{Error, Result};
use crate::hlc::Hlc;
use crate::keystore::SLOT_SIZE;

const AAD: &[u8] = b"rootvault-travel-slot";
const SALT_LEN: usize = 16;
const PLAIN_LEN: usize = SLOT_SIZE - SALT_LEN - crypto::NONCE_LEN - crypto::TAG_LEN;

/// Most snapshot heads kept in the slot (the newest ones); they only serve the rollback
/// check after the return.
pub const MAX_HEADS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotHead {
    pub hlc: Hlc,
    pub id: Hash,
}

/// What the slot holds while a vault is away.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlotContents {
    /// Last known block.
    pub block: Hash,
    pub device: Hash,
    /// Device secret of this device in the vault.
    #[serde(with = "b64_bytes")]
    pub ds: Vec<u8>,
    pub heads: Vec<SlotHead>,
    pub height: u64,
    pub v: u32,
    pub vault: String,
}

impl Drop for SlotContents {
    fn drop(&mut self) {
        self.ds.zeroize();
    }
}

impl std::fmt::Debug for SlotContents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotContents").field("vault", &self.vault).field("height", &self.height).finish_non_exhaustive()
    }
}

impl SlotContents {
    pub fn device_secret(&self) -> Result<Key> {
        let a: [u8; 32] = self.ds.as_slice().try_into().map_err(|_| Error::Format("invalid device secret".into()))?;
        Ok(Zeroizing::new(a))
    }
}

fn slot_key(password: &[u8], salt: &[u8], cost: KdfCost) -> Result<Key> {
    crypto::argon2id(password, salt, &KdfParams { m: cost.m, p: cost.p, salt: salt.to_vec(), t: cost.t })
}

/// Fill a slot. Fails only if the contents do not fit.
pub fn seal(contents: &SlotContents, master_password: &[u8], cost: KdfCost) -> Result<Vec<u8>> {
    let mut plain = Zeroizing::new(encoding::to_canonical(contents)?);
    if plain.len() > PLAIN_LEN {
        return Err(Error::invalid("the Travel Mode slot is too small for this vault state"));
    }
    plain.resize(PLAIN_LEN, b' ');
    let salt = crypto::random::<SALT_LEN>();
    let key = slot_key(master_password, &salt, cost)?;
    let mut out = salt.to_vec();
    out.extend(crypto::seal(&key, AAD, &plain));
    debug_assert_eq!(out.len(), SLOT_SIZE);
    Ok(out)
}

/// Open a slot. `None` for an empty slot and for a wrong password alike.
pub fn open(slot: &[u8], master_password: &[u8], cost: KdfCost) -> Result<Option<SlotContents>> {
    if slot.len() != SLOT_SIZE {
        return Err(Error::Format("slot has the wrong size".into()));
    }
    let key = slot_key(master_password, &slot[..SALT_LEN], cost)?;
    let Ok(plain) = crypto::open(&key, AAD, &slot[SALT_LEN..]) else { return Ok(None) };
    let plain = Zeroizing::new(plain);
    let c: SlotContents = encoding::from_padded(&plain)?;
    if c.v != 1 {
        return Err(Error::Format("unsupported Travel Mode slot".into()));
    }
    Ok(Some(c))
}

/// An empty slot: fresh random bytes.
pub fn empty() -> Vec<u8> {
    crypto::random::<SLOT_SIZE>().to_vec()
}

/// Ideas for before a trip (design.md §6 Pre-travel checklist). Travel Mode needs none of
/// them, so they are worded as suggestions; the apps say that they are optional.
pub const CHECKLIST: &[&str] = &[
    "Logged-in sync clients and provider accounts can still reach the main vault's store (Nextcloud client, Syncthing, Dropbox, a mounted share). You could sign out of them.",
    "App passwords, access keys and SSH keys for that store could come off this device too.",
    "Shell history and browser history may name the store's address. You could clear them.",
    "Pairing files (rootvault-new-device.txt, rootvault-signin.txt) and exported files may still be around. You could delete them.",
    "Good to know: backups of this device made before the trip still contain the main vault.",
    "Other vaults can stay at home as well: remove them here, and the main vault's links bring them back later.",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn contents(heads: usize) -> SlotContents {
        SlotContents {
            block: Hash([7; 32]),
            device: Hash([8; 32]),
            ds: vec![9; 32],
            heads: (0..heads).map(|i| SlotHead { hlc: Hlc { wall: i as u64, counter: 0, node: [1; 8] }, id: Hash([i as u8; 32]) }).collect(),
            height: 3,
            v: 1,
            vault: "ab".repeat(16),
        }
    }

    #[test]
    fn roundtrip_wrong_password_and_empty() {
        let cost = crypto::KdfProfile::insecure_test().travel;
        let c = contents(MAX_HEADS);
        let slot = seal(&c, b"pw", cost).unwrap();
        assert_eq!(slot.len(), SLOT_SIZE);
        assert_eq!(open(&slot, b"pw", cost).unwrap().unwrap(), c);
        assert!(open(&slot, b"other", cost).unwrap().is_none());
        assert!(open(&empty(), b"pw", cost).unwrap().is_none());
        // Two seals of the same contents share no bytes worth noting (fresh salt and nonce).
        assert_ne!(seal(&c, b"pw", cost).unwrap()[..40], slot[..40]);
    }
}
