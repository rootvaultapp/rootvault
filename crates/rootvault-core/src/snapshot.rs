//! Encrypted snapshots (format.md §7).

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::chain::BlockKeys;
use crate::crypto::{self, Hash};
use crate::encoding::{self, b64_array, b64_bytes};
use crate::error::{Error, Result};
use crate::model::VaultState;

pub const PAD: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotFile {
    pub block: Hash,
    #[serde(with = "b64_bytes")]
    pub ct: Vec<u8>,
    pub height: u64,
    #[serde(with = "b64_array")]
    pub nonce: [u8; 32],
    pub parents: Vec<Hash>,
    pub v: u32,
    pub vault: String,
}

#[derive(Serialize)]
struct Header<'a> {
    block: &'a Hash,
    height: u64,
    #[serde(with = "b64_array")]
    nonce: &'a [u8; 32],
    parents: &'a [Hash],
    v: u32,
    vault: &'a str,
}

fn aad(f: &SnapshotFile) -> Result<Vec<u8>> {
    let mut a = b"rootvault-snapshot\0".to_vec();
    a.extend(encoding::to_canonical(&Header {
        block: &f.block,
        height: f.height,
        nonce: &f.nonce,
        parents: &f.parents,
        v: f.v,
        vault: &f.vault,
    })?);
    Ok(a)
}

pub fn seal_snapshot(
    keys: &BlockKeys,
    vault: &str,
    block: Hash,
    height: u64,
    mut parents: Vec<Hash>,
    state: &VaultState,
) -> Result<Vec<u8>> {
    parents.sort();
    parents.dedup();
    let nonce = crypto::random::<32>();
    let mut f = SnapshotFile { block, ct: Vec::new(), height, nonce, parents, v: 1, vault: vault.to_string() };
    let plain = Zeroizing::new(encoding::to_padded(state, PAD)?);
    // The empty ciphertext string already accounts for the JSON quotes. Base64url
    // uses no padding and its alphabet needs no escaping.
    let ct_len = plain.len() as u64 + (crypto::NONCE_LEN + crypto::TAG_LEN) as u64;
    crate::store::check_snapshot_size(encoding::to_canonical(&f)?.len() as u64 + (ct_len * 4).div_ceil(3))?;
    f.ct = crypto::seal(&keys.snapshot_key(&block, &nonce), &aad(&f)?, &plain);
    encoding::to_canonical(&f)
}

pub fn parse_snapshot(bytes: &[u8]) -> Result<SnapshotFile> {
    let f: SnapshotFile = encoding::from_canonical(bytes)?;
    if f.v != 1 {
        return Err(Error::Format("unsupported snapshot version".into()));
    }
    if f.parents.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::Format("snapshot parents must be sorted and unique".into()));
    }
    Ok(f)
}

pub fn open_snapshot(f: &SnapshotFile, keys: &BlockKeys) -> Result<VaultState> {
    let plain = crypto::open(&keys.snapshot_key(&f.block, &f.nonce), &aad(f)?, &f.ct)?;
    let state = crate::model::decode_state(encoding::from_padded(&plain)?)?;
    let valid_id = |id: &String| id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !state.items.keys().all(valid_id) || !state.tags.keys().all(valid_id) {
        return Err(Error::Format("invalid item or tag id".into()));
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hlc::Hlc;

    #[test]
    fn roundtrip_and_header_binding() {
        let keys = BlockKeys::derive(&crypto::random::<32>());
        let block = Hash([3; 32]);
        let state = VaultState::empty("dev", Hlc::ZERO);
        let bytes = seal_snapshot(&keys, "00", block, 2, vec![Hash([9; 32]), Hash([1; 32])], &state).unwrap();
        let f = parse_snapshot(&bytes).unwrap();
        assert_eq!(f.parents, vec![Hash([1; 32]), Hash([9; 32])]);
        assert_eq!(open_snapshot(&f, &keys).unwrap(), state);
        assert_eq!(f.ct.len() % PAD, crypto::NONCE_LEN + crypto::TAG_LEN);

        let mut t = f.clone();
        t.parents.pop();
        assert!(open_snapshot(&t, &keys).is_err(), "parents are authenticated");
        let other = BlockKeys::derive(&crypto::random::<32>());
        assert!(open_snapshot(&f, &other).is_err());
    }
}
