//! Membership chain blocks (format.md §6).

use serde::{Deserialize, Serialize};

use crate::crypto::{self, Hash, KdfParams, Key, KemSecret, SigPublicKey, Signature, SigningKey};
use crate::encoding::{self, b64_bytes, b64_list};
use crate::error::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub height: u64,
    pub kdf: KdfParams,
    #[serde(with = "b64_bytes")]
    pub meta: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<Signature>,
    pub spk: SigPublicKey,
    pub v: u32,
    pub vault: String,
    #[serde(with = "b64_list")]
    pub wraps: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockKind {
    Genesis,
    Add,
    Revoke,
    Password,
    Resolve,
}

impl BlockKind {
    pub fn describe(self) -> &'static str {
        match self {
            BlockKind::Genesis => "created the vault",
            BlockKind::Add => "added a device",
            BlockKind::Revoke => "revoked a device",
            BlockKind::Password => "changed the master password",
            BlockKind::Resolve => "resolved a chain fork",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub added: u64,
    pub by: Hash,
    pub id: Hash,
    #[serde(with = "b64_bytes")]
    pub kem: Vec<u8>,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockMeta {
    pub author: Hash,
    pub kind: BlockKind,
    pub members: Vec<Member>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolves: Option<Vec<Hash>>,
    pub time: u64,
    pub v: u32,
}

impl BlockMeta {
    pub fn member(&self, id: &Hash) -> Option<&Member> {
        self.members.iter().find(|m| m.id == *id)
    }

    pub fn member_name(&self, id: &Hash) -> String {
        self.member(id).map(|m| m.name.clone()).unwrap_or_else(|| format!("device {}", id.short()))
    }
}

/// Keys derived from a Block Secret (format.md §6.1).
pub struct BlockKeys {
    pub k_vault: Key,
    pub pepper: Key,
}

impl BlockKeys {
    pub fn derive(secret: &[u8; 32]) -> Self {
        let prk = crypto::hkdf_extract(b"rootvault-block", secret);
        BlockKeys {
            k_vault: crypto::hkdf_expand(&prk, &[b"rootvault-vault-key"]),
            pepper: crypto::hkdf_expand(&prk, &[b"rootvault-block-pepper"]),
        }
    }

    pub fn meta_key(&self, vault: &[u8; 16], height: u64) -> Key {
        crypto::hkdf_expand(&self.k_vault, &[b"rootvault-block-meta", vault, &height.to_be_bytes()])
    }

    pub fn snapshot_key(&self, block: &Hash, nonce: &[u8; 32]) -> Key {
        crypto::hkdf_expand(&self.k_vault, &[b"rootvault-snapshot", &block.0, nonce])
    }
}

pub fn vault_id_bytes(vault: &str) -> Result<[u8; 16]> {
    encoding::unhex(vault)?
        .try_into()
        .map_err(|_| Error::Format("vault id must be 16 bytes".into()))
}

/// Master signing key of a block (format.md §6.2).
pub fn signing_key(password: &[u8], kdf: &KdfParams, pepper: &[u8; 32]) -> Result<SigningKey> {
    let mut salt = kdf.salt.clone();
    salt.extend_from_slice(pepper);
    let seed = crypto::argon2id(password, &salt, kdf)?;
    Ok(SigningKey::from_seed(&seed))
}

const SIG_PREFIX: &[u8] = b"rootvault-block-sig\0";
const META_AAD: &[u8] = b"rootvault-block-meta";
const WRAP_AAD: &[u8] = b"rootvault-wrap";

pub fn signed_message(block: &Block) -> Result<Vec<u8>> {
    let mut unsigned = block.clone();
    unsigned.sig = None;
    let mut msg = SIG_PREFIX.to_vec();
    msg.extend(encoding::to_canonical(&unsigned)?);
    Ok(msg)
}

fn wrap_key(ss: &[u8; 32], vault: &[u8; 16], height: u64) -> Key {
    crypto::hkdf(ss, &[b"rootvault-wrap", vault, &height.to_be_bytes()])
}

pub struct NewBlock<'a> {
    pub vault: &'a str,
    pub height: u64,
    pub prev: Option<Hash>,
    pub kdf: KdfParams,
    pub secret: &'a [u8; 32],
    pub meta: &'a BlockMeta,
    /// Public signing key of the new block (derived from its pepper).
    pub spk: SigPublicKey,
    /// Key of the previous block, or the new block's own key for the genesis block.
    pub signer: &'a SigningKey,
}

/// Build and sign a block. Returns the canonical file bytes and the block hash.
pub fn build_block(nb: NewBlock<'_>) -> Result<(Vec<u8>, Hash)> {
    let vault = vault_id_bytes(nb.vault)?;
    let keys = BlockKeys::derive(nb.secret);
    let meta_plain = zeroize::Zeroizing::new(encoding::to_canonical(nb.meta)?);
    let meta = crypto::seal(&keys.meta_key(&vault, nb.height), META_AAD, &meta_plain);
    let mut wraps = Vec::with_capacity(nb.meta.members.len());
    for m in &nb.meta.members {
        let (ss, ct) = crypto::kem_encapsulate(&m.kem)?;
        let mut w = ct;
        w.extend(crypto::seal(&wrap_key(&ss, &vault, nb.height), WRAP_AAD, nb.secret));
        wraps.push(w);
    }
    wraps.sort();
    let mut block = Block {
        height: nb.height,
        kdf: nb.kdf,
        meta,
        prev: nb.prev,
        sig: None,
        spk: nb.spk,
        v: 1,
        vault: nb.vault.to_string(),
        wraps,
    };
    let sig = nb.signer.sign(&signed_message(&block)?)?;
    block.sig = Some(sig);
    let bytes = encoding::to_canonical(&block)?;
    let hash = Hash::of(&bytes);
    Ok((bytes, hash))
}

pub fn parse_block(bytes: &[u8]) -> Result<Block> {
    let b: Block = encoding::from_canonical(bytes)?;
    if b.v != 1 {
        return Err(Error::Format("unsupported block version".into()));
    }
    if (b.height == 0) != b.prev.is_none() {
        return Err(Error::Format("only the genesis block has no predecessor".into()));
    }
    Ok(b)
}

/// Verify the block signature against the signer's public key (the previous block's
/// `spk`, or the block's own `spk` for the genesis block).
pub fn verify_block(block: &Block, signer: &SigPublicKey) -> Result<()> {
    let sig = block.sig.as_ref().ok_or_else(|| Error::Security("unsigned block".into()))?;
    crypto::verify(signer, &signed_message(block)?, sig)
}

/// Find and open this device's wrap. `None` means the device is not a member.
pub fn open_wrap(block: &Block, kem: &KemSecret) -> Result<Option<Key>> {
    let vault = vault_id_bytes(&block.vault)?;
    for w in &block.wraps {
        if w.len() <= crypto::XWING_CT_LEN {
            continue;
        }
        let (ct, sealed) = w.split_at(crypto::XWING_CT_LEN);
        let Ok(ss) = kem.decapsulate(ct) else { continue };
        if let Ok(secret) = crypto::open(&wrap_key(&ss, &vault, block.height), WRAP_AAD, sealed) {
            let secret: [u8; 32] = secret
                .as_slice()
                .try_into()
                .map_err(|_| Error::Format("block secret must be 32 bytes".into()))?;
            return Ok(Some(zeroize::Zeroizing::new(secret)));
        }
    }
    Ok(None)
}

pub fn open_meta(block: &Block, keys: &BlockKeys) -> Result<BlockMeta> {
    let vault = vault_id_bytes(&block.vault)?;
    let plain = crypto::open(&keys.meta_key(&vault, block.height), META_AAD, &block.meta)?;
    let meta: BlockMeta = encoding::from_canonical(&plain)?;
    if meta.v != 1 {
        return Err(Error::Format("unsupported block meta version".into()));
    }
    // format.md §10: device and vault names are 1 to 64 bytes (writers check this too).
    let name_ok = |n: &str| (1..=64).contains(&n.len());
    if !name_ok(&meta.name) || !meta.members.iter().all(|m| name_ok(&m.name)) {
        return Err(Error::Format("block meta: name out of range".into()));
    }
    Ok(meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfProfile;

    fn member(kem: &KemSecret, name: &str) -> Member {
        Member { added: 1, by: Hash([0; 32]), id: Hash::of(name.as_bytes()), kem: kem.public(), name: name.into() }
    }

    #[test]
    fn genesis_and_successor() {
        let vault = encoding::hex(&crypto::random::<16>());
        let kdf = KdfProfile::insecure_test().signing.with_new_salt();
        let dev = KemSecret::from_seed(crypto::random_key());
        let other = KemSecret::from_seed(crypto::random_key());

        let s0 = crypto::random_key();
        let k0 = BlockKeys::derive(&s0);
        let sk0 = signing_key(b"pw", &kdf, &k0.pepper).unwrap();
        let meta0 = BlockMeta {
            author: Hash([1; 32]),
            kind: BlockKind::Genesis,
            members: vec![member(&dev, "a")],
            name: "Vault".into(),
            resolves: None,
            time: 5,
            v: 1,
        };
        let (b0, h0) = build_block(NewBlock {
            vault: &vault, height: 0, prev: None, kdf: kdf.clone(), secret: &s0, meta: &meta0,
            spk: sk0.public().clone(), signer: &sk0,
        })
        .unwrap();
        let blk0 = parse_block(&b0).unwrap();
        verify_block(&blk0, &blk0.spk).unwrap();
        assert_eq!(*open_wrap(&blk0, &dev).unwrap().unwrap(), *s0);
        assert!(open_wrap(&blk0, &other).unwrap().is_none());
        assert_eq!(open_meta(&blk0, &k0).unwrap(), meta0);

        // Block 1 adds a device, signed with block 0's key.
        let s1 = crypto::random_key();
        let k1 = BlockKeys::derive(&s1);
        let sk1 = signing_key(b"pw", &kdf, &k1.pepper).unwrap();
        assert_ne!(sk1.public(), sk0.public(), "signing key rotates every block");
        let mut meta1 = meta0.clone();
        meta1.kind = BlockKind::Add;
        meta1.members.push(member(&other, "b"));
        let (b1, _) = build_block(NewBlock {
            vault: &vault, height: 1, prev: Some(h0), kdf: kdf.clone(), secret: &s1, meta: &meta1,
            spk: sk1.public().clone(), signer: &sk0,
        })
        .unwrap();
        let blk1 = parse_block(&b1).unwrap();
        verify_block(&blk1, &blk0.spk).unwrap();
        assert!(verify_block(&blk1, &blk1.spk).is_err());
        assert_eq!(*open_wrap(&blk1, &other).unwrap().unwrap(), *s1);

        // Wrong password yields a different key.
        assert_ne!(signing_key(b"wrong", &kdf, &k0.pepper).unwrap().public(), &blk0.spk);

        // Tampering with any public field breaks the signature.
        let mut t = blk1.clone();
        t.wraps.pop();
        assert!(verify_block(&t, &blk0.spk).is_err());
    }
}
