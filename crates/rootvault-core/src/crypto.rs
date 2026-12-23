//! Cryptographic building blocks (format.md §2).

use std::fmt;

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::encoding::{self, b64_array, b64_bytes};
use crate::error::{Error, Result};

/// A 256-bit symmetric secret that is wiped on drop.
pub type Key = Zeroizing<[u8; 32]>;

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("OS random number generator failed");
    out
}

pub fn random_key() -> Key {
    Zeroizing::new(random::<32>())
}

/// BLAKE3-256 digest, displayed as lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub fn of(data: &[u8]) -> Self {
        Hash(*blake3::hash(data).as_bytes())
    }

    pub fn to_hex(&self) -> String {
        encoding::hex(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let v = encoding::unhex(s)?;
        Ok(Hash(v.try_into().map_err(|_| Error::Format("hash must be 32 bytes".into()))?))
    }

    pub fn short(&self) -> String {
        self.to_hex()[..12].to_string()
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({})", self.short())
    }
}

impl Serialize for Hash {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Hash::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// HKDF-SHA-256 with empty salt, 32-byte output.
pub fn hkdf(ikm: &[u8], info: &[&[u8]]) -> Key {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(info, out.as_mut()).expect("32 bytes is a valid HKDF length");
    out
}

/// HKDF-Extract with a salt, returning the pseudo-random key.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Key {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    out
}

/// HKDF-Expand from a 32-byte pseudo-random key.
pub fn hkdf_expand(prk: &[u8; 32], info: &[&[u8]]) -> Key {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("32-byte PRK is valid");
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(info, out.as_mut()).expect("32 bytes is a valid HKDF length");
    out
}

/// `nonce ‖ XChaCha20-Poly1305(key, nonce, aad, plaintext)`.
pub fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = random::<NONCE_LEN>();
    let ct = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad })
        .expect("encryption cannot fail");
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(Error::Decrypt);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().unwrap();
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Decrypt)
}

/// Argon2id parameters as stored next to every derived value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m: u32,
    pub p: u32,
    #[serde(with = "b64_bytes")]
    pub salt: Vec<u8>,
    pub t: u32,
}

/// Argon2id cost settings (without salt).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfCost {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfCost {
    pub fn with_new_salt(self) -> KdfParams {
        KdfParams { m: self.m, p: self.p, salt: random::<16>().to_vec(), t: self.t }
    }
}

/// Argon2id costs for each purpose (design.md §3).
#[derive(Clone, Copy, Debug)]
pub struct KdfProfile {
    pub unlock: KdfCost,
    pub signing: KdfCost,
    pub pairing: KdfCost,
    /// Travel Mode slot (design.md §6); fixed, because the slot has no header.
    pub travel: KdfCost,
}

impl KdfProfile {
    pub const fn standard() -> Self {
        KdfProfile {
            unlock: KdfCost { m: 256 * 1024, t: 3, p: 1 },
            signing: KdfCost { m: 1024 * 1024, t: 4, p: 1 },
            pairing: KdfCost { m: 64 * 1024, t: 3, p: 1 },
            travel: KdfCost { m: 1024 * 1024, t: 4, p: 1 },
        }
    }

    /// Tiny parameters for tests only. Never use for real vaults.
    pub const fn insecure_test() -> Self {
        let c = KdfCost { m: 8, t: 1, p: 1 };
        KdfProfile { unlock: c, signing: c, pairing: c, travel: c }
    }
}

/// Upper bounds accepted when reading parameters from untrusted files.
const MAX_M_KIB: u32 = 4 * 1024 * 1024;
const MAX_T: u32 = 64;

pub fn argon2id(password: &[u8], salt: &[u8], params: &KdfParams) -> Result<Key> {
    if params.m > MAX_M_KIB || params.t > MAX_T || params.p == 0 || params.p > 16 {
        return Err(Error::Format("Argon2id parameters out of range".into()));
    }
    let p = argon2::Params::new(params.m, params.t, params.p, Some(32))
        .map_err(|_| Error::Format("invalid Argon2id parameters".into()))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(password, salt, out.as_mut())
        .map_err(|_| Error::Crypto("Argon2id failed"))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// X-Wing KEM (X25519 + ML-KEM-768)

pub const XWING_PK_LEN: usize = 1216;
pub const XWING_CT_LEN: usize = 1120;

/// X-Wing decapsulation key (its 32-byte seed).
pub struct KemSecret(Key);

impl KemSecret {
    pub fn from_seed(seed: Key) -> Self {
        KemSecret(seed)
    }

    pub fn public(&self) -> Vec<u8> {
        let (_, pk) =
            libcrux_kem::key_gen_derand(libcrux_kem::Algorithm::XWingKemDraft06, self.0.as_ref())
                .expect("32-byte seed is valid");
        pk.encode()
    }

    pub fn decapsulate(&self, ct: &[u8]) -> Result<Key> {
        let ct = libcrux_kem::Ct::decode(libcrux_kem::Algorithm::XWingKemDraft06, ct)
            .map_err(|_| Error::Crypto("invalid X-Wing ciphertext"))?;
        let sk = libcrux_kem::PrivateKey::XWingKemDraft06(
            libcrux_kem::XWingKemDraft06PrivateKey { seed: *self.0 },
        );
        let ss = ct.decapsulate(&sk).map_err(|_| Error::Crypto("X-Wing decapsulation failed"));
        if let libcrux_kem::PrivateKey::XWingKemDraft06(mut k) = sk {
            k.seed.zeroize();
        }
        let mut ss = ss?.encode();
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&ss);
        ss.zeroize();
        Ok(out)
    }
}

/// Encapsulate to an X-Wing public key. Returns `(shared secret, ciphertext)`.
pub fn kem_encapsulate(pk: &[u8]) -> Result<(Key, Vec<u8>)> {
    let pk = libcrux_kem::PublicKey::decode(libcrux_kem::Algorithm::XWingKemDraft06, pk)
        .map_err(|_| Error::Crypto("invalid X-Wing public key"))?;
    let mut rand = Zeroizing::new(random::<64>());
    let (ss, ct) = pk
        .encapsulate_derand(rand.as_mut())
        .map_err(|_| Error::Crypto("X-Wing encapsulation failed"))?;
    let mut ssb = ss.encode();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&ssb);
    ssb.zeroize();
    Ok((out, ct.encode()))
}

// ---------------------------------------------------------------------------
// Composite signatures (Ed25519 + ML-DSA-65)

pub const MLDSA_CONTEXT: &[u8] = b"rootvault-block-sig";
const MLDSA65_VK_LEN: usize = 1952;
const MLDSA65_SIG_LEN: usize = 3309;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigPublicKey {
    #[serde(with = "b64_array")]
    pub ed25519: [u8; 32],
    #[serde(with = "b64_bytes")]
    pub mldsa65: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    #[serde(with = "b64_bytes")]
    pub ed25519: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub mldsa65: Vec<u8>,
}

pub struct SigningKey {
    ed: ed25519_dalek::SigningKey,
    ml: libcrux_ml_dsa::ml_dsa_65::MLDSA65SigningKey,
    public: SigPublicKey,
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.ml.as_ref_mut().zeroize();
    }
}

impl SigningKey {
    /// Deterministic key pair from a 32-byte seed (format.md §6.2).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ed_seed = hkdf(seed, &[b"rootvault-sign-ed25519"]);
        let ml_seed = hkdf(seed, &[b"rootvault-sign-mldsa65"]);
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let kp = libcrux_ml_dsa::ml_dsa_65::generate_key_pair(*ml_seed);
        let public = SigPublicKey {
            ed25519: ed.verifying_key().to_bytes(),
            mldsa65: kp.verification_key.as_slice().to_vec(),
        };
        SigningKey { ed, ml: kp.signing_key, public }
    }

    pub fn public(&self) -> &SigPublicKey {
        &self.public
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Signature> {
        use ed25519_dalek::Signer;
        let ed = self.ed.sign(msg).to_bytes().to_vec();
        let ml = libcrux_ml_dsa::ml_dsa_65::sign(&self.ml, msg, MLDSA_CONTEXT, random::<32>())
            .map_err(|_| Error::Crypto("ML-DSA signing failed"))?;
        Ok(Signature { ed25519: ed, mldsa65: ml.as_slice().to_vec() })
    }
}

/// Verify a composite signature; both components must be valid.
pub fn verify(pk: &SigPublicKey, msg: &[u8], sig: &Signature) -> Result<()> {
    let bad = || Error::Security("invalid signature".into());
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk.ed25519).map_err(|_| bad())?;
    let ed_sig: [u8; 64] = sig.ed25519.as_slice().try_into().map_err(|_| bad())?;
    vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&ed_sig)).map_err(|_| bad())?;

    let vk: [u8; MLDSA65_VK_LEN] = pk.mldsa65.as_slice().try_into().map_err(|_| bad())?;
    let ml_sig: [u8; MLDSA65_SIG_LEN] = sig.mldsa65.as_slice().try_into().map_err(|_| bad())?;
    libcrux_ml_dsa::ml_dsa_65::verify(
        &libcrux_ml_dsa::ml_dsa_65::MLDSA65VerificationKey::new(vk),
        msg,
        MLDSA_CONTEXT,
        &libcrux_ml_dsa::ml_dsa_65::MLDSA65Signature::new(ml_sig),
    )
    .map_err(|_| bad())
}

/// Constant-time equality for secrets.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_roundtrip_and_tamper() {
        let k = random_key();
        let sealed = seal(&k, b"aad", b"hello");
        assert_eq!(&open(&k, b"aad", &sealed).unwrap()[..], b"hello");
        assert!(open(&k, b"other", &sealed).is_err());
        let mut t = sealed.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(open(&k, b"aad", &t).is_err());
        let mut t = sealed.clone();
        t[0] ^= 1;
        assert!(open(&k, b"aad", &t).is_err(), "nonce tampering");
        for n in [0, 23, 24, 39] {
            assert!(open(&k, b"aad", &sealed[..n]).is_err(), "truncated to {n}");
        }
    }

    #[test]
    fn xwing_roundtrip() {
        let sk = KemSecret::from_seed(random_key());
        let pk = sk.public();
        assert_eq!(pk.len(), XWING_PK_LEN);
        let (ss, ct) = kem_encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), XWING_CT_LEN);
        assert_eq!(*sk.decapsulate(&ct).unwrap(), *ss);
        let other = KemSecret::from_seed(random_key());
        assert_ne!(*other.decapsulate(&ct).unwrap(), *ss);
    }

    /// Cross-check libcrux against the independent RustCrypto `x-wing` implementation.
    #[test]
    fn xwing_matches_rustcrypto() {
        use x_wing::kem::{Decapsulate, Decapsulator, KeyExport};
        let seed = random::<32>();
        let ours = KemSecret::from_seed(Zeroizing::new(seed));
        let theirs = x_wing::DecapsulationKey::from(seed);
        let their_pk = theirs.encapsulation_key().to_bytes();
        assert_eq!(ours.public(), their_pk.as_slice());

        let rand = random::<64>();
        let (ct, ss) = theirs.encapsulation_key().encapsulate_deterministic(&rand.into());
        let ct_bytes: Vec<u8> = ct.as_slice().to_vec();
        assert_eq!(&*ours.decapsulate(&ct_bytes).unwrap(), ss.as_slice());
        let their_ss = theirs.decapsulate(&ct);
        assert_eq!(their_ss.as_slice(), ss.as_slice());
    }

    #[test]
    fn composite_signature() {
        let seed = random::<32>();
        let sk = SigningKey::from_seed(&seed);
        assert_eq!(SigningKey::from_seed(&seed).public(), sk.public());
        let sig = sk.sign(b"msg").unwrap();
        verify(sk.public(), b"msg", &sig).unwrap();
        assert!(verify(sk.public(), b"msh", &sig).is_err());
        let mut bad = sig.clone();
        bad.ed25519[0] ^= 1;
        assert!(verify(sk.public(), b"msg", &bad).is_err());
        let mut bad = sig.clone();
        bad.mldsa65[0] ^= 1;
        assert!(verify(sk.public(), b"msg", &bad).is_err());

        // Halves of two valid signatures by different keys do not combine.
        let other = SigningKey::from_seed(&random::<32>());
        let sig2 = other.sign(b"msg").unwrap();
        let mut mixed = sig.clone();
        mixed.mldsa65 = sig2.mldsa65.clone();
        assert!(verify(sk.public(), b"msg", &mixed).is_err());
        assert!(verify(other.public(), b"msg", &mixed).is_err());
        let mut short = sig.clone();
        short.ed25519.pop();
        assert!(verify(sk.public(), b"msg", &short).is_err());
    }

    #[test]
    fn argon2_param_limits() {
        let mut p = KdfProfile::insecure_test().unlock.with_new_salt();
        assert!(argon2id(b"pw", &p.salt.clone(), &p).is_ok());
        p.m = u32::MAX;
        assert!(argon2id(b"pw", &[0; 16], &p).is_err());
    }
}

#[cfg(test)]
mod timing {
    use super::*;

    /// `cargo test --release -p rootvault-core standard_kdf_timing -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn standard_kdf_timing() {
        let p = KdfProfile::standard();
        for (name, cost) in [("unlock", p.unlock), ("signing", p.signing), ("pairing", p.pairing)] {
            let params = cost.with_new_salt();
            let t = std::time::Instant::now();
            argon2id(b"password", &params.salt.clone(), &params).unwrap();
            println!("{name}: {:?}", t.elapsed());
        }
    }
}
