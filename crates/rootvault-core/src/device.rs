//! Device keys (format.md §5).

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, Hash, Key, KemSecret};
use crate::encoding::{self, b64_bytes};
use crate::error::{Error, Result};

const SEED_AAD: &[u8] = b"rootvault-device-seed";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    #[serde(with = "b64_bytes")]
    pub kem: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub seed: Vec<u8>,
    pub v: u32,
}

impl KeyFile {
    pub fn parse(bytes: &[u8]) -> Result<KeyFile> {
        let k: KeyFile = encoding::from_canonical(bytes)?;
        if k.v != 1 || k.kem.len() != crypto::XWING_PK_LEN || k.seed.len() != 72 {
            return Err(Error::Format("invalid key file".into()));
        }
        // Validates the X-Wing public key encoding.
        crypto::kem_encapsulate(&k.kem)?;
        Ok(k)
    }
}

pub struct DeviceKeys {
    pub secret: Key,
    pub key_file: Vec<u8>,
    pub id: Hash,
    pub kem_pk: Vec<u8>,
    kem: KemSecret,
}

fn seal_key(secret: &[u8; 32]) -> Key {
    crypto::hkdf(secret, &[b"rootvault-device-seed-key"])
}

impl DeviceKeys {
    pub fn generate() -> Result<Self> {
        let secret = crypto::random_key();
        let seed = crypto::random_key();
        let kem = KemSecret::from_seed(crypto::hkdf(seed.as_ref(), &[b"rootvault-xwing"]));
        let kem_pk = kem.public();
        let enc_seed = crypto::seal(&seal_key(&secret), SEED_AAD, seed.as_ref());
        let key_file = encoding::to_canonical(&KeyFile { kem: kem_pk.clone(), seed: enc_seed, v: 1 })?;
        let id = Hash::of(&key_file);
        Ok(DeviceKeys { secret, key_file, id, kem_pk, kem })
    }

    pub fn open(secret: Key, key_file: &[u8]) -> Result<Self> {
        let kf = KeyFile::parse(key_file)?;
        let seed = crypto::open(&seal_key(&secret), SEED_AAD, &kf.seed)?;
        let seed: Zeroizing<[u8; 32]> =
            Zeroizing::new(seed.as_slice().try_into().map_err(|_| Error::Decrypt)?);
        let kem = KemSecret::from_seed(crypto::hkdf(seed.as_ref(), &[b"rootvault-xwing"]));
        if kem.public() != kf.kem {
            return Err(Error::Security("key file does not match the device seed".into()));
        }
        Ok(DeviceKeys { secret, key_file: key_file.to_vec(), id: Hash::of(key_file), kem_pk: kf.kem, kem })
    }

    /// The encrypted device seed of the key file. With the device secret it is all a paper
    /// backup needs to rebuild the key file.
    pub fn sealed_seed(&self) -> Result<Vec<u8>> {
        Ok(KeyFile::parse(&self.key_file)?.seed)
    }

    /// Rebuild the device from its secret and the encrypted seed of its key file.
    pub fn from_sealed_seed(secret: Key, sealed: &[u8]) -> Result<Self> {
        let seed = crypto::open(&seal_key(&secret), SEED_AAD, sealed)?;
        let kem = KemSecret::from_seed(crypto::hkdf(&seed, &[b"rootvault-xwing"]));
        let key_file = encoding::to_canonical(&KeyFile { kem: kem.public(), seed: sealed.to_vec(), v: 1 })?;
        Self::open(secret, &key_file)
    }

    pub fn kem(&self) -> &KemSecret {
        &self.kem
    }

    /// First 8 bytes of the device id, used as HLC node id.
    pub fn node(&self) -> [u8; 8] {
        self.id.0[..8].try_into().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_reopen() {
        let d = DeviceKeys::generate().unwrap();
        assert_eq!(KeyFile::parse(&d.key_file).unwrap().seed.len(), 72);
        let again = DeviceKeys::open(Zeroizing::new(*d.secret), &d.key_file).unwrap();
        assert_eq!(again.kem_pk, d.kem_pk);
        assert_eq!(again.id, d.id);
        assert!(DeviceKeys::open(crypto::random_key(), &d.key_file).is_err());
        let rebuilt = DeviceKeys::from_sealed_seed(d.secret.clone(), &d.sealed_seed().unwrap()).unwrap();
        assert_eq!((rebuilt.id, rebuilt.key_file), (d.id, d.key_file));
    }
}
