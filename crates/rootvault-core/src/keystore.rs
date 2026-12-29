//! Local keystore (design.md §7, format.md §8).
//!
//! The keystore holds the small per-vault secrets of this installation (device secret,
//! local cache key) and the fixed-size re-entry slot. It is one file, encrypted with a key
//! derived from the unlock secret by Argon2id and, when the keystore is bound to the TPM,
//! additionally from a secret sealed by the TPM (see [`crate::tpm`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, Key, KdfCost, KdfParams};
use crate::encoding::{self, b64_bytes};
use crate::error::{Error, Result};
use crate::tpm::{self, Sealer, TpmBlob};

pub const SLOT_SIZE: usize = 4096;
const CONTENTS_PAD: usize = 4096;
const AAD: &[u8] = b"rootvault-keystore";
const TPM_AUTH_INFO: &[u8] = b"rootvault-tpm-auth";
const TPM_KEY_INFO: &[u8] = b"rootvault-keystore-tpm";

/// Authorization value of the sealed object: bound to the unlock secret.
fn tpm_auth(k_pin: &Key) -> Key {
    crypto::hkdf(k_pin.as_ref(), &[TPM_AUTH_INFO])
}

/// Keystore key of a TPM-bound keystore: needs both the unlock secret and the TPM.
fn tpm_key(k_pin: &Key, sealed: &Key) -> Key {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(k_pin.as_ref());
    ikm[32..].copy_from_slice(sealed.as_ref());
    crypto::hkdf(ikm.as_ref(), &[TPM_KEY_INFO])
}

fn parse_file(bytes: &[u8]) -> Result<KeystoreFile> {
    let file: KeystoreFile = encoding::from_canonical(bytes)?;
    if file.v != 1 || file.slot.len() != SLOT_SIZE {
        return Err(Error::Format("unsupported keystore file".into()));
    }
    Ok(file)
}

/// Changes whenever the keystore gets a new key: with the unlock secret and with the TPM
/// binding. It is made of the salt, which is in the file for everyone to read.
#[cfg(windows)]
pub fn mark(path: &Path) -> Result<crypto::Hash> {
    Ok(mark_of(&parse_file(&std::fs::read(path)?)?))
}

#[cfg(windows)]
fn mark_of(file: &KeystoreFile) -> crypto::Hash {
    crypto::Hash::of(&file.kdf.salt)
}

fn lock(path: &Path) -> Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_extension("lock"))?;
    f.lock()?;
    Ok(f)
}

pub trait Keystore {
    fn is_unlocked(&self) -> bool;
    fn unlock(&mut self, secret: &[u8]) -> Result<()>;
    /// Unlock with the Argon2id output of the unlock secret (a quick unlock, design.md §14).
    fn unlock_with_pin_key(&mut self, k_pin: &Key) -> Result<()>;
    /// The Argon2id output of the current unlock secret, while unlocked.
    fn pin_key(&self) -> Option<Key>;
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    fn put(&mut self, name: &str, value: &[u8]) -> Result<()>;
    fn remove(&mut self, name: &str) -> Result<()>;
    fn names(&self) -> Result<Vec<String>>;
    fn change_unlock_secret(&mut self, new_secret: &[u8]) -> Result<()>;
    fn read_slot(&self) -> Result<Zeroizing<Vec<u8>>>;
    fn write_slot(&mut self, bytes: &[u8]) -> Result<()>;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeystoreFile {
    #[serde(rename = "box", with = "b64_bytes")]
    sealed: Vec<u8>,
    kdf: KdfParams,
    #[serde(with = "b64_bytes")]
    slot: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tpm: Option<TpmBlob>,
    v: u32,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Contents {
    entries: BTreeMap<String, String>,
    v: u32,
}

impl Drop for Contents {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for v in self.entries.values_mut() {
            v.zeroize();
        }
    }
}

/// Keystore file, optionally bound to the TPM.
pub struct FileKeystore {
    path: PathBuf,
    file: KeystoreFile,
    key: Option<Key>,
    contents: Option<Contents>,
    sealer: Option<Box<dyn Sealer>>,
    /// Hash of the Argon2id output of the current unlock secret (in memory only), to tell
    /// whether a secret is the current one without asking the TPM.
    pin_check: Option<crate::crypto::Hash>,
    /// Argon2id output of the current unlock secret while unlocked: what a quick unlock
    /// (biometrics, design.md §14) stores, so that it never holds the secret itself.
    k_pin: Option<Key>,
}

/// Derive the keystore key for a new unlock secret; with a sealer, seal a fresh TPM secret.
fn new_key(secret: &[u8], kdf: &KdfParams, sealer: Option<&mut Box<dyn Sealer>>) -> Result<(Key, Option<TpmBlob>, Key)> {
    let k_pin = crypto::argon2id(secret, &kdf.salt, kdf)?;
    match sealer {
        None => Ok((k_pin.clone(), None, k_pin)),
        Some(sealer) => {
            let sealed = crypto::random_key();
            let blob = sealer.seal(&tpm_auth(&k_pin), &sealed)?;
            Ok((tpm_key(&k_pin, &sealed), Some(blob), k_pin))
        }
    }
}

fn pin_check(k_pin: &Key) -> crate::crypto::Hash {
    crate::crypto::Hash::of(&[b"rootvault-pin-check".as_slice(), k_pin.as_ref()].concat())
}

impl FileKeystore {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// First launch: create the keystore with a random re-entry slot. With a sealer, the
    /// keystore is bound to the TPM.
    pub fn create(path: &Path, unlock_secret: &[u8], cost: KdfCost, mut sealer: Option<Box<dyn Sealer>>) -> Result<Self> {
        if path.exists() {
            return Err(Error::Exists(path.display().to_string()));
        }
        let kdf = cost.with_new_salt();
        let (key, blob, k_pin) = new_key(unlock_secret, &kdf, sealer.as_mut())?;
        let contents = Contents { entries: BTreeMap::new(), v: 1 };
        let mut ks = FileKeystore {
            path: path.to_path_buf(),
            file: KeystoreFile { sealed: Vec::new(), kdf, slot: crypto::random::<SLOT_SIZE>().to_vec(), tpm: blob, v: 1 },
            key: Some(key),
            contents: Some(contents),
            sealer,
            pin_check: Some(pin_check(&k_pin)),
            k_pin: Some(k_pin),
        };
        ks.persist()?;
        Ok(ks)
    }

    /// Use this sealer instead of opening the TPM device (tests).
    pub fn with_sealer(mut self, sealer: Box<dyn Sealer>) -> Self {
        self.sealer = Some(sealer);
        self
    }

    /// Which unlock secret and binding the open keystore has, see [`mark`].
    #[cfg(windows)]
    pub fn mark(&self) -> crate::crypto::Hash {
        mark_of(&self.file)
    }

    /// Whether `secret` is the current unlock secret (one Argon2id derivation, no TPM).
    pub fn is_unlock_secret(&self, secret: &[u8]) -> Result<bool> {
        let check = self.pin_check.ok_or(Error::invalid("keystore is locked"))?;
        Ok(pin_check(&crypto::argon2id(secret, &self.file.kdf.salt, &self.file.kdf)?) == check)
    }

    pub fn is_tpm_bound(&self) -> bool {
        self.file.tpm.is_some()
    }

    fn sealer(&mut self) -> Result<&mut Box<dyn Sealer>> {
        if self.sealer.is_none() {
            self.sealer = Some(tpm::open_device()?);
        }
        Ok(self.sealer.as_mut().expect("set above"))
    }

    /// Set a new unlock secret and bind the keystore to the TPM or release it.
    pub fn rekey(&mut self, new_secret: &[u8], bind_tpm: bool) -> Result<()> {
        let _lock = lock(&self.path)?;
        let (mut file, contents) = self.reload_contents()?;
        let cost = KdfCost { m: file.kdf.m, t: file.kdf.t, p: file.kdf.p };
        let kdf = cost.with_new_salt();
        let sealer = if bind_tpm { Some(self.sealer()?) } else { None };
        let (key, blob, k_pin) = new_key(new_secret, &kdf, sealer)?;
        let plain = Zeroizing::new(encoding::to_padded(&contents, CONTENTS_PAD)?);
        file.sealed = crypto::seal(&key, AAD, &plain);
        file.kdf = kdf;
        file.tpm = blob;
        let bytes = encoding::to_canonical(&file)?;
        crate::store::write_atomic_replace(&self.path, &bytes)?;
        self.key = Some(key);
        self.pin_check = Some(pin_check(&k_pin));
        self.k_pin = Some(k_pin);
        self.file = file;
        self.contents = Some(contents);
        Ok(())
    }

    /// Open the keystore and reseal it with unchanged bytes, which also refreshes the
    /// modification time on every launch (design.md §6).
    pub fn open(path: &Path) -> Result<Self> {
        let _lock = lock(path)?;
        let bytes = std::fs::read(path)?;
        let file = parse_file(&bytes)?;
        let ks = FileKeystore { path: path.to_path_buf(), file, key: None, contents: None, sealer: None, pin_check: None, k_pin: None };
        crate::store::write_atomic_replace(&ks.path, &bytes)?;
        Ok(ks)
    }

    /// Run a modification under the keystore lock after reloading the file, so that
    /// concurrent processes do not overwrite each other's changes.
    fn modify(&mut self, f: impl FnOnce(&mut Contents)) -> Result<()> {
        let _lock = lock(&self.path)?;
        let (file, mut contents) = self.reload_contents()?;
        f(&mut contents);
        self.file = file;
        self.contents = Some(contents);
        self.persist()
    }

    /// The caller holds the lock from this read through the subsequent write.
    fn reload_contents(&self) -> Result<(KeystoreFile, Contents)> {
        let key = self.key.as_ref().ok_or(Error::invalid("keystore is locked"))?;
        let file = parse_file(&std::fs::read(&self.path)?)?;
        if file.kdf != self.file.kdf {
            return Err(Error::invalid("the unlock secret was changed by another process; restart"));
        }
        let plain = crypto::open(key, AAD, &file.sealed)?;
        Ok((file, encoding::from_padded(&plain)?))
    }

    fn persist(&mut self) -> Result<()> {
        if let (Some(key), Some(contents)) = (&self.key, &self.contents) {
            let plain = Zeroizing::new(encoding::to_padded(contents, CONTENTS_PAD)?);
            self.file.sealed = crypto::seal(key, AAD, &plain);
        }
        let bytes = encoding::to_canonical(&self.file)?;
        crate::store::write_atomic_replace(&self.path, &bytes)
    }

    fn contents(&self) -> Result<&Contents> {
        self.contents.as_ref().ok_or(Error::invalid("keystore is locked"))
    }
}

impl Keystore for FileKeystore {
    fn is_unlocked(&self) -> bool {
        self.key.is_some()
    }

    fn unlock(&mut self, secret: &[u8]) -> Result<()> {
        let k_pin = crypto::argon2id(secret, &self.file.kdf.salt, &self.file.kdf)?;
        self.unlock_with_pin_key(&k_pin)
    }

    fn unlock_with_pin_key(&mut self, k_pin: &Key) -> Result<()> {
        let k_pin = k_pin.clone();
        let check = pin_check(&k_pin);
        let key = match self.file.tpm.clone() {
            None => k_pin.clone(),
            Some(blob) => {
                let sealed = self.sealer()?.unseal(&blob, &tpm_auth(&k_pin))?;
                tpm_key(&k_pin, &sealed)
            }
        };
        let plain = crypto::open(&key, AAD, &self.file.sealed).map_err(|_| Error::WrongPassword)?;
        let contents: Contents = encoding::from_padded(&plain)?;
        self.pin_check = Some(check);
        self.k_pin = Some(k_pin);
        self.key = Some(key);
        self.contents = Some(contents);
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match self.contents()?.entries.get(name) {
            Some(v) => Ok(Some(Zeroizing::new(encoding::unb64(v)?))),
            None => Ok(None),
        }
    }

    fn put(&mut self, name: &str, value: &[u8]) -> Result<()> {
        let v = encoding::b64(value);
        self.modify(|c| {
            c.entries.insert(name.to_string(), v);
        })
    }

    fn remove(&mut self, name: &str) -> Result<()> {
        self.modify(|c| {
            c.entries.remove(name);
        })
    }

    fn names(&self) -> Result<Vec<String>> {
        Ok(self.contents()?.entries.keys().cloned().collect())
    }

    fn change_unlock_secret(&mut self, new_secret: &[u8]) -> Result<()> {
        let bound = self.is_tpm_bound();
        self.rekey(new_secret, bound)
    }

    fn pin_key(&self) -> Option<Key> {
        self.k_pin.clone()
    }

    fn read_slot(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(self.file.slot.clone()))
    }

    fn write_slot(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() != SLOT_SIZE {
            return Err(Error::invalid("slot has a fixed size"));
        }
        let _lock = lock(&self.path)?;
        // Reload first, like `modify`, so a change made by another process is not lost.
        let mut file = parse_file(&std::fs::read(&self.path)?)?;
        if file.kdf != self.file.kdf {
            return Err(Error::invalid("the unlock secret was changed by another process; restart"));
        }
        if let Some(key) = &self.key {
            let plain = crypto::open(key, AAD, &file.sealed)?;
            self.contents = Some(encoding::from_padded(&plain)?);
        }
        file.slot = bytes.to_vec();
        self.file = file;
        self.persist()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfProfile;

    #[test]
    fn create_unlock_put_get() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("keystore.json");
        let cost = KdfProfile::insecure_test().unlock;
        let mut ks = FileKeystore::create(&p, b"secret", cost, None).unwrap();
        ks.put("a", b"value").unwrap();
        let slot = ks.read_slot().unwrap();
        assert_eq!(slot.len(), SLOT_SIZE);

        let mut ks = FileKeystore::open(&p).unwrap();
        assert!(ks.get("a").is_err(), "locked");
        assert!(matches!(ks.unlock(b"wrong"), Err(Error::WrongPassword)));
        ks.unlock(b"secret").unwrap();
        assert_eq!(&ks.get("a").unwrap().unwrap()[..], b"value");
        assert_eq!(ks.read_slot().unwrap(), slot);

        ks.change_unlock_secret(b"new").unwrap();
        let mut ks = FileKeystore::open(&p).unwrap();
        assert!(ks.unlock(b"secret").is_err());
        ks.unlock(b"new").unwrap();
        assert_eq!(ks.names().unwrap(), vec!["a".to_string()]);
        ks.remove("a").unwrap();
        assert!(ks.get("a").unwrap().is_none());
    }

    #[test]
    fn write_slot_checks_size_and_keeps_other_changes() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.json");
        let cost = KdfProfile::insecure_test().unlock;
        drop(FileKeystore::create(&p, b"s", cost, None).unwrap());
        let mut a = FileKeystore::open(&p).unwrap();
        a.unlock(b"s").unwrap();
        let mut b = FileKeystore::open(&p).unwrap();
        b.unlock(b"s").unwrap();
        assert!(a.write_slot(&[1; SLOT_SIZE - 1]).is_err());
        assert!(a.write_slot(&[1; SLOT_SIZE + 1]).is_err());
        // B adds an entry; A's slot write afterwards must not drop it.
        b.put("from-b", b"x").unwrap();
        a.write_slot(&[0x42; SLOT_SIZE]).unwrap();
        let mut c = FileKeystore::open(&p).unwrap();
        assert_eq!(&c.read_slot().unwrap()[..], &[0x42; SLOT_SIZE][..]);
        c.unlock(b"s").unwrap();
        assert_eq!(c.names().unwrap(), vec!["from-b".to_string()]);
        // After another process changed the unlock secret, a stale handle refuses.
        c.change_unlock_secret(b"t").unwrap();
        assert!(a.write_slot(&[0x43; SLOT_SIZE]).is_err());
    }

    #[test]
    fn concurrent_handles_do_not_lose_entries() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.json");
        let cost = KdfProfile::insecure_test().unlock;
        drop(FileKeystore::create(&p, b"s", cost, None).unwrap());
        let mut a = FileKeystore::open(&p).unwrap();
        a.unlock(b"s").unwrap();
        let mut b = FileKeystore::open(&p).unwrap();
        b.unlock(b"s").unwrap();
        a.put("one", b"1").unwrap();
        b.put("two", b"2").unwrap();
        let _reseal = FileKeystore::open(&p).unwrap();
        let mut c = FileKeystore::open(&p).unwrap();
        c.unlock(b"s").unwrap();
        assert_eq!(c.names().unwrap(), vec!["one".to_string(), "two".to_string()]);
    }

    #[test]
    fn rekey_keeps_another_handles_entries_and_slot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keystore.json");
        let cost = KdfProfile::insecure_test().unlock;
        let mut rekeying = FileKeystore::create(&path, b"old", cost, None).unwrap();
        let mut writer = FileKeystore::open(&path).unwrap();
        writer.unlock(b"old").unwrap();
        writer.put("entry", b"from another handle").unwrap();
        writer.write_slot(&[0x42; SLOT_SIZE]).unwrap();

        rekeying.change_unlock_secret(b"new").unwrap();
        assert!(writer.put("stale", b"rejected").is_err());
        let mut reopened = FileKeystore::open(&path).unwrap();
        assert!(matches!(reopened.unlock(b"old"), Err(Error::WrongPassword)));
        reopened.unlock(b"new").unwrap();
        assert_eq!(&reopened.get("entry").unwrap().unwrap()[..], b"from another handle");
        assert_eq!(&reopened.read_slot().unwrap()[..], &[0x42; SLOT_SIZE]);
    }

    #[test]
    fn box_size_hides_entry_count() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.json");
        let mut ks = FileKeystore::create(&p, b"s", KdfProfile::insecure_test().unlock, None).unwrap();
        let empty = std::fs::metadata(&p).unwrap().len();
        ks.put("vault:0123", &[7u8; 64]).unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().len(), empty);
    }

    #[test]
    fn tpm_binding_needs_secret_and_tpm() {
        use crate::tpm::FakeTpm;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k.json");
        let cost = KdfProfile::insecure_test().unlock;
        let mut ks = FileKeystore::create(&p, b"1234", cost, Some(Box::new(FakeTpm([7; 32])))).unwrap();
        ks.put("a", b"value").unwrap();
        assert!(ks.is_tpm_bound());

        let open = |tpm: [u8; 32]| FileKeystore::open(&p).unwrap().with_sealer(Box::new(FakeTpm(tpm)));
        assert!(matches!(open([7; 32]).unlock(b"0000"), Err(Error::WrongPassword)));
        assert!(open([8; 32]).unlock(b"1234").is_err(), "another TPM cannot unseal");
        let mut ks = open([7; 32]);
        ks.unlock(b"1234").unwrap();
        assert_eq!(&ks.get("a").unwrap().unwrap()[..], b"value");

        // Same secret, released from the TPM: plain Argon2id again.
        ks.rekey(b"1234", false).unwrap();
        let mut plain = FileKeystore::open(&p).unwrap();
        assert!(!plain.is_tpm_bound());
        plain.unlock(b"1234").unwrap();
        // Bound again; changing the secret keeps the binding.
        plain = plain.with_sealer(Box::new(FakeTpm([7; 32])));
        plain.rekey(b"1234", true).unwrap();
        plain.change_unlock_secret(b"5678").unwrap();
        let mut ks = open([7; 32]);
        assert!(ks.is_tpm_bound());
        ks.unlock(b"5678").unwrap();
        assert_eq!(ks.names().unwrap(), vec!["a".to_string()]);
    }

}
