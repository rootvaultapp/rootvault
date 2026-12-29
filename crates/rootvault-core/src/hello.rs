//! Unlocking the Windows app with Windows Hello (design.md §9, format.md §8).
//!
//! `windows-hello.json` in the Rootvault home holds the Argon2id output of the unlock secret,
//! never the secret itself, encrypted for a key that Windows uses only after the user confirmed
//! it with the PIN, the face or the finger. Every home has a key of its own.
//!
//! The provider and its properties `NgcCacheType` and `PinCacheIsGestureRequired`, and the shape
//! of the key names, are not documented for programs like this one.

use std::path::PathBuf;
use std::ptr::null;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{ERROR_CANCELLED, NTE_BAD_DATA, NTE_BAD_KEYSET, NTE_INVALID_PARAMETER, NTE_NO_KEY, NTE_NOT_FOUND, NTE_USER_CANCELLED};
use windows_sys::Win32::Security::Cryptography::{
    MS_NGC_KEY_STORAGE_PROVIDER, NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_PKCS1_FLAG,
    NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY, NCRYPT_SILENT_FLAG, NCRYPT_USE_CONTEXT_PROPERTY, NCRYPT_WINDOW_HANDLE_PROPERTY,
};
use windows_sys::core::w;
use zeroize::Zeroizing;

use crate::Home;
use crate::crypto::{Hash, Key as Secret};
use crate::encoding::{self, b64_bytes};
use crate::keystore;
use crate::ncrypt::{Code, Key, Padding, Provider, wide};

const BITS: u32 = 2048;
/// The provider refuses OAEP.
const PADDING: Padding = Padding { flag: NCRYPT_PAD_PKCS1_FLAG, info: null() };

/// What opens the keystore in place of the unlock secret.
pub struct QuickKey {
    pub(crate) k_pin: Secret,
    /// Which unlock secret it belongs to, see [`keystore::mark`].
    pub(crate) keystore: Hash,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(with = "b64_bytes")]
    key: Vec<u8>,
    keystore: String,
    v: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Off,
    /// Windows Hello can unlock.
    Ready,
    /// It was on, but the unlock secret changed or Windows has no key any more.
    Stale,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// The user closed the question.
    Cancelled,
    /// Windows has no such key any more, or it does not fit the file.
    Gone,
    Failed(String),
}

impl From<Code> for Problem {
    fn from(code: Code) -> Self {
        const CANCELLED: i32 = (0x8007_0000 | ERROR_CANCELLED) as i32;
        match code.0 {
            NTE_USER_CANCELLED | CANCELLED => Problem::Cancelled,
            NTE_NO_KEY | NTE_NOT_FOUND | NTE_BAD_KEYSET => Problem::Gone,
            _ => Problem::Failed(format!("Windows Hello did not work ({code}).")),
        }
    }
}

fn path(home: &Home) -> PathBuf {
    home.settings_path().with_file_name("windows-hello.json")
}

/// The same for every way to write the path that Windows treats as equal.
fn key_name(home: &Home) -> Result<String, Problem> {
    let failed = |e: std::io::Error| Problem::Failed(format!("Windows Hello cannot be used: {e}"));
    let full = std::path::absolute(&home.dir).map_err(failed)?.to_string_lossy().to_uppercase();
    let id = Hash::of(full.trim_end_matches('\\').as_bytes()).to_hex();
    let user = crate::ipc::own_user_id().map_err(failed)?;
    Ok(format!("{user}//Rootvault-{}//unlock", &id[..16]))
}

fn provider() -> Result<Arc<Provider>, Code> {
    Provider::open(MS_NGC_KEY_STORAGE_PROVIDER)
}

fn read(home: &Home) -> Option<File> {
    let file: File = encoding::from_canonical(&std::fs::read(path(home)).ok()?).ok()?;
    (file.v == 1 && file.key.len() == BITS as usize / 8).then_some(file)
}

fn bytes(text: &str) -> Vec<u8> {
    wide(text).into_iter().flat_map(u16::to_le_bytes).collect()
}

/// Whether Windows Hello can unlock this home. Asks the user nothing.
pub fn state(home: &Home) -> State {
    if !path(home).exists() {
        return State::Off;
    }
    let fits = read(home).is_some_and(|f| keystore::mark(&home.keystore_path()).is_ok_and(|m| m.to_hex() == f.keystore));
    if !fits {
        return State::Stale;
    }
    let found = key_name(home).and_then(|name| Ok(Key::open(&provider()?, &name, NCRYPT_SILENT_FLAG)?));
    // Another problem shows itself, with its message, when the user wants to unlock.
    if matches!(found, Err(Problem::Gone)) { State::Stale } else { State::Ready }
}

/// Let Windows Hello unlock this home from now on. Windows asks the user in front of `window`,
/// and the call waits for the answer.
pub fn store(home: &Home, window: isize, quick: &QuickKey) -> Result<(), Problem> {
    forget(home);
    let name = key_name(home)?;
    let provider = provider()?;
    provider.set(NCRYPT_WINDOW_HANDLE_PROPERTY, &window.to_le_bytes())?;
    let key = Key::create(&provider, Some(&name))?;
    key.set(NCRYPT_LENGTH_PROPERTY, &BITS.to_le_bytes())?;
    key.set(NCRYPT_KEY_USAGE_PROPERTY, &NCRYPT_ALLOW_DECRYPT_FLAG.to_le_bytes())?;
    key.set(w!("NgcCacheType"), &1u32.to_le_bytes())?;
    key.set(NCRYPT_WINDOW_HANDLE_PROPERTY, &window.to_le_bytes())?;
    key.set(NCRYPT_USE_CONTEXT_PROPERTY, &bytes("Let Windows Hello unlock Rootvault"))?;
    key.finalize(0)?;
    let written = key.encrypt(&*quick.k_pin, PADDING, 0).map_err(Problem::from).and_then(|sealed| {
        let file = File { key: sealed, keystore: quick.keystore.to_hex(), v: 1 };
        encoding::to_canonical(&file)
            .and_then(|b| crate::store::write_atomic_replace(&path(home), &b))
            .map_err(|e| Problem::Failed(format!("Windows Hello was not turned on: {e}")))
    });
    if written.is_err() {
        let _ = key.delete();
    }
    written
}

/// The key to unlock with, after the user confirmed it in front of `window`. The call waits for
/// the answer.
pub fn open(home: &Home, window: isize) -> Result<QuickKey, Problem> {
    let file = read(home).ok_or(Problem::Gone)?;
    let keystore = Hash::from_hex(&file.keystore).map_err(|_| Problem::Gone)?;
    let key = Key::open(&provider()?, &key_name(home)?, 0)?;
    key.set(NCRYPT_WINDOW_HANDLE_PROPERTY, &window.to_le_bytes())?;
    key.set(NCRYPT_USE_CONTEXT_PROPERTY, &bytes("Unlock Rootvault"))?;
    // Else Windows may answer for the user for a while after a success.
    key.set(NCRYPT_PIN_CACHE_IS_GESTURE_REQUIRED_PROPERTY, &1u32.to_le_bytes())?;
    let plain = key.decrypt(&file.key, PADDING, 0).map_err(|code| match code.0 {
        // The file was made for another key.
        NTE_BAD_DATA | NTE_INVALID_PARAMETER => Problem::Gone,
        _ => code.into(),
    })?;
    let k_pin: [u8; 32] = plain.as_slice().try_into().map_err(|_| Problem::Gone)?;
    Ok(QuickKey { k_pin: Zeroizing::new(k_pin), keystore })
}

/// Remove the file and the key of this home, whether they are there or not. Asks nothing.
pub fn forget(home: &Home) {
    let _ = std::fs::remove_file(path(home));
    let _ = key_name(home).and_then(|name| Ok(Key::open(&provider()?, &name, NCRYPT_SILENT_FLAG)?.delete()?));
}

/// The keystore has a new key: what Windows Hello could open is of no use any more.
pub(crate) fn keystore_changed(home: &Home) {
    if path(home).exists() {
        forget(home);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfProfile;
    use crate::{App, flows};

    // None of these has a key at Windows, so Windows never asks.
    fn pretend(app: &App) {
        let file = File { key: vec![7; 256], keystore: app.quick_key().unwrap().keystore.to_hex(), v: 1 };
        std::fs::write(path(app.home()), encoding::to_canonical(&file).unwrap()).unwrap();
    }

    #[test]
    fn every_new_key_of_the_keystore_removes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let p = KdfProfile::insecure_test();
        let mut app = App::setup(&home, b"one", p).unwrap();
        assert_eq!(state(&home), State::Off);
        let there = || path(&home).exists();
        pretend(&app);
        app.change_unlock_secret(b"two").unwrap();
        assert!(!there(), "a new unlock secret");
        pretend(&app);
        app.set_tpm(b"two", false).unwrap();
        assert!(!there(), "the TPM binding");
        let s = app.create_vault(&dir.path().join("store"), "V", "PC", b"pw").unwrap();
        pretend(&app);
        app.link_unlock(&s, b"pw", true).unwrap();
        assert!(!there(), "the master password as unlock secret");
        pretend(&app);
        app.enter_travel(s.local_id(), b"pw", b"trip").unwrap();
        assert!(!there(), "Travel Mode");
        pretend(&app);
        assert!(flows::undo_setup(app).is_ok() && !there(), "setting up taken back");
    }

    #[test]
    fn a_file_for_another_secret_or_without_a_key_is_stale() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let p = KdfProfile::insecure_test();
        let app = App::setup(&home, b"one", p).unwrap();
        let old = app.quick_key().unwrap();
        assert!(App::open_with_quick_key(&home, &old, p).is_ok());
        std::fs::write(path(&home), b"{}").unwrap();
        assert_eq!(state(&home), State::Stale);
        assert!(matches!(open(&home, 0), Err(Problem::Gone)), "without asking");
        let file = File { key: vec![7; 256], keystore: Hash::of(b"other").to_hex(), v: 1 };
        std::fs::write(path(&home), encoding::to_canonical(&file).unwrap()).unwrap();
        assert_eq!(state(&home), State::Stale);
        // Another program that knows nothing of the file changed the secret.
        keystore::FileKeystore::open(&home.keystore_path()).map(|mut k| {
            keystore::Keystore::unlock(&mut k, b"one").unwrap();
            keystore::Keystore::change_unlock_secret(&mut k, b"two").unwrap();
        }).unwrap();
        assert_ne!(keystore::mark(&home.keystore_path()).unwrap(), old.keystore);
        assert!(matches!(App::open_with_quick_key(&home, &old, p), Err(crate::Error::WrongPassword)));
    }

    #[test]
    fn homes_have_their_own_keys() {
        let name = |p: &str| key_name(&Home::new(p)).unwrap();
        assert_eq!(name(r"C:\Users\x\rootvault"), name(r"c:\users\X\Rootvault\"));
        assert_ne!(name(r"C:\Users\x\rootvault"), name(r"C:\Users\x\rootvault2"));
        assert!(name(r"C:\a").starts_with("S-1-"));
    }

    #[test]
    fn codes() {
        assert_eq!(Problem::from(Code(NTE_USER_CANCELLED)), Problem::Cancelled);
        assert_eq!(Problem::from(Code(0x8007_04C7_u32 as i32)), Problem::Cancelled);
        assert_eq!(Problem::from(Code(NTE_NO_KEY)), Problem::Gone);
        assert!(matches!(Problem::from(Code(0x8009_0029_u32 as i32)), Problem::Failed(m) if m.contains("0x80090029")));
    }
}
