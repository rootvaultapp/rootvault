//! What protects and opens the keystore of the Windows app besides the unlock secret: the TPM
//! and Windows Hello (design.md §7 and §9). Like `desktop.rs`, this is compiled for Windows alone.

use std::sync::Arc;

use rootvault_core::flows::{self, UnlockChoice};
use rootvault_core::vault::TpmOffer;
use rootvault_core::{App, Home, hello, tpm};
use zeroize::Zeroizing;

use crate::{Engine, R, invalid};

// ---------------------------------------------------------------- TPM

/// Whether the keystore of this computer can be bound to its TPM.
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum TpmAccess {
    Ready,
    Absent,
    /// There is one, but it does not work.
    Failed { msg: String },
}

/// Asks Windows, not the TPM; still not for the window's thread.
#[uniffi::export]
pub fn tpm_access() -> TpmAccess {
    match tpm::probe() {
        tpm::Access::Ready => TpmAccess::Ready,
        tpm::Access::Error(msg) => TpmAccess::Failed { msg },
        _ => TpmAccess::Absent,
    }
}

#[uniffi::export]
impl Engine {
    /// [`Engine::setup`] with the choice of binding the keystore to the TPM. `asked`: the user
    /// saw the choice, so the app does not offer it again.
    pub fn setup_protected(&self, use_master: bool, secret: String, tpm: bool, asked: bool) -> R<()> {
        self.call(move |c| {
            let secret = Zeroizing::new(secret);
            let choice = if use_master { UnlockChoice::MasterPassword } else { UnlockChoice::Separate };
            let app = flows::setup(&c.home, c.profile, choice, secret.as_bytes(), tpm)?;
            if asked {
                // Else the app asks once more, which is no reason to fail.
                let _ = c.home.update_settings(|s| s.tpm_bind_asked = true);
            }
            c.app = Some(app);
            c.unlock = Some(secret);
            c.fresh = true;
            Ok(())
        })?
    }

    pub fn is_tpm_bound(&self) -> R<bool> {
        self.call(|c| Ok(c.app()?.is_tpm_bound()))?
    }

    /// Whether to ask the user once to bind the keystore. Not after a quick unlock: binding
    /// needs the unlock secret.
    pub fn tpm_offer(&self) -> R<bool> {
        self.call(|c| Ok(c.unlock.is_some() && matches!(c.app()?.tpm_offer()?, Some(TpmOffer::Bind))))?
    }

    /// The answer to it: never asked again, and with `yes` the keystore is bound now.
    pub fn answer_tpm_offer(&self, yes: bool) -> R<()> {
        self.call(move |c| {
            let secret = c.unlock.clone().ok_or_else(|| invalid("unlock Rootvault with its secret first"))?;
            c.app()?.answer_tpm_offer(&TpmOffer::Bind, yes, secret.as_bytes())?;
            Ok(())
        })?
    }

    /// Bind the keystore to the TPM or release it. `current` is the unlock secret.
    pub fn set_tpm(&self, bind: bool, current: String) -> R<()> {
        self.call(move |c| {
            let current = Zeroizing::new(current);
            let app = c.app()?;
            app.verify_unlock_secret(current.as_bytes())?;
            app.set_tpm(current.as_bytes(), bind)?;
            // Decided by hand, so do not offer it any more.
            let _ = app.home().update_settings(|s| s.tpm_bind_asked = true);
            c.unlock = Some(current);
            Ok(())
        })?
    }
}

// ---------------------------------------------------------------- Windows Hello

/// What opens the keystore in place of the unlock secret. It stays in the library, which
/// overwrites it when the app lets go of it.
#[derive(uniffi::Object)]
pub struct QuickKey(hello::QuickKey);

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloState {
    Off,
    /// Windows Hello can unlock.
    Ready,
    /// It was on, but the unlock secret changed or Windows has no key any more.
    Stale,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum HelloError {
    /// The user closed the question.
    #[error("cancelled")]
    Cancelled,
    /// Windows has no such key any more, or it does not fit.
    #[error("the key of Windows Hello is gone")]
    Gone,
    #[error("{msg}")]
    Failed { msg: String },
}

impl From<hello::Problem> for HelloError {
    fn from(p: hello::Problem) -> Self {
        match p {
            hello::Problem::Cancelled => HelloError::Cancelled,
            hello::Problem::Gone => HelloError::Gone,
            hello::Problem::Failed(msg) => HelloError::Failed { msg },
        }
    }
}

/// Looks at the file and asks Windows for the key, but not the user.
#[uniffi::export]
pub fn hello_state(home: String) -> HelloState {
    match hello::state(&Home::new(home)) {
        hello::State::Off => HelloState::Off,
        hello::State::Ready => HelloState::Ready,
        hello::State::Stale => HelloState::Stale,
    }
}

/// Let Windows Hello unlock this home from now on. Windows asks the user in front of the window
/// with this handle, and the call waits for the answer.
#[uniffi::export]
pub fn hello_store(home: String, window: i64, key: Arc<QuickKey>) -> Result<(), HelloError> {
    Ok(hello::store(&Home::new(home), window as isize, &key.0)?)
}

/// The key to unlock with, once the user confirmed it. Waits for that like [`hello_store`].
#[uniffi::export]
pub fn hello_open(home: String, window: i64) -> Result<Arc<QuickKey>, HelloError> {
    Ok(Arc::new(QuickKey(hello::open(&Home::new(home), window as isize)?)))
}

/// Windows Hello does not unlock this home any more: removes the file and the key.
#[uniffi::export]
pub fn hello_forget(home: String) {
    hello::forget(&Home::new(home));
}

#[uniffi::export]
impl Engine {
    /// The key for [`hello_store`], while unlocked.
    pub fn quick_key(&self) -> R<Option<Arc<QuickKey>>> {
        self.call(|c| c.app.as_ref().and_then(App::quick_key).map(|k| Arc::new(QuickKey(k))))
    }

    /// Unlock with it. Fails with `WrongPassword` when the unlock secret changed since. The
    /// engine does not know the unlock secret then, so what needs it has to ask.
    pub fn unlock_with(&self, key: Arc<QuickKey>) -> R<()> {
        self.call(move |c| {
            c.app = Some(App::open_with_quick_key(&c.home, &key.0, c.profile)?);
            c.unlock = None;
            Ok(())
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Opened, RvError, SecurityChange};

    /// What needs the unlock secret asks for it after an unlock without it.
    #[test]
    fn nothing_relies_on_the_unlock_secret_after_a_quick_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let store = |name: &str| {
            let path = dir.path().join(name);
            std::fs::create_dir_all(&path).unwrap();
            path.display().to_string()
        };
        let e = Engine::new(dir.path().join("home").display().to_string(), true);
        // The vault that shall unlock this computer comes later.
        e.setup_protected(true, "pw".into(), false, true).unwrap();
        assert!(e.quick_key().unwrap().is_some() && !e.is_tpm_bound().unwrap() && !e.tpm_offer().unwrap());
        let key = e.quick_key().unwrap().unwrap();
        e.lock();
        assert!(e.quick_key().unwrap().is_none());
        e.unlock_with(key.clone()).unwrap();
        assert!(e.answer_tpm_offer(true).is_err());

        // Joined meanwhile: the link waits for the next unlock with the secret.
        let other = Engine::new(dir.path().join("other").display().to_string(), true);
        other.setup(true, "pw".into()).unwrap();
        let place = store("store");
        other.create_vault(place.clone(), String::new(), String::new(), "V".into(), "Phone".into(), "pw".into()).unwrap();
        assert!(matches!(e.join_vault(place, String::new(), String::new(), "PC".into()).unwrap(), Opened::Joining { .. }));
        let request = other.pending_requests().unwrap().remove(0);
        other.approve_request(request.id, "pw".into()).unwrap();
        e.sync().unwrap();
        assert!(e.unlock_linked_to_master().unwrap() && !e.unlock_info().unwrap().linked, "still waiting");
        let id = e.start_vault().unwrap().unwrap();
        e.lock();
        e.unlock("pw".into()).unwrap();
        assert!(matches!(e.open_vault(id.clone()).unwrap(), Opened::Vault { .. }));
        assert!(e.unlock_info().unwrap().linked);
        e.lock();
        assert!(matches!(e.unlock_with(key), Err(RvError::WrongPassword)), "the keystore has a new key");

        // The secrets are asked for and checked, not taken from the unlock.
        e.unlock("pw".into()).unwrap();
        let key = e.quick_key().unwrap().unwrap();
        e.lock();
        e.unlock_with(key).unwrap();
        e.open_vault(id).unwrap();
        assert!(matches!(e.set_tpm(false, "no".into()), Err(RvError::WrongPassword)));
        e.set_tpm(false, "pw".into()).unwrap();
        assert!(e.change_security(SecurityChange::NewUnlock, "no".into(), "a".into(), "a".into()).is_err());
        e.change_security(SecurityChange::NewUnlock, "pw".into(), "pin".into(), "pin".into()).unwrap();
        e.lock();
        e.unlock("pin".into()).unwrap();
    }
}
