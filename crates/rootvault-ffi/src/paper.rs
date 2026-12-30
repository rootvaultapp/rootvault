//! Paper backups (design.md §16): making one, and getting into a vault with one. The steps
//! of restoring are `rootvault_core::flows::PaperRestore`, as in the other apps.

use std::sync::Arc;

use rootvault_core::flows::{PaperRestore, PaperStep};
use rootvault_core::paper::{KeyPlace, PageSize, PaperBackup, PaperInput, PaperOptions, Split, StoreNote};
use rootvault_core::store::StoreSpec;
use rootvault_core::{App, Session};
use zeroize::Zeroizing;

use crate::{Core, Engine, Joined, NextcloudLogin, R, RvError, invalid};

/// Where the handwritten key goes.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaperKey {
    Sheet,
    Separate,
    None,
}

/// `need` of `of` sheets restore the vault.
#[derive(uniffi::Record, Clone, Copy, Debug)]
pub struct PaperSplit {
    pub need: u8,
    pub of: u8,
}

/// The form for a new paper backup.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PaperForm {
    pub name: String,
    pub key: PaperKey,
    /// Encrypt it with the current master password as well.
    pub protect: bool,
    pub split: Option<PaperSplit>,
}

impl From<PaperForm> for PaperOptions {
    fn from(f: PaperForm) -> Self {
        PaperOptions {
            name: f.name.trim().to_string(),
            key: match f.key {
                PaperKey::Sheet => KeyPlace::Sheet,
                PaperKey::Separate => KeyPlace::Separate,
                PaperKey::None => KeyPlace::None,
            },
            protect: f.protect,
            split: f.split.map(|s| Split { need: s.need, of: s.of }),
        }
    }
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct PaperDefaults {
    pub name: String,
    /// What the sheet cannot hold about the vault store.
    pub note: Option<String>,
}

/// What someone who finds the sheet can do with it, or (`ok` false) what is wrong with
/// the form.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PaperRisk {
    pub ok: bool,
    pub text: String,
}

#[uniffi::export]
pub fn paper_risk(form: PaperForm) -> PaperRisk {
    let o = PaperOptions::from(form);
    match o.check() {
        Ok(()) => PaperRisk { ok: true, text: o.risk() },
        Err(e) => PaperRisk { ok: false, text: RvError::from(e).to_string() },
    }
}

/// A new paper backup, waiting to be printed; the sheet itself stays in Rust until
/// [`Engine::paper_pdf`].
#[derive(uniffi::Record, Clone, Debug)]
pub struct PaperMade {
    pub key: Option<String>,
    pub pages: u32,
    pub steps: Vec<String>,
    pub file_name: String,
    /// To show after unlocking when the app locked before the user was done.
    pub reminder: Option<String>,
}

/// What restoring asks for next.
#[derive(uniffi::Enum, Clone, Debug)]
pub enum PaperNext {
    /// Read a sheet; `status` says how far it is, empty at the start.
    Sheets { status: String },
    /// Enter the handwritten key and/or the master password from the day of printing.
    Unlock { key: bool, password: bool },
    /// Say where the vault is. `hint`: the address on the sheet, `error`: why it did not work.
    Store { hint: String, error: Option<String> },
    /// The vault was found: join it or copy its entries.
    Found { name: String, items: u32, last_change: String, problem: Option<String> },
}

impl From<PaperStep> for PaperNext {
    fn from(s: PaperStep) -> Self {
        match s {
            PaperStep::Sheets { status } => PaperNext::Sheets { status },
            PaperStep::Unlock { key, password } => PaperNext::Unlock { key, password },
            PaperStep::Store { hint, error } => PaperNext::Store { hint, error },
            PaperStep::Found { name, items, last_change, problem } => PaperNext::Found { name, items: items as u32, last_change, problem },
        }
    }
}

/// How far a typed code is.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PaperTyping {
    pub complete: bool,
    pub ok: bool,
    pub text: String,
}

#[uniffi::export]
pub fn paper_typing(text: String) -> PaperTyping {
    let text = Zeroizing::new(text);
    match PaperInput::check_typing(&text) {
        Ok((complete, help)) => PaperTyping { complete, ok: true, text: help },
        Err(e) => PaperTyping { complete: false, ok: false, text: RvError::from(e).to_string() },
    }
}

/// Whether a scanned QR code belongs to a paper backup.
#[uniffi::export]
pub fn is_paper_code(text: String) -> bool {
    PaperInput::is_paper_qr(&text)
}

/// A backup on the screen, and the password to take it out of the vault again.
pub(crate) struct Making {
    backup: PaperBackup,
    master: Zeroizing<String>,
}

impl Core {
    pub(crate) fn paper_step(&mut self, step: impl FnOnce(&mut PaperRestore, &App) -> rootvault_core::Result<PaperStep>) -> R<PaperNext> {
        let app = self.app.as_ref().ok_or_else(|| invalid("locked"))?;
        Ok(step(&mut self.paper, app)?.into())
    }

    fn paper_finish(&mut self, job: impl FnOnce(&mut PaperRestore, &mut App, &[u8]) -> rootvault_core::Result<(Session, String)>) -> R<Joined> {
        let app = self.app.as_mut().ok_or_else(|| invalid("locked"))?;
        let unlock = self.unlock.clone().unwrap_or_default();
        let (session, message) = job(&mut self.paper, app, unlock.as_bytes())?;
        self.paper = PaperRestore::default();
        self.set_session(Some(session));
        self.sync_error = None;
        Ok(Joined { view: self.view()?, message })
    }

    fn making(&self) -> R<&Making> {
        self.making.as_ref().ok_or_else(|| invalid("The paper backup is gone. Remove it under Devices and make a new one."))
    }

    pub(crate) fn paper_copy(&mut self, store: &StoreSpec, name: &str, device: &str, master: &str) -> R<Joined> {
        self.paper_finish(|p, app, unlock| p.copy(app, store, name.trim(), device.trim(), master.as_bytes(), unlock))
    }
}

#[uniffi::export]
impl Engine {
    pub fn paper_defaults(&self) -> R<PaperDefaults> {
        self.call(|c| {
            let s = c.session()?;
            Ok(PaperDefaults { name: s.next_paper_name(), note: StoreNote::of(&s.store_spec()).warning().map(Into::into) })
        })?
    }

    /// Add a paper backup to the vault (writes a block; reaches the store).
    pub fn create_paper(&self, form: PaperForm, master: String) -> R<PaperMade> {
        self.call(move |c| {
            let master = Zeroizing::new(master);
            let backup = c.session()?.create_paper(&form.into(), master.as_bytes())?;
            let made = PaperMade {
                key: backup.key().map(Into::into),
                pages: backup.pages() as u32,
                steps: backup.next_steps(),
                file_name: backup.file_name(),
                reminder: backup.reminder().map(|r| r.to_string()),
            };
            c.making = Some(Making { backup, master });
            Ok(made)
        })?
    }

    /// The backup on the screen as a PDF for the print dialog.
    pub fn paper_pdf(&self, letter: bool) -> R<Vec<u8>> {
        self.call(move |c| Ok(c.making()?.backup.pdf(if letter { PageSize::Letter } else { PageSize::A4 })?))?
    }

    /// Whether the user copied the key correctly.
    pub fn check_paper_key(&self, key: String) -> R<()> {
        self.call(move |c| Ok(c.making()?.backup.check_key(&key)?))?
    }

    /// Take the backup on the screen out of the vault again.
    pub fn discard_paper(&self) -> R<()> {
        self.call(|c| {
            let m = c.making()?;
            let (id, master) = (m.backup.device, m.master.clone());
            c.session()?.revoke(&id, master.as_bytes())?;
            c.making = None;
            Ok(())
        })?
    }

    /// The user is done with the backup on the screen.
    pub fn forget_paper(&self) {
        let _ = self.call(|c| c.making = None);
    }

    // ---- restoring

    /// Start restoring, dropping an earlier attempt.
    pub fn paper_start(&self) -> R<PaperNext> {
        self.call(|c| {
            c.paper = PaperRestore::default();
            c.paper_step(|p, app| p.next(app))
        })?
    }

    /// The text of a sheet's QR code.
    pub fn paper_scan(&self, text: String) -> R<PaperNext> {
        self.call(move |c| c.paper_step(|p, app| p.input.add_scan(&text).and_then(|()| p.next(app))))?
    }

    /// A PDF as Rootvault wrote it.
    pub fn paper_read_pdf(&self, bytes: Vec<u8>) -> R<PaperNext> {
        self.call(move |c| c.paper_step(|p, app| p.input.add_pdf(&bytes).and_then(|()| p.next(app))))?
    }

    /// The typed code of a sheet.
    pub fn paper_typed(&self, text: String) -> R<PaperNext> {
        self.call(move |c| {
            let text = Zeroizing::new(text);
            c.paper_step(|p, app| p.input.add(&text).and_then(|()| p.next(app)))
        })?
    }

    /// Open the sheet, and the vault if the sheet says where it is.
    pub fn paper_unlock(&self, key: String, password: String) -> R<PaperNext> {
        self.call(move |c| {
            let (key, password) = (Zeroizing::new(key), Zeroizing::new(password));
            c.paper_step(|p, app| p.unlock(app, &key, password.as_bytes()))
        })?
    }

    pub fn paper_reach(&self, location: String, user: String, secret: String) -> R<PaperNext> {
        let store = self.store_from_form(&location, &user, &secret)?;
        self.call(move |c| c.paper_step(|p, app| p.reach(app, &store)))?
    }

    pub fn paper_reach_nextcloud(&self, login: Arc<NextcloudLogin>, folder: String) -> R<PaperNext> {
        let store = login.spec(&folder)?;
        self.call(move |c| c.paper_step(|p, app| p.reach(app, &store)))?
    }

    /// Add this phone to the vault with its current master password.
    pub fn paper_join(&self, device: String, master: String) -> R<Joined> {
        self.call(move |c| c.paper_finish(|p, app, unlock| p.join(app, device.trim(), master.as_bytes(), unlock)))?
    }

    /// Copy the entries into a new vault with a new master password.
    #[allow(clippy::too_many_arguments)]
    pub fn paper_copy(&self, location: String, user: String, secret: String, name: String, device: String, master: String) -> R<Joined> {
        let store = self.store_from_form(&location, &user, &secret)?;
        self.call(move |c| c.paper_copy(&store, &name, &device, &master))?
    }

    pub fn paper_copy_nextcloud(&self, login: Arc<NextcloudLogin>, folder: String, name: String, device: String, master: String) -> R<Joined> {
        let store = login.spec(&folder)?;
        self.call(move |c| c.paper_copy(&store, &name, &device, &master))?
    }
}
