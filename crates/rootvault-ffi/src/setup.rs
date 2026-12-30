//! Setting up and moving vaults from the Windows app. Like `desktop.rs`, this is compiled for
//! Windows alone.

use std::path::Path;
use std::sync::Arc;

use rootvault_core::flows::{self, FoundStore};
use rootvault_core::store::{self, StoreSpec};
use rootvault_core::vault::{Status, UnlockLink};
use rootvault_core::{Error, export};
use zeroize::Zeroizing;

use crate::paper::PaperNext;
use crate::{Core, Engine, ExportKind, Joined, NextcloudLogin, Opened, PairingCode, QrJoin, R, code, holds_a_vault, holds_no_vault, invalid};

/// Where a vault is stored, as a form gives it.
#[derive(uniffi::Enum, Clone)]
pub enum StorePlace {
    /// A folder or an address. `user` and `secret` are empty when the place needs none.
    Address { location: String, user: String, secret: String },
    /// A folder in the account of a finished browser login.
    Nextcloud { login: Arc<NextcloudLogin>, folder: String },
    /// The same with an app password the user made on the server.
    NextcloudPassword { server: String, user: String, secret: String, folder: String },
    /// Without a `secret` the `ssh` program of this computer connects, with the user's keys.
    Sftp { server: String, port: String, user: String, secret: String, folder: String },
}

/// What [`Engine::export_to`] wrote.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ExportReport {
    pub items: u32,
    /// Values a CSV file could not hold.
    pub dropped_fields: u32,
    /// CSV cells a spreadsheet may run as formulas.
    pub formula_cells: u32,
}

/// The largest file an import reads: a wrong pick must not fill the memory.
const MAX_IMPORT: u64 = 1 << 30;

fn read(path: &str) -> R<Zeroizing<Vec<u8>>> {
    let problem = |e: std::io::Error| invalid(&format!("The file cannot be read: {e}"));
    if std::fs::metadata(path).map_err(problem)?.len() > MAX_IMPORT {
        return Err(invalid("The file is too large for an export of a password manager."));
    }
    Ok(Zeroizing::new(std::fs::read(path).map_err(problem)?))
}

impl Engine {
    fn spec_of(&self, place: &StorePlace) -> R<StoreSpec> {
        match place {
            StorePlace::Address { location, user, secret } => self.store_from_form(location, user, secret),
            StorePlace::Nextcloud { login, folder } => login.spec(folder),
            StorePlace::NextcloudPassword { server, user, secret, folder } => Ok(store::nextcloud_store(server, user, secret, folder)?),
            StorePlace::Sftp { server, port, user, secret, folder } => self.store_from_form(&store::sftp_address(server, port, user, folder)?, "", secret),
        }
    }
}

/// The address of the SSH server of a place, for [`Engine::sftp_host_key`] and
/// [`Engine::trust_host_key`]; `None` when no key has to be compared: it is no SFTP server, or
/// the `ssh` program connects, which has its own list of known servers.
#[uniffi::export]
pub fn ssh_server(place: StorePlace) -> R<Option<String>> {
    Ok(match place {
        StorePlace::Sftp { server, port, user, secret, folder } if !secret.is_empty() => {
            if user.trim().is_empty() {
                return Err(invalid("enter the user name for this store"));
            }
            Some(store::sftp_address(&server, &port, &user, &folder)?)
        }
        _ => None,
    })
}

impl Core {
    /// Take the keystore back that this run made, when no vault came into it.
    fn undo_setup(&mut self) -> R<bool> {
        if !self.fresh || self.app.is_none() {
            return Ok(false);
        }
        if !self.app()?.vaults()?.is_empty() {
            return Err(invalid("There is a vault on this computer already."));
        }
        self.set_session(None);
        let Some(app) = self.app.take() else { return Ok(false) };
        if let Err((app, e)) = flows::undo_setup(app) {
            self.app = Some(app);
            return Err(e.into());
        }
        self.lock();
        Ok(true)
    }
}

#[uniffi::export]
impl Engine {
    /// Look at a place before anything is set up on this computer: whether it can be reached and
    /// fits. Changes nothing, needs no unlocked app and runs on the caller's thread, so the app
    /// can stop waiting for it. Once Rootvault is set up, creating and joining look themselves,
    /// because they also know the vaults of this computer.
    pub fn check_place(&self, place: StorePlace, joining: bool) -> R<()> {
        let found = flows::inspect_store(None, &self.spec_of(&place)?)?;
        match found {
            _ if self.is_set_up() => Ok(()),
            FoundStore::Empty if joining => Err(holds_no_vault()),
            FoundStore::Joinable if !joining => Err(holds_a_vault()),
            _ => Ok(()),
        }
    }

    /// Create a vault in an empty place.
    pub fn create_vault_at(&self, place: StorePlace, name: String, device: String, master: String) -> R<Opened> {
        let store = self.spec_of(&place)?;
        let master = Zeroizing::new(master);
        self.call(move |c| c.create(&store, &name, &device, &master))?
    }

    /// Ask to join the vault in a place.
    pub fn join_vault_at(&self, place: StorePlace, device: String) -> R<Opened> {
        let store = self.spec_of(&place)?;
        self.call(move |c| c.join(&store, &device))?
    }

    /// [`Engine::open_signin_file`] for any place.
    pub fn open_signin_at(&self, bytes: Vec<u8>, place: StorePlace) -> R<PairingCode> {
        let store = self.spec_of(&place)?;
        self.call(move |c| {
            c.pending_signin = None;
            let s = c.session.as_ref().ok_or_else(|| invalid("no join is open"))?;
            let p = s.open_signin(&bytes, Some(&store))?;
            let k = code(p.code.clone());
            c.pending_signin = Some(p);
            Ok(k)
        })?
    }

    /// [`Engine::finish_qr`] for any place.
    pub fn finish_qr_at(&self, payload: Vec<u8>, place: Option<StorePlace>) -> R<QrJoin> {
        let store = place.map(|p| self.spec_of(&p)).transpose()?;
        self.call(move |c| c.finish_qr(&payload, store))?
    }

    /// [`Engine::paper_reach`] for any place.
    pub fn paper_reach_at(&self, place: StorePlace) -> R<PaperNext> {
        let store = self.spec_of(&place)?;
        self.call(move |c| c.paper_step(|p, app| p.reach(app, &store)))?
    }

    /// [`Engine::paper_copy`] into any empty place.
    pub fn paper_copy_at(&self, place: StorePlace, name: String, device: String, master: String) -> R<Joined> {
        let store = self.spec_of(&place)?;
        let master = Zeroizing::new(master);
        self.call(move |c| c.paper_copy(&store, &name, &device, &master))?
    }

    /// [`Engine::return_from_travel`] from any place.
    pub fn return_from_travel_at(&self, place: StorePlace, master: String) -> R<Opened> {
        let store = self.spec_of(&place)?;
        let master = Zeroizing::new(master);
        self.call(move |c| c.return_from_travel(&store, &master))?
    }

    /// The first vault was not created or joined after all: remove the keystore that
    /// [`Engine::setup`] made, so that nothing half set up stays. Only in the same run, before a
    /// lock, and while there is no vault; else it changes nothing and returns false.
    pub fn undo_setup(&self) -> R<bool> {
        self.call(|c| c.undo_setup())?
    }

    /// Remove a vault from this computer. The vault and its other devices stay as they are.
    pub fn remove_vault(&self, local_id: String) -> R<()> {
        self.call(move |c| {
            if c.session.as_ref().is_some_and(|s| s.local_id() == local_id) {
                c.set_session(None);
            }
            Ok(c.app()?.remove_vault(&local_id)?)
        })?
    }

    /// Store the open vault in another place, or log in again where it is now. Returns a message.
    pub fn move_store(&self, place: StorePlace) -> R<String> {
        let spec = self.spec_of(&place)?;
        self.call(move |c| {
            let s = c.session()?;
            if s.status() != Status::Active {
                return Err(invalid("Only an open vault can move."));
            }
            let same = flows::same_location(s.store_path(), &spec.locator);
            // The core compares the text; the same folder written in another way is no move.
            let spec = if same { StoreSpec { locator: s.store_path().to_string(), ..spec } } else { spec };
            let to = flows::display_location(&spec.locator);
            let r = s.relocate(&spec)?;
            c.sync_error = None;
            Ok(if same {
                "The login works and is saved.".into()
            } else if r.old_reachable {
                format!("The vault is stored at {to} now ({} files copied). Do the same on its other devices. The files in the old place stay there.", r.copied)
            } else {
                format!("The vault is stored at {to} now. The old place could not be reached, so this computer wrote what it knows. Do the same on the vault's other devices.")
            })
        })?
    }

    /// Whether the unlock secret of this computer is the master password of the open vault.
    pub fn unlocks_with_this_vault(&self) -> R<bool> {
        self.call(|c| {
            let here = c.session()?.local_id().to_string();
            Ok(matches!(c.app()?.unlock_link()?, UnlockLink::Vault { local_id, .. } if local_id == here))
        })?
    }

    /// A name for the export file: `<vault>-<date>.<extension>`.
    pub fn export_name(&self, kind: ExportKind, date: String) -> R<String> {
        self.call(move |c| Ok(crate::export_file_name(c.session()?.name(), kind, &date)))?
    }

    /// [`Engine::export`] into a new file. The content never leaves the library, and nothing else
    /// is written: no temporary file and no copy. A file that is there already stays; only an
    /// empty one counts as new, because Windows' dialog for the name makes one.
    pub fn export_to(&self, path: String, master: String, query: String, tag: Option<String>, kind: ExportKind, passphrase: Option<String>) -> R<ExportReport> {
        self.call(move |c| {
            let (bytes, r) = c.export(master, &query, tag.as_deref(), kind, passphrase)?;
            let path = Path::new(&path);
            if std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() == 0) {
                std::fs::remove_file(path).map_err(Error::from)?;
            }
            export::write_file(path, &bytes).map_err(|e| match e {
                Error::Exists(_) => invalid("That file exists already, and an export never replaces a file. Choose a new name."),
                Error::Io(e) => invalid(&format!("The file cannot be written: {e}")),
                e => e.into(),
            })?;
            Ok(ExportReport { items: r.items as u32, dropped_fields: r.dropped_fields as u32, formula_cells: r.formula_cells as u32 })
        })?
    }

    /// Whether a file to import needs the passphrase of an encrypted Rootvault export.
    pub fn import_needs_passphrase(&self, path: String) -> R<bool> {
        Ok(export::is_encrypted(&read(&path)?))
    }

    /// [`Engine::import_file`] from a file, whose content never leaves the library.
    pub fn import_from(&self, path: String, passphrase: Option<String>) -> R<String> {
        let bytes = read(&path)?;
        self.call(move |c| c.import(&bytes, passphrase))?
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Draft, DraftField};

    fn at(folder: &Path) -> StorePlace {
        StorePlace::Address { location: folder.display().to_string(), user: String::new(), secret: String::new() }
    }

    fn engine(home: &Path) -> Arc<Engine> {
        Engine::new(home.display().to_string(), true)
    }

    fn make(e: &Engine, folder: &Path, name: &str) {
        std::fs::create_dir_all(folder).unwrap();
        assert!(matches!(e.create_vault_at(at(folder), name.into(), "PC".into(), "pw".into()).unwrap(), Opened::Vault { .. }));
    }

    #[test]
    fn nothing_half_set_up_stays() {
        let dir = tempfile::tempdir().unwrap();
        let (home, store) = (dir.path().join("home"), dir.path().join("store"));
        std::fs::create_dir_all(&store).unwrap();
        let e = engine(&home);
        // Looking at a place changes neither the place nor this computer.
        e.check_place(at(&store), false).unwrap();
        assert!(e.check_place(at(&store), true).is_err(), "no vault to join");
        assert!(!e.is_set_up() && std::fs::read_dir(&store).unwrap().next().is_none());

        e.setup(true, "pw".into()).unwrap();
        std::fs::write(store.join("other.txt"), "x").unwrap();
        assert!(e.create_vault_at(at(&store), "V".into(), "PC".into(), "pw".into()).is_err(), "not an empty folder");
        assert!(e.undo_setup().unwrap() && !e.is_set_up() && !e.is_unlocked().unwrap());
        assert!(!e.undo_setup().unwrap(), "nothing more to undo");
        std::fs::remove_file(store.join("other.txt")).unwrap();

        // The same place and home work at the next try; a vault is never undone.
        e.setup(true, "pw".into()).unwrap();
        make(&e, &store, "V");
        assert!(e.undo_setup().is_err() && e.is_set_up() && e.is_unlocked().unwrap());
        assert!(e.unlocks_with_this_vault().unwrap());

        // A join given up on.
        let b = engine(&dir.path().join("b"));
        assert!(b.check_place(at(&store), false).is_err(), "holds a vault already");
        b.check_place(at(&store), true).unwrap();
        b.setup(false, "pin".into()).unwrap();
        assert!(matches!(b.join_vault_at(at(&store), "B".into()).unwrap(), Opened::Joining { file: false, .. }));
        assert!(b.undo_setup().is_err(), "the request is still there");
        b.cancel_join().unwrap();
        assert!(b.undo_setup().unwrap() && !b.is_set_up());

        // Not a keystore from an earlier run.
        let c = engine(&dir.path().join("c"));
        c.setup(false, "pin".into()).unwrap();
        c.lock();
        c.unlock("pin".into()).unwrap();
        assert!(!c.undo_setup().unwrap() && c.is_set_up());
    }

    #[test]
    fn remove_and_move() {
        let dir = tempfile::tempdir().unwrap();
        let (one, two, new) = (dir.path().join("one"), dir.path().join("two"), dir.path().join("new"));
        let e = engine(&dir.path().join("home"));
        e.setup(true, "pw".into()).unwrap();
        make(&e, &one, "One");
        make(&e, &two, "Two");
        assert!(!e.unlocks_with_this_vault().unwrap());

        std::fs::create_dir_all(&new).unwrap();
        assert!(e.move_store(at(&one)).is_err(), "another vault's store");
        assert!(e.move_store(at(&new)).unwrap().contains("files copied"));
        assert!(new.join("chain").is_dir() && two.join("chain").is_dir(), "the old files stay");
        assert_eq!(e.move_store(at(&new)).unwrap(), "The login works and is saved.");

        let open = e.view().unwrap().local_id;
        e.remove_vault(open.clone()).unwrap();
        assert!(e.view().is_err() && new.join("chain").is_dir());
        let left = e.vaults().unwrap();
        assert!(left.len() == 1 && left[0].local_id != open);
    }

    #[test]
    fn export_and_import_files() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine(&dir.path().join("home"));
        e.setup(true, "pw".into()).unwrap();
        make(&e, &dir.path().join("store"), "V");
        let field = DraftField { name: "password".into(), value: "hunter2-hunter2".into(), kind: None };
        e.save_item(Draft { item: None, template: "login".into(), title: "Mail".into(), fields: vec![field], tags: vec![] }).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let path = |name: &str| out.join(name).display().to_string();
        let export = |name: &str, master: &str, kind, pass: Option<&str>| e.export_to(path(name), master.into(), String::new(), None, kind, pass.map(Into::into));

        assert!(matches!(export("a", "wrong", ExportKind::Json, None), Err(crate::RvError::WrongPassword)));
        assert!(std::fs::read_dir(&out).unwrap().next().is_none(), "nothing is written before the check");
        std::fs::write(path("a"), "").unwrap();
        assert_eq!(export("a", "pw", ExportKind::Encrypted, Some("file")).unwrap().items, 1);
        assert!(!String::from_utf8_lossy(&std::fs::read(path("a")).unwrap()).contains("hunter2"));
        let before = std::fs::read(path("a")).unwrap();
        assert!(export("a", "pw", ExportKind::Json, None).is_err(), "a file with content stays");
        assert_eq!(std::fs::read(path("a")).unwrap(), before);
        export("b.json", "pw", ExportKind::Json, None).unwrap();
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2, "no other file");

        assert!(e.import_needs_passphrase(path("a")).unwrap() && !e.import_needs_passphrase(path("b.json")).unwrap());
        assert!(e.import_from(path("a"), Some("wrong".into())).is_err());
        assert!(e.import_from(path("missing"), None).is_err() && e.import_from(out.display().to_string(), None).is_err());
        for file in ["a", "b.json"] {
            make(&e, &dir.path().join(format!("store {file}")), file);
            e.import_from(path(file), (file == "a").then(|| "file".into())).unwrap();
            assert_eq!(e.view().unwrap().items.len(), 1);
        }
    }
}
