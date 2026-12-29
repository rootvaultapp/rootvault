//! Multi-step sequences the apps share: first setup, adding a vault, finishing a join,
//! the security settings and saving an item form. Each UI collects the inputs in its own
//! way and calls these, so the steps always run in the same order (design.md §7, §8).

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::KdfProfile;
use crate::error::{Error, Result};
use crate::hlc::Clock;
use crate::model::{FieldKind, VaultState};
use crate::ops::title_from_url;
use crate::pairing::Code;
use crate::paper::{PaperInput, PaperSecret};
use crate::ssh::{self, KeyProblem};
use crate::store::{Store, StoreSpec};
use crate::vault::{PaperAccess, Status, UnlockLink, VaultSummary};
use crate::{App, Home, Session};

/// What unlocks this device (design.md §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockChoice {
    /// The master password of the first vault created or joined.
    MasterPassword,
    /// A separate passphrase (the TPM PIN when bound).
    Separate,
}

/// First launch: create the keystore. `secret` is the master password for
/// [`UnlockChoice::MasterPassword`] (the link to the vault is made by [`add_vault`] or
/// [`finish_join`]), else the separate passphrase.
pub fn setup(home: &Home, profile: KdfProfile, choice: UnlockChoice, secret: &[u8], tpm: bool) -> Result<App> {
    if secret.is_empty() {
        return Err(Error::invalid("the unlock secret must not be empty"));
    }
    let mut app = App::setup_with(home, secret, profile, tpm)?;
    if choice == UnlockChoice::MasterPassword {
        app.set_unlock_pending()?;
    }
    Ok(app)
}

/// Take back a [`setup`] that led to nothing, so that the next start is the first one again.
/// Refused when the installation holds a vault. Do not call it for an installation that was
/// used before: its keystore may hold the hidden sign-in of Travel Mode (design.md §6), which
/// nothing here can see.
#[allow(clippy::result_large_err)] // The caller goes on with the app it gave.
pub fn undo_setup(app: App) -> std::result::Result<(), (App, Error)> {
    let remove = |app: &App| -> Result<()> {
        if !app.vaults()?.is_empty() {
            return Err(Error::invalid("a vault is on this device already"));
        }
        let home = app.home();
        match std::fs::remove_file(home.settings_path()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        std::fs::remove_file(home.keystore_path())?;
        #[cfg(windows)]
        crate::hello::keystore_changed(home);
        Ok(())
    };
    match remove(&app) {
        Ok(()) => Ok(()),
        Err(e) => Err((app, e)),
    }
}

/// Whether adding a vault needs the vault's master password: always when creating one,
/// and for a join when the unlock secret is to become that master password.
pub fn join_needs_master(app: &App) -> bool {
    app.unlock_link().ok() == Some(UnlockLink::Pending)
}

/// How to add a vault to this device.
#[derive(Clone, Copy, Debug)]
pub enum AddVault<'a> {
    /// A new vault in an empty folder or remote store.
    Create { store: &'a StoreSpec, name: &'a str },
    /// "Vault Store as a Server": a join request in the shared store.
    JoinStore { store: &'a StoreSpec },
    /// File-based onboarding: write the request file to `request_out`.
    JoinFile { request_out: &'a Path },
}

/// The result of [`add_vault`].
pub enum Added {
    /// The vault was created and is open. The message tells about the unlock link.
    Created(Session, String),
    /// A join was started: show `code` and wait (folder) or ask for the sign-in file.
    Joining { session: Session, code: Code, request_file: Option<PathBuf> },
    /// This device already holds the vault of that folder: open it instead.
    AlreadyHeld(VaultSummary),
}

/// Create or join a vault. `master` is the master password: required for `Create`, and
/// for a join when [`join_needs_master`] (it is checked when the join completes).
pub fn add_vault(app: &mut App, action: AddVault<'_>, device: &str, master: &[u8]) -> Result<Added> {
    match action {
        AddVault::Create { store, name } => {
            if master.is_empty() {
                return Err(Error::invalid("the master password must not be empty"));
            }
            let s = app.create_vault(store, name, device, master)?;
            let mut msg = format!("Vault {name:?} created.");
            if app.unlock_link()? == UnlockLink::Pending {
                app.link_unlock(&s, master, false)?;
                msg.push_str(" This device unlocks with its master password.");
            }
            Ok(Added::Created(s, msg))
        }
        AddVault::JoinStore { store } => {
            if let Ok(Some(v)) = app.held_vault(store) {
                return Ok(Added::AlreadyHeld(v));
            }
            let (session, code) = app.begin_join(store, device)?;
            Ok(Added::Joining { session, code, request_file: None })
        }
        AddVault::JoinFile { request_out } => {
            let (session, bytes, code) = app.begin_join_file(device)?;
            if let Err(e) = crate::store::write_new(request_out, &bytes) {
                // Nothing points at the new entry yet: take it out again.
                let _ = app.remove_vault(session.local_id());
                return Err(e);
            }
            Ok(Added::Joining { session, code, request_file: Some(request_out.to_path_buf()) })
        }
    }
}

/// What a picked folder or store holds, as seen from this device. The apps ask this when
/// a store is picked, so the user is offered the step that fits (create, join, open)
/// instead of having to know it beforehand.
#[derive(Clone, Debug)]
pub enum FoundStore {
    /// Nothing there yet (a missing or empty folder): a new vault can be created here.
    Empty,
    /// A vault this device does not hold: join it.
    Joinable,
    /// A vault this device holds, at this very location: just open it.
    Held(VaultSummary),
    /// A vault this device holds, but this device uses another copy of it, at
    /// `VaultSummary::store` (for example the folder was copied to a USB stick).
    Copy(VaultSummary),
}

impl FoundStore {
    /// A calm one-paragraph explanation for the form, under the store field.
    pub fn hint(&self) -> String {
        match self {
            FoundStore::Empty => "No vault here yet. A new vault will be created in this folder.".into(),
            FoundStore::Joinable => "This folder holds a vault. This device will ask to join it; another device of the vault approves.".into(),
            FoundStore::Held(v) if v.status == Status::Joining => {
                "This device has already asked to join the vault in this folder. It will show the waiting request.".into()
            }
            FoundStore::Held(v) => format!("This device already uses the vault {} in this folder. It will simply be opened.", quoted(&v.name)),
            FoundStore::Copy(v) if v.status == Status::Joining => copy_message(v),
            FoundStore::Copy(v) => format!(
                "You already use the vault {} on this device, stored at {}. This folder is another copy of it; next you choose which copy this device uses.",
                quoted(&v.name),
                display_location(&v.store)
            ),
        }
    }
}

fn quoted(name: &str) -> String {
    if name.is_empty() { "of this folder".into() } else { format!("“{name}”") }
}

/// A local path with the home directory written as `~`, for messages.
pub fn display_location(locator: &str) -> String {
    if let (true, Some(home)) = (!locator.contains("://"), dirs::home_dir())
        && let Ok(rest) = Path::new(locator).strip_prefix(&home)
    {
        return if rest.as_os_str().is_empty() { "~".into() } else { Path::new("~").join(rest).display().to_string() };
    }
    locator.to_string()
}

/// The explanation for [`FoundStore::Copy`].
pub fn copy_message(v: &VaultSummary) -> String {
    let old = display_location(&v.store);
    if v.status == Status::Joining {
        return format!(
            "This device has already asked to join this vault, but its request waits in another copy of it, at {old}. \
             A device of the vault has to approve it there. To join through this folder instead, remove the waiting join from this device's vaults and join again."
        );
    }
    format!(
        "You already use the vault {} on this device, stored at {old}. This folder is another copy of it.\n\n\
         All devices of a vault have to use the same copy, or they do not see each other's changes and join requests. \
         Use this folder from now on (this device brings it up to date with everything it knows), or keep using the old location.",
        quoted(&v.name)
    )
}

/// Whether two store locators name the same place. Local folders are compared after
/// resolving symbolic links, so `~/Sync` and a link to it count as the same.
pub fn same_location(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if a.contains("://") || b.contains("://") {
        return false;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// Look at a picked store: is it empty, a vault to join, or a vault this device holds
/// (here or as another copy)? `app` is `None` during the first setup (no vault is held
/// yet). A local folder that holds other files and no vault is an error, so is a store
/// whose chain does not verify.
pub fn inspect_store(app: Option<&App>, store: &StoreSpec) -> Result<FoundStore> {
    let opened = match Store::open(store) {
        Ok(s) => s,
        Err(Error::NotFound(_)) => {
            if store.is_local() {
                let p = Path::new(&store.locator);
                if p.exists() && std::fs::read_dir(p)?.next().is_some() {
                    return Err(Error::invalid(
                        "this folder holds other files and no vault; for a new vault pick an empty folder, to join pick the vault folder itself",
                    ));
                }
            }
            return Ok(FoundStore::Empty);
        }
        Err(e) => return Err(e),
    };
    if opened.block_names()?.is_empty() {
        if !store.is_local() {
            return Ok(FoundStore::Empty);
        }
        // A folder skeleton without blocks: nothing to join; creating needs an empty folder.
        return Err(Error::invalid("this folder looks like an unfinished vault (no chain blocks); pick an empty folder for a new vault"));
    }
    let (_, vault) = crate::vault::discover_tip(&opened)?;
    let held = match app {
        Some(app) => app.vaults()?.into_iter().find(|v| v.vault == vault && v.status != Status::Revoked),
        None => None,
    };
    Ok(match held {
        None => FoundStore::Joinable,
        Some(v) if same_location(&v.store, &store.locator) => FoundStore::Held(v),
        Some(v) => FoundStore::Copy(v),
    })
}

/// "Use this folder from now on" for [`FoundStore::Copy`]: open the vault and switch its
/// store to `store` ([`Session::relocate`]: everything the old location has and the new
/// one lacks is copied, then this device writes its own chain blocks and state, so an
/// older copy is brought up to date and never taken as the newer state). Returns the
/// session and a message for the user.
pub fn use_copy(app: &App, local_id: &str, store: &StoreSpec) -> Result<(Session, String)> {
    let mut s = app.open_vault(local_id)?;
    if s.status() == Status::Joining {
        return Err(Error::invalid("this device's join request waits in the other copy; it cannot move before it is approved"));
    }
    let r = s.relocate(store)?;
    let mut msg = format!("This device now uses {} for {}.", display_location(&store.locator), quoted(s.name()));
    if r.old_reachable {
        if r.copied > 0 {
            msg.push_str(&format!(" {} file(s) from the old location were copied into it.", r.copied));
        }
    } else {
        msg.push_str(" The old location was not reachable; this device wrote what it knows.");
    }
    msg.push_str(" Point the vault's other devices to this folder too.");
    Ok((s, msg))
}

/// The two login labels a store location needs in a form (WebDAV: user name and
/// password, S3: access key and secret), or `None` for a folder, SFTP or an address
/// that does not parse yet.
pub fn store_login_labels(location: &str) -> Option<(&'static str, &'static str)> {
    StoreSpec::parse(location, None).ok()?.kind().ok()?.auth_labels()
}

/// Build a store from form values. `user` and `secret` are used only by kinds that
/// need a login, and both must then be given.
pub fn store_from_form(location: &str, user: &str, secret: &str) -> Result<StoreSpec> {
    let spec = StoreSpec::parse(location, None)?;
    let kind = spec.kind()?;
    let Some((first, second)) = kind.auth_labels() else { return Ok(spec) };
    if user.trim().is_empty() {
        return Err(Error::invalid(format!("enter the {} for this store", first.to_lowercase())));
    }
    if secret.is_empty() {
        return Err(Error::invalid(format!("enter the {} for this store", second.to_lowercase())));
    }
    Ok(StoreSpec { auth: kind.auth(user.trim(), secret), ..spec })
}

/// An SFTP store with a password login over the built-in SSH client (Android; the user
/// is part of the address). `host_key` is the server key the user confirmed after
/// [`crate::store::sftp_host_key`] showed its fingerprint.
pub fn sftp_store_from_form(location: &str, password: &str, host_key: &str) -> Result<StoreSpec> {
    let spec = StoreSpec::parse(location, None)?;
    if spec.kind()? != crate::store::StoreKind::Sftp {
        return Err(Error::invalid("not an sftp:// address"));
    }
    if password.is_empty() {
        return Err(Error::invalid("enter the SSH password for this store"));
    }
    // Checks the key line parses before it is stored.
    crate::store::ssh_fingerprint(host_key)?;
    let auth = crate::store::StoreAuth::Ssh { host_key: host_key.trim().to_string(), password: password.to_string() };
    Ok(StoreSpec { auth: Some(auth), ..spec })
}

/// The user part of a store login, for prefilling a form (never the secret).
pub fn store_login_user(spec: &StoreSpec) -> String {
    match &spec.auth {
        Some(crate::store::StoreAuth::Basic { user, .. }) => user.clone(),
        Some(crate::store::StoreAuth::S3 { access_key, .. }) => access_key.clone(),
        // The SFTP user is part of the address.
        Some(crate::store::StoreAuth::Ssh { .. }) | None => String::new(),
    }
}

/// The join is complete (approved through the folder, or the sign-in file confirmed):
/// link the unlock secret when setup chose the master password. `unlock_secret` is the
/// secret the keystore was opened with, empty when it is not known. Returns a message for the
/// user.
pub fn finish_join(app: &mut App, session: &Session, unlock_secret: &[u8]) -> String {
    settle_unlock(app, session, unlock_secret, format!("Joined {:?}.", session.name()))
}

/// Restore a paper backup: add this device to its vault. `master` is the vault's current
/// master password, `unlock_secret` as in [`finish_join`].
pub fn join_with_paper(app: &mut App, access: &mut PaperAccess, device: &str, master: &[u8], unlock_secret: &[u8]) -> Result<(Session, String)> {
    if let Ok(Some(v)) = app.held_vault(access.store()) {
        return Err(Error::invalid(format!("this device already has the vault {} of this backup; just open it", quoted(&v.name))));
    }
    let s = app.join_with_paper(access, device, master)?;
    let msg = finish_join(app, &s, unlock_secret);
    Ok((s, msg))
}

/// Restore a paper backup when the vault's current master password is lost: copy the
/// entries into a new vault with the new password `master`.
pub fn copy_with_paper(app: &mut App, access: &PaperAccess, store: &StoreSpec, name: &str, device: &str, master: &[u8], unlock_secret: &[u8]) -> Result<(Session, String)> {
    if master.is_empty() {
        return Err(Error::invalid("the master password must not be empty"));
    }
    let s = app.copy_with_paper(access, store, name, device, master)?;
    let start = format!("Copied {} into the new vault {name:?}. The old vault is unchanged.", entries(access.items()));
    let msg = settle_unlock(app, &s, unlock_secret, start);
    Ok((s, msg))
}

/// "1 entry", "2 entries".
pub fn entries(n: usize) -> String {
    if n == 1 { "1 entry".into() } else { format!("{n} entries") }
}

/// What a restore from paper asks for next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaperStep {
    /// Read a sheet. `status` says how far it is; empty at the start.
    Sheets { status: String },
    /// Enter the handwritten key and/or the master password from the day of printing.
    Unlock { key: bool, password: bool },
    /// The sheet does not say where the vault is, or it cannot be read there (`error`).
    /// `hint` is the address on the sheet.
    Store { hint: String, error: Option<String> },
    /// The vault was found: join it or copy it.
    Found { name: String, items: usize, last_change: String, problem: Option<String> },
}

/// The way into a vault with a paper backup, step by step; every app draws its own forms
/// around it (design.md §16). It holds secrets: drop it when the app locks.
#[derive(Default)]
pub struct PaperRestore {
    pub input: PaperInput,
    secret: Option<PaperSecret>,
    access: Option<PaperAccess>,
}

impl PaperRestore {
    /// After something was added to [`PaperRestore::input`] (slow when no secret is
    /// needed: the vault is read at once).
    pub fn next(&mut self, app: &App) -> Result<PaperStep> {
        let (key, password) = (self.input.needs_key(), self.input.needs_password());
        if !self.input.is_complete() {
            let started = self.input.progress().0 > 0;
            return Ok(PaperStep::Sheets { status: if started { self.input.status() } else { String::new() } });
        }
        if key || password {
            return Ok(PaperStep::Unlock { key, password });
        }
        self.unlock(app, "", b"")
    }

    /// Open the sheet and go to the vault with the address on it (slow).
    pub fn unlock(&mut self, app: &App, key: &str, password: &[u8]) -> Result<PaperStep> {
        let secret = self.secret.insert(self.input.open(key, password)?);
        let hint = secret.store_hint().to_string();
        let error = match secret.usable_store().cloned() {
            Some(spec) => match self.reach(app, &spec) {
                Ok(step) => return Ok(step),
                Err(e) => Some(e.to_string()),
            },
            None => None,
        };
        Ok(PaperStep::Store { hint, error })
    }

    /// Go to the vault in a store the user entered.
    pub fn reach(&mut self, app: &App, store: &StoreSpec) -> Result<PaperStep> {
        let secret = self.secret.as_ref().ok_or_else(|| Error::invalid("read the paper backup first"))?;
        let a = self.access.insert(app.open_paper(secret, store)?);
        Ok(PaperStep::Found { name: a.vault_name().to_string(), items: a.items(), last_change: a.last_change_text(), problem: a.problem() })
    }

    /// Add this device to the vault. `master` is the current master password; nothing is
    /// written when it is wrong.
    pub fn join(&mut self, app: &mut App, device: &str, master: &[u8], unlock_secret: &[u8]) -> Result<(Session, String)> {
        let access = self.access.as_mut().ok_or_else(|| Error::invalid("open the paper backup first"))?;
        join_with_paper(app, access, device, master, unlock_secret).map_err(|e| match e {
            Error::WrongPassword => Error::invalid(PAPER_WRONG_MASTER),
            e => e,
        })
    }

    /// Copy the entries into a new vault.
    pub fn copy(&mut self, app: &mut App, store: &StoreSpec, name: &str, device: &str, master: &[u8], unlock_secret: &[u8]) -> Result<(Session, String)> {
        let access = self.access.as_ref().ok_or_else(|| Error::invalid("open the paper backup first"))?;
        copy_with_paper(app, access, store, name, device, master, unlock_secret)
    }
}

const PAPER_WRONG_MASTER: &str = "This is not the vault's current master password. If it is lost, copy the entries into a new vault instead.";

fn settle_unlock(app: &mut App, session: &Session, unlock_secret: &[u8], mut msg: String) -> String {
    // After a quick unlock nobody knows the secret; the next unlock with it settles this.
    if !unlock_secret.is_empty() && app.unlock_link().ok() == Some(UnlockLink::Pending) {
        match app.link_unlock(session, unlock_secret, true) {
            Ok(()) => msg.push_str(" This device unlocks with the vault's master password."),
            Err(Error::WrongPassword) => {
                let _ = app.set_unlock_separate();
                msg.push_str(" The unlock secret you chose is not this vault's master password; it stays a separate secret (change it in the security settings).");
            }
            Err(e) => msg.push_str(&format!(" Could not link the unlock secret: {e}")),
        }
    }
    msg
}

/// A change in the security settings (design.md §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityAction {
    /// Bind the keystore to the TPM (true) or release it.
    SetTpm(bool),
    /// A new separate unlock secret.
    NewUnlock,
    /// Unlock with the master password of the open vault.
    LinkMaster,
    /// Change the master password of the open vault (writes a block).
    ChangeMaster,
}

impl SecurityAction {
    /// Whether the first input is the master password (else the current unlock secret).
    pub fn asks_master(self) -> bool {
        matches!(self, SecurityAction::LinkMaster | SecurityAction::ChangeMaster)
    }

    /// Whether the action takes a new secret (entered twice).
    pub fn takes_new(self) -> bool {
        matches!(self, SecurityAction::NewUnlock | SecurityAction::ChangeMaster)
    }
}

/// Check the current secret of a security action before asking for anything else.
/// Fails with [`Error::WrongPassword`].
pub fn check_current(app: &App, session: &Session, action: SecurityAction, current: &[u8]) -> Result<()> {
    if action.asks_master() { session.verify_master_password(current) } else { app.verify_unlock_secret(current) }
}

/// Run a security action. `current` is the master password or the current unlock secret
/// ([`SecurityAction::asks_master`]); `new` and `repeat` the new secret for
/// [`SecurityAction::takes_new`]. A wrong current secret is [`Error::WrongPassword`] and
/// changes nothing. Returns a message for the user.
pub fn security(app: &mut App, session: &mut Session, action: SecurityAction, current: &[u8], new: &[u8], repeat: &[u8]) -> Result<String> {
    if action.takes_new() {
        if new.is_empty() {
            return Err(Error::invalid("the new secret must not be empty"));
        }
        if new != repeat {
            return Err(Error::invalid("the two new entries differ"));
        }
    }
    Ok(match action {
        SecurityAction::SetTpm(bind) => {
            app.verify_unlock_secret(current)?;
            app.set_tpm(current, bind)?;
            if bind { "The keystore is now bound to this device's TPM." } else { "The keystore is no longer bound to the TPM." }.to_string()
        }
        SecurityAction::NewUnlock => {
            app.verify_unlock_secret(current)?;
            app.change_unlock_secret(new)?;
            "Unlock secret changed; Rootvault no longer unlocks with a master password.".to_string()
        }
        SecurityAction::LinkMaster => {
            app.link_unlock(session, current, true)?;
            format!("Rootvault now unlocks with the master password of {:?}.", session.name())
        }
        SecurityAction::ChangeMaster => {
            session.change_master_password(current, new)?;
            if app.master_password_changed(session, new)? {
                "Master password changed; this device now unlocks with the new one.".to_string()
            } else {
                "Master password changed on all devices.".to_string()
            }
        }
    })
}

/// One value of an item form.
pub struct DraftValue {
    /// Field key, or the label of a new custom field.
    pub name: String,
    pub value: Zeroizing<String>,
    /// The kind of a custom field; `None` keeps the template's (or existing) kind.
    pub kind: Option<FieldKind>,
    /// The field is the item's web address (key `url` or kind URL): an empty title is
    /// taken from it.
    pub url: bool,
}

/// The contents of an item form, as the user left them.
pub struct ItemDraft {
    /// The item being edited; `None` creates one of `template`.
    pub item: Option<String>,
    pub template: String,
    /// Empty: the host of the URL field.
    pub title: String,
    pub values: Vec<DraftValue>,
    /// Keys of fields the user removed.
    pub removed: Vec<String>,
    /// Tag names; unknown ones are created (with the color from `new_tags`, else the next
    /// palette color).
    pub tags: Vec<String>,
    /// `(name, color)` of tags created in the form.
    pub new_tags: Vec<(String, String)>,
}

impl ItemDraft {
    /// The title the item gets: the typed one, else the URL's host.
    pub fn effective_title(&self) -> Option<String> {
        let t = self.title.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
        let by_key = self.values.iter().find(|v| v.url && v.name == "url");
        by_key.or_else(|| self.values.iter().find(|v| v.url)).and_then(|v| title_from_url(&v.value))
    }

    /// The private key and passphrase of an SSH key item, if this form changes one of
    /// them. The apps check them with [`SshSecrets::problem`] and ask before they save.
    pub fn changed_ssh_secrets(&self, st: &VaultState) -> Option<SshSecrets> {
        if self.template != SSH_KEY {
            return None;
        }
        let saved = |key: &str| {
            let field = self.item.as_ref().and_then(|id| st.items.get(id)).and_then(|i| i.field(key));
            field.map(|f| f.value.as_str()).unwrap_or("")
        };
        let mut changed = false;
        let mut value = |key: &str| {
            let old = saved(key);
            let new = if self.removed.iter().any(|k| k == key) {
                ""
            } else {
                self.values.iter().rev().find(|v| v.name == key).map(|v| v.value.as_str()).unwrap_or(old)
            };
            changed |= new != old;
            Zeroizing::new(new.to_string())
        };
        let secrets = SshSecrets { private_key: value("private_key"), passphrase: value("passphrase") };
        changed.then_some(secrets)
    }
}

const SSH_KEY: &str = "ssh_key";

/// What an SSH key item holds secret.
pub struct SshSecrets {
    private_key: Zeroizing<String>,
    passphrase: Zeroizing<String>,
}

impl SshSecrets {
    /// Why key and passphrase do not fit together. Slow, see [`ssh::passphrase_problem`].
    pub fn problem(&self) -> Option<KeyProblem> {
        ssh::passphrase_problem(&self.private_key, &self.passphrase)
    }
}

impl VaultState {
    /// The private key and passphrase of an SSH key item; `None` for other items.
    pub fn ssh_secrets(&self, id: &str) -> Option<SshSecrets> {
        let item = self.items.get(id).filter(|i| i.template == SSH_KEY)?;
        let value = |key: &str| Zeroizing::new(item.field(key).map(|f| f.value.clone()).unwrap_or_default());
        Some(SshSecrets { private_key: value("private_key"), passphrase: value("passphrase") })
    }

    /// Apply a batch to both state and clock only after all of its operations succeed.
    pub(crate) fn edit_batch<T>(&mut self, clock: &mut Clock, edit: impl FnOnce(&mut Self, &mut Clock) -> Result<T>) -> Result<T> {
        let mut state = self.clone();
        let mut next_clock = clock.clone();
        let result = edit(&mut state, &mut next_clock)?;
        *self = state;
        *clock = next_clock;
        Ok(result)
    }

    /// Save a new item or apply a complete form from a caller without an edit baseline.
    pub fn save_draft(&mut self, c: &mut Clock, d: &ItemDraft) -> Result<String> {
        self.edit_batch(c, |st, c| st.apply_draft(c, d, None, &[]))
    }

    /// Apply the edited fields, title and tag selections relative to the open form.
    /// The tag baseline consists of the names and IDs of originally selected tags.
    pub fn save_draft_changes(
        &mut self,
        c: &mut Clock,
        d: &ItemDraft,
        title: &str,
        tags: &[(String, String)],
        kinds: &[(String, FieldKind)],
    ) -> Result<String> {
        self.edit_batch(c, |st, c| st.apply_draft(c, d, Some((title, tags)), kinds))
    }

    fn apply_draft(
        &mut self,
        c: &mut Clock,
        d: &ItemDraft,
        baseline: Option<(&str, &[(String, String)])>,
        kinds: &[(String, FieldKind)],
    ) -> Result<String> {
        let has_url = d.values.iter().any(|v| v.url)
            || self.template(&d.template).is_some_and(|t| t.fields.iter().any(|f| f.key == "url" || f.kind == FieldKind::Url));
        let missing_title = || Error::invalid(if has_url { "enter a title (or a URL to take it from)" } else { "enter a title" });
        let id = match &d.item {
            Some(id) => {
                self.item(id)?;
                id.clone()
            }
            None => self.add_item(c, &d.template, &d.effective_title().ok_or_else(missing_title)?)?,
        };
        for k in &d.removed {
            self.remove_value(c, &id, k)?;
        }
        for v in &d.values {
            let item = self.item(&id)?;
            let field = item.field(&self.field_key(&id, &v.name)?);
            let blank_note = field.is_none() && v.value.trim().is_empty() && v.kind.or_else(|| {
                self.template(&item.template).and_then(|t| t.field(&v.name).map(|(_, f)| f.kind))
            }) == Some(FieldKind::Multiline);
            if v.value.is_empty() || blank_note {
                if field.is_some() {
                    self.remove_value(c, &id, &v.name)?;
                }
            } else {
                self.set_value(c, &id, &v.name, &v.value, v.kind)?;
            }
        }
        for (key, kind) in kinds {
            if let Some(field) = self.item(&id)?.field(key) {
                let value = Zeroizing::new(field.value.clone());
                self.set_value(c, &id, key, &value, Some(*kind))?;
            }
        }
        if d.item.is_some() && baseline.is_none_or(|(title, _)| title != d.title) {
            let title = if d.title.trim().is_empty() && baseline.is_some() {
                let item = self.item(&id)?;
                item.field("url").or_else(|| item.live_fields().into_iter().map(|(_, f)| f).find(|f| f.kind == FieldKind::Url))
                    .and_then(|f| title_from_url(&f.value))
            } else {
                d.effective_title()
            };
            self.set_title(c, &id, &title.ok_or_else(missing_title)?)?;
        }

        let same_name = crate::model::eq_fold;
        let old_tags = baseline.map_or(&[][..], |(_, tags)| tags);
        let selected = |name: &str| d.tags.iter().any(|t| same_name(t, name));
        let added = |name: &str| !old_tags.iter().any(|(old, _)| same_name(old, name));
        for (name, color) in &d.new_tags {
            if selected(name) && added(name) && self.tag_by_name(name).is_none() {
                self.add_tag(c, name, color)?;
            }
        }
        if baseline.is_some() && d.item.is_some() {
            if old_tags.iter().all(|(name, _)| selected(name)) && !d.tags.iter().any(|name| added(name)) {
                return Ok(id);
            }
            let mut ids = self.item(&id)?.tags.val.clone();
            ids.retain(|id| !old_tags.iter().any(|(name, old_id)| id == old_id && !selected(name)));
            for name in d.tags.iter().filter(|name| added(name)) {
                let tid = match self.tag_by_name(name) {
                    Some(tid) => tid.to_string(),
                    None => self.add_tag(c, name, self.next_tag_color())?,
                };
                ids.push(tid);
            }
            ids.sort();
            ids.dedup();
            self.items.get_mut(&id).unwrap().tags.set(ids, c.tick());
        } else {
            self.set_item_tags(c, &id, &d.tags)?;
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hlc::Hlc;

    fn value(name: &str, v: &str) -> DraftValue {
        DraftValue { name: name.into(), value: Zeroizing::new(v.into()), kind: None, url: name == "url" }
    }

    #[test]
    fn store_forms() {
        assert_eq!(store_login_labels("/tmp/x"), None);
        assert_eq!(store_login_labels("sftp://h/x"), None);
        assert_eq!(store_login_labels("https://h"), Some(("User name", "App password")));
        assert!(store_login_labels("https://").is_none());
        assert!(store_from_form("https://h/x", "", "pw").is_err());
        assert!(store_from_form("https://h/x", "u", "").is_err());
        let s = store_from_form("https://h/x/", " u ", "pw").unwrap();
        assert_eq!((s.locator.as_str(), store_login_user(&s).as_str()), ("https://h/x", "u"));
        assert!(store_from_form("/tmp/x", "ignored", "").unwrap().auth.is_none());
    }

    #[test]
    fn ssh_drafts_are_checked_when_key_or_passphrase_change() {
        let mut st = VaultState::empty("a", Hlc::ZERO);
        let mut c = Clock::new([1; 8], Hlc::ZERO);
        let draft = |item: Option<&String>, values| ItemDraft {
            item: item.cloned(),
            template: "ssh_key".into(),
            title: "Server".into(),
            values,
            removed: vec![],
            tags: vec![],
            new_tags: vec![],
        };
        let problem = |st: &VaultState, d: &ItemDraft| d.changed_ssh_secrets(st).and_then(|s| s.problem());
        let key = ssh::generate_ed25519("a", "secret").unwrap().private_key;

        let d = draft(None, vec![value("private_key", &key)]);
        assert_eq!(problem(&st, &d), Some(KeyProblem::PassphraseMissing));
        let d = draft(None, vec![value("private_key", &key), value("passphrase", "secret")]);
        assert_eq!(problem(&st, &d), None);
        let id = st.save_draft(&mut c, &d).unwrap();
        assert_eq!(st.ssh_secrets(&id).unwrap().problem(), None);

        // The form holds the changed fields only; the rest comes from the item.
        let d = draft(Some(&id), vec![value("passphrase", "other")]);
        assert_eq!(problem(&st, &d), Some(KeyProblem::WrongPassphrase));
        let d = draft(Some(&id), vec![value("passphrase", "")]);
        assert_eq!(problem(&st, &d), Some(KeyProblem::PassphraseMissing));
        let plain = ssh::generate_ed25519("a", "").unwrap().private_key;
        let d = draft(Some(&id), vec![value("private_key", &plain)]);
        assert_eq!(problem(&st, &d), Some(KeyProblem::NotEncrypted));

        // Saved anyway: no question again when something else changes.
        st.save_draft(&mut c, &d).unwrap();
        assert_eq!(st.ssh_secrets(&id).unwrap().problem(), Some(KeyProblem::NotEncrypted));
        assert!(draft(Some(&id), vec![value("notes", "x")]).changed_ssh_secrets(&st).is_none());
        let mut d = draft(None, vec![value("private_key", &key)]);
        d.template = "login".into();
        assert!(d.changed_ssh_secrets(&st).is_none());
    }

    #[test]
    fn draft_title_from_url_preserves_and_removes() {
        let mut st = VaultState::empty("a", Hlc::ZERO);
        let mut c = Clock::new([1; 8], Hlc::ZERO);
        let mut d = ItemDraft {
            item: None,
            template: "login".into(),
            title: " ".into(),
            values: vec![value("url", "https://www.example.org/login"), value("notes", "line\n\n"), value("username", "alice")],
            removed: vec![],
            tags: vec!["Work".into()],
            new_tags: vec![("Work".into(), "teal".into())],
        };
        let id = st.save_draft(&mut c, &d).unwrap();
        let item = st.item(&id).unwrap();
        assert_eq!(item.title.val, "example");
        assert_eq!(item.field("notes").unwrap().value, "line\n\n");
        assert_eq!(st.live_tags()[0].1.color, "teal");

        d.item = Some(id.clone());
        d.title = "Example".into();
        d.values = vec![value("username", ""), DraftValue { name: "PIN".into(), value: Zeroizing::new("1234".into()), kind: Some(FieldKind::Secret), url: false }];
        d.removed = vec!["notes".into()];
        st.save_draft(&mut c, &d).unwrap();
        let item = st.item(&id).unwrap();
        assert_eq!(item.title.val, "Example");
        assert!(item.field("username").is_none() && item.field("notes").is_none());
        assert_eq!(item.field("c_pin").unwrap().kind, FieldKind::Secret);

        d.title.clear();
        d.values.clear();
        d.item = None;
        assert!(st.save_draft(&mut c, &d).is_err(), "no title and no URL");
    }

    #[test]
    fn setup_create_and_join_link_the_unlock_secret() {
        let dir = tempfile::tempdir().unwrap();
        let p = KdfProfile::insecure_test();
        let store = StoreSpec::local(&dir.path().join("store")).unwrap();
        let pw: &[u8] = b"master password";

        let home_a = Home::new(dir.path().join("a"));
        let mut a = setup(&home_a, p, UnlockChoice::MasterPassword, pw, false).unwrap();
        assert!(join_needs_master(&a));
        let Added::Created(mut sa, msg) = add_vault(&mut a, AddVault::Create { store: &store, name: "Personal" }, "Laptop", pw).unwrap() else {
            panic!("expected a new vault")
        };
        assert!(msg.contains("master password"));
        assert!(matches!(a.unlock_link().unwrap(), UnlockLink::Vault { .. }));
        assert!(matches!(add_vault(&mut a, AddVault::JoinStore { store: &store }, "Laptop", b""), Ok(Added::AlreadyHeld(_))));

        // Device B chose the master password, device C typed a different one at setup.
        for (name, unlock, linked) in [("b", pw, true), ("c", b"not the master".as_slice(), false)] {
            let home = Home::new(dir.path().join(name));
            let mut app = setup(&home, p, UnlockChoice::MasterPassword, unlock, false).unwrap();
            let Added::Joining { mut session, request_file: None, .. } = add_vault(&mut app, AddVault::JoinStore { store: &store }, name, unlock).unwrap() else {
                panic!("expected a folder join")
            };
            let req = sa.pending_requests().unwrap().into_iter().next().unwrap();
            sa.approve_request(&req.id, pw).unwrap();
            assert!(session.sync().unwrap().joined);
            let msg = finish_join(&mut app, &session, unlock);
            assert_eq!(matches!(app.unlock_link().unwrap(), UnlockLink::Vault { .. }), linked, "{msg}");
            if !linked {
                assert_eq!(app.unlock_link().unwrap(), UnlockLink::Separate);
            }
        }

        // File join: the request file is written; an existing different file is refused
        // and leaves no half-made vault entry behind.
        let home_d = Home::new(dir.path().join("d"));
        let mut d = setup(&home_d, p, UnlockChoice::Separate, b"pin", false).unwrap();
        let out = dir.path().join("request.txt");
        std::fs::write(&out, b"something else").unwrap();
        assert!(add_vault(&mut d, AddVault::JoinFile { request_out: &out }, "Desk", b"").is_err());
        assert!(d.vaults().unwrap().is_empty());
        std::fs::remove_file(&out).unwrap();
        assert!(matches!(add_vault(&mut d, AddVault::JoinFile { request_out: &out }, "Desk", b"").unwrap(), Added::Joining { request_file: Some(_), .. }));
        assert!(out.exists());
    }

    /// Copy a store folder like a user copying it to a USB stick.
    fn copy_store(from: &Path, to: &Path) {
        for sub in crate::store::DIRS {
            std::fs::create_dir_all(to.join(sub)).unwrap();
            for e in std::fs::read_dir(from.join(sub)).unwrap() {
                let e = e.unwrap();
                std::fs::copy(e.path(), to.join(sub).join(e.file_name())).unwrap();
            }
        }
    }

    fn note(s: &mut Session, title: &str) {
        s.edit(|st, c| st.add_item(c, "note", title).map(|_| ())).unwrap();
    }

    fn titles(s: &Session) -> Vec<String> {
        let mut t: Vec<String> = s.state().unwrap().items.values().filter(|i| !i.is_trashed()).map(|i| i.title.val.clone()).collect();
        t.sort();
        t
    }

    #[test]
    fn picked_folders_are_recognized() {
        let dir = tempfile::tempdir().unwrap();
        let p = KdfProfile::insecure_test();
        let mut a = setup(&Home::new(dir.path().join("a")), p, UnlockChoice::Separate, b"pin", false).unwrap();
        let spec = |n: &str| StoreSpec::local(&dir.path().join(n)).unwrap();

        // Missing or empty: create. Other files without a vault: refused with a hint.
        assert!(matches!(inspect_store(Some(&a), &spec("missing")).unwrap(), FoundStore::Empty));
        std::fs::create_dir(dir.path().join("empty")).unwrap();
        assert!(matches!(inspect_store(None, &spec("empty")).unwrap(), FoundStore::Empty));
        std::fs::create_dir(dir.path().join("photos")).unwrap();
        std::fs::write(dir.path().join("photos/x.jpg"), b"x").unwrap();
        assert!(inspect_store(Some(&a), &spec("photos")).is_err());

        let Added::Created(s, _) = add_vault(&mut a, AddVault::Create { store: &spec("vault"), name: "Personal" }, "Laptop", b"pw").unwrap() else {
            panic!()
        };
        // The same location, also through a symbolic link: open it.
        let FoundStore::Held(v) = inspect_store(Some(&a), &spec("vault")).unwrap() else { panic!("expected held") };
        assert_eq!(v.local_id, s.local_id());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("vault"), dir.path().join("link")).unwrap();
            assert!(matches!(inspect_store(Some(&a), &spec("link")).unwrap(), FoundStore::Held(_)));
        }
        assert!(FoundStore::Held(v).hint().contains("already uses"));
        // Another device (or the first setup): join it.
        assert!(matches!(inspect_store(None, &spec("vault")).unwrap(), FoundStore::Joinable));
        let b = setup(&Home::new(dir.path().join("b")), p, UnlockChoice::Separate, b"pin", false).unwrap();
        assert!(matches!(inspect_store(Some(&b), &spec("vault")).unwrap(), FoundStore::Joinable));
    }

    /// The reported case: the vault folder was copied to a USB stick, the phone joined
    /// through the copy, and the laptop picks the copy.
    #[test]
    fn a_copy_of_a_held_vault_can_become_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let p = KdfProfile::insecure_test();
        let pw: &[u8] = b"master password";
        let (docs, usb) = (dir.path().join("docs/test-vault"), dir.path().join("usb/test-vault"));
        let (old, copy) = (StoreSpec::local(&docs).unwrap(), StoreSpec::local(&usb).unwrap());
        let mut laptop = setup(&Home::new(dir.path().join("laptop")), p, UnlockChoice::Separate, b"pin", false).unwrap();
        let Added::Created(mut s, _) = add_vault(&mut laptop, AddVault::Create { store: &old, name: "Test" }, "Laptop", pw).unwrap() else {
            panic!()
        };
        note(&mut s, "before the copy");
        copy_store(&docs, &usb);
        // The laptop keeps writing to the old folder: the copy is older now.
        note(&mut s, "after the copy");

        let mut phone = setup(&Home::new(dir.path().join("phone")), p, UnlockChoice::Separate, b"pin", false).unwrap();
        let Added::Joining { session: mut ps, .. } = add_vault(&mut phone, AddVault::JoinStore { store: &copy }, "Phone", b"").unwrap() else {
            panic!()
        };
        assert!(s.pending_requests().unwrap().is_empty(), "the request lies in the copy only");

        let FoundStore::Copy(v) = inspect_store(Some(&laptop), &copy).unwrap() else { panic!("expected another copy") };
        assert_eq!(v.store, old.locator);
        let hint = FoundStore::Copy(v.clone()).hint();
        assert!(hint.contains("another copy") && copy_message(&v).contains("same copy"), "{hint}");
        // The old add-vault result still says "already held" (it does not tell copies apart).
        assert!(matches!(add_vault(&mut laptop, AddVault::JoinStore { store: &copy }, "Laptop", b"").unwrap(), Added::AlreadyHeld(_)));

        drop(s);
        let (mut s, msg) = use_copy(&laptop, &v.local_id, &copy).unwrap();
        assert!(msg.contains("other devices"), "{msg}");
        assert_eq!(s.store_path(), copy.locator);
        assert!(s.alerts().is_empty(), "{:?}", s.alerts());
        assert_eq!(titles(&s), ["after the copy", "before the copy"], "nothing is lost by switching to an older copy");

        // Now the phone's request is visible and can be approved.
        let req = s.pending_requests().unwrap().into_iter().find(|r| r.name == "Phone").expect("request visible");
        s.approve_request(&req.id, pw).unwrap();
        assert!(ps.sync().unwrap().joined);
        assert_eq!(titles(&ps), ["after the copy", "before the copy"]);
        note(&mut ps, "from the phone");
        s.sync().unwrap();
        assert_eq!(titles(&s), ["after the copy", "before the copy", "from the phone"]);

        // The copy is this device's store now; the old folder is the other copy.
        assert!(matches!(inspect_store(Some(&laptop), &copy).unwrap(), FoundStore::Held(_)));
        assert!(matches!(inspect_store(Some(&laptop), &old).unwrap(), FoundStore::Copy(_)));
    }

    /// A copy from before a chain block, while the old location is gone: the device
    /// writes what it knows into the copy instead of taking the older chain (no rollback).
    #[test]
    fn an_older_copy_without_the_old_location_is_brought_up_to_date() {
        let dir = tempfile::tempdir().unwrap();
        let p = KdfProfile::insecure_test();
        let pw: &[u8] = b"master password";
        let (docs, usb) = (dir.path().join("docs"), dir.path().join("usb"));
        let (old, copy) = (StoreSpec::local(&docs).unwrap(), StoreSpec::local(&usb).unwrap());
        let mut laptop = setup(&Home::new(dir.path().join("laptop")), p, UnlockChoice::Separate, b"pin", false).unwrap();
        let Added::Created(mut s, _) = add_vault(&mut laptop, AddVault::Create { store: &old, name: "Test" }, "Laptop", pw).unwrap() else {
            panic!()
        };
        note(&mut s, "one");
        copy_store(&docs, &usb);
        // A second device joins through the old folder: block 1, the copy lacks it.
        let mut tablet = setup(&Home::new(dir.path().join("tablet")), p, UnlockChoice::Separate, b"pin", false).unwrap();
        let Added::Joining { session: mut ts, .. } = add_vault(&mut tablet, AddVault::JoinStore { store: &old }, "Tablet", b"").unwrap() else {
            panic!()
        };
        let req = s.pending_requests().unwrap().pop().unwrap();
        s.approve_request(&req.id, pw).unwrap();
        assert!(ts.sync().unwrap().joined);
        note(&mut s, "two");
        let (height, latest) = (s.height(), s.latest_block());
        assert_eq!(height, Some(1));
        drop(s);
        std::fs::rename(&docs, dir.path().join("unplugged")).unwrap();

        let FoundStore::Copy(v) = inspect_store(Some(&laptop), &copy).unwrap() else { panic!("expected another copy") };
        let (mut s, msg) = use_copy(&laptop, &v.local_id, &copy).unwrap();
        assert!(msg.contains("not reachable"), "{msg}");
        assert!(s.alerts().is_empty(), "{:?}", s.alerts());
        assert_eq!((s.height(), s.latest_block()), (height, latest), "the chain is not rolled back");
        assert_eq!(titles(&s), ["one", "two"]);
        assert!(s.sync().unwrap().new_alerts.is_empty());
        // The copy now has block 1: the tablet can follow by switching to it too.
        assert!(std::fs::read_dir(usb.join("chain")).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("1-")));
        ts.relocate(&copy).unwrap();
        assert!(ts.alerts().is_empty(), "{:?}", ts.alerts());
        assert_eq!(titles(&ts), ["one", "two"]);
    }

    #[test]
    fn security_actions_check_the_current_secret() {
        let dir = tempfile::tempdir().unwrap();
        let p = KdfProfile::insecure_test();
        let home = Home::new(dir.path().join("a"));
        let mut app = setup(&home, p, UnlockChoice::Separate, b"pin", false).unwrap();
        let Added::Created(mut s, _) = add_vault(&mut app, AddVault::Create { store: &StoreSpec::local(&dir.path().join("store")).unwrap(), name: "V" }, "Laptop", b"pw").unwrap() else {
            panic!()
        };
        assert!(matches!(check_current(&app, &s, SecurityAction::NewUnlock, b"wrong"), Err(Error::WrongPassword)));
        assert!(check_current(&app, &s, SecurityAction::LinkMaster, b"pw").is_ok());
        assert!(security(&mut app, &mut s, SecurityAction::NewUnlock, b"pin", b"new", b"other").is_err());
        security(&mut app, &mut s, SecurityAction::NewUnlock, b"pin", b"new", b"new").unwrap();
        assert!(App::open(&home, b"new", p).is_ok());
        security(&mut app, &mut s, SecurityAction::LinkMaster, b"pw", b"", b"").unwrap();
        security(&mut app, &mut s, SecurityAction::ChangeMaster, b"pw", b"pw2", b"pw2").unwrap();
        drop(app);
        assert!(App::open(&home, b"pw2", p).is_ok(), "the linked unlock secret follows the master password");
    }

    #[test]
    fn draft_edits_keep_concurrent_changes_and_roll_back_on_error() {
        let mut state = VaultState::empty("a", Hlc::ZERO);
        let mut clock = Clock::new([1; 8], Hlc::ZERO);
        let id = state.add_item(&mut clock, "login", "Opening title").unwrap();
        let old_tag = state.add_tag(&mut clock, "Old", "teal").unwrap();
        state.set_item_tags(&mut clock, &id, &["Old".into()]).unwrap();
        let baseline = [("Old".into(), old_tag)];
        let mut draft = ItemDraft {
            item: Some(id.clone()), template: "login".into(), title: "Opening title".into(),
            values: vec![DraftValue { name: "password".into(), value: Zeroizing::new(" \t".into()), kind: None, url: false }],
            removed: vec![], tags: vec!["Old".into(), "Mine".into()], new_tags: vec![],
        };
        state.set_title(&mut clock, &id, "New title").unwrap();
        state.set_value(&mut clock, &id, "notes", " updated \n\n", None).unwrap();
        state.set_value(&mut clock, &id, "Custom", "updated value", None).unwrap();
        state.set_item_tags(&mut clock, &id, &["Other".into()]).unwrap();
        state.save_draft_changes(&mut clock, &draft, "Opening title", &baseline, &[("c_custom".into(), FieldKind::Secret)]).unwrap();
        let item = state.item(&id).unwrap();
        assert_eq!(item.title.val, "New title");
        assert_eq!(item.field("notes").unwrap().value, " updated \n\n");
        assert_eq!(item.field("password").unwrap().value, " \t");
        let custom = item.field("c_custom").unwrap();
        assert_eq!((custom.value.as_str(), custom.kind), ("updated value", FieldKind::Secret));
        let mut tags: Vec<_> = item.tags.val.iter().filter_map(|id| state.tag_name(id)).collect();
        tags.sort_unstable();
        assert_eq!(tags, ["Mine", "Other"]);

        let before = item.clone();
        let timestamp = clock.last;
        draft.values[0].value = Zeroizing::new("replacement".into());
        draft.values.push(DraftValue { name: "totp".into(), value: Zeroizing::new("!".into()), kind: None, url: false });
        assert!(state.save_draft_changes(&mut clock, &draft, "Opening title", &baseline, &[]).is_err());
        assert_eq!(*state.item(&id).unwrap(), before);
        assert_eq!(clock.last, timestamp);
    }
}
