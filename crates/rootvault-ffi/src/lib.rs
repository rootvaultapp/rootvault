//! Rootvault core for the Android app (design.md §14), exported with UniFFI.
//!
//! One worker thread owns the installation (`App`), the open vault (`Session`) and the
//! unlock secret, as in the desktop app (design.md §9). Every exported call sends a job
//! to it and blocks until the job is done, so Kotlin calls these from a coroutine off the
//! main thread. Secret field values cross into the JVM only through [`Engine::field_value`]
//! and [`Engine::totp`], when the user reveals or copies them.

use std::sync::{mpsc, Arc, Mutex};
use std::thread;

use rootvault_core::audit;
use rootvault_core::export;
use rootvault_core::crypto::KdfProfile;
use rootvault_core::flows::{self, AddVault, Added, DraftValue, FoundStore, ItemDraft, UnlockChoice};
use rootvault_core::model::{FieldKind, Item, VaultState, eq_fold};
use rootvault_core::store::StoreSpec;
use rootvault_core::tpm::{self, Sealer, TpmBlob};
use rootvault_core::vault::{self as core_vault, ForkChoice, Status, UnlockLink};
use rootvault_core::{App, Error, Home, Session};
use zeroize::Zeroizing;

#[cfg(windows)]
mod browser;
#[cfg(windows)]
mod desktop;
mod generator;
mod paper;
#[cfg(windows)]
mod protect;
#[cfg(windows)]
mod scan;
#[cfg(windows)]
mod setup;
mod tls;
#[cfg(windows)]
mod update;
mod wifi;
#[cfg(windows)]
mod wlan;

uniffi::setup_scaffolding!();

// ---------------------------------------------------------------- errors

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RvError {
    #[error("wrong password")]
    WrongPassword,
    /// The vault store cannot be reached (network, server) right now.
    #[error("{msg}")]
    Offline { msg: String },
    /// The vault store rejected this device's login.
    #[error("{msg}")]
    Auth { msg: String },
    /// The input is not acceptable; the message says why.
    #[error("{msg}")]
    Invalid { msg: String },
    /// The vault is read-only because of a security alert.
    #[error("the vault is read-only until the security alert is handled")]
    ReadOnly,
    #[error("{msg}")]
    Other { msg: String },
}

impl From<Error> for RvError {
    fn from(e: Error) -> Self {
        match e {
            Error::WrongPassword => RvError::WrongPassword,
            Error::Unreachable(m) => RvError::Offline { msg: m },
            Error::Io(e) => RvError::Offline { msg: e.to_string() },
            Error::Auth(m) => RvError::Auth { msg: m },
            Error::Invalid(m) => RvError::Invalid { msg: m },
            Error::ReadOnly => RvError::ReadOnly,
            other => RvError::Other { msg: other.to_string() },
        }
    }
}

impl From<uniffi::UnexpectedUniFFICallbackError> for RvError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        RvError::Other { msg: e.reason }
    }
}

type R<T> = std::result::Result<T, RvError>;

/// What the texts call the device they are shown on.
#[cfg(not(windows))]
const DEVICE: &str = "phone";
#[cfg(windows)]
const DEVICE: &str = "computer";

fn holds_a_vault() -> RvError {
    RvError::Invalid {
        msg: format!("This place already holds a vault, so no new one can be created in it. To use that vault on this {DEVICE}, join it instead."),
    }
}

fn holds_no_vault() -> RvError {
    invalid("There is no vault here yet. Pick the place the vault's other devices use, or create a new vault.")
}

fn invalid(msg: &str) -> RvError {
    RvError::Invalid { msg: msg.into() }
}

// ---------------------------------------------------------------- platform sealer

/// A sealed object, stored in the keystore file (format.md §8).
#[derive(uniffi::Record)]
pub struct SealedBlob {
    pub private_part: Vec<u8>,
    pub public_part: Vec<u8>,
}

/// The hardware sealer of the phone (the Android Keystore), implemented in Kotlin.
/// `unseal` must fail with [`RvError::WrongPassword`] when `auth` does not match.
#[uniffi::export(with_foreign)]
pub trait PlatformSealer: Send + Sync {
    fn seal(&self, auth: Vec<u8>, secret: Vec<u8>) -> R<SealedBlob>;
    fn unseal(&self, blob: SealedBlob, auth: Vec<u8>) -> R<Vec<u8>>;
}

struct SealerAdapter(Arc<dyn PlatformSealer>);

fn core_err(e: RvError) -> Error {
    match e {
        RvError::WrongPassword => Error::WrongPassword,
        other => Error::Tpm(other.to_string()),
    }
}

impl Sealer for SealerAdapter {
    fn seal(&mut self, auth: &[u8; 32], secret: &[u8; 32]) -> rootvault_core::Result<TpmBlob> {
        let b = self.0.seal(auth.to_vec(), secret.to_vec()).map_err(core_err)?;
        Ok(TpmBlob { private: b.private_part, public: b.public_part })
    }

    fn unseal(&mut self, blob: &TpmBlob, auth: &[u8; 32]) -> rootvault_core::Result<rootvault_core::crypto::Key> {
        let blob = SealedBlob { private_part: blob.private.clone(), public_part: blob.public.clone() };
        let v = Zeroizing::new(self.0.unseal(blob, auth.to_vec()).map_err(core_err)?);
        let arr: [u8; 32] = v.as_slice().try_into().map_err(|_| Error::Tpm("the sealer returned a secret of the wrong size".into()))?;
        Ok(Zeroizing::new(arr))
    }
}

/// Install the phone's hardware sealer; new keystores are bound to it. Call once at
/// startup, before the first [`Engine`] call. Returns false when one was already set.
#[uniffi::export]
pub fn install_platform_sealer(sealer: Arc<dyn PlatformSealer>) -> bool {
    tpm::set_platform_sealer(Box::new(move || Ok(Box::new(SealerAdapter(sealer.clone())) as Box<dyn Sealer>)))
}

/// A folder the phone opens for the app (an Android Storage Access Framework tree),
/// implemented in Kotlin. `uri` is the `content://` tree; `dir` is one of `chain`,
/// `keys`, `snapshots`, `pending`. Throw [`RvError::Offline`] when the folder is gone
/// and [`RvError::Auth`] when the app lost access to it.
#[uniffi::export(with_foreign)]
pub trait PlatformFolder: Send + Sync {
    /// Names of the files in `dir` (empty when `dir` does not exist).
    fn list(&self, uri: String, dir: String) -> R<Vec<String>>;
    /// The file's bytes, or `None` when it does not exist.
    fn read(&self, uri: String, dir: String, name: String) -> R<Option<Vec<u8>>>;
    fn exists(&self, uri: String, dir: String, name: String) -> R<bool>;
    /// Create the file; `false` (and nothing written) when a file of that name exists.
    fn create(&self, uri: String, dir: String, name: String, bytes: Vec<u8>) -> R<bool>;
    /// Delete the file; a missing file is not an error.
    fn delete(&self, uri: String, dir: String, name: String) -> R<()>;
    /// Create the four directories (the folder must be empty or hold only them).
    fn init(&self, uri: String) -> R<()>;
    /// Whether the folder holds a store (its `chain` directory exists).
    fn is_store(&self, uri: String) -> R<bool>;
}

struct FolderBackend {
    uri: String,
    folder: Arc<dyn PlatformFolder>,
}

impl std::fmt::Debug for FolderBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FolderBackend({})", self.uri)
    }
}

fn folder_err(e: RvError) -> Error {
    match e {
        RvError::Offline { msg } => Error::Unreachable(msg),
        RvError::Auth { msg } => Error::Auth(msg),
        other => Error::Io(std::io::Error::other(other.to_string())),
    }
}

impl rootvault_core::store::Backend for FolderBackend {
    fn list(&self, dir: &str) -> rootvault_core::Result<Vec<String>> {
        self.folder.list(self.uri.clone(), dir.into()).map_err(folder_err)
    }

    fn get(&self, dir: &str, name: &str) -> rootvault_core::Result<rootvault_core::store::Fetched> {
        use rootvault_core::store::{Fetched, MAX_FILE_SIZE};
        Ok(match self.folder.read(self.uri.clone(), dir.into(), name.into()).map_err(folder_err)? {
            None => Fetched::Missing,
            Some(d) if d.len() as u64 > MAX_FILE_SIZE => Fetched::Bad(format!("{dir}/{name} is larger than {MAX_FILE_SIZE} bytes")),
            Some(d) => Fetched::Data(d),
        })
    }

    fn exists(&self, dir: &str, name: &str) -> rootvault_core::Result<bool> {
        self.folder.exists(self.uri.clone(), dir.into(), name.into()).map_err(folder_err)
    }

    fn put_new(&self, dir: &str, name: &str, bytes: &[u8]) -> rootvault_core::Result<bool> {
        if self.folder.create(self.uri.clone(), dir.into(), name.into(), bytes.to_vec()).map_err(folder_err)? {
            return Ok(true);
        }
        // Same rule as the other backends: an identical file is fine, a different one is not.
        match self.get(dir, name)? {
            rootvault_core::store::Fetched::Data(d) if d == bytes => Ok(false),
            _ => Err(Error::Exists(format!("{dir}/{name}"))),
        }
    }

    fn delete(&self, dir: &str, name: &str) -> rootvault_core::Result<()> {
        self.folder.delete(self.uri.clone(), dir.into(), name.into()).map_err(folder_err)
    }

    fn init(&self) -> rootvault_core::Result<()> {
        if self.folder.is_store(self.uri.clone()).map_err(folder_err)? {
            return Err(Error::Exists("a vault is already in this folder".into()));
        }
        self.folder.init(self.uri.clone()).map_err(folder_err)
    }

    fn open(&self) -> rootvault_core::Result<()> {
        if self.folder.is_store(self.uri.clone()).map_err(folder_err)? {
            Ok(())
        } else {
            Err(Error::NotFound("no vault in this folder".into()))
        }
    }

    /// The folder is on the phone; a sync tool (Syncthing) moves the files.
    fn remote(&self) -> bool {
        false
    }
}

/// Install the folder backend for `content://` store locations. Call once at startup.
#[uniffi::export]
pub fn install_platform_folder(folder: Arc<dyn PlatformFolder>) -> bool {
    rootvault_core::store::set_platform_folder(Box::new(move |uri| {
        Ok(Box::new(FolderBackend { uri: uri.to_string(), folder: folder.clone() }) as Box<dyn rootvault_core::store::Backend>)
    }))
}

// ---------------------------------------------------------------- records

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldType {
    Text,
    Secret,
    Url,
    Email,
    Totp,
    Multiline,
    Bool,
    Date,
}

impl From<FieldKind> for FieldType {
    fn from(k: FieldKind) -> Self {
        match k {
            FieldKind::Text => FieldType::Text,
            FieldKind::Secret => FieldType::Secret,
            FieldKind::Url => FieldType::Url,
            FieldKind::Email => FieldType::Email,
            FieldKind::Totp => FieldType::Totp,
            FieldKind::Multiline => FieldType::Multiline,
            FieldKind::Bool => FieldType::Bool,
            FieldKind::Date => FieldType::Date,
        }
    }
}

impl From<FieldType> for FieldKind {
    fn from(k: FieldType) -> Self {
        match k {
            FieldType::Text => FieldKind::Text,
            FieldType::Secret => FieldKind::Secret,
            FieldType::Url => FieldKind::Url,
            FieldType::Email => FieldKind::Email,
            FieldType::Totp => FieldKind::Totp,
            FieldType::Multiline => FieldKind::Multiline,
            FieldType::Bool => FieldKind::Bool,
            FieldType::Date => FieldKind::Date,
        }
    }
}

/// A change in the security settings (design.md §7).
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityChange {
    /// A separate unlock passphrase. `current` is the current unlock secret.
    NewUnlock,
    /// Unlock with the master password of the open vault. `current` is that password.
    LinkMaster,
    /// Change the master password of the open vault. `current` is the old one.
    ChangeMaster,
}

/// What the settings screen shows about unlocking.
#[derive(uniffi::Record, Clone, Debug)]
pub struct UnlockInfo {
    /// The unlock secret is the master password of the vault named `master_vault`.
    pub linked: bool,
    pub master_vault: String,
    /// The master password was changed on another device; this phone still unlocks
    /// with the old one.
    pub outdated: bool,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultStatus {
    Active,
    Joining,
    Revoked,
}

impl From<Status> for VaultStatus {
    fn from(s: Status) -> Self {
        match s {
            Status::Active => VaultStatus::Active,
            Status::Joining => VaultStatus::Joining,
            Status::Revoked => VaultStatus::Revoked,
        }
    }
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct VaultInfo {
    pub local_id: String,
    pub name: String,
    pub store: String,
    pub status: VaultStatus,
    /// The local state of this vault could not be read; the message says why.
    pub error: Option<String>,
}

/// One row of the item list. Never carries secret values.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub template: String,
    pub template_name: String,
    /// Username, else email, else empty.
    pub subtitle: String,
    pub username_key: Option<String>,
    pub url: String,
    pub tags: Vec<String>,
    pub has_totp: bool,
    pub has_password: bool,
    pub archived: bool,
    pub trashed: bool,
}

/// The search filter of the vault screen (`ops::ItemFilter`). No state picked shows
/// items in every state.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ItemFilterSpec {
    /// Items neither archived nor in the trash.
    pub active: bool,
    pub archived: bool,
    pub trash: bool,
    /// Template ids; an item of any of them matches (empty: any type).
    pub types: Vec<String>,
    /// Tag ids (empty: any tags).
    pub tags: Vec<String>,
    /// An item needs every tag in `tags`, else any one of them.
    pub all_tags: bool,
}

impl From<ItemFilterSpec> for rootvault_core::ops::ItemFilter {
    fn from(f: ItemFilterSpec) -> Self {
        rootvault_core::ops::ItemFilter {
            active: f.active,
            archived: f.archived,
            trash: f.trash,
            types: f.types.into_iter().collect(),
            tags: f.tags.into_iter().collect(),
            all_tags: f.all_tags,
        }
    }
}

/// The items a search and filter find. When none, how many match in the states the
/// filter leaves out, so the screen can offer to show them.
#[derive(uniffi::Record, Clone, Debug)]
pub struct FoundItems {
    pub items: Vec<ItemSummary>,
    pub elsewhere_active: u32,
    pub elsewhere_archived: u32,
    pub elsewhere_trash: u32,
}

/// What the filter can pick from: the item types the vault's items use, and its tags.
#[derive(uniffi::Record, Clone, Debug)]
pub struct FilterChoices {
    pub types: Vec<TypeChoice>,
    pub tags: Vec<TagView>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct TypeChoice {
    pub id: String,
    pub name: String,
}

/// What the vault screen shows.
#[derive(uniffi::Record, Clone, Debug)]
pub struct VaultView {
    pub local_id: String,
    pub name: String,
    pub store: String,
    pub device_name: String,
    pub status: VaultStatus,
    pub read_only: bool,
    /// Read-only because a newer Rootvault version changed the vault (not an alert):
    /// the app should ask the user to update.
    pub needs_update: bool,
    /// Local edits have not reached the store yet.
    pub unsynced: bool,
    /// Why the last sync failed, when it did.
    pub sync_error: Option<String>,
    pub alerts: Vec<AlertView>,
    /// Devices waiting for approval.
    pub pending_requests: u32,
    /// Live items (not in the trash), sorted by title.
    pub items: Vec<ItemSummary>,
    /// Changes whenever a Wi-Fi item does ([`Engine::wifi`]).
    pub wifi_mark: String,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertKind {
    /// Data or blocks disappeared from the store. Read-only until dismissed.
    Rollback,
    /// Two versions of the device list. Read-only until resolved.
    Fork,
    /// A file in the store failed verification.
    Tamper,
    /// This device was removed from the vault.
    Revoked,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct AlertView {
    pub id: u64,
    pub kind: AlertKind,
    pub message: String,
    /// Unix milliseconds.
    pub time: u64,
    /// The vault stays read-only until this alert is dismissed or resolved.
    pub blocks_writes: bool,
}

impl From<&core_vault::Alert> for AlertView {
    fn from(a: &core_vault::Alert) -> Self {
        AlertView {
            id: a.id,
            kind: match a.kind {
                core_vault::AlertKind::Rollback => AlertKind::Rollback,
                core_vault::AlertKind::Fork => AlertKind::Fork,
                core_vault::AlertKind::Tamper => AlertKind::Tamper,
                core_vault::AlertKind::Revoked => AlertKind::Revoked,
            },
            message: a.message.clone(),
            time: a.time,
            blocks_writes: a.blocks_writes(),
        }
    }
}

/// One version of the device list after a fork.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ForkBranchView {
    /// Who wrote the first block of this version.
    pub author: String,
    /// When its last block was written (Unix milliseconds).
    pub time: u64,
    /// Device names in this version.
    pub members: Vec<String>,
    /// This device is part of this version (only then can it keep it).
    pub member: bool,
    /// Changes in this version since the fork.
    pub blocks: u32,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct ForkView {
    pub height: u64,
    pub branches: Vec<ForkBranchView>,
}

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkResolution {
    /// Keep the version at this index of `ForkView.branches`.
    Keep { index: u32 },
    /// Devices added in either version stay; a revocation in either wins.
    Merge,
    /// "I did not make one of these changes": devices from before the fork, new master password.
    Compromised,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct FieldView {
    pub key: String,
    pub label: String,
    pub kind: FieldType,
    /// Hidden by default; the value comes from [`Engine::field_value`].
    pub sensitive: bool,
    /// The value of a field that is not sensitive; `None` for sensitive ones.
    pub value: Option<String>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct ItemDetail {
    pub id: String,
    pub title: String,
    pub template: String,
    pub template_name: String,
    pub tags: Vec<String>,
    pub archived: bool,
    /// In the trash: when it is deleted for good ("in 3 days"); `None` outside the trash.
    pub trash_note: Option<String>,
    pub conflict: bool,
    /// The title or a field has earlier versions ([`Engine::item_history`]).
    pub has_history: bool,
    pub fields: Vec<FieldView>,
    /// Android package names linked to the item for autofill.
    pub autofill_apps: Vec<String>,
    pub autofill_match: UriMatch,
}

/// One item in the trash. Never carries secret values.
#[derive(uniffi::Record, Clone, Debug)]
pub struct TrashedItem {
    pub id: String,
    pub title: String,
    pub template_name: String,
    pub subtitle: String,
    /// When it is deleted for good: "in 3 days", "within a day", …
    pub deleted_for_good: String,
}

/// The versions of an item's title or of one field, newest first (the current one first).
#[derive(uniffi::Record, Clone, Debug)]
pub struct ItemHistory {
    /// The field key; `None` for the title.
    pub key: Option<String>,
    pub label: String,
    pub entries: Vec<ItemVersion>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct ItemVersion {
    /// Identifies the version for [`Engine::item_history_value`] and [`Engine::put_back`].
    pub version: String,
    /// Unix milliseconds.
    pub time: u64,
    pub current: bool,
    /// This value lost an edit made at the same time on another device.
    pub lost: bool,
    /// The field did not exist in this version.
    pub removed: bool,
    pub sensitive: bool,
    /// The value, unless it is sensitive (then [`Engine::item_history_value`]) or removed.
    pub value: Option<String>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct TotpCode {
    pub code: String,
    pub seconds_left: u64,
}

/// A pairing code: the 3×3 emoji grid and the 15-letter string (design.md §8).
#[derive(uniffi::Record, Clone, Debug)]
pub struct PairingCode {
    pub emojis: Vec<String>,
    pub letters: String,
}

/// A device that asks to join this vault.
#[derive(uniffi::Record, Clone, Debug)]
pub struct DeviceRequest {
    pub id: String,
    pub name: String,
    pub code: PairingCode,
}

/// A device that belongs to the vault.
#[derive(uniffi::Record, Clone, Debug)]
pub struct Member {
    pub id: String,
    pub name: String,
    /// Unix milliseconds.
    pub added: u64,
    pub added_by: String,
    pub this_device: bool,
    /// Set for a printed paper backup.
    pub paper: Option<PaperMember>,
}

/// A paper backup in the device list.
#[derive(uniffi::Record, Clone, Debug)]
pub struct PaperMember {
    /// "needs the sheet + the key written on it + the master password from that day".
    pub summary: String,
    /// Why to print a new one; empty when it is up to date as far as this phone knows.
    pub hints: Vec<String>,
}

/// One change of the devices or the master password (a chain block), for the device
/// history.
#[derive(uniffi::Record, Clone, Debug)]
pub struct DeviceChange {
    pub height: u64,
    /// The block hash, shortened for display.
    pub hash: String,
    /// Unix milliseconds; `None` when this device cannot read the block.
    pub time: Option<u64>,
    /// "Pixel 8 added a device", or "(a change this device cannot read)".
    pub text: String,
}

/// A join without a shared store (QR codes or files): the request to show as an animated
/// QR code or to share as `rootvault-new-device.txt`.
#[derive(uniffi::Record, Clone, Debug)]
pub struct JoinRequest {
    pub bytes: Vec<u8>,
    pub frames: Vec<String>,
    pub code: PairingCode,
}

/// Who a request (scanned or from a file) comes from, and its emoji code.
#[derive(uniffi::Record, Clone, Debug)]
pub struct RequestInfo {
    pub name: String,
    pub code: PairingCode,
}

/// `rootvault-signin.txt` for the new device, and the second code both devices show.
#[derive(uniffi::Record, Clone, Debug)]
pub struct SigninFile {
    pub bytes: Vec<u8>,
    pub code: PairingCode,
}

#[derive(uniffi::Enum, Clone, Debug)]
pub enum QrJoin {
    Joined { joined: Joined },
    /// The vault is in a folder (a path on the other device): pick that folder on this
    /// phone and call `finish_qr` again with it.
    NeedsFolder { location: String },
}

#[derive(uniffi::Record, Clone, Copy, Debug)]
pub struct QrProgress {
    pub seen: u32,
    pub total: u32,
}

/// Collects the frames of an animated QR code (format.md §9) from camera reads.
#[derive(uniffi::Object)]
pub struct QrScanner(Mutex<rootvault_core::pairing::QrAssembler>);

#[uniffi::export]
impl QrScanner {
    #[uniffi::constructor]
    pub fn new() -> Arc<QrScanner> {
        Arc::new(QrScanner(Mutex::new(rootvault_core::pairing::QrAssembler::new())))
    }

    /// Add one read; the whole payload once every frame was seen.
    pub fn push(&self, text: String) -> R<Option<Vec<u8>>> {
        Ok(self.0.lock().map_err(|_| invalid("scanner broken"))?.push(&text)?)
    }

    pub fn progress(&self) -> QrProgress {
        let (seen, total) = self.0.lock().map(|a| a.progress()).unwrap_or((0, 0));
        QrProgress { seen: seen as u32, total: total as u32 }
    }
}

/// The texts of an animated QR code for `payload`, shown in a loop.
#[uniffi::export]
pub fn qr_frames(payload: Vec<u8>) -> Vec<String> {
    rootvault_core::pairing::qr_frames(&payload)
}

/// Who a request comes from and its emoji code (before approving it).
#[uniffi::export]
pub fn inspect_request(bytes: Vec<u8>) -> R<RequestInfo> {
    let (r, c) = Session::inspect_request_file(&bytes)?;
    Ok(RequestInfo { name: r.name, code: code(c) })
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct Joined {
    pub view: VaultView,
    pub message: String,
}

#[derive(uniffi::Enum, Clone, Debug)]
pub enum Opened {
    /// `notice`: a short message for the user, or empty (e.g. "This phone already uses
    /// this vault" when the picked folder holds a vault the phone has).
    Vault { view: VaultView, notice: String },
    /// This device waits for approval; show the code.
    /// `file`: a join without a shared store, waiting for a QR code or a sign-in file.
    Joining { code: Option<PairingCode>, file: bool },
    /// The picked store is another copy of a vault this phone uses elsewhere. Show
    /// `message` and let the user choose: [`Engine::resolve_copy`] with `true` uses the
    /// picked store from now on, `false` keeps the old location.
    Copy { name: String, old_location: String, message: String },
}

/// The open vault's store and its login on this phone (never the secret).
#[derive(uniffi::Record, Clone, Debug)]
pub struct StoreLogin {
    /// Where the store is, for showing.
    pub location: String,
    /// The store has a login with a password or secret this phone keeps.
    pub has_secret: bool,
    /// WebDAV user name or S3 access key (empty for SFTP: the user is in the address).
    pub user: String,
    /// SFTP with a password: fingerprint of the pinned server key.
    pub host_key: Option<String>,
}

/// An SSH server's host key: the OpenSSH key line that gets pinned and its SHA-256
/// fingerprint (as `ssh-keygen -l` prints it) for the user to compare.
#[derive(uniffi::Record, Clone, Debug)]
pub struct SshHostKey {
    pub key: String,
    pub fingerprint: String,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct LoginLabels {
    pub user: String,
    pub secret: String,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct TemplateFieldView {
    pub key: String,
    pub label: String,
    pub kind: FieldType,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct TemplateView {
    pub id: String,
    pub name: String,
    pub fields: Vec<TemplateFieldView>,
    /// A built-in type (cannot be changed or deleted).
    #[uniffi(default = false)]
    pub builtin: bool,
    /// Whether Watchtower rates the passwords of these items.
    #[uniffi(default = true)]
    pub check_passwords: bool,
}

/// One field of an item type in the type editor. `key` is `None` for a new field (it
/// gets a key from its label); existing fields keep theirs, so items keep their values.
#[derive(uniffi::Record, Clone, Debug)]
pub struct TypeFieldSpec {
    pub key: Option<String>,
    pub label: String,
    pub kind: FieldType,
}

/// Item types as a JSON file to share (docs/format.md §11).
#[derive(uniffi::Record, Clone, Debug)]
pub struct SharedTypesFile {
    /// A suggested file name, `<name>.rootvault-type.json`.
    pub file_name: String,
    pub json: String,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct DraftField {
    /// Field key, or the label of a new custom field.
    pub name: String,
    pub value: String,
    /// The kind of a new custom field; `None` for template and existing fields.
    #[uniffi(default = None)]
    pub kind: Option<FieldType>,
}

/// One Watchtower check with its findings.
#[derive(uniffi::Record, Clone, Debug)]
pub struct AuditGroup {
    pub title: String,
    pub advice: String,
    /// The online breach check (only after [`Engine::breach_check`]).
    pub breached: bool,
    pub findings: Vec<AuditFinding>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct AuditFinding {
    pub item: String,
    pub title: String,
    pub detail: String,
}

/// The offline Watchtower report (design.md §12): only checks with findings.
#[derive(uniffi::Record, Clone, Debug)]
pub struct AuditView {
    pub groups: Vec<AuditGroup>,
    /// Items and password fields looked at.
    pub items: u32,
    pub passwords: u32,
}

fn audit_group(check: audit::Check, findings: Vec<&audit::Finding>) -> AuditGroup {
    AuditGroup {
        title: check.title().into(),
        advice: check.advice().into(),
        breached: check == audit::Check::Breached,
        findings: findings.into_iter().map(|f| AuditFinding { item: f.item.clone(), title: f.title.clone(), detail: f.detail.clone() }).collect(),
    }
}

/// Export formats (design.md §11).
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    /// The `.rootvault` container, sealed with a passphrase.
    Encrypted,
    /// Rootvault JSON, not encrypted.
    Json,
    /// CSV, not encrypted; fields that do not fit are dropped.
    Csv,
}

impl From<ExportKind> for export::ExportFormat {
    fn from(k: ExportKind) -> Self {
        match k {
            ExportKind::Encrypted => export::ExportFormat::Encrypted,
            ExportKind::Json => export::ExportFormat::Json,
            ExportKind::Csv => export::ExportFormat::Csv,
        }
    }
}

/// A finished export: the file's bytes and what the user should be told.
#[derive(uniffi::Record, Clone, Debug)]
pub struct ExportResult {
    pub bytes: Vec<u8>,
    /// A suggested file name: `<vault>-<date>.<extension>`.
    pub file_name: String,
    pub mime_type: String,
    pub items: u32,
    /// Values a CSV file could not hold.
    pub dropped_fields: u32,
    /// CSV cells a spreadsheet may run as formulas.
    pub formula_cells: u32,
}

/// `<vault>-<date>.<extension>`, with nothing in it that a file system refuses.
fn export_file_name(vault: &str, kind: ExportKind, date: &str) -> String {
    let safe: String = vault.chars().map(|ch| if ch.is_alphanumeric() || ch == '-' || ch == '_' || ch == ' ' { ch } else { '-' }).collect();
    format!("{}-{date}.{}", safe.trim(), export::ExportFormat::from(kind).extension())
}

/// What to do before a trip in Travel Mode (design.md §6), one line each.
#[uniffi::export]
pub fn travel_checklist() -> Vec<String> {
    rootvault_core::travel::CHECKLIST.iter().map(|s| s.to_string()).collect()
}

/// Whether a file to import is an encrypted Rootvault export (ask for its passphrase).
#[uniffi::export]
pub fn is_encrypted_export(bytes: Vec<u8>) -> bool {
    export::is_encrypted(&bytes)
}

/// The sub-vault links of the open vault and the vaults it could link (design.md §6).
#[derive(uniffi::Record, Clone, Debug)]
pub struct LinksView {
    pub links: Vec<LinkView>,
    /// Other vaults on this phone that are not linked yet.
    pub linkable: Vec<VaultInfo>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct LinkView {
    pub id: String,
    pub name: String,
    pub store: String,
    /// This phone is already a member of the sub-vault.
    pub here: bool,
}

/// A tag of the vault.
#[derive(uniffi::Record, Clone, Debug)]
pub struct TagView {
    pub id: String,
    pub name: String,
    /// A palette name (`red`, `blue`, ...) or `#rrggbb`.
    pub color: String,
    /// Live items with this tag.
    pub items: u32,
}

/// An item form as the user left it.
#[derive(uniffi::Record, Clone, Debug)]
pub struct Draft {
    /// The item being edited; `None` creates one of `template`.
    pub item: Option<String>,
    pub template: String,
    /// Empty: taken from the URL.
    pub title: String,
    pub fields: Vec<DraftField>,
    pub tags: Vec<String>,
}

fn item_draft(draft: Draft) -> ItemDraft {
    ItemDraft {
        item: draft.item,
        template: draft.template,
        title: draft.title,
        values: draft
            .fields
            .into_iter()
            .map(|f| DraftValue { url: f.name == "url" || f.kind == Some(FieldType::Url), name: f.name, value: Zeroizing::new(f.value), kind: f.kind.map(Into::into) })
            .collect(),
        removed: Vec::new(),
        tags: draft.tags,
        new_tags: Vec::new(),
    }
}

/// Why the private key and the passphrase of an SSH key item do not fit together, as a
/// question before saving: the user can save anyway.
#[derive(uniffi::Record, Clone, Debug)]
pub struct KeyWarning {
    pub title: String,
    pub message: String,
}

/// An edit form's starting state, read together on the worker.
#[derive(uniffi::Record)]
pub struct ItemEditView {
    pub title: String,
    pub fields: Vec<FieldView>,
    pub tags: Vec<TagView>,
    pub selected_tag_ids: Vec<String>,
}

/// Explicit edits relative to the form as opened. Draft fields contain only changed
/// values and Draft tags contain only newly typed tag names when this is present.
#[derive(uniffi::Record, Clone, Debug)]
pub struct DraftChanges {
    pub original_title: String,
    pub removed_fields: Vec<String>,
    pub added_tag_ids: Vec<String>,
    pub removed_tag_ids: Vec<String>,
}

// ---------------------------------------------------------------- free functions

/// The two login labels a store address needs (WebDAV: user name and password, S3:
/// access key and secret), or `None` when it needs none or does not parse yet.
#[uniffi::export]
pub fn store_login_labels(location: String) -> Option<LoginLabels> {
    flows::store_login_labels(location.trim()).map(|(u, s)| LoginLabels { user: u.into(), secret: s.into() })
}

// ---------------------------------------------------------------- autofill matching

/// An item that fits a login form: `website` when its address matches the page under the
/// item's rule or the app is linked to it (`app`); otherwise only its site name appears in
/// the app's package name (a guess). `verified`: a guess the item's website confirmed by
/// naming the app in its Digital Asset Links file (`website` is then set too).
#[derive(uniffi::Record, Clone, Debug)]
pub struct AutofillMatch {
    pub id: String,
    pub website: bool,
    pub app: bool,
    pub verified: bool,
}

/// How an item's website is compared with the page of a login form.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum UriMatch {
    /// The same registrable domain (`login.example.com` fits `example.com`).
    Domain,
    /// Exactly the same host name.
    Host,
    /// Never offered for autofill.
    Never,
}

impl From<rootvault_core::model::UriMatch> for UriMatch {
    fn from(m: rootvault_core::model::UriMatch) -> Self {
        use rootvault_core::model::UriMatch as M;
        match m {
            M::Domain => UriMatch::Domain,
            M::Host => UriMatch::Host,
            M::Never => UriMatch::Never,
        }
    }
}

impl From<UriMatch> for rootvault_core::model::UriMatch {
    fn from(m: UriMatch) -> Self {
        match m {
            UriMatch::Domain => Self::Domain,
            UriMatch::Host => Self::Host,
            UriMatch::Never => Self::Never,
        }
    }
}

/// Credentials to fill into a login form.
#[derive(uniffi::Record, Clone, Debug)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

// ---------------------------------------------------------------- Nextcloud login

/// Nextcloud Login Flow v2: the user approves Rootvault in the browser and the server
/// hands out an app password for this phone. The app password stays in Rust; Kotlin only
/// sees the login page and the account name.
#[derive(uniffi::Object)]
pub struct NextcloudLogin {
    login: rootvault_core::store::NextcloudLogin,
    account: Mutex<Option<rootvault_core::store::NextcloudAccount>>,
}

#[uniffi::export]
impl NextcloudLogin {
    /// Start a login on `server` (e.g. `cloud.example.com`). Network call: not on the
    /// main thread.
    #[uniffi::constructor]
    pub fn start(server: String) -> R<Arc<Self>> {
        let login = rootvault_core::store::nextcloud_login_start(server.trim())?;
        Ok(Arc::new(NextcloudLogin { login, account: Mutex::new(None) }))
    }

    /// The page to open in the browser.
    pub fn login_url(&self) -> String {
        self.login.login_url.clone()
    }

    /// Whether the user approved the login; returns the account name once done.
    pub fn poll(&self) -> R<Option<String>> {
        let mut acc = self.account.lock().map_err(|_| invalid("poisoned"))?;
        if acc.is_none() {
            *acc = rootvault_core::store::nextcloud_login_poll(&self.login)?;
        }
        Ok(acc.as_ref().map(|a| format!("{} on {}", a.login_name, a.server.trim_start_matches("https://"))))
    }
}

impl NextcloudLogin {
    fn spec(&self, folder: &str) -> R<StoreSpec> {
        let acc = self.account.lock().map_err(|_| invalid("poisoned"))?;
        let a = acc.as_ref().ok_or_else(|| invalid("log in to Nextcloud first"))?;
        Ok(a.spec(folder)?)
    }
}

// ---------------------------------------------------------------- the worker

struct Core {
    home: Home,
    profile: KdfProfile,
    app: Option<App>,
    session: Option<Session>,
    /// The unlock secret, when the keystore was opened with it (not after a quick
    /// unlock): linking the master password after a join needs it.
    unlock: Option<Zeroizing<String>>,
    sync_error: Option<String>,
    /// The last sync failed because the store could not be reached, not for another reason.
    #[cfg_attr(not(windows), allow(dead_code))]
    sync_offline: bool,
    /// A picked store that is another copy of a held vault, waiting for the user's choice:
    /// the vault's local id and the picked store.
    pending_copy: Option<(String, StoreSpec)>,
    /// A checked sign-in file, waiting for the user to compare its code.
    pending_signin: Option<core_vault::PendingSignin>,
    /// The keystore was made in this run and not locked since, see `Engine::undo_setup`.
    #[cfg_attr(not(windows), allow(dead_code))]
    fresh: bool,
    /// A new paper backup on the screen.
    making: Option<paper::Making>,
    /// A paper backup being restored.
    paper: flows::PaperRestore,
    #[cfg(windows)]
    wlan: wlan::Runtime,
}

/// A store location in words a phone user recognises: a folder chosen with the system
/// picker (`content://…/tree/primary%3ASync%2FRootvault`) becomes "the folder Sync/Rootvault
/// on this phone" or "… on the USB stick or memory card"; anything else stays as it is.
#[uniffi::export]
pub fn friendly_location(locator: &str) -> String {
    let Some(rest) = locator.strip_prefix("content://") else { return flows::display_location(locator) };
    let Some(tree) = rest.split("/tree/").nth(1) else { return "the chosen folder".into() };
    let id = percent_decode(tree.split('/').next().unwrap_or(tree));
    let (volume, path) = id.split_once(':').unwrap_or(("", id.as_str()));
    let path = if path.is_empty() { "the main folder".to_string() } else { format!("the folder {path}") };
    match volume {
        "primary" | "home" | "" => format!("{path} on this {DEVICE}"),
        _ => format!("{path} on the USB stick or memory card"),
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Core {
    fn set_session(&mut self, session: Option<Session>) {
        self.pending_signin = None;
        if let (Some(app), Some(s)) = (self.app.as_mut(), &session) {
            // Only a convenience: the vault opens without it too.
            let _ = app.remember_vault(s.local_id());
        }
        self.session = session;
    }

    fn lock(&mut self) {
        self.set_session(None);
        self.pending_copy = None;
        self.making = None;
        self.paper = Default::default();
        #[cfg(windows)]
        {
            self.wlan = Default::default();
        }
        self.app = None;
        self.unlock = None;
        self.sync_error = None;
        self.fresh = false;
    }

    /// `folder`: where this device finds a vault that is in a folder.
    fn finish_qr(&mut self, payload: &[u8], folder: Option<StoreSpec>) -> R<QrJoin> {
        let s = self.session.as_ref().ok_or_else(|| invalid("no join is open"))?;
        let named = s.qr_signin_store(payload)?;
        // A folder path belongs to the other device; Android reaches folders only through one
        // the user picks.
        if folder.is_none() && named.kind()? == rootvault_core::store::StoreKind::Local {
            return Ok(QrJoin::NeedsFolder { location: friendly_location(&named.locator) });
        }
        let p = s.open_qr_signin(payload, folder.as_ref())?;
        self.session.as_mut().ok_or_else(|| invalid("no join is open"))?.confirm_signin(p)?;
        Ok(QrJoin::Joined { joined: self.joined()? })
    }

    fn app(&mut self) -> R<&mut App> {
        self.app.as_mut().ok_or_else(|| invalid("locked"))
    }

    fn session(&mut self) -> R<&mut Session> {
        let s = self.session.as_mut().ok_or_else(|| invalid("no vault is open"))?;
        // Edits stay on the phone and the app's background sync uploads them, so saving
        // never waits for the network (design.md §14 "Edits").
        s.defer_uploads(true);
        Ok(s)
    }

    /// A second session of the open vault for a sync on another thread, so this worker keeps
    /// answering while the store is slow. `None`: sync here (no vault file to open twice).
    fn side_session(&mut self) -> R<Option<Session>> {
        let s = self.session()?;
        if s.is_ephemeral() {
            return Ok(None);
        }
        let local_id = s.local_id().to_string();
        let Some(app) = self.app.as_ref() else { return Ok(None) };
        Ok(Some(app.open_vault(&local_id)?))
    }

    /// Take over what a side session's sync wrote: read the phone's copy again and note
    /// whether the store was reachable.
    fn after_side_sync(&mut self, local_id: &str, r: rootvault_core::Result<rootvault_core::vault::SyncReport>, requests: u32) -> R<VaultView> {
        let s = self.session()?;
        if s.local_id() != local_id {
            // Another vault was opened meanwhile; the caller drops this view.
            return self.view();
        }
        s.reload()?;
        let pending = s.is_unsynced();
        self.sync_error = r.as_ref().err().map(ToString::to_string);
        self.sync_offline = r.as_ref().is_err_and(unreachable_store);
        if let Err(e) = r {
            if !pending && !core_vault::is_offline(&e) {
                return Err(e.into());
            }
        }
        let mut v = self.view_with(false)?;
        v.pending_requests = requests;
        Ok(v)
    }

    fn state(&self) -> R<&VaultState> {
        self.session.as_ref().and_then(|s| s.state()).ok_or_else(|| invalid("no vault is open"))
    }

    fn view(&self) -> R<VaultView> {
        self.view_with(true)
    }

    /// The vault view; without `requests` it reads only this phone's copy (the join
    /// requests are listed in the store, and the next sync's view counts them).
    fn view_with(&self, requests: bool) -> R<VaultView> {
        let s = self.session.as_ref().ok_or_else(|| invalid("no vault is open"))?;
        let items = match s.state() {
            Some(st) => summaries(st),
            None => Vec::new(),
        };
        Ok(VaultView {
            local_id: s.local_id().to_string(),
            name: s.name().to_string(),
            store: s.store_path().to_string(),
            device_name: s.device_name(),
            status: s.status().into(),
            read_only: s.is_read_only(),
            needs_update: s.needs_update(),
            unsynced: s.is_unsynced(),
            sync_error: s.pending_upload_reason().or_else(|| self.sync_error.clone()),
            alerts: s.alerts().iter().map(AlertView::from).collect(),
            pending_requests: if requests { s.pending_requests().map(|r| r.len() as u32).unwrap_or(0) } else { 0 },
            items,
            wifi_mark: s.state().map(|st| rootvault_core::wifi::vault_mark(st).to_hex()).unwrap_or_default(),
        })
    }

    /// Keep the sync failure in the view while edits are safely queued on the phone.
    fn sync(&mut self) -> R<()> {
        let s = self.session()?;
        let result = s.sync();
        let pending = s.is_unsynced();
        self.sync_error = result.as_ref().err().map(ToString::to_string);
        self.sync_offline = result.as_ref().is_err_and(unreachable_store);
        match result {
            Err(e) if !pending && !core_vault::is_offline(&e) => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Look at the picked store before creating or joining, as the desktop does
    /// (design.md §10 "Picking a store"): a vault this phone holds there is opened, another
    /// copy of a held vault asks which copy to use, and a store that does not fit the
    /// action is explained. `None`: go ahead with the action.
    fn inspect(&mut self, store: &StoreSpec, joining: bool) -> R<Option<Opened>> {
        self.pending_copy = None;
        let found = match flows::inspect_store(Some(self.app()?), store) {
            Ok(f) => f,
            Err(e) if store.is_local() => return Err(e.into()),
            // Not reachable or not readable yet: the action itself reports it.
            Err(_) => return Ok(None),
        };
        match found {
            FoundStore::Held(v) => {
                let s = self.app()?.open_vault(&v.local_id)?;
                self.set_session(Some(s));
                self.sync_error = None;
                let notice = if v.name.is_empty() {
                    format!("This {DEVICE} already uses this vault. It was opened.")
                } else {
                    format!("This {DEVICE} already uses “{}”. It was opened.", v.name)
                };
                self.opened_with(notice).map(Some)
            }
            FoundStore::Copy(v) => {
                let (old, nice) = (flows::display_location(&v.store), friendly_location(&v.store));
                let message = flows::copy_message(&v).replace(&old, &nice);
                if v.status == Status::Joining {
                    return Err(RvError::Invalid { msg: message });
                }
                self.pending_copy = Some((v.local_id.clone(), store.clone()));
                Ok(Some(Opened::Copy { name: v.name, old_location: nice, message }))
            }
            FoundStore::Joinable if !joining => Err(holds_a_vault()),
            FoundStore::Empty if joining => Err(holds_no_vault()),
            _ => Ok(None),
        }
    }

    fn create(&mut self, store: &StoreSpec, name: &str, device: &str, master: &str) -> R<Opened> {
        if let Some(o) = self.inspect(store, false)? {
            return Ok(o);
        }
        let app = self.app()?;
        match flows::add_vault(app, AddVault::Create { store, name: name.trim() }, device.trim(), master.as_bytes())? {
            Added::Created(s, _) => {
                self.set_session(Some(s));
                // The status line belongs to the new vault, not to the one open before.
                self.sync_error = None;
                Ok(Opened::Vault { view: self.view()?, notice: String::new() })
            }
            _ => Err(invalid("unexpected result")),
        }
    }

    fn join(&mut self, store: &StoreSpec, device: &str) -> R<Opened> {
        if let Some(o) = self.inspect(store, true)? {
            return Ok(o);
        }
        let app = self.app()?;
        match flows::add_vault(app, AddVault::JoinStore { store }, device.trim(), b"")? {
            Added::Joining { session, code: k, .. } => {
                self.set_session(Some(session));
                Ok(Opened::Joining { code: Some(code(k)), file: false })
            }
            // inspect() handles a held vault; only a race (another app process) lands here.
            Added::AlreadyHeld(v) => {
                let s = self.app()?.open_vault(&v.local_id)?;
                self.set_session(Some(s));
                self.opened()
            }
            Added::Created(..) => Err(invalid("unexpected result")),
        }
    }

    fn return_from_travel(&mut self, store: &StoreSpec, master: &str) -> R<Opened> {
        let master = Zeroizing::new(master.to_string());
        let (s, _) = self.app()?.return_from_travel(store.clone(), master.as_bytes())?;
        self.set_session(Some(s));
        self.sync_error = None;
        self.opened_local()
    }

    /// The content of an export file, after checking the master password.
    fn export(&mut self, master: String, query: &str, tag: Option<&str>, kind: ExportKind, passphrase: Option<String>) -> R<(Zeroizing<Vec<u8>>, export::ExportReport)> {
        let master = Zeroizing::new(master);
        let passphrase = passphrase.map(Zeroizing::new);
        let s = self.session()?;
        s.verify_master_password(master.as_bytes())?;
        if kind == ExportKind::Encrypted && passphrase.as_ref().is_none_or(|p| p.is_empty()) {
            return Err(invalid("choose a passphrase for the file"));
        }
        Ok(s.export(query, tag, kind.into(), passphrase.as_ref().map(|p| p.as_bytes()))?)
    }

    fn import(&mut self, bytes: &[u8], passphrase: Option<String>) -> R<String> {
        let passphrase = passphrase.map(Zeroizing::new);
        let (file, source) = export::read(bytes, passphrase.as_ref().map(|p| p.as_bytes()))?;
        let r = self.session()?.import(&file)?;
        let mut msg = format!("Read {} item(s) from a {}. Added {}; skipped {} already in the vault.", file.items.len(), source.name(), r.added, r.duplicates);
        if r.new_tags + r.new_types > 0 {
            msg.push_str(&format!(" New: {} tag(s), {} item type(s).", r.new_tags, r.new_types));
        }
        if r.adjusted > 0 {
            msg.push_str(&format!(" {} value(s) could not be stored as given and were kept as text.", r.adjusted));
        }
        Ok(msg)
    }

    /// Finish linking once the joined vault and the typed unlock secret are both available.
    fn finish_join_unlock(&mut self) -> Option<String> {
        let (app, session, secret) = (self.app.as_mut()?, self.session.as_ref()?, self.unlock.as_ref()?);
        if session.status() != Status::Active || app.unlock_link().ok() != Some(UnlockLink::Pending) {
            return None;
        }
        Some(flows::finish_join(app, session, secret.as_bytes()))
    }

    fn joined(&mut self) -> R<Joined> {
        self.pending_signin = None;
        let message = self.finish_join_unlock().unwrap_or_else(|| {
            format!("Joined {:?}.", self.session.as_ref().map(Session::name).unwrap_or_default())
        });
        Ok(Joined { view: self.view()?, message })
    }

    fn opened(&mut self) -> R<Opened> {
        self.opened_with(String::new())
    }

    fn opened_with(&mut self, notice: String) -> R<Opened> {
        let s = self.session.as_ref().ok_or_else(|| invalid("no vault is open"))?;
        if s.status() == Status::Joining || waiting_for_first_snapshot(s) {
            return Ok(Opened::Joining { code: s.join_code().map(code), file: s.is_file_join() });
        }
        self.sync()?;
        let notice = self.finish_join_unlock().unwrap_or(notice);
        Ok(Opened::Vault { view: self.view()?, notice })
    }

    /// The open vault from the copy on this phone, without reaching the store: unlocking
    /// or switching shows the items at once and the app syncs right after (design.md §14).
    fn opened_local(&mut self) -> R<Opened> {
        let s = self.session.as_ref().ok_or_else(|| invalid("no vault is open"))?;
        if s.status() == Status::Joining || waiting_for_first_snapshot(s) {
            return Ok(Opened::Joining { code: s.join_code().map(code), file: s.is_file_join() });
        }
        let notice = self.finish_join_unlock().unwrap_or_default();
        Ok(Opened::Vault { view: self.view_with(false)?, notice })
    }
}

/// Not reachable right now, as opposed to a refused login (`is_offline` counts that too).
fn unreachable_store(e: &Error) -> bool {
    core_vault::is_offline(e) && !matches!(e, Error::Auth(_))
}

fn waiting_for_first_snapshot(s: &Session) -> bool {
    s.status() == Status::Active && s.state().is_none() && s.alerts().is_empty()
}

fn code(c: rootvault_core::pairing::Code) -> PairingCode {
    PairingCode { emojis: c.emojis.iter().map(|e| e.to_string()).collect(), letters: c.letters.clone() }
}

fn field_value(i: &Item, key: &str) -> String {
    i.field(key).map(|f| f.value.clone()).unwrap_or_default()
}

/// An item's tag names (the item stores tag ids), sorted.
fn tag_names(st: &VaultState, i: &Item) -> Vec<String> {
    let mut v: Vec<String> = i.tags.val.iter().filter_map(|t| st.tag_name(t)).map(str::to_string).collect();
    v.sort_by_key(|n| n.to_lowercase());
    v
}

fn tag_name(st: &VaultState, id: &str) -> Result<String, Error> {
    st.tags.get(id).and_then(|r| r.val.as_ref()).map(|t| t.name.clone()).ok_or_else(|| Error::NotFound("this tag is gone".into()))
}

fn tag_views(st: &VaultState) -> Vec<TagView> {
    let counts = st.tag_counts();
    st.live_tags()
        .into_iter()
        .map(|(id, t)| TagView {
            id: id.to_string(),
            name: t.name.clone(),
            color: t.color.clone(),
            items: counts.get(id).copied().unwrap_or(0) as u32,
        })
        .collect()
}

fn field_views(i: &Item, for_edit: bool) -> Vec<FieldView> {
    i.live_fields()
        .into_iter()
        .map(|(key, f)| FieldView {
            key: key.to_string(),
            label: f.label.clone(),
            kind: f.kind.into(),
            sensitive: f.kind.is_sensitive(),
            value: (for_edit || !f.kind.is_sensitive()).then(|| f.value.clone()),
        })
        .collect()
}

fn summaries(st: &VaultState) -> Vec<ItemSummary> {
    let mut v: Vec<ItemSummary> = st.items.iter().filter(|(_, i)| !i.is_trashed()).map(|(id, i)| summary(st, id, i)).collect();
    v.sort_by_key(|a| a.title.to_lowercase());
    v
}

fn summary(st: &VaultState, id: &str, i: &Item) -> ItemSummary {
    let fields = i.live_fields();
    let subtitle = i.public_login_name().unwrap_or_default().to_owned();
    let url = fields.iter().find(|(k, f)| !f.kind.is_sensitive() && (*k == "url" || f.kind == FieldKind::Url)).map(|(_, f)| f.value.clone()).unwrap_or_default();
    ItemSummary {
        id: id.to_owned(),
        title: i.title.val.clone(),
        template: i.template.clone(),
        template_name: st.template_name(&i.template),
        subtitle,
        username_key: ["username", "email"].into_iter().find(|k| i.field(k).is_some_and(|f| !f.value.is_empty())).map(str::to_owned),
        url,
        tags: tag_names(st, i),
        has_totp: fields.iter().any(|(_, f)| f.kind == FieldKind::Totp),
        has_password: i.field("password").is_some(),
        archived: i.archived.val,
        trashed: i.is_trashed(),
    }
}

/// The search of the vault screen, as on the desktop (`VaultState::filter_items`).
fn find_items(st: &VaultState, query: &str, filter: ItemFilterSpec) -> FoundItems {
    let filter: rootvault_core::ops::ItemFilter = filter.into();
    let items: Vec<ItemSummary> = st.filter_items(query, &filter).into_iter().map(|(id, i)| summary(st, id, i)).collect();
    let count = |on: bool, active, archived, trash| {
        if on || !items.is_empty() {
            return 0;
        }
        let f = rootvault_core::ops::ItemFilter { active, archived, trash, ..filter.clone() };
        st.filter_items(query, &f).len() as u32
    };
    FoundItems {
        elsewhere_active: count(filter.active, true, false, false),
        elsewhere_archived: count(filter.archived, false, true, false),
        elsewhere_trash: count(filter.trash, false, false, true),
        items,
    }
}

type Job = Box<dyn FnOnce(&mut Core) + Send>;

/// The installation on this phone. All methods block until the worker has done the job.
#[derive(uniffi::Object)]
pub struct Engine {
    tx: Mutex<mpsc::Sender<Job>>,
    home: Home,
    /// SFTP host keys the user confirmed in this run, by `host:port`
    /// ([`Engine::trust_host_key`]); a store form for that server pins it.
    host_keys: Mutex<Vec<(String, String)>>,
    /// Digital Asset Links files by domain: when fetched, the file (`None`: the site has
    /// none or the fetch failed) and how long it counts.
    asset_links: Mutex<AssetLinksCache>,
}

type AssetLinksCache = std::collections::HashMap<String, (std::time::Instant, Option<Vec<u8>>, std::time::Duration)>;

/// How long a fetched asset links file is used before it is fetched again; a failed fetch
/// is tried again sooner.
const ASSET_LINKS_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
const ASSET_LINKS_RETRY: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// `host:port` of an `sftp://` address, `None` for other kinds.
fn sftp_server(location: &str) -> R<Option<String>> {
    Ok(match rootvault_core::store::Locator::parse(location)? {
        rootvault_core::store::Locator::Sftp { host, port, .. } => Some(format!("{host}:{}", port.unwrap_or(22))),
        _ => None,
    })
}

impl Engine {
    /// A store from form values; an `sftp://` address with a password pins the host key
    /// the user confirmed for that server.
    fn store_from_form(&self, location: &str, user: &str, secret: &str) -> R<StoreSpec> {
        let location = location.trim();
        match sftp_server(location)? {
            Some(server) if !secret.is_empty() => {
                let keys = self.host_keys.lock().map_err(|_| invalid("poisoned"))?;
                let key = keys.iter().find(|(s, _)| *s == server).map(|(_, k)| k.clone());
                let key = key.ok_or_else(|| invalid("check the server's host key first"))?;
                Ok(flows::sftp_store_from_form(location, secret, &key)?)
            }
            _ => Ok(flows::store_from_form(location, user, secret)?),
        }
    }

    /// Whether the asset links file of `domain` names the app; the file (or its absence)
    /// is cached in memory only, so the list of sites never lands on disk unencrypted.
    fn site_names_app(&self, domain: &str, package: &str, certs: &[String]) -> bool {
        let now = std::time::Instant::now();
        let cached = self.asset_links.lock().ok().and_then(|m| m.get(domain).cloned());
        let file = match cached {
            Some((at, file, ttl)) if now.duration_since(at) < ttl => file,
            _ => {
                let (file, ttl) = match rootvault_core::assetlinks::fetch(domain) {
                    Ok(f) => (f, ASSET_LINKS_TTL),
                    Err(_) => (None, ASSET_LINKS_RETRY),
                };
                if let Ok(mut m) = self.asset_links.lock() {
                    m.insert(domain.to_string(), (now, file.clone(), ttl));
                }
                file
            }
        };
        file.is_some_and(|f| rootvault_core::assetlinks::names_app(&f, package, certs))
    }

    fn call<T: Send + 'static>(&self, f: impl FnOnce(&mut Core) -> T + Send + 'static) -> R<T> {
        let (tx, rx) = mpsc::sync_channel(1);
        let job: Job = Box::new(move |core| {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(core)));
            let _ = tx.send(r);
        });
        self.tx.lock().map_err(|_| invalid("worker gone"))?.send(job).map_err(|_| invalid("worker gone"))?;
        match rx.recv() {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(p)) => {
                let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
                Err(RvError::Other { msg: format!("internal error: {msg}") })
            }
            Err(_) => Err(invalid("worker gone")),
        }
    }

    fn apply_item_draft(&self, draft: Draft, changes: Option<DraftChanges>, new_tags: Vec<(String, String)>) -> R<String> {
        self.call(move |c| {
            let mut d = item_draft(draft);
            d.new_tags = new_tags;
            let s = c.session()?;
            let id = s.edit(|st, clk| {
                let Some(changes) = changes else {
                    return st.save_draft(clk, &d);
                };
                d.removed = changes.removed_fields;
                let new_tag_names = std::mem::take(&mut d.tags);
                let colors = std::mem::take(&mut d.new_tags);
                let id = st.save_draft_changes(clk, &d, &changes.original_title, &[], &[])?;
                if changes.added_tag_ids.is_empty() && changes.removed_tag_ids.is_empty() && new_tag_names.is_empty() {
                    return Ok(id);
                }
                let mut tags = st.item(&id)?.tags.val.clone();
                tags.retain(|tag| !changes.removed_tag_ids.contains(tag));
                tags.extend(changes.added_tag_ids.into_iter().filter(|tag| st.tag_name(tag).is_some()));
                for name in new_tag_names {
                    let tag = match st.tag_by_name(&name) {
                        Some(tag) => tag.to_string(),
                        None => {
                            let color = colors.iter().find(|(n, _)| eq_fold(n, &name)).map_or(st.next_tag_color(), |(_, color)| color);
                            st.add_tag(clk, &name, color)?
                        }
                    };
                    tags.push(tag);
                }
                tags.sort();
                tags.dedup();
                let item = st.items.get_mut(&id).expect("draft item exists");
                if item.tags.val != tags {
                    item.tags.set(tags, clk.tick());
                }
                Ok(id)
            })?;
            Ok(id)
        })?
    }

}

#[uniffi::export]
impl Engine {
    /// `home_dir`: the app's private directory for Rootvault. `fast_kdf` uses tiny
    /// Argon2id parameters and must only be set by tests.
    #[uniffi::constructor]
    pub fn new(home_dir: String, fast_kdf: bool) -> Arc<Self> {
        let home = Home::new(home_dir);
        let profile = if fast_kdf { KdfProfile::insecure_test() } else { KdfProfile::standard() };
        let (tx, rx) = mpsc::channel::<Job>();
        let core = Core { home: home.clone(), profile, app: None, session: None, unlock: None, sync_error: None, sync_offline: false, pending_copy: None, pending_signin: None, fresh: false, making: None, paper: Default::default(), #[cfg(windows)] wlan: Default::default() };
        thread::Builder::new()
            .name("rootvault-core".into())
            // ML-DSA keeps large values on the stack.
            .stack_size(32 * 1024 * 1024)
            .spawn(move || {
                let mut core = core;
                while let Ok(job) = rx.recv() {
                    job(&mut core);
                }
                core.lock();
            })
            .expect("cannot start the worker thread");
        Arc::new(Engine { tx: Mutex::new(tx), home, host_keys: Mutex::new(Vec::new()), asset_links: Mutex::new(Default::default()) })
    }

    /// The server key of an `sftp://` store address, for the user to compare before
    /// [`Engine::trust_host_key`]. Connects without logging in; blocks on the network.
    pub fn sftp_host_key(&self, location: String) -> R<SshHostKey> {
        let k = rootvault_core::store::sftp_host_key(location.trim())?;
        Ok(SshHostKey { key: k.key, fingerprint: k.fingerprint })
    }

    /// The user confirmed `key` for the server of `location`: store forms with an SSH
    /// password for that server pin it from now on (in this run of the app).
    pub fn trust_host_key(&self, location: String, key: String) -> R<()> {
        rootvault_core::store::ssh_fingerprint(&key)?;
        let server = sftp_server(location.trim())?.ok_or_else(|| invalid("not an sftp:// address"))?;
        let mut keys = self.host_keys.lock().map_err(|_| invalid("poisoned"))?;
        keys.retain(|(s, _)| *s != server);
        keys.push((server, key.trim().to_string()));
        Ok(())
    }

    pub fn is_set_up(&self) -> bool {
        self.home.is_set_up()
    }

    /// Whether the unlock secret is the master password (only changes the prompt label).
    pub fn unlock_is_master(&self) -> bool {
        self.home.settings().map(|s| s.unlock_is_master).unwrap_or(false)
    }

    /// First launch: create the keystore, bound to the platform sealer when one is
    /// installed. `use_master`: `secret` is the master password of the first vault.
    pub fn setup(&self, use_master: bool, secret: String) -> R<()> {
        self.call(move |c| {
            let choice = if use_master { UnlockChoice::MasterPassword } else { UnlockChoice::Separate };
            let app = flows::setup(&c.home, c.profile, choice, secret.as_bytes(), tpm::has_platform_sealer())?;
            c.app = Some(app);
            c.unlock = Some(Zeroizing::new(secret));
            c.fresh = true;
            Ok(())
        })?
    }

    pub fn unlock(&self, secret: String) -> R<()> {
        self.call(move |c| {
            let app = App::open(&c.home, secret.as_bytes(), c.profile)?;
            c.app = Some(app);
            c.unlock = Some(Zeroizing::new(secret));
            c.finish_join_unlock();
            Ok(())
        })?
    }

    /// Quick unlock with the key from [`Engine::quick_unlock_key`]. Fails with
    /// `WrongPassword` when the unlock secret changed since.
    pub fn unlock_with_key(&self, key: Vec<u8>) -> R<()> {
        self.call(move |c| {
            let key = Zeroizing::new(key);
            let arr: [u8; 32] = key.as_slice().try_into().map_err(|_| invalid("wrong key size"))?;
            let app = App::open_with_pin_key(&c.home, &Zeroizing::new(arr), c.profile)?;
            c.app = Some(app);
            c.unlock = None;
            Ok(())
        })?
    }

    /// The key a quick unlock stores (never the unlock secret itself), while unlocked.
    pub fn quick_unlock_key(&self) -> R<Option<Vec<u8>>> {
        self.call(|c| c.app.as_ref().and_then(|a| a.pin_key()).map(|k| k.to_vec()))
    }

    pub fn is_unlocked(&self) -> R<bool> {
        self.call(|c| c.app.is_some())
    }

    /// Drop every key held by the worker.
    pub fn lock(&self) {
        let _ = self.call(|c| c.lock());
    }

    pub fn vaults(&self) -> R<Vec<VaultInfo>> {
        self.call(|c| {
            let app = c.app()?;
            Ok(app
                .vaults()?
                .into_iter()
                .map(|v| VaultInfo { local_id: v.local_id, name: v.name, store: v.store, status: v.status.into(), error: v.error })
                .collect())
        })?
    }

    /// The vault to open right after unlocking: the only one, else the one that was opened
    /// last. `None` when the user has to choose.
    pub fn start_vault(&self) -> R<Option<String>> {
        self.call(|c| {
            let app = c.app()?;
            let vaults = app.vaults()?;
            Ok(app.start_vault(&vaults).map(|v| v.local_id.clone()))
        })?
    }

    /// Open a vault this phone holds from its local copy; it does not sync, so the caller
    /// calls [`Engine::sync`] next (a vault still waiting to join is polled instead).
    pub fn open_vault(&self, local_id: String) -> R<Opened> {
        self.call(move |c| {
            let s = c.app()?.open_vault(&local_id)?;
            c.set_session(Some(s));
            c.sync_error = None;
            c.opened_local()
        })?
    }

    /// Create a vault in an empty remote store (or folder).
    pub fn create_vault(&self, location: String, user: String, secret: String, name: String, device: String, master: String) -> R<Opened> {
        let store = self.store_from_form(&location, &user, &secret)?;
        self.call(move |c| c.create(&store, &name, &device, &master))?
    }

    /// Create a vault in `folder` of the Nextcloud account of a finished browser login.
    pub fn create_vault_nextcloud(&self, login: Arc<NextcloudLogin>, folder: String, name: String, device: String, master: String) -> R<Opened> {
        let store = login.spec(&folder)?;
        self.call(move |c| c.create(&store, &name, &device, &master))?
    }

    /// Ask to join the vault in a store. Show the code until another device approved;
    /// then [`Engine::poll_join`] returns the vault.
    pub fn join_vault(&self, location: String, user: String, secret: String, device: String) -> R<Opened> {
        let store = self.store_from_form(&location, &user, &secret)?;
        self.call(move |c| c.join(&store, &device))?
    }

    /// Join the vault in `folder` of the Nextcloud account of a finished browser login.
    pub fn join_vault_nextcloud(&self, login: Arc<NextcloudLogin>, folder: String, device: String) -> R<Opened> {
        let store = login.spec(&folder)?;
        self.call(move |c| c.join(&store, &device))?
    }

    /// Check whether the join was approved. `None` while still waiting; once joined, the
    /// vault and a message for the user (e.g. whether the master password became the
    /// unlock secret).
    pub fn poll_join(&self) -> R<Option<Joined>> {
        self.call(|c| {
            let s = c.session()?;
            let result = s.sync();
            match s.status() {
                Status::Revoked => Err(Error::Revoked.into()),
                Status::Active if !waiting_for_first_snapshot(s) => {
                    c.sync_error = result.err().map(|e| e.to_string());
                    c.joined().map(Some)
                }
                _ => {
                    if result?.join_stale {
                        return Err(invalid("The vault changed before this request was approved. Start the join again."));
                    }
                    c.sync_error = None;
                    Ok(None)
                }
            }
        })?
    }

    /// Start a join without a shared store: show the returned request as an animated QR
    /// code for the other device to scan, or share it as `rootvault-new-device.txt`.
    pub fn join_without_store(&self, device: String) -> R<JoinRequest> {
        self.call(move |c| {
            let app = c.app()?;
            let (session, bytes, k) = app.begin_join_file(device.trim())?;
            c.set_session(Some(session));
            Ok(JoinRequest { frames: rootvault_core::pairing::qr_frames(&bytes), bytes, code: code(k) })
        })?
    }

    /// The request of the open join without a store (after coming back to it).
    pub fn join_request(&self) -> R<JoinRequest> {
        self.call(|c| {
            let s = c.session.as_ref().ok_or_else(|| invalid("no join is open"))?;
            let bytes = s.join_request().filter(|_| s.is_file_join()).ok_or_else(|| invalid("no join without a store is open"))?.to_vec();
            let k = s.join_code().ok_or_else(|| invalid("no join is open"))?;
            Ok(JoinRequest { frames: rootvault_core::pairing::qr_frames(&bytes), bytes, code: code(k) })
        })?
    }

    /// The second QR code scanned from the other device. `folder` is the store on this
    /// phone when the first try answered [`QrJoin::NeedsFolder`].
    pub fn finish_qr(&self, payload: Vec<u8>, folder: Option<String>) -> R<QrJoin> {
        self.call(move |c| {
            let folder = folder.map(|f| flows::store_from_form(&f, "", "")).transpose()?;
            c.finish_qr(&payload, folder)
        })?
    }

    /// A sign-in file from the other device: check it and return the second code, which
    /// the user compares with the other device's before [`Engine::confirm_signin`].
    /// `folder` is the vault's store on this phone (the file names the store without
    /// credentials, and a folder path of the other device is no use here).
    pub fn open_signin_file(&self, bytes: Vec<u8>, location: String, user: String, secret: String) -> R<PairingCode> {
        let store = self.store_from_form(&location, &user, &secret);
        self.call(move |c| {
            c.pending_signin = None;
            let s = c.session.as_ref().ok_or_else(|| invalid("no join is open"))?;
            let p = s.open_signin(&bytes, Some(&store?))?;
            let k = code(p.code.clone());
            c.pending_signin = Some(p);
            Ok(k)
        })?
    }

    /// The store hint of a sign-in file (its address without credentials), to prefill the form.
    pub fn signin_file_store(&self, bytes: Vec<u8>) -> R<String> {
        self.call(move |c| {
            let s = c.session.as_ref().ok_or_else(|| invalid("no join is open"))?;
            Ok(s.open_signin(&bytes, None).map(|p| p.store().locator.clone()).unwrap_or_default())
        })?
    }

    /// The codes matched: finish the join from the sign-in file.
    pub fn confirm_signin(&self) -> R<Joined> {
        self.call(|c| {
            let p = c.pending_signin.take().ok_or_else(|| invalid("Open the sign-in file again."))?;
            c.session.as_mut().ok_or_else(|| invalid("no join is open"))?.confirm_signin(p)?;
            c.joined()
        })?
    }

    /// Approve a request from a file: returns `rootvault-signin.txt` and the second code.
    pub fn approve_request_file(&self, bytes: Vec<u8>, master: String) -> R<SigninFile> {
        let master = Zeroizing::new(master);
        self.call(move |c| {
            let (file, k) = c.session()?.approve_request_file(&bytes, master.as_bytes())?;
            Ok(SigninFile { bytes: file, code: code(k) })
        })?
    }

    /// Approve a request scanned from the new device's screen: returns the frames of the
    /// second QR code, for the new device to scan.
    pub fn approve_request_qr(&self, bytes: Vec<u8>, master: String) -> R<Vec<String>> {
        let master = Zeroizing::new(master);
        self.call(move |c| {
            let answer = c.session()?.approve_request_qr(&bytes, master.as_bytes())?;
            Ok(rootvault_core::pairing::qr_frames(&answer))
        })?
    }

    /// The answer to [`Opened::Copy`]: `use_picked` true makes the picked store this
    /// vault's store from now on (everything the phone knows is written there, files only
    /// the old location has are copied when it is reachable); false opens the vault at its
    /// old location, as before.
    pub fn resolve_copy(&self, use_picked: bool) -> R<Opened> {
        self.call(move |c| {
            let (local_id, spec) = c.pending_copy.take().ok_or_else(|| invalid("There is nothing to choose any more. Pick the folder again."))?;
            let app = c.app.as_ref().ok_or_else(|| invalid("locked"))?;
            let (s, notice) = if use_picked {
                let (s, msg) = flows::use_copy(app, &local_id, &spec)?;
                let old = flows::display_location(&spec.locator);
                (s, msg.replace(&old, &friendly_location(&spec.locator)))
            } else {
                let s = app.open_vault(&local_id)?;
                let msg = format!("Opened from {}, as before.", friendly_location(s.store_path()));
                (s, msg)
            };
            c.set_session(Some(s));
            c.sync_error = None;
            c.opened_with(notice)
        })?
    }

    /// Forget an unanswered [`Opened::Copy`].
    pub fn forget_copy(&self) {
        let _ = self.call(|c| c.pending_copy = None);
    }

    /// Give up a join that was not approved: remove it from this device.
    pub fn cancel_join(&self) -> R<()> {
        self.call(|c| {
            c.pending_signin = None;
            let Some(s) = c.session.take() else { return Ok(()) };
            if s.status() == Status::Joining {
                c.app()?.remove_vault(s.local_id())?;
            }
            Ok(())
        })?
    }

    pub fn close_vault(&self) {
        let _ = self.call(|c| {
            c.set_session(None);
            c.sync_error = None;
        });
    }

    /// Sync the open vault. The network part runs on the caller's thread with a second
    /// session of the vault (the installation lock keeps the two apart on disk), so reading
    /// items and copying values do not wait for a slow store.
    pub fn sync(&self) -> R<VaultView> {
        let Some(mut side) = self.call(|c| c.side_session())?? else {
            return self.call(|c| {
                c.sync()?;
                c.view()
            })?;
        };
        let local_id = side.local_id().to_string();
        let r = side.sync();
        // Listing the join requests reads the store too, so the side session counts them.
        let requests = if r.is_ok() { side.pending_requests().map(|r| r.len() as u32).unwrap_or(0) } else { 0 };
        drop(side);
        self.call(move |c| c.after_side_sync(&local_id, r, requests))?
    }

    /// The vault view from this phone's copy only, without reading the store (the join
    /// requests count as 0; the next sync's view counts them).
    pub fn local_view(&self) -> R<VaultView> {
        self.call(|c| c.view_with(false))?
    }

    pub fn view(&self) -> R<VaultView> {
        self.call(|c| c.view())?
    }

    /// Where the open vault, or the vault this phone asks to join, is stored.
    pub fn store_location(&self) -> R<String> {
        self.call(|c| Ok(c.session()?.store_path().to_string()))?
    }

    /// The open vault's folder on the phone was chosen again after it was moved or
    /// renamed: use that folder from now on. It must hold this vault already (an empty
    /// folder or another vault is refused), so choosing a folder never copies the vault.
    pub fn relocate_folder(&self, location: String) -> R<VaultView> {
        let location = location.trim().to_string();
        if !location.starts_with("content://") {
            return Err(invalid(&format!("Choose a folder on this {DEVICE}.")));
        }
        let spec = StoreSpec::parse(&location, None)?;
        self.call(move |c| {
            match rootvault_core::store::Store::open(&spec) {
                Ok(_) => {}
                Err(Error::NotFound(_)) => return Err(invalid("That folder holds no vault. Choose the folder that holds your vault.")),
                Err(e) => return Err(e.into()),
            }
            let s = c.session()?;
            if s.status() != Status::Active {
                return Err(invalid("Only an open vault can move to another folder."));
            }
            s.relocate(&spec)?;
            c.sync()?;
            c.view()
        })?
    }

    /// The open vault's store login, for Settings.
    pub fn store_login(&self) -> R<StoreLogin> {
        use rootvault_core::store::StoreAuth;
        self.call(|c| {
            let spec = c.session()?.store_spec();
            let (has_secret, user, host_key) = match &spec.auth {
                None => (false, String::new(), None),
                Some(StoreAuth::Basic { user, .. }) => (true, user.clone(), None),
                Some(StoreAuth::S3 { access_key, .. }) => (true, access_key.clone(), None),
                Some(StoreAuth::Ssh { host_key, .. }) => {
                    (true, String::new(), Some(rootvault_core::store::ssh_fingerprint(host_key).unwrap_or_default()))
                }
            };
            Ok(StoreLogin { location: friendly_location(&spec.locator), has_secret, user, host_key })
        })?
    }

    /// The key the open vault's SFTP server shows now (to compare with the pinned one).
    pub fn current_host_key(&self) -> R<SshHostKey> {
        let locator = self.call(|c| Ok::<_, RvError>(c.session()?.store_spec().locator))??;
        self.sftp_host_key(locator)
    }

    /// Pin another server key for the open vault's SFTP store after the user compared it
    /// (a reinstalled server). Connects with it before keeping it.
    pub fn repin_host_key(&self, key: String) -> R<VaultView> {
        use rootvault_core::store::StoreAuth;
        rootvault_core::store::ssh_fingerprint(&key)?;
        self.call(move |c| {
            let s = c.session()?;
            let mut spec = s.store_spec();
            let Some(StoreAuth::Ssh { password, .. }) = &spec.auth else {
                return Err(invalid("this vault's storage has no SSH password login"));
            };
            spec.auth = Some(StoreAuth::Ssh { host_key: key.trim().to_string(), password: password.clone() });
            s.relocate(&spec)?;
            c.sync_error = None;
            c.view()
        })?
    }

    /// A new password (WebDAV app password, S3 secret key, SSH password) for the open
    /// vault's store; the user name and a pinned host key stay. Checked before it is kept.
    pub fn change_store_secret(&self, secret: String) -> R<VaultView> {
        use rootvault_core::store::StoreAuth;
        if secret.is_empty() {
            return Err(invalid("Enter the new password."));
        }
        self.call(move |c| {
            let s = c.session()?;
            let mut spec = s.store_spec();
            spec.auth = Some(match spec.auth.as_ref() {
                Some(StoreAuth::Basic { user, .. }) => StoreAuth::Basic { user: user.clone(), password: secret },
                Some(StoreAuth::S3 { access_key, session_token, .. }) => {
                    StoreAuth::S3 { access_key: access_key.clone(), secret_key: secret, session_token: session_token.clone() }
                }
                Some(StoreAuth::Ssh { host_key, .. }) => StoreAuth::Ssh { host_key: host_key.clone(), password: secret },
                None => return Err(invalid("this vault's storage has no password")),
            });
            s.relocate(&spec)?;
            c.sync_error = None;
            c.view()
        })?
    }

    pub fn item(&self, id: String) -> R<ItemDetail> {
        self.call(move |c| {
            let st = c.state()?;
            let i = st.item(&id)?;
            Ok(ItemDetail {
                id: id.clone(),
                title: i.title.val.clone(),
                template: i.template.clone(),
                template_name: st.template_name(&i.template),
                tags: tag_names(st, i),
                archived: i.archived.val,
                trash_note: rootvault_core::gc::trash_days_left(i, rootvault_core::hlc::now_millis()).map(rootvault_core::gc::trash_days_text),
                conflict: i.has_open_conflict(),
                has_history: !i.title.hist.is_empty() || i.fields.values().any(|r| !r.hist.is_empty()),
                fields: field_views(i, false),
                autofill_apps: i.autofill_rule().apps,
                autofill_match: i.autofill_rule().matching.into(),
            })
        })?
    }

    /// Read the form's values (including secrets) and tag identities in one call.
    pub fn item_for_edit(&self, id: String) -> R<ItemEditView> {
        self.call(move |c| {
            let st = c.state()?;
            let item = st.item(&id)?;
            Ok(ItemEditView {
                title: item.title.val.clone(),
                fields: field_views(item, true),
                tags: tag_views(st),
                selected_tag_ids: item.tags.val.iter().filter(|id| st.tag_name(id).is_some()).cloned().collect(),
            })
        })?
    }

    /// The value of one field (to reveal or copy it).
    pub fn field_value(&self, id: String, key: String) -> R<String> {
        self.call(move |c| {
            let st = c.state()?;
            st.item(&id)?.field(&key).map(|f| f.value.clone()).ok_or_else(|| invalid("no such field"))
        })?
    }

    /// The current one-time code of a TOTP field.
    pub fn totp(&self, id: String, key: String) -> R<TotpCode> {
        self.call(move |c| {
            let st = c.state()?;
            let f = st.item(&id)?.field(&key).ok_or_else(|| invalid("no such field"))?;
            let (code, left) = rootvault_core::totp::Totp::parse(&f.value)?.now();
            Ok(TotpCode { code, seconds_left: left })
        })?
    }

    pub fn templates(&self) -> R<Vec<TemplateView>> {
        self.call(|c| {
            let st = c.state()?;
            Ok(st
                .all_templates()
                .into_iter()
                .map(|t| TemplateView {
                    id: t.id,
                    name: t.name,
                    fields: t.fields.into_iter().map(|f| TemplateFieldView { key: f.key, label: f.label, kind: f.kind.into() }).collect(),
                    builtin: t.builtin,
                    check_passwords: t.check_passwords,
                })
                .collect())
        })?
    }

    /// Create (`id` None) or change one of the vault's own item types; returns its id.
    /// `check_passwords`: whether Watchtower rates the passwords of these items.
    pub fn save_item_type(&self, id: Option<String>, name: String, fields: Vec<TypeFieldSpec>, check_passwords: bool) -> R<String> {
        self.call(move |c| {
            let fields: Vec<(Option<String>, String, FieldKind)> = fields.into_iter().map(|f| (f.key, f.label, f.kind.into())).collect();
            Ok(c.session()?.edit(|st, clk| {
                let id = match &id {
                    None => st.add_template(clk, &name, &fields)?,
                    Some(id) => st.update_template(clk, id, &name, &fields).map(|()| id.clone())?,
                };
                st.set_type_check(clk, &id, check_passwords)?;
                Ok(id)
            })?)
        })?
    }

    /// Delete one of the vault's own item types. Items of this type keep their fields.
    pub fn remove_item_type(&self, id: String) -> R<()> {
        self.call(move |c| Ok(c.session()?.edit(|st, clk| st.remove_template(clk, &id))?))?
    }

    /// The given item types as a JSON file to share: names, labels and kinds, no items.
    pub fn export_item_types(&self, ids: Vec<String>) -> R<SharedTypesFile> {
        self.call(move |c| {
            let st = c.state()?;
            let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
            let file = st.share_types(&refs)?;
            let file_name = match file.types.as_slice() {
                [one] => rootvault_core::templates::share_file_name(&one.name),
                _ => "item-types.rootvault-type.json".into(),
            };
            Ok(SharedTypesFile { file_name, json: file.to_json() })
        })?
    }

    /// Add the item types of a shared JSON file; returns a one-line summary. A type the
    /// vault has already is skipped, a taken name gets "Name (2)".
    pub fn import_item_types(&self, bytes: Vec<u8>) -> R<String> {
        self.call(move |c| {
            let file = rootvault_core::templates::parse_shared(&bytes)?;
            Ok(c.session()?.edit(|st, clk| st.import_types(clk, &file))?.summary())
        })?
    }

    /// Whether a form that changes the private key or the passphrase of an SSH key item
    /// leaves the two not fitting together. Ask before saving; `None` for every other form.
    /// An encrypted key takes a moment, on the caller's thread.
    pub fn key_warning(&self, draft: Draft) -> R<Option<KeyWarning>> {
        let secrets = self.call(move |c| c.state().map(|st| item_draft(draft).changed_ssh_secrets(st)))??;
        Ok(secrets.and_then(|s| s.problem()).map(|p| KeyWarning { title: p.title().into(), message: p.message().into() }))
    }

    /// Create or update an item. Returns its id.
    pub fn save_item(&self, draft: Draft) -> R<String> {
        self.apply_item_draft(draft, None, Vec::new())
    }

    /// Save a form's explicit changes against the latest local item state.
    pub fn save_item_changes(&self, draft: Draft, changes: DraftChanges) -> R<String> {
        self.apply_item_draft(draft, Some(changes), Vec::new())
    }

    /// Watchtower, offline: weak, reused, old, expiring passwords and missing one-time codes.
    pub fn audit(&self) -> R<AuditView> {
        self.call(|c| {
            let st = c.state()?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
            let a = st.audit(now);
            let groups = audit::Check::ALL.into_iter().filter(|k| a.count(*k) > 0).map(|k| audit_group(k, a.of(k))).collect();
            Ok(AuditView { groups, items: a.items as u32, passwords: a.passwords as u32 })
        })?
    }

    /// The online breach check, only when the user starts it: sends the first 5 hex
    /// characters of each password's SHA-1 to Have I Been Pwned (k-anonymity) and compares
    /// locally. Runs on the caller's thread with a copy of the state, so the vault stays
    /// usable while it waits for the network.
    pub fn breach_check(&self) -> R<AuditGroup> {
        let st = self.call(|c| c.state().cloned())??;
        let found = audit::breaches(&st, &mut |url| audit::fetch_range(url))?;
        Ok(audit_group(audit::Check::Breached, found.iter().collect()))
    }

    /// Export the items outside the trash that match `query` (search syntax, empty = all)
    /// and `tag`. Asks for the master password first (slow: it derives the signing key),
    /// because the file carries every password. `passphrase` seals an encrypted export.
    pub fn export(&self, master: String, query: String, tag: Option<String>, kind: ExportKind, passphrase: Option<String>, date: String) -> R<ExportResult> {
        self.call(move |c| {
            let file_name = export_file_name(c.session()?.name(), kind, &date);
            let (bytes, r) = c.export(master, &query, tag.as_deref(), kind, passphrase)?;
            let mime = match kind {
                ExportKind::Encrypted => "application/octet-stream",
                ExportKind::Json => "application/json",
                ExportKind::Csv => "text/csv",
            };
            Ok(ExportResult {
                bytes: bytes.to_vec(),
                file_name,
                mime_type: mime.into(),
                items: r.items as u32,
                dropped_fields: r.dropped_fields as u32,
                formula_cells: r.formula_cells as u32,
            })
        })?
    }

    /// Import a file (Rootvault JSON or container, Bitwarden, KeePass; recognized from the
    /// content) as one edit. Returns a summary for the user.
    pub fn import_file(&self, bytes: Vec<u8>, passphrase: Option<String>) -> R<String> {
        self.call(move |c| c.import(&Zeroizing::new(bytes), passphrase))?
    }

    /// Travel Mode for the open vault (design.md §6): checks the master password, keeps a
    /// hidden sign-in that only it opens, erases the vault from this phone and changes the
    /// unlock secret to `new` (it must differ from the current one). Other vaults stay.
    /// Afterwards no vault is open.
    pub fn enter_travel(&self, master: String, new: String, repeat: String) -> R<()> {
        if new.is_empty() {
            return Err(invalid("choose a new unlock secret"));
        }
        if new != repeat {
            return Err(invalid("the new unlock secrets differ"));
        }
        self.call(move |c| {
            let master = Zeroizing::new(master);
            let new = Zeroizing::new(new);
            let local_id = c.session()?.local_id().to_string();
            // Closed while the core erases it; kept open when Travel Mode fails.
            let open = c.session.take();
            let r = c.app().and_then(|app| Ok(app.enter_travel(&local_id, master.as_bytes(), new.as_bytes())?));
            if let Err(e) = r {
                c.session = open;
                return Err(e);
            }
            c.unlock = Some(new);
            Ok(())
        })?
    }

    /// Return from Travel Mode to the vault in a store (same form as joining), with the
    /// vault's master password. No pairing: the hidden sign-in reconnects this phone.
    pub fn return_from_travel(&self, location: String, user: String, secret: String, master: String) -> R<Opened> {
        let store = self.store_from_form(&location, &user, &secret)?;
        self.call(move |c| c.return_from_travel(&store, &master))?
    }

    pub fn return_from_travel_nextcloud(&self, login: Arc<NextcloudLogin>, folder: String, master: String) -> R<Opened> {
        let store = login.spec(&folder)?;
        self.call(move |c| c.return_from_travel(&store, &master))?
    }

    /// Sub-vault links of the open vault.
    pub fn links(&self) -> R<LinksView> {
        self.call(|c| {
            let held: Vec<rootvault_core::vault::VaultSummary> =
                c.app()?.vaults()?.into_iter().filter(|v| v.status == Status::Active).collect();
            let s = c.session()?;
            let me = s.vault_id().to_string();
            let st = s.state().ok_or(Error::Revoked)?;
            let live = st.live_links();
            let links = live
                .iter()
                .map(|(id, l)| LinkView {
                    id: id.to_string(),
                    name: l.name.clone(),
                    store: friendly_location(&l.store),
                    here: held.iter().any(|v| v.vault == l.vault),
                })
                .collect();
            let linkable = held
                .iter()
                .filter(|v| v.vault != me && !v.vault.is_empty() && !live.iter().any(|(_, l)| l.vault == v.vault))
                .map(|v| VaultInfo { local_id: v.local_id.clone(), name: v.name.clone(), store: v.store.clone(), status: v.status.into(), error: v.error.clone() })
                .collect();
            Ok(LinksView { links, linkable })
        })?
    }

    /// Link the vault `local_id` of this phone from the open vault: needs its master
    /// password once and adds a device "Linked access" to it (one block there).
    pub fn create_link(&self, local_id: String, master: String) -> R<()> {
        self.call(move |c| {
            let master = Zeroizing::new(master);
            let mut sub = c.app()?.open_vault(&local_id)?;
            let _ = sub.sync();
            c.session()?.create_link(&mut sub, master.as_bytes(), "Linked access")?;
            Ok(())
        })?
    }

    /// Add this phone to a linked sub-vault (no pairing code). The open vault stays open;
    /// the sub-vault shows up in the vault list.
    pub fn open_link(&self, id: String) -> R<String> {
        self.call(move |c| {
            let s = c.session.take().ok_or_else(|| invalid("no vault is open"))?;
            let device = s.device_name();
            let r = c.app().and_then(|app| Ok(app.open_link(&s, &id, &device)?));
            c.session = Some(s);
            Ok(r?.name().to_string())
        })?
    }

    /// Remove a link entry; the link's device stays a member of the sub-vault until it is
    /// removed there.
    pub fn remove_link(&self, id: String) -> R<()> {
        self.call(move |c| Ok(c.session()?.remove_link(&id)?))?
    }

    /// The vault's tags, sorted by name.
    pub fn tags(&self) -> R<Vec<TagView>> {
        self.call(|c| Ok(tag_views(c.state()?)))?
    }

    /// The color for a new tag: the palette color used least so far.
    pub fn next_tag_color(&self) -> R<String> {
        self.call(|c| Ok(c.state()?.next_tag_color().to_string()))?
    }

    /// A new tag (no item has it yet); returns its id. `color`: a palette name or `#rrggbb`.
    pub fn add_tag(&self, name: String, color: String) -> R<String> {
        self.call(move |c| Ok(c.session()?.edit(|st, clk| st.add_tag(clk, &name, &color))?))?
    }

    /// Rename and recolor a tag; the items keep it.
    pub fn update_tag(&self, id: String, name: String, color: String) -> R<()> {
        self.call(move |c| {
            let old = tag_name(c.state()?, &id)?;
            Ok(c.session()?.edit(|st, clk| st.update_tag(clk, &old, Some(&name), Some(&color)))?)
        })?
    }

    /// Delete a tag: it goes from every item; the items stay.
    pub fn remove_tag(&self, id: String) -> R<()> {
        self.call(move |c| {
            let old = tag_name(c.state()?, &id)?;
            Ok(c.session()?.edit(|st, clk| st.remove_tag(clk, &old))?)
        })?
    }

    /// Change one field of an item (the old value stays in the item's history).
    pub fn set_field(&self, id: String, name: String, value: String) -> R<()> {
        self.call(move |c| {
            let value = Zeroizing::new(value);
            c.session()?.edit(|st, clk| st.set_value(clk, &id, &name, &value, None))?;
            Ok(())
        })?
    }

    /// Move an item to the trash.
    pub fn delete_item(&self, id: String) -> R<()> {
        self.call(move |c| Ok(c.session()?.edit(|st, clk| st.delete_item(clk, &id))?))?
    }

    /// Search and filter the items, as the desktop apps do: `type:NAME` words, then a
    /// phrase in the title, tags, user name, email or website. Sorted by title.
    pub fn find_items(&self, query: String, filter: ItemFilterSpec) -> R<FoundItems> {
        self.call(move |c| Ok(find_items(c.state()?, &query, filter)))?
    }

    /// The item types in use and the tags, for the search filter.
    pub fn filter_choices(&self) -> R<FilterChoices> {
        self.call(|c| {
            let st = c.state()?;
            let types = st.used_types().into_iter().map(|(id, name)| TypeChoice { id, name }).collect();
            Ok(FilterChoices { types, tags: tag_views(st) })
        })?
    }

    /// The items in the trash, most recently deleted first.
    pub fn trash(&self) -> R<Vec<TrashedItem>> {
        self.call(|c| {
            let st = c.state()?;
            let now = rootvault_core::hlc::now_millis();
            let mut v: Vec<(rootvault_core::hlc::Hlc, TrashedItem)> = st
                .items
                .iter()
                .filter_map(|(id, i)| {
                    let days = rootvault_core::gc::trash_days_left(i, now)?;
                    Some((i.trash.hlc, TrashedItem {
                        id: id.clone(),
                        title: i.title.val.clone(),
                        template_name: st.template_name(&i.template),
                        subtitle: i.public_login_name().unwrap_or_default().to_owned(),
                        deleted_for_good: rootvault_core::gc::trash_days_text(days),
                    }))
                })
                .collect();
            v.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
            Ok(v.into_iter().map(|(_, t)| t).collect())
        })?
    }

    /// Take an item out of the trash.
    pub fn restore_item(&self, id: String) -> R<()> {
        self.call(move |c| Ok(c.session()?.edit(|st, clk| st.restore_item(clk, &id))?))?
    }

    /// Move an item into the archive (hidden from the list, still found by search) or out.
    pub fn set_archived(&self, id: String, archived: bool) -> R<()> {
        self.call(move |c| Ok(c.session()?.edit(|st, clk| st.set_archived(clk, &id, archived).map(|_| ()))?))?
    }

    /// The user has seen the note about edits made on two devices at once.
    pub fn ack_conflict(&self, id: String) -> R<()> {
        self.call(move |c| Ok(c.session()?.edit(|st, _| st.ack_conflict(&id))?))?
    }

    /// The earlier versions of an item: the title first, then every field that has some.
    pub fn item_history(&self, id: String) -> R<Vec<ItemHistory>> {
        self.call(move |c| {
            let st = c.state()?;
            let i = st.item(&id)?;
            let mut groups = vec![ItemHistory {
                key: None,
                label: "Title".into(),
                entries: std::iter::once(ItemVersion {
                    version: i.title.hlc.to_string(),
                    time: i.title.hlc.millis(),
                    current: true,
                    lost: false,
                    removed: false,
                    sensitive: false,
                    value: Some(i.title.val.clone()),
                })
                .chain(i.title.hist.iter().map(|h| ItemVersion {
                    version: h.hlc.to_string(),
                    time: h.hlc.millis(),
                    current: false,
                    lost: h.c,
                    removed: false,
                    sensitive: false,
                    value: Some(h.val.clone()),
                }))
                .collect(),
            }];
            let mut fields: Vec<(u32, ItemHistory)> = i
                .fields
                .iter()
                .filter(|(_, r)| !r.hist.is_empty())
                .map(|(key, r)| {
                    let latest = r.val.as_ref().or_else(|| r.hist.iter().find_map(|h| h.val.as_ref()));
                    let entry = |val: Option<&rootvault_core::model::Field>, hlc: rootvault_core::hlc::Hlc, current: bool, lost: bool| ItemVersion {
                        version: hlc.to_string(),
                        time: hlc.millis(),
                        current,
                        lost,
                        removed: val.is_none(),
                        sensitive: val.is_some_and(|f| f.kind.is_sensitive()),
                        value: val.filter(|f| !f.kind.is_sensitive()).map(|f| f.value.clone()),
                    };
                    let entries = std::iter::once(entry(r.val.as_ref(), r.hlc, true, false))
                        .chain(r.hist.iter().map(|h| entry(h.val.as_ref(), h.hlc, false, h.c)))
                        .collect();
                    let order = latest.map_or(u32::MAX, |f| f.order);
                    (order, ItemHistory { key: Some(key.clone()), label: latest.map_or_else(|| key.clone(), |f| f.label.clone()), entries })
                })
                .collect();
            fields.sort_by_key(|(o, _)| *o);
            groups.extend(fields.into_iter().map(|(_, g)| g));
            Ok(groups)
        })?
    }

    /// The value of one version of a field (to reveal or copy a sensitive one).
    pub fn item_history_value(&self, id: String, key: String, version: String) -> R<String> {
        self.call(move |c| {
            let st = c.state()?;
            let r = st.item(&id)?.fields.get(&key).ok_or_else(|| invalid("no such field"))?;
            let version = rootvault_core::hlc::Hlc::parse(&version)?;
            let val = if r.hlc == version {
                r.val.as_ref()
            } else {
                r.hist.iter().find(|h| h.hlc == version).ok_or_else(|| invalid("this version is no longer in the history"))?.val.as_ref()
            };
            Ok(val.map(|f| f.value.clone()).unwrap_or_default())
        })?
    }

    /// Make an earlier version current again (the title when `key` is `None`).
    pub fn put_back(&self, id: String, key: Option<String>, version: String) -> R<()> {
        self.call(move |c| {
            let version = rootvault_core::hlc::Hlc::parse(&version)?;
            c.session()?.edit(|st, clk| st.put_back(clk, &id, key.as_deref(), version).map(|_| ()))?;
            Ok(())
        })?
    }

    /// Items that fit a login form: first those linked to the app or whose website fits the
    /// page `web_domain` (browsers report it) under the item's rule, then those whose site
    /// name appears in the app's package name. The user still picks the item; this only
    /// orders the list.
    pub fn autofill_matches(&self, web_domain: Option<String>, package: String) -> R<Vec<AutofillMatch>> {
        use rootvault_core::autofill::{fit, Fit};
        self.call(move |c| {
            let st = c.state()?;
            let mut v: Vec<(Fit, AutofillMatch)> = summaries(st)
                .into_iter()
                .filter_map(|it| {
                    let f = fit(st.items.get(&it.id)?, web_domain.as_deref(), &package)?;
                    Some((f, AutofillMatch { id: it.id, website: f != Fit::Guess, app: f == Fit::App, verified: false }))
                })
                .collect();
            // Stable: within a group the items stay sorted by title.
            v.sort_by_key(|(f, _)| *f);
            Ok(v.into_iter().map(|(_, m)| m).collect())
        })?
    }

    /// [`Engine::autofill_matches`] for a login form in the app `package` (no web domain),
    /// with the guessed items checked against their websites' Digital Asset Links: a site
    /// that names this app and one of its signing certificates (`certs`: SHA-256, hex)
    /// makes the guess `verified`. Fetches over the network (direct from each site, cached
    /// for this run of the app), so call it off the main thread.
    pub fn autofill_matches_for_app(&self, package: String, certs: Vec<String>) -> R<Vec<AutofillMatch>> {
        let mut found = self.autofill_matches(None, package.clone())?;
        let guesses: Vec<String> = found.iter().filter(|m| !m.website).map(|m| m.id.clone()).collect();
        if guesses.is_empty() || certs.is_empty() {
            return Ok(found);
        }
        // The host of the item's address, then its registrable domain.
        let domains: Vec<(String, Vec<String>)> = self.call(move |c| {
            let st = c.state()?;
            Ok::<_, RvError>(
                guesses
                    .into_iter()
                    .filter_map(|id| {
                        let url = st.items.get(&id)?.field("url")?.value.clone();
                        let mut d: Vec<String> = [rootvault_core::autofill::host(&url), rootvault_core::autofill::registrable(&url)]
                            .into_iter()
                            .flatten()
                            .collect();
                        d.dedup();
                        Some((id, d))
                    })
                    .collect(),
            )
        })??;
        for (id, ds) in domains {
            if ds.iter().any(|d| self.site_names_app(d, &package, &certs)) {
                if let Some(m) = found.iter_mut().find(|m| m.id == id) {
                    m.website = true;
                    m.verified = true;
                }
            }
        }
        // Linked apps first, then websites (verified ones included), then guesses.
        found.sort_by_key(|m| (!m.app, !m.website));
        Ok(found)
    }

    /// Set an item's autofill rule: the linked apps (package names) and how its website
    /// is compared with a page.
    pub fn set_autofill(&self, id: String, apps: Vec<String>, matching: UriMatch) -> R<()> {
        self.call(move |c| {
            let rule = rootvault_core::model::AutofillRule { apps, matching: matching.into() };
            c.session()?.edit(|st, clk| st.set_autofill(clk, &id, rule))?;
            Ok(())
        })?
    }

    /// Link an app to an item, so it is offered first in that app.
    pub fn link_app(&self, id: String, package: String) -> R<()> {
        self.call(move |c| {
            c.session()?.edit(|st, clk| st.link_app(clk, &id, &package))?;
            Ok(())
        })?
    }

    /// Username (else email) and password of an item, to fill a form.
    pub fn credentials(&self, id: String) -> R<Credentials> {
        self.call(move |c| {
            let i = c.state()?.item(&id)?;
            let username = [field_value(i, "username"), field_value(i, "email")].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
            Ok(Credentials { username, password: field_value(i, "password") })
        })?
    }

    pub fn pending_requests(&self) -> R<Vec<DeviceRequest>> {
        self.call(|c| {
            let s = c.session()?;
            Ok(s.pending_requests()?
                .into_iter()
                .map(|r| DeviceRequest { id: r.id.to_string(), name: r.name, code: code(r.code) })
                .collect())
        })?
    }

    /// Let a device in. Needs the master password (slow: the signing key is derived
    /// with Argon2id, design.md §5).
    pub fn approve_request(&self, id: String, master: String) -> R<()> {
        self.call(move |c| {
            let id = rootvault_core::crypto::Hash::from_hex(&id)?;
            c.session()?.approve_request(&id, master.as_bytes())?;
            Ok(())
        })?
    }

    pub fn reject_request(&self, id: String) -> R<()> {
        self.call(move |c| {
            let id = rootvault_core::crypto::Hash::from_hex(&id)?;
            Ok(c.session()?.reject_request(&id)?)
        })?
    }

    pub fn members(&self) -> R<Vec<Member>> {
        self.call(|c| {
            let s = c.session()?;
            let me = s.device_id();
            let meta = s.latest_meta()?;
            let Some(meta) = meta else { return Ok(Vec::new()) };
            let papers = s.papers()?;
            let paper = |id| papers.iter().find(|p| p.device == id).map(|p| PaperMember { summary: p.info.summary(), hints: p.hints.clone() });
            let name_of = |id: &rootvault_core::crypto::Hash| meta.members.iter().find(|m| &m.id == id).map(|m| m.name.clone()).unwrap_or_default();
            Ok(meta
                .members
                .iter()
                .map(|m| Member { id: m.id.to_string(), name: m.name.clone(), added: m.added, added_by: name_of(&m.by), this_device: m.id == me, paper: paper(m.id) })
                .collect())
        })?
    }

    /// Every change of the devices and the master password, newest first.
    pub fn device_history(&self) -> R<Vec<DeviceChange>> {
        self.call(|c| {
            let s = c.session()?;
            Ok(s.chain_history()
                .into_iter()
                .rev()
                .map(|(height, hash, meta)| match meta {
                    Some(m) => DeviceChange { height, hash: hash.short(), time: Some(m.time), text: format!("{} {}", m.member_name(&m.author), m.kind.describe()) },
                    None => DeviceChange { height, hash: hash.short(), time: None, text: "(a change this device cannot read)".into() },
                })
                .collect())
        })?
    }

    /// Remove a device from the vault (it can no longer read anything written later).
    pub fn revoke(&self, id: String, master: String) -> R<()> {
        self.call(move |c| {
            let id = rootvault_core::crypto::Hash::from_hex(&id)?;
            c.session()?.revoke(&id, master.as_bytes())?;
            c.sync()
        })?
    }

    /// Change the unlock secret or the master password. Returns a message for the user.
    /// The quick-unlock key changes whenever the unlock secret does.
    pub fn change_security(&self, change: SecurityChange, current: String, new: String, repeat: String) -> R<String> {
        self.call(move |c| {
            let action = match change {
                SecurityChange::NewUnlock => flows::SecurityAction::NewUnlock,
                SecurityChange::LinkMaster => flows::SecurityAction::LinkMaster,
                SecurityChange::ChangeMaster => flows::SecurityAction::ChangeMaster,
            };
            let app = c.app.as_mut().ok_or_else(|| invalid("locked"))?;
            let session = c.session.as_mut().ok_or_else(|| invalid("no vault is open"))?;
            let msg = flows::security(app, session, action, current.as_bytes(), new.as_bytes(), repeat.as_bytes())?;
            // The worker keeps the unlock secret for linking after a join.
            let linked = matches!(app.unlock_link(), Ok(UnlockLink::Vault { .. }));
            match change {
                SecurityChange::NewUnlock => c.unlock = Some(Zeroizing::new(new)),
                SecurityChange::LinkMaster => c.unlock = Some(Zeroizing::new(current)),
                SecurityChange::ChangeMaster if linked => c.unlock = Some(Zeroizing::new(new)),
                SecurityChange::ChangeMaster => {}
            }
            let _ = c.sync();
            Ok(msg)
        })?
    }

    pub fn unlock_info(&self) -> R<UnlockInfo> {
        self.call(|c| {
            let app = c.app.as_ref().ok_or_else(|| invalid("locked"))?;
            let link = app.unlock_link()?;
            let (linked, master_vault) = match &link {
                UnlockLink::Vault { local_id, .. } => {
                    let name = app.vaults()?.into_iter().find(|v| &v.local_id == local_id).map(|v| v.name).unwrap_or_default();
                    (true, name)
                }
                _ => (false, String::new()),
            };
            let outdated = match c.session.as_ref() {
                Some(s) => app.unlock_link_outdated(s).unwrap_or(false),
                None => false,
            };
            Ok(UnlockInfo { linked, master_vault, outdated })
        })?
    }

    // ---- security alerts

    /// Remove an alert. A rollback alert makes this device upload again what it still has.
    /// A fork cannot be dismissed, only resolved.
    pub fn dismiss_alert(&self, id: u64) -> R<VaultView> {
        self.call(move |c| {
            c.session()?.dismiss_alert(id)?;
            let _ = c.sync();
            c.view()
        })?
    }

    pub fn fork(&self) -> R<Option<ForkView>> {
        self.call(|c| {
            let Some((height, branches)) = c.session()?.fork_branches()? else { return Ok(None) };
            Ok(Some(ForkView {
                height,
                branches: branches
                    .into_iter()
                    .map(|b| ForkBranchView { author: b.author, time: b.time, members: b.members, member: b.member, blocks: b.blocks as u32 })
                    .collect(),
            }))
        })?
    }

    /// Resolve a fork with the master password (of the kept version). `Compromised` also
    /// sets a new master password (`new` twice).
    pub fn resolve_fork(&self, choice: ForkResolution, master: String, new: String, repeat: String) -> R<VaultView> {
        self.call(move |c| {
            let compromised = choice == ForkResolution::Compromised;
            if compromised {
                if new.is_empty() {
                    return Err(invalid("Enter a new master password."));
                }
                if new != repeat {
                    return Err(invalid("The two new entries differ."));
                }
            }
            let core_choice = match choice {
                ForkResolution::Keep { index } => ForkChoice::Keep(index as usize),
                ForkResolution::Merge => ForkChoice::Merge,
                ForkResolution::Compromised => ForkChoice::Compromised,
            };
            let app = c.app.as_mut().ok_or_else(|| invalid("locked"))?;
            let session = c.session.as_mut().ok_or_else(|| invalid("no vault is open"))?;
            session.resolve_fork(core_choice, master.as_bytes(), compromised.then_some(new.as_bytes()))?;
            if compromised && app.master_password_changed(session, new.as_bytes()).unwrap_or(false) {
                c.unlock = Some(Zeroizing::new(new));
            }
            let _ = c.sync();
            c.view()
        })?
    }

    /// Whether this device's unlock secret is linked to the master password of a vault.
    pub fn unlock_linked_to_master(&self) -> R<bool> {
        self.call(|c| Ok(matches!(c.app()?.unlock_link()?, UnlockLink::Vault { .. } | UnlockLink::Pending)))?
    }
}

#[cfg(test)]
mod tests;
