//! Local installation (`App`) and per-vault sessions (`Session`): sync, acceptance rules,
//! security alerts, edits and membership changes.

use crate::model::eq_fold;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::chain::{self, Block, BlockKeys, BlockKind, BlockMeta, Member, NewBlock};
use crate::crypto::{self, Hash, KdfParams, KdfProfile, Key};
use crate::device::{DeviceKeys, KeyFile};
use crate::encoding::{self, b64_bytes};
use crate::error::{Error, Result};
use crate::hlc::{self, Clock, Hlc};
use crate::keystore::{FileKeystore, Keystore};
use crate::export::{self, ExportFile, ExportFormat, ExportReport, ImportReport};
use crate::gc::{self, GcReport};
use crate::model::{self, GenEntry, VaultLink, VaultState};
use crate::travel;
use crate::pairing::{self, Code, Request, Signin};
use crate::paper::{self, Making, PaperBackup, PaperOptions, PaperSecret};
use crate::snapshot;
use crate::store::{self, IntoStoreSpec, Rejected, Store, StoreAuth, StoreSpec};
use crate::tpm::{self, Access};

const LOCAL_AAD: &[u8] = b"rootvault-local-vault";
const APPROVAL_AAD: &[u8] = b"rootvault-local-pairing-approval";
const LOCAL_PAD: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// Local installation

/// Directory holding the keystore and the encrypted per-vault state.
#[derive(Clone, Debug)]
pub struct Home {
    pub dir: PathBuf,
}

impl Home {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Home { dir: dir.into() }
    }

    /// `$ROOTVAULT_HOME`, else `$XDG_DATA_HOME/rootvault`; on Windows
    /// `%LOCALAPPDATA%\rootvault`, because this device's keystore must not follow the user
    /// to other computers like the roaming folder.
    pub fn from_env() -> Result<Self> {
        if let Some(d) = std::env::var_os("ROOTVAULT_HOME") {
            return Ok(Home::new(d));
        }
        let base = dirs::data_local_dir().ok_or_else(|| Error::invalid("no data directory found"))?;
        Ok(Home::new(base.join("rootvault")))
    }

    pub fn keystore_path(&self) -> PathBuf {
        self.dir.join("keystore.json")
    }

    fn vault_path(&self, local_id: &str) -> PathBuf {
        self.dir.join("vaults").join(format!("{local_id}.box"))
    }

    fn approvals_path(&self, local_id: &str) -> PathBuf {
        self.dir.join("vaults").join(format!("{local_id}.approvals"))
    }

    /// Create the home directory, readable by this user only. The files in it are
    /// encrypted, but other local users have no business reading them either.
    fn ensure_dir(&self) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    fn lock(&self) -> Result<std::fs::File> {
        self.ensure_dir()?;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join("lock"))?;
        f.lock()?;
        Ok(f)
    }

    pub fn is_set_up(&self) -> bool {
        self.keystore_path().exists()
    }

    pub fn settings_path(&self) -> PathBuf {
        self.dir.join("settings.json")
    }

    pub fn settings(&self) -> Result<Settings> {
        match std::fs::read(self.settings_path()) {
            Ok(b) => encoding::from_canonical(&b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings { v: 1, ..Default::default() }),
            Err(e) => Err(e.into()),
        }
    }

    pub fn update_settings(&self, f: impl FnOnce(&mut Settings)) -> Result<()> {
        self.ensure_dir()?;
        // Its own lock (not the installation lock, which callers may already hold), so two
        // processes do not lose each other's answers.
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(self.dir.join("settings.lock"))?;
        lock.lock()?;
        let mut st = self.settings()?;
        f(&mut st);
        store::write_atomic_replace(&self.settings_path(), &encoding::to_canonical(&st)?)
    }

    /// The one-time TPM question an app should ask now, if any. `bound` tells whether the
    /// keystore is bound to the TPM already (`None` before setup).
    pub fn tpm_offer(&self, bound: Option<bool>) -> Result<Option<TpmOffer>> {
        let st = self.settings()?;
        Ok(match tpm::probe() {
            a @ Access::NoPermission { .. } if !st.tpm_group_asked => a.group_command().map(TpmOffer::JoinGroup),
            Access::Ready if bound == Some(false) && !st.tpm_bind_asked => Some(TpmOffer::Bind),
            _ => None,
        })
    }

    /// Record the answer to a group offer (it is never asked again) and run the command if
    /// the user agreed. Returns a message for the user.
    pub fn answer_group_offer(&self, command: &[String], yes: bool) -> Result<String> {
        self.update_settings(|s| s.tpm_group_asked = true)?;
        let shown = command.join(" ");
        if !yes {
            return Ok(format!("Not asked again. To do it later, run: {shown}"));
        }
        Ok(match tpm::run_command(command) {
            Ok(true) => "Done. Log out and back in; Rootvault then offers to bind the keystore to the TPM.".into(),
            Ok(false) => format!("The command failed. You can run it yourself later: {shown}"),
            Err(e) => format!("Could not run the command ({e}). You can run it yourself later: {shown}"),
        })
    }
}

/// Answers to one-time questions of this installation (`settings.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tpm_bind_asked: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tpm_group_asked: bool,
    /// Hint for the unlock prompt: the unlock secret is a master password.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlock_is_master: bool,
    pub v: u32,
}

/// Whether the local unlock secret is a vault's master password (design.md §7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnlockLink {
    /// The unlock secret is independent of any master password.
    Separate,
    /// The user chose the master password of the next vault they create or join.
    Pending,
    /// The unlock secret is the master password of this vault, as of the block whose
    /// KDF salt is `salt` (the salt changes exactly when the master password changes).
    Vault { local_id: String, salt: String },
}

const UNLOCK_LINK_ENTRY: &str = "unlock:master";
/// Keystore entry: the local id of the vault an app opened last.
const LAST_VAULT_ENTRY: &str = "last:vault";

/// A one-time question about the TPM (design.md §7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TpmOffer {
    /// The TPM exists, but this user may not use it: run exactly this command.
    JoinGroup(Vec<String>),
    /// The TPM is usable and the keystore is not bound to it yet.
    Bind,
}

impl TpmOffer {
    pub fn explanation(&self) -> String {
        match self {
            TpmOffer::JoinGroup(_) => format!(
                "This device has a TPM. It can protect the keystore against guessing the unlock secret,\n\
                 but this user may not use it yet: that needs membership in the group that owns {}.",
                tpm::DEVICE
            ),
            TpmOffer::Bind => format!(
                "The TPM of this device is usable now. Bound to it, the keystore file is useless on\n\
                 another machine, and the TPM blocks repeated wrong unlock secrets.\n{}",
                tpm::WAY_BACK
            ),
        }
    }

    pub fn question(&self) -> String {
        match self {
            TpmOffer::JoinGroup(cmd) => format!("Run `{}` now?", cmd.join(" ")),
            TpmOffer::Bind => "Bind the keystore to the TPM now (the unlock secret stays the same)?".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Active,
    Joining,
    Revoked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownBlock {
    #[serde(with = "b64_bytes")]
    pub bytes: Vec<u8>,
    pub hash: Hash,
    pub height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_key")]
    pub secret: Option<Key>,
}

mod opt_key {
    use super::*;
    pub fn serialize<S: serde::Serializer>(v: &Option<Key>, s: S) -> std::result::Result<S::Ok, S::Error> {
        match v {
            Some(k) => s.serialize_some(&encoding::b64(k.as_ref())),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Key>, D::Error> {
        let s: Option<String> = Option::deserialize(d)?;
        s.map(|s| {
            let v = encoding::unb64(&s).map_err(serde::de::Error::custom)?;
            let a: [u8; 32] = v.try_into().map_err(|_| serde::de::Error::custom("key must be 32 bytes"))?;
            Ok(Zeroizing::new(a))
        })
        .transpose()
    }
}

impl KnownBlock {
    pub fn block(&self) -> Result<Block> {
        chain::parse_block(&self.bytes)
    }

    fn keys(&self) -> Option<BlockKeys> {
        self.secret.as_ref().map(|s| BlockKeys::derive(s))
    }

    pub fn meta(&self) -> Result<Option<BlockMeta>> {
        match self.keys() {
            Some(k) => Ok(Some(chain::open_meta(&self.block()?, &k)?)),
            None => Ok(None),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertKind {
    /// Data or blocks disappeared from the store. Read-only until dismissed.
    Rollback,
    /// Two valid blocks at the same height. Read-only until resolved.
    Fork,
    /// A file in the store failed verification. Informational.
    Tamper,
    /// This device was removed from the vault.
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alert {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u64>,
    pub id: u64,
    pub kind: AlertKind,
    pub message: String,
    pub time: u64,
}

impl Alert {
    pub fn blocks_writes(&self) -> bool {
        matches!(self.kind, AlertKind::Rollback | AlertKind::Fork)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub message: String,
    pub time: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accepted {
    pub block: Hash,
    /// The writer's hlc of the snapshot (absent for entries from earlier builds until
    /// the snapshot is read again).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hlc: Option<Hlc>,
    pub parents: Vec<Hash>,
    /// The snapshot's `seen` list: whose snapshots its content includes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen: Vec<Hlc>,
}

impl Accepted {
    fn of(block: Hash, parents: Vec<Hash>, st: &VaultState) -> Accepted {
        Accepted { block, hlc: Some(st.hlc), parents, seen: st.seen.clone() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingJoin {
    #[serde(with = "b64_bytes")]
    pub request: Vec<u8>,
}

/// Encrypted local state of one vault (format.md §8).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalVault {
    pub accepted: BTreeMap<Hash, Accepted>,
    pub alerts: Vec<Alert>,
    // Read the interim inline format so the next locked write can migrate it.
    #[serde(default, rename = "approvals", skip_serializing)]
    legacy_approvals: BTreeMap<Hash, Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache: Option<VaultState>,
    pub chain: Vec<KnownBlock>,
    pub device: Hash,
    /// Last garbage collection run by this device (Unix ms; 0 = never).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub gc_at: u64,
    /// Written by builds that kept the generator history on the device; ignored now
    /// (the history lives in the vault state).
    #[serde(default, rename = "gen_history", skip_serializing)]
    #[allow(dead_code)] // only read so that old files still parse
    legacy_gen_history: Option<serde::de::IgnoredAny>,
    pub heads: Vec<Hash>,
    pub hlc: Hlc,
    /// Heads restored from the Travel Mode slot, with their hlcs, until the first sync
    /// has checked them (they have no acceptance record).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub head_hlcs: BTreeMap<Hash, Hlc>,
    pub ignored: BTreeSet<Hash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join: Option<PendingJoin>,
    #[serde(with = "b64_bytes")]
    pub key_file: Vec<u8>,
    pub mine: BTreeSet<Hash>,
    /// Chain blocks that later blocks or snapshots in the store refer to but that are not
    /// in the store, with when this device first noticed (Unix ms). The rollback alert
    /// waits [`MISSING_GRACE_MS`], because sync tools deliver files in any order.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub missing: BTreeMap<Hash, u64>,
    pub name: String,
    pub next_alert: u64,
    pub notices: Vec<Notice>,
    pub status: Status,
    /// Store locator (format.md §8); empty for a file-based join without a store.
    pub store: String,
    /// Credentials this device uses for the store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_auth: Option<StoreAuth>,
    /// The cache holds local edits that have not reached the store yet (offline edit).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsynced: bool,
    pub v: u32,
    pub vault: String,
    /// Wi-Fi sync settings of this device for this vault (omitted while unused).
    #[serde(default, skip_serializing_if = "crate::wifi::WifiSync::is_empty")]
    pub wifi: crate::wifi::WifiSync,
}

/// A request and the exact signed block prepared for it. No block secrets are stored here.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingApproval {
    request: Hash,
    // Interim records whose block is unavailable still retire the exact request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<Hash>,
    #[serde(with = "b64_bytes")]
    block: Vec<u8>,
}

/// How long a referenced chain block may be missing from the store before it counts as
/// deleted (design.md §3 rollback detection).
pub const MISSING_GRACE_MS: u64 = 5 * 60 * 1000;

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Errors that mean "the vault store is not reachable right now" (or rejects this
/// device's credentials): edits are kept on this device until a sync succeeds.
pub fn is_offline(e: &Error) -> bool {
    matches!(e, Error::Io(_) | Error::NotFound(_) | Error::Unreachable(_) | Error::Auth(_))
}

#[derive(Clone, Debug)]
pub struct VaultSummary {
    pub local_id: String,
    pub name: String,
    pub store: String,
    pub status: Status,
    /// Vault id (from the store); empty when the local state is unreadable.
    pub vault: String,
    /// The local state of this vault could not be read; the message says why.
    pub error: Option<String>,
}

/// The local installation: keystore plus the vaults this device belongs to.
pub struct App {
    home: Home,
    keystore: FileKeystore,
    profile: KdfProfile,
}

fn entry_name(local_id: &str) -> String {
    format!("vault:{local_id}")
}

impl App {
    /// First launch: create the keystore (with its re-entry slot).
    pub fn setup(home: &Home, unlock_secret: &[u8], profile: KdfProfile) -> Result<App> {
        Self::setup_with(home, unlock_secret, profile, false)
    }

    /// First launch with the choice of binding the keystore to the TPM.
    pub fn setup_with(home: &Home, unlock_secret: &[u8], profile: KdfProfile, tpm: bool) -> Result<App> {
        home.ensure_dir()?;
        std::fs::create_dir_all(home.dir.join("vaults"))?;
        let sealer = if tpm { Some(crate::tpm::open_device()?) } else { None };
        let keystore = FileKeystore::create(&home.keystore_path(), unlock_secret, profile.unlock, sealer)?;
        Ok(App { home: home.clone(), keystore, profile })
    }

    pub fn open(home: &Home, unlock_secret: &[u8], profile: KdfProfile) -> Result<App> {
        let mut keystore = FileKeystore::open(&home.keystore_path())?;
        keystore.unlock(unlock_secret)?;
        home.ensure_dir()?;
        std::fs::create_dir_all(home.dir.join("vaults"))?;
        Ok(App { home: home.clone(), keystore, profile })
    }

    /// Open the installation with the Argon2id output of the unlock secret, as stored by a
    /// quick unlock (biometrics, design.md §14). Fails with [`Error::WrongPassword`] when
    /// the unlock secret has changed since the key was taken.
    pub fn open_with_pin_key(home: &Home, k_pin: &Key, profile: KdfProfile) -> Result<App> {
        let mut keystore = FileKeystore::open(&home.keystore_path())?;
        keystore.unlock_with_pin_key(k_pin)?;
        home.ensure_dir()?;
        std::fs::create_dir_all(home.dir.join("vaults"))?;
        Ok(App { home: home.clone(), keystore, profile })
    }

    /// The key a quick unlock stores: the Argon2id output of the current unlock secret,
    /// never the secret itself. It changes with the unlock secret.
    pub fn pin_key(&self) -> Option<Key> {
        self.keystore.pin_key()
    }

    /// What Windows Hello stores, while unlocked.
    #[cfg(windows)]
    pub fn quick_key(&self) -> Option<crate::hello::QuickKey> {
        Some(crate::hello::QuickKey { k_pin: self.pin_key()?, keystore: self.keystore.mark() })
    }

    /// [`App::open_with_pin_key`], but a key that belongs to an earlier unlock secret is refused
    /// before the TPM would count it as a wrong try.
    #[cfg(windows)]
    pub fn open_with_quick_key(home: &Home, key: &crate::hello::QuickKey, profile: KdfProfile) -> Result<App> {
        if crate::keystore::mark(&home.keystore_path())? != key.keystore {
            return Err(Error::WrongPassword);
        }
        Self::open_with_pin_key(home, &key.k_pin, profile)
    }

    pub fn home(&self) -> &Home {
        &self.home
    }

    pub fn is_tpm_bound(&self) -> bool {
        self.keystore.is_tpm_bound()
    }

    pub fn tpm_offer(&self) -> Result<Option<TpmOffer>> {
        self.home.tpm_offer(Some(self.is_tpm_bound()))
    }

    /// Record the answer to a TPM offer and act on it. Returns a message for the user.
    pub fn answer_tpm_offer(&mut self, offer: &TpmOffer, yes: bool, unlock_secret: &[u8]) -> Result<String> {
        match offer {
            TpmOffer::JoinGroup(cmd) => self.home.answer_group_offer(cmd, yes),
            TpmOffer::Bind => {
                self.home.update_settings(|s| s.tpm_bind_asked = true)?;
                if !yes {
                    return Ok("Not asked again. To do it later, run: rootvault unlock --tpm".into());
                }
                self.set_tpm(unlock_secret, true)?;
                Ok("The keystore is now bound to the TPM.".into())
            }
        }
    }

    /// Bind the keystore to the TPM (or release it), with the given unlock secret.
    pub fn set_tpm(&mut self, unlock_secret: &[u8], bind: bool) -> Result<()> {
        self.rekey(unlock_secret, bind)
    }

    fn rekey(&mut self, unlock_secret: &[u8], bind: bool) -> Result<()> {
        self.keystore.rekey(unlock_secret, bind)?;
        #[cfg(windows)]
        crate::hello::keystore_changed(&self.home);
        Ok(())
    }

    /// Check an unlock secret against the keystore file (slow: one Argon2id derivation,
    /// plus a TPM unseal when bound). Interactive apps ask for it before changing the
    /// keystore, because `set_tpm` and `change_unlock_secret` accept any secret.
    pub fn verify_unlock_secret(&self, secret: &[u8]) -> Result<()> {
        FileKeystore::open(&self.home.keystore_path())?.unlock(secret)
    }

    /// Change the unlock secret to a separate one (this ends any master password link).
    pub fn change_unlock_secret(&mut self, new_secret: &[u8]) -> Result<()> {
        self.rekey(new_secret, self.is_tpm_bound())?;
        self.set_link(&UnlockLink::Separate)
    }

    pub fn unlock_link(&self) -> Result<UnlockLink> {
        let Some(v) = self.keystore.get(UNLOCK_LINK_ENTRY)? else { return Ok(UnlockLink::Separate) };
        let s = std::str::from_utf8(&v).map_err(|_| Error::Format("invalid unlock link".into()))?;
        Ok(match s.split_once(':') {
            _ if s == "pending" => UnlockLink::Pending,
            Some((local_id, salt)) => UnlockLink::Vault { local_id: local_id.into(), salt: salt.into() },
            None => return Err(Error::Format("invalid unlock link".into())),
        })
    }

    fn set_link(&mut self, link: &UnlockLink) -> Result<()> {
        match link {
            UnlockLink::Separate => self.keystore.remove(UNLOCK_LINK_ENTRY)?,
            UnlockLink::Pending => self.keystore.put(UNLOCK_LINK_ENTRY, b"pending")?,
            UnlockLink::Vault { local_id, salt } => self.keystore.put(UNLOCK_LINK_ENTRY, format!("{local_id}:{salt}").as_bytes())?,
        }
        let master = *link != UnlockLink::Separate;
        self.home.update_settings(|s| s.unlock_is_master = master)
    }

    /// Setup chose "use the master password": the unlock secret already is the master
    /// password of the vault created or joined next.
    pub fn set_unlock_pending(&mut self) -> Result<()> {
        self.set_link(&UnlockLink::Pending)
    }

    /// Keep the unlock secret as it is, but no longer treat it as a master password.
    pub fn set_unlock_separate(&mut self) -> Result<()> {
        self.set_link(&UnlockLink::Separate)
    }

    /// Use this vault's master password as the unlock secret from now on. With `verify`,
    /// the password is checked against the chain first (slow: one signing-key derivation).
    pub fn link_unlock(&mut self, session: &Session, master_password: &[u8], verify: bool) -> Result<()> {
        if verify {
            session.verify_master_password(master_password)?;
        }
        let salt = session.master_salt().ok_or_else(|| Error::invalid("this vault has no verified block yet"))?;
        self.rekey(master_password, self.is_tpm_bound())?;
        self.set_link(&UnlockLink::Vault { local_id: session.local_id().to_string(), salt })
    }

    /// The master password of the linked vault changed on this device: follow it.
    /// Returns whether the unlock secret changed.
    pub fn master_password_changed(&mut self, session: &Session, new_password: &[u8]) -> Result<bool> {
        match self.unlock_link()? {
            UnlockLink::Vault { local_id, .. } if local_id == session.local_id() => {
                self.link_unlock(session, new_password, false)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// The unlock secret is this vault's master password, but the master password has
    /// changed since (on another device): the unlock secret is now the old password.
    pub fn unlock_link_outdated(&self, session: &Session) -> Result<bool> {
        Ok(match self.unlock_link()? {
            UnlockLink::Vault { local_id, salt } => local_id == session.local_id() && session.master_salt().is_some_and(|s| s != salt),
            _ => false,
        })
    }

    /// The vaults on this device. One that cannot be read is listed with `error` set
    /// instead of failing the whole list, so the others stay reachable.
    pub fn vaults(&self) -> Result<Vec<VaultSummary>> {
        let mut out = Vec::new();
        for name in self.keystore.names()? {
            let Some(local_id) = name.strip_prefix("vault:") else { continue };
            let summary = match self.entry(local_id).and_then(|(_, cache_key)| load_local(&self.home, local_id, &cache_key)) {
                Ok(lv) => VaultSummary {
                    local_id: local_id.to_string(),
                    name: lv.name.clone(),
                    store: lv.store.clone(),
                    status: lv.status,
                    vault: lv.vault.clone(),
                    error: None,
                },
                Err(e) => VaultSummary {
                    local_id: local_id.to_string(),
                    name: format!("unreadable vault {}", &local_id[..local_id.len().min(8)]),
                    store: String::new(),
                    status: Status::Active,
                    vault: String::new(),
                    error: Some(e.to_string()),
                },
            };
            out.push(summary);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name).then(a.local_id.cmp(&b.local_id)));
        Ok(out)
    }

    /// Note the vault an app opened, for [`App::start_vault`]. It is kept in the keystore,
    /// so nobody can read it while Rootvault is locked.
    pub fn remember_vault(&mut self, local_id: &str) -> Result<()> {
        if self.keystore.get(LAST_VAULT_ENTRY)?.is_some_and(|v| v.as_slice() == local_id.as_bytes()) {
            return Ok(());
        }
        self.keystore.put(LAST_VAULT_ENTRY, local_id.as_bytes())
    }

    /// The vault to open right after unlocking: the only one of `vaults`, else the one that
    /// was opened last. `None` when the user has to choose.
    pub fn start_vault<'a>(&self, vaults: &'a [VaultSummary]) -> Option<&'a VaultSummary> {
        let vault = match vaults {
            [only] => Some(only),
            _ => {
                let last = self.keystore.get(LAST_VAULT_ENTRY).ok().flatten()?;
                vaults.iter().find(|v| v.local_id.as_bytes() == last.as_slice())
            }
        };
        vault.filter(|v| v.error.is_none())
    }

    fn entry(&self, local_id: &str) -> Result<(Key, Key)> {
        let v = self
            .keystore
            .get(&entry_name(local_id))?
            .ok_or_else(|| Error::NotFound(format!("vault {local_id}")))?;
        if v.len() != 64 {
            return Err(Error::Format("invalid keystore entry".into()));
        }
        let ds = Zeroizing::new(<[u8; 32]>::try_from(&v[..32]).unwrap());
        let ck = Zeroizing::new(<[u8; 32]>::try_from(&v[32..]).unwrap());
        Ok((ds, ck))
    }

    fn new_entry(&mut self, device: &DeviceKeys) -> Result<(String, Key)> {
        let local_id = encoding::hex(&crypto::random::<16>());
        let cache_key = crypto::random_key();
        let mut v = Zeroizing::new(Vec::with_capacity(64));
        v.extend_from_slice(device.secret.as_ref());
        v.extend_from_slice(cache_key.as_ref());
        self.keystore.put(&entry_name(&local_id), &v)?;
        Ok((local_id, cache_key))
    }

    pub fn open_vault(&self, local_id: &str) -> Result<Session> {
        let (ds, cache_key) = self.entry(local_id)?;
        let state = load_local(&self.home, local_id, &cache_key)?;
        let device = DeviceKeys::open(ds, &state.key_file)?;
        Ok(Session {
            home: self.home.clone(),
            local_id: local_id.to_string(),
            cache_key,
            device,
            state,
            profile: self.profile,
            ephemeral: false,
            deferred_upload: false,
            upload_error: None,
        })
    }

    /// Find a vault by local id prefix or by name.
    pub fn find_vault(&self, query: Option<&str>) -> Result<VaultSummary> {
        let vaults = self.vaults()?;
        let matches: Vec<&VaultSummary> = match query {
            None => vaults.iter().collect(),
            Some(q) => vaults
                .iter()
                .filter(|v| v.local_id.starts_with(q) || eq_fold(&v.name, q))
                .collect(),
        };
        match matches.as_slice() {
            [one] => Ok((*one).clone()),
            [] => Err(Error::NotFound(match query {
                Some(q) => format!("no vault matches {q:?}"),
                None => "no vault on this device; create or join one".into(),
            })),
            _ => Err(Error::invalid("several vaults match; select one with --vault")),
        }
    }

    /// Create a new vault in an empty folder (README "Vault Creation").
    pub fn create_vault(
        &mut self,
        store: impl IntoStoreSpec,
        vault_name: &str,
        device_name: &str,
        master_password: &[u8],
    ) -> Result<Session> {
        check_name(vault_name)?;
        check_name(device_name)?;
        let spec = store.into_spec()?;
        let store = Store::init(&spec)?;
        let device = DeviceKeys::generate()?;
        let vault = encoding::hex(&crypto::random::<16>());
        let secret = crypto::random_key();
        let keys = BlockKeys::derive(&secret);
        let kdf = self.profile.signing.with_new_salt();
        let sk = chain::signing_key(master_password, &kdf, &keys.pepper)?;
        let now = hlc::now_millis();
        let meta = BlockMeta {
            author: device.id,
            kind: BlockKind::Genesis,
            members: vec![Member {
                added: now,
                by: device.id,
                id: device.id,
                kem: device.kem_pk.clone(),
                name: device_name.to_string(),
            }],
            name: vault_name.to_string(),
            resolves: None,
            time: now,
            v: 1,
        };
        let (bytes, hash) = chain::build_block(NewBlock {
            vault: &vault,
            height: 0,
            prev: None,
            kdf,
            secret: &secret,
            meta: &meta,
            spk: sk.public().clone(),
            signer: &sk,
        })?;
        store.write_key(&device.key_file)?;
        store.write_block(0, &bytes)?;
        let (local_id, cache_key) = self.new_entry(&device)?;
        let state = LocalVault {
            accepted: BTreeMap::new(),
            alerts: Vec::new(),
            legacy_approvals: BTreeMap::new(),
            cache: Some(VaultState::empty(&device.id.to_hex(), Hlc::ZERO)),
            chain: vec![KnownBlock { bytes, hash, height: 0, secret: Some(secret) }],
            device: device.id,
            gc_at: 0,
            legacy_gen_history: None,
            heads: Vec::new(),
            hlc: Hlc::ZERO,
            head_hlcs: BTreeMap::new(),
            ignored: BTreeSet::new(),
            missing: BTreeMap::new(),
            join: None,
            key_file: device.key_file.clone(),
            mine: BTreeSet::new(),
            name: vault_name.to_string(),
            next_alert: 1,
            notices: Vec::new(),
            status: Status::Active,
            store: spec.locator.clone(),
            store_auth: spec.auth.clone(),
            unsynced: false,
            v: 1,
            vault,
            wifi: Default::default(),
        };
        let mut s = Session { home: self.home.clone(), local_id, cache_key, device, state, profile: self.profile, ephemeral: false, deferred_upload: false, upload_error: None };
        let _lock = self.home.lock()?;
        let snapshot = s.write_snapshot(&store, true);
        save_local(&self.home, &s.local_id, &s.cache_key, &s.state)?;
        snapshot?;
        Ok(s)
    }

    /// "Vault Store as a Server": write a pairing request into the store.
    /// The vault of this store folder, if this device already holds it (as a member
    /// or with a join request waiting). Revoked entries do not count: those may rejoin.
    pub fn held_vault(&self, store: impl IntoStoreSpec) -> Result<Option<VaultSummary>> {
        let (_, vault) = discover_tip(&Store::open(&store.into_spec()?)?)?;
        Ok(self.vaults()?.into_iter().find(|v| v.vault == vault && v.status != Status::Revoked))
    }

    pub fn begin_join(&mut self, store: impl IntoStoreSpec, device_name: &str) -> Result<(Session, Code)> {
        check_name(device_name)?;
        let spec = store.into_spec()?;
        if let Some(v) = self.held_vault(&spec)? {
            let waiting = if v.status == Status::Joining { " (its join request is still waiting)" } else { "" };
            return Err(Error::Exists(format!("this device already holds the vault {:?} of this folder{waiting}; open it instead", v.name)));
        }
        let store = Store::open(&spec)?;
        let (tip, vault) = discover_tip(&store)?;
        let device = DeviceKeys::generate()?;
        let request = Request {
            block: Some(tip.hash),
            kdf: self.profile.pairing.with_new_salt(),
            key: device.key_file.clone(),
            name: device_name.to_string(),
            v: 1,
        };
        let bytes = encoding::to_canonical(&request)?;
        let code = pairing::request_code(&bytes, &request.kdf)?;
        store.write_request(&bytes)?;
        let s = self.new_joining(device, bytes, vec![tip], &vault, spec)?;
        Ok((s, code))
    }

    /// File-based onboarding, step 1: create `rootvault-new-device.txt`.
    pub fn begin_join_file(&mut self, device_name: &str) -> Result<(Session, Vec<u8>, Code)> {
        check_name(device_name)?;
        let device = DeviceKeys::generate()?;
        let request = Request {
            block: None,
            kdf: self.profile.pairing.with_new_salt(),
            key: device.key_file.clone(),
            name: device_name.to_string(),
            v: 1,
        };
        let bytes = encoding::to_canonical(&request)?;
        let code = pairing::request_code(&bytes, &request.kdf)?;
        let s = self.new_joining(device, bytes.clone(), Vec::new(), "", StoreSpec { locator: String::new(), auth: None })?;
        Ok((s, bytes, code))
    }

    fn new_joining(
        &mut self,
        device: DeviceKeys,
        request: Vec<u8>,
        chain: Vec<KnownBlock>,
        vault: &str,
        store: StoreSpec,
    ) -> Result<Session> {
        let (local_id, cache_key) = self.new_entry(&device)?;
        let state = LocalVault {
            accepted: BTreeMap::new(),
            alerts: Vec::new(),
            legacy_approvals: BTreeMap::new(),
            cache: None,
            chain,
            device: device.id,
            gc_at: 0,
            legacy_gen_history: None,
            heads: Vec::new(),
            hlc: Hlc::ZERO,
            head_hlcs: BTreeMap::new(),
            ignored: BTreeSet::new(),
            missing: BTreeMap::new(),
            join: Some(PendingJoin { request }),
            key_file: device.key_file.clone(),
            mine: BTreeSet::new(),
            name: String::new(),
            next_alert: 1,
            notices: Vec::new(),
            status: Status::Joining,
            store: store.locator.clone(),
            store_auth: store.auth.clone(),
            unsynced: false,
            v: 1,
            vault: vault.to_string(),
            wifi: Default::default(),
        };
        save_local(&self.home, &local_id, &cache_key, &state)?;
        Ok(Session { home: self.home.clone(), local_id, cache_key, device, state, profile: self.profile, ephemeral: false, deferred_upload: false, upload_error: None })
    }

    /// Local sign-out: crypto-erase this device's copy of a vault. No block is written.
    pub fn remove_vault(&mut self, local_id: &str) -> Result<()> {
        if matches!(self.unlock_link()?, UnlockLink::Vault { local_id: l, .. } if l == local_id) {
            self.set_link(&UnlockLink::Separate)?;
        }
        if self.keystore.get(LAST_VAULT_ENTRY)?.is_some_and(|v| v.as_slice() == local_id.as_bytes()) {
            self.keystore.remove(LAST_VAULT_ENTRY)?;
        }
        // A join that is still waiting: take its request out of the vault folder too, so
        // the members do not see it any more (best effort; the folder may be offline).
        if let Ok((_, cache_key)) = self.entry(local_id)
            && let Ok(lv) = load_local(&self.home, local_id, &cache_key)
            && let (Some(join), false) = (&lv.join, lv.store.is_empty())
            && let Ok(store) = Store::open(&StoreSpec { locator: lv.store.clone(), auth: lv.store_auth.clone() })
        {
            let _ = store.delete_request(&Hash::of(&join.request));
        }
        let _lock = self.home.lock()?;
        self.keystore.remove(&entry_name(local_id))?;
        match std::fs::remove_dir_all(self.home.approvals_path(local_id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        match std::fs::remove_file(self.home.vault_path(local_id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// Travel Mode and sub-vault links (design.md §6)

impl App {
    /// Enter Travel Mode for one vault: fill the re-entry slot with this device's credential
    /// for it, crypto-erase the vault from this device and change the unlock secret to
    /// `new_unlock_secret` (which must differ from the current one). Other vaults stay.
    pub fn enter_travel(&mut self, local_id: &str, master_password: &[u8], new_unlock_secret: &[u8]) -> Result<()> {
        if new_unlock_secret.is_empty() {
            return Err(Error::invalid("choose a new unlock secret"));
        }
        let mut s = self.open_vault(local_id)?;
        if s.status() != Status::Active {
            return Err(Error::invalid("only a vault this device is an active member of can be taken out for Travel Mode"));
        }
        match s.sync() {
            Ok(_) => {}
            Err(e) if is_offline(&e) => {}
            Err(e) => return Err(e),
        }
        if s.is_unsynced() {
            return Err(Error::invalid(
                "edits made while the vault store was unreachable are not uploaded yet; connect to the store first",
            ));
        }
        s.verify_master_password(master_password)?;
        if self.keystore.is_unlock_secret(new_unlock_secret)? {
            return Err(Error::invalid("the new unlock secret must differ from the current one"));
        }
        let tip = s.state.chain.last().cloned().ok_or_else(|| Error::invalid("empty chain"))?;
        let mut heads: Vec<travel::SlotHead> = s
            .state
            .heads
            .iter()
            .map(|h| travel::SlotHead { hlc: s.state.accepted.get(h).and_then(|a| a.hlc).unwrap_or(Hlc::ZERO), id: *h })
            .collect();
        heads.sort_by_key(|h| std::cmp::Reverse(h.hlc));
        heads.truncate(travel::MAX_HEADS);
        let (ds, _) = self.entry(local_id)?;
        let contents = travel::SlotContents {
            block: tip.hash,
            device: s.device_id(),
            ds: ds.to_vec(),
            heads,
            height: tip.height,
            v: 1,
            vault: s.vault_id().to_string(),
        };
        let slot = travel::seal(&contents, master_password, self.profile.travel)?;
        drop(s);
        self.keystore.write_slot(&slot)?;
        self.remove_vault(local_id)?;
        self.change_unlock_secret(new_unlock_secret)
    }

    /// Return from Travel Mode: if the slot holds a credential under this master password
    /// for the vault in `store`, reconnect this device to it (no pairing). The slot is
    /// emptied afterwards.
    pub fn return_from_travel(&mut self, store: impl IntoStoreSpec, master_password: &[u8]) -> Result<(Session, SyncReport)> {
        let spec = store.into_spec()?;
        let slot = self.keystore.read_slot()?;
        let c = travel::open(&slot, master_password, self.profile.travel)?
            .ok_or_else(|| Error::NotFound("this device holds no Travel Mode sign-in for that master password".into()))?;
        let held = self.vaults()?.into_iter().find(|v| v.vault == c.vault && v.status != Status::Revoked);
        let store = Store::open(&spec)?;
        let bytes = store.read_block(c.height, &c.block)?.map_err(|_| {
            Error::Security("this store does not hold the vault this device left for Travel Mode (or its chain was rolled back)".into())
        })?;
        let block = chain::parse_block(&bytes)?;
        if block.vault != c.vault || block.height != c.height {
            return Err(Error::Security("the block in this store does not match the Travel Mode sign-in".into()));
        }
        let key_file = store.read_key(&c.device)?.map_err(|_| {
            Error::Revoked
        })?;
        let device = DeviceKeys::open(c.device_secret()?, &key_file)?;
        if device.id != c.device {
            return Err(Error::Security("the key file does not match this device".into()));
        }
        let secret = chain::open_wrap(&block, device.kem())?.ok_or(Error::Revoked)?;
        let kb = KnownBlock { bytes, hash: c.block, height: c.height, secret: Some(secret) };
        let name = kb.meta()?.ok_or(Error::Decrypt)?.name;
        if let Some(held) = held {
            let mut session = self.open_vault(&held.local_id)?;
            let report = session.locked(|s| {
                if s.device.id != c.device
                    || !s.state.chain.iter().any(|b| b.hash == c.block)
                    || s.status() != Status::Active
                {
                    return Err(Error::Exists("this device already holds that vault".into()));
                }
                s.state.store = spec.locator.clone();
                s.state.store_auth = spec.auth.clone();
                s.sync_inner()
            })?;
            self.keystore.write_slot(&travel::empty())?;
            return Ok((session, report));
        }
        let (local_id, cache_key) = self.new_entry(&device)?;
        let state = LocalVault {
            accepted: BTreeMap::new(),
            alerts: Vec::new(),
            legacy_approvals: BTreeMap::new(),
            cache: None,
            chain: vec![kb],
            device: device.id,
            gc_at: 0,
            legacy_gen_history: None,
            heads: c.heads.iter().map(|h| h.id).collect(),
            hlc: Hlc::ZERO,
            head_hlcs: c.heads.iter().filter(|h| h.hlc != Hlc::ZERO).map(|h| (h.id, h.hlc)).collect(),
            ignored: BTreeSet::new(),
            missing: BTreeMap::new(),
            join: None,
            key_file: key_file.clone(),
            mine: BTreeSet::new(),
            name,
            next_alert: 1,
            notices: Vec::new(),
            status: Status::Active,
            store: spec.locator.clone(),
            store_auth: spec.auth.clone(),
            unsynced: false,
            v: 1,
            vault: c.vault.clone(),
            wifi: Default::default(),
        };
        if let Err(e) = save_local(&self.home, &local_id, &cache_key, &state) {
            self.keystore.remove(&entry_name(&local_id))?;
            return Err(e);
        }
        let mut s = Session { home: self.home.clone(), local_id, cache_key, device, state, profile: self.profile, ephemeral: false, deferred_upload: false, upload_error: None };
        let report = s.sync()?;
        self.keystore.write_slot(&travel::empty())?;
        Ok((s, report))
    }

    /// Add this device to a sub-vault through a link of the main vault `main`
    /// (design.md §6 Opening a link). Returns the new session, already synced.
    pub fn open_link(&mut self, main: &Session, link: &str, device_name: &str) -> Result<Session> {
        let st = main.state().ok_or(Error::Revoked)?;
        let id = st.resolve_link(link)?;
        let link = st.links.get(&id).and_then(|r| r.val.as_ref()).cloned().ok_or_else(|| Error::NotFound("link".into()))?;
        let spec = StoreSpec { locator: link.store.clone(), auth: link.store_auth.clone() };
        let store = Store::open(&spec)?;
        // The link device, verified from the anchor before anything is written.
        let ds: [u8; 32] = link.device_secret.as_slice().try_into().map_err(|_| Error::Format("invalid link".into()))?;
        let device = DeviceKeys::open(Zeroizing::new(ds), &link.device_key)?;
        let bytes = store.read_block(link.anchor_height, &link.anchor)?.map_err(|_| {
            Error::Security("the sub-vault's store does not hold the block the link starts from".into())
        })?;
        let block = chain::parse_block(&bytes)?;
        if block.vault != link.vault {
            return Err(Error::Security("the store holds another vault than the link".into()));
        }
        let secret = chain::open_wrap(&block, device.kem())?.ok_or(Error::Revoked)?;
        let anchor = KnownBlock { bytes, hash: link.anchor, height: link.anchor_height, secret: Some(secret) };
        let mut acting = self.acting_session(device, anchor, &link.vault, &link.name, &spec);
        acting.sync()?;
        match acting.status() {
            Status::Active if !acting.is_read_only() => {}
            Status::Active => {
                return Err(Error::Security("the sub-vault shows a security alert; open it on a member device first".into()));
            }
            _ => return Err(Error::Security("the link no longer works: its device was removed from the sub-vault".into())),
        }
        self.join_through(&mut acting, &spec, device_name, link.password.as_bytes())
    }

    /// A session that acts for another member of a vault, whose keys this device holds. It
    /// lives in memory only.
    fn acting_session(&self, device: DeviceKeys, anchor: KnownBlock, vault: &str, name: &str, spec: &StoreSpec) -> Session {
        Session {
            home: self.home.clone(),
            local_id: String::new(),
            cache_key: crypto::random_key(),
            state: LocalVault {
                accepted: BTreeMap::new(),
                alerts: Vec::new(),
                legacy_approvals: BTreeMap::new(),
                cache: None,
                chain: vec![anchor],
                device: device.id,
                gc_at: 0,
                legacy_gen_history: None,
                heads: Vec::new(),
                hlc: Hlc::ZERO,
                head_hlcs: BTreeMap::new(),
                ignored: BTreeSet::new(),
                missing: BTreeMap::new(),
                join: None,
                key_file: device.key_file.clone(),
                mine: BTreeSet::new(),
                name: name.to_string(),
                next_alert: 1,
                notices: Vec::new(),
                status: Status::Active,
                store: spec.locator.clone(),
                store_auth: spec.auth.clone(),
                unsynced: false,
                v: 1,
                vault: vault.to_string(),
                wifi: Default::default(),
            },
            device,
            profile: self.profile,
            ephemeral: true,
            deferred_upload: false,
            upload_error: None,
        }
    }

    /// Join a vault and approve the request as `acting`. No code is compared, because both
    /// sides are this device.
    fn join_through(&mut self, acting: &mut Session, spec: &StoreSpec, device_name: &str, master_password: &[u8]) -> Result<Session> {
        let (mut new, _) = self.begin_join(spec, device_name)?;
        let request = new.state.join.as_ref().map(|j| Hash::of(&j.request)).ok_or_else(|| Error::invalid("no join request"))?;
        if let Err(e) = acting.approve_request(&request, master_password) {
            let _ = self.remove_vault(&new.local_id.clone());
            return Err(e);
        }
        new.sync()?;
        Ok(new)
    }
}

// ---------------------------------------------------------------------------
// Paper backups (design.md §16)

/// A vault seen through a paper backup: read, but nothing written yet.
pub struct PaperAccess {
    acting: Session,
    spec: StoreSpec,
}

/// A paper backup of a vault, for the device list.
#[derive(Clone, Debug)]
pub struct PaperStatus {
    pub device: Hash,
    pub name: String,
    /// When it was made (Unix ms), and by which device.
    pub added: u64,
    pub by: String,
    pub info: model::PaperInfo,
    /// Why to print a new one; empty when it is up to date as far as this device knows.
    pub hints: Vec<String>,
}

impl PaperAccess {
    pub fn vault_name(&self) -> &str {
        self.acting.name()
    }

    pub fn store(&self) -> &StoreSpec {
        &self.spec
    }

    /// Entries, without the trash.
    pub fn items(&self) -> usize {
        self.acting.state().map_or(0, |s| s.items.values().filter(|i| !i.is_trashed()).count())
    }

    /// When the vault was last changed (Unix ms) and by which device. A manipulated store
    /// can hide newer changes from a sheet of paper, so the apps show this before anything
    /// is taken over.
    pub fn last_change(&self) -> Option<(u64, String)> {
        let st = self.acting.state()?;
        let author = Hash::from_hex(&st.author).ok()?;
        let name = self.acting.chain_history().into_iter().rev().filter_map(|(_, _, m)| m).find_map(|m| m.member(&author).map(|x| x.name.clone()));
        Some((st.hlc.millis(), name.unwrap_or_else(|| "a removed device".into())))
    }

    /// [`PaperAccess::last_change`] as a line of text.
    pub fn last_change_text(&self) -> String {
        self.last_change().map_or_else(String::new, |(at, by)| format!("Last change {} by {by:?}", crate::audit::date(at)))
    }

    /// Why no device can be added right now (a security alert); the entries can still be
    /// copied into a new vault.
    pub fn problem(&self) -> Option<String> {
        if self.acting.needs_update() {
            return Some("This vault was changed by a newer version of Rootvault. Update Rootvault to restore it.".into());
        }
        self.acting.alerts().iter().find(|a| a.blocks_writes()).map(|a| a.message.clone())
    }

    /// Check the current master password of the vault (slow).
    pub fn verify_master_password(&self, password: &[u8]) -> Result<()> {
        self.acting.verify_master_password(password)
    }
}

impl App {
    /// Go to the vault store with an opened paper backup. Nothing is written.
    pub fn open_paper(&self, paper: &PaperSecret, store: impl IntoStoreSpec) -> Result<PaperAccess> {
        let spec = store.into_spec()?;
        let opened = Store::open(&spec)?;
        let foreign = || Error::invalid("this store holds another vault than the paper backup, or an older copy of it from before the backup was made");
        let (height, hash) = opened.block_names()?.into_iter().find(|(_, h)| h.0.starts_with(&paper.anchor)).ok_or_else(foreign)?;
        let bytes = opened.read_block(height, &hash)?.map_err(|r| Error::Security(format!("{}: {}", r.file, r.reason)))?;
        let block = chain::parse_block(&bytes)?;
        if paper.vault.as_ref().is_some_and(|v| *v != block.vault) || block.height != height {
            return Err(foreign());
        }
        let device = match &paper.device {
            Some(d) => DeviceKeys::open(d.secret.clone(), &d.key_file)?,
            // The typed code holds only the secret; one of the key files opens with it.
            None => {
                let mut found = None;
                for id in opened.key_ids()? {
                    if let Ok(bytes) = opened.read_key(&id)?
                        && let Ok(d) = DeviceKeys::open(paper.secret.clone(), &bytes)
                    {
                        found = Some(d);
                        break;
                    }
                }
                found.ok_or_else(paper_removed)?
            }
        };
        let secret = chain::open_wrap(&block, device.kem())?.ok_or_else(foreign)?;
        let anchor = KnownBlock { bytes, hash, height, secret: Some(secret) };
        let name = anchor.meta()?.ok_or(Error::Decrypt)?.name;
        let mut acting = self.acting_session(device, anchor, &block.vault, &name, &spec);
        acting.sync()?;
        if acting.status() != Status::Active {
            return Err(paper_removed());
        }
        if acting.state().is_none() {
            return Err(Error::invalid("the vault store holds no data this paper backup can read; if the store is still being copied, wait until it is complete"));
        }
        Ok(PaperAccess { acting, spec })
    }

    /// Add this device to the vault of a paper backup. Needs the vault's current master
    /// password. The backup stays valid.
    pub fn join_with_paper(&mut self, access: &mut PaperAccess, device_name: &str, master_password: &[u8]) -> Result<Session> {
        check_name(device_name)?;
        if let Some(p) = access.problem() {
            return Err(Error::Security(p));
        }
        // Before a request is written that a wrong password would leave behind.
        access.verify_master_password(master_password)?;
        let spec = access.spec.clone();
        self.join_through(&mut access.acting, &spec, device_name, master_password)
    }

    /// Copy everything a paper backup can read into a new vault with its own master
    /// password: the way back when the current master password is lost. The old vault stays
    /// as it is.
    pub fn copy_with_paper(&mut self, access: &PaperAccess, store: impl IntoStoreSpec, vault_name: &str, device_name: &str, master_password: &[u8]) -> Result<Session> {
        if access.acting.needs_update() {
            return Err(Error::NeedsUpdate(access.acting.state().map_or(0, |s| s.v)));
        }
        let mut old = access.acting.state().cloned().ok_or_else(|| Error::invalid("the paper backup shows no data"))?;
        // Those devices are not members of the new vault.
        old.papers.clear();
        old.seen.clear();
        let mut new = self.create_vault(store, vault_name, device_name, master_password)?;
        new.edit(|st, clock| {
            clock.observe(old.max_hlc());
            *st = VaultState::merge(st, &old);
            Ok(())
        })?;
        Ok(new)
    }
}

fn paper_removed() -> Error {
    Error::invalid("this paper backup was removed from the vault and no longer opens it")
}

fn store_digest(spec: &StoreSpec) -> Result<Hash> {
    let auth = match &spec.auth {
        Some(a) => Zeroizing::new(encoding::to_canonical(a)?),
        None => Zeroizing::new(Vec::new()),
    };
    Ok(Hash::of(&Zeroizing::new([b"rootvault-paper-store\0", spec.locator.as_bytes(), b"\0", &auth].concat())))
}

impl Session {
    /// Make a paper backup: a new device of the vault whose secret exists only on the
    /// result. Needs the master password (one block is written) and the vault store.
    pub fn create_paper(&mut self, options: &PaperOptions, master_password: &[u8]) -> Result<PaperBackup> {
        check_name(&options.name)?;
        options.check()?;
        let device = DeviceKeys::generate()?;
        let request = Request {
            block: self.latest_block(),
            kdf: self.profile.pairing.with_new_salt(),
            key: device.key_file.clone(),
            name: options.name.trim().to_string(),
            v: 1,
        };
        let anchor = self.locked(|s| {
            let store = s.prepare_membership_change()?;
            s.add_member(&store, &request, master_password, None)
        })?;
        let store = self.store_spec();
        let made = PaperBackup::make(
            options,
            Making {
                device: &device,
                anchor,
                height: self.height().unwrap_or(0),
                vault: self.vault_id(),
                vault_name: self.name(),
                store: &store,
                created: hlc::now_millis(),
                master_password,
                cost: self.profile.travel,
            },
        );
        let made = match made {
            Ok(m) => m,
            Err(e) => {
                let _ = self.revoke(&device.id, master_password);
                return Err(e);
            }
        };
        let info = model::PaperInfo {
            key: options.key,
            protected: options.protect,
            salt: self.master_salt().unwrap_or_default(),
            split: options.split,
            store: store_digest(&store)?,
        };
        // Only a note for the device list: the backup works without it.
        let _ = self.edit(|st, c| {
            st.papers.insert(device.id.to_hex(), model::Reg::new(model::Opt::Some(info), c.tick()));
            Ok(())
        });
        Ok(made)
    }

    /// The paper backups that are members of the vault, oldest first.
    pub fn papers(&self) -> Result<Vec<PaperStatus>> {
        let Some(st) = self.state() else { return Ok(Vec::new()) };
        let members = self.members()?;
        let mut out = Vec::new();
        for m in &members {
            let Some(info) = st.papers.get(&m.id.to_hex()).and_then(|r| r.val.as_ref()) else { continue };
            let mut hints = Vec::new();
            if info.protected && self.master_salt().is_some_and(|s| s != info.salt) {
                hints.push("It still asks for the old master password. Print a new one if you may forget that.".into());
            }
            let maker = members.iter().find(|x| x.id == m.by);
            // Every device has its own address and login, so only the maker can compare.
            if m.by == self.device.id && store_digest(&self.store_spec())? != info.store {
                hints.push("The vault store or its login changed since it was made. Print a new one.".into());
            } else if maker.is_none() {
                hints.push("The device that made it was removed. If its login to the vault store was withdrawn too, print a new one.".into());
            }
            out.push(PaperStatus {
                device: m.id,
                name: m.name.clone(),
                added: m.added,
                by: maker.map_or_else(|| "a removed device".into(), |x| x.name.clone()),
                info: info.clone(),
                hints,
            });
        }
        out.sort_by_key(|p| p.added);
        Ok(out)
    }

    /// A free name for the next paper backup: "Paper backup", "Paper backup 2", …
    pub fn next_paper_name(&self) -> String {
        let taken: Vec<String> = self.members().unwrap_or_default().into_iter().map(|m| m.name).collect();
        (1..)
            .map(|n| if n == 1 { paper::DEFAULT_NAME.to_string() } else { format!("{} {n}", paper::DEFAULT_NAME) })
            .find(|n| !taken.iter().any(|t| eq_fold(t, n)))
            .unwrap_or_default()
    }
}

fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.len() > 64 {
        return Err(Error::invalid("names must be 1 to 64 bytes"));
    }
    Ok(())
}

fn load_local(home: &Home, local_id: &str, key: &Key) -> Result<LocalVault> {
    let sealed = std::fs::read(home.vault_path(local_id))?;
    let plain = crypto::open(key, LOCAL_AAD, &sealed)?;
    let lv: LocalVault = encoding::from_padded(&plain)?;
    if lv.v != 1 {
        return Err(Error::Format("unsupported local state version".into()));
    }
    Ok(lv)
}

fn save_local(home: &Home, local_id: &str, key: &Key, lv: &LocalVault) -> Result<()> {
    std::fs::create_dir_all(home.dir.join("vaults"))?;
    let plain = Zeroizing::new(encoding::to_padded(lv, LOCAL_PAD)?);
    store::write_atomic_replace(&home.vault_path(local_id), &crypto::seal(key, LOCAL_AAD, &plain))
}

/// Verify the chain from genesis (used by a joining device that has no anchor yet; the
/// result is authenticated afterwards by the out-of-band code).
pub(crate) fn discover_tip(store: &Store) -> Result<(KnownBlock, String)> {
    let (blocks, _) = store.blocks()?;
    let parsed: Vec<(u64, Hash, Vec<u8>, Block)> = blocks
        .into_iter()
        .filter_map(|(h, hash, bytes)| {
            let b = chain::parse_block(&bytes).ok()?;
            (b.height == h).then_some((h, hash, bytes, b))
        })
        .collect();
    let geneses: Vec<_> = parsed
        .iter()
        .filter(|(h, _, _, b)| *h == 0 && chain::verify_block(b, &b.spk).is_ok())
        .collect();
    let [genesis] = geneses.as_slice() else {
        return Err(Error::Security("the store does not contain exactly one valid genesis block".into()));
    };
    let vault = genesis.3.vault.clone();
    let mut tip = (*genesis).clone();
    loop {
        let next: Vec<_> = parsed
            .iter()
            .filter(|(h, _, _, b)| {
                *h == tip.0 + 1
                    && b.vault == vault
                    && b.prev == Some(tip.1)
                    && chain::verify_block(b, &tip.3.spk).is_ok()
            })
            .collect();
        match next.as_slice() {
            [] => break,
            [one] => tip = (*one).clone(),
            _ => return Err(Error::Security("the chain has a fork; resolve it on an existing device first".into())),
        }
    }
    Ok((KnownBlock { bytes: tip.2, hash: tip.1, height: tip.0, secret: None }, vault))
}

// ---------------------------------------------------------------------------
// Session

pub struct Session {
    home: Home,
    local_id: String,
    cache_key: Key,
    device: DeviceKeys,
    state: LocalVault,
    profile: KdfProfile,
    /// Lives in memory only (a link device acting for a moment); never saved.
    ephemeral: bool,
    /// [`Session::edit`] only changes this device's copy; a later sync uploads it.
    deferred_upload: bool,
    /// Most recent failed attempt in this session. The queue itself is saved in LocalVault.
    upload_error: Option<String>,
}

struct PreparedSnapshot {
    block: Hash,
    parents: Vec<Hash>,
    state: VaultState,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct SyncReport {
    pub new_blocks: usize,
    pub new_snapshots: usize,
    pub ignored_snapshots: usize,
    pub new_alerts: Vec<Alert>,
    pub wrote_snapshot: bool,
    pub joined: bool,
    /// The join request no longer matches the chain (another block was written).
    pub join_stale: bool,
    /// Local edits made while the store was unreachable were uploaded.
    pub uploaded_local: bool,
    /// The daily garbage collection ran during this sync.
    pub gc: Option<GcReport>,
}

/// What [`Session::relocate`] did.
#[derive(Clone, Debug, Default)]
pub struct Relocated {
    /// The new location was empty and was set up as a store.
    pub created: bool,
    /// The old store was reachable and its files were copied.
    pub old_reachable: bool,
    /// Files copied from the old store.
    pub copied: usize,
    /// The sync against the new store.
    pub report: SyncReport,
}

#[derive(Clone, Debug)]
pub struct PendingRequest {
    pub id: Hash,
    pub name: String,
    pub device: Hash,
    pub code: Code,
    /// The request was made for the current latest block.
    pub current: bool,
}

/// A competing branch of a chain fork: the block at the fork height and the blocks that
/// follow it up to the branch tip.
#[derive(Clone, Debug)]
pub struct ForkBranch {
    /// The block at the fork height.
    pub hash: Hash,
    /// Who wrote the block at the fork height.
    pub author: String,
    /// When the branch tip was written.
    pub time: u64,
    /// Members at the branch tip.
    pub members: Vec<String>,
    /// This device can sign on top of the branch tip (it is a member there).
    pub member: bool,
    /// Blocks on the branch, from the fork height to the tip.
    pub blocks: usize,
}

type StoreBlock = (Hash, Vec<u8>, Block);

/// The branch that starts with `first`: it and the blocks that follow it, as long as each
/// has exactly one validly signed successor in `by_height`.
fn branch_of(by_height: &BTreeMap<u64, Vec<StoreBlock>>, first: &StoreBlock) -> Vec<StoreBlock> {
    let mut out = vec![first.clone()];
    loop {
        let last = out.last().expect("branch is never empty");
        let next: Vec<&StoreBlock> = by_height
            .get(&(last.2.height + 1))
            .into_iter()
            .flatten()
            .filter(|(_, _, b)| b.prev == Some(last.0) && chain::verify_block(b, &last.2.spk).is_ok())
            .collect();
        if next.len() != 1 {
            return out;
        }
        out.push(next[0].clone());
    }
}

/// Store blocks grouped by height.
fn blocks_by_height(files: &[(u64, Hash, Vec<u8>)]) -> BTreeMap<u64, Vec<StoreBlock>> {
    let mut out: BTreeMap<u64, Vec<StoreBlock>> = BTreeMap::new();
    for (h, hash, bytes) in files {
        if let Ok(b) = chain::parse_block(bytes)
            && b.height == *h
        {
            out.entry(*h).or_default().push((*hash, bytes.clone(), b));
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForkChoice {
    Keep(usize),
    /// Union of additions, with revocations winning.
    Merge,
    /// "I didn't do this": membership before the fork, new master password required.
    Compromised,
}

/// Prepared file-based sign-in, waiting for the user to compare the second code.
pub struct PendingSignin {
    local_id: String,
    device: Hash,
    request: Hash,
    pub code: Code,
    prev: KnownBlock,
    new: KnownBlock,
    store: StoreSpec,
    vault: String,
}

impl PendingSignin {
    /// The store the device will use (from the sign-in file unless one was given).
    pub fn store(&self) -> &StoreSpec {
        &self.store
    }

    /// Use another store or add credentials before confirming.
    pub fn set_store(&mut self, spec: StoreSpec) {
        self.store = spec;
    }
}

impl Session {
    pub fn local_id(&self) -> &str {
        &self.local_id
    }

    pub fn device_id(&self) -> Hash {
        self.device.id
    }

    pub fn status(&self) -> Status {
        self.state.status
    }

    pub fn name(&self) -> &str {
        &self.state.name
    }

    pub fn store_path(&self) -> &str {
        &self.state.store
    }

    pub fn vault_id(&self) -> &str {
        &self.state.vault
    }

    pub fn height(&self) -> Option<u64> {
        self.state.chain.last().map(|b| b.height)
    }

    pub fn latest_block(&self) -> Option<Hash> {
        self.state.chain.last().map(|b| b.hash)
    }

    pub fn alerts(&self) -> &[Alert] {
        &self.state.alerts
    }

    pub fn is_read_only(&self) -> bool {
        self.state.status != Status::Active || self.state.alerts.iter().any(Alert::blocks_writes) || self.needs_update()
    }

    /// The vault holds changes of a newer Rootvault version that this build cannot keep
    /// correctly, so it is read-only here (format.md §7.4).
    pub fn needs_update(&self) -> bool {
        self.state.cache.as_ref().is_some_and(|c| c.v > crate::model::STATE_VERSION)
    }

    pub fn heads(&self) -> &[Hash] {
        &self.state.heads
    }

    /// Cached merged vault content.
    pub fn state(&self) -> Option<&VaultState> {
        self.state.cache.as_ref()
    }

    /// This device's Wi-Fi sync settings for the vault (crate::wifi).
    pub fn wifi_sync(&self) -> &crate::wifi::WifiSync {
        &self.state.wifi
    }

    pub fn set_wifi_sync(&mut self, w: crate::wifi::WifiSync) -> Result<()> {
        self.locked(|s| {
            s.state.wifi = w;
            Ok(())
        })
    }

    /// Export the items that are not in the trash and match `query` and `tag` (design.md
    /// §11). The encrypted container uses the daily-unlock Argon2id cost.
    pub fn export(&self, query: &str, tag: Option<&str>, format: ExportFormat, passphrase: Option<&[u8]>) -> Result<(Zeroizing<Vec<u8>>, ExportReport)> {
        let st = self.state().ok_or(Error::Revoked)?;
        let file = st.export(&st.export_selection(query, tag)?)?;
        export::encode(&file, format, passphrase, self.profile.unlock)
    }

    /// Import a file read with [`export::read`], as one edit (one snapshot).
    pub fn import(&mut self, file: &ExportFile) -> Result<ImportReport> {
        self.edit(|st, c| st.import(c, file))
    }

    pub fn latest_meta(&self) -> Result<Option<BlockMeta>> {
        match self.state.chain.iter().rev().find(|b| b.secret.is_some()) {
            Some(b) => b.meta(),
            None => Ok(None),
        }
    }

    pub fn members(&self) -> Result<Vec<Member>> {
        Ok(self.latest_meta()?.map(|m| m.members).unwrap_or_default())
    }

    pub fn device_name(&self) -> String {
        self.latest_meta()
            .ok()
            .flatten()
            .and_then(|m| m.member(&self.device.id).map(|x| x.name.clone()))
            .unwrap_or_else(|| "this device".into())
    }

    /// History of the chain as seen by this device: (height, hash, meta if readable).
    pub fn chain_history(&self) -> Vec<(u64, Hash, Option<BlockMeta>)> {
        self.state.chain.iter().map(|b| (b.height, b.hash, b.meta().ok().flatten())).collect()
    }

    /// The pairing code of a pending join (shown again when the user comes back to it).
    pub fn join_code(&self) -> Option<Code> {
        let j = self.state.join.as_ref()?;
        let req: Request = encoding::from_canonical(&j.request).ok()?;
        pairing::request_code(&j.request, &req.kdf).ok()
    }

    /// The request of a pending join, to show its QR code or share it as a file again.
    pub fn join_request(&self) -> Option<&[u8]> {
        self.state.join.as_ref().map(|j| j.request.as_slice())
    }

    /// The store a scanned second QR code names (with its credentials), checked like user
    /// input. Apps ask for a folder of their own when it is one: its path belongs to the
    /// other device.
    pub fn qr_signin_store(&self, bytes: &[u8]) -> Result<StoreSpec> {
        let q = pairing::open_qr_signin(self.device.kem(), bytes)?;
        StoreSpec::parse(&q.store, q.auth.clone())
    }

    /// A pending join that waits for a sign-in file (no shared store folder).
    pub fn is_file_join(&self) -> bool {
        self.state.status == Status::Joining && self.state.store.is_empty()
    }

    /// Check a master password against the latest block (slow: derives the signing key).
    pub fn verify_master_password(&self, password: &[u8]) -> Result<()> {
        let tip = self.state.chain.last().ok_or_else(|| Error::invalid("empty chain"))?;
        let block = tip.block()?;
        let keys = tip.keys().ok_or(Error::Revoked)?;
        let signer = chain::signing_key(password, &block.kdf, &keys.pepper)?;
        if *signer.public() != block.spk {
            return Err(Error::WrongPassword);
        }
        Ok(())
    }

    /// Hex of the KDF salt of the latest verified block; it changes exactly when the
    /// master password changes. `None` while joining.
    pub fn master_salt(&self) -> Option<String> {
        if self.state.status != Status::Active {
            return None;
        }
        let tip = self.state.chain.last()?;
        tip.keys()?;
        Some(encoding::hex(&tip.block().ok()?.kdf.salt))
    }

    /// Generator history, newest first (synced in the vault).
    pub fn generator_history(&self) -> &[GenEntry] {
        self.state.cache.as_ref().map_or(&[], |c| c.history.as_slice())
    }

    /// Remember a generated value in the vault's history. A read-only vault (an
    /// unresolved alert) skips this silently: generating must keep working there.
    pub fn record_generated(&mut self, kind: &str, value: &str) -> Result<()> {
        if value.is_empty() || self.is_read_only() {
            return Ok(());
        }
        self.edit(|st, clock| {
            st.record_generated(kind, value, clock.tick());
            Ok(())
        })
    }

    /// Clear the generator history on every device.
    pub fn clear_generator_history(&mut self) -> Result<()> {
        self.edit(|st, clock| {
            st.clear_history(clock.tick());
            Ok(())
        })
    }

    pub fn take_notices(&mut self) -> Result<Vec<Notice>> {
        self.locked(|s| Ok(std::mem::take(&mut s.state.notices)))
    }

    pub fn dismiss_alert(&mut self, id: u64) -> Result<()> {
        self.locked(|s| {
            let a = s.state.alerts.iter().find(|a| a.id == id).ok_or_else(|| Error::NotFound(format!("alert {id}")))?;
            if a.kind == AlertKind::Fork {
                return Err(Error::invalid("a fork must be resolved, not dismissed"));
            }
            let kind = a.kind;
            s.state.alerts.retain(|a| a.id != id);
            if kind == AlertKind::Rollback {
                // A block still missing starts a new grace period.
                s.state.missing.clear();
            }
            // After a rollback, republish what this device still knows: its chain blocks
            // and a snapshot of the cached state.
            // Other rollback alerts don't stop this: republishing is what repairs them, and
            // the next sync would raise the dismissed alert again otherwise. A fork does.
            let fork = s.state.alerts.iter().any(|a| a.kind == AlertKind::Fork);
            if kind == AlertKind::Rollback && s.state.status == Status::Active && !fork {
                let store = s.store()?;
                for kb in &s.state.chain {
                    store.write_block(kb.height, &kb.bytes)?;
                }
                s.write_snapshot(&store, true)?;
            }
            Ok(())
        })
    }

    /// Reload state from disk under the installation lock, run `f`, save.
    fn locked<R>(&mut self, f: impl FnOnce(&mut Session) -> Result<R>) -> Result<R> {
        if self.ephemeral {
            return f(self);
        }
        let _lock = self.home.lock()?;
        self.state = load_local(&self.home, &self.local_id, &self.cache_key)?;
        self.migrate_approvals()?;
        let r = f(self);
        save_local(&self.home, &self.local_id, &self.cache_key, &self.state)?;
        r
    }

    fn store(&self) -> Result<Store> {
        Store::open(&self.store_spec())
    }

    /// The store and the credentials this device uses for it.
    pub fn store_spec(&self) -> StoreSpec {
        StoreSpec { locator: self.state.store.clone(), auth: self.state.store_auth.clone() }
    }

    fn clock(&self) -> Clock {
        Clock::new(self.device.node(), self.state.hlc)
    }

    fn alert(&mut self, report: &mut SyncReport, kind: AlertKind, message: String, height: Option<u64>, blocks: Vec<Hash>) {
        if self.state.alerts.iter().any(|a| a.kind == kind && a.message == message) {
            return;
        }
        let a = Alert { blocks, height, id: self.state.next_alert, kind, message, time: hlc::now_millis() };
        self.state.next_alert += 1;
        report.new_alerts.push(a.clone());
        self.state.alerts.push(a);
    }

    /// Note that chain block `hash` is referenced but missing; true once that has lasted
    /// [`MISSING_GRACE_MS`].
    fn missing_too_long(&mut self, hash: Hash) -> bool {
        let now = hlc::now_millis();
        let since = *self.state.missing.entry(hash).or_insert(now);
        now.saturating_sub(since) >= MISSING_GRACE_MS
    }

    /// Test hook: pretend the missing blocks were noticed `ms` earlier.
    #[doc(hidden)]
    pub fn backdate_missing_blocks(&mut self, ms: u64) -> Result<()> {
        self.locked(|s| {
            for t in s.state.missing.values_mut() {
                *t = t.saturating_sub(ms);
            }
            Ok(())
        })
    }

    fn report_rejected(&mut self, report: &mut SyncReport, rejected: Vec<Rejected>) {
        for r in rejected {
            let msg = format!("{}: {}", r.file, r.reason);
            self.alert(report, AlertKind::Tamper, msg, None, Vec::new());
        }
    }

    // ---- sync

    pub fn sync(&mut self) -> Result<SyncReport> {
        let result = self.locked(|s| s.sync_inner());
        self.upload_error = result.as_ref().err().map(ToString::to_string);
        result
    }

    fn sync_inner(&mut self) -> Result<SyncReport> {
        self.sync_inner_with_upload(true)
    }

    fn sync_inner_with_upload(&mut self, upload: bool) -> Result<SyncReport> {
        let mut report = SyncReport::default();
        match self.state.status {
            Status::Revoked => return Ok(report),
            Status::Joining => {
                if self.state.store.is_empty() {
                    return Ok(report);
                }
                self.poll_join(&mut report)?;
                if self.state.status != Status::Active {
                    return Ok(report);
                }
            }
            Status::Active => {}
        }
        let store = self.store()?;
        self.sync_chain(&store, &mut report)?;
        if self.state.status == Status::Active {
            self.sync_snapshots(&store, &mut report)?;
            // Damaged join requests are reported like other damaged store files.
            let (_, rejected) = store.requests()?;
            self.report_rejected(&mut report, rejected);
        }
        if self.state.status != Status::Active {
            self.state.unsynced = false;
        } else if upload && self.state.unsynced && !self.is_read_only() {
            self.write_snapshot(&store, true)?;
            report.wrote_snapshot = true;
            report.uploaded_local = true;
        }
        let now = hlc::now_millis();
        if !self.ephemeral && self.state.status == Status::Active && !self.state.unsynced && !self.is_read_only() && now.saturating_sub(self.state.gc_at) >= gc::INTERVAL_MS {
            // Garbage collection never fails a sync; an unreachable store retries next time.
            if let Ok(r) = self.gc_inner(&store, now, false) {
                self.state.gc_at = now;
                report.gc = Some(r);
            }
        }
        Ok(report)
    }

    /// Run garbage collection now (design.md §4): purge items that have been in the trash
    /// for [`gc::TRASH_DAYS`] days and delete snapshots outside the retention policy that
    /// a current snapshot includes. With `dry_run`, only report what would happen.
    pub fn collect_garbage(&mut self, dry_run: bool) -> Result<GcReport> {
        self.collect_garbage_at(hlc::now_millis(), dry_run)
    }

    /// [`Session::collect_garbage`] as if the clock showed `now` (Unix ms), for tests.
    #[doc(hidden)]
    pub fn collect_garbage_at(&mut self, now: u64, dry_run: bool) -> Result<GcReport> {
        self.locked(|s| {
            s.sync_inner()?;
            s.require_writable()?;
            let store = s.store()?;
            let r = s.gc_inner(&store, now, dry_run)?;
            if !dry_run {
                s.state.gc_at = now;
            }
            Ok(r)
        })
    }

    /// Read snapshots whose acceptance record lacks the writer's hlc (written by earlier
    /// builds) and fill it in. Snapshots that cannot be read stay as they are.
    fn fill_accepted_meta(&mut self, store: &Store, ids: &[Hash]) -> Result<()> {
        for id in ids {
            let Some(a) = self.state.accepted.get(id) else { continue };
            if a.hlc.is_some() {
                continue;
            }
            let Some(keys) = self.state.chain.iter().find(|b| b.hash == a.block).and_then(KnownBlock::keys) else { continue };
            let Ok(bytes) = store.read_snapshot(id)? else { continue };
            let Ok(st) = snapshot::parse_snapshot(&bytes).and_then(|f| snapshot::open_snapshot(&f, &keys)) else { continue };
            if let Some(a) = self.state.accepted.get_mut(id) {
                a.hlc = Some(st.hlc);
                a.seen = st.seen.clone();
            }
        }
        Ok(())
    }

    fn gc_inner(&mut self, store: &Store, now: u64, dry_run: bool) -> Result<GcReport> {
        self.require_writable()?;
        let mut report = GcReport::default();

        // 1. Trash: purge items deleted more than TRASH_DAYS ago, in a new snapshot.
        if let Some(cache) = &self.state.cache {
            let due = cache.purgeable(now.saturating_sub(gc::TRASH_DAYS * gc::DAY_MS));
            if !due.is_empty() {
                report.purged_items = due.len();
                if !dry_run {
                    let mut st = cache.clone();
                    st.purge(&due);
                    self.state.cache = Some(st);
                    self.state.unsynced = true;
                    self.write_snapshot(store, true)?;
                }
            }
        }

        // 2. Snapshots.
        let present: BTreeSet<Hash> = store.snapshot_ids()?.0.into_iter().collect();
        let heads: BTreeSet<Hash> = self.state.heads.iter().copied().collect();
        if heads.is_empty() || !heads.is_subset(&present) {
            // A listing that lags behind (remote store) or a store that lost a head: leave
            // everything for now; the rollback check deals with the latter.
            report.skipped = Some("a current snapshot is missing from the store listing".into());
            report.kept_snapshots = present.len();
            return Ok(report);
        }
        let ids: Vec<Hash> = present.iter().filter(|id| self.state.accepted.contains_key(id)).copied().collect();
        self.fill_accepted_meta(store, &ids)?;

        let head_seen: Vec<Vec<Hlc>> = heads.iter().filter_map(|h| self.state.accepted.get(h)).map(|a| a.seen.clone()).collect();
        let covered_by_heads = |t: Hlc| head_seen.iter().any(|seen| model::covers(seen, t));
        // Structural ancestors of the heads (also covers vaults written before `seen`).
        let mut ancestors: BTreeSet<Hash> = BTreeSet::new();
        let mut stack: Vec<Hash> = heads.iter().flat_map(|h| self.state.accepted.get(h)).flat_map(|a| a.parents.iter().copied()).collect();
        while let Some(h) = stack.pop() {
            if ancestors.insert(h)
                && let Some(a) = self.state.accepted.get(&h)
            {
                stack.extend(a.parents.iter().copied());
            }
        }

        let timed: Vec<(Hash, Hlc)> = ids.iter().filter_map(|id| Some((*id, self.state.accepted.get(id)?.hlc?))).collect();
        let keep = gc::retained(&timed, now);
        let mut delete: Vec<Hash> = timed
            .iter()
            .filter(|(id, t)| !heads.contains(id) && !keep.contains(id) && (ancestors.contains(id) || covered_by_heads(*t)))
            .map(|(id, _)| *id)
            .collect();

        // Snapshots ignored as written under an outdated block: delete those a head
        // includes, and those whose writer is no longer a member. Files this device
        // cannot decrypt stay.
        let members: BTreeSet<String> = self.members()?.iter().map(|m| m.id.to_hex()).collect();
        let block_keys: BTreeMap<Hash, BlockKeys> = self.state.chain.iter().filter_map(|b| b.keys().map(|k| (b.hash, k))).collect();
        let ignored: Vec<Hash> = self.state.ignored.iter().filter(|id| present.contains(id)).copied().collect();
        for id in ignored {
            if delete.len() >= gc::MAX_DELETIONS {
                break;
            }
            let Ok(bytes) = store.read_snapshot(&id)? else { continue };
            let Ok(f) = snapshot::parse_snapshot(&bytes) else { continue };
            let Some(keys) = block_keys.get(&f.block) else { continue };
            let Ok(st) = snapshot::open_snapshot(&f, keys) else { continue };
            if covered_by_heads(st.hlc) || !members.contains(&st.author) {
                delete.push(id);
            }
        }

        delete.sort_by_key(|id| self.state.accepted.get(id).and_then(|a| a.hlc));
        if delete.len() > gc::MAX_DELETIONS {
            delete.truncate(gc::MAX_DELETIONS);
            report.more = true;
        }
        report.kept_snapshots = present.len() - delete.len();
        if !dry_run {
            for id in &delete {
                store.delete_snapshot(id)?;
                self.state.accepted.remove(id);
                self.state.ignored.remove(id);
                self.state.mine.remove(id);
            }
            // Forget snapshots that other devices deleted. Heads stay (a lagging listing
            // must not make this device forget what it knows).
            self.state.accepted.retain(|id, _| present.contains(id) || heads.contains(id));
            self.state.ignored.retain(|id| present.contains(id));
            self.state.mine.retain(|id| present.contains(id) || heads.contains(id));
        }
        report.deleted_snapshots = delete;
        Ok(report)
    }

    fn poll_join(&mut self, report: &mut SyncReport) -> Result<()> {
        let store = self.store()?;
        let anchor = self.state.chain.last().cloned().ok_or_else(|| Error::invalid("no anchor block"))?;
        let anchor_block = anchor.block()?;
        // Only blocks right after the anchor can carry the approval: list the chain and
        // download just those (a poll is one listing while nobody has approved yet).
        let next: Vec<(u64, Hash)> = store.block_names()?.into_iter().filter(|(h, _)| *h == anchor.height + 1).collect();
        for (h, hash) in next {
            let Ok(bytes) = store.read_block(h, &hash)? else { continue };
            let Ok(b) = chain::parse_block(&bytes) else { continue };
            if b.prev != Some(anchor.hash) || b.vault != self.state.vault || chain::verify_block(&b, &anchor_block.spk).is_err() {
                continue;
            }
            match chain::open_wrap(&b, self.device.kem())? {
                Some(secret) => {
                    let kb = KnownBlock { bytes, hash, height: h, secret: Some(secret) };
                    let meta = kb.meta()?.ok_or(Error::Decrypt)?;
                    self.state.name = meta.name.clone();
                    self.state.chain.push(kb);
                    self.state.status = Status::Active;
                    self.state.join = None;
                    report.joined = true;
                    report.join_stale = false;
                    report.new_blocks += 1;
                    return Ok(());
                }
                None => report.join_stale = true,
            }
        }
        Ok(())
    }

    fn sync_chain(&mut self, store: &Store, report: &mut SyncReport) -> Result<()> {
        // Only blocks this device does not hold yet are downloaded (design.md §4).
        let names = store.block_names()?;
        let known: BTreeMap<Hash, &KnownBlock> = self.state.chain.iter().map(|kb| (kb.hash, kb)).collect();
        let mut files = Vec::new();
        let mut rejected = Vec::new();
        // Listed blocks whose file does not match its name: as good as missing.
        let mut unreadable = BTreeSet::new();
        for (h, hash) in &names {
            match known.get(hash) {
                Some(kb) if kb.height == *h => files.push((*h, *hash, kb.bytes.clone())),
                _ => match store.read_block(*h, hash)? {
                    Ok(b) => files.push((*h, *hash, b)),
                    Err(r) => {
                        rejected.push(r);
                        unreadable.insert(*hash);
                    }
                },
            }
        }
        self.report_rejected(report, rejected);
        let listed: BTreeSet<Hash> = names.iter().map(|(_, h)| *h).filter(|h| !unreadable.contains(h)).collect();
        self.state.missing.retain(|h, _| !listed.contains(h));
        let mut by_height: BTreeMap<u64, Vec<(Hash, Vec<u8>, Block)>> = BTreeMap::new();
        for (h, hash, bytes) in files {
            match chain::parse_block(&bytes) {
                Ok(b) if b.height == h && b.vault == self.state.vault => {
                    by_height.entry(h).or_default().push((hash, bytes, b))
                }
                Ok(_) => self.alert(report, AlertKind::Tamper, format!("block {hash}: wrong vault or height"), None, Vec::new()),
                Err(e) => self.alert(report, AlertKind::Tamper, format!("block {hash}: {e}"), None, Vec::new()),
            }
        }
        let known_tip = self.state.chain.last().map(|b| b.height).unwrap_or(0);
        let mut max_present = by_height.keys().next_back().copied();
        // A listing may lag behind writes on remote stores: look a missing tip up by name.
        if max_present.is_none_or(|m| m < known_tip)
            && let Some(tip) = self.state.chain.last()
            && !listed.contains(&tip.hash)
            && store.has_block(tip.height, &tip.hash)?
        {
            max_present = Some(known_tip);
        }
        // Blocks this device already accepted stay candidates even if they vanished from the
        // store; otherwise deleting one would let a rival at that height win without a fork
        // alert. They are also put back (best effort), so fork inspection and resolution,
        // which read the store, see every branch.
        for kb in &self.state.chain {
            let at = by_height.entry(kb.height).or_default();
            if !at.iter().any(|(h, _, _)| *h == kb.hash) {
                let _ = store.write_block(kb.height, &kb.bytes);
                at.push((kb.hash, kb.bytes.clone(), kb.block()?));
            }
        }
        if max_present.is_none_or(|m| m < known_tip) {
            self.alert(
                report,
                AlertKind::Rollback,
                format!("the store's chain ends below the known height {known_tip}"),
                Some(known_tip),
                Vec::new(),
            );
        }

        // Competing blocks at heights this device already knows.
        for i in 1..self.state.chain.len() {
            let parent = &self.state.chain[i - 1];
            let mine = &self.state.chain[i];
            let parent_block = parent.block()?;
            let (rivals, invalid): (Vec<_>, Vec<_>) = by_height
                .get(&mine.height)
                .into_iter()
                .flatten()
                .filter(|(hash, _, b)| *hash != mine.hash && b.prev == Some(parent.hash))
                .partition(|(_, _, b)| chain::verify_block(b, &parent_block.spk).is_ok());
            // Format §4: a block that fails to verify is reported as tampering, also at a
            // height this device already knows.
            for (h, _, _) in invalid {
                self.alert(report, AlertKind::Tamper, format!("block {h} has an invalid signature"), None, Vec::new());
            }
            let rivals: Vec<Hash> = rivals.into_iter().map(|(h, _, _)| *h).collect();
            if rivals.is_empty() {
                continue;
            }
            // Resolved on our own branch?
            // The resolution may sit further up the kept branch (design.md §3).
            let resolved_here = self.state.chain[i + 1..].iter().filter_map(|n| n.meta().ok().flatten()).any(|m| {
                m.kind == BlockKind::Resolve && rivals.iter().all(|r| m.resolves.as_ref().is_some_and(|x| x.contains(r)))
            });
            if resolved_here {
                continue;
            }
            // Otherwise rewind to the fork point; the forward pass decides (resolution or alert).
            self.state.chain.truncate(i);
            break;
        }

        // Forward pass.
        loop {
            let tip = self.state.chain.last().cloned().ok_or_else(|| Error::invalid("empty chain"))?;
            let tip_block = tip.block()?;
            let cands: Vec<(Hash, Vec<u8>, Block)> = by_height
                .get(&(tip.height + 1))
                .into_iter()
                .flatten()
                .filter(|(_, _, b)| b.prev == Some(tip.hash))
                .filter(|(_, _, b)| chain::verify_block(b, &tip_block.spk).is_ok())
                .cloned()
                .collect();
            let invalid: Vec<Hash> = by_height
                .get(&(tip.height + 1))
                .into_iter()
                .flatten()
                .filter(|(_, _, b)| b.prev == Some(tip.hash) && chain::verify_block(b, &tip_block.spk).is_err())
                .map(|(h, _, _)| *h)
                .collect();
            for h in invalid {
                self.alert(report, AlertKind::Tamper, format!("block {h} has an invalid signature"), None, Vec::new());
            }
            match cands.len() {
                0 => break,
                1 => {
                    let (hash, bytes, b) = cands.into_iter().next().unwrap();
                    if !self.accept_block(hash, bytes, &b, report)? {
                        return Ok(());
                    }
                }
                _ => {
                    let hashes: Vec<Hash> = cands.iter().map(|c| c.0).collect();
                    if let Some(path) = self.find_resolution(&cands, &by_height)? {
                        // The kept branch up to its resolution block. The resolution names
                        // the members; a block before it that does not include this device
                        // (e.g. it was added in another branch and merged) is kept without
                        // its secret.
                        let last = path.len() - 1;
                        for (k, (h, bytes, b)) in path.into_iter().enumerate() {
                            if k < last && chain::open_wrap(&b, self.device.kem())?.is_none() {
                                self.state.chain.push(KnownBlock { bytes, hash: h, height: b.height, secret: None });
                                report.new_blocks += 1;
                            } else if !self.accept_block(h, bytes, &b, report)? {
                                return Ok(());
                            }
                        }
                        continue;
                    }
                    let height = tip.height + 1;
                    self.alert(
                        report,
                        AlertKind::Fork,
                        format!("chain fork at height {height}: {} competing blocks", hashes.len()),
                        Some(height),
                        hashes,
                    );
                    break;
                }
            }
        }
        // A block above the reached tip whose predecessor is gone means a block was deleted
        // (blocks are never removed): forward verification cannot get past the gap, and
        // without this the device would stay writable under an outdated block (design.md §2).
        let tip = self.state.chain.last().map(|b| b.height).unwrap_or(0);
        let present: BTreeSet<Hash> = by_height.values().flatten().map(|(h, _, _)| *h).collect();
        let mut gap = None;
        for (h, blocks) in by_height.range(tip + 1..) {
            for (_, _, b) in blocks {
                if let Some(prev) = b.prev
                    && !present.contains(&prev)
                    && (unreadable.contains(&prev) || !store.has_block(h - 1, &prev)?)
                    && self.missing_too_long(prev)
                {
                    gap = gap.or(Some(h - 1));
                }
            }
        }
        if let Some(missing) = gap {
            self.alert(
                report,
                AlertKind::Rollback,
                format!(
                    "chain block {missing} has been missing from the store for over five minutes although later blocks are present. If the vault folder is still syncing, let it finish, then dismiss this alert."
                ),
                Some(missing),
                Vec::new(),
            );
        }
        self.clear_resolved_forks();
        Ok(())
    }

    /// Drop fork alerts that a resolution block on our chain has settled.
    fn clear_resolved_forks(&mut self) {
        let mut resolved: Vec<(BTreeSet<Hash>, String)> = Vec::new();
        for kb in &self.state.chain {
            if let Ok(Some(m)) = kb.meta()
                && m.kind == BlockKind::Resolve
            {
                let set = m.resolves.clone().unwrap_or_default().into_iter().collect();
                resolved.push((set, m.member_name(&m.author)));
            }
        }
        let mut notices = Vec::new();
        self.state.alerts.retain(|a| {
            if a.kind != AlertKind::Fork {
                return true;
            }
            match resolved.iter().find(|(set, _)| a.blocks.iter().all(|h| set.contains(h))) {
                Some((_, who)) => {
                    notices.push(Notice {
                        message: format!("The chain fork at height {} was resolved by {who}", a.height.unwrap_or(0)),
                        time: hlc::now_millis(),
                    });
                    false
                }
                None => true,
            }
        });
        self.state.notices.extend(notices);
    }

    /// A resolution of the fork between `cands`: a resolution block on one of their
    /// branches that names all of them. Returns that branch up to and including it.
    fn find_resolution(&self, cands: &[StoreBlock], by_height: &BTreeMap<u64, Vec<StoreBlock>>) -> Result<Option<Vec<StoreBlock>>> {
        let hashes: BTreeSet<Hash> = cands.iter().map(|c| c.0).collect();
        for c in cands {
            let branch = branch_of(by_height, c);
            for (k, r) in branch.iter().enumerate().skip(1) {
                let Some(secret) = chain::open_wrap(&r.2, self.device.kem())? else { continue };
                let Ok(meta) = chain::open_meta(&r.2, &BlockKeys::derive(&secret)) else { continue };
                if meta.kind == BlockKind::Resolve && meta.resolves.as_ref().is_some_and(|x| hashes.iter().all(|h| x.contains(h))) {
                    return Ok(Some(branch[..=k].to_vec()));
                }
            }
        }
        Ok(None)
    }

    /// Accept a verified block extending the tip. Returns false if the device was revoked.
    fn accept_block(&mut self, hash: Hash, bytes: Vec<u8>, b: &Block, report: &mut SyncReport) -> Result<bool> {
        let Some(secret) = chain::open_wrap(b, self.device.kem())? else {
            self.become_revoked(report, b.height);
            return Ok(false);
        };
        let kb = KnownBlock { bytes, hash, height: b.height, secret: Some(secret) };
        let meta = match kb.meta() {
            Ok(Some(m)) => m,
            _ => {
                self.alert(report, AlertKind::Tamper, format!("block {hash}: unreadable metadata"), None, Vec::new());
                return Ok(false);
            }
        };
        let prev_meta = self.latest_meta().ok().flatten();
        self.state.chain.push(kb);
        // A crash after publishing our Add may have interrupted its initial snapshot.
        if meta.kind == BlockKind::Add && meta.author == self.device.id && self.state.cache.is_some() {
            self.state.unsynced = true;
        }
        self.state.name = meta.name.clone();
        report.new_blocks += 1;
        if meta.author != self.device.id {
            let author = meta.member_name(&meta.author);
            let mut msg = format!("Block {}: {author} {}", b.height, meta.kind.describe());
            if let Some(p) = prev_meta {
                let before: BTreeSet<Hash> = p.members.iter().map(|m| m.id).collect();
                let after: BTreeSet<Hash> = meta.members.iter().map(|m| m.id).collect();
                for id in after.difference(&before) {
                    msg.push_str(&format!(" (+ {})", meta.member_name(id)));
                }
                for id in before.difference(&after) {
                    msg.push_str(&format!(" (- {})", p.member_name(id)));
                }
            }
            self.state.notices.push(Notice { message: msg, time: meta.time });
        }
        Ok(true)
    }

    /// Revoked: zeroize all vault data but keep the device key (design.md §5).
    fn become_revoked(&mut self, report: &mut SyncReport, height: u64) {
        self.state.status = Status::Revoked;
        self.state.cache = None;
        self.state.accepted.clear();
        self.state.heads.clear();
        self.state.mine.clear();
        self.state.ignored.clear();
        for b in &mut self.state.chain {
            b.secret = None;
        }
        self.alert(
            report,
            AlertKind::Revoked,
            format!("this device was removed from the vault in block {height}; local vault data was erased"),
            Some(height),
            Vec::new(),
        );
    }

    fn sync_snapshots(&mut self, store: &Store, report: &mut SyncReport) -> Result<()> {
        let latest = self.state.chain.last().cloned().ok_or_else(|| Error::invalid("empty chain"))?;
        let (ids, rejected) = store.snapshot_ids()?;
        self.report_rejected(report, rejected);
        let mut present: BTreeSet<Hash> = ids.iter().copied().collect();

        let mut candidates: BTreeMap<Hash, snapshot::SnapshotFile> = BTreeMap::new();
        for id in &ids {
            if self.state.accepted.contains_key(id) || self.state.ignored.contains(id) {
                continue;
            }
            match store.read_snapshot(id)?.map_err(|r| r.reason).and_then(|b| snapshot::parse_snapshot(&b).map_err(|e| e.to_string())) {
                Ok(f) if f.vault == self.state.vault => {
                    candidates.insert(*id, f);
                }
                Ok(_) => {
                    self.state.ignored.insert(*id);
                    self.alert(report, AlertKind::Tamper, format!("snapshot {id}: belongs to another vault"), None, Vec::new());
                }
                Err(e) => {
                    self.state.ignored.insert(*id);
                    self.alert(report, AlertKind::Tamper, format!("snapshot {id}: {e}"), None, Vec::new());
                }
            }
        }

        // Acceptance (design.md §4): bound to the latest block, own snapshots, or ancestors
        // of accepted snapshots.
        let block_keys: BTreeMap<Hash, BlockKeys> =
            self.state.chain.iter().filter_map(|b| b.keys().map(|k| (b.hash, k))).collect();
        let mut queue: Vec<Hash> = candidates
            .iter()
            .filter(|(id, f)| f.block == latest.hash || self.state.mine.contains(*id))
            .map(|(id, _)| *id)
            .collect();
        let mut wanted_parents: BTreeSet<Hash> =
            self.state.accepted.values().flat_map(|a| a.parents.iter().copied()).collect();
        loop {
            // Ancestors of accepted snapshots.
            for id in candidates.keys() {
                if wanted_parents.contains(id) && !queue.contains(id) {
                    queue.push(*id);
                }
            }
            let Some(id) = queue.pop() else { break };
            let Some(f) = candidates.remove(&id) else { continue };
            let Some(keys) = block_keys.get(&f.block) else {
                // Written under a block this device cannot read (before it joined).
                self.state.ignored.insert(id);
                continue;
            };
            match snapshot::open_snapshot(&f, keys) {
                Ok(mut st) => {
                    // Before merging: a far-future purge tombstone would otherwise already
                    // drop items in the merge.
                    st.drop_future_markers(hlc::now_millis().saturating_add(hlc::MAX_SKEW_MS));
                    let mut clock = self.clock();
                    clock.observe(st.max_hlc());
                    self.state.hlc = clock.last;
                    let accepted = Accepted::of(f.block, f.parents.clone(), &st);
                    let mut merged = match &self.state.cache {
                        Some(c) => VaultState::merge(c, &st),
                        None => st,
                    };
                    merged.drop_future_markers(hlc::now_millis().saturating_add(hlc::MAX_SKEW_MS));
                    merged.note_seen(accepted.hlc.unwrap_or(Hlc::ZERO));
                    self.state.cache = Some(merged);
                    wanted_parents.extend(f.parents.iter().copied());
                    self.state.accepted.insert(id, accepted);
                    report.new_snapshots += 1;
                }
                Err(Error::NeedsUpdate(v)) => {
                    // Written by a newer build in a shape this one cannot read: not
                    // accepted (an updated build reads it on its next sync), and the
                    // vault stays read-only here until then.
                    let author = self.state.device.to_hex();
                    let c = self.state.cache.get_or_insert_with(|| VaultState::empty(&author, Hlc::ZERO));
                    c.v = c.v.max(v);
                }
                Err(_) => {
                    self.state.ignored.insert(id);
                    self.alert(report, AlertKind::Tamper, format!("snapshot {id}: decryption failed"), None, Vec::new());
                }
            }
        }
        // Whatever is left was written under an outdated or unknown block. A block that is not
        // in this device's chain is looked up in the store: a block above the tip will be
        // reached later (the snapshot stays a candidate); a block missing from the store means
        // newer blocks were deleted, which would otherwise go unnoticed (design.md §2).
        let in_chain: BTreeSet<Hash> = self.state.chain.iter().map(|b| b.hash).collect();
        let mut unknown: BTreeMap<Hash, Hash> =
            candidates.iter().filter(|(_, f)| !in_chain.contains(&f.block)).map(|(id, f)| (*id, f.block)).collect();
        if !unknown.is_empty() {
            let mut listed: BTreeMap<Hash, u64> = store.block_names()?.into_iter().map(|(h, x)| (x, h)).collect();
            if unknown.values().any(|b| !listed.contains_key(b)) {
                // Some remote stores list new files with a delay.
                std::thread::sleep(std::time::Duration::from_secs(1));
                listed = store.block_names()?.into_iter().map(|(h, x)| (x, h)).collect();
            }
            for (id, block) in std::mem::take(&mut unknown) {
                // A block file that does not match its name counts as missing.
                let readable = match listed.get(&block) {
                    Some(h) if *h > latest.height => store.read_block(*h, &block)?.is_ok().then_some(*h),
                    other => other.copied(),
                };
                match readable {
                    // A rival or orphaned branch at a height this device has passed.
                    Some(h) if h <= latest.height => {}
                    Some(_) => {
                        candidates.remove(&id);
                    }
                    None => {
                        candidates.remove(&id);
                        if self.missing_too_long(block) {
                            self.alert(
                                report,
                                AlertKind::Rollback,
                                format!(
                                    "snapshot {} is bound to chain block {} that has been missing from the store for over five minutes. If the vault folder is still syncing, let it finish, then dismiss this alert.",
                                    id.short(),
                                    block.short()
                                ),
                                None,
                                Vec::new(),
                            );
                        }
                    }
                }
            }
        }
        for (id, f) in candidates {
            self.state.ignored.insert(id);
            if block_keys.contains_key(&f.block) {
                report.ignored_snapshots += 1;
                self.state.notices.push(Notice {
                    message: format!("Ignored snapshot {} written under an outdated block", id.short()),
                    time: hlc::now_millis(),
                });
            }
        }

        // Heads and rollback detection. Known heads from earlier builds get their hlc first,
        // so that a later garbage collection of them is recognized.
        let known_heads: Vec<Hash> = self.state.heads.iter().filter(|h| present.contains(h)).copied().collect();
        self.fill_accepted_meta(store, &known_heads)?;
        let referenced: BTreeSet<Hash> = self.state.accepted.values().flat_map(|a| a.parents.iter().copied()).collect();
        let heads: Vec<Hash> = self.state.accepted.keys().filter(|h| !referenced.contains(h)).copied().collect();
        let reachable_from = |present: &BTreeSet<Hash>| {
            let mut reachable: BTreeSet<Hash> = BTreeSet::new();
            let mut stack: Vec<Hash> = self.state.accepted.keys().filter(|h| present.contains(h)).copied().collect();
            while let Some(h) = stack.pop() {
                if reachable.insert(h)
                    && let Some(a) = self.state.accepted.get(&h)
                {
                    stack.extend(a.parents.iter().copied());
                }
            }
            reachable
        };
        let mut reachable = reachable_from(&present);
        let mut missing: Vec<Hash> = self.state.heads.iter().filter(|h| !reachable.contains(h)).copied().collect();
        // A listing may lag behind writes on remote stores: look missing heads up by name.
        if !missing.is_empty() {
            let mut found = false;
            for h in &missing {
                if store.has_snapshot(h)? {
                    present.insert(*h);
                    found = true;
                }
            }
            if found {
                reachable = reachable_from(&present);
                missing = self.state.heads.iter().filter(|h| !reachable.contains(h)).copied().collect();
            }
        }
        // A head that garbage collection deleted after merging it is covered by the
        // `seen` list of a snapshot that is still there (design.md §4).
        missing.retain(|h| {
            let Some(t) = self.state.accepted.get(h).and_then(|a| a.hlc).or_else(|| self.state.head_hlcs.get(h).copied()) else {
                return true;
            };
            !self.state.accepted.iter().any(|(id, a)| id != h && present.contains(id) && model::covers(&a.seen, t))
        });
        if !missing.is_empty() {
            let list: Vec<String> = missing.iter().map(|h| h.short()).collect();
            self.alert(
                report,
                AlertKind::Rollback,
                format!("snapshot(s) {} disappeared from the store", list.join(", ")),
                None,
                Vec::new(),
            );
        }
        self.state.heads = heads;
        self.state.head_hlcs.clear();

        // Re-key: heads bound to an outdated block are merged into a snapshot under the
        // latest block (covers own snapshots written before learning of a new block).
        let stale = self.state.heads.iter().any(|h| self.state.accepted.get(h).is_some_and(|a| a.block != latest.hash));
        if (stale || self.state.heads.is_empty()) && !self.state.unsynced && !self.is_read_only() && self.state.cache.is_some() {
            self.write_snapshot(store, true)?;
            report.wrote_snapshot = true;
        }
        Ok(())
    }

    /// Write the cached state as a new snapshot under the latest block.
    fn write_snapshot(&mut self, store: &Store, force: bool) -> Result<Option<Hash>> {
        let Some(st) = self.state.cache.clone() else { return Ok(None) };
        if !force && self.state.heads.len() == 1 {
            return Ok(None);
        }
        let prepared = self.prepare_snapshot(st, self.clock())?;
        self.publish_snapshot(store, prepared).map(Some)
    }

    fn prepare_snapshot(&self, mut st: VaultState, mut clock: Clock) -> Result<PreparedSnapshot> {
        let latest = self.state.chain.last().ok_or_else(|| Error::invalid("empty chain"))?;
        let keys = latest.keys().ok_or(Error::Revoked)?;
        st.author = self.device.id.to_hex();
        st.hlc = clock.tick();
        st.note_seen(st.hlc);
        let mut parents = self.state.heads.clone();
        parents.sort();
        parents.dedup();
        let bytes = snapshot::seal_snapshot(&keys, &self.state.vault, latest.hash, latest.height, parents.clone(), &st)?;
        Ok(PreparedSnapshot { block: latest.hash, parents, state: st, bytes })
    }

    fn publish_snapshot(&mut self, store: &Store, prepared: PreparedSnapshot) -> Result<Hash> {
        let PreparedSnapshot { block, parents, state, bytes } = prepared;
        let id = store.write_snapshot(&bytes)?;
        self.state.accepted.insert(id, Accepted::of(block, parents, &state));
        self.state.mine.insert(id);
        self.state.heads = vec![id];
        self.state.hlc = state.hlc;
        self.state.cache = Some(state);
        self.state.unsynced = false;
        self.upload_error = None;
        Ok(id)
    }

    fn require_writable(&self) -> Result<()> {
        match self.state.status {
            Status::Revoked => return Err(Error::Revoked),
            Status::Joining => return Err(Error::invalid("this device has not joined the vault yet")),
            Status::Active => {}
        }
        if let Some(c) = self.state.cache.as_ref().filter(|c| c.v > crate::model::STATE_VERSION) {
            return Err(Error::NeedsUpdate(c.v));
        }
        if self.is_read_only() {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }

    /// Apply an edit to the vault content and write a snapshot if anything changed.
    ///
    /// If snapshot publication fails, the edit is kept in the local cache and
    /// [`Session::is_unsynced`] turns true; explicit sync retries the upload.
    /// With [`Session::defer_uploads`] every edit is kept that way, without touching the store.
    pub fn edit<R>(&mut self, f: impl FnOnce(&mut VaultState, &mut Clock) -> Result<R>) -> Result<R> {
        self.locked(|s| {
            let online = if s.deferred_upload {
                false
            } else {
                // Refresh before editing. The candidate itself replaces any queued upload.
                match s.sync_inner_with_upload(false) {
                    Ok(_) => true,
                    Err(e) if is_offline(&e) => {
                        s.upload_error = Some(e.to_string());
                        false
                    }
                    Err(e) => {
                        s.upload_error = Some(e.to_string());
                        return Err(e);
                    }
                }
            };
            s.require_writable()?;
            let mut st = s.state.cache.clone().ok_or_else(|| Error::invalid("waiting for the first vault snapshot"))?;
            let mut clock = s.clock();
            let r = f(&mut st, &mut clock)?;
            if Some(&st) != s.state.cache.as_ref() {
                let prepared = s.prepare_snapshot(st.clone(), clock.clone())?;
                s.state.hlc = clock.last;
                s.state.cache = Some(st);
                s.state.unsynced = true;
                if online {
                    s.upload_error = s.store().and_then(|store| s.publish_snapshot(&store, prepared))
                        .err().map(|e| e.to_string());
                }
            }
            Ok(r)
        })
    }

    /// Keep edits on this device and leave the upload to the next [`Session::sync`], so an
    /// edit never waits for the network (the Android app, design.md §14). They merge like
    /// offline edits (§4).
    pub fn defer_uploads(&mut self, on: bool) {
        self.deferred_upload = on;
    }

    /// Read this device's copy again from disk, after another session of the same vault
    /// (a sync on another thread) changed it.
    pub fn reload(&mut self) -> Result<()> {
        if self.ephemeral {
            return Ok(());
        }
        let _lock = self.home.lock()?;
        if self.home.vault_path(&self.local_id).exists() {
            self.state = load_local(&self.home, &self.local_id, &self.cache_key)?;
        }
        Ok(())
    }

    /// Whether this session lives in memory only (it cannot be opened a second time).
    pub fn is_ephemeral(&self) -> bool {
        self.ephemeral
    }

    /// True while local changes wait to be uploaded.
    pub fn is_unsynced(&self) -> bool {
        self.state.unsynced
    }

    /// Why the current local changes are waiting for upload, when known in this session.
    pub fn pending_upload_reason(&self) -> Option<String> {
        if !self.is_unsynced() {
            return None;
        }
        if let Some(cache) = self.state.cache.as_ref().filter(|c| c.v > crate::model::STATE_VERSION) {
            return Some(Error::NeedsUpdate(cache.v).to_string());
        }
        if self.is_read_only() {
            return Some(Error::ReadOnly.to_string());
        }
        self.upload_error.clone()
    }

    /// The local save status for clients that present a single message.
    pub fn pending_upload_message(&self) -> Option<String> {
        self.is_unsynced().then(|| match self.pending_upload_reason() {
            Some(reason) => format!("Changes saved on this device. Upload pending ({reason})."),
            None => "Changes saved on this device. Upload pending.".into(),
        })
    }

    // ---- store location

    /// Use another store, or new credentials for the same one (design.md §10 Moving a
    /// vault). An empty or missing location is set up as a store; one that holds this
    /// vault already is joined. When the old store is reachable, every file the new one
    /// lacks is copied; then this device's blocks, key file and state follow. Each device
    /// switches itself, in any order.
    pub fn relocate(&mut self, new: impl IntoStoreSpec) -> Result<Relocated> {
        let spec = new.into_spec()?;
        self.locked(|s| {
            s.require_writable()?;
            let mut out = Relocated::default();
            if spec.locator == s.state.store {
                // Check the new login before keeping it.
                Store::open(&spec)?.block_names()?;
                s.state.store_auth = spec.auth.clone();
                out.report = s.sync_inner()?;
                return Ok(out);
            }
            let target = match Store::open(&spec) {
                Ok(t) => {
                    for (h, hash) in t.block_names()? {
                        if h == 0
                            && let Ok(bytes) = t.read_block(h, &hash)?
                            && chain::parse_block(&bytes).is_ok_and(|b| b.vault != s.state.vault)
                        {
                            return Err(Error::invalid("that store holds another vault"));
                        }
                    }
                    t
                }
                Err(Error::NotFound(_)) => {
                    out.created = true;
                    Store::init(&spec)?
                }
                Err(e) => return Err(e),
            };
            match s.store() {
                Ok(old) => {
                    out.copied = target.copy_missing_from(&old)?;
                    out.old_reachable = true;
                }
                Err(e) if is_offline(&e) => {}
                Err(e) => return Err(e),
            }
            for kb in &s.state.chain {
                target.write_block(kb.height, &kb.bytes)?;
            }
            target.write_key(&s.state.key_file)?;
            s.state.store = spec.locator.clone();
            s.state.store_auth = spec.auth.clone();
            s.write_snapshot(&target, true)?;
            out.report = s.sync_inner()?;
            Ok(out)
        })
    }

    // ---- sub-vault links

    /// Link `sub` from this (main) vault: add a link device to the sub-vault (one block,
    /// needs the sub-vault's master password) and keep its credential in a link entry of
    /// this vault. Returns the link id.
    pub fn create_link(&mut self, sub: &mut Session, sub_password: &[u8], device_name: &str) -> Result<String> {
        check_name(device_name)?;
        if sub.vault_id() == self.vault_id() {
            return Err(Error::invalid("a vault cannot link to itself"));
        }
        self.require_writable()?;
        if let Some(st) = self.state()
            && st.live_links().iter().any(|(_, l)| l.vault == sub.vault_id())
        {
            return Err(Error::Exists(format!("this vault already links to {:?}", sub.name())));
        }
        let password = std::str::from_utf8(sub_password).map_err(|_| Error::invalid("the master password must be text"))?.to_string();
        sub.verify_master_password(sub_password)?;
        let device = DeviceKeys::generate()?;
        let request = Request {
            block: sub.latest_block(),
            kdf: self.profile.pairing.with_new_salt(),
            key: device.key_file.clone(),
            name: device_name.to_string(),
            v: 1,
        };
        let anchor = sub.locked(|s| {
            let store = s.prepare_membership_change()?;
            s.add_member(&store, &request, sub_password, None)
        })?;
        let link = VaultLink {
            anchor,
            anchor_height: sub.height().unwrap_or(0),
            device_key: device.key_file.clone(),
            device_secret: device.secret.to_vec(),
            name: sub.name().to_string(),
            password,
            store: sub.state.store.clone(),
            store_auth: sub.state.store_auth.clone(),
            vault: sub.vault_id().to_string(),
        };
        self.edit(|st, c| Ok(st.add_link(c, link)))
    }

    /// Remove a link entry. The link device stays a member of the sub-vault until it is
    /// revoked there.
    pub fn remove_link(&mut self, link: &str) -> Result<()> {
        self.edit(|st, c| {
            let id = st.resolve_link(link)?;
            st.remove_link(c, &id)
        })
    }

    // ---- membership changes

    fn write_block(
        &mut self,
        store: &Store,
        password: &[u8],
        kind: BlockKind,
        members: Vec<Member>,
        new_password: Option<&[u8]>,
        resolves: Option<Vec<Hash>>,
        approval: Option<(Hash, Hash)>,
    ) -> Result<Hash> {
        let tip = self.state.chain.last().cloned().ok_or_else(|| Error::invalid("empty chain"))?;
        let tip_block = tip.block()?;
        let tip_keys = tip.keys().ok_or(Error::Revoked)?;
        let signer = chain::signing_key(password, &tip_block.kdf, &tip_keys.pepper)?;
        if *signer.public() != tip_block.spk {
            return Err(Error::WrongPassword);
        }
        let secret = crypto::random_key();
        let keys = BlockKeys::derive(&secret);
        let cost = self.profile.signing;
        let kdf = match new_password {
            Some(_) => cost.with_new_salt(),
            None => KdfParams { m: cost.m, p: cost.p, salt: tip_block.kdf.salt.clone(), t: cost.t },
        };
        let next = chain::signing_key(new_password.unwrap_or(password), &kdf, &keys.pepper)?;
        let now = hlc::now_millis();
        let meta = BlockMeta {
            author: self.device.id,
            kind,
            members,
            name: self.state.name.clone(),
            resolves,
            time: now,
            v: 1,
        };
        let height = tip.height + 1;
        let (bytes, hash) = chain::build_block(NewBlock {
            vault: &self.state.vault,
            height,
            prev: Some(tip.hash),
            kdf,
            secret: &secret,
            meta: &meta,
            spk: next.public().clone(),
            signer: &signer,
        })?;
        if let Some((request, device)) = approval.filter(|_| !self.ephemeral) {
            self.save_approval(&PairingApproval { request, device: Some(device), block: bytes.clone() })?;
        }
        self.publish_membership_block(store, KnownBlock { bytes, hash, height, secret: Some(secret) }, &meta)
    }

    fn publish_membership_block(&mut self, store: &Store, mut block: KnownBlock, meta: &BlockMeta) -> Result<Hash> {
        store.write_block(block.height, &block.bytes)?;
        let hash = block.hash;
        if meta.member(&self.device.id).is_none() {
            let mut report = SyncReport::default();
            let height = block.height;
            block.secret = None;
            self.state.chain.push(block);
            self.become_revoked(&mut report, height);
            return Ok(hash);
        }
        self.state.chain.push(block);
        // The block is committed. A failed upload must leave the current state queued
        // under the new block so a later sync can deliver it to new members.
        self.state.unsynced = self.state.cache.is_some();
        self.upload_error = self.write_snapshot(store, true).err().map(|e| e.to_string());
        Ok(hash)
    }

    fn prepare_membership_change(&mut self) -> Result<Store> {
        let store = self.store()?;
        self.sync_inner()?;
        self.require_writable()?;
        Ok(store)
    }

    pub fn pending_requests(&self) -> Result<Vec<PendingRequest>> {
        let store = self.store()?;
        let (reqs, _) = store.requests()?;
        let latest = self.latest_block();
        let mut out = Vec::new();
        for (id, bytes) in reqs {
            let Ok(r) = Request::parse(&bytes) else { continue };
            let code = pairing::request_code(&bytes, &r.kdf)?;
            out.push(PendingRequest { id, name: r.name.clone(), device: r.device_id(), code, current: r.block == latest });
        }
        Ok(out)
    }

    fn add_member(&mut self, store: &Store, request: &Request, password: &[u8], approval: Option<Hash>) -> Result<Hash> {
        let kf = KeyFile::parse(&request.key)?;
        let id = request.device_id();
        let mut members = self.members()?;
        if members.iter().any(|m| m.id == id) {
            return Err(Error::Exists("device is already a member".into()));
        }
        members.push(Member { added: hlc::now_millis(), by: self.device.id, id, kem: kf.kem, name: request.name.clone() });
        store.write_key(&request.key)?;
        self.write_block(store, password, BlockKind::Add, members, None, None, approval.map(|request| (request, id)))
    }

    /// Reject a pairing request: its file is removed from the vault store. The new
    /// device can ask again.
    pub fn reject_request(&self, id: &Hash) -> Result<()> {
        self.store()?.delete_request(id)
    }

    fn migrate_approvals(&mut self) -> Result<()> {
        for (request, hash) in &self.state.legacy_approvals {
            if self.load_approval(request)?.is_some() {
                continue;
            }
            let mut approval = PairingApproval { request: *request, device: None, block: Vec::new() };
            if let Ok((prior, block)) = self.approval_blocks(hash)
                && let (Some(prior_meta), Some(meta)) = (prior.meta()?, block.meta()?)
                && meta.kind == BlockKind::Add
                && meta.author == self.device.id
                && let Some(member) = meta.members.iter().find(|m| prior_meta.member(&m.id).is_none())
            {
                approval.device = Some(member.id);
                approval.block = block.bytes.clone();
            }
            self.save_approval(&approval)?;
        }
        self.state.legacy_approvals.clear();
        Ok(())
    }

    fn save_approval(&self, approval: &PairingApproval) -> Result<()> {
        let dir = self.home.approvals_path(&self.local_id);
        std::fs::create_dir_all(&dir)?;
        let plain = Zeroizing::new(encoding::to_padded(approval, LOCAL_PAD)?);
        store::write_atomic_replace(&dir.join(approval.request.to_string()), &crypto::seal(&self.cache_key, APPROVAL_AAD, &plain))?;
        // Make the record durable before publishing the block, including on power loss.
        #[cfg(unix)]
        {
            std::fs::File::open(&dir)?.sync_all()?;
            std::fs::File::open(self.home.dir.join("vaults"))?.sync_all()?;
        }
        Ok(())
    }

    fn load_approval(&self, id: &Hash) -> Result<Option<PairingApproval>> {
        if self.ephemeral {
            return Ok(None);
        }
        let path = self.home.approvals_path(&self.local_id).join(id.to_string());
        let sealed = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let plain = crypto::open(&self.cache_key, APPROVAL_AAD, &sealed)?;
        let approval: PairingApproval = encoding::from_padded(&plain)?;
        if approval.request != *id {
            return Err(Error::Security("pairing approval does not match the request".into()));
        }
        Ok(Some(approval))
    }

    fn resume_approval(&mut self, store: &Store, id: &Hash, password: &[u8]) -> Result<Option<Hash>> {
        let Some(approval) = self.load_approval(id)? else { return Ok(None) };
        let device = approval.device.ok_or_else(|| Error::invalid("the approval blocks are unavailable"))?;
        let hash = Hash::of(&approval.block);
        if let Some(index) = self.state.chain.iter().position(|b| b.hash == hash) {
            let (_, block) = self.approval_blocks(&hash)?;
            let meta = block.meta()?.ok_or(Error::Decrypt)?;
            let member = meta.member(&device).ok_or(Error::Decrypt)?;
            // A revocation ends this approval even if the same key is added back later.
            for later in &self.state.chain[index + 1..] {
                if later.meta()?.ok_or(Error::Decrypt)?.member(&device) != Some(member) {
                    return Err(Error::invalid("the approval is no longer valid"));
                }
            }
            self.verify_master_password(password)?;
            return Ok(Some(hash));
        }

        // A failed write can have reached the store. Only retry the same signed bytes,
        // and only while their original parent is the accepted tip.
        let block = chain::parse_block(&approval.block)?;
        let tip = self.state.chain.last().ok_or_else(|| Error::invalid("empty chain"))?;
        if block.prev != Some(tip.hash) {
            return Err(Error::invalid("the approval is no longer on the current chain; start pairing again"));
        }
        self.verify_master_password(password)?;
        chain::verify_block(&block, &tip.block()?.spk)?;
        let secret = chain::open_wrap(&block, self.device.kem())?.ok_or(Error::Revoked)?;
        let meta = chain::open_meta(&block, &BlockKeys::derive(&secret))?;
        // The first attempt may have failed while syncing the journal directory.
        self.save_approval(&approval)?;
        let known = KnownBlock { bytes: approval.block, hash, height: block.height, secret: Some(secret) };
        self.publish_membership_block(store, known, &meta).map(Some)
    }

    fn commit_approval(&mut self, store: &Store, id: Hash, request: &Request, password: &[u8]) -> Result<Hash> {
        if request.block.is_some() && request.block != self.latest_block() {
            return Err(Error::invalid("the request was made for an older chain state; start pairing again on the new device"));
        }
        self.add_member(store, request, password, Some(id))
    }

    fn approve_pairing(&mut self, store: &Store, bytes: &[u8], request: &Request, password: &[u8]) -> Result<Hash> {
        let id = Hash::of(bytes);
        if let Some(hash) = self.resume_approval(store, &id, password)? {
            return Ok(hash);
        }
        self.commit_approval(store, id, request, password)
    }

    /// Approve a pairing request from the vault store (after the user compared the code).
    pub fn approve_request(&mut self, id: &Hash, password: &[u8]) -> Result<Hash> {
        self.locked(|s| {
            let store = s.prepare_membership_change()?;
            if let Some(hash) = s.resume_approval(&store, id, password)? {
                store.delete_request(id)?;
                return Ok(hash);
            }
            let (reqs, _) = store.requests()?;
            let bytes = reqs.into_iter().find(|(r, _)| r == id).map(|(_, b)| b).ok_or_else(|| Error::NotFound(format!("request {id}")))?;
            let r = Request::parse(&bytes)?;
            if r.block != s.latest_block() {
                return Err(Error::invalid("the request was made for an older chain state; start pairing again on the new device"));
            }
            let h = s.commit_approval(&store, *id, &r, password)?;
            store.delete_request(id)?;
            Ok(h)
        })
    }

    /// Show who a request file comes from and its verification code.
    pub fn inspect_request_file(bytes: &[u8]) -> Result<(Request, Code)> {
        let r = Request::parse(bytes)?;
        let code = pairing::request_code(bytes, &r.kdf)?;
        Ok((r, code))
    }

    fn approval_blocks(&self, hash: &Hash) -> Result<(&KnownBlock, &KnownBlock)> {
        self.state.chain.windows(2).find(|pair| &pair[1].hash == hash)
            .map(|pair| (&pair[0], &pair[1]))
            .ok_or_else(|| Error::invalid("the approval blocks are unavailable"))
    }

    /// File-based onboarding, step 2: approve and produce `rootvault-signin.txt` and the
    /// second verification code.
    pub fn approve_request_file(&mut self, request_bytes: &[u8], password: &[u8]) -> Result<(Vec<u8>, Code)> {
        self.locked(|s| {
            let store = s.prepare_membership_change()?;
            let r = Request::parse(request_bytes)?;
            let hash = s.approve_pairing(&store, request_bytes, &r, password)?;
            let (prev, new) = s.approval_blocks(&hash)?;
            let kf = KeyFile::parse(&r.key)?;
            let signin = Signin {
                blocks: vec![prev.bytes.clone(), new.bytes.clone()],
                store: s.state.store.clone(),
                v: 1,
                vault: s.state.vault.clone(),
            };
            let file = pairing::seal_signin(&kf.kem, &signin)?;
            let code = pairing::signin_code(&hash, request_bytes, &r.kdf)?;
            Ok((file, code))
        })
    }

    /// QR pairing, step 2 (old device): approve a request scanned from the new device's
    /// screen. Returns the payload of the second QR code: the store with its credentials
    /// and the new block, sealed to the new device's key. The camera is the trusted
    /// channel both ways, so no emoji code is compared.
    pub fn approve_request_qr(&mut self, request_bytes: &[u8], password: &[u8]) -> Result<Vec<u8>> {
        self.locked(|s| {
            let store = s.prepare_membership_change()?;
            let r = Request::parse(request_bytes)?;
            let hash = s.approve_pairing(&store, request_bytes, &r, password)?;
            let (prev, new) = s.approval_blocks(&hash)?;
            let kf = KeyFile::parse(&r.key)?;
            let q = pairing::QrSignin {
                auth: s.state.store_auth.clone(),
                block: hash.to_string(),
                height: new.height,
                prev: prev.hash.to_string(),
                store: s.state.store.clone(),
                v: 1,
                vault: s.state.vault.clone(),
            };
            pairing::seal_qr_signin(&kf.kem, &q)
        })
    }

    /// File-based onboarding, step 3 (new device): check the sign-in file and compute the
    /// second code. Call `confirm_signin` after the user compared it.
    pub fn open_signin(&self, bytes: &[u8], store: Option<&StoreSpec>) -> Result<PendingSignin> {
        let request = self.state.join.as_ref().ok_or_else(|| Error::invalid("no pending join on this vault entry"))?;
        let s = pairing::open_signin(self.device.kem(), bytes)?;
        let store = match store {
            Some(spec) => spec.clone(),
            // The hint is checked like user input; credentials are never in the file.
            None => StoreSpec::parse(&s.store, None).unwrap_or(StoreSpec { locator: String::new(), auth: None }),
        };
        let [prev, new]: [Vec<u8>; 2] = s.blocks.try_into().map_err(|_| Error::Format("invalid sign-in payload".into()))?;
        self.pending_signin(&request.request, prev, new, s.vault, store)
    }

    /// QR pairing, step 3 (new device): open the second code scanned from the old
    /// device's screen and read the two blocks it names from the store it names (with its
    /// credentials). `store` replaces that store, for a folder: its path is one on the
    /// other device. Call `confirm_signin` next; the camera was the trusted channel, so
    /// there is no second emoji code to compare.
    pub fn open_qr_signin(&self, bytes: &[u8], store: Option<&StoreSpec>) -> Result<PendingSignin> {
        let request = self.state.join.as_ref().ok_or_else(|| Error::invalid("no pending join on this vault entry"))?;
        let q = pairing::open_qr_signin(self.device.kem(), bytes)?;
        let spec = match store {
            Some(spec) => spec.clone(),
            // Checked like user input: the code comes from another device.
            None => StoreSpec::parse(&q.store, q.auth.clone())?,
        };
        let st = Store::open(&spec)?;
        let missing = || Error::invalid("The vault's newest blocks are not in this store. Pick the store the other device uses.");
        let read = |height: u64, hash: &str| -> Result<Vec<u8>> {
            let hash = Hash::from_hex(hash)?;
            match st.read_block(height, &hash) {
                Ok(Ok(b)) => Ok(b),
                Ok(Err(_)) => Err(Error::Security("a block in the store does not match the QR code".into())),
                Err(Error::NotFound(_)) => Err(missing()),
                Err(e) => Err(e),
            }
        };
        let prev = read(q.height - 1, &q.prev)?;
        let new = read(q.height, &q.block)?;
        self.pending_signin(&request.request, prev, new, q.vault, spec)
    }

    /// Check that `new` extends `prev`, is signed by its master key and wraps the block
    /// secret for this device, then compute the second code.
    fn pending_signin(&self, request: &[u8], prev_bytes: Vec<u8>, new_bytes: Vec<u8>, vault: String, store: StoreSpec) -> Result<PendingSignin> {
        let req = Request::parse(request)?;
        let prev_hash = Hash::of(&prev_bytes);
        let new_hash = Hash::of(&new_bytes);
        let prev = chain::parse_block(&prev_bytes)?;
        let new = chain::parse_block(&new_bytes)?;
        if new.prev != Some(prev_hash) || new.height != prev.height + 1 || new.vault != vault || prev.vault != vault {
            return Err(Error::Security("sign-in blocks do not form a chain".into()));
        }
        if req.block.is_some_and(|anchor| anchor != prev_hash) {
            return Err(Error::Security("the sign-in does not extend the request's anchor block".into()));
        }
        chain::verify_block(&new, &prev.spk)?;
        let secret = chain::open_wrap(&new, self.device.kem())?.ok_or_else(|| Error::Security("the new block does not include this device".into()))?;
        let code = pairing::signin_code(&new_hash, request, &req.kdf)?;
        Ok(PendingSignin {
            local_id: self.local_id.clone(),
            device: self.device.id,
            request: Hash::of(request),
            code,
            prev: KnownBlock { bytes: prev_bytes, hash: prev_hash, height: prev.height, secret: None },
            new: KnownBlock { bytes: new_bytes, hash: new_hash, height: new.height, secret: Some(secret) },
            store,
            vault,
        })
    }

    pub fn confirm_signin(&mut self, p: PendingSignin) -> Result<SyncReport> {
        self.locked(|s| {
            if s.state.status != Status::Joining
                || s.local_id != p.local_id
                || s.device.id != p.device
                || !s.state.join.as_ref().is_some_and(|j| Hash::of(&j.request) == p.request)
            {
                return Err(Error::invalid("the sign-in confirmation no longer matches the pending join"));
            }
            let meta = p.new.meta()?.ok_or(Error::Decrypt)?;
            s.state.name = meta.name;
            s.state.vault = p.vault;
            s.state.store = p.store.locator.clone();
            s.state.store_auth = p.store.auth.clone();
            s.state.chain = vec![p.prev, p.new];
            s.state.status = Status::Active;
            s.state.join = None;
            let mut report = s.sync_inner().unwrap_or_default();
            report.joined = true;
            Ok(report)
        })
    }

    /// Remote sign-out of a device.
    pub fn revoke(&mut self, device: &Hash, password: &[u8]) -> Result<Hash> {
        self.locked(|s| {
            let store = s.prepare_membership_change()?;
            let mut members = s.members()?;
            let before = members.len();
            members.retain(|m| m.id != *device);
            if members.len() == before {
                return Err(Error::NotFound(format!("device {}", device.short())));
            }
            if members.is_empty() {
                return Err(Error::invalid("cannot revoke the last device"));
            }
            let h = s.write_block(&store, password, BlockKind::Revoke, members, None, None, None)?;
            store.delete_key(device)?;
            Ok(h)
        })
    }

    pub fn change_master_password(&mut self, old: &[u8], new: &[u8]) -> Result<Hash> {
        self.locked(|s| {
            let store = s.prepare_membership_change()?;
            let members = s.members()?;
            s.write_block(&store, old, BlockKind::Password, members, Some(new), None, None)
        })
    }

    // ---- forks

    pub fn fork_branches(&self) -> Result<Option<(u64, Vec<ForkBranch>)>> {
        let Some(alert) = self.state.alerts.iter().find(|a| a.kind == AlertKind::Fork) else { return Ok(None) };
        let store = self.store()?;
        let (files, _) = store.blocks()?;
        let by_height = blocks_by_height(&files);
        let open = |b: &Block| -> Result<Option<BlockMeta>> {
            match chain::open_wrap(b, self.device.kem())? {
                Some(s) => Ok(Some(chain::open_meta(b, &BlockKeys::derive(&s))?)),
                None => Ok(None),
            }
        };
        let mut out = Vec::new();
        for hash in &alert.blocks {
            let Some(first) = by_height.values().flatten().find(|(h, _, _)| h == hash) else { continue };
            let branch = branch_of(&by_height, first);
            let first_meta = open(&first.2)?;
            let tip_meta = open(&branch.last().expect("branch is never empty").2)?;
            out.push(ForkBranch {
                hash: *hash,
                author: first_meta.as_ref().map(|m| m.member_name(&m.author)).unwrap_or_else(|| "unknown (this device is not a member)".into()),
                time: tip_meta.as_ref().map(|m| m.time).unwrap_or(0),
                members: tip_meta.as_ref().map(|m| m.members.iter().map(|x| x.name.clone()).collect()).unwrap_or_default(),
                member: tip_meta.is_some(),
                blocks: branch.len(),
            });
        }
        Ok(Some((alert.height.unwrap_or(0), out)))
    }

    /// Resolve a chain fork by writing a resolution block with a fresh Block Secret. A
    /// branch runs from the fork height to its tip; the resolution goes on top of the tip
    /// of the kept branch, and membership is taken from the branch tips.
    pub fn resolve_fork(&mut self, choice: ForkChoice, password: &[u8], new_password: Option<&[u8]>) -> Result<Hash> {
        self.locked(|s| {
            let store = s.store()?;
            let alert = s.state.alerts.iter().find(|a| a.kind == AlertKind::Fork).cloned().ok_or_else(|| Error::invalid("there is no fork to resolve"))?;
            let base = s.state.chain.last().cloned().ok_or_else(|| Error::invalid("empty chain"))?;
            let base_meta = base.meta()?.ok_or(Error::Revoked)?;
            let (files, _) = store.blocks()?;
            let by_height = blocks_by_height(&files);
            // Per branch: its blocks with this device's Block Secret where it has one.
            let mut branches: Vec<Vec<(StoreBlock, Option<Key>)>> = Vec::new();
            for hash in &alert.blocks {
                let Some(first) = by_height.values().flatten().find(|(h, _, _)| h == hash) else { continue };
                let mut blocks = Vec::new();
                for sb in branch_of(&by_height, first) {
                    let secret = chain::open_wrap(&sb.2, s.device.kem())?;
                    blocks.push((sb, secret));
                }
                branches.push(blocks);
            }
            let metas: Vec<Option<BlockMeta>> = branches
                .iter()
                .map(|br| {
                    let ((_, _, b), sec) = br.last().expect("branch is never empty");
                    sec.as_ref().and_then(|k| chain::open_meta(b, &BlockKeys::derive(k)).ok())
                })
                .collect();
            let base_ids: BTreeSet<Hash> = base_meta.members.iter().map(|m| m.id).collect();
            let all_members: BTreeMap<Hash, Member> = base_meta
                .members
                .iter()
                .chain(metas.iter().flatten().flat_map(|m| m.members.iter()))
                .map(|m| (m.id, m.clone()))
                .collect();
            let (extend, member_ids): (usize, BTreeSet<Hash>) = match choice {
                ForkChoice::Keep(i) => {
                    let m = metas.get(i).cloned().flatten().ok_or_else(|| Error::invalid("this device is not a member of that branch"))?;
                    (i, m.members.iter().map(|x| x.id).collect())
                }
                ForkChoice::Merge | ForkChoice::Compromised => {
                    let i = metas.iter().position(|m| m.is_some()).ok_or(Error::Revoked)?;
                    let mut added = BTreeSet::new();
                    let mut revoked = BTreeSet::new();
                    for m in metas.iter().flatten() {
                        let ids: BTreeSet<Hash> = m.members.iter().map(|x| x.id).collect();
                        added.extend(ids.difference(&base_ids).copied());
                        revoked.extend(base_ids.difference(&ids).copied());
                    }
                    let ids = if choice == ForkChoice::Merge {
                        base_ids.union(&added).filter(|id| !revoked.contains(id)).copied().collect()
                    } else {
                        base_ids.clone()
                    };
                    (i, ids)
                }
            };
            if choice == ForkChoice::Compromised && new_password.is_none() {
                return Err(Error::invalid("a new master password is required"));
            }
            if !member_ids.contains(&s.device.id) {
                return Err(Error::invalid("the chosen membership would exclude this device"));
            }
            let kept = branches.swap_remove(extend);
            let n = kept.len();
            for ((hash, bytes, b), secret) in kept {
                s.state.chain.push(KnownBlock { bytes, hash, height: b.height, secret });
            }
            let members: Vec<Member> = member_ids.iter().filter_map(|id| all_members.get(id).cloned()).collect();
            let resolves = Some(alert.blocks.clone());
            let res = s.write_block(&store, password, BlockKind::Resolve, members.clone(), new_password, resolves, None);
            match res {
                Ok(h) => {
                    s.state.alerts.retain(|a| a.kind != AlertKind::Fork);
                    for id in all_members.keys().filter(|id| !member_ids.contains(id)) {
                        store.delete_key(id)?;
                    }
                    Ok(h)
                }
                Err(e) => {
                    let keep = s.state.chain.len() - n;
                    s.state.chain.truncate(keep);
                    Err(e)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Local state written before the generator history moved into the vault.
    #[test]
    fn local_state_from_earlier_builds_loads() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = app.create_vault(&dir.path().join("store"), "V", "Laptop", b"pw").unwrap();
        let mut v = serde_json::to_value(&s.state).unwrap();
        v["gen_history"] = serde_json::json!([{"kind": "password", "time": 1, "value": "x"}]);
        let cache = v["cache"].as_object_mut().unwrap();
        cache.remove("history");
        cache.remove("history_cleared");
        let lv: LocalVault = encoding::from_padded(&serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(lv.cache.unwrap().history.is_empty());
        assert!(!String::from_utf8(encoding::to_canonical(&s.state).unwrap()).unwrap().contains("gen_history"));
    }

    #[cfg(unix)]
    #[test]
    fn home_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        App::setup(&home, b"u", KdfProfile::insecure_test()).unwrap();
        assert_eq!(std::fs::metadata(&home.dir).unwrap().permissions().mode() & 0o777, 0o700);
    }
}
