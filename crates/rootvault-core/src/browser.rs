//! The browser extension's side of the desktop app (design.md §15): the message format,
//! paired browsers, the requests the extension may make, the app's socket (a named pipe on
//! Windows, see [`crate::ipc`]), and the native messaging host manifests.
//!
//! The extension talks to `rootvault-native-host` (started by the browser) over native
//! messaging; the host relays every message to the app's socket. Both legs use the same
//! framing: a 4-byte length in native byte order, then that many bytes of UTF-8 JSON.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::autofill::{self, fit_page};
use crate::error::{Error, Result};
use crate::ipc::{Listener, Stream};
use crate::model::{Item, VaultState};
use crate::pairing::Code;
use crate::vault::{Home, Session};

/// Name of the native messaging host (lowercase letters, digits, dots and underscores).
pub const HOST_NAME: &str = "io.github.rootvaultapp.rootvault";
/// The extension's id in Firefox-based browsers (`browser_specific_settings.gecko.id`).
pub const FIREFOX_ID: &str = "rootvault@rootvaultapp.github.io";
/// The extension's id in Chromium-based browsers, fixed by the public key in its manifest.
pub const CHROMIUM_ID: &str = "gdoefenklgcpeddemhaknmaimgfbdddl";
/// Largest message in either direction. Chromium refuses messages over 1 MiB to an
/// extension; on the way in the limit keeps a page or program from exhausting the host
/// or the app (untrusted input).
pub const MAX_MESSAGE: usize = 1 << 20;

// ---------------------------------------------------------------------------
// Framing

/// Read one message. `Ok(None)` at a clean end of the stream.
pub fn read_message(r: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("message of {len} bytes is larger than {MAX_MESSAGE}")));
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Write one message.
pub fn write_message(w: &mut impl Write, msg: &[u8]) -> io::Result<()> {
    if msg.len() > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(4 + msg.len()));
    out.extend_from_slice(&(msg.len() as u32).to_ne_bytes());
    out.extend_from_slice(msg);
    w.write_all(&out)?;
    w.flush()
}

// ---------------------------------------------------------------------------
// Messages

/// A request from the extension: `{"id": 1, "type": "matches", "url": "..."}`.
#[derive(Debug, Deserialize)]
pub struct Envelope {
    pub id: u64,
    #[serde(flatten)]
    pub request: Request,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Status,
    /// Pair this browser: `client` is a random id (32 hex digits), `key` 32 random bytes
    /// (64 hex digits), `name` what the app shows ("Firefox on laptop").
    Pair { client: String, key: Secret, name: String },
    /// Start of every connection of a paired browser.
    Hello { client: String, key: Secret },
    /// Bring the app to the front at its unlock screen.
    Unlock,
    Matches { url: String },
    Search { query: String },
    Fill { item: String, url: String },
    FillCode { item: String },
    Copy { item: String, field: CopyField },
    SaveCheck { url: String, username: Secret, password: Secret },
    Save { url: String, username: Secret, password: Secret, item: Option<String> },
    /// A new password for a sign-up or change form, from the vault's default generator
    /// preset; the app keeps it in the generator history.
    Generate,
    /// Handled by the native host (start the app); the app itself refuses it.
    Launch,
}

impl Request {
    /// Requests that need a paired browser.
    fn needs_pairing(&self) -> bool {
        !matches!(self, Request::Status | Request::Pair { .. } | Request::Hello { .. } | Request::Launch)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyField {
    Username,
    Password,
    Totp,
}

/// Why a request failed. The extension decides what to show from the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The app does not run (sent by the host).
    NotRunning,
    /// This browser is not paired, or `hello` was not sent first.
    NotPaired,
    /// The user did not allow the pairing.
    Denied,
    Locked,
    /// Unlocked, but no vault is open.
    NoVault,
    NotFound,
    ReadOnly,
    Invalid,
    Failed,
}

/// A value that is wiped from memory when dropped.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(pub Zeroizing<String>);

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(d).map(|s| Secret(Zeroizing::new(s)))
    }
}

impl std::ops::Deref for Secret {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StatusInfo {
    pub running: bool,
    pub unlocked: bool,
    /// Name of the open vault.
    pub vault: Option<String>,
    /// Whether this connection said `hello` with a paired key.
    pub paired: bool,
    pub version: String,
    /// Which app answers: `desktop` (a window it can bring to the front) or `terminal`
    /// (the TUI, which the user unlocks in its terminal).
    pub app: &'static str,
}

/// A login as the popup lists it. Never holds a password.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LoginSummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub has_username: bool,
    pub url: String,
    pub totp: bool,
    /// The item fits the page (`search` lists others too).
    pub fits: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Logins {
    pub logins: Vec<LoginSummary>,
    /// The list was cut to stay under [`MAX_MESSAGE`].
    pub more: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FillValues {
    pub username: Secret,
    pub password: Secret,
    /// Whether the page fits the item; the popup asks before filling one that does not.
    pub fits: bool,
    /// The item has a one-time code; the app copied the current one.
    pub totp_copied: bool,
}

/// A new password from the vault's default preset (or the generator's defaults), kept in
/// the generator history so it is not lost when the page is never saved.
pub fn generate(session: &mut Session) -> Result<Zeroizing<String>> {
    use crate::generator::{GenSpec, PasswordOptions};
    let spec = session.state().and_then(|st| st.default_preset()).map(|p| p.spec.clone()).unwrap_or_else(|| GenSpec::Password(PasswordOptions::default()));
    let kind = match spec {
        GenSpec::Password(_) => "password",
        GenSpec::Passphrase(_) => "passphrase",
    };
    let g = spec.generate()?;
    session.record_generated(kind, &g.value)?;
    Ok(g.value)
}

/// What saving a submitted login would do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SaveCheck {
    /// No login of this site and user name: a new item named `title`.
    New { title: String },
    /// A login of this site and user name with another password.
    Update { item: String, title: String },
    /// The vault already has exactly this login.
    Same { item: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Payload {
    Status(StatusInfo),
    Logins(Logins),
    Fill(FillValues),
    Code { code: Secret, remaining: u64 },
    SaveCheck(SaveCheck),
    Saved { item: String },
    Generated { password: Secret },
    Done {},
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Ok(Payload),
    Err(ErrorCode, String),
}

impl Reply {
    pub fn err(code: ErrorCode, msg: impl Into<String>) -> Reply {
        Reply::Err(code, msg.into())
    }

    fn from_error(e: Error) -> Reply {
        let code = match &e {
            Error::NotFound(_) => ErrorCode::NotFound,
            Error::ReadOnly | Error::NeedsUpdate(_) | Error::Revoked => ErrorCode::ReadOnly,
            Error::Invalid(_) => ErrorCode::Invalid,
            _ => ErrorCode::Failed,
        };
        Reply::Err(code, e.to_string())
    }

    /// The reply to request `id` as JSON bytes (wiped when dropped).
    pub fn encode(&self, id: u64) -> Zeroizing<Vec<u8>> {
        #[derive(Serialize)]
        struct Out<'a> {
            id: u64,
            ok: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            result: Option<&'a Payload>,
            #[serde(skip_serializing_if = "Option::is_none")]
            error: Option<ErrorCode>,
            #[serde(skip_serializing_if = "Option::is_none")]
            message: Option<&'a str>,
        }
        let out = match self {
            Reply::Ok(p) => Out { id, ok: true, result: Some(p), error: None, message: None },
            Reply::Err(c, m) => Out { id, ok: false, result: None, error: Some(*c), message: Some(m) },
        };
        let mut buf = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *buf, &out).expect("serializing a reply cannot fail");
        buf
    }
}

/// An event the app sends to connected, paired browsers: `{"event": "locked"}`.
pub fn event(name: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "event": name })).expect("serializing an event cannot fail")
}

// ---------------------------------------------------------------------------
// Paired browsers

/// A browser the user allowed. Kept in `browsers.json` in the Rootvault home; only a hash
/// of the browser's key is stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedBrowser {
    pub id: String,
    pub name: String,
    /// SHA-256 of the key, hex.
    pub key_hash: String,
    /// Unix seconds.
    pub added: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedBrowsers {
    pub browsers: Vec<PairedBrowser>,
}

fn browsers_path(home: &Home) -> PathBuf {
    home.dir.join("browsers.json")
}

impl PairedBrowsers {
    /// The paired browsers, or none when the file is missing or cannot be read.
    pub fn load(home: &Home) -> PairedBrowsers {
        Self::read(home).unwrap_or_default()
    }

    fn read(home: &Home) -> Result<Self> {
        match std::fs::read(browsers_path(home)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| Error::Format(format!("browsers.json: {e}"))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    fn lock(home: &Home) -> Result<std::fs::File> {
        std::fs::create_dir_all(&home.dir)?;
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(home.dir.join("browsers.lock"))?;
        lock.lock()?;
        Ok(lock)
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        let _lock = Self::lock(home)?;
        self.write(home)
    }

    fn write(&self, home: &Home) -> Result<()> {
        let path = browsers_path(home);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(|e| Error::invalid(e.to_string()))?)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    /// Remove a pairing from disk even when the browser server is off.
    pub fn forget(home: &Home, client: &str) -> Result<()> {
        let _lock = Self::lock(home)?;
        let mut list = Self::read(home)?;
        if list.remove(client) {
            list.write(home)?;
        }
        Ok(())
    }

    /// The browser with this id and key.
    pub fn verify(&self, client: &str, key: &str) -> Option<&PairedBrowser> {
        let hash = key_hash(key)?;
        self.browsers.iter().find(|b| b.id == client && b.key_hash == hash)
    }

    /// Add a browser, replacing an older pairing with the same id.
    pub fn add(&mut self, client: &str, key: &str, name: &str) -> Result<()> {
        check_client(client)?;
        let key_hash = key_hash(key).ok_or_else(|| Error::invalid("the browser key must be 64 hex digits"))?;
        self.browsers.retain(|b| b.id != client);
        let added = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        self.browsers.push(PairedBrowser { id: client.to_string(), name: display_name(name), key_hash, added });
        Ok(())
    }

    pub fn remove(&mut self, client: &str) -> bool {
        let n = self.browsers.len();
        self.browsers.retain(|b| b.id != client);
        self.browsers.len() != n
    }
}

fn check_client(client: &str) -> Result<()> {
    if client.len() == 32 && client.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(Error::invalid("the browser id must be 32 hex digits"))
    }
}

/// SHA-256 of a key given as 64 hex digits; `None` for anything else.
fn key_hash(key: &str) -> Option<String> {
    let bytes = Zeroizing::new(decode_hex(key).filter(|b| b.len() == 32)?);
    Some(hex(&Sha256::digest(&*bytes)))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The name a browser gave itself, as one line of plain text. Cut for display only: the
/// name comes from the browser and is shown in a dialog.
fn display_name(name: &str) -> String {
    let one_line: String = name.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let trimmed = one_line.trim();
    let cut: String = trimmed.chars().take(80).collect();
    if cut.is_empty() { "Browser".into() } else { cut }
}

/// The code the app and the extension both show while pairing: the 3×3 emoji grid and
/// the 15 letters of device pairing ([`Code`]), from SHA-256 of a label and the key (the
/// extension computes the same with WebCrypto, `browser/src/pairing.ts`).
pub fn pairing_code(key: &str) -> Option<Code> {
    let bytes = Zeroizing::new(decode_hex(key).filter(|b| b.len() == 32)?);
    let mut h = Sha256::new();
    h.update(b"rootvault browser pairing code\0");
    h.update(&*bytes);
    Some(Code::from_hash(&h.finalize().into()))
}

// ---------------------------------------------------------------------------
// Requests on the open vault

/// An item the extension may list: not in the trash, and holding a user name, an email
/// address or a password.
fn is_login(item: &Item) -> bool {
    !item.is_trashed() && ["username", "email", "password"].iter().any(|k| item.field(k).is_some_and(|f| !f.value.is_empty()))
}

/// The user name to fill: the user name, else the email address.
fn login_name(item: &Item) -> &str {
    ["username", "email"].iter().filter_map(|k| item.field(k)).map(|f| f.value.as_str()).find(|v| !v.is_empty()).unwrap_or("")
}

fn value<'a>(item: &'a Item, key: &str) -> &'a str {
    item.field(key).map(|f| f.value.as_str()).unwrap_or("")
}

fn summary(id: &str, item: &Item, page: Option<&str>) -> LoginSummary {
    LoginSummary {
        id: id.to_string(),
        title: item.title.val.clone(),
        has_username: !login_name(item).is_empty(),
        username: item.public_login_name().unwrap_or_default().to_owned(),
        url: item.field("url").filter(|f| !f.kind.is_sensitive()).map(|f| f.value.clone()).unwrap_or_default(),
        totp: !value(item, "totp").is_empty(),
        fits: page.is_some_and(|p| fit_page(item, p).is_some()),
    }
}

/// Cut a list so that its JSON stays well under [`MAX_MESSAGE`].
fn bounded(all: Vec<LoginSummary>) -> Logins {
    let budget = MAX_MESSAGE - 64 * 1024;
    let mut used = 0;
    let mut logins = Vec::new();
    let total = all.len();
    for l in all {
        let size = serde_json::to_vec(&l).map(|v| v.len() + 1).unwrap_or(usize::MAX);
        if used + size > budget {
            break;
        }
        used += size;
        logins.push(l);
    }
    Logins { more: logins.len() < total, logins }
}

fn by_title(v: &mut [LoginSummary]) {
    v.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()).then_with(|| a.id.cmp(&b.id)));
}

/// Logins that fit the page `url` (archived items are not offered).
pub fn matches(st: &VaultState, url: &str) -> Logins {
    let mut v: Vec<LoginSummary> = st
        .items
        .iter()
        .filter(|(_, i)| is_login(i) && !i.archived.val && fit_page(i, url).is_some())
        .map(|(id, i)| summary(id, i, Some(url)))
        .collect();
    by_title(&mut v);
    bounded(v)
}

/// Logins found by the vault's search (title, tags, user name, email, website).
pub fn search(st: &VaultState, query: &str, page: Option<&str>) -> Logins {
    let v: Vec<LoginSummary> = st.search(query, false).into_iter().filter(|(_, i)| is_login(i)).map(|(id, i)| summary(id, i, page)).collect();
    bounded(v)
}

fn live_item<'a>(st: &'a VaultState, id: &str) -> Result<&'a Item> {
    st.items.get(id).filter(|i| is_login(i)).ok_or_else(|| Error::NotFound(format!("login {id}")))
}

/// The values to fill for the item the user picked.
pub fn fill_values(st: &VaultState, id: &str, url: &str) -> Result<FillValues> {
    let item = live_item(st, id)?;
    Ok(FillValues {
        username: Secret(Zeroizing::new(login_name(item).to_string())),
        password: Secret(Zeroizing::new(value(item, "password").to_string())),
        fits: fit_page(item, url).is_some(),
        totp_copied: false,
    })
}

/// The current one-time code of an item and the seconds it stays valid.
pub fn totp_code(st: &VaultState, id: &str) -> Result<(Zeroizing<String>, u64)> {
    let item = live_item(st, id)?;
    let secret = value(item, "totp");
    if secret.is_empty() {
        return Err(Error::NotFound("this login has no one-time code".into()));
    }
    let (code, remaining) = crate::totp::Totp::parse(secret)?.now();
    Ok((Zeroizing::new(code), remaining))
}

/// The value of one field to copy.
pub fn copy_value(st: &VaultState, id: &str, field: CopyField) -> Result<Zeroizing<String>> {
    let item = live_item(st, id)?;
    Ok(match field {
        CopyField::Username => Zeroizing::new(login_name(item).to_string()),
        CopyField::Password => Zeroizing::new(value(item, "password").to_string()),
        CopyField::Totp => totp_code(st, id)?.0,
    })
}

/// The page's origin, which a saved login gets as its website.
fn origin(url: &str) -> Option<String> {
    let u = url::Url::parse(&autofill::normalize_url(url)?).ok()?;
    Some(u.origin().ascii_serialization()).filter(|o| o != "null")
}

/// Prefer active logins with this username, then the current origin and matches
/// under the item's own autofill rule. Age and id break ties.
fn same_login<'a>(st: &'a VaultState, url: &str, username: &str) -> Option<(&'a str, &'a Item)> {
    let site = origin(url);
    let domain = autofill::registrable(url);
    st.items
        .iter()
        .filter(|(_, item)| is_login(item) && login_name(item) == username)
        .filter_map(|(id, item)| {
            let item_url = value(item, "url");
            let same_origin = site.is_some() && origin(item_url) == site;
            let fits = fit_page(item, url).is_some();
            let same_domain = domain.is_some() && autofill::registrable(item_url) == domain;
            (same_origin || fits || same_domain).then_some(((item.archived.val, !same_origin, !fits, item.created, id), (id.as_str(), item)))
        })
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, login)| login)
}

/// What saving a login typed into the page `url` would do.
pub fn save_check(st: &VaultState, url: &str, username: &str, password: &str) -> Result<SaveCheck> {
    if password.is_empty() {
        return Err(Error::invalid("no password to save"));
    }
    let site = origin(url).ok_or_else(|| Error::invalid(format!("{url:?} is not a web address")))?;
    Ok(match same_login(st, url, username) {
        Some((id, i)) if value(i, "password") == password => SaveCheck::Same { item: id.to_string() },
        Some((id, i)) => SaveCheck::Update { item: id.to_string(), title: i.title.val.clone() },
        None => SaveCheck::New { title: crate::ops::title_from_url(&site).unwrap_or_else(|| "Login".into()) },
    })
}

/// Save a login typed into the page `url`: a new item, or the new password of `item`
/// (the old one stays in the item's history). Returns the item id.
pub fn save(session: &mut Session, url: &str, username: &str, password: &str, item: Option<&str>) -> Result<String> {
    if password.is_empty() {
        return Err(Error::invalid("no password to save"));
    }
    let site = origin(url).ok_or_else(|| Error::invalid(format!("{url:?} is not a web address")))?;
    session.edit(|st, clk| match item {
        Some(id) => {
            live_item(st, id)?;
            st.set_value(clk, id, "password", password, None)?;
            Ok(id.to_string())
        }
        None => {
            let title = crate::ops::title_from_url(&site).unwrap_or_else(|| "Login".into());
            let id = st.add_item(clk, "login", &title)?;
            if !username.is_empty() {
                st.set_value(clk, &id, "username", username, None)?;
            }
            st.set_value(clk, &id, "password", password, None)?;
            st.set_value(clk, &id, "url", &site, None)?;
            Ok(id)
        }
    })
}

// ---------------------------------------------------------------------------
// The app's side: what the socket server needs from the app

/// A vault job for the thread that owns the session.
pub type VaultJob = Box<dyn FnOnce(&mut Session) -> Reply + Send>;

/// What the socket server needs from the desktop app. Called on connection threads.
pub trait Frontend: Send + Sync + 'static {
    /// Ask the user whether to pair a browser; blocks until answered.
    fn ask_pairing(&self, name: &str, code: &Code) -> bool;
    /// `None` while locked; else the name of the open vault (`Some(None)`: none open).
    fn unlocked(&self) -> Option<Option<String>>;
    /// Bring the app to the front at its unlock screen.
    fn show_unlock(&self);
    /// Run `job` on the open vault and wait. `None` while locked or with no vault open.
    fn with_session(&self, job: VaultJob) -> Option<Reply>;
    /// Copy a value under the app's clipboard rules.
    fn copy(&self, value: Zeroizing<String>, what: &str);
    /// The user did something in the browser that counts as input for the idle lock.
    fn touched(&self);
    /// The open vault changed (a login was saved).
    fn changed(&self);
    /// The kind of app for [`StatusInfo::app`].
    fn app(&self) -> &'static str {
        "desktop"
    }
}

fn locked_reply<F: Frontend + ?Sized>(f: &F) -> Reply {
    match f.unlocked() {
        None => Reply::err(ErrorCode::Locked, "Rootvault is locked."),
        Some(_) => Reply::err(ErrorCode::NoVault, "No vault is open in Rootvault."),
    }
}

fn on_vault<F: Frontend + ?Sized>(f: &F, job: impl FnOnce(&mut Session) -> Reply + Send + 'static) -> Reply {
    f.with_session(Box::new(job)).unwrap_or_else(|| locked_reply(f))
}

fn state_reply(s: &Session, f: impl FnOnce(&VaultState) -> Reply) -> Reply {
    match s.state() {
        Some(st) => f(st),
        None => Reply::err(ErrorCode::NoVault, "The vault has no data on this device yet."),
    }
}

/// Handle a request of a paired browser (pairing itself is done by the connection).
pub fn handle<F: Frontend + ?Sized>(f: &Arc<F>, req: Request) -> Reply {
    match req {
        Request::Status | Request::Pair { .. } | Request::Hello { .. } => unreachable!("handled by the connection"),
        Request::Launch => Reply::err(ErrorCode::Invalid, "Rootvault is already running."),
        Request::Unlock => {
            f.show_unlock();
            Reply::Ok(Payload::Done {})
        }
        Request::Matches { url } => on_vault(&**f, move |s| state_reply(s, |st| Reply::Ok(Payload::Logins(matches(st, &url))))),
        Request::Search { query } => on_vault(&**f, move |s| state_reply(s, |st| Reply::Ok(Payload::Logins(search(st, &query, None))))),
        Request::Fill { item, url } => {
            f.touched();
            let fr = f.clone();
            on_vault(&**f, move |s| {
                state_reply(s, |st| match fill_values(st, &item, &url) {
                    Ok(mut v) => {
                        if let Ok((code, _)) = totp_code(st, &item) {
                            fr.copy(code, "One-time code");
                            v.totp_copied = true;
                        }
                        Reply::Ok(Payload::Fill(v))
                    }
                    Err(e) => Reply::from_error(e),
                })
            })
        }
        Request::FillCode { item } => {
            f.touched();
            on_vault(&**f, move |s| {
                state_reply(s, |st| match totp_code(st, &item) {
                    Ok((code, remaining)) => Reply::Ok(Payload::Code { code: Secret(code), remaining }),
                    Err(e) => Reply::from_error(e),
                })
            })
        }
        Request::Copy { item, field } => {
            f.touched();
            let fr = f.clone();
            on_vault(&**f, move |s| {
                state_reply(s, |st| match copy_value(st, &item, field) {
                    Ok(v) => {
                        let what = match field {
                            CopyField::Username => "User name",
                            CopyField::Password => "Password",
                            CopyField::Totp => "One-time code",
                        };
                        fr.copy(v, what);
                        Reply::Ok(Payload::Done {})
                    }
                    Err(e) => Reply::from_error(e),
                })
            })
        }
        Request::SaveCheck { url, username, password } => on_vault(&**f, move |s| {
            state_reply(s, |st| match save_check(st, &url, &username, &password) {
                Ok(c) => Reply::Ok(Payload::SaveCheck(c)),
                Err(e) => Reply::from_error(e),
            })
        }),
        Request::Generate => {
            f.touched();
            let fr = f.clone();
            on_vault(&**f, move |s| match generate(s) {
                Ok(password) => {
                    fr.changed();
                    Reply::Ok(Payload::Generated { password: Secret(password) })
                }
                Err(e) => Reply::from_error(e),
            })
        }
        Request::Save { url, username, password, item } => {
            f.touched();
            let fr = f.clone();
            on_vault(&**f, move |s| match save(s, &url, &username, &password, item.as_deref()) {
                Ok(id) => {
                    fr.changed();
                    Reply::Ok(Payload::Saved { item: id })
                }
                Err(e) => Reply::from_error(e),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// The socket

/// Where the app of `home` listens: `$XDG_RUNTIME_DIR/rootvault/browser-<hash>.sock`, so
/// an installation with its own `ROOTVAULT_HOME` has its own socket. Without a runtime
/// directory the socket lives in the home, which only this user can open. On Windows it is
/// the named pipe `\\.\pipe\rootvault-browser-<hash>`.
pub fn socket_path(home: &Home) -> PathBuf {
    let abs = std::fs::canonicalize(&home.dir).unwrap_or_else(|_| home.dir.clone());
    let tag = blake3::hash(abs.as_os_str().as_encoded_bytes()).to_hex();
    if cfg!(windows) {
        return PathBuf::from(format!(r"\\.\pipe\rootvault-browser-{}", &tag[..16]));
    }
    match dirs::runtime_dir() {
        Some(run) => run.join("rootvault").join(format!("browser-{}.sock", &tag[..16])),
        None => home.dir.join("browser.sock"),
    }
}

/// Every open connection, so events reach paired browsers and stopping the server or
/// forgetting a browser closes its connections.
#[derive(Default)]
struct Connections {
    next: u64,
    /// Connection number → (paired browser id once `hello` succeeded, writer).
    open: HashMap<u64, (Option<String>, Arc<Mutex<Stream>>)>,
}

/// The listening socket of the desktop app. Dropping it stops listening, closes every
/// connection and removes the socket file.
pub struct Server {
    path: PathBuf,
    home: Home,
    stop: Arc<AtomicBool>,
    conns: Arc<Mutex<Connections>>,
    accepting: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    /// Listen on [`socket_path`] of `home`.
    pub fn start(home: &Home, frontend: Arc<dyn Frontend>) -> Result<Server> {
        Server::start_at(&socket_path(home), home, frontend)
    }

    /// Listen on `path` (tests).
    pub fn start_at(path: &Path, home: &Home, frontend: Arc<dyn Frontend>) -> Result<Server> {
        if Stream::connect(path).is_ok() {
            return Err(Error::Exists("another Rootvault already listens for the browser extension".into()));
        }
        let listener = Listener::bind(path)?;
        let mut server = Server { path: path.to_path_buf(), home: home.clone(), stop: Arc::new(AtomicBool::new(false)), conns: Arc::default(), accepting: None };
        let (stop, conns, home) = (server.stop.clone(), server.conns.clone(), home.clone());
        let accepting = std::thread::Builder::new().name("rootvault-browser".into()).spawn(move || {
            loop {
                // Only connections of this user arrive here; others are an error.
                let stream = listener.accept();
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else {
                    // Do not spin when it keeps failing (no free file descriptors).
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                };
                let (frontend, conns, home) = (frontend.clone(), conns.clone(), home.clone());
                let _ = std::thread::Builder::new().name("rootvault-browser-conn".into()).spawn({
                    let stop = stop.clone();
                    move || serve(stream, &frontend, &conns, &home, &stop)
                });
            }
        })?;
        server.accepting = Some(accepting);
        Ok(server)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Send an event (`locked`, `unlocked`) to every paired browser that is connected.
    pub fn notify(&self, name: &str) {
        let msg = event(name);
        let writers: Vec<Arc<Mutex<Stream>>> = self.conns.lock().unwrap().open.values().filter(|(id, _)| id.is_some()).map(|(_, w)| w.clone()).collect();
        for w in writers {
            let _ = write_message(&mut *w.lock().unwrap(), &msg);
        }
    }

    /// Remove a browser and close its authenticated connections.
    pub fn forget(&self, client: &str) -> Result<()> {
        let connections = self.conns.lock().unwrap();
        PairedBrowsers::forget(&self.home, client)?;
        connections.disconnect(client, None);
        Ok(())
    }
}

impl Connections {
    fn disconnect(&self, client: &str, except: Option<u64>) {
        for (number, (id, writer)) in &self.open {
            if Some(*number) != except && id.as_deref() == Some(client) {
                let _ = writer.lock().unwrap().shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let connections = self.conns.lock().unwrap();
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop so it sees the stop flag.
        let woken = Stream::connect(&self.path).is_ok();
        Listener::remove(&self.path);
        for (_, w) in connections.open.values() {
            let _ = w.lock().unwrap().shutdown(std::net::Shutdown::Both);
        }
        drop(connections);
        // On Windows the name is free once the loop has dropped its listener: until then the
        // next app would find this one. The deadline only guards against waiting for ever.
        let deadline = Instant::now() + Duration::from_secs(2);
        while woken && self.accepting.as_ref().is_some_and(|t| !t.is_finished()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// The id of a request whose body could not be parsed, to answer it.
fn request_id(msg: &[u8]) -> u64 {
    #[derive(Deserialize)]
    struct Id {
        id: u64,
    }
    serde_json::from_slice::<Id>(msg).map(|i| i.id).unwrap_or(0)
}

fn serve(stream: Stream, f: &Arc<dyn Frontend>, conns: &Arc<Mutex<Connections>>, home: &Home, stop: &AtomicBool) {
    // A browser that stops reading must not block the app's events forever.
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(writer) = stream.try_clone() else { return };
    let writer = Arc::new(Mutex::new(writer));
    let n = {
        let mut c = conns.lock().unwrap();
        if stop.load(Ordering::SeqCst) {
            return;
        }
        c.next += 1;
        let n = c.next;
        c.open.insert(n, (None, writer.clone()));
        n
    };
    let mut reader = stream;
    let mut paired: Option<PairedBrowser> = None;
    while let Ok(Some(msg)) = read_message(&mut reader) {
        let id = request_id(&msg);
        if paired.as_ref().is_some_and(|browser| !PairedBrowsers::load(home).browsers.iter().any(|b| b.id == browser.id && b.key_hash == browser.key_hash)) {
            set_connection_auth(&mut conns.lock().unwrap(), n, &mut paired, None);
        }
        let reply = match serde_json::from_slice::<Envelope>(&msg) {
            Err(e) => Reply::err(ErrorCode::Invalid, format!("not a request: {e}")),
            Ok(env) => match env.request {
                Request::Status => {
                    let unlocked = f.unlocked();
                    Reply::Ok(Payload::Status(StatusInfo {
                        running: true,
                        unlocked: unlocked.is_some(),
                        vault: if paired.is_some() { unlocked.flatten() } else { None },
                        paired: paired.is_some(),
                        version: env!("CARGO_PKG_VERSION").into(),
                        app: f.app(),
                    }))
                }
                Request::Hello { client, key } => {
                    let mut connections = conns.lock().unwrap();
                    let browser = PairedBrowsers::load(home).verify(&client, &key).cloned();
                    set_connection_auth(&mut connections, n, &mut paired, browser);
                    if paired.is_some() {
                        Reply::Ok(Payload::Done {})
                    } else {
                        Reply::err(ErrorCode::NotPaired, "This browser is not paired with Rootvault.")
                    }
                }
                Request::Pair { client, key, name } => match (check_client(&client), pairing_code(&key)) {
                    (Ok(()), Some(code)) => {
                        if f.ask_pairing(&display_name(&name), &code) {
                            let mut connections = conns.lock().unwrap();
                            if stop.load(Ordering::SeqCst) {
                                break;
                            }
                            match pair_browser(home, &client, &key, &name) {
                                Ok((browser, replaced_key)) => {
                                    if replaced_key {
                                        connections.disconnect(&client, Some(n));
                                    }
                                    set_connection_auth(&mut connections, n, &mut paired, Some(browser));
                                    Reply::Ok(Payload::Done {})
                                }
                                Err(e) => Reply::from_error(e),
                            }
                        } else {
                            Reply::err(ErrorCode::Denied, "The pairing was not allowed in Rootvault.")
                        }
                    }
                    _ => Reply::err(ErrorCode::Invalid, "a pairing needs a 32-digit hex id and a 64-digit hex key"),
                },
                r if r.needs_pairing() && paired.is_none() => Reply::err(ErrorCode::NotPaired, "This browser is not paired with Rootvault."),
                r => handle(f, r),
            },
        };
        if write_message(&mut *writer.lock().unwrap(), &reply.encode(id)).is_err() {
            break;
        }
    }
    conns.lock().unwrap().open.remove(&n);
}

fn set_connection_auth(connections: &mut Connections, n: u64, paired: &mut Option<PairedBrowser>, browser: Option<PairedBrowser>) {
    if let Some(connection) = connections.open.get_mut(&n) {
        connection.0 = browser.as_ref().map(|b| b.id.clone());
    }
    *paired = browser;
}

fn pair_browser(home: &Home, client: &str, key: &str, name: &str) -> Result<(PairedBrowser, bool)> {
    let _lock = PairedBrowsers::lock(home)?;
    let mut list = PairedBrowsers::read(home)?;
    let previous = list.browsers.iter().find(|browser| browser.id == client).map(|browser| browser.key_hash.clone());
    list.add(client, key, name)?;
    let browser = list.browsers.last().expect("the new pairing was appended");
    let replaced_key = previous.is_some_and(|hash| hash != browser.key_hash);
    list.write(home)?;
    Ok((browser.clone(), replaced_key))
}

// ---------------------------------------------------------------------------
// Native messaging host manifests

#[cfg(windows)]
mod windows_hosts;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserFamily {
    Firefox,
    Chromium,
}

/// A browser's directory for user-level native messaging host manifests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestDir {
    /// What Rootvault shows: the browser names, or the folder for a custom one.
    pub browser: String,
    pub family: BrowserFamily,
    pub dir: PathBuf,
}

/// The folder every Firefox-based browser reads user-level host manifests from (Firefox,
/// Zen, Floorp, Waterfox, ... even with XDG profile folders; checked with Zen 1.20 and
/// Firefox 147). The manifest is always written here, whether a browser was found or not.
const MOZILLA_DIR: &str = ".mozilla/native-messaging-hosts";

/// Firefox-based browsers that read [`MOZILLA_DIR`], with the folders that show one is
/// installed for this user. Only used for the names Rootvault shows.
const MOZILLA_BROWSERS: &[(&str, &[&str])] = &[
    ("Firefox", &[".mozilla/firefox", ".config/mozilla/firefox"]),
    ("Zen", &[".config/zen", ".zen"]),
    ("Floorp", &[".floorp"]),
    ("Waterfox", &[".waterfox"]),
];

/// Browsers with a manifest folder of their own, relative to the user's home directory,
/// with the folder that shows the browser is installed for this user.
const MANIFEST_DIRS: &[(&str, BrowserFamily, &str, &str)] = &[
    ("LibreWolf", BrowserFamily::Firefox, ".librewolf", ".librewolf/native-messaging-hosts"),
    ("Chromium", BrowserFamily::Chromium, ".config/chromium", ".config/chromium/NativeMessagingHosts"),
    ("Google Chrome", BrowserFamily::Chromium, ".config/google-chrome", ".config/google-chrome/NativeMessagingHosts"),
    ("Brave", BrowserFamily::Chromium, ".config/BraveSoftware/Brave-Browser", ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
    ("Thorium", BrowserFamily::Chromium, ".config/thorium", ".config/thorium/NativeMessagingHosts"),
    ("Vivaldi", BrowserFamily::Chromium, ".config/vivaldi", ".config/vivaldi/NativeMessagingHosts"),
    ("Microsoft Edge", BrowserFamily::Chromium, ".config/microsoft-edge", ".config/microsoft-edge/NativeMessagingHosts"),
];

/// The Firefox-based browsers found for the user with home `user_home` that read the shared
/// Mozilla folder.
pub fn mozilla_browsers(user_home: &Path) -> Vec<&'static str> {
    MOZILLA_BROWSERS.iter().filter(|(_, markers)| markers.iter().any(|m| user_home.join(m).is_dir())).map(|(b, _)| *b).collect()
}

/// The manifest folders to write for the user with home `user_home`: the shared Mozilla
/// folder (always), the folders of the other browsers found, then `custom` (folders the
/// user named for Chromium-based browsers, see [`CustomHostDirs`]).
pub fn manifest_dirs(user_home: &Path, custom: &[PathBuf]) -> Vec<ManifestDir> {
    let found = mozilla_browsers(user_home);
    let mozilla = if found.is_empty() { "Firefox-based browsers".to_string() } else { found.join(", ") };
    let mut out = vec![ManifestDir { browser: mozilla, family: BrowserFamily::Firefox, dir: user_home.join(MOZILLA_DIR) }];
    for (browser, family, marker, dir) in MANIFEST_DIRS {
        if user_home.join(marker).is_dir() {
            out.push(ManifestDir { browser: browser.to_string(), family: *family, dir: user_home.join(dir) });
        }
    }
    for dir in custom {
        if !out.iter().any(|d| d.dir == *dir) {
            out.push(ManifestDir { browser: display_dir(user_home, dir), family: BrowserFamily::Chromium, dir: dir.clone() });
        }
    }
    out
}

/// `dir` with the home directory shown as `~`.
pub fn display_dir(user_home: &Path, dir: &Path) -> String {
    match dir.strip_prefix(user_home) {
        Ok(rest) if !rest.as_os_str().is_empty() => Path::new("~").join(rest).display().to_string(),
        _ => dir.display().to_string(),
    }
}

/// The host manifest for one browser family; `host` is the absolute path of
/// `rootvault-native-host`.
pub fn manifest(family: BrowserFamily, host: &Path) -> serde_json::Value {
    let mut m = serde_json::json!({
        "name": HOST_NAME,
        "description": "Rootvault password manager",
        "path": host,
        "type": "stdio",
    });
    match family {
        BrowserFamily::Firefox => m["allowed_extensions"] = serde_json::json!([FIREFOX_ID]),
        BrowserFamily::Chromium => m["allowed_origins"] = serde_json::json!([format!("chrome-extension://{CHROMIUM_ID}/")]),
    }
    m
}

/// What [`install_manifests`] did.
#[derive(Debug, Default)]
pub struct Installed {
    /// The browsers (or the folder, for a custom one) and the manifest written for them.
    pub done: Vec<(String, PathBuf)>,
    /// Folders that could not be written, with the reason.
    pub failed: Vec<(String, String)>,
}

impl Installed {
    /// One line for the user: "Browser extension on for Firefox, Zen, Chromium."
    pub fn summary(&self) -> String {
        let names: Vec<&str> = self.done.iter().map(|(b, _)| b.as_str()).collect();
        let mut text = format!("Browser extension on for {}.", names.join(", "));
        for (dir, why) in &self.failed {
            text.push_str(&format!(" Could not write to {dir}: {why}."));
        }
        text
    }
}

/// Write the host manifest into every folder of [`manifest_dirs`]. A folder that cannot be
/// written does not stop the others; it is listed in [`Installed::failed`]. On Windows the
/// manifests are in one folder, and the browsers find them through the registry.
#[cfg_attr(windows, allow(unused_variables))]
pub fn install_manifests(user_home: &Path, host: &Path, custom: &[PathBuf]) -> Result<Installed> {
    if !host.is_absolute() {
        return Err(Error::invalid("the native host path must be absolute"));
    }
    #[cfg(windows)]
    {
        Ok(windows_hosts::Places::new()?.install(host, custom))
    }
    #[cfg(not(windows))]
    {
        Ok(install_into_folders(user_home, host, custom))
    }
}

#[cfg(not(windows))]
fn install_into_folders(user_home: &Path, host: &Path, custom: &[PathBuf]) -> Installed {
    let mut out = Installed::default();
    for d in manifest_dirs(user_home, custom) {
        let path = d.dir.join(format!("{HOST_NAME}.json"));
        let write = || -> io::Result<()> {
            std::fs::create_dir_all(&d.dir)?;
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, serde_json::to_vec_pretty(&manifest(d.family, host)).expect("a manifest serializes"))?;
            std::fs::rename(&tmp, &path)
        };
        match write() {
            Ok(()) => out.done.push((d.browser, path)),
            Err(e) => out.failed.push((display_dir(user_home, &d.dir), e.to_string())),
        }
    }
    out
}

/// The native host the browsers of this user start at the moment.
#[cfg(windows)]
pub fn registered_host() -> Option<PathBuf> {
    windows_hosts::Places::new().ok()?.registered()
}

/// Remove the host manifests written by [`install_manifests`] (also for browsers no longer
/// installed); returns the removed files, on Windows the removed registry keys.
#[cfg(windows)]
pub fn uninstall_manifests(_user_home: &Path, custom: &[PathBuf]) -> Vec<PathBuf> {
    windows_hosts::Places::new().map(|p| p.uninstall(custom)).unwrap_or_default()
}

/// Remove the host manifests written by [`install_manifests`] (also for browsers no longer
/// installed); returns the removed files.
#[cfg(not(windows))]
pub fn uninstall_manifests(user_home: &Path, custom: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::iter::once(user_home.join(MOZILLA_DIR))
        .chain(MANIFEST_DIRS.iter().map(|(_, _, _, dir)| user_home.join(dir)))
        .chain(custom.iter().cloned())
        .collect();
    dirs.dedup();
    dirs.into_iter().map(|d| d.join(format!("{HOST_NAME}.json"))).filter(|p| std::fs::remove_file(p).is_ok()).collect()
}

/// Folders the user named for Chromium-based browsers that keep their host manifests
/// somewhere Rootvault does not know (forks choose their own `NativeMessagingHosts`
/// folder). Kept in `browser-hosts.json` in the Rootvault home, shared by the desktop
/// apps, the terminal UI and `rootvault-native-host --install`. On Windows these are
/// registry keys (`HKCU\Software\…\NativeMessagingHosts`), kept in the same way.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomHostDirs {
    #[serde(default)]
    pub chromium: Vec<PathBuf>,
}

fn custom_dirs_path(home: &Home) -> PathBuf {
    home.dir.join("browser-hosts.json")
}

impl CustomHostDirs {
    /// The folders, or none when the file is missing or cannot be read.
    pub fn load(home: &Home) -> CustomHostDirs {
        std::fs::read(custom_dirs_path(home)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        std::fs::create_dir_all(&home.dir)?;
        let path = custom_dirs_path(home);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).expect("folders serialize"))?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Turn what the user typed into an absolute folder: `~/x` is in the home directory.
    /// A folder whose name is not `NativeMessagingHosts` is allowed (the browser decides
    /// where it looks); [`CustomHostDirs::note`] says so.
    #[cfg_attr(windows, allow(unused_variables))]
    pub fn parse(user_home: &Path, typed: &str) -> Result<PathBuf> {
        #[cfg(windows)]
        {
            windows_hosts::parse(typed)
        }
        #[cfg(not(windows))]
        {
            Self::parse_folder(user_home, typed)
        }
    }

    #[cfg(not(windows))]
    fn parse_folder(user_home: &Path, typed: &str) -> Result<PathBuf> {
        let typed = typed.trim();
        let path = match typed.strip_prefix("~/") {
            Some(rest) => user_home.join(rest),
            None if typed == "~" => user_home.to_path_buf(),
            None => PathBuf::from(typed),
        };
        if typed.is_empty() || !path.is_absolute() {
            return Err(Error::invalid("give the full path of the folder, for example ~/.config/my-browser/NativeMessagingHosts"));
        }
        Ok(path)
    }

    /// A short warning for a folder that does not look like a host manifest folder.
    pub fn note(dir: &Path) -> Option<&'static str> {
        (dir.file_name().is_none_or(|n| n != "NativeMessagingHosts"))
            .then_some(if cfg!(windows) {
                "Chromium-based browsers look for hosts in a registry key named NativeMessagingHosts."
            } else {
                "Chromium-based browsers read host manifests from a folder named NativeMessagingHosts in their profile folder."
            })
    }

    /// Add a folder (no effect if it is listed already).
    pub fn add(&mut self, dir: PathBuf) -> bool {
        if self.chromium.contains(&dir) {
            return false;
        }
        self.chromium.push(dir);
        true
    }
}

/// Add a folder for a Chromium-based browser Rootvault does not know. `typed` is what the
/// user entered (`~/` allowed). `host`: the native host while Browser extension is on, so
/// the manifest is written at once. Returns a line for the user.
pub fn add_custom_dir(home: &Home, user_home: &Path, typed: &str, host: Option<&Path>) -> Result<String> {
    let dir = CustomHostDirs::parse(user_home, typed)?;
    let mut dirs = CustomHostDirs::load(home);
    if !dirs.add(dir.clone()) {
        return Ok(if cfg!(windows) { "This key is listed already." } else { "This folder is listed already." }.into());
    }
    dirs.save(home)?;
    let shown = display_dir(user_home, &dir);
    let mut text = format!("Added {shown}.");
    if let Some(host) = host {
        let installed = install_manifests(user_home, host, &dirs.chromium)?;
        if let Some((_, why)) = installed.failed.iter().find(|(d, _)| *d == shown) {
            text = format!("Added {shown}, but could not write to it: {why}.");
        }
    }
    if let Some(note) = CustomHostDirs::note(&dir) {
        text = format!("{text} {note}");
    }
    Ok(text)
}

/// Remove one of the user's folders and the manifest Rootvault wrote there.
pub fn remove_custom_dir(home: &Home, dir: &Path) -> Result<()> {
    let mut dirs = CustomHostDirs::load(home);
    dirs.chromium.retain(|d| d != dir);
    dirs.save(home)?;
    #[cfg(windows)]
    {
        Ok(windows_hosts::remove_custom(dir)?)
    }
    #[cfg(not(windows))]
    match std::fs::remove_file(dir.join(format!("{HOST_NAME}.json"))) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// The native host next to the running program (`target/release`, `/usr/bin`).
pub fn host_next_to_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let host = exe.parent()?.join(format!("rootvault-native-host{}", std::env::consts::EXE_SUFFIX));
    host.is_file().then_some(host)
}

#[cfg(test)]
mod tests;
