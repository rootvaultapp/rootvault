//! Wi-Fi networks through NetworkManager (design.md §9 "Wi-Fi networks"): the network
//! list the core's `wifi::sync` works on, when the desktop apps run it, and a watch that
//! tells them when the system's networks change.
//!
//! The sync runs on the worker thread. In the background (after unlocking, after a vault
//! sync that changed Wi-Fi items, when NetworkManager reports a change) it leaves out every
//! network that would ask for an administrator password; "Sync now" includes them.

use std::collections::HashMap;

use rootvault_core::crypto::{self, Hash};
use rootvault_core::wifi::{self, Network, Report, Saved, Security, SysResult, System};
use zbus::blocking::Connection;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zeroize::Zeroizing;

use crate::backend::Core;

const NM: &str = "org.freedesktop.NetworkManager";
const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const SETTINGS: &str = "org.freedesktop.NetworkManager.Settings";
const CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const WIRELESS: &str = "802-11-wireless";
const SECURITY: &str = "802-11-wireless-security";
const MODIFY_OWN: &str = "org.freedesktop.NetworkManager.settings.modify.own";
const MODIFY_SYSTEM: &str = "org.freedesktop.NetworkManager.settings.modify.system";

/// Tests point the apps at another bus (a stand-in NetworkManager) with this variable.
pub const BUS_ENV: &str = "ROOTVAULT_WIFI_DBUS";

type Settings = HashMap<String, HashMap<String, OwnedValue>>;

fn err(e: zbus::Error) -> String {
    match e {
        // NetworkManager: ...PermissionDenied "Insufficient privileges"; D-Bus: AccessDenied.
        zbus::Error::MethodError(name, _, _) if name.ends_with("PermissionDenied") || name.ends_with("AccessDenied") || name.ends_with("NotAuthorized") => {
            "this computer's administrator did not allow it".into()
        }
        zbus::Error::MethodError(name, Some(msg), _) => format!("{msg} ({name})"),
        zbus::Error::MethodError(name, None, _) => name.to_string(),
        e => e.to_string(),
    }
}

fn ov(v: impl Into<Value<'static>>) -> OwnedValue {
    OwnedValue::try_from(v.into()).expect("plain values have no file descriptors")
}

fn get_str(s: &Settings, section: &str, key: &str) -> Option<String> {
    s.get(section)?.get(key)?.try_clone().ok().and_then(|v| String::try_from(v).ok())
}

fn get_bool(s: &Settings, section: &str, key: &str) -> Option<bool> {
    s.get(section)?.get(key).and_then(|v| bool::try_from(v).ok())
}

fn get_u32(s: &Settings, section: &str, key: &str) -> Option<u32> {
    s.get(section)?.get(key).and_then(|v| u32::try_from(v).ok())
}

fn get_bytes(s: &Settings, section: &str, key: &str) -> Option<Vec<u8>> {
    s.get(section)?.get(key)?.try_clone().ok().and_then(|v| Vec::<u8>::try_from(v).ok())
}

fn get_strs(s: &Settings, section: &str, key: &str) -> Vec<String> {
    s.get(section).and_then(|m| m.get(key)).and_then(|v| v.try_clone().ok()).and_then(|v| Vec::<String>::try_from(v).ok()).unwrap_or_default()
}

/// What NetworkManager's settings say about a Wi-Fi connection; `None` for other types.
fn parse(s: &Settings) -> Option<(String, Saved)> {
    if get_str(s, "connection", "type").as_deref() != Some(WIRELESS) {
        return None;
    }
    let uuid = get_str(s, "connection", "uuid")?;
    let name = get_str(s, "connection", "id").unwrap_or_default();
    let raw = get_bytes(s, WIRELESS, "ssid").unwrap_or_default();
    let ssid = String::from_utf8(raw.clone());
    let mode = get_str(s, WIRELESS, "mode").unwrap_or_default();
    let security = if ssid.as_deref().is_ok_and(|s| !s.is_empty()) && (mode.is_empty() || mode == "infrastructure") {
        if s.contains_key(SECURITY) {
            match get_str(s, SECURITY, "key-mgmt").as_deref() {
                Some("wpa-psk") => Some(Security::Wpa),
                Some("sae") => Some(Security::Wpa3),
                Some("owe") => Some(Security::EnhancedOpen),
                // Static WEP; only the first key, the one Rootvault reads and writes.
                Some("none") if get_u32(s, SECURITY, "wep-tx-keyidx").unwrap_or(0) == 0 => Some(Security::Wep),
                _ => None,
            }
        } else {
            Some(Security::Open)
        }
    } else {
        None
    };
    let ssid = ssid.unwrap_or_else(|_| String::from_utf8_lossy(&raw).into_owned());
    let hidden = get_bool(s, WIRELESS, "hidden").unwrap_or(false);
    let perms = get_strs(s, "connection", "permissions");
    let own = perms.len() == 1;
    Some((uuid.clone(), Saved { id: uuid, name, ssid, security, hidden, needs_admin: own }))
}

/// A NetworkManager key type for a WEP key: 1 = the key itself (5 or 13 characters,
/// 10 or 26 hex digits), 2 = a passphrase it is derived from.
fn wep_key_type(key: &str) -> u32 {
    let hex = key.chars().all(|c| c.is_ascii_hexdigit());
    match key.len() {
        5 | 13 if key.is_ascii() => 1,
        10 | 26 if hex => 1,
        _ => 2,
    }
}

/// The security section for `net`; `old` keeps how the user stores secrets where that
/// still works (in a secret agent such as KWallet or GNOME Keyring).
fn security_section(net: &Network, old: Option<&HashMap<String, OwnedValue>>) -> Option<HashMap<String, OwnedValue>> {
    let mut m: HashMap<String, OwnedValue> = HashMap::new();
    // 1 = kept by the user's secret agent. 2 (ask every time) and 4 (not needed) would
    // throw the vault's password away.
    let agent = |key: &str| old.and_then(|o| o.get(key)).and_then(|v| u32::try_from(v).ok()) == Some(1);
    match net.security {
        Security::Open => return None,
        Security::EnhancedOpen => {
            m.insert("key-mgmt".into(), ov("owe"));
        }
        Security::Wep => {
            m.insert("key-mgmt".into(), ov("none"));
            m.insert("auth-alg".into(), ov("open"));
            m.insert("wep-tx-keyidx".into(), ov(0u32));
            m.insert("wep-key-type".into(), ov(wep_key_type(&net.password)));
            m.insert("wep-key0".into(), ov(net.password.as_str().to_string()));
            if agent("wep-key-flags") {
                m.insert("wep-key-flags".into(), ov(1u32));
            }
        }
        Security::Wpa | Security::Wpa3 => {
            m.insert("key-mgmt".into(), ov(if net.security == Security::Wpa3 { "sae" } else { "wpa-psk" }));
            m.insert("psk".into(), ov(net.password.as_str().to_string()));
            if agent("psk-flags") {
                m.insert("psk-flags".into(), ov(1u32));
            }
        }
    }
    Some(m)
}

/// Put `net` into a connection's settings (new or from `GetSettings`).
fn apply(s: &mut Settings, net: &Network) {
    let name = if net.name.trim().is_empty() { net.ssid.clone() } else { net.name.clone() };
    s.entry("connection".into()).or_default().insert("id".into(), ov(name));
    let w = s.entry(WIRELESS.into()).or_default();
    w.insert("ssid".into(), ov(net.ssid.as_bytes().to_vec()));
    w.insert("hidden".into(), ov(net.hidden));
    // Old builds name the security section here; current ones find it by itself.
    w.remove("security");
    let old = s.remove(SECURITY);
    if let Some(sec) = security_section(net, old.as_ref()) {
        s.insert(SECURITY.into(), sec);
    }
}

fn new_uuid() -> String {
    let mut b: [u8; 16] = crypto::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = rootvault_core::encoding::hex(&b);
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// NetworkManager over D-Bus.
pub struct NetworkManager {
    bus: Connection,
    /// Login name, for connections that only this user may use.
    user: Option<String>,
    /// NetworkManager's answer per permission: "yes", "auth" (asks for a password) or "no".
    perms: HashMap<String, String>,
    paths: HashMap<String, OwnedObjectPath>,
}

impl NetworkManager {
    /// Connect to the system bus (or [`BUS_ENV`]). Fails when NetworkManager is not running.
    pub fn connect() -> Result<NetworkManager, String> {
        let bus = match std::env::var(BUS_ENV) {
            Ok(addr) => zbus::blocking::connection::Builder::address(addr.as_str()).and_then(|b| b.build()),
            Err(_) => Connection::system(),
        }
        .map_err(|e| format!("cannot reach the system bus: {}", err(e)))?;
        Self::on(bus)
    }

    pub fn on(bus: Connection) -> Result<NetworkManager, String> {
        let user = std::env::var("USER").or_else(|_| std::env::var("LOGNAME")).ok().filter(|u| !u.is_empty());
        let perms: HashMap<String, String> = bus
            .call_method(Some(NM), NM_PATH, Some(NM), "GetPermissions", &())
            .and_then(|m| m.body().deserialize())
            .map_err(|_| "NetworkManager is not running on this computer".to_string())?;
        Ok(NetworkManager { bus, user, perms, paths: HashMap::new() })
    }

    fn allowed(&self, perm: &str) -> bool {
        self.perms.get(perm).is_some_and(|v| v == "yes")
    }

    fn call<B, R>(&self, path: &OwnedObjectPath, iface: &str, method: &str, body: &B) -> SysResult<R>
    where
        B: serde::Serialize + zbus::zvariant::DynamicType,
        R: for<'d> serde::Deserialize<'d> + zbus::zvariant::Type,
    {
        let m = self.bus.call_method(Some(NM), path.as_str(), Some(iface), method, body).map_err(err)?;
        m.body().deserialize().map_err(err)
    }

    fn path(&mut self, id: &str) -> SysResult<OwnedObjectPath> {
        if !self.paths.contains_key(id) {
            self.list()?;
        }
        self.paths.get(id).cloned().ok_or_else(|| "the network is no longer saved".into())
    }
}

impl System for NetworkManager {
    fn list(&mut self) -> SysResult<Vec<Saved>> {
        let root = OwnedObjectPath::try_from(SETTINGS_PATH).expect("valid path");
        let conns: Vec<OwnedObjectPath> = self.call(&root, SETTINGS, "ListConnections", &())?;
        self.paths.clear();
        let mut out = Vec::new();
        for path in conns {
            // A connection may disappear between the two calls.
            let Ok(s) = self.call::<_, Settings>(&path, CONNECTION, "GetSettings", &()) else { continue };
            let Some((uuid, mut saved)) = parse(&s) else { continue };
            // `parse` put "only this user" into needs_admin; turn it into the real answer.
            saved.needs_admin = !self.allowed(if saved.needs_admin { MODIFY_OWN } else { MODIFY_SYSTEM });
            self.paths.insert(uuid, path);
            out.push(saved);
        }
        Ok(out)
    }

    fn password(&mut self, saved: &Saved) -> SysResult<Zeroizing<String>> {
        let path = self.path(&saved.id)?;
        let s: Settings = self.call(&path, CONNECTION, "GetSecrets", &SECURITY)?;
        let key = if saved.security == Some(Security::Wep) { "wep-key0" } else { "psk" };
        match get_str(&s, SECURITY, key) {
            Some(p) if !p.is_empty() => Ok(Zeroizing::new(p)),
            _ => Err("the password is not saved on this computer".into()),
        }
    }

    fn add(&mut self, net: &Network) -> SysResult<String> {
        let uuid = new_uuid();
        let mut s: Settings = HashMap::new();
        let mut c: HashMap<String, OwnedValue> = HashMap::new();
        c.insert("uuid".into(), ov(uuid.clone()));
        c.insert("type".into(), ov(WIRELESS));
        // Only this user: needs no administrator password, and other users of the
        // computer do not get the network.
        if let Some(u) = &self.user {
            c.insert("permissions".into(), ov(vec![format!("user:{u}:")]));
        }
        s.insert("connection".into(), c);
        s.insert(WIRELESS.into(), HashMap::from([("mode".to_string(), ov("infrastructure"))]));
        s.insert("ipv4".into(), HashMap::from([("method".to_string(), ov("auto"))]));
        s.insert("ipv6".into(), HashMap::from([("method".to_string(), ov("auto"))]));
        apply(&mut s, net);
        let root = OwnedObjectPath::try_from(SETTINGS_PATH).expect("valid path");
        let path: OwnedObjectPath = self.call(&root, SETTINGS, "AddConnection", &s)?;
        self.paths.insert(uuid.clone(), path);
        Ok(uuid)
    }

    fn update(&mut self, id: &str, net: &Network) -> SysResult<()> {
        let path = self.path(id)?;
        let mut s: Settings = self.call(&path, CONNECTION, "GetSettings", &())?;
        apply(&mut s, net);
        self.call::<_, ()>(&path, CONNECTION, "Update", &s)
    }

    fn remove(&mut self, id: &str) -> SysResult<()> {
        let path = self.path(id)?;
        self.call::<_, ()>(&path, CONNECTION, "Delete", &())?;
        self.paths.remove(id);
        Ok(())
    }

    fn add_needs_admin(&self) -> bool {
        !self.allowed(if self.user.is_some() { MODIFY_OWN } else { MODIFY_SYSTEM })
    }
}

// ---- runs on the worker

/// The worker's Wi-Fi bookkeeping (not saved; a lock resets it).
#[derive(Debug)]
pub struct Runtime {
    /// Local id of the vault the rest is about.
    vault: String,
    /// Run at the next chance: after unlocking, a system change, a switched direction.
    due: bool,
    /// [`wifi::vault_mark`] at the last run.
    mark: Option<Hash>,
    /// What the last run left open, for the preferences.
    last: Status,
}

impl Default for Runtime {
    fn default() -> Self {
        Runtime { vault: String::new(), due: true, mark: None, last: Status::default() }
    }
}

/// What the preferences show about the open vault's Wi-Fi sync.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub import: bool,
    pub export: bool,
    /// Why the sync cannot run here (no NetworkManager), from the last try.
    pub unavailable: Option<String>,
    pub waiting_for_admin: usize,
    pub unsupported: usize,
    pub problems: Vec<String>,
    /// The last run's changes, as one sentence.
    pub last_change: Option<String>,
}

impl Status {
    /// The status line the preferences show (one or more lines).
    pub fn describe(&self) -> String {
        let st = self;
        if !st.import && !st.export {
            return "Off for this vault".into();
        }
        if let Some(e) = &st.unavailable {
            return format!("Cannot sync: {e}");
        }
        let mut lines: Vec<String> = Vec::new();
        match st.waiting_for_admin {
            0 => {}
            1 => lines.push("1 network is shared with all users of this computer: Sync now asks for an administrator password to sync it".into()),
            n => lines.push(format!("{n} networks are shared with all users of this computer: Sync now asks for an administrator password to sync them")),
        }
        match st.problems.as_slice() {
            [] => {}
            [one] => lines.push(one.clone()),
            many => {
                lines.push(format!("{} problems:", many.len()));
                lines.extend(many.iter().cloned());
            }
        }
        match st.unsupported {
            0 => {}
            1 => lines.push("1 network is not synced (enterprise / 802.1X or a hotspot)".into()),
            n => lines.push(format!("{n} networks are not synced (enterprise / 802.1X or hotspots)")),
        }
        if lines.is_empty() {
            lines.push(st.last_change.clone().unwrap_or_else(|| "Up to date".into()));
        }
        lines.join("\n")
    }
}

/// What a run tells the user.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// The changes ("Wi-Fi: 1 network added to the vault."); `None` when nothing changed.
    pub summary: Option<String>,
    /// Problems the user has not been told about yet (background), or all (Sync now).
    pub problems: Vec<String>,
}

/// Start over when another vault was opened.
fn follow_vault(core: &mut Core) {
    if let Some(s) = core.session.as_ref()
        && core.wifi.vault != s.local_id()
    {
        core.wifi = Runtime { vault: s.local_id().to_string(), ..Runtime::default() };
    }
}

fn run(core: &mut Core, allow_admin: bool) -> Option<Outcome> {
    follow_vault(core);
    let s = core.session.as_mut()?;
    if !s.wifi_sync().enabled() {
        core.wifi.last = Status::default();
        return None;
    }
    core.wifi.due = false;
    core.wifi.mark = s.state().map(wifi::vault_mark);
    let before = core.wifi.last.problems.clone();
    let result = NetworkManager::connect().map_err(|e| e.to_string()).and_then(|mut nm| wifi::sync(s, &mut nm, allow_admin).map_err(|e| e.to_string()));
    // The vault changed by the run: its new mark must not start another one.
    core.wifi.mark = s.state().map(wifi::vault_mark);
    let w = s.wifi_sync();
    let mut st = Status { import: w.import, export: w.export, ..Status::default() };
    let out = match result {
        Ok(r) => {
            let Report { waiting_for_admin, unsupported, ref problems, .. } = r;
            st.waiting_for_admin = waiting_for_admin;
            st.unsupported = unsupported;
            st.problems = problems.clone();
            st.last_change = r.summary().or_else(|| core.wifi.last.last_change.clone());
            Outcome { summary: r.summary(), problems: r.problems.clone() }
        }
        Err(e) => {
            let msg = format!("Wi-Fi sync: {e}");
            st.unavailable = Some(e);
            st.problems = vec![msg.clone()];
            Outcome { summary: None, problems: vec![msg] }
        }
    };
    core.wifi.last = st;
    let mut out = out;
    if !allow_admin {
        out.problems.retain(|p| !before.contains(p));
    }
    Some(out)
}

/// After a vault sync (or any other moment in the background): run when due or when the
/// vault's Wi-Fi items changed. Networks that need an administrator password wait.
pub fn background(core: &mut Core) -> Option<Outcome> {
    follow_vault(core);
    let s = core.session.as_ref()?;
    if !s.wifi_sync().enabled() {
        return None;
    }
    let mark = s.state().map(wifi::vault_mark);
    if !core.wifi.due && mark == core.wifi.mark {
        return None;
    }
    run(core, false)
}

/// NetworkManager reported a change: run now (background rules).
pub fn system_changed(core: &mut Core) -> Option<Outcome> {
    follow_vault(core);
    core.wifi.due = true;
    background(core)
}

/// "Sync now": everything, also networks that ask for an administrator password.
pub fn sync_now(core: &mut Core) -> Option<Outcome> {
    run(core, true)
}

/// Switch the directions for the open vault and run once (background rules).
pub fn set_directions(core: &mut Core, import: bool, export: bool) -> Result<Option<Outcome>, String> {
    follow_vault(core);
    let s = core.session.as_mut().ok_or("no vault is open")?;
    let mut w = s.wifi_sync().clone();
    w.set_directions(import, export);
    s.set_wifi_sync(w).map_err(|e| e.to_string())?;
    core.wifi.due = true;
    if !import && !export {
        core.wifi.last = Status::default();
        return Ok(None);
    }
    Ok(background(core))
}

/// The open vault's Wi-Fi sync as the preferences show it.
pub fn status(core: &Core) -> Status {
    let Some(s) = core.session.as_ref() else { return Status::default() };
    let w = s.wifi_sync();
    if core.wifi.vault != s.local_id() || !w.enabled() {
        return Status { import: w.import, export: w.export, ..Status::default() };
    }
    Status { import: w.import, export: w.export, ..core.wifi.last.clone() }
}

// ---- watching NetworkManager

/// Tell the app when NetworkManager's saved connections change (added, changed,
/// removed). The receiver ends if the bus cannot be reached.
pub fn watch() -> async_channel::Receiver<()> {
    use futures_lite::StreamExt;
    let (tx, rx) = async_channel::unbounded();
    let spawned = std::thread::Builder::new().name("wifi-watch".into()).spawn(move || {
        futures_lite::future::block_on(async move {
            let conn = match std::env::var(BUS_ENV) {
                Ok(addr) => match zbus::connection::Builder::address(addr.as_str()) {
                    Ok(b) => b.build().await,
                    Err(e) => Err(e),
                },
                Err(_) => zbus::Connection::system().await,
            };
            let Ok(conn) = conn else { return };
            let mut all: std::pin::Pin<Box<dyn futures_lite::Stream<Item = ()> + Send>> = Box::pin(futures_lite::stream::pending());
            for (iface, member) in [(SETTINGS, "NewConnection"), (SETTINGS, "ConnectionRemoved"), (CONNECTION, "Updated")] {
                let Ok(rule) = zbus::MatchRule::builder().msg_type(zbus::message::Type::Signal).interface(iface).and_then(|b| b.member(member)) else { continue };
                if let Ok(s) = zbus::MessageStream::for_match_rule(rule.build().to_owned(), &conn, None).await {
                    all = Box::pin(all.or(s.map(|_| ())));
                }
            }
            while all.next().await.is_some() {
                if tx.send(()).await.is_err() {
                    break;
                }
            }
        })
    });
    if let Err(e) = spawned {
        eprintln!("wifi watch: cannot start: {e}");
    }
    rx
}

#[cfg(test)]
mod tests;
