//! A stand-in for NetworkManager's settings service on D-Bus: just the calls Rootvault
//! uses, with secrets kept apart from `GetSettings` and the permission answers that the
//! test sets. Used by `tests/wifi_nm.rs` and `examples/mock_nm.rs` (GUI tests).
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use zbus::object_server::{ObjectServer, SignalEmitter};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};
use zbus::{fdo, interface};

pub type Settings = HashMap<String, HashMap<String, OwnedValue>>;

pub const NM_PATH: &str = "/org/freedesktop/NetworkManager";
pub const SETTINGS_PATH: &str = "/org/freedesktop/NetworkManager/Settings";
const SECRETS: &[&str] = &["psk", "wep-key0", "wep-key1", "wep-key2", "wep-key3"];

pub fn clone(s: &Settings) -> Settings {
    s.iter().map(|(k, m)| (k.clone(), m.iter().map(|(k, v)| (k.clone(), v.try_clone().unwrap())).collect())).collect()
}

#[derive(Default)]
pub struct State {
    pub conns: BTreeMap<u32, Settings>,
    pub next: u32,
    /// "yes", "auth" or "no" per permission; missing = "no".
    pub perms: HashMap<String, String>,
    /// Calls that changed something or read a secret, in order.
    pub log: Vec<String>,
}

impl State {
    fn may(&self, s: &Settings) -> fdo::Result<()> {
        let own = s.get("connection").and_then(|c| c.get("permissions")).and_then(|v| v.try_clone().ok()).and_then(|v| Vec::<String>::try_from(v).ok()).is_some_and(|p| p.len() == 1);
        let perm = if own { "org.freedesktop.NetworkManager.settings.modify.own" } else { "org.freedesktop.NetworkManager.settings.modify.system" };
        match self.perms.get(perm).map(String::as_str) {
            Some("yes") => Ok(()),
            _ => Err(fdo::Error::AccessDenied(format!("Insufficient privileges ({perm})"))),
        }
    }
}

pub type Shared = Arc<Mutex<State>>;

pub fn shared(perms: &[(&str, &str)]) -> Shared {
    let mut st = State::default();
    for (k, v) in perms {
        st.perms.insert(format!("org.freedesktop.NetworkManager.settings.modify.{k}"), v.to_string());
    }
    Arc::new(Mutex::new(st))
}

fn path(n: u32) -> OwnedObjectPath {
    OwnedObjectPath::try_from(format!("{SETTINGS_PATH}/{n}")).unwrap()
}

struct Nm(Shared);

#[interface(name = "org.freedesktop.NetworkManager")]
impl Nm {
    fn get_permissions(&self) -> HashMap<String, String> {
        self.0.lock().unwrap().perms.clone()
    }
}

struct SettingsObj(Shared);

#[interface(name = "org.freedesktop.NetworkManager.Settings")]
impl SettingsObj {
    fn list_connections(&self) -> Vec<OwnedObjectPath> {
        self.0.lock().unwrap().conns.keys().map(|n| path(*n)).collect()
    }

    async fn add_connection(&self, settings: Settings, #[zbus(object_server)] server: &ObjectServer, #[zbus(signal_emitter)] emitter: SignalEmitter<'_>) -> fdo::Result<OwnedObjectPath> {
        let n = {
            let mut st = self.0.lock().unwrap();
            st.may(&settings)?;
            st.next += 1;
            let n = st.next;
            st.conns.insert(n, settings);
            st.log.push(format!("add {n}"));
            n
        };
        server.at(path(n), Conn(self.0.clone(), n)).await?;
        let _ = SettingsObj::new_connection(&emitter, path(n)).await;
        Ok(path(n))
    }

    #[zbus(signal)]
    async fn new_connection(emitter: &SignalEmitter<'_>, connection: OwnedObjectPath) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn connection_removed(emitter: &SignalEmitter<'_>, connection: OwnedObjectPath) -> zbus::Result<()>;
}

struct Conn(Shared, u32);

#[interface(name = "org.freedesktop.NetworkManager.Settings.Connection")]
impl Conn {
    fn get_settings(&self) -> fdo::Result<Settings> {
        let st = self.0.lock().unwrap();
        let mut s = clone(st.conns.get(&self.1).ok_or_else(|| fdo::Error::UnknownObject("gone".into()))?);
        for m in s.values_mut() {
            for k in SECRETS {
                m.remove(*k);
            }
        }
        Ok(s)
    }

    fn get_secrets(&self, setting_name: &str) -> fdo::Result<Settings> {
        let mut st = self.0.lock().unwrap();
        let s = clone(st.conns.get(&self.1).ok_or_else(|| fdo::Error::UnknownObject("gone".into()))?);
        st.may(&s)?;
        st.log.push(format!("secrets {}", self.1));
        let mut out: Settings = HashMap::new();
        if let Some(m) = s.get(setting_name) {
            let secrets: HashMap<String, OwnedValue> = m.iter().filter(|(k, _)| SECRETS.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.try_clone().unwrap())).collect();
            out.insert(setting_name.to_string(), secrets);
        }
        Ok(out)
    }

    async fn update(&self, properties: Settings, #[zbus(signal_emitter)] emitter: SignalEmitter<'_>) -> fdo::Result<()> {
        {
            let mut st = self.0.lock().unwrap();
            let old = clone(st.conns.get(&self.1).ok_or_else(|| fdo::Error::UnknownObject("gone".into()))?);
            st.may(&old)?;
            st.conns.insert(self.1, properties);
            st.log.push(format!("update {}", self.1));
        }
        let _ = Conn::updated(&emitter).await;
        Ok(())
    }

    async fn delete(&self, #[zbus(object_server)] server: &ObjectServer, #[zbus(connection)] conn: &zbus::Connection) -> fdo::Result<()> {
        {
            let mut st = self.0.lock().unwrap();
            let old = clone(st.conns.get(&self.1).ok_or_else(|| fdo::Error::UnknownObject("gone".into()))?);
            st.may(&old)?;
            st.conns.remove(&self.1);
            st.log.push(format!("delete {}", self.1));
        }
        let _ = server.remove::<Conn, _>(path(self.1)).await;
        if let Ok(e) = SignalEmitter::new(conn, SETTINGS_PATH) {
            let _ = SettingsObj::connection_removed(&e, path(self.1)).await;
        }
        Ok(())
    }

    #[zbus(signal)]
    async fn updated(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}

/// Serve the stand-in on `builder` (a peer connection or a bus), with the connections
/// already in `state`.
pub fn serve(builder: zbus::blocking::connection::Builder<'static>, state: Shared) -> zbus::Result<zbus::blocking::Connection> {
    let ids: Vec<u32> = state.lock().unwrap().conns.keys().copied().collect();
    let mut b = builder.serve_at(NM_PATH, Nm(state.clone()))?.serve_at(SETTINGS_PATH, SettingsObj(state.clone()))?;
    for n in ids {
        b = b.serve_at(path(n), Conn(state.clone(), n))?;
    }
    b.build()
}

/// A client connection to a stand-in that runs on a peer-to-peer socket.
pub fn peer(state: Shared) -> zbus::blocking::Connection {
    let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
    let guid = zbus::Guid::generate();
    let server = std::thread::spawn(move || serve(zbus::blocking::connection::Builder::async_io_unix_stream(a).server(guid).unwrap().p2p(), state).unwrap());
    let client = zbus::blocking::connection::Builder::async_io_unix_stream(b).p2p().build().unwrap();
    // The server side lives as long as the process (tests are short).
    std::mem::forget(server.join().unwrap());
    client
}

/// A Wi-Fi connection's settings as NetworkManager keeps them.
pub fn wifi(uuid: &str, name: &str, ssid: &str, key_mgmt: Option<&str>, psk: &str, user: Option<&str>) -> Settings {
    let ov = |v: zbus::zvariant::Value<'static>| OwnedValue::try_from(v).unwrap();
    let mut s: Settings = HashMap::new();
    let mut c = HashMap::from([
        ("id".to_string(), ov(name.to_string().into())),
        ("uuid".to_string(), ov(uuid.to_string().into())),
        ("type".to_string(), ov("802-11-wireless".into())),
    ]);
    if let Some(u) = user {
        c.insert("permissions".into(), ov(vec![format!("user:{u}:")].into()));
    }
    s.insert("connection".into(), c);
    s.insert("802-11-wireless".into(), HashMap::from([("ssid".to_string(), ov(ssid.as_bytes().to_vec().into())), ("mode".to_string(), ov("infrastructure".into()))]));
    if let Some(k) = key_mgmt {
        let mut m = HashMap::from([("key-mgmt".to_string(), ov(k.to_string().into()))]);
        if !psk.is_empty() {
            m.insert("psk".into(), ov(psk.to_string().into()));
        }
        s.insert("802-11-wireless-security".into(), m);
    }
    s.insert("ipv4".into(), HashMap::from([("method".to_string(), ov("auto".into())), ("dns".to_string(), ov(vec![16843009u32].into()))]));
    s
}
