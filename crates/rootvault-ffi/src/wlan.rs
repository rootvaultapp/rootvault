//! The vault's Wi-Fi networks in Windows' own list (design.md §9). Compiled for Windows alone.
//!
//! Without administrator rights this goes one way only, from the vault to Windows: Windows
//! shows the password of a saved network to administrators only. The networks are saved for
//! this user, and those saved for all users are left as they are.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use rootvault_core::crypto::Hash;
use rootvault_core::wifi::{self, Network, Report, Saved, Security, SysResult, System};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_NOT_FOUND, ERROR_SERVICE_NOT_ACTIVE, HANDLE};
use windows_sys::Win32::NetworkManagement::WiFi::{WLAN_INTERFACE_INFO_LIST, WLAN_PROFILE_INFO_LIST};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::core::{GUID, w};
use zeroize::Zeroizing;

use crate::{Core, Engine, R};

// ---------------------------------------------------------------- profiles

const FOR_USER: u32 = 2; // WLAN_PROFILE_USER
const BY_POLICY: u32 = 1; // WLAN_PROFILE_GROUP_POLICY

/// The text between the first `<name …>` and the next `</name>`. Enough for the profiles
/// Windows writes; whatever does not fit counts as a kind Rootvault does not know.
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let whole = block(xml, name)?;
    let from = whole.find('>')? + 1;
    whole.get(from..whole.len() - name.len() - 3)
}

/// The same with its tags.
fn block<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}");
    let from = xml.match_indices(&open).map(|(i, _)| i).find(|i| xml[i + open.len()..].starts_with(['>', ' ', '\r', '\n', '\t']))?;
    let end = format!("</{name}>");
    let to = xml[from..].find(&end)? + from + end.len();
    Some(&xml[from..to])
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

/// What a profile says about its network, except the name of the profile and who may use it.
fn parse(xml: &str) -> (String, Option<Security>, bool) {
    let raw = element(xml, "SSID").and_then(|s| element(s, "hex")).and_then(unhex).unwrap_or_default();
    let ssid = String::from_utf8(raw.clone());
    let is = |name: &str, value: &str| element(xml, name).is_some_and(|v| v.trim().eq_ignore_ascii_case(value));
    let known = ssid.as_deref().is_ok_and(|s| !s.is_empty()) && !is("connectionType", "IBSS") && !is("useOneX", "true");
    let security = match element(xml, "authentication").unwrap_or("").trim() {
        _ if !known => None,
        "open" if is("encryption", "none") => Some(Security::Open),
        "open" | "shared" if is("encryption", "WEP") => Some(Security::Wep),
        "WPAPSK" | "WPA2PSK" => Some(Security::Wpa),
        "WPA3SAE" => Some(Security::Wpa3),
        "OWE" => Some(Security::EnhancedOpen),
        _ => None,
    };
    (ssid.unwrap_or_else(|_| String::from_utf8_lossy(&raw).into_owned()), security, is("nonBroadcast", "true"))
}

fn escape(s: &str) -> Zeroizing<String> {
    // Whole at once: a string that grows leaves copies of the password behind.
    let mut out = Zeroizing::new(String::with_capacity(s.len() * 6));
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// The profile for `net`. `old` is the one Windows has now: whether to connect by itself and
/// whether to use random hardware addresses is the user's choice there, and stays.
fn profile(name: &str, net: &Network, old: Option<&str>) -> SysResult<Zeroizing<String>> {
    if net.ssid.len() > 32 {
        return Err("its network name (SSID) is longer than 32 bytes".into());
    }
    if name.chars().chain(net.ssid.chars()).any(char::is_control) {
        return Err("its network name (SSID) holds a control character".into());
    }
    let key = net.password.as_str();
    let plain = key.bytes().all(|b| (32..127).contains(&b));
    let hex = key.bytes().all(|b| b.is_ascii_hexdigit());
    let (auth, cipher, kind) = match net.security {
        Security::Open => ("open", "none", ""),
        Security::EnhancedOpen => ("OWE", "AES", ""),
        Security::Wep if plain && (matches!(key.len(), 5 | 13) || (hex && matches!(key.len(), 10 | 26))) => ("open", "WEP", "networkKey"),
        Security::Wep => return Err("a WEP key has 5 or 13 characters, or 10 or 26 hexadecimal digits".into()),
        Security::Wpa if hex && key.len() == 64 => ("WPA2PSK", "AES", "networkKey"),
        Security::Wpa | Security::Wpa3 if !plain || !(8..=63).contains(&key.len()) => {
            return Err("Windows takes only passwords of 8 to 63 letters, digits and signs without umlauts or accents".into());
        }
        Security::Wpa => ("WPA2PSK", "AES", "passPhrase"),
        Security::Wpa3 => ("WPA3SAE", "AES", "passPhrase"),
    };
    let ssid: String = net.ssid.bytes().map(|b| format!("{b:02X}")).collect();
    let mode = old.and_then(|x| element(x, "connectionMode")).filter(|m| *m == "manual").unwrap_or("auto");
    let switch = old.and_then(|x| block(x, "autoSwitch")).unwrap_or("");
    let random = old.and_then(|x| block(x, "MacRandomization")).unwrap_or("");
    let (name, key) = (escape(name), escape(key));
    let mut xml = Zeroizing::new(String::with_capacity(1200 + name.len() + key.len() + switch.len() + random.len()));
    let parts = [
        "<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>",
        &name,
        "</name><SSIDConfig><SSID><hex>",
        &ssid,
        "</hex></SSID><nonBroadcast>",
        if net.hidden { "true" } else { "false" },
        "</nonBroadcast></SSIDConfig><connectionType>ESS</connectionType><connectionMode>",
        mode,
        "</connectionMode>",
        switch,
        "<MSM><security><authEncryption><authentication>",
        auth,
        "</authentication><encryption>",
        cipher,
        "</encryption><useOneX>false</useOneX></authEncryption>",
    ];
    parts.iter().for_each(|p| xml.push_str(p));
    if !kind.is_empty() {
        ["<sharedKey><keyType>", kind, "</keyType><protected>false</protected><keyMaterial>", &key, "</keyMaterial></sharedKey>"].iter().for_each(|p| xml.push_str(p));
    }
    ["</security></MSM>", random, "</WLANProfile>"].iter().for_each(|p| xml.push_str(p));
    Ok(xml)
}

// ---------------------------------------------------------------- Windows

macro_rules! api {
    ($($name:ident = $symbol:literal: fn($($arg:ty),*) -> $ret:ty;)*) => {
        /// `wlanapi.dll`, looked up when it is needed: Windows Server lacks it without an extra
        /// feature, and the app has to start there too.
        struct Api { $($name: unsafe extern "system" fn($($arg),*) -> $ret,)* }

        impl Api {
            fn load() -> SysResult<Api> {
                let missing = || "this Windows has no support for Wi-Fi".to_string();
                // SAFETY: the signatures are those of wlanapi.h, and the library is never unloaded.
                unsafe {
                    let dll = LoadLibraryExW(w!("wlanapi.dll"), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
                    if dll.is_null() {
                        return Err(missing());
                    }
                    let find = |name: &CStr| GetProcAddress(dll, name.as_ptr().cast()).ok_or_else(missing);
                    Ok(Api { $($name: std::mem::transmute::<unsafe extern "system" fn() -> isize, unsafe extern "system" fn($($arg),*) -> $ret>(find($symbol)?),)* })
                }
            }
        }
    };
}

type Ptr = *const core::ffi::c_void;

api! {
    open = c"WlanOpenHandle": fn(u32, Ptr, *mut u32, *mut HANDLE) -> u32;
    close = c"WlanCloseHandle": fn(HANDLE, Ptr) -> u32;
    interfaces = c"WlanEnumInterfaces": fn(HANDLE, Ptr, *mut *mut WLAN_INTERFACE_INFO_LIST) -> u32;
    profiles = c"WlanGetProfileList": fn(HANDLE, *const GUID, Ptr, *mut *mut WLAN_PROFILE_INFO_LIST) -> u32;
    get = c"WlanGetProfile": fn(HANDLE, *const GUID, *const u16, Ptr, *mut *mut u16, *mut u32, *mut u32) -> u32;
    set = c"WlanSetProfile": fn(HANDLE, *const GUID, u32, *const u16, *const u16, i32, Ptr, *mut u32) -> u32;
    delete = c"WlanDeleteProfile": fn(HANDLE, *const GUID, *const u16, Ptr) -> u32;
    reason = c"WlanReasonCodeToString": fn(u32, u32, *mut u16, Ptr) -> u32;
    free = c"WlanFreeMemory": fn(Ptr) -> ();
}

/// Windows' WLAN service.
struct Wlan {
    api: Api,
    handle: HANDLE,
    /// The adapters in the computer now, by the text their ids start with.
    adapters: BTreeMap<String, GUID>,
}

fn wide(s: &str) -> Zeroizing<Vec<u16>> {
    let mut v = Zeroizing::new(Vec::with_capacity(s.len() + 1));
    v.extend(s.encode_utf16());
    v.push(0);
    v
}

/// # Safety
/// `text` has to end with a 0.
unsafe fn narrow(text: *const u16) -> String {
    unsafe {
        let len = (0..).take_while(|i| *text.add(*i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
}

fn guid_text(g: &GUID) -> String {
    let rest: String = g.data4.iter().map(|b| format!("{b:02x}")).collect();
    format!("{:08x}{:04x}{:04x}{rest}", g.data1, g.data2, g.data3)
}

fn failed(code: u32) -> SysResult<()> {
    match code {
        0 => Ok(()),
        ERROR_ACCESS_DENIED => Err("this computer's administrator did not allow it".into()),
        ERROR_ALREADY_EXISTS => Err("Windows has another network with this name".into()),
        ERROR_NOT_FOUND => Err("the network is no longer saved".into()),
        ERROR_SERVICE_NOT_ACTIVE => Err("Windows' service for Wi-Fi is not running".into()),
        n => Err(format!("{} (Windows error {n})", std::io::Error::from_raw_os_error(n as i32).to_string().split(" (os error").next().unwrap_or_default().trim_end_matches(['.', ' ']))),
    }
}

impl Wlan {
    fn connect() -> SysResult<Wlan> {
        let mut w = Wlan { api: Api::load()?, handle: null_mut(), adapters: BTreeMap::new() };
        let mut version = 0;
        // SAFETY: valid pointers; the list is read before it is freed.
        unsafe {
            failed((w.api.open)(2, null(), &mut version, &mut w.handle))?;
            let mut list = null_mut();
            failed((w.api.interfaces)(w.handle, null(), &mut list))?;
            let all = std::slice::from_raw_parts((&raw const (*list).InterfaceInfo).cast::<windows_sys::Win32::NetworkManagement::WiFi::WLAN_INTERFACE_INFO>(), (*list).dwNumberOfItems as usize);
            w.adapters = all.iter().map(|i| (guid_text(&i.InterfaceGuid), i.InterfaceGuid)).collect();
            (w.api.free)(list.cast());
        }
        // An empty list would look as if the user had removed every network.
        if w.adapters.is_empty() { Err("this computer has no Wi-Fi adapter".into()) } else { Ok(w) }
    }

    fn read(&self, adapter: &GUID, name: &str) -> SysResult<String> {
        let (mut xml, mut flags, mut access) = (null_mut(), 0, 0);
        // SAFETY: valid pointers; the text is copied before it is freed. The flags are 0, so
        // the key in it is encrypted.
        unsafe {
            failed((self.api.get)(self.handle, adapter, wide(name).as_ptr(), null(), &mut xml, &mut flags, &mut access))?;
            let text = narrow(xml);
            (self.api.free)(xml.cast());
            Ok(text)
        }
    }

    fn write(&self, adapter: &GUID, xml: &str, overwrite: bool) -> SysResult<()> {
        let mut why = 0;
        // SAFETY: valid pointers.
        let code = unsafe { (self.api.set)(self.handle, adapter, FOR_USER, wide(xml).as_ptr(), null(), overwrite.into(), null(), &mut why) };
        if code != 0 && why != 0 {
            let mut text = [0u16; 512];
            // SAFETY: the size of the buffer goes with it.
            if unsafe { (self.api.reason)(why, text.len() as u32, text.as_mut_ptr(), null()) } == 0 {
                text[511] = 0;
                // SAFETY: ends with a 0.
                return Err(format!("Windows does not accept it: {}", unsafe { narrow(text.as_ptr()) }.trim_end_matches(['.', ' ', '\r', '\n'])));
            }
        }
        failed(code)
    }

    /// The adapter and the name of the profile in an id of [`System::list`].
    fn find<'a>(&self, id: &'a str) -> SysResult<(GUID, &'a str)> {
        let (adapter, name) = id.split_once('/').unwrap_or((id, ""));
        self.adapters.get(adapter).map(|g| (*g, name)).ok_or_else(|| "its Wi-Fi adapter is not connected".into())
    }
}

impl Drop for Wlan {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: opened in `connect`.
            unsafe { (self.api.close)(self.handle, null()) };
        }
    }
}

impl System for Wlan {
    fn list(&mut self) -> SysResult<Vec<Saved>> {
        let mut out = Vec::new();
        for (id, adapter) in &self.adapters {
            let mut list = null_mut();
            // SAFETY: valid pointers; the list is read before it is freed.
            let found: Vec<(String, u32)> = unsafe {
                failed((self.api.profiles)(self.handle, adapter, null(), &mut list))?;
                let all = std::slice::from_raw_parts((&raw const (*list).ProfileInfo).cast::<windows_sys::Win32::NetworkManagement::WiFi::WLAN_PROFILE_INFO>(), (*list).dwNumberOfItems as usize);
                let found = all.iter().map(|p| (narrow(p.strProfileName.as_ptr()), p.dwFlags)).collect();
                (self.api.free)(list.cast());
                found
            };
            for (name, flags) in found {
                let own = flags & FOR_USER != 0 && flags & BY_POLICY == 0;
                let xml = match self.read(adapter, &name) {
                    Ok(xml) => xml,
                    // Leaving it out would look as if the user had removed it.
                    Err(e) if own => return Err(e),
                    Err(_) => continue,
                };
                let (ssid, security, hidden) = parse(&xml);
                out.push(Saved { id: format!("{id}/{name}"), name, ssid, security, hidden, needs_admin: !own });
            }
        }
        Ok(out)
    }

    fn password(&mut self, _: &Saved) -> SysResult<Zeroizing<String>> {
        Err("Windows shows it to administrators only".into())
    }

    fn add(&mut self, net: &Network) -> SysResult<String> {
        let (id, adapter) = self.adapters.first_key_value().ok_or("this computer has no Wi-Fi adapter")?;
        // Named like the network, as Windows does it.
        self.write(adapter, &profile(&net.ssid, net, None)?, false)?;
        Ok(format!("{id}/{}", net.ssid))
    }

    fn update(&mut self, id: &str, net: &Network) -> SysResult<()> {
        let (adapter, name) = self.find(id)?;
        let old = self.read(&adapter, name)?;
        self.write(&adapter, &profile(name, net, Some(&old))?, true)
    }

    fn remove(&mut self, id: &str) -> SysResult<()> {
        let (adapter, name) = self.find(id)?;
        // SAFETY: valid pointers.
        failed(unsafe { (self.api.delete)(self.handle, &adapter, wide(name).as_ptr(), null()) })
    }

    fn reads_passwords(&self) -> bool {
        false
    }

    fn away(&self, id: &str) -> bool {
        self.find(id).is_err()
    }
}

// ---------------------------------------------------------------- a stand-in for tests

/// Tests let the app use a list in this file instead of Windows' own.
const LIST_ENV: &str = "ROOTVAULT_WIFI_LIST";

/// One network per line: own or shared, its name, and the profile Windows would get, with a
/// hash in place of the password.
struct List(PathBuf);

impl List {
    fn load(&self) -> SysResult<BTreeMap<String, (bool, String)>> {
        let text = std::fs::read_to_string(&self.0).map_err(|_| "this computer has no Wi-Fi adapter")?;
        let line = |l: &str| {
            let mut parts = l.splitn(3, '\t');
            Some((parts.next()? == "own", parts.next()?.to_string(), parts.next()?.to_string()))
        };
        Ok(text.lines().filter_map(line).map(|(own, name, xml)| (name, (own, xml))).collect())
    }

    fn save(&self, all: &BTreeMap<String, (bool, String)>) -> SysResult<()> {
        let text: String = all.iter().map(|(name, (own, xml))| format!("{}\t{name}\t{xml}\n", if *own { "own" } else { "shared" })).collect();
        std::fs::write(&self.0, text).map_err(|e| e.to_string())
    }

    fn put(&self, name: &str, net: &Network, old: Option<&str>) -> SysResult<()> {
        let xml = profile(name, net, old)?;
        let shown = match element(&xml, "keyMaterial") {
            Some(key) => xml.replace(&*Zeroizing::new(format!(">{key}</keyM")), &format!(">{}</keyM", &Hash::of(net.password.as_bytes()).to_hex()[..16])),
            None => xml.to_string(),
        };
        let mut all = self.load()?;
        all.insert(name.into(), (true, shown));
        self.save(&all)
    }
}

impl System for List {
    fn list(&mut self) -> SysResult<Vec<Saved>> {
        let saved = |(name, (own, xml)): (String, (bool, String))| {
            let (ssid, security, hidden) = parse(&xml);
            Saved { id: name.clone(), name, ssid, security, hidden, needs_admin: !own }
        };
        Ok(self.load()?.into_iter().map(saved).collect())
    }

    fn password(&mut self, _: &Saved) -> SysResult<Zeroizing<String>> {
        Err("Windows shows it to administrators only".into())
    }

    fn add(&mut self, net: &Network) -> SysResult<String> {
        if self.load()?.contains_key(&net.ssid) {
            failed(ERROR_ALREADY_EXISTS)?;
        }
        self.put(&net.ssid, net, None)?;
        Ok(net.ssid.clone())
    }

    fn update(&mut self, id: &str, net: &Network) -> SysResult<()> {
        let old = self.load()?.remove(id).ok_or("the network is no longer saved")?;
        self.put(id, net, Some(&old.1))
    }

    fn remove(&mut self, id: &str) -> SysResult<()> {
        let mut all = self.load()?;
        all.remove(id).ok_or("the network is no longer saved")?;
        self.save(&all)
    }

    fn reads_passwords(&self) -> bool {
        false
    }
}

fn system() -> SysResult<Box<dyn System>> {
    Ok(match std::env::var_os(LIST_ENV) {
        Some(file) => Box::new(List(file.into())),
        None => Box::new(Wlan::connect()?),
    })
}

// ---------------------------------------------------------------- when it runs

/// What the last run found, for the open vault. A lock forgets it.
#[derive(Default)]
pub(crate) struct Runtime {
    vault: String,
    /// The vault's Wi-Fi items at the last run ([`wifi::vault_mark`]).
    mark: Option<Hash>,
    text: String,
    problems: Vec<String>,
}

/// What the page of the vault shows.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct WifiSyncView {
    pub on: bool,
    /// One or more lines.
    pub text: String,
    /// The networks of this vault that Rootvault saved in Windows.
    pub saved: Vec<String>,
}

/// What a run has to tell the user.
#[derive(uniffi::Record, Clone, Debug, Default, PartialEq, Eq)]
pub struct WifiSyncResult {
    /// What changed, as a sentence.
    pub changes: Option<String>,
    /// All problems after "Sync now", else only those that are new.
    pub problems: Vec<String>,
}

fn describe(r: &Report, before: &str) -> String {
    let mut lines = r.problems.clone();
    match r.waiting_for_admin {
        0 => {}
        1 => lines.push("1 network of the vault is already saved for all users of this computer. Rootvault leaves it as it is.".into()),
        n => lines.push(format!("{n} networks of the vault are already saved for all users of this computer. Rootvault leaves them as they are.")),
    }
    match r.summary() {
        Some(changes) => lines.insert(0, changes),
        None if lines.is_empty() => lines.push(if before.is_empty() || before.contains('\n') { "Up to date.".into() } else { before.into() }),
        None => {}
    }
    lines.join("\n")
}

impl Core {
    fn wifi_run(&mut self, asked: bool) -> R<WifiSyncResult> {
        let s = self.session.as_mut().ok_or_else(|| crate::invalid("no vault is open"))?;
        if self.wlan.vault != s.local_id() {
            self.wlan = Runtime { vault: s.local_id().into(), ..Runtime::default() };
        }
        let mark = s.state().map(wifi::vault_mark);
        // Without a state the vault is still on its way.
        if !s.wifi_sync().export || mark.is_none() || (!asked && mark == self.wlan.mark) {
            return Ok(WifiSyncResult::default());
        }
        self.wlan.mark = mark;
        let done = system().and_then(|mut sys| wifi::sync(s, &mut *sys, false).map_err(|e| match e {
            // Without "store not reachable", which is about the vault.
            rootvault_core::Error::Unreachable(why) => why,
            e => e.to_string(),
        }));
        let (text, changes, problems) = match done {
            Ok(r) => (describe(&r, &self.wlan.text), r.summary(), r.problems),
            Err(e) => {
                let text = format!("The networks cannot be saved in Windows: {e}.");
                (text.clone(), None, vec![text])
            }
        };
        let new = problems.iter().filter(|p| asked || !self.wlan.problems.contains(p)).cloned().collect();
        (self.wlan.text, self.wlan.problems) = (text, problems);
        Ok(WifiSyncResult { changes, problems: new })
    }
}

#[uniffi::export]
impl Engine {
    pub fn wifi_sync(&self) -> R<WifiSyncView> {
        self.call(|c| {
            let vault = c.session()?.local_id().to_string();
            let last = if vault == c.wlan.vault { c.wlan.text.clone() } else { String::new() };
            let w = c.session()?.wifi_sync();
            let mut saved: Vec<String> = w.links.values().map(|l| l.id.split_once('/').map_or(l.id.as_str(), |(_, name)| name).to_string()).collect();
            saved.sort();
            Ok(WifiSyncView { on: w.export, text: if w.export { last } else { "Off for this vault.".into() }, saved })
        })?
    }

    /// Switch it for the open vault on this computer, and run it once when it is on now.
    /// Switched off, the networks stay in Windows.
    pub fn set_wifi_sync(&self, on: bool) -> R<WifiSyncResult> {
        self.call(move |c| {
            let s = c.session()?;
            let mut w = s.wifi_sync().clone();
            w.set_directions(false, on);
            s.set_wifi_sync(w)?;
            c.wlan = Default::default();
            c.wifi_run(true)
        })?
    }

    /// Save the vault's networks in Windows. Without `asked` only when it did not run since the
    /// vault was opened, or when its networks have changed since.
    pub fn run_wifi_sync(&self, asked: bool) -> R<WifiSyncResult> {
        self.call(move |c| c.wifi_run(asked))?
    }
}

#[cfg(test)]
mod tests;
