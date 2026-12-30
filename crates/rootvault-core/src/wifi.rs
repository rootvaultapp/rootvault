//! Wi-Fi networks: the built-in item type and the sync between a vault and the network
//! list of the device (design.md §9 "Wi-Fi networks").
//!
//! The platform side (NetworkManager in the desktop apps, the WLAN service in the Windows app)
//! implements [`System`]: list the
//! saved networks, read one password, add, change and remove a network. Everything else
//! (which side wins, what was removed where) is decided here, so every app behaves the
//! same. What the device synced last is kept per vault in the encrypted local state
//! ([`WifiSync`]), never in the vault: each device decides for itself.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::Hash;
use crate::hlc::{Clock, Hlc};
use crate::model::{Item, VaultState};
use crate::{Result, Session};

pub mod phone;

/// Template id of Wi-Fi network items.
pub const TEMPLATE: &str = "wifi";

/// How a network is protected. Enterprise networks (802.1X) are not synced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Security {
    Open,
    /// Opportunistic Wireless Encryption: open, but encrypted, no password.
    EnhancedOpen,
    Wep,
    /// WPA or WPA2 with a pre-shared key; also joins WPA2/WPA3 transition networks.
    Wpa,
    /// WPA3 Personal (SAE).
    Wpa3,
}

impl Security {
    /// The value written into the item's "Security" field.
    pub fn label(self) -> &'static str {
        match self {
            Security::Open => "Open",
            Security::EnhancedOpen => "Enhanced Open",
            Security::Wep => "WEP",
            Security::Wpa => "WPA/WPA2 Personal",
            Security::Wpa3 => "WPA3 Personal",
        }
    }

    /// Read what a person may type into the "Security" field. `None` for values that
    /// name something the sync does not handle (enterprise) or nothing known.
    pub fn parse(s: &str) -> Option<Security> {
        let t: String = s.trim().to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect();
        if t.contains("enterprise") || t.contains("eap") || t.contains("8021x") {
            return None;
        }
        Some(match t.as_str() {
            "open" | "none" | "nopass" | "nopassword" | "unsecured" => Security::Open,
            "enhancedopen" | "owe" => Security::EnhancedOpen,
            "wep" => Security::Wep,
            _ if t.contains("wpa3") || t == "sae" => Security::Wpa3,
            _ if t.starts_with("wpa") || t == "psk" || t == "wpapsk" => Security::Wpa,
            _ => return None,
        })
    }

    pub fn has_password(self) -> bool {
        matches!(self, Security::Wep | Security::Wpa | Security::Wpa3)
    }
}

/// One network as both sides see it.
#[derive(Clone, PartialEq, Eq)]
pub struct Network {
    /// The item title / the name of the system's connection profile.
    pub name: String,
    pub ssid: String,
    pub security: Security,
    /// Empty for networks without a password.
    pub password: Zeroizing<String>,
    pub hidden: bool,
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Network").field("name", &self.name).field("ssid", &self.ssid).field("security", &self.security).field("hidden", &self.hidden).finish_non_exhaustive()
    }
}

impl Network {
    /// What the sync remembers about the network's last synced form (inside the encrypted
    /// local state).
    fn digest(&self) -> Hash {
        let mut b: Vec<u8> = b"rootvault-wifi-v1".to_vec();
        for part in [self.name.as_bytes(), self.ssid.as_bytes(), self.security.label().as_bytes(), self.password.as_bytes(), &[u8::from(self.hidden)]] {
            b.extend((part.len() as u64).to_le_bytes());
            b.extend(part);
        }
        let h = Hash::of(&b);
        zeroize::Zeroize::zeroize(&mut b);
        h
    }

    /// The network an item describes. `Err` says why it cannot be synced.
    pub fn from_item(item: &Item) -> std::result::Result<Network, String> {
        let get = |k: &str| item.field(k).map(|f| f.value.as_str()).unwrap_or("");
        let ssid = get("ssid");
        if ssid.is_empty() {
            return Err("it has no network name (SSID)".into());
        }
        let password = get("password");
        let security = match get("security") {
            s if s.trim().is_empty() => {
                if password.is_empty() {
                    Security::Open
                } else {
                    Security::Wpa
                }
            }
            s => Security::parse(s).ok_or_else(|| format!("its security {:?} is not one Rootvault can set up (Open, Enhanced Open, WEP, WPA/WPA2 Personal, WPA3 Personal)", s.trim()))?,
        };
        Ok(Network {
            name: item.title.val.clone(),
            ssid: ssid.to_string(),
            security,
            password: Zeroizing::new(if security.has_password() { password.to_string() } else { String::new() }),
            hidden: is_yes(get("hidden")),
        })
    }

    /// The network in the text of a Wi-Fi QR code, as phones and routers show it:
    /// `WIFI:T:WPA;S:name;P:password;H:true;;`, in any order. `\` quotes the next
    /// character. The code has no title, so the name is the SSID.
    pub fn from_qr(text: &str) -> std::result::Result<Network, String> {
        let text = text.trim();
        let body = match text.get(..5) {
            Some(p) if p.eq_ignore_ascii_case("WIFI:") => &text[5..],
            _ => return Err("this QR code is not a Wi-Fi network".into()),
        };
        let (mut ssid, mut kind) = (String::new(), String::new());
        let mut password = Zeroizing::new(String::new());
        let mut hidden = false;
        let mut chars = body.chars();
        loop {
            let mut key = String::new();
            let mut value = Zeroizing::new(String::new());
            let mut in_value = false;
            let mut ended = false;
            while let Some(c) = chars.next() {
                match c {
                    ';' => {
                        ended = true;
                        break;
                    }
                    ':' if !in_value => in_value = true,
                    '\\' if in_value => value.extend(chars.next()),
                    c if in_value => value.push(c),
                    c => key.push(c),
                }
            }
            match key.trim().to_ascii_uppercase().as_str() {
                "S" => ssid = value.to_string(),
                "P" => password = value,
                "T" => kind = value.to_string(),
                "H" => hidden = is_yes(&value),
                // R, K, E, …: transition mode, keys and enterprise details.
                _ => {}
            }
            if !ended {
                break;
            }
        }
        if ssid.is_empty() {
            return Err("this Wi-Fi QR code has no network name".into());
        }
        let security = match kind.trim().to_lowercase().as_str() {
            "" | "nopass" if password.is_empty() => Security::Open,
            "" => Security::Wpa,
            k => Security::parse(k).ok_or_else(|| format!("this Wi-Fi QR code is for a kind of network Rootvault does not handle ({})", kind.trim()))?,
        };
        if !security.has_password() {
            password = Zeroizing::new(String::new());
        }
        Ok(Network { name: ssid.clone(), ssid, security, password, hidden })
    }
}

fn is_yes(v: &str) -> bool {
    matches!(v.trim().to_lowercase().as_str(), "yes" | "true" | "1")
}

/// The newest change to anything the sync carries (title, SSID, password, security,
/// hidden).
fn item_rev(item: &Item) -> Hlc {
    ["ssid", "password", "security", "hidden"].iter().filter_map(|k| item.fields.get(*k).map(|r| r.hlc)).fold(item.title.hlc, Hlc::max)
}

/// Write `net` into an item; only what differs.
fn write_item(st: &mut VaultState, clk: &mut Clock, id: &str, net: &Network) -> Result<()> {
    let item = st.item(id)?;
    let current = Network::from_item(item).ok();
    if item.title.val != net.name && !net.name.trim().is_empty() {
        st.set_title(clk, id, &net.name)?;
    }
    if current.as_ref().is_none_or(|c| c.ssid != net.ssid) {
        st.set_value(clk, id, "ssid", &net.ssid, None)?;
    }
    if current.as_ref().is_none_or(|c| c.password != net.password) {
        st.set_value(clk, id, "password", &net.password, None)?;
    }
    if current.as_ref().is_none_or(|c| c.security != net.security) {
        st.set_value(clk, id, "security", net.security.label(), None)?;
    }
    if current.as_ref().is_none_or(|c| c.hidden != net.hidden) {
        st.set_value(clk, id, "hidden", if net.hidden { "yes" } else { "no" }, None)?;
    }
    Ok(())
}

/// A network saved on the device, without its password.
#[derive(Clone, Debug)]
pub struct Saved {
    /// The platform's id for it (NetworkManager: the connection's UUID).
    pub id: String,
    pub name: String,
    pub ssid: String,
    /// `None`: a kind the sync does not handle (enterprise / 802.1X, a hotspot).
    pub security: Option<Security>,
    pub hidden: bool,
    /// Reading its password or changing it would ask for an administrator password.
    pub needs_admin: bool,
}

/// Errors from the platform side are shown to the user as they are.
pub type SysResult<T> = std::result::Result<T, String>;

/// The device's network list.
pub trait System {
    fn list(&mut self) -> SysResult<Vec<Saved>>;
    /// The password of a saved network (empty when it has none).
    fn password(&mut self, saved: &Saved) -> SysResult<Zeroizing<String>>;
    /// Save a new network; returns its id.
    fn add(&mut self, net: &Network) -> SysResult<String>;
    fn update(&mut self, id: &str, net: &Network) -> SysResult<()>;
    fn remove(&mut self, id: &str) -> SysResult<()>;
    /// Adding a network would ask for an administrator password.
    fn add_needs_admin(&self) -> bool {
        false
    }
    /// Whether [`System::password`] works for the networks this user may change. Where it does
    /// not (Windows gives passwords to administrators only), nothing goes from the device into
    /// the vault, and a change of a password on the device is not noticed.
    fn reads_passwords(&self) -> bool {
        true
    }
    /// The adapter this network was saved for is not in the computer now, so its absence from
    /// [`System::list`] does not mean that the user removed it.
    fn away(&self, _id: &str) -> bool {
        false
    }
}

/// This device's Wi-Fi sync settings for one vault, with what it synced last.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WifiSync {
    /// System → vault: networks saved on this device go into the vault.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub import: bool,
    /// Vault → system: the vault's networks are saved on this device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub export: bool,
    /// Item id → the system network it is synced with.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub links: BTreeMap<String, Link>,
    /// Items whose network was removed from this device: not added here again.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub skipped: BTreeSet<String>,
    /// System networks whose item left the vault while the vault → system direction was
    /// off: not brought into the vault again.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ignored: BTreeSet<String>,
    /// What a phone did with the vault's networks (never set on a computer).
    #[serde(default, skip_serializing_if = "is_default")]
    pub phone: phone::Phone,
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

impl WifiSync {
    pub fn is_empty(&self) -> bool {
        *self == WifiSync::default()
    }

    pub fn enabled(&self) -> bool {
        self.import || self.export
    }

    /// Switch the directions. Switching one on again forgets what the user removed
    /// while it was on, so everything comes over once more.
    pub fn set_directions(&mut self, import: bool, export: bool) {
        if import && !self.import {
            self.ignored.clear();
        }
        if export && !self.export {
            self.skipped.clear();
        }
        self.import = import;
        self.export = export;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    /// The system network's id.
    pub id: String,
    /// The item's [`item_rev`] when the two were last the same.
    pub rev: Hlc,
    /// The system network's digest when the two were last the same.
    pub sys: Hash,
}

/// What one sync run did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub added_to_vault: usize,
    pub updated_in_vault: usize,
    pub added_to_system: usize,
    pub updated_in_system: usize,
    pub removed_from_system: usize,
    /// Networks left for a sync the user starts, because they need an administrator
    /// password.
    pub waiting_for_admin: usize,
    /// Saved networks of a kind the sync does not handle.
    pub unsupported: usize,
    pub problems: Vec<String>,
}

impl Report {
    pub fn changed(&self) -> bool {
        self.added_to_vault + self.updated_in_vault + self.added_to_system + self.updated_in_system + self.removed_from_system > 0
    }

    /// One sentence about the changes, `None` when nothing changed.
    pub fn summary(&self) -> Option<String> {
        let n = |k: usize, what: &str| match k {
            0 => None,
            1 => Some(format!("1 network {what}")),
            k => Some(format!("{k} networks {what}")),
        };
        let parts: Vec<String> = [
            n(self.added_to_vault, "added to the vault"),
            n(self.updated_in_vault, "updated in the vault"),
            n(self.added_to_system, "added to this computer"),
            n(self.updated_in_system, "updated on this computer"),
            n(self.removed_from_system, "removed from this computer"),
        ]
        .into_iter()
        .flatten()
        .collect();
        (!parts.is_empty()).then(|| format!("Wi-Fi: {}.", parts.join(", ")))
    }
}

/// A change for the vault, written in one edit at the end.
struct Pull {
    item: Option<String>,
    sys_id: String,
    net: Network,
}

/// Sync the open vault with the device's networks in the directions `session`'s
/// [`WifiSync`] has switched on. With `allow_admin` false, networks that would ask for an
/// administrator password are left out (and counted); a sync the user starts passes true.
pub fn sync(session: &mut Session, sys: &mut dyn System, allow_admin: bool) -> Result<Report> {
    let mut cfg = session.wifi_sync().clone();
    let mut report = Report::default();
    if !cfg.enabled() {
        return Ok(report);
    }
    let before = cfg.clone();
    let st = session.state().cloned().ok_or_else(|| crate::Error::invalid("waiting for the first vault snapshot"))?;
    let writable = !session.is_read_only();

    // The vault side: live Wi-Fi items. Items that cannot be synced are left alone.
    let mut vault: BTreeMap<String, (Network, Hlc)> = BTreeMap::new();
    let mut unusable: BTreeSet<String> = BTreeSet::new();
    for (id, item) in &st.items {
        if item.template != TEMPLATE || item.is_trashed() || item.archived.val {
            continue;
        }
        match Network::from_item(item) {
            Ok(net) => {
                vault.insert(id.clone(), (net, item_rev(item)));
            }
            Err(why) => {
                if cfg.export {
                    report.problems.push(format!("\"{}\" is not set up on this computer: {why}.", item.title.val));
                }
                unusable.insert(id.clone());
            }
        }
    }

    let listed = sys.list().map_err(crate::Error::Unreachable)?;
    report.unsupported = listed.iter().filter(|s| s.security.is_none()).count();
    let saved: BTreeMap<String, Saved> = listed.into_iter().filter(|s| s.security.is_some()).map(|s| (s.id.clone(), s)).collect();

    let mut ctx = Ctx { sys, cfg: &mut cfg, report: &mut report, allow_admin, writable, links: BTreeMap::new(), pulls: Vec::new() };
    let old_links = std::mem::take(&mut ctx.cfg.links);
    let mut used: BTreeSet<String> = old_links.values().map(|l| l.id.clone()).collect();
    let mut handled: BTreeSet<String> = BTreeSet::new();

    // 1. Pairs synced before.
    for (item_id, link) in old_links {
        handled.insert(item_id.clone());
        if unusable.contains(&item_id) {
            ctx.links.insert(item_id, link);
            continue;
        }
        match (vault.get(&item_id), saved.get(&link.id)) {
            (None, None) => {
                if ctx.sys.away(&link.id) {
                    ctx.links.insert(item_id, link);
                }
            }
            (None, Some(s)) => {
                // The item left the vault (trash, archive, another type).
                if ctx.cfg.export {
                    if ctx.waits(s) {
                        ctx.links.insert(item_id, link);
                        continue;
                    }
                    match ctx.sys.remove(&s.id) {
                        Ok(()) => ctx.report.removed_from_system += 1,
                        Err(e) => {
                            ctx.report.problems.push(format!("Could not remove \"{}\" from this computer: {e}", s.name));
                            ctx.links.insert(item_id, link);
                        }
                    }
                } else {
                    ctx.cfg.ignored.insert(s.id.clone());
                }
            }
            (Some(_), None) if ctx.sys.away(&link.id) => {
                if ctx.cfg.export {
                    // Set up on the adapter that is there now (step 2).
                    handled.remove(&item_id);
                } else {
                    ctx.links.insert(item_id, link);
                }
            }
            (Some(_), None) => {
                // Removed from this device: keep it in the vault, do not add it back.
                ctx.cfg.skipped.insert(item_id);
            }
            (Some((vnet, rev)), Some(s)) => {
                if ctx.waits(s) {
                    ctx.links.insert(item_id, link);
                    continue;
                }
                if !ctx.sys.reads_passwords() {
                    ctx.write(&item_id, Some(link), vnet, *rev, s);
                    continue;
                }
                let Some(snet) = ctx.read(s) else {
                    ctx.links.insert(item_id, link);
                    continue;
                };
                ctx.pair(&item_id, Some(link), vnet, *rev, s, snet);
            }
        }
    }

    // 2. Vault networks not on this device yet.
    if ctx.cfg.export {
        // One network per name: a second item for the same SSID is not set up.
        let mut ssids: BTreeMap<&str, &str> = vault.iter().filter(|(id, _)| ctx.links.contains_key(*id)).map(|(_, (n, _))| (n.ssid.as_str(), n.name.as_str())).collect();
        for (item_id, (vnet, rev)) in &vault {
            if handled.contains(item_id) || ctx.cfg.skipped.contains(item_id) {
                continue;
            }
            handled.insert(item_id.clone());
            if let Some(first) = ssids.get(vnet.ssid.as_str()) {
                ctx.report.problems.push(format!("\"{}\" is not set up on this computer: \"{first}\" is the same network ({}).", vnet.name, vnet.ssid));
                continue;
            }
            ssids.insert(&vnet.ssid, &vnet.name);
            if let Some(s) = saved.values().find(|s| s.ssid == vnet.ssid && !used.contains(&s.id)) {
                used.insert(s.id.clone());
                ctx.cfg.ignored.remove(&s.id);
                if ctx.waits(s) {
                    continue;
                }
                if !ctx.sys.reads_passwords() {
                    ctx.write(item_id, None, vnet, *rev, s);
                    continue;
                }
                if let Some(snet) = ctx.read(s) {
                    ctx.pair(item_id, None, vnet, *rev, s, snet);
                }
                continue;
            }
            if ctx.sys.add_needs_admin() && !ctx.allow_admin {
                ctx.report.waiting_for_admin += 1;
                continue;
            }
            match ctx.sys.add(vnet) {
                Ok(id) => {
                    used.insert(id.clone());
                    ctx.report.added_to_system += 1;
                    ctx.links.insert(item_id.clone(), Link { id, rev: *rev, sys: vnet.digest() });
                }
                Err(e) => ctx.report.problems.push(format!("Could not add \"{}\" to this computer: {e}", vnet.name)),
            }
        }
    }

    // 3. Device networks not in the vault yet.
    if ctx.cfg.import && ctx.sys.reads_passwords() {
        for s in saved.values() {
            if used.contains(&s.id) || ctx.cfg.ignored.contains(&s.id) {
                continue;
            }
            used.insert(s.id.clone());
            if ctx.waits(s) {
                continue;
            }
            let Some(snet) = ctx.read(s) else { continue };
            let same = vault.iter().find(|(id, (v, _))| v.ssid == snet.ssid && !handled.contains(*id));
            match same {
                Some((item_id, (vnet, rev))) => {
                    handled.insert(item_id.clone());
                    ctx.cfg.skipped.remove(item_id);
                    ctx.pair(item_id, None, vnet, *rev, s, snet);
                }
                None if ctx.writable => ctx.pulls.push(Pull { item: None, sys_id: s.id.clone(), net: snet }),
                None => {}
            }
        }
    }

    let Ctx { mut links, pulls, .. } = ctx;
    if !pulls.is_empty() {
        let written = session.edit(|st, clk| {
            let mut ids = Vec::new();
            for p in &pulls {
                let id = match &p.item {
                    Some(id) => id.clone(),
                    None => st.add_item(clk, TEMPLATE, if p.net.name.trim().is_empty() { &p.net.ssid } else { &p.net.name })?,
                };
                write_item(st, clk, &id, &p.net)?;
                ids.push(id);
            }
            Ok(ids)
        });
        match written {
            Ok(ids) => {
                let st = session.state().cloned();
                for (p, id) in pulls.iter().zip(ids) {
                    let Some(rev) = st.as_ref().and_then(|st| st.items.get(&id)).map(item_rev) else { continue };
                    if p.item.is_some() {
                        report.updated_in_vault += 1;
                    } else {
                        report.added_to_vault += 1;
                    }
                    links.insert(id, Link { id: p.sys_id.clone(), rev, sys: p.net.digest() });
                }
            }
            Err(e) => report.problems.push(format!("Could not save Wi-Fi networks in the vault: {e}")),
        }
    }
    cfg.links = links;
    if cfg != before {
        session.set_wifi_sync(cfg)?;
    }
    Ok(report)
}

struct Ctx<'a> {
    sys: &'a mut dyn System,
    cfg: &'a mut WifiSync,
    report: &'a mut Report,
    allow_admin: bool,
    writable: bool,
    links: BTreeMap<String, Link>,
    pulls: Vec<Pull>,
}

impl Ctx<'_> {
    /// True (and counted) when `s` must wait for a sync the user starts.
    fn waits(&mut self, s: &Saved) -> bool {
        let wait = s.needs_admin && !self.allow_admin;
        if wait {
            self.report.waiting_for_admin += 1;
        }
        wait
    }

    fn read(&mut self, s: &Saved) -> Option<Network> {
        let security = s.security?;
        let password = if security.has_password() {
            match self.sys.password(s) {
                Ok(p) => p,
                Err(e) => {
                    self.report.problems.push(format!("Could not read the password of \"{}\": {e}", s.name));
                    return None;
                }
            }
        } else {
            Zeroizing::new(String::new())
        };
        Some(Network { name: s.name.clone(), ssid: s.ssid.clone(), security, password, hidden: s.hidden })
    }

    /// Bring a vault item to a system network whose password cannot be read: write it when the
    /// item changed since the last time, or was never written.
    fn write(&mut self, item_id: &str, link: Option<Link>, vnet: &Network, rev: Hlc, s: &Saved) {
        if self.cfg.export && link.as_ref().is_none_or(|l| l.rev != rev) {
            match self.sys.update(&s.id, vnet) {
                Ok(()) => {
                    self.report.updated_in_system += 1;
                    self.links.insert(item_id.into(), Link { id: s.id.clone(), rev, sys: vnet.digest() });
                    return;
                }
                Err(e) => self.report.problems.push(format!("Could not update \"{}\" on this computer: {e}", s.name)),
            }
        }
        if let Some(l) = link {
            self.links.insert(item_id.into(), l);
        }
    }

    /// Bring a vault item and a system network together. Without a `link` (a first
    /// meeting) both count as changed: the vault wins when it syncs to the system.
    fn pair(&mut self, item_id: &str, link: Option<Link>, vnet: &Network, rev: Hlc, s: &Saved, snet: Network) {
        if *vnet == snet {
            self.links.insert(item_id.into(), Link { id: s.id.clone(), rev, sys: snet.digest() });
            return;
        }
        let (vault_changed, sys_changed) = match &link {
            Some(l) => (l.rev != rev, l.sys != snet.digest()),
            None => (true, true),
        };
        let keep = |links: &mut BTreeMap<String, Link>| {
            if let Some(l) = link.clone() {
                links.insert(item_id.into(), l);
            }
        };
        if self.cfg.export && (vault_changed || !(self.cfg.import && sys_changed)) {
            match self.sys.update(&s.id, vnet) {
                Ok(()) => {
                    self.report.updated_in_system += 1;
                    self.links.insert(item_id.into(), Link { id: s.id.clone(), rev, sys: vnet.digest() });
                }
                Err(e) => {
                    self.report.problems.push(format!("Could not update \"{}\" on this computer: {e}", s.name));
                    keep(&mut self.links);
                }
            }
        } else if self.cfg.import && (sys_changed || !vault_changed) && self.writable {
            // The link is written once the vault has the new values.
            self.pulls.push(Pull { item: Some(item_id.into()), sys_id: s.id.clone(), net: snet });
            keep(&mut self.links);
        } else {
            keep(&mut self.links);
        }
    }
}

/// A short mark of the vault's Wi-Fi items (ids, liveness, last change): the desktop
/// apps run the sync again when it changes.
pub fn vault_mark(st: &VaultState) -> Hash {
    let mut b = Vec::new();
    for (id, item) in &st.items {
        if item.template == TEMPLATE {
            b.extend(id.as_bytes());
            b.push(0);
            b.push(u8::from(item.is_trashed()) | u8::from(item.archived.val) << 1);
            b.extend(item_rev(item).to_string().as_bytes());
            b.push(0);
        }
    }
    Hash::of(&b)
}

#[cfg(test)]
mod tests;
