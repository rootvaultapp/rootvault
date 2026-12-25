//! Wi-Fi networks on a phone (design.md §9 "Wi-Fi networks", §14).
//!
//! Android gives an app two ways to hand over a network, and neither reads anything back:
//! suggestions, which the app may change and take back at any time, and a system dialog
//! that saves networks for good. The app therefore remembers per vault what it handed
//! over ([`Phone`]) and compares that with the vault.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{Network, Security, TEMPLATE};
use crate::crypto::Hash;
use crate::{Result, Session};

/// What this phone did with the vault's networks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Phone {
    /// The vault's networks are not suggested to Android (they are by default).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suggest_off: bool,
    /// Item id → the network's mark when it was saved in the system's list.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub saved: BTreeMap<String, Hash>,
    /// The names (SSIDs) of all networks ever saved there for this vault, as the system
    /// lists them: they stay when the item is renamed or deleted.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub saved_ssids: BTreeSet<String>,
    /// Item id → the network's mark when the user was last asked to save it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub asked: BTreeMap<String, Hash>,
    /// SSID and security of the suggestions made for this vault, so that they can be
    /// taken back without touching those of another vault.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub suggested: BTreeSet<(String, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavedState {
    No,
    Yes,
    /// Saved, but the vault has other values since.
    Outdated,
}

/// A Wi-Fi item of the vault as the phone app shows it.
#[derive(Clone, Debug)]
pub struct PhoneNetwork {
    pub id: String,
    pub name: String,
    pub saved: SavedState,
    /// New or changed since the user was last asked to save it.
    pub ask: bool,
    /// The network, or why Android cannot get it from the app.
    pub net: std::result::Result<Network, String>,
}

/// Identifies what a phone needs to join the network; the item's title does not count.
pub fn mark(net: &Network) -> Hash {
    Network { name: String::new(), ..net.clone() }.digest()
}

/// Why Android refuses the network from an app.
fn refused(net: &Network) -> Option<String> {
    if net.ssid.len() > 32 {
        return Some("its network name is longer than 32 bytes".into());
    }
    let n = net.password.len();
    match net.security {
        Security::Open | Security::EnhancedOpen => None,
        Security::Wep => Some("Android does not let apps set up WEP networks".into()),
        _ if n == 0 => Some("it has no password".into()),
        _ if !net.password.bytes().all(|b| (0x20..0x7f).contains(&b)) => Some("Android accepts only plain letters, digits and symbols in its password".into()),
        Security::Wpa if !(8..=63).contains(&n) => Some("a WPA password has 8 to 63 characters".into()),
        Security::Wpa3 if n > 128 => Some("a WPA3 password has at most 128 characters".into()),
        Security::Wpa | Security::Wpa3 => None,
    }
}

/// The vault's Wi-Fi networks (not archived or in the trash), by name.
pub fn networks(s: &Session) -> Vec<PhoneNetwork> {
    let Some(st) = s.state() else { return Vec::new() };
    let phone = &s.wifi_sync().phone;
    let mut out: Vec<PhoneNetwork> = Vec::new();
    for (id, item) in &st.items {
        if item.template != TEMPLATE || item.is_trashed() || item.archived.val {
            continue;
        }
        let net = Network::from_item(item).and_then(|n| match refused(&n) {
            Some(why) => Err(why),
            None => Ok(n),
        });
        out.push(PhoneNetwork { id: id.clone(), name: item.title.val.clone(), saved: SavedState::No, ask: false, net });
    }
    // One network per name, as on the computers; one that is saved already goes first.
    out.sort_by_key(|n| !phone.saved.contains_key(&n.id));
    let mut first: BTreeMap<String, String> = BTreeMap::new();
    for n in &mut out {
        let Ok(net) = &n.net else { continue };
        if let Some(other) = first.get(&net.ssid) {
            n.net = Err(format!("“{other}” is the same network"));
            continue;
        }
        first.insert(net.ssid.clone(), n.name.clone());
        let m = mark(net);
        n.saved = match phone.saved.get(&n.id) {
            None => SavedState::No,
            Some(s) if *s == m => SavedState::Yes,
            Some(_) => SavedState::Outdated,
        };
        n.ask = match n.saved {
            SavedState::Yes => false,
            // Someone who did not want it saved is not asked again when it changes.
            SavedState::No => !phone.asked.contains_key(&n.id),
            SavedState::Outdated => phone.asked.get(&n.id) != Some(&m),
        };
    }
    out.sort_by_cached_key(|n| (n.name.to_lowercase(), n.id.clone()));
    out
}

fn change(s: &mut Session, f: impl FnOnce(&mut Phone)) -> Result<()> {
    let mut w = s.wifi_sync().clone();
    f(&mut w.phone);
    // Items deleted for good need no memory.
    if let Some(st) = s.state() {
        w.phone.saved.retain(|id, _| st.items.contains_key(id));
        w.phone.asked.retain(|id, _| st.items.contains_key(id));
    }
    if w == *s.wifi_sync() { Ok(()) } else { s.set_wifi_sync(w) }
}

pub fn set_suggest(s: &mut Session, on: bool) -> Result<()> {
    change(s, |p| p.suggest_off = !on)
}

/// The system saved these networks: item id, the [`mark`] of what was handed over, SSID.
pub fn set_saved(s: &mut Session, nets: Vec<(String, Hash, String)>) -> Result<()> {
    change(s, |p| {
        for (id, mark, ssid) in nets {
            p.saved.insert(id, mark);
            p.saved_ssids.insert(ssid);
        }
    })
}

/// The user was asked about these items; they are not asked again until one changes.
pub fn set_asked(s: &mut Session, ids: &[String]) -> Result<()> {
    let marks: Vec<(String, Hash)> = networks(s).into_iter().filter(|n| ids.contains(&n.id)).filter_map(|n| n.net.ok().map(|net| (n.id, mark(&net)))).collect();
    change(s, |p| p.asked.extend(marks))
}

pub fn set_suggested(s: &mut Session, nets: BTreeSet<(String, Security)>) -> Result<()> {
    change(s, |p| p.suggested = nets.into_iter().map(|(ssid, sec)| (ssid, sec.label().to_string())).collect())
}

pub fn suggested(s: &Session) -> Vec<(String, Security)> {
    s.wifi_sync().phone.suggested.iter().filter_map(|(ssid, sec)| Some((ssid.clone(), Security::parse(sec)?))).collect()
}
