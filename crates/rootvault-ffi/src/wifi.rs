//! Wi-Fi networks for the Android app (design.md §9, §14): what the vault holds, what the
//! app handed to Android, and the text of Wi-Fi QR codes.

use std::collections::BTreeSet;

use rootvault_core::crypto::Hash;
use rootvault_core::wifi::{Network, Security, phone};

use crate::{Engine, R, invalid};

#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiSecurity {
    Open,
    EnhancedOpen,
    Wep,
    Wpa,
    Wpa3,
}

impl From<Security> for WifiSecurity {
    fn from(s: Security) -> Self {
        match s {
            Security::Open => WifiSecurity::Open,
            Security::EnhancedOpen => WifiSecurity::EnhancedOpen,
            Security::Wep => WifiSecurity::Wep,
            Security::Wpa => WifiSecurity::Wpa,
            Security::Wpa3 => WifiSecurity::Wpa3,
        }
    }
}

impl From<WifiSecurity> for Security {
    fn from(s: WifiSecurity) -> Self {
        match s {
            WifiSecurity::Open => Security::Open,
            WifiSecurity::EnhancedOpen => Security::EnhancedOpen,
            WifiSecurity::Wep => Security::Wep,
            WifiSecurity::Wpa => Security::Wpa,
            WifiSecurity::Wpa3 => Security::Wpa3,
        }
    }
}

/// Whether the network is saved in Android's own list, as far as the app knows.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiSaved {
    No,
    Yes,
    /// Saved with older values than the vault has now.
    Outdated,
}

/// A Wi-Fi item of the open vault, without its password.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct WifiNetwork {
    pub id: String,
    pub name: String,
    /// Empty when `problem` is set.
    pub ssid: String,
    pub security: WifiSecurity,
    pub saved: WifiSaved,
    /// New or changed since the user was last asked to save it.
    pub ask: bool,
    /// Why the app cannot hand it to Android.
    pub problem: Option<String>,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct WifiView {
    /// The vault's networks are suggested to Android.
    pub suggest: bool,
    pub networks: Vec<WifiNetwork>,
    /// The SSIDs saved in Android's own list for this vault, also of deleted items.
    pub saved_ssids: Vec<String>,
}

/// What Android needs to join a network.
#[derive(uniffi::Record, Clone)]
pub struct WifiLogin {
    pub id: String,
    pub ssid: String,
    pub security: WifiSecurity,
    pub password: String,
    pub hidden: bool,
    /// Names exactly these values, for [`Engine::wifi_saved`].
    pub mark: String,
}

/// A suggestion made to Android, as the app finds it again.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct WifiKey {
    pub ssid: String,
    pub security: WifiSecurity,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct WifiMark {
    pub id: String,
    pub mark: String,
    pub ssid: String,
}

/// The network in a scanned Wi-Fi QR code, as values of the item form.
#[derive(uniffi::Record, Clone)]
pub struct WifiQr {
    pub ssid: String,
    pub password: String,
    /// The value of the item's "Security" field.
    pub security: String,
    pub hidden: bool,
}

#[uniffi::export]
pub fn parse_wifi_qr(text: String) -> R<WifiQr> {
    let n = Network::from_qr(&text).map_err(|e| invalid(&e))?;
    Ok(WifiQr { ssid: n.ssid.clone(), password: n.password.to_string(), security: n.security.label().into(), hidden: n.hidden })
}

#[uniffi::export]
impl Engine {
    /// The open vault's Wi-Fi networks and what this phone did with them.
    pub fn wifi(&self) -> R<WifiView> {
        self.call(|c| {
            let s = c.session()?;
            let networks = phone::networks(s)
                .into_iter()
                .map(|n| WifiNetwork {
                    id: n.id,
                    name: n.name,
                    ssid: n.net.as_ref().map(|w| w.ssid.clone()).unwrap_or_default(),
                    security: n.net.as_ref().map(|w| w.security).unwrap_or(Security::Open).into(),
                    saved: match n.saved {
                        phone::SavedState::No => WifiSaved::No,
                        phone::SavedState::Yes => WifiSaved::Yes,
                        phone::SavedState::Outdated => WifiSaved::Outdated,
                    },
                    ask: n.ask,
                    problem: n.net.err(),
                })
                .collect();
            let p = &s.wifi_sync().phone;
            Ok(WifiView { suggest: !p.suggest_off, networks, saved_ssids: p.saved_ssids.iter().cloned().collect() })
        })?
    }

    /// The logins of these items; items Android cannot get are left out.
    pub fn wifi_logins(&self, ids: Vec<String>) -> R<Vec<WifiLogin>> {
        self.call(move |c| {
            Ok(phone::networks(c.session()?)
                .into_iter()
                .filter(|n| ids.contains(&n.id))
                .filter_map(|n| {
                    let w = n.net.ok()?;
                    Some(WifiLogin { id: n.id, ssid: w.ssid.clone(), security: w.security.into(), password: w.password.to_string(), hidden: w.hidden, mark: phone::mark(&w).to_hex() })
                })
                .collect())
        })?
    }

    pub fn wifi_set_suggest(&self, on: bool) -> R<()> {
        self.call(move |c| Ok(phone::set_suggest(c.session()?, on)?))?
    }

    /// The user was asked about these new or changed networks.
    pub fn wifi_asked(&self, ids: Vec<String>) -> R<()> {
        self.call(move |c| Ok(phone::set_asked(c.session()?, &ids)?))?
    }

    /// Android saved these networks in its own list.
    pub fn wifi_saved(&self, nets: Vec<WifiMark>) -> R<()> {
        self.call(move |c| {
            let nets = nets.into_iter().map(|n| Ok((n.id, Hash::from_hex(&n.mark)?, n.ssid))).collect::<R<Vec<_>>>()?;
            Ok(phone::set_saved(c.session()?, nets)?)
        })?
    }

    /// The suggestions made to Android for the open vault.
    pub fn wifi_suggested(&self) -> R<Vec<WifiKey>> {
        self.call(|c| Ok(phone::suggested(c.session()?).into_iter().map(|(ssid, s)| WifiKey { ssid, security: s.into() }).collect()))?
    }

    pub fn wifi_set_suggested(&self, nets: Vec<WifiKey>) -> R<()> {
        self.call(move |c| {
            let nets: BTreeSet<(String, Security)> = nets.into_iter().map(|k| (k.ssid, k.security.into())).collect();
            Ok(phone::set_suggested(c.session()?, nets)?)
        })?
    }
}
