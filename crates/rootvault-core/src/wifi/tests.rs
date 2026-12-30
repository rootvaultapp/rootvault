use std::collections::BTreeMap;

use super::*;
use crate::crypto::KdfProfile;
use crate::flows::{self, AddVault, Added, UnlockChoice};
use crate::store::StoreSpec;
use crate::{App, Home};

/// A network list in memory.
#[derive(Default)]
struct Fake {
    nets: BTreeMap<String, (Network, bool)>,
    next: u32,
    reads: usize,
    fail_add: bool,
    /// As on Windows: passwords go in, but not out.
    secretive: bool,
    /// Networks whose adapter is not in the computer.
    away: std::collections::BTreeSet<String>,
}

impl Fake {
    fn put(&mut self, net: Network, needs_admin: bool) -> String {
        self.next += 1;
        let id = format!("uuid-{}", self.next);
        self.nets.insert(id.clone(), (net, needs_admin));
        id
    }

    fn by_ssid(&self, ssid: &str) -> Option<&Network> {
        self.nets.values().map(|(n, _)| n).find(|n| n.ssid == ssid)
    }
}

impl System for Fake {
    fn list(&mut self) -> SysResult<Vec<Saved>> {
        let mut v: Vec<Saved> = self
            .nets
            .iter()
            .filter(|(id, _)| !self.away.contains(*id))
            .map(|(id, (n, admin))| Saved { id: id.clone(), name: n.name.clone(), ssid: n.ssid.clone(), security: Some(n.security), hidden: n.hidden, needs_admin: *admin })
            .collect();
        v.push(Saved { id: "eap".into(), name: "eduroam".into(), ssid: "eduroam".into(), security: None, hidden: false, needs_admin: false });
        Ok(v)
    }
    fn reads_passwords(&self) -> bool {
        !self.secretive
    }
    fn away(&self, id: &str) -> bool {
        self.away.contains(id)
    }
    fn password(&mut self, saved: &Saved) -> SysResult<Zeroizing<String>> {
        self.reads += 1;
        self.nets.get(&saved.id).map(|(n, _)| n.password.clone()).ok_or_else(|| "gone".to_string())
    }
    fn add(&mut self, net: &Network) -> SysResult<String> {
        if self.fail_add {
            return Err("permission denied".into());
        }
        Ok(self.put(net.clone(), false))
    }
    fn update(&mut self, id: &str, net: &Network) -> SysResult<()> {
        let e = self.nets.get_mut(id).ok_or("no such network")?;
        e.0 = net.clone();
        Ok(())
    }
    fn remove(&mut self, id: &str) -> SysResult<()> {
        self.nets.remove(id).map(|_| ()).ok_or_else(|| "no such network".into())
    }
}

fn net(name: &str, ssid: &str, pw: &str) -> Network {
    Network { name: name.into(), ssid: ssid.into(), security: if pw.is_empty() { Security::Open } else { Security::Wpa }, password: Zeroizing::new(pw.into()), hidden: false }
}

struct Env {
    _dir: tempfile::TempDir,
    app: App,
    s: Session,
}

fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path().join("home"));
    let mut app: App = flows::setup(&home, KdfProfile::insecure_test(), UnlockChoice::Separate, b"pin", false).unwrap();
    let store = StoreSpec::local(&dir.path().join("store")).unwrap();
    let Added::Created(s, _) = flows::add_vault(&mut app, AddVault::Create { store: &store, name: "Home" }, "Laptop", b"pw").unwrap() else { unreachable!() };
    Env { _dir: dir, app, s }
}

fn set(s: &mut Session, import: bool, export: bool) {
    let mut w = s.wifi_sync().clone();
    w.set_directions(import, export);
    s.set_wifi_sync(w).unwrap();
}

fn add_item(s: &mut Session, title: &str, fields: &[(&str, &str)]) -> String {
    s.edit(|st, clk| {
        let id = st.add_item(clk, TEMPLATE, title)?;
        for (k, v) in fields {
            st.set_value(clk, &id, k, v, None)?;
        }
        Ok(id)
    })
    .unwrap()
}

fn value(s: &Session, id: &str, key: &str) -> String {
    s.state().unwrap().item(id).unwrap().field(key).map(|f| f.value.clone()).unwrap_or_default()
}

fn wifi_items(s: &Session) -> Vec<(String, String)> {
    let st = s.state().unwrap();
    st.items.iter().filter(|(_, i)| i.template == TEMPLATE && !i.is_trashed()).map(|(id, i)| (id.clone(), i.title.val.clone())).collect()
}

#[test]
fn security_values() {
    assert_eq!(Security::parse("WPA/WPA2 Personal"), Some(Security::Wpa));
    assert_eq!(Security::parse("wpa2"), Some(Security::Wpa));
    assert_eq!(Security::parse("WPA3 Personal"), Some(Security::Wpa3));
    assert_eq!(Security::parse(" sae "), Some(Security::Wpa3));
    assert_eq!(Security::parse("none"), Some(Security::Open));
    assert_eq!(Security::parse("OWE"), Some(Security::EnhancedOpen));
    assert_eq!(Security::parse("WEP"), Some(Security::Wep));
    assert_eq!(Security::parse("WPA2 Enterprise"), None);
    assert_eq!(Security::parse("banana"), None);
    for s in [Security::Open, Security::EnhancedOpen, Security::Wep, Security::Wpa, Security::Wpa3] {
        assert_eq!(Security::parse(s.label()), Some(s));
    }
    assert!(format!("{:?}", net("a", "b", "hunter2")).find("hunter2").is_none(), "Debug hides the password");
}

#[test]
fn the_type_is_built_in() {
    let e = env();
    let t = e.s.state().unwrap().template(TEMPLATE).unwrap();
    assert!(t.builtin);
    assert_eq!(t.fields.iter().map(|f| f.key.as_str()).collect::<Vec<_>>(), ["ssid", "password", "security", "hidden", "notes"]);
}

#[test]
fn off_does_nothing() {
    let mut e = env();
    let mut sys = Fake::default();
    sys.put(net("Home", "home", "secret1"), false);
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap(), Report::default());
    assert_eq!(sys.reads, 0, "no password is read while the sync is off");
    assert!(wifi_items(&e.s).is_empty());
}

#[test]
fn system_to_vault() {
    let mut e = env();
    let mut sys = Fake::default();
    let home = sys.put(net("Home", "home-5G", "secret1"), false);
    sys.put(Network { hidden: true, ..net("Café", "cafe", "") }, false);
    set(&mut e.s, true, false);
    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!((r.added_to_vault, r.unsupported), (2, 1), "{r:?}");
    assert_eq!(r.summary().unwrap(), "Wi-Fi: 2 networks added to the vault.");
    let items = wifi_items(&e.s);
    let id = items.iter().find(|(_, t)| t == "Home").unwrap().0.clone();
    assert_eq!(value(&e.s, &id, "ssid"), "home-5G");
    assert_eq!(value(&e.s, &id, "password"), "secret1");
    assert_eq!(value(&e.s, &id, "security"), "WPA/WPA2 Personal");
    assert_eq!(value(&e.s, &id, "hidden"), "no");
    let cafe = items.iter().find(|(_, t)| t == "Café").unwrap().0.clone();
    assert_eq!((value(&e.s, &cafe, "security").as_str(), value(&e.s, &cafe, "hidden").as_str()), ("Open", "yes"));

    // Nothing changed: nothing happens.
    assert!(!sync(&mut e.s, &mut sys, false).unwrap().changed());
    assert_eq!(wifi_items(&e.s).len(), 2);

    // A new password on the system reaches the vault.
    sys.nets.get_mut(&home).unwrap().0.password = Zeroizing::new("secret2".into());
    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!(r.updated_in_vault, 1);
    assert_eq!(value(&e.s, &id, "password"), "secret2");

    // A change in the vault is not reverted, and does not reach the system (one direction).
    e.s.edit(|st, clk| st.set_value(clk, &id, "password", "from-vault", None)).unwrap();
    assert!(!sync(&mut e.s, &mut sys, false).unwrap().changed());
    assert_eq!(value(&e.s, &id, "password"), "from-vault");
    assert_eq!(*sys.nets[&home].0.password, "secret2");

    // Trashed in the vault: the system keeps it, and it does not come back.
    e.s.edit(|st, clk| st.delete_item(clk, &id)).unwrap();
    sync(&mut e.s, &mut sys, false).unwrap();
    assert!(sys.nets.contains_key(&home));
    assert_eq!(wifi_items(&e.s).len(), 1);
    assert!(e.s.wifi_sync().ignored.contains(&home));
    // Switching the direction on again brings it back.
    set(&mut e.s, false, false);
    set(&mut e.s, true, false);
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().added_to_vault, 1);
}

#[test]
fn vault_to_system() {
    let mut e = env();
    let mut sys = Fake::default();
    let id = add_item(&mut e.s, "Office", &[("ssid", "office"), ("password", "pw1"), ("security", "wpa3"), ("hidden", "yes")]);
    add_item(&mut e.s, "Broken", &[("ssid", "x"), ("security", "WPA2 Enterprise")]);
    add_item(&mut e.s, "No SSID", &[("password", "x")]);
    set(&mut e.s, false, true);
    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!(r.added_to_system, 1, "{r:?}");
    assert_eq!(r.problems.len(), 2, "two items cannot be set up: {:?}", r.problems);
    let n = sys.by_ssid("office").unwrap();
    assert_eq!((n.name.as_str(), n.security, n.password.as_str(), n.hidden), ("Office", Security::Wpa3, "pw1", true));

    // Edited in the vault: updated on the system.
    e.s.edit(|st, clk| st.set_value(clk, &id, "password", "pw2", None)).unwrap();
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().updated_in_system, 1);
    assert_eq!(*sys.by_ssid("office").unwrap().password, "pw2");

    // Changed on the system only: the vault wins (one direction).
    let uuid = e.s.wifi_sync().links[&id].id.clone();
    sys.nets.get_mut(&uuid).unwrap().0.password = Zeroizing::new("local".into());
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().updated_in_system, 1);
    assert_eq!(*sys.nets[&uuid].0.password, "pw2");
    assert_eq!(value(&e.s, &id, "password"), "pw2");

    // Removed on the system: stays in the vault and is not added again...
    sys.nets.remove(&uuid);
    assert!(!sync(&mut e.s, &mut sys, false).unwrap().changed());
    assert!(sys.nets.is_empty() && wifi_items(&e.s).len() == 3);
    // ...until the direction is switched on again.
    set(&mut e.s, false, false);
    set(&mut e.s, false, true);
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().added_to_system, 1);

    // Trashed in the vault: removed from the system.
    e.s.edit(|st, clk| st.delete_item(clk, &id)).unwrap();
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().removed_from_system, 1);
    assert!(sys.nets.is_empty());
}

#[test]
fn both_directions() {
    let mut e = env();
    let mut sys = Fake::default();
    let sys_only = sys.put(net("Phone hotspot", "phone", "hot"), false);
    let both = sys.put(net("Home", "home", "old"), false);
    let item = add_item(&mut e.s, "Home (vault)", &[("ssid", "home"), ("password", "new")]);
    let vault_only = add_item(&mut e.s, "Parents", &[("ssid", "parents"), ("password", "p")]);
    set(&mut e.s, true, true);
    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!((r.added_to_vault, r.added_to_system, r.updated_in_system), (1, 1, 1), "{r:?}");
    // First meeting of the same SSID: the vault wins.
    assert_eq!(*sys.nets[&both].0.password, "new");
    assert_eq!(sys.nets[&both].0.name, "Home (vault)");
    assert!(wifi_items(&e.s).iter().any(|(_, t)| t == "Phone hotspot"));
    assert!(sys.by_ssid("parents").is_some());
    assert!(!sync(&mut e.s, &mut sys, false).unwrap().changed());

    // Changed on the system only: reaches the vault.
    sys.nets.get_mut(&both).unwrap().0.password = Zeroizing::new("sys".into());
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().updated_in_vault, 1);
    assert_eq!(value(&e.s, &item, "password"), "sys");
    assert!(!sync(&mut e.s, &mut sys, false).unwrap().changed());

    // Changed on both sides: the vault wins; the system's value is not lost silently,
    // the vault item's history has the earlier values.
    sys.nets.get_mut(&both).unwrap().0.password = Zeroizing::new("sys2".into());
    e.s.edit(|st, clk| st.set_value(clk, &item, "password", "vault2", None)).unwrap();
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().updated_in_system, 1);
    assert_eq!(*sys.nets[&both].0.password, "vault2");

    // Renamed on the system: the title follows.
    sys.nets.get_mut(&sys_only).unwrap().0.name = "My phone".into();
    sync(&mut e.s, &mut sys, false).unwrap();
    assert!(wifi_items(&e.s).iter().any(|(_, t)| t == "My phone"));

    // Archived in the vault: removed here.
    e.s.edit(|st, clk| st.set_archived(clk, &vault_only, true)).unwrap();
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().removed_from_system, 1);
    assert!(sys.by_ssid("parents").is_none());
}

#[test]
fn admin_networks_wait_for_a_manual_sync() {
    let mut e = env();
    let mut sys = Fake::default();
    sys.put(net("Shared", "shared", "pw"), true);
    set(&mut e.s, true, true);
    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!((r.waiting_for_admin, r.added_to_vault), (1, 0));
    assert_eq!(sys.reads, 0, "its password is not even read");
    let r = sync(&mut e.s, &mut sys, true).unwrap();
    assert_eq!((r.waiting_for_admin, r.added_to_vault), (0, 1));
}

#[test]
fn failures_are_reported_and_retried() {
    let mut e = env();
    let mut sys = Fake { fail_add: true, ..Default::default() };
    add_item(&mut e.s, "Office", &[("ssid", "office"), ("password", "pw1")]);
    set(&mut e.s, false, true);
    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!(r.problems, ["Could not add \"Office\" to this computer: permission denied"]);
    sys.fail_add = false;
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().added_to_system, 1);
}

#[test]
fn settings_survive_reopening_and_stay_local() {
    let mut e = env();
    let mut sys = Fake::default();
    sys.put(net("Home", "home", "pw"), false);
    set(&mut e.s, true, false);
    sync(&mut e.s, &mut sys, false).unwrap();
    let w = e.s.wifi_sync().clone();
    assert!(w.import && !w.export && w.links.len() == 1);
    let again = e.app.open_vault(e.s.local_id()).unwrap();
    assert_eq!(*again.wifi_sync(), w, "kept in the local state");
    let mark = vault_mark(e.s.state().unwrap());
    // The mark changes with the vault's Wi-Fi items only.
    e.s.edit(|st, clk| st.add_item(clk, "note", "n").map(|_| ())).unwrap();
    assert_eq!(vault_mark(e.s.state().unwrap()), mark);
    let id = w.links.keys().next().unwrap().clone();
    e.s.edit(|st, clk| st.set_value(clk, &id, "hidden", "yes", None).map(|_| ())).unwrap();
    assert_ne!(vault_mark(e.s.state().unwrap()), mark);
}

#[test]
fn one_network_per_ssid() {
    let mut e = env();
    let mut sys = Fake::default();
    add_item(&mut e.s, "Parents", &[("ssid", "parents"), ("password", "a")]);
    add_item(&mut e.s, "Parents (old)", &[("ssid", "parents"), ("password", "b")]);
    set(&mut e.s, false, true);
    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!(r.added_to_system, 1);
    assert_eq!(sys.nets.len(), 1);
    assert_eq!(r.problems.len(), 1, "{:?}", r.problems);
    assert!(r.problems[0].contains("is the same network (parents)"), "{:?}", r.problems);
    // Stable: the next run adds nothing either.
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().added_to_system, 0);
    assert_eq!(sys.nets.len(), 1);
}

#[test]
fn qr_codes() {
    let read = |t: &str| Network::from_qr(t).map(|n| (n.ssid.clone(), n.security, n.password.to_string(), n.hidden));
    assert_eq!(read("WIFI:T:WPA;S:Home;P:secret pw;;"), Ok(("Home".into(), Security::Wpa, "secret pw".into(), false)));
    // As Android's share screen writes it: other order, SAE, hidden, a transition flag.
    assert_eq!(read("WIFI:S:Caf\\;e\\:1;T:SAE;P:a\\\\b\\,c\\\"d;H:true;R:1;;"), Ok(("Caf;e:1".into(), Security::Wpa3, "a\\b,c\"d".into(), true)));
    assert_eq!(read(" wifi:s:Guest;t:nopass;; "), Ok(("Guest".into(), Security::Open, String::new(), false)));
    assert_eq!(read("WIFI:S:Guest;;").unwrap().1, Security::Open);
    assert_eq!(read("WIFI:S:NoType;P:12345678;;").unwrap().1, Security::Wpa);
    assert_eq!(read("WIFI:T:WEP;S:Old;P:12345;;").unwrap().1, Security::Wep);
    // A password on an open network is dropped; a cut-off code still reads.
    assert_eq!(read("WIFI:T:nopass;S:Guest;P:x;;").unwrap().2, "");
    assert_eq!(read("WIFI:T:WPA;S:Köln ☕;P:12345678"), Ok(("Köln ☕".into(), Security::Wpa, "12345678".into(), false)));
    for bad in ["", "WIF", "https://example.org", "otpauth://totp/x", "WIFI:T:WPA;P:12345678;;", "WIFI:T:WPA2-EAP;S:eduroam;;", "Wïfi:"] {
        assert!(read(bad).is_err(), "{bad}");
    }
}

fn wifi_item(s: &mut Session, name: &str, ssid: &str, security: &str, pw: &str) -> String {
    add_item(s, name, &[("ssid", ssid), ("security", security), ("password", pw)])
}

#[test]
fn phone_remembers_what_it_saved_and_asked() {
    use phone::SavedState;
    let mut e = env();
    let home = wifi_item(&mut e.s, "Home", "home", "WPA2", "12345678");
    let cafe = wifi_item(&mut e.s, "Cafe", "cafe", "Open", "");
    let get = |s: &Session, id: &str| phone::networks(s).into_iter().find(|n| n.id == id).unwrap();
    let names: Vec<String> = phone::networks(&e.s).into_iter().map(|n| n.name).collect();
    assert_eq!(names, ["Cafe", "Home"]);
    assert!(get(&e.s, &home).ask && get(&e.s, &cafe).ask, "both are new");

    // Asked and declined: not asked again, not even when it changes.
    phone::set_asked(&mut e.s, &[home.clone(), cafe.clone()]).unwrap();
    assert!(!get(&e.s, &home).ask && !get(&e.s, &cafe).ask);
    e.s.edit(|st, clk| st.set_value(clk, &cafe, "hidden", "yes", None)).unwrap();
    assert!(!get(&e.s, &cafe).ask);

    // Saved: asked again once when the vault has another password, not for a new title.
    let m = phone::mark(get(&e.s, &home).net.as_ref().unwrap());
    phone::set_saved(&mut e.s, vec![(home.clone(), m, "home".into())]).unwrap();
    assert_eq!(get(&e.s, &home).saved, SavedState::Yes);
    e.s.edit(|st, clk| st.set_title(clk, &home, "Our home")).unwrap();
    assert_eq!(get(&e.s, &home).saved, SavedState::Yes);
    e.s.edit(|st, clk| st.set_value(clk, &home, "password", "87654321", None)).unwrap();
    let n = get(&e.s, &home);
    assert_eq!((n.saved, n.ask), (SavedState::Outdated, true));
    phone::set_asked(&mut e.s, std::slice::from_ref(&home)).unwrap();
    assert!(!get(&e.s, &home).ask);

    // In the trash it is no longer handed over, but it is still in the system's list.
    e.s.edit(|st, clk| st.delete_item(clk, &home)).unwrap();
    assert!(phone::networks(&e.s).iter().all(|n| n.id != home));
    assert_eq!(e.s.wifi_sync().phone.saved_ssids, ["home".to_string()].into());

    // Suggestions are on until switched off; all of it stays on this phone.
    assert!(!e.s.wifi_sync().phone.suggest_off);
    phone::set_suggest(&mut e.s, false).unwrap();
    phone::set_suggested(&mut e.s, [("cafe".to_string(), Security::Open)].into()).unwrap();
    let id = e.s.local_id().to_string();
    let kept = e.s.wifi_sync().clone();
    drop(e.s);
    let s = e.app.open_vault(&id).unwrap();
    assert_eq!(*s.wifi_sync(), kept);
    assert_eq!(phone::suggested(&s), [("cafe".to_string(), Security::Open)]);
}

#[test]
fn phone_leaves_out_what_android_refuses() {
    let mut e = env();
    let ok = wifi_item(&mut e.s, "A", "same", "", "12345678");
    let twin = wifi_item(&mut e.s, "B", "same", "", "87654321");
    for (name, sec, pw) in [("wep", "WEP", "12345"), ("short", "WPA", "1234567"), ("umlaut", "WPA2", "passwört"), ("key", "WPA", &"a".repeat(64)), ("work", "WPA2 Enterprise", "x"), ("none", "WPA3", "")] {
        wifi_item(&mut e.s, name, name, sec, pw);
    }
    wifi_item(&mut e.s, "owe", "owe", "OWE", "");
    wifi_item(&mut e.s, "sae", "sae", "WPA3", "x");
    let good: Vec<String> = phone::networks(&e.s).into_iter().filter(|n| n.net.is_ok()).map(|n| n.name).collect();
    assert_eq!(good.len(), 3, "{good:?}");
    assert!(good.contains(&"owe".into()) && good.contains(&"sae".into()));
    assert!(phone::networks(&e.s).iter().filter(|n| n.net.is_err()).all(|n| !n.ask));
    // Of two items for one network, the one saved already stays.
    let m = phone::mark(&Network::from_item(e.s.state().unwrap().item(&twin).unwrap()).unwrap());
    phone::set_saved(&mut e.s, vec![(twin.clone(), m, "same".into())]).unwrap();
    let nets = phone::networks(&e.s);
    assert!(nets.iter().find(|n| n.id == twin).unwrap().net.is_ok());
    assert!(nets.iter().find(|n| n.id == ok).unwrap().net.is_err());
}

#[test]
fn a_system_that_keeps_its_passwords() {
    let mut e = env();
    let mut sys = Fake { secretive: true, ..Fake::default() };
    let shared = sys.put(net("cafe", "cafe", "for everybody"), true);
    sys.put(net("mine", "mine", "made by hand"), false);
    let home = add_item(&mut e.s, "Home", &[("ssid", "home"), ("password", "secret12")]);
    add_item(&mut e.s, "Cafe", &[("ssid", "cafe"), ("password", "other pw")]);
    set(&mut e.s, true, true);

    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!((r.added_to_system, r.added_to_vault, r.waiting_for_admin), (1, 0, 1), "{r:?}");
    assert_eq!(sys.by_ssid("home").unwrap().password.as_str(), "secret12");
    assert_eq!(sys.nets[&shared].0.password.as_str(), "for everybody", "a network of all users stays as it is");
    assert_eq!(wifi_items(&e.s).len(), 2, "nothing comes into the vault");
    assert!(!sync(&mut e.s, &mut sys, false).unwrap().changed());

    // A change in the vault is written, one on the computer is not noticed.
    e.s.edit(|st, clk| st.set_value(clk, &home, "password", "changed1", None)).unwrap();
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().updated_in_system, 1);
    assert_eq!(sys.by_ssid("home").unwrap().password.as_str(), "changed1");
    let id = e.s.wifi_sync().links[&home].id.clone();
    sys.nets.get_mut(&id).unwrap().0.password = Zeroizing::new("by hand".into());
    assert!(!sync(&mut e.s, &mut sys, false).unwrap().changed());

    // An own network from before is taken over: the vault wins.
    let mine = add_item(&mut e.s, "Mine", &[("ssid", "mine"), ("password", "from vault")]);
    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!((r.updated_in_system, r.added_to_system), (1, 0));
    assert_eq!(sys.by_ssid("mine").unwrap().password.as_str(), "from vault");

    // Removed by the user here: stays away. Moved to the trash in the vault: removed here.
    sys.remove(&id).unwrap();
    assert!(!sync(&mut e.s, &mut sys, false).unwrap().changed());
    assert!(e.s.wifi_sync().skipped.contains(&home));
    e.s.edit(|st, clk| st.delete_item(clk, &mine)).unwrap();
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().removed_from_system, 1);
    assert!(sys.by_ssid("mine").is_none());
    assert_eq!(sys.reads, 0, "no password is ever asked for");
}

#[test]
fn another_adapter_gets_the_networks_too() {
    let mut e = env();
    let mut sys = Fake { secretive: true, ..Fake::default() };
    let home = add_item(&mut e.s, "Home", &[("ssid", "home"), ("password", "secret12")]);
    let gone = add_item(&mut e.s, "Gone", &[("ssid", "gone"), ("password", "secret12")]);
    set(&mut e.s, false, true);
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().added_to_system, 2);
    let (first, second) = (e.s.wifi_sync().links[&home].id.clone(), e.s.wifi_sync().links[&gone].id.clone());

    sys.away.extend([first.clone(), second.clone()]);
    e.s.edit(|st, clk| st.delete_item(clk, &gone)).unwrap();
    let r = sync(&mut e.s, &mut sys, false).unwrap();
    assert_eq!((r.added_to_system, r.removed_from_system), (1, 0), "{r:?}");
    assert!(e.s.wifi_sync().skipped.is_empty() && e.s.wifi_sync().links[&home].id != first);

    // The old one is back: what left the vault meanwhile is removed there.
    sys.away.clear();
    assert_eq!(sync(&mut e.s, &mut sys, false).unwrap().removed_from_system, 1);
    assert!(!sys.nets.contains_key(&second));
}
