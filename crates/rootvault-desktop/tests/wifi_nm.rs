//! The NetworkManager side of the Wi-Fi sync against a stand-in on D-Bus.

mod support {
    pub mod mock_nm;
}

use rootvault_core::crypto::KdfProfile;
use rootvault_core::flows::{self, AddVault, Added, UnlockChoice};
use rootvault_core::store::StoreSpec;
use rootvault_core::wifi::{self, Network, Security, System};
use rootvault_core::{Home, Session};
use rootvault_desktop::wifi::NetworkManager;
use support::mock_nm::{self, Settings};
use zeroize::Zeroizing;

fn ssid_of(s: &Settings) -> String {
    let v = s["802-11-wireless"]["ssid"].try_clone().unwrap();
    String::from_utf8(Vec::<u8>::try_from(v).unwrap()).unwrap()
}

fn str_of(s: &Settings, sec: &str, key: &str) -> Option<String> {
    s.get(sec)?.get(key).map(|v| String::try_from(v.try_clone().unwrap()).unwrap())
}

fn user() -> String {
    std::env::var("USER").unwrap()
}

#[test]
fn lists_reads_adds_updates_removes() {
    let state = mock_nm::shared(&[("own", "yes"), ("system", "auth")]);
    {
        let mut st = state.lock().unwrap();
        let u = user();
        let conns = [
            mock_nm::wifi("u-home", "Home", "home", Some("wpa-psk"), "secret1", Some(&u)),
            mock_nm::wifi("u-shared", "Shared", "shared", Some("sae"), "secret2", None),
            mock_nm::wifi("u-open", "Café", "cafe", None, "", Some(&u)),
            mock_nm::wifi("u-eap", "eduroam", "eduroam", Some("wpa-eap"), "", None),
        ];
        for c in conns {
            st.next += 1;
            let n = st.next;
            st.conns.insert(n, c);
        }
        // A hotspot this computer offers, and a wired connection.
        let mut ap = mock_nm::wifi("u-ap", "Hotspot", "laptop", Some("wpa-psk"), "x", None);
        ap.get_mut("802-11-wireless").unwrap().insert("mode".into(), zbus::zvariant::OwnedValue::try_from(zbus::zvariant::Value::from("ap")).unwrap());
        st.conns.insert(10, ap);
        let mut eth = mock_nm::wifi("u-eth", "Wired", "", None, "", None);
        eth.get_mut("connection").unwrap().insert("type".into(), zbus::zvariant::OwnedValue::try_from(zbus::zvariant::Value::from("802-3-ethernet")).unwrap());
        st.conns.insert(11, eth);
        st.next = 11;
    }
    let mut nm = NetworkManager::on(mock_nm::peer(state.clone())).unwrap();
    let list = nm.list().unwrap();
    let get = |id: &str| list.iter().find(|s| s.id == id).unwrap().clone();
    assert_eq!(list.len(), 5, "the wired connection is left out: {list:?}");
    let home = get("u-home");
    assert_eq!((home.name.as_str(), home.ssid.as_str(), home.security, home.needs_admin), ("Home", "home", Some(Security::Wpa), false));
    assert_eq!((get("u-shared").security, get("u-shared").needs_admin), (Some(Security::Wpa3), true), "all users: modify.system = auth");
    assert_eq!(get("u-open").security, Some(Security::Open));
    assert_eq!(get("u-eap").security, None);
    assert_eq!(get("u-ap").security, None, "a hotspot is not a network to join");

    assert_eq!(*nm.password(&home).unwrap(), "secret1");
    let e = nm.password(&get("u-shared")).unwrap_err();
    assert!(e.contains("administrator did not allow"), "{e}");
    assert!(!nm.add_needs_admin());

    // Add: only for this user, with the password stored.
    let net = Network { name: "Office".into(), ssid: "office".into(), security: Security::Wpa3, password: Zeroizing::new("pw1".into()), hidden: true };
    let id = nm.add(&net).unwrap();
    assert_eq!(id.len(), 36);
    let saved = nm.list().unwrap().into_iter().find(|s| s.id == id).unwrap();
    assert_eq!((saved.name.as_str(), saved.ssid.as_str(), saved.security, saved.hidden, saved.needs_admin), ("Office", "office", Some(Security::Wpa3), true, false));
    assert_eq!(*nm.password(&saved).unwrap(), "pw1");
    {
        let st = state.lock().unwrap();
        let s = st.conns.values().find(|s| str_of(s, "connection", "uuid").as_deref() == Some(id.as_str())).unwrap();
        let perms = Vec::<String>::try_from(s["connection"]["permissions"].try_clone().unwrap()).unwrap();
        assert_eq!(perms, [format!("user:{}:", user())]);
        assert_eq!(str_of(s, "ipv4", "method").as_deref(), Some("auto"));
    }

    // Update: other settings stay as they were.
    let net = Network { name: "Home 2".into(), ssid: "home".into(), security: Security::Wpa, password: Zeroizing::new("secret9".into()), hidden: false };
    nm.update("u-home", &net).unwrap();
    {
        let st = state.lock().unwrap();
        let s = &st.conns[&1];
        assert_eq!(str_of(s, "connection", "id").as_deref(), Some("Home 2"));
        assert_eq!(str_of(s, "802-11-wireless-security", "psk").as_deref(), Some("secret9"));
        assert_eq!(ssid_of(s), "home");
        assert_eq!(Vec::<u32>::try_from(s["ipv4"]["dns"].try_clone().unwrap()).unwrap(), [16843009]);
    }
    // Made open: the security section goes away.
    nm.update("u-home", &Network { security: Security::Open, password: Zeroizing::new(String::new()), ..net }).unwrap();
    assert!(!state.lock().unwrap().conns[&1].contains_key("802-11-wireless-security"));
    assert_eq!(nm.list().unwrap().into_iter().find(|s| s.id == "u-home").unwrap().security, Some(Security::Open));

    // Changing an all-users network needs the administrator.
    let e = nm.update("u-shared", &Network { name: "x".into(), ssid: "shared".into(), security: Security::Wpa3, password: Zeroizing::new("y".into()), hidden: false }).unwrap_err();
    assert!(e.contains("administrator did not allow"), "{e}");

    nm.remove(&id).unwrap();
    assert!(nm.list().unwrap().iter().all(|s| s.id != id));
    assert!(nm.remove("u-nothing").is_err());
}

fn session(dir: &std::path::Path) -> Session {
    let home = Home::new(dir.join("home"));
    let mut app = flows::setup(&home, KdfProfile::insecure_test(), UnlockChoice::Separate, b"pin", false).unwrap();
    let store = StoreSpec::local(&dir.join("store")).unwrap();
    let Added::Created(s, _) = flows::add_vault(&mut app, AddVault::Create { store: &store, name: "Home" }, "Laptop", b"pw").unwrap() else { unreachable!() };
    s
}

#[test]
fn sync_through_network_manager() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = session(dir.path());
    let state = mock_nm::shared(&[("own", "yes"), ("system", "auth")]);
    {
        let mut st = state.lock().unwrap();
        st.conns.insert(1, mock_nm::wifi("u-home", "Home", "home", Some("wpa-psk"), "secret1", Some(&user())));
        st.conns.insert(2, mock_nm::wifi("u-shared", "Shared", "shared", Some("wpa-psk"), "secret2", None));
        st.next = 2;
    }
    let item = s
        .edit(|st, clk| {
            let id = st.add_item(clk, wifi::TEMPLATE, "Parents")?;
            st.set_value(clk, &id, "ssid", "parents", None)?;
            st.set_value(clk, &id, "password", "p4ss", None)?;
            Ok(id)
        })
        .unwrap();
    let mut w = s.wifi_sync().clone();
    w.set_directions(true, true);
    s.set_wifi_sync(w).unwrap();
    let mut nm = NetworkManager::on(mock_nm::peer(state.clone())).unwrap();
    let r = wifi::sync(&mut s, &mut nm, false).unwrap();
    assert_eq!((r.added_to_vault, r.added_to_system, r.waiting_for_admin), (1, 1, 1), "{r:?}");
    assert!(!state.lock().unwrap().log.iter().any(|l| l == "secrets 2"), "the all-users network's password was not read");
    let r = wifi::sync(&mut s, &mut nm, true).unwrap();
    assert_eq!((r.added_to_vault, r.waiting_for_admin), (0, 0), "Sync now cannot read it either: {r:?}");
    assert_eq!(r.problems.len(), 1, "{:?}", r.problems);
    assert!(r.problems[0].contains("Shared"), "{:?}", r.problems);
    let titles: Vec<String> = s.state().unwrap().items.values().filter(|i| i.template == wifi::TEMPLATE).map(|i| i.title.val.clone()).collect();
    assert!(titles.contains(&"Home".to_string()) && titles.contains(&"Parents".to_string()));
    // The vault's network is on the "system" now.
    assert!(state.lock().unwrap().conns.values().any(|c| ssid_of(c) == "parents" && str_of(c, "802-11-wireless-security", "psk").as_deref() == Some("p4ss")));
    // Trash it: removed again.
    s.edit(|st, clk| st.delete_item(clk, &item)).unwrap();
    assert_eq!(wifi::sync(&mut s, &mut nm, false).unwrap().removed_from_system, 1);
    assert!(!state.lock().unwrap().conns.values().any(|c| ssid_of(c) == "parents"));
}

/// Not run by default: reads (never changes) the real NetworkManager's list and prints
/// only counts, no names and no passwords. `cargo test -p rootvault-desktop --test wifi_nm -- --ignored`
#[test]
#[ignore]
fn real_network_manager_read_only() {
    let mut nm = NetworkManager::connect().unwrap();
    let list = nm.list().unwrap();
    let kinds: Vec<String> = list.iter().map(|s| format!("{:?}/admin={}", s.security, s.needs_admin)).collect();
    eprintln!("{} Wi-Fi connections: {kinds:?}; adding needs admin: {}", list.len(), nm.add_needs_admin());
}

/// Not run by default: adds a profile for a made-up network to the real NetworkManager,
/// reads its password back, changes it and removes it again.
#[test]
#[ignore]
fn real_network_manager_roundtrip() {
    let mut nm = NetworkManager::connect().unwrap();
    let tag = rootvault_core::encoding::hex(&rootvault_core::crypto::random::<4>());
    let net = Network { name: format!("rootvault-selftest-{tag}"), ssid: format!("rootvault-selftest-{tag}"), security: Security::Wpa, password: Zeroizing::new("selftest-1".into()), hidden: false };
    let id = nm.add(&net).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let saved = nm.list().unwrap().into_iter().find(|s| s.id == id).unwrap();
        assert_eq!((saved.ssid.as_str(), saved.security, saved.needs_admin), (net.ssid.as_str(), Some(Security::Wpa), false));
        assert_eq!(*nm.password(&saved).unwrap(), "selftest-1");
        let changed = Network { security: Security::Wpa3, password: Zeroizing::new("selftest-2".into()), hidden: true, ..net.clone() };
        nm.update(&id, &changed).unwrap();
        let saved = nm.list().unwrap().into_iter().find(|s| s.id == id).unwrap();
        assert_eq!((saved.security, saved.hidden), (Some(Security::Wpa3), true));
        assert_eq!(*nm.password(&saved).unwrap(), "selftest-2");
    }));
    nm.remove(&id).unwrap();
    assert!(nm.list().unwrap().iter().all(|s| s.id != id), "removed again");
    if let Err(p) = result {
        std::panic::resume_unwind(p);
    }
}
