//! A stand-in NetworkManager for GUI tests of the Wi-Fi sync. It takes the bus named in
//! `ROOTVAULT_WIFI_DBUS` (give the app the same variable), starts with two networks
//! ("Home", only for this user, and "Library", for all users: asks for an administrator)
//! and writes its connections to the file given as the first argument after every change.
//!
//! `cargo run -p rootvault-desktop --example mock_nm -- /tmp/nm-state.txt`

#[path = "../tests/support/mock_nm.rs"]
mod mock_nm;

use std::fmt::Write as _;

fn main() {
    let out = std::env::args().nth(1).expect("usage: mock_nm STATE-FILE");
    let addr = std::env::var("ROOTVAULT_WIFI_DBUS").expect("set ROOTVAULT_WIFI_DBUS to a bus address");
    let state = mock_nm::shared(&[("own", "yes"), ("system", "auth")]);
    {
        let mut st = state.lock().unwrap();
        let user = std::env::var("USER").unwrap_or_default();
        st.conns.insert(1, mock_nm::wifi("11111111-1111-4111-8111-111111111111", "Home", "home-net", Some("wpa-psk"), "home-secret", Some(&user)));
        st.conns.insert(2, mock_nm::wifi("22222222-2222-4222-8222-222222222222", "Library", "library", Some("wpa-psk"), "library-secret", None));
        st.next = 2;
    }
    let builder = zbus::blocking::connection::Builder::address(addr.as_str()).unwrap().name("org.freedesktop.NetworkManager").unwrap();
    let _conn = mock_nm::serve(builder, state.clone()).unwrap();
    eprintln!("mock NetworkManager on {addr}");
    let mut last = String::new();
    loop {
        let mut text = String::new();
        {
            let st = state.lock().unwrap();
            for (n, s) in &st.conns {
                let get = |sec: &str, key: &str| s.get(sec).and_then(|m| m.get(key)).and_then(|v| v.try_clone().ok()).and_then(|v| String::try_from(v).ok()).unwrap_or_default();
                let ssid = s["802-11-wireless"].get("ssid").and_then(|v| v.try_clone().ok()).and_then(|v| Vec::<u8>::try_from(v).ok()).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
                let _ = writeln!(text, "{n}\t{}\t{ssid}\t{}\t{}", get("connection", "id"), get("802-11-wireless-security", "key-mgmt"), get("802-11-wireless-security", "psk"));
            }
            let _ = writeln!(text, "log: {}", st.log.join(", "));
        }
        if text != last {
            std::fs::write(&out, &text).unwrap();
            last = text;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
}
