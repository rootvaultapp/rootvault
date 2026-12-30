use super::*;

fn net(ssid: &str, security: Security, password: &str) -> Network {
    Network { name: ssid.into(), ssid: ssid.into(), security, password: Zeroizing::new(password.into()), hidden: false }
}

#[test]
fn profiles_say_what_the_vault_says() {
    let key = "0123456789abcdef".repeat(4);
    for (security, password, kind) in [
        (Security::Open, "", None),
        (Security::EnhancedOpen, "", None),
        (Security::Wep, "abcde", Some("networkKey")),
        (Security::Wep, "0123456789", Some("networkKey")),
        (Security::Wpa, "pass & <word>", Some("passPhrase")),
        (Security::Wpa, key.as_str(), Some("networkKey")),
        (Security::Wpa3, "12345678", Some("passPhrase")),
    ] {
        let mut n = net("Café <1> & \"2\"", security, password);
        n.hidden = security == Security::Wpa3;
        let xml = profile(&n.ssid, &n, None).unwrap();
        assert_eq!(parse(&xml), (n.ssid.clone(), Some(security), n.hidden), "{}", *xml);
        assert_eq!(element(&xml, "name"), Some("Café &lt;1&gt; &amp; &quot;2&quot;"));
        assert_eq!((element(&xml, "keyType"), element(&xml, "connectionMode")), (kind, Some("auto")));
        assert_eq!(element(&xml, "keyMaterial").is_some(), security.has_password());
    }
    assert!(profile("a", &net("a", Security::Wpa, "pass & <word>"), None).unwrap().contains("<keyMaterial>pass &amp; &lt;word&gt;<"));
}

#[test]
fn what_windows_refuses_is_said_before() {
    for (n, why) in [
        (net("a", Security::Wpa, "short"), "8 to 63"),
        (net("a", Security::Wpa, "Schlüsselbund"), "umlauts"),
        (net("a", Security::Wpa3, &"0".repeat(64)), "8 to 63"),
        (net("a", Security::Wep, "abc"), "WEP"),
        (net(&"a".repeat(33), Security::Open, ""), "32 bytes"),
        (net("a\nb", Security::Open, ""), "control"),
    ] {
        assert!(profile("a", &n, None).unwrap_err().contains(why), "{why}");
    }
}

#[test]
fn a_change_keeps_what_the_user_chose_in_windows() {
    let old = "<WLANProfile><name>x</name><connectionMode>manual</connectionMode><autoSwitch>true</autoSwitch>\
        <MacRandomization xmlns=\"v3\"><enableRandomization>true</enableRandomization></MacRandomization></WLANProfile>";
    let xml = profile("x", &net("home", Security::Wpa, "12345678"), Some(old)).unwrap();
    assert_eq!(element(&xml, "connectionMode"), Some("manual"));
    assert!(xml.contains("<autoSwitch>true</autoSwitch><MSM>"));
    assert!(xml.ends_with("</MSM><MacRandomization xmlns=\"v3\"><enableRandomization>true</enableRandomization></MacRandomization></WLANProfile>"));
}

#[test]
fn other_kinds_are_not_touched() {
    let eap = "<SSIDConfig><SSID><hex>61</hex><name>a</name></SSID></SSIDConfig><connectionType>ESS</connectionType><authentication>WPA2</authentication><encryption>AES</encryption><useOneX>true</useOneX>";
    assert_eq!(parse(eap), ("a".into(), None, false));
    assert_eq!(parse(&eap.replace("true", "false").replace(">WPA2<", ">WPA2PSK<")).1, Some(Security::Wpa));
    assert_eq!(parse(&eap.replace("true", "false").replace(">WPA2<", ">WPA2PSK<").replace("ESS", "IBSS")).1, None);
    assert_eq!(parse("not a profile"), (String::new(), None, false));
    assert_eq!(parse("<SSID><hex>zz</hex></SSID><authentication>open</authentication>").1, None);
}

/// Windows itself, with a made-up network that only this user has and that never connects by
/// itself. Needs a Wi-Fi adapter. It reads no password, and changes nothing else.
#[test]
#[ignore = "changes the list of Wi-Fi networks of this computer for a moment (ROOTVAULT_TEST_WLAN=1)"]
fn windows_keeps_a_network() {
    if std::env::var("ROOTVAULT_TEST_WLAN").as_deref() != Ok("1") {
        return;
    }
    const NAME: &str = "Rootvault made-up test network";
    let mut w = Wlan::connect().unwrap();
    let find = |w: &mut Wlan| w.list().unwrap().into_iter().find(|s| s.ssid == NAME);
    let before = w.list().unwrap().len();
    assert!(find(&mut w).is_none(), "left over from another run");
    let (adapter, guid) = w.adapters.first_key_value().map(|(a, g)| (a.clone(), *g)).unwrap();
    let id = format!("{adapter}/{NAME}");
    let mut n = net(NAME, Security::Wpa, "made-up-key-1");
    let manual = Some("<connectionMode>manual</connectionMode>");
    w.write(&guid, &profile(NAME, &n, manual).unwrap(), false).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let s = find(&mut w).unwrap();
        assert!(!s.needs_admin && s.id == id && s.security == Some(Security::Wpa) && !s.hidden);
        assert_eq!(w.write(&guid, &profile(NAME, &n, manual).unwrap(), false), failed(ERROR_ALREADY_EXISTS));
        (n.hidden, n.password) = (true, Zeroizing::new("made-up-key-2".into()));
        w.update(&id, &n).unwrap();
        assert!(find(&mut w).unwrap().hidden);
        assert_eq!(element(&w.read(&guid, NAME).unwrap(), "connectionMode"), Some("manual"));
    }));
    w.remove(&id).unwrap();
    assert!(find(&mut w).is_none() && w.list().unwrap().len() == before);
    result.unwrap();
}
