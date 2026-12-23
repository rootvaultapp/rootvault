use super::*;

fn net(security: Security, pw: &str) -> Network {
    Network { name: "N".into(), ssid: "n".into(), security, password: Zeroizing::new(pw.into()), hidden: false }
}

#[test]
fn uuids_are_version_4() {
    let u = new_uuid();
    assert_eq!(u.len(), 36);
    assert_eq!(u.as_bytes()[14], b'4');
    assert!(matches!(u.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
    assert_ne!(u, new_uuid());
}

#[test]
fn wep_keys() {
    assert_eq!(wep_key_type("abcde"), 1);
    assert_eq!(wep_key_type("0123456789"), 1);
    assert_eq!(wep_key_type("0123456789abcdef0123456789"), 1);
    assert_eq!(wep_key_type("a longer passphrase"), 2);
    let s = security_section(&net(Security::Wep, "abcde"), None).unwrap();
    assert_eq!(String::try_from(s["key-mgmt"].try_clone().unwrap()).unwrap(), "none");
    assert_eq!(String::try_from(s["wep-key0"].try_clone().unwrap()).unwrap(), "abcde");
}

#[test]
fn security_sections() {
    assert!(security_section(&net(Security::Open, ""), None).is_none());
    let s = security_section(&net(Security::EnhancedOpen, ""), None).unwrap();
    assert_eq!(String::try_from(s["key-mgmt"].try_clone().unwrap()).unwrap(), "owe");
    assert!(!s.contains_key("psk"));
    // A password kept by the user's secret agent stays there; "ask every time" does not.
    let old: HashMap<String, OwnedValue> = HashMap::from([("psk-flags".to_string(), ov(1u32))]);
    let s = security_section(&net(Security::Wpa, "pw"), Some(&old)).unwrap();
    assert_eq!(u32::try_from(&s["psk-flags"]).unwrap(), 1);
    let old: HashMap<String, OwnedValue> = HashMap::from([("psk-flags".to_string(), ov(2u32))]);
    let s = security_section(&net(Security::Wpa3, "pw"), Some(&old)).unwrap();
    assert!(!s.contains_key("psk-flags"));
    assert_eq!(String::try_from(s["key-mgmt"].try_clone().unwrap()).unwrap(), "sae");
}

#[test]
fn non_utf8_ssids_are_not_synced() {
    let mut s: Settings = HashMap::new();
    s.insert("connection".into(), HashMap::from([("type".to_string(), ov(WIRELESS)), ("uuid".to_string(), ov("u")), ("id".to_string(), ov("x"))]));
    s.insert(WIRELESS.into(), HashMap::from([("ssid".to_string(), ov(vec![0xffu8, 0xfe]))]));
    let (_, saved) = parse(&s).unwrap();
    assert_eq!(saved.security, None);
}
