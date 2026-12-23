use super::*;
use crate::hlc::Hlc;

fn setup() -> (VaultState, Clock) {
    (VaultState::empty("a", Hlc::ZERO), Clock::new([1; 8], Hlc::ZERO))
}

fn wifi(st: &mut VaultState, c: &mut Clock) -> String {
    let fields = vec![(None, "Network".to_string(), FieldKind::Text), (None, "Password".to_string(), FieldKind::Secret)];
    st.add_template(c, "Wi-Fi", &fields).unwrap()
}

#[test]
fn round_trip_into_another_vault() {
    let (mut a, mut ca) = setup();
    let id = wifi(&mut a, &mut ca);
    let json = a.share_types(&[&id]).unwrap().to_json();
    assert!(json.starts_with("{\n  \"format\": \"rootvault-item-types\",\n  \"v\": 1,"), "{json}");
    assert!(!json.contains(&id), "vault ids stay out of the file");

    let (mut b, mut cb) = setup();
    let r = b.import_types(&mut cb, &parse_shared(json.as_bytes()).unwrap()).unwrap();
    assert_eq!(r.added, ["Wi-Fi"]);
    let t = b.resolve_template("wi-fi").unwrap();
    assert!(!t.builtin);
    assert_eq!(t.fields.iter().map(|f| (f.label.as_str(), f.kind)).collect::<Vec<_>>(), [("Network", FieldKind::Text), ("Password", FieldKind::Secret)]);

    // Importing again finds the same type.
    let r = b.import_types(&mut cb, &parse_shared(json.as_bytes()).unwrap()).unwrap();
    assert_eq!((r.added.len(), r.existing.as_slice()), (0, ["Wi-Fi".to_string()].as_slice()));
    assert_eq!(b.all_templates().iter().filter(|t| !t.builtin).count(), 1);
}

#[test]
fn password_check_setting_travels() {
    let (mut a, mut ca) = setup();
    let id = wifi(&mut a, &mut ca);
    assert!(!a.share_types(&[&id]).unwrap().to_json().contains("check_passwords"), "the default is left out, so older builds read the file");
    a.set_type_check(&mut ca, &id, false).unwrap();
    let json = a.share_types(&[&id]).unwrap().to_json();
    assert!(json.contains("\"check_passwords\": false"), "{json}");
    let (mut b, mut cb) = setup();
    b.import_types(&mut cb, &parse_shared(json.as_bytes()).unwrap()).unwrap();
    assert!(!b.resolve_template("Wi-Fi").unwrap().check_passwords);
}

#[test]
fn taken_name_gets_a_number() {
    let (mut st, mut c) = setup();
    wifi(&mut st, &mut c);
    let other = SharedTypes::new(vec![SharedType { name: "wi-fi".into(), fields: vec![SharedField { label: "SSID".into(), kind: FieldKind::Text }], check_passwords: true }]);
    let r = st.import_types(&mut c, &other).unwrap();
    assert_eq!(r.renamed, [("wi-fi".to_string(), "wi-fi (2)".to_string())]);
    let r = st.import_types(&mut c, &other).unwrap();
    assert_eq!(r.renamed[0].1, "wi-fi (3)");
    // A built-in name is taken too.
    let login = SharedTypes::new(vec![SharedType { name: "Login".into(), fields: vec![SharedField { label: "User".into(), kind: FieldKind::Text }], check_passwords: true }]);
    assert_eq!(st.import_types(&mut c, &login).unwrap().renamed[0].1, "Login (2)");
    // A long name is shortened to fit the suffix.
    let long = "x".repeat(64);
    let mut t = other.clone();
    t.types[0].name = long.clone();
    st.import_types(&mut c, &t).unwrap();
    t.types[0].fields[0].kind = FieldKind::Secret;
    let r = st.import_types(&mut c, &t).unwrap();
    assert_eq!(r.renamed[0].1, format!("{} (2)", "x".repeat(60)));
}

#[test]
fn builtin_types_can_be_shared() {
    let (mut st, mut c) = setup();
    let file = st.share_types(&["login"]).unwrap();
    assert_eq!(file.types[0].name, "Login");
    // Importing it into a vault that has the built-in finds it there.
    assert_eq!(st.import_types(&mut c, &file).unwrap().existing, ["Login"]);
}

#[test]
fn invalid_file_changes_nothing() {
    let (mut st, mut c) = setup();
    let mut file = SharedTypes::new(vec![
        SharedType { name: "Good".into(), fields: vec![SharedField { label: "A".into(), kind: FieldKind::Text }], check_passwords: true },
        SharedType { name: "Bad".into(), fields: vec![], check_passwords: true },
    ]);
    let before = st.all_templates();
    let timestamp = c.last;
    let e = st.import_types(&mut c, &file).unwrap_err();
    assert!(e.to_string().contains("\"Bad\""), "{e}");
    assert_eq!(st.all_templates(), before);
    assert_eq!(c.last, timestamp);
    file.types.pop();
    assert_eq!(st.import_types(&mut c, &file).unwrap().added, ["Good"]);
}

#[test]
fn parse_forms_and_errors() {
    let one = br#"{"name": "Router", "fields": [{"label": "Admin password", "kind": "secret"}]}"#;
    let f = parse_shared(one).unwrap();
    assert_eq!((f.types.len(), f.types[0].fields[0].kind), (1, FieldKind::Secret));
    let bom = "\u{feff}{\"format\":\"rootvault-item-types\",\"v\":1,\"types\":[]}";
    assert!(parse_shared(bom.as_bytes()).unwrap().types.is_empty());

    let kind = br#"{"format":"rootvault-item-types","v":1,"types":[{"name":"X","fields":[{"label":"A","kind":"colour"}]}]}"#;
    assert!(parse_shared(kind).unwrap_err().to_string().contains("colour"));
    let newer = br#"{"format":"rootvault-item-types","v":2,"types":[]}"#;
    assert!(parse_shared(newer).unwrap_err().to_string().contains("newer"));
    let other = br#"{"format":"something-else","v":1,"types":[]}"#;
    assert!(parse_shared(other).is_err());
    assert!(parse_shared(b"not json").is_err());
    // A vault export (which holds secrets) is not an item-type file.
    assert!(parse_shared(br#"{"format":"rootvault-export","items":[],"v":1}"#).is_err());
}

#[test]
fn file_names() {
    assert_eq!(share_file_name("Wi-Fi"), "Wi-Fi.rootvault-type.json");
    assert_eq!(share_file_name("a/b: c?"), "a-b- c-.rootvault-type.json");
    assert_eq!(share_file_name(" .. "), "item-type.rootvault-type.json");
}
