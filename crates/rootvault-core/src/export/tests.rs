use super::*;
use crate::crypto::KdfProfile;
use crate::hlc::Hlc;

fn clock() -> Clock {
    Clock::new([1; 8], Hlc::ZERO)
}

fn vault() -> (VaultState, Clock) {
    (VaultState::empty("a", Hlc::ZERO), clock())
}

fn titles(st: &VaultState) -> Vec<String> {
    let mut v: Vec<String> = st.search("", false).iter().map(|(_, i)| i.title.val.clone()).collect();
    v.sort();
    v
}

#[test]
fn csv_roundtrip_with_quotes_and_newlines() {
    let rows = vec![vec!["a".to_string(), "b,c".into(), "say \"hi\"".into()], vec!["multi\nline".into(), String::new(), "x".into()]];
    assert_eq!(csv_parse(&csv_write(&rows)), rows);
    assert_eq!(csv_parse("a,b\nc,d"), vec![vec!["a", "b"], vec!["c", "d"]]);
}

#[test]
fn rootvault_json_csv_and_container_round_trip() {
    let (mut st, mut c) = vault();
    let id = st.add_item(&mut c, "login", "GitHub").unwrap();
    st.set_value(&mut c, &id, "username", "alice", None).unwrap();
    st.set_value(&mut c, &id, "password", "hunter2", None).unwrap();
    st.set_value(&mut c, &id, "Recovery code", "1234", Some(FieldKind::Secret)).unwrap();
    st.set_item_tags(&mut c, &id, &["Work".into()]).unwrap();
    let t = st.add_template(&mut c, "Wifi", &[(None, "SSID".into(), FieldKind::Text), (None, "Password".into(), FieldKind::Secret)]).unwrap();
    st.set_type_check(&mut c, &t, false).unwrap();
    let w = st.add_item(&mut c, &t, "Home").unwrap();
    st.set_value(&mut c, &w, "SSID", "net", None).unwrap();
    st.set_archived(&mut c, &w, true).unwrap();
    let gone = st.add_item(&mut c, "note", "Trashed").unwrap();
    st.delete_item(&mut c, &gone).unwrap();

    let ids = st.export_selection("", None).unwrap();
    assert_eq!(ids.len(), 2, "the trash is not exported");
    let file = st.export(&ids).unwrap();
    let cost = KdfProfile::insecure_test().unlock;

    for (format, pass) in [(ExportFormat::Json, None), (ExportFormat::Encrypted, Some(b"pass".as_slice()))] {
        let (bytes, _) = encode(&file, format, pass, cost).unwrap();
        assert_eq!(is_encrypted(&bytes), pass.is_some());
        if pass.is_some() {
            assert!(!String::from_utf8_lossy(&bytes).contains("hunter2"));
            assert!(matches!(read(&bytes, Some(b"wrong")), Err(Error::WrongPassword)));
        }
        let (back, src) = read(&bytes, pass).unwrap();
        assert_eq!(src, Source::Rootvault);
        let (mut other, mut c2) = vault();
        let r = other.import(&mut c2, &back).unwrap();
        assert_eq!((r.added, r.new_types, r.new_tags), (2, 1, 1));
        assert!(!other.resolve_template("Wifi").unwrap().check_passwords);
        let gid = other.resolve_item("GitHub", false).unwrap();
        let g = other.item(&gid).unwrap();
        assert_eq!(g.field("password").unwrap().value, "hunter2");
        assert_eq!(g.field("c_recovery_code").unwrap().kind, FieldKind::Secret);
        assert_eq!(other.tag_name(&g.tags.val[0]), Some("Work"));
        assert!(other.archived_items().iter().any(|(_, i)| i.title.val == "Home"));
        // Importing the same file again adds nothing.
        let r = other.import(&mut c2, &back).unwrap();
        assert_eq!((r.added, r.duplicates), (0, 2));
    }

    let (csv, r) = encode(&file, ExportFormat::Csv, None, cost).unwrap();
    assert_eq!(r.dropped_fields, 2, "the custom field and the Wifi SSID do not fit in CSV");
    let (back, src) = read(&csv, None).unwrap();
    assert_eq!(src, Source::RootvaultCsv);
    let (mut other, mut c2) = vault();
    other.import(&mut c2, &back).unwrap();
    assert_eq!(titles(&other), vec!["GitHub"], "Home stays archived");
}

#[test]
fn bitwarden_json() {
    let j = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[
      {"type":1,"name":"Mail","folderId":"f1","favorite":true,"notes":"n","fields":[{"name":"PIN","value":"42","type":1}],
       "login":{"username":"bob","password":"pw","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://mail.example"},{"uri":"https://webmail.example"}]}},
      {"type":2,"name":"Secret note","notes":"text"},
      {"type":3,"name":"Visa","card":{"cardholderName":"Bob","number":"4111","expMonth":"3","expYear":"2029","code":"123"}},
      {"type":4,"name":"Me","identity":{"firstName":"Bob","address1":"Street 1","address2":"Flat 2","ssn":"999"}}]}"#;
    let (f, src) = read(j.as_bytes(), None).unwrap();
    assert_eq!(src, Source::Bitwarden);
    let (mut st, mut c) = vault();
    let r = st.import(&mut c, &f).unwrap();
    assert_eq!(r.added, 4);
    let m = st.item(&st.resolve_item("Mail", false).unwrap()).unwrap().clone();
    assert_eq!(m.field("username").unwrap().value, "bob");
    assert_eq!(m.field("url").unwrap().value, "https://mail.example");
    assert!(m.live_fields().iter().any(|(_, f)| f.label == "Website 2" && f.value == "https://webmail.example"));
    assert_eq!(m.field("c_pin").unwrap().kind, FieldKind::Secret);
    let tags: Vec<&str> = m.tags.val.iter().filter_map(|t| st.tag_name(t)).collect();
    assert!(tags.contains(&"Work") && tags.contains(&"Favorite"));
    let v = st.item(&st.resolve_item("Visa", false).unwrap()).unwrap();
    assert_eq!(v.template, "card");
    assert_eq!(v.field("expiry").unwrap().value, "03/29");
    let me = st.item(&st.resolve_item("Me", false).unwrap()).unwrap();
    assert_eq!(me.field("address").unwrap().value, "Street 1\nFlat 2");

    assert!(read(br#"{"encrypted":true,"items":[]}"#, None).is_err());
}

#[test]
fn bitwarden_and_keepass_csv() {
    let bw = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
              Work,1,login,Example,,\"code: 7\",0,https://ex.example,al,pw,\n,,note,Memo,hello,,0,,,,\n";
    let (f, src) = read(bw.as_bytes(), None).unwrap();
    assert_eq!(src, Source::BitwardenCsv);
    assert_eq!(f.items.len(), 2);
    assert_eq!(f.items[0].get("password"), "pw");
    assert_eq!(f.items[1].kind, "note");

    let kp = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n\"Root/Banking\",\"Bank\",\"me\",\"s3cret\",\"https://bank.example\",\"\",\"\"\n\"Root\",\"Top\",\"u\",\"p\",\"\",\"\",\"\"\n";
    let (f, src) = read(kp.as_bytes(), None).unwrap();
    assert_eq!(src, Source::KeePassCsv);
    assert_eq!(f.items[0].tags, vec!["Banking"]);
    assert!(f.items[1].tags.is_empty(), "the root group is no tag");
}

#[test]
fn keepass_xml() {
    let x = r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile><Root><Group><Name>Root</Name>
  <Entry><String><Key>Title</Key><Value>Top &amp; more</Value></String><String><Key>Password</Key><Value ProtectInMemory="True">pw</Value></String></Entry>
  <Group><Name>Email</Name>
    <Entry><String><Key>Title</Key><Value>Mail</Value></String><String><Key>UserName</Key><Value>me</Value></String>
      <String><Key>Recovery</Key><Value ProtectInMemory="True">r3c</Value></String>
      <History><Entry><String><Key>Title</Key><Value>Old title</Value></String></Entry></History></Entry>
  </Group>
  <Group><Name>Recycle Bin</Name><Entry><String><Key>Title</Key><Value>Deleted</Value></String></Entry></Group>
</Group></Root></KeePassFile>"#;
    let (f, src) = read(x.as_bytes(), None).unwrap();
    assert_eq!(src, Source::KeePassXml);
    let t: Vec<&str> = f.items.iter().map(|i| i.title.as_str()).collect();
    assert_eq!(t, vec!["Top & more", "Mail"], "no history entries, no recycle bin");
    assert_eq!(f.items[1].tags, vec!["Email"]);
    assert!(f.items[1].fields.iter().any(|x| x.label == "Recovery" && x.kind == FieldKind::Secret));
}

#[test]
fn formats_preserve_long_titles_and_field_whitespace() {
    let title = format!("  {} \t", "é".repeat(240));
    for password in [" \t\r\n", " secret \r\n\n"] {
        let file = ExportFile {
            format: FORMAT.into(),
            v: 1,
            items: vec![ExportItem {
                kind: "login".into(),
                title: title.clone(),
                fields: vec![
                    ExportField { key: "password".into(), label: "Password".into(), kind: FieldKind::Secret, value: password.into() },
                    ExportField { key: "notes".into(), label: "Notes".into(), kind: FieldKind::Multiline, value: " line \r\n\n".into() },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        let cost = KdfProfile::insecure_test().unlock;
        for (format, pass) in [(ExportFormat::Json, None), (ExportFormat::Csv, None), (ExportFormat::Encrypted, Some(b"pass".as_slice()))] {
            let (bytes, _) = encode(&file, format, pass, cost).unwrap();
            let (decoded, _) = read(&bytes, pass).unwrap();
            let (mut state, mut clock) = vault();
            assert_eq!(state.import(&mut clock, &decoded).unwrap().added, 1);
            let restored = state.items.values().next().unwrap();
            assert_eq!(restored.title.val, title);
            assert_eq!(restored.field("password").unwrap().value, password);
            assert_eq!(restored.field("notes").unwrap().value, " line \r\n\n");
        }
    }

    let (bw, _) = read(br#"{"items":[{"name":" Title ","type":1,"notes":" n \n","login":{"password":" \r\n"}}]}"#, None).unwrap();
    assert_eq!(bw.items[0].get("password"), " \r\n");
    assert_eq!(bw.items[0].get("notes"), " n \n");
    let (kp, _) = read(b"<KeePassFile><Entry><String><Key>Password</Key><Value><![CDATA[ \r\n]]></Value></String></Entry></KeePassFile>", None).unwrap();
    assert_eq!(kp.items[0].get("password"), " \r\n");
}

#[test]
fn blank_import_title_uses_website_fallback() {
    let (file, _) = read(br#"{"items":[{"name":"   ","type":1,"login":{"uris":[{"uri":"https://example.org/login"}]}}]}"#, None).unwrap();
    let (mut state, mut clock) = vault();
    state.import(&mut clock, &file).unwrap();
    assert_eq!(state.items.values().next().unwrap().title.val, "example.org");
}

#[test]
fn duplicate_detection_uses_converted_field_kind_and_identity() {
    let (mut source, mut c) = vault();
    let id = source.add_item(&mut c, "login", "Example").unwrap();
    source.set_value(&mut c, &id, "password", "same", None).unwrap();
    source.items.get_mut(&id).unwrap().set_field("c_password", Field {
        label: "Password".into(), kind: FieldKind::Secret, order: 100, value: "same".into(),
    }, c.tick());
    let mut file = source.export(&[id]).unwrap();
    let (bytes, _) = encode(&file, ExportFormat::Json, None, KdfProfile::insecure_test().unlock).unwrap();
    let (decoded, _) = read(&bytes, None).unwrap();
    let (mut restored, mut c) = vault();
    assert_eq!(restored.import(&mut c, &decoded).unwrap().added, 1);
    let restored_item = restored.items.values().next().unwrap();
    assert_eq!(restored_item.field("password").unwrap().value, "same");
    assert_eq!(restored_item.field("c_password").unwrap().value, "same");

    // Same title and field values, different kind.
    file.items[0].fields[1].kind = FieldKind::Text;
    assert_eq!(restored.import(&mut c, &file).unwrap().added, 1);

    // Reimporting an invalid TOTP compares the secret fallback that was actually saved.
    file.items[0].fields.push(ExportField { key: "totp".into(), kind: FieldKind::Totp, label: "One-time code".into(), value: "!".into() });
    let first = restored.import(&mut c, &file).unwrap();
    assert_eq!((first.added, first.adjusted), (1, 1));
    let repeat = restored.import(&mut c, &file).unwrap();
    assert_eq!((repeat.added, repeat.duplicates, repeat.adjusted), (0, 1, 0));
}

#[test]
fn rejects_partial_csv_xml_and_rolls_back_invalid_batch() {
    for input in [
        "type,title,password\nlogin,Good,pw\nlogin,Partial,\"open",
        "type,title,password\nlogin,Good,pw\nlogin,Partial",
        "type,title,password\nlogin,Good,pw\nlogin,Partial,\"closed\"garbage",
        "<KeePassFile><Root><Entry></Entry></Root>",
        "<KeePassFile><Root><Entry></Entry></Other></KeePassFile>",
        "<KeePassFile/><KeePassFile/>",
    ] {
        assert!(read(input.as_bytes(), None).is_err(), "{input}");
    }
    let (mut file, _) = read(b"type,title,password\nlogin,Good,pw\nlogin,Duplicate,pw", None).unwrap();
    let duplicate = file.items[1].fields[0].clone();
    file.items[1].fields.push(duplicate);
    let (mut state, mut c) = vault();
    let before = c.last;
    assert!(state.import(&mut c, &file).is_err());
    assert!(state.items.is_empty());
    assert_eq!(c.last, before);
}
