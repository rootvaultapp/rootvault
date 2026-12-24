use super::*;
use crate::crypto::KdfProfile;
use crate::flows::{self, AddVault, Added, UnlockChoice};
use crate::model::{PageMatch, PageRule};
use crate::store::StoreSpec;

fn open_vault(dir: &Path) -> Session {
    let home = Home::new(dir.join("home"));
    let mut app = flows::setup(&home, KdfProfile::insecure_test(), UnlockChoice::Separate, b"pin", false).unwrap();
    let Added::Created(mut s, _) = flows::add_vault(&mut app, AddVault::Create { store: &StoreSpec::local(&dir.join("store")).unwrap(), name: "Personal" }, "Laptop", b"pw").unwrap() else {
        unreachable!()
    };
    s.edit(|st, clk| {
        let id = st.add_item(clk, "login", "Example Mail")?;
        st.set_value(clk, &id, "username", "alice", None)?;
        st.set_value(clk, &id, "password", "hunter2", None)?;
        st.set_value(clk, &id, "url", "https://mail.example.com/login", None)?;
        st.set_value(clk, &id, "totp", "JBSWY3DPEHPK3PXP", None)?;
        let id = st.add_item(clk, "login", "Bank")?;
        st.set_value(clk, &id, "email", "alice@example.org", None)?;
        st.set_value(clk, &id, "password", "s3cret", None)?;
        st.set_value(clk, &id, "url", "https://bank.example.net", None)?;
        st.set_page_rule(clk, &id, Some(PageRule { matching: PageMatch::Prefix, pattern: "https://bank.example.net/online/".into() }))?;
        let id = st.add_item(clk, "login", "Old example")?;
        st.set_value(clk, &id, "username", "old", None)?;
        st.set_value(clk, &id, "password", "x", None)?;
        st.set_value(clk, &id, "url", "https://example.com", None)?;
        st.set_archived(clk, &id, true)?;
        let id = st.add_item(clk, "note", "Example note")?;
        st.set_value(clk, &id, "notes", "https://example.com", None)?;
        Ok(())
    })
    .unwrap();
    s
}

fn id_of(st: &VaultState, title: &str) -> String {
    st.items.iter().find(|(_, i)| i.title.val == title).map(|(id, _)| id.clone()).unwrap()
}

#[test]
fn framing() {
    let mut buf = Vec::new();
    write_message(&mut buf, br#"{"id":1}"#).unwrap();
    assert_eq!(&buf[..4], &8u32.to_ne_bytes());
    let mut r = &buf[..];
    assert_eq!(&**read_message(&mut r).unwrap().unwrap(), br#"{"id":1}"#);
    assert!(read_message(&mut r).unwrap().is_none(), "clean end");

    let mut big = ((MAX_MESSAGE + 1) as u32).to_ne_bytes().to_vec();
    big.extend_from_slice(b"xx");
    assert!(read_message(&mut &big[..]).is_err(), "too large");
    assert!(read_message(&mut &[1u8, 0][..]).unwrap().is_none() || cfg!(target_endian = "big"));
    assert!(write_message(&mut Vec::new(), &vec![b' '; MAX_MESSAGE + 1]).is_err());
}

#[test]
fn pairing_list_and_code() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    let key = "ab".repeat(32);
    let client = "0123456789abcdef0123456789abcdef";
    let mut list = PairedBrowsers::load(&home);
    assert!(list.browsers.is_empty());
    assert!(list.add("short", &key, "x").is_err());
    assert!(list.add(client, "abcd", "x").is_err());
    list.add(client, &key, "Firefox\non laptop").unwrap();
    list.save(&home).unwrap();
    let list = PairedBrowsers::load(&home);
    assert_eq!(list.browsers[0].name, "Firefox on laptop");
    assert!(!std::fs::read_to_string(dir.path().join("browsers.json")).unwrap().contains(&key), "only the hash is stored");
    assert!(list.verify(client, &key).is_some());
    assert!(list.verify(client, &"cd".repeat(32)).is_none());
    assert!(list.verify("fedcba9876543210fedcba9876543210", &key).is_none());

    // The extension computes the same code with WebCrypto (browser/src/pairing.ts).
    let code = pairing_code(&"00".repeat(32)).unwrap();
    assert_eq!((code.emojis.concat().as_str(), code.letters.as_str()), KNOWN_CODE);
    assert_eq!(pairing_code("zz"), None);
}

/// `pairing_code` of 32 zero bytes; the extension's unit test checks the same value.
const KNOWN_CODE: (&str, &str) = ("🛵🎡🍇🧩🐸🧪🎉🐢🥑", "HXZDE-PSFKR-YBNJN");

/// The extension keeps its own copy of the emoji palette; it must be the core's, in order.
#[test]
fn extension_palette_is_the_cores() {
    let ts = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../browser/src/palette.ts")).unwrap();
    let list = &ts[ts.find("= [").unwrap()..ts.rfind("];").unwrap()];
    let ext: Vec<&str> = list.split('"').skip(1).step_by(2).collect();
    assert_eq!(ext, crate::pairing::PALETTE);
}

#[test]
fn vault_requests() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open_vault(dir.path());
    let st = s.state().unwrap().clone();
    let mail = id_of(&st, "Example Mail");
    let bank = id_of(&st, "Bank");

    let m = matches(&st, "https://www.example.com/");
    assert_eq!(m.logins.iter().map(|l| l.title.as_str()).collect::<Vec<_>>(), ["Example Mail"], "archived and notes are not offered");
    assert!(m.logins[0].totp && m.logins[0].fits && !m.more);
    assert_eq!(m.logins[0].username, "alice");
    assert!(matches(&st, "https://bank.example.net/").logins.is_empty(), "page rule");
    let b = matches(&st, "https://bank.example.net/online/start");
    assert_eq!(b.logins[0].username, "alice@example.org", "email when no user name");

    let found = search(&st, "example", None);
    assert_eq!(found.logins.iter().map(|l| l.title.as_str()).collect::<Vec<_>>(), ["Bank", "Example Mail"]);

    let v = fill_values(&st, &mail, "https://evil.net/").unwrap();
    assert!(!v.fits && &*v.password.0 == "hunter2");
    assert!(fill_values(&st, &id_of(&st, "Example note"), "https://example.com").is_err(), "not a login");
    assert_eq!(totp_code(&st, &mail).unwrap().0.len(), 6);
    assert!(totp_code(&st, &bank).is_err());
    assert_eq!(&*copy_value(&st, &bank, CopyField::Username).unwrap(), "alice@example.org");

    assert_eq!(save_check(&st, "https://mail.example.com/x", "alice", "hunter2").unwrap(), SaveCheck::Same { item: mail.clone() });
    assert_eq!(save_check(&st, "https://example.com/x", "alice", "new").unwrap(), SaveCheck::Update { item: mail.clone(), title: "Example Mail".into() });
    assert_eq!(save_check(&st, "https://shop.example.org/x", "bob", "pw").unwrap(), SaveCheck::New { title: "shop.example.org".into() });
    assert!(save_check(&st, "https://shop.example.org/x", "bob", "").is_err());

    save(&mut s, "https://example.com/x", "alice", "new", Some(&mail)).unwrap();
    let id = save(&mut s, "http://shop.example.org:8080/login?next=/", "bob", "pw", None).unwrap();
    let st = s.state().unwrap();
    assert_eq!(st.items[&mail].field("password").unwrap().value, "new");
    assert_eq!(st.items[&mail].fields["password"].hist[0].val.as_ref().unwrap().value, "hunter2", "old password in the history");
    let new = &st.items[&id];
    assert_eq!(new.field("url").unwrap().value, "http://shop.example.org:8080");
    assert_eq!(new.title.val, "shop.example.org");
    assert_eq!(new.field("username").unwrap().value, "bob");
}

#[test]
fn save_check_prefers_the_current_origin_within_active_logins() {
    use crate::hlc::{Clock, Hlc};

    let mut st = VaultState::empty("Personal", Hlc::ZERO);
    let mut clock = Clock::new([1; 8], Hlc::ZERO);
    let mut add = |title, url, password| {
        let id = st.add_item(&mut clock, "login", title).unwrap();
        st.set_value(&mut clock, &id, "url", url, None).unwrap();
        st.set_value(&mut clock, &id, "username", "alice", None).unwrap();
        st.set_value(&mut clock, &id, "password", password, None).unwrap();
        id
    };
    let other = add("Other", "https://mail.example.com", "other password");
    let right = add("Current", "login.example.com:8443", "current password");
    let page = "https://login.example.com:8443/sign-in";
    assert_eq!(save_check(&st, page, "alice", "current password").unwrap(), SaveCheck::Same { item: right.clone() });
    st.set_archived(&mut clock, &right, true).unwrap();
    assert_eq!(save_check(&st, page, "alice", "other password").unwrap(), SaveCheck::Same { item: other });
}

#[test]
fn concurrent_pairing_and_removal_preserve_other_entries() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    let old = "aa".repeat(16);
    let key = "11".repeat(32);
    pair_browser(&home, &old, &key, "Old").unwrap();
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            PairedBrowsers::forget(&home, &old).unwrap();
        });
        for client in ["bb".repeat(16), "cc".repeat(16)] {
            let (home, barrier, key) = (&home, &barrier, &key);
            scope.spawn(move || {
                barrier.wait();
                pair_browser(home, &client, key, "New").unwrap();
            });
        }
        barrier.wait();
    });
    let list = PairedBrowsers::load(&home);
    assert_eq!(list.browsers.len(), 2);
    assert!(list.verify(&"bb".repeat(16), &key).is_some());
    assert!(list.verify(&"cc".repeat(16), &key).is_some());
}

#[test]
fn reply_encoding() {
    let r = Reply::Ok(Payload::Fill(FillValues { username: Secret(Zeroizing::new("a".into())), password: Secret(Zeroizing::new("p".into())), fits: true, totp_copied: false }));
    let v: serde_json::Value = serde_json::from_slice(&r.encode(7)).unwrap();
    assert_eq!(v, serde_json::json!({"id": 7, "ok": true, "result": {"username": "a", "password": "p", "fits": true, "totp_copied": false}}));
    let v: serde_json::Value = serde_json::from_slice(&Reply::err(ErrorCode::Locked, "x").encode(1)).unwrap();
    assert_eq!(v, serde_json::json!({"id": 1, "ok": false, "error": "locked", "message": "x"}));
    let v: serde_json::Value = serde_json::from_slice(&Reply::Ok(Payload::SaveCheck(SaveCheck::New { title: "t".into() })).encode(2)).unwrap();
    assert_eq!(v["result"], serde_json::json!({"action": "new", "title": "t"}));
    assert!(format!("{:?}", Secret(Zeroizing::new("hunter2".into()))).find("hunter2").is_none());
}

/// A frontend over a session in a mutex, for the socket tests.
struct Fake {
    session: Mutex<Option<Session>>,
    allow: AtomicBool,
    copied: Mutex<Vec<String>>,
    touched: std::sync::atomic::AtomicU32,
    asked: Mutex<Vec<(String, crate::pairing::Code)>>,
}

impl Frontend for Fake {
    fn ask_pairing(&self, name: &str, code: &crate::pairing::Code) -> bool {
        self.asked.lock().unwrap().push((name.into(), code.clone()));
        self.allow.load(Ordering::SeqCst)
    }
    fn unlocked(&self) -> Option<Option<String>> {
        self.session.lock().unwrap().as_ref().map(|s| Some(s.name().to_string()))
    }
    fn show_unlock(&self) {}
    fn with_session(&self, job: VaultJob) -> Option<Reply> {
        self.session.lock().unwrap().as_mut().map(job)
    }
    fn copy(&self, value: Zeroizing<String>, _what: &str) {
        self.copied.lock().unwrap().push(value.to_string());
    }
    fn touched(&self) {
        self.touched.fetch_add(1, Ordering::SeqCst);
    }
    fn changed(&self) {}
}

struct Client(Stream, u64);

impl Client {
    fn ask(&mut self, req: serde_json::Value) -> serde_json::Value {
        self.1 += 1;
        let mut req = req;
        req["id"] = self.1.into();
        write_message(&mut self.0, &serde_json::to_vec(&req).unwrap()).unwrap();
        loop {
            let msg = read_message(&mut self.0).unwrap().unwrap();
            let v: serde_json::Value = serde_json::from_slice(&msg).unwrap();
            if v.get("event").is_none() {
                assert_eq!(v["id"], self.1);
                return v;
            }
        }
    }
}

#[test]
fn socket_server() {
    let dir = tempfile::tempdir().unwrap();
    let session = open_vault(dir.path());
    let mail = id_of(session.state().unwrap(), "Example Mail");
    let home = Home::new(dir.path().join("home"));
    let fake = Arc::new(Fake { session: Mutex::new(Some(session)), allow: AtomicBool::new(false), copied: Mutex::default(), touched: Default::default(), asked: Mutex::default() });
    let sock = dir.path().join("run").join("browser.sock");
    let server = Server::start_at(&sock, &home, fake.clone()).unwrap();
    assert!(Server::start_at(&sock, &home, fake.clone()).is_err(), "only one listener");
    #[cfg(unix)]
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&sock).unwrap().permissions()) & 0o777, 0o600);

    let mut c = Client(Stream::connect(&sock).unwrap(), 0);
    let st = c.ask(serde_json::json!({"type": "status"}));
    assert_eq!(st["result"]["unlocked"], true);
    assert_eq!(st["result"]["vault"], serde_json::Value::Null, "no vault name before pairing");
    assert_eq!(st["result"]["app"], "desktop", "the default kind of app");
    assert_eq!(c.ask(serde_json::json!({"type": "matches", "url": "https://example.com"}))["error"], "not_paired");
    assert_eq!(c.ask(serde_json::json!({"type": "nonsense"}))["error"], "invalid");

    let client = "0123456789abcdef0123456789abcdef";
    let key = "11".repeat(32);
    assert_eq!(c.ask(serde_json::json!({"type": "hello", "client": client, "key": key}))["error"], "not_paired");
    assert_eq!(c.ask(serde_json::json!({"type": "pair", "client": client, "key": key, "name": "Test"}))["error"], "denied");
    fake.allow.store(true, Ordering::SeqCst);
    assert_eq!(c.ask(serde_json::json!({"type": "pair", "client": client, "key": key, "name": "Test"}))["ok"], true);
    assert_eq!(fake.asked.lock().unwrap()[1], ("Test".to_string(), pairing_code(&key).unwrap()));

    let m = c.ask(serde_json::json!({"type": "matches", "url": "https://mail.example.com/"}));
    assert_eq!(m["result"]["logins"][0]["id"], mail.as_str());
    assert!(m["result"]["logins"][0].get("password").is_none());
    let f = c.ask(serde_json::json!({"type": "fill", "item": mail, "url": "https://mail.example.com/"}));
    assert_eq!(f["result"]["password"], "hunter2");
    assert_eq!(f["result"]["totp_copied"], true);
    assert_eq!(fake.copied.lock().unwrap()[0].len(), 6, "one-time code copied after the fill");
    assert_eq!(c.ask(serde_json::json!({"type": "copy", "item": mail, "field": "password"}))["ok"], true);
    assert_eq!(fake.copied.lock().unwrap()[1], "hunter2");
    assert_eq!(fake.touched.load(Ordering::SeqCst), 2);
    let chk = c.ask(serde_json::json!({"type": "save_check", "url": "https://new.example.org", "username": "u", "password": "p"}));
    assert_eq!(chk["result"]["action"], "new");
    let saved = c.ask(serde_json::json!({"type": "save", "url": "https://new.example.org", "username": "u", "password": "p", "item": null}));
    assert!(saved["result"]["item"].is_string());
    let g = c.ask(serde_json::json!({"type": "generate"}));
    let generated = g["result"]["password"].as_str().unwrap().to_string();
    assert_eq!(generated.chars().count(), crate::generator::PasswordOptions::default().length as usize);
    assert_eq!(fake.touched.load(Ordering::SeqCst), 4, "fill, copy, save and generate count as input");
    let history = fake.session.lock().unwrap().as_ref().unwrap().generator_history().to_vec();
    assert!(history.iter().any(|e| e.kind == "password" && *e.value == generated), "kept in the generator history");
    assert_eq!(c.ask(serde_json::json!({"type": "launch"}))["error"], "invalid");

    // A second connection must say hello itself; events reach paired connections only.
    let mut d = Client(Stream::connect(&sock).unwrap(), 0);
    c.0.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    d.0.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert_eq!(d.ask(serde_json::json!({"type": "hello", "client": client, "key": key}))["ok"], true);
    assert_eq!(d.ask(serde_json::json!({"type": "status"}))["result"]["vault"], "Personal");
    server.notify("locked");
    let ev: serde_json::Value = serde_json::from_slice(&read_message(&mut d.0).unwrap().unwrap()).unwrap();
    assert_eq!(ev, serde_json::json!({"event": "locked"}));

    *fake.session.lock().unwrap() = None;
    assert_eq!(d.ask(serde_json::json!({"type": "search", "query": "x"}))["error"], "locked");

    // A failed hello clears the connection's previous authentication.
    assert_eq!(d.ask(serde_json::json!({"type": "hello", "client": client, "key": "22".repeat(32)}))["error"], "not_paired");
    assert_eq!(d.ask(serde_json::json!({"type": "status"}))["result"]["paired"], false);
    assert_eq!(d.ask(serde_json::json!({"type": "search", "query": "x"}))["error"], "not_paired");
    assert_eq!(d.ask(serde_json::json!({"type": "hello", "client": client, "key": key}))["ok"], true);

    // Replacing a key closes connections authenticated with the old pairing.
    let new_key = "22".repeat(32);
    assert_eq!(c.ask(serde_json::json!({"type": "pair", "client": client, "key": new_key, "name": "Test"}))["ok"], true);
    assert!(read_message(&mut d.0).unwrap().is_none());

    // Removing the browser closes its connections.
    server.forget(client).unwrap();
    assert!(read_message(&mut c.0).unwrap().is_none());
    let mut reconnect = Client(Stream::connect(&sock).unwrap(), 0);
    assert_eq!(reconnect.ask(serde_json::json!({"type": "hello", "client": client, "key": new_key}))["error"], "not_paired");

    drop(server);
    assert!(!sock.exists(), "socket removed");
    // The next app can take over at once.
    let server = Server::start_at(&sock, &home, fake).unwrap();
    assert_eq!(Client(Stream::connect(&sock).unwrap(), 0).ask(serde_json::json!({"type": "status"}))["ok"], true);
    drop(server);
    assert!(Stream::connect(&sock).is_err(), "stopped listening");
}

// Windows has its own: windows_hosts.rs.
#[cfg(not(windows))]
#[test]
fn manifests() {
    let dir = tempfile::tempdir().unwrap();
    let user = dir.path();
    let mozilla = user.join(".mozilla/native-messaging-hosts");
    std::fs::create_dir_all(user.join(".config/zen")).unwrap();
    std::fs::create_dir_all(user.join(".config/chromium")).unwrap();
    assert!(install_manifests(user, Path::new("relative/host"), &[]).is_err());
    let done = install_manifests(user, Path::new("/usr/bin/rootvault-native-host"), &[]).unwrap();
    assert!(done.failed.is_empty());
    assert_eq!(done.done.iter().map(|(b, _)| b.as_str()).collect::<Vec<_>>(), ["Zen", "Chromium"]);
    assert!(done.done[0].1.starts_with(&mozilla), "Zen reads Firefox's folder");
    assert_eq!(done.summary(), "Browser extension on for Zen, Chromium.");
    std::fs::create_dir_all(user.join(".mozilla/firefox")).unwrap();
    let dirs = manifest_dirs(user, &[]);
    assert_eq!(dirs.len(), 2, "Firefox and Zen share one folder");
    assert_eq!(dirs[0].browser, "Firefox, Zen");
    let ff: serde_json::Value = serde_json::from_slice(&std::fs::read(&done.done[0].1).unwrap()).unwrap();
    assert_eq!(ff["allowed_extensions"][0], FIREFOX_ID);
    assert_eq!(ff["path"], "/usr/bin/rootvault-native-host");
    let ch: serde_json::Value = serde_json::from_slice(&std::fs::read(&done.done[1].1).unwrap()).unwrap();
    assert_eq!(ch["allowed_origins"][0], format!("chrome-extension://{CHROMIUM_ID}/"));
    assert_eq!(uninstall_manifests(user, &[]).len(), 2);
    assert!(!done.done[0].1.exists());
}

// Windows has its own: windows_hosts.rs.
#[cfg(not(windows))]
#[test]
fn mozilla_manifest_without_a_browser_found() {
    let dir = tempfile::tempdir().unwrap();
    let user = dir.path();
    // A Firefox-based browser Rootvault does not know (or one not started yet) still
    // finds the manifest in the shared folder.
    let dirs = manifest_dirs(user, &[]);
    assert_eq!(dirs.len(), 1);
    assert_eq!(dirs[0].browser, "Firefox-based browsers");
    assert_eq!(dirs[0].dir, user.join(".mozilla/native-messaging-hosts"));

    std::fs::create_dir_all(user.join(".config/mozilla/firefox")).unwrap();
    assert_eq!(manifest_dirs(user, &[])[0].browser, "Firefox", "XDG profile folder");
    std::fs::create_dir_all(user.join(".zen")).unwrap();
    assert_eq!(manifest_dirs(user, &[])[0].browser, "Firefox, Zen", "old Zen profile folder");
}

// Windows has its own: windows_hosts.rs.
#[cfg(not(windows))]
#[test]
fn custom_chromium_folders() {
    let dir = tempfile::tempdir().unwrap();
    let user = dir.path();
    let home = Home::new(user.join("rv"));
    let fork = user.join(".config/fork/NativeMessagingHosts");
    assert_eq!(CustomHostDirs::parse(user, " ~/.config/fork/NativeMessagingHosts ").unwrap(), fork);
    assert!(CustomHostDirs::parse(user, "relative/dir").is_err());
    assert!(CustomHostDirs::parse(user, "  ").is_err());
    assert!(CustomHostDirs::note(&fork).is_none());
    assert!(CustomHostDirs::note(&user.join("somewhere")).is_some());

    let mut custom = CustomHostDirs::load(&home);
    assert!(custom.chromium.is_empty());
    assert!(custom.add(fork.clone()));
    assert!(!custom.add(fork.clone()), "listed once");
    // A folder that cannot be written does not stop the others.
    let blocked = user.join("file");
    std::fs::write(&blocked, "").unwrap();
    custom.add(blocked.join("NativeMessagingHosts"));
    custom.save(&home).unwrap();
    let custom = CustomHostDirs::load(&home);
    assert_eq!(custom.chromium.len(), 2);

    let done = install_manifests(user, Path::new("/usr/bin/rootvault-native-host"), &custom.chromium).unwrap();
    assert_eq!(done.done.iter().map(|(b, _)| b.as_str()).collect::<Vec<_>>(), ["Firefox-based browsers", "~/.config/fork/NativeMessagingHosts"]);
    assert_eq!(done.failed.len(), 1);
    assert!(done.summary().contains("Could not write to ~/file/NativeMessagingHosts"), "{}", done.summary());
    let m: serde_json::Value = serde_json::from_slice(&std::fs::read(fork.join(format!("{HOST_NAME}.json"))).unwrap()).unwrap();
    assert_eq!(m["allowed_origins"][0], format!("chrome-extension://{CHROMIUM_ID}/"));
    assert_eq!(uninstall_manifests(user, &custom.chromium).len(), 2);
    assert!(!fork.join(format!("{HOST_NAME}.json")).exists());

    // Adding while Browser extension is on writes the manifest at once; removing deletes it.
    let host = Path::new("/usr/bin/rootvault-native-host");
    let other = user.join("other");
    let text = add_custom_dir(&home, user, "~/other", Some(host)).unwrap();
    assert!(text.starts_with("Added ~/other.") && text.contains("NativeMessagingHosts"), "{text}");
    assert!(other.join(format!("{HOST_NAME}.json")).exists());
    assert_eq!(add_custom_dir(&home, user, "~/other", Some(host)).unwrap(), "This folder is listed already.");
    remove_custom_dir(&home, &other).unwrap();
    assert!(!other.join(format!("{HOST_NAME}.json")).exists());
    assert_eq!(CustomHostDirs::load(&home).chromium.len(), 2);
}

#[test]
fn socket_path_depends_on_the_home() {
    let a = socket_path(&Home::new("/tmp/rv-a"));
    let b = socket_path(&Home::new("/tmp/rv-b"));
    assert_ne!(a, b);
    assert!(a.file_name().unwrap().to_str().unwrap().contains("browser-"));
}
