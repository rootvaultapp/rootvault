use super::*;
use crate::generator::*;

fn engine(dir: &std::path::Path) -> Arc<Engine> {
    Engine::new(dir.join("home").display().to_string(), true)
}

#[test]
fn setup_create_item_lock_and_quick_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    assert!(!e.is_set_up());
    e.setup(true, "master pw".into()).unwrap();
    let Opened::Vault { view: v, notice } = e.create_vault(store.display().to_string(), String::new(), String::new(), "Personal".into(), "Phone".into(), "master pw".into()).unwrap() else {
        panic!("vault expected")
    };
    assert_eq!(v.name, "Personal");
    assert!(notice.is_empty());
    assert!(e.unlock_linked_to_master().unwrap());

    let id = e
        .save_item(Draft {
            item: None,
            template: "login".into(),
            title: String::new(),
            fields: vec![
                DraftField { name: "url".into(), value: "https://github.com/login".into(), kind: None },
                DraftField { name: "username".into(), value: "alice".into(), kind: None },
                DraftField { name: "password".into(), value: "hunter2".into(), kind: None },
            ],
            tags: vec!["work".into()],
        })
        .unwrap();
    let view = e.view().unwrap();
    assert_eq!(view.items.len(), 1);
    let row = &view.items[0];
    assert_eq!((row.title.as_str(), row.subtitle.as_str(), row.has_password), ("github.com", "alice", true));

    let d = e.item(id.clone()).unwrap();
    let pw = d.fields.iter().find(|f| f.key == "password").unwrap();
    assert!(pw.sensitive && pw.value.is_none(), "secret values are not in the detail");
    assert_eq!(e.field_value(id.clone(), "password".into()).unwrap(), "hunter2");
    assert_eq!(d.tags, ["work"], "tag names, not ids");
    let audit = e.audit().unwrap();
    assert_eq!(audit.passwords, 1);
    let weak = audit.groups.iter().find(|g| g.title == "Weak passwords").expect("hunter2 is weak");
    assert_eq!((weak.findings[0].item.as_str(), weak.breached), (id.as_str(), false));
    assert_eq!(view.items[0].tags, ["work"]);

    // Edit: new tags, a custom secret field; then remove the custom field again.
    let edit = |tags: Vec<&str>, pin: &str| Draft {
        item: Some(id.clone()),
        template: "login".into(),
        title: "GitHub".into(),
        fields: vec![DraftField { name: "Recovery PIN".into(), value: pin.into(), kind: Some(FieldType::Secret) }],
        tags: tags.into_iter().map(String::from).collect(),
    };
    e.save_item(edit(vec!["Work", "dev"], "1234")).unwrap();
    let d = e.item(id.clone()).unwrap();
    assert_eq!(d.tags, ["dev", "work"]);
    let pin = d.fields.iter().find(|f| f.label == "Recovery PIN").expect("custom field");
    assert!(pin.sensitive && pin.kind == FieldType::Secret);
    assert_eq!(e.field_value(id.clone(), pin.key.clone()).unwrap(), "1234");
    let tags = e.tags().unwrap();
    assert_eq!(tags.iter().map(|t| (t.name.as_str(), t.items)).collect::<Vec<_>>(), [("dev", 1), ("work", 1)]);
    let mut again = edit(vec!["dev"], "");
    again.fields[0].name = pin.key.clone();
    e.save_item(again).unwrap();
    let d = e.item(id.clone()).unwrap();
    assert!(d.fields.iter().all(|f| f.label != "Recovery PIN"), "an empty value removes the field");
    assert_eq!(d.tags, ["dev"]);

    // Export needs the master password; the encrypted file imports back as duplicates.
    let enc = |m: &str| e.export(m.into(), String::new(), None, ExportKind::Encrypted, Some("file pw".into()), "2026-11-22".into());
    assert!(matches!(enc("wrong"), Err(RvError::WrongPassword)));
    let out = enc("master pw").unwrap();
    assert_eq!((out.file_name.as_str(), out.items), ("Personal-2026-11-22.rootvault", 1));
    assert!(is_encrypted_export(out.bytes.clone()));
    assert!(matches!(e.import_file(out.bytes.clone(), Some("nope".into())), Err(RvError::WrongPassword)));
    let msg = e.import_file(out.bytes, Some("file pw".into())).unwrap();
    assert!(msg.contains("Added 0; skipped 1"), "{msg}");
    let csv = e.export("master pw".into(), String::new(), None, ExportKind::Csv, None, "d".into()).unwrap();
    assert!(String::from_utf8(csv.bytes).unwrap().contains("GitHub"));

    let key = e.quick_unlock_key().unwrap().expect("key while unlocked");
    e.lock();
    assert!(!e.is_unlocked().unwrap());
    assert!(matches!(e.unlock_with_key(vec![0; 32]), Err(RvError::WrongPassword)));
    e.unlock_with_key(key).unwrap();
    let vaults = e.vaults().unwrap();
    assert_eq!(vaults.len(), 1);
    let Opened::Vault { view, .. } = e.open_vault(vaults[0].local_id.clone()).unwrap() else { panic!("vault expected") };
    assert_eq!(view.items.len(), 1);

    e.lock();
    assert!(matches!(e.unlock("nope".into()), Err(RvError::WrongPassword)));
    e.unlock("master pw".into()).unwrap();
}

#[test]
fn join_through_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    // The laptop: a desktop installation with the core directly.
    let laptop_home = Home::new(dir.path().join("laptop"));
    let mut laptop = flows::setup(&laptop_home, KdfProfile::insecure_test(), UnlockChoice::Separate, b"pin", false).unwrap();
    let spec = rootvault_core::store::StoreSpec::local(&store).unwrap();
    let Added::Created(mut ls, _) = flows::add_vault(&mut laptop, AddVault::Create { store: &spec, name: "Family" }, "Laptop", b"master").unwrap() else { panic!() };
    ls.edit(|st, clk| st.add_item(clk, "note", "Wifi")).unwrap();

    let phone = engine(dir.path());
    phone.setup(true, "master".into()).unwrap();
    let Opened::Joining { code: Some(code), file: false } = phone.join_vault(store.display().to_string(), String::new(), String::new(), "Phone".into()).unwrap() else {
        panic!("joining expected")
    };
    assert_eq!(code.emojis.len(), 9);
    assert!(phone.poll_join().unwrap().is_none(), "not approved yet");

    let req = ls.pending_requests().unwrap().pop().expect("a request");
    assert_eq!(req.code.letters, code.letters, "both devices show the same code");
    ls.approve_request(&req.id, b"master").unwrap();

    let joined = phone.poll_join().unwrap().expect("joined");
    assert!(joined.message.contains("master password"), "{}", joined.message);
    let view = joined.view;
    assert_eq!(view.name, "Family");
    assert_eq!(view.items.len(), 1);
    assert!(phone.unlock_linked_to_master().unwrap(), "the master password became the unlock secret");

    // Saving stays on the phone; the next sync uploads it (design.md §14 "Edits").
    let id = phone
        .save_item(Draft { item: None, template: "note".into(), title: "Alarm code".into(), fields: Vec::new(), tags: Vec::new() })
        .unwrap();
    let v = phone.view().unwrap();
    assert!(v.unsynced, "not uploaded yet");
    assert_eq!(phone.item(id.clone()).unwrap().title, "Alarm code", "usable at once");
    ls.sync().unwrap();
    assert_eq!(ls.state().unwrap().items.len(), 1, "the store does not have it before the sync");
    // The sync runs in a second session; the phone's open session sees its result.
    ls.edit(|st, clk| st.add_item(clk, "note", "Bike lock")).unwrap();
    let v = phone.sync().unwrap();
    assert!(!v.unsynced);
    assert_eq!(v.items.len(), 3, "the laptop's new item arrived");
    assert_eq!(phone.view().unwrap().items.len(), 3);
    ls.sync().unwrap();
    assert_eq!(ls.state().unwrap().items.len(), 3, "the phone's item was uploaded");
}

#[test]
fn phone_approves_a_laptop() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let phone = engine(dir.path());
    phone.setup(true, "master".into()).unwrap();
    phone.create_vault(store.display().to_string(), String::new(), String::new(), "Mine".into(), "Phone".into(), "master".into()).unwrap();

    let laptop_home = Home::new(dir.path().join("laptop"));
    let mut laptop = flows::setup(&laptop_home, KdfProfile::insecure_test(), UnlockChoice::Separate, b"pin", false).unwrap();
    let spec = rootvault_core::store::StoreSpec::local(&store).unwrap();
    let Added::Joining { mut session, code: laptop_code, .. } = flows::add_vault(&mut laptop, AddVault::JoinStore { store: &spec }, "Laptop", b"").unwrap() else { panic!() };

    let reqs = phone.pending_requests().unwrap();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].code.letters, laptop_code.letters);
    assert!(matches!(phone.approve_request(reqs[0].id.clone(), "wrong".into()), Err(RvError::WrongPassword)));
    phone.approve_request(reqs[0].id.clone(), "master".into()).unwrap();
    assert!(session.sync().unwrap().joined);

    let members = phone.members().unwrap();
    assert_eq!(members.len(), 2);
    let laptop_id = members.iter().find(|m| !m.this_device).unwrap().id.clone();
    assert_eq!(members.iter().find(|m| m.this_device).unwrap().name, "Phone");
    phone.revoke(laptop_id, "master".into()).unwrap();
    assert_eq!(phone.members().unwrap().len(), 1);

    let history = phone.device_history().unwrap();
    let texts: Vec<&str> = history.iter().map(|h| h.text.as_str()).collect();
    assert_eq!(texts, ["Phone revoked a device", "Phone added a device", "Phone created the vault"], "newest first");
    assert!(history.windows(2).all(|w| w[0].height > w[1].height));
    assert!(history.iter().all(|h| h.time.is_some() && h.hash.len() == 12));
}

#[test]
fn autofill_orders_matching_items_first() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(false, "pin".into()).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "V".into(), "P".into(), "m".into()).unwrap();
    let add = |title: &str, url: &str| {
        e.save_item(Draft {
            item: None,
            template: "login".into(),
            title: title.into(),
            fields: vec![DraftField { name: "url".into(), value: url.into(), kind: None }, DraftField { name: "username".into(), value: "u".into(), kind: None }, DraftField { name: "password".into(), value: "p".into(), kind: None }],
            tags: vec![],
        })
        .unwrap()
    };
    let gh = add("GitHub", "https://github.com/login");
    let _bank = add("Bank", "https://bank.example");
    let gl = add("GitLab", "https://gitlab.com");
    let m = e.autofill_matches(Some("www.github.com".into()), "com.android.chrome".into()).unwrap();
    assert_eq!((m.len(), m[0].id.as_str(), m[0].website), (1, gh.as_str(), true));
    let c = e.credentials(gh.clone()).unwrap();
    assert_eq!((c.username.as_str(), c.password.as_str()), ("u", "p"));
    e.set_field(gh.clone(), "password".into(), "new-pw".into()).unwrap();
    let c = e.credentials(gh).unwrap();
    assert_eq!((c.username.as_str(), c.password.as_str()), ("u", "new-pw"));
    let m = e.autofill_matches(None, "com.gitlab.android".into()).unwrap();
    assert_eq!((m.len(), m[0].id.as_str(), m[0].website), (1, gl.as_str(), false));
    assert!(e.autofill_matches(Some("evil-github.com".into()), "x".into()).unwrap().is_empty());

    // A linked app comes first, even for an item without a website.
    let note = add("Mail app", "");
    e.link_app(note.clone(), "com.gitlab.android".into()).unwrap();
    let m = e.autofill_matches(None, "com.gitlab.android".into()).unwrap();
    assert_eq!(m.iter().map(|x| (x.id.as_str(), x.website, x.app)).collect::<Vec<_>>(), [(note.as_str(), true, true), (gl.as_str(), false, false)]);
    let d = e.item(note.clone()).unwrap();
    assert_eq!((d.autofill_apps, d.autofill_match), (vec!["com.gitlab.android".to_string()], UriMatch::Domain));
    // "Never" hides an item everywhere.
    e.set_autofill(note.clone(), vec!["com.gitlab.android".into()], UriMatch::Never).unwrap();
    assert_eq!(e.autofill_matches(None, "com.gitlab.android".into()).unwrap().len(), 1);
    assert!(e.set_autofill(note, vec!["no package".into()], UriMatch::Domain).is_err());
    assert!(!e.view().unwrap().needs_update);
}

#[test]
fn security_changes_and_quick_key() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(true, "master".into()).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "V".into(), "P".into(), "master".into()).unwrap();
    let info = e.unlock_info().unwrap();
    assert!(info.linked && info.master_vault == "V" && !info.outdated);
    let k1 = e.quick_unlock_key().unwrap().unwrap();

    assert!(matches!(e.change_security(SecurityChange::NewUnlock, "nope".into(), "pin".into(), "pin".into()), Err(RvError::WrongPassword)));
    e.change_security(SecurityChange::NewUnlock, "master".into(), "pin".into(), "pin".into()).unwrap();
    assert!(!e.unlock_info().unwrap().linked);
    let k2 = e.quick_unlock_key().unwrap().unwrap();
    assert_ne!(k1, k2, "the quick-unlock key follows the unlock secret");

    e.change_security(SecurityChange::LinkMaster, "master".into(), String::new(), String::new()).unwrap();
    assert!(e.unlock_info().unwrap().linked);
    e.change_security(SecurityChange::ChangeMaster, "master".into(), "new master".into(), "new master".into()).unwrap();
    e.lock();
    assert!(matches!(e.unlock("master".into()), Err(RvError::WrongPassword)));
    e.unlock("new master".into()).unwrap();
}

/// Copy every file of `from` that `to` does not have (what a file sync tool does).
fn union_copy(from: &std::path::Path, to: &std::path::Path) {
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            std::fs::create_dir_all(&target).unwrap();
            union_copy(&e.path(), &target);
        } else if !target.exists() {
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}

#[test]
fn rollback_alert_is_shown_and_dismissed() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(true, "master".into()).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "V".into(), "Phone".into(), "master".into()).unwrap();
    let note = |t: &str| Draft { item: None, template: "note".into(), title: t.into(), fields: vec![], tags: vec![] };
    e.save_item(note("One")).unwrap();
    for f in std::fs::read_dir(store.join("snapshots")).unwrap() {
        std::fs::remove_file(f.unwrap().path()).unwrap();
    }
    let v = e.sync().unwrap();
    assert!(v.read_only);
    let a = v.alerts.iter().find(|a| a.kind == AlertKind::Rollback).unwrap().clone();
    assert!(a.blocks_writes);
    assert!(matches!(e.save_item(note("Two")), Err(RvError::ReadOnly)));
    assert!(e.fork().unwrap().is_none());
    let v = e.dismiss_alert(a.id).unwrap();
    assert!(!v.read_only, "{:?}", v.alerts);
    e.save_item(note("Two")).unwrap();
    // This device uploaded again what it still had.
    assert!(std::fs::read_dir(store.join("snapshots")).unwrap().count() > 0);
}

#[test]
fn fork_is_resolved_on_the_phone() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let phone = engine(dir.path());
    phone.setup(true, "master".into()).unwrap();
    phone.create_vault(store.display().to_string(), String::new(), String::new(), "V".into(), "Phone".into(), "master".into()).unwrap();
    let laptop_home = Home::new(dir.path().join("laptop"));
    let mut laptop = flows::setup(&laptop_home, KdfProfile::insecure_test(), UnlockChoice::Separate, b"pin", false).unwrap();
    let spec = rootvault_core::store::StoreSpec::local(&store).unwrap();
    let Added::Joining { mut session, .. } = flows::add_vault(&mut laptop, AddVault::JoinStore { store: &spec }, "Laptop", b"").unwrap() else { panic!() };
    let req = phone.pending_requests().unwrap().remove(0);
    phone.approve_request(req.id, "master".into()).unwrap();
    assert!(session.sync().unwrap().joined);

    // Both change the master password while they cannot see each other's change.
    let before = dir.path().join("before");
    std::fs::create_dir_all(&before).unwrap();
    union_copy(&store, &before);
    phone.change_security(SecurityChange::ChangeMaster, "master".into(), "pw-phone".into(), "pw-phone".into()).unwrap();
    let phone_side = dir.path().join("phone-side");
    std::fs::rename(&store, &phone_side).unwrap();
    std::fs::rename(&before, &store).unwrap();
    session.change_master_password(b"master", b"pw-laptop").unwrap();
    union_copy(&phone_side, &store);

    let v = phone.sync().unwrap();
    assert!(v.read_only);
    let fork_alert = v.alerts.iter().find(|a| a.kind == AlertKind::Fork).unwrap().clone();
    assert!(phone.dismiss_alert(fork_alert.id).is_err());
    let f = phone.fork().unwrap().unwrap();
    assert_eq!(f.branches.len(), 2);
    let own = f.branches.iter().position(|b| b.author == "Phone").unwrap() as u32;
    assert!(phone.resolve_fork(ForkResolution::Keep { index: own }, "pw-laptop".into(), String::new(), String::new()).is_err());
    let v = phone.resolve_fork(ForkResolution::Keep { index: own }, "pw-phone".into(), String::new(), String::new()).unwrap();
    assert!(!v.read_only, "{:?}", v.alerts);
    assert!(phone.fork().unwrap().is_none());
    // The phone's unlock still follows its master password.
    phone.lock();
    phone.unlock("pw-phone".into()).unwrap();
    // The laptop follows the resolution.
    session.sync().unwrap();
    assert!(!session.is_read_only(), "{:?}", session.alerts());
}

// ---------------------------------------------------------------- folder on removable storage

/// A platform folder over host directories, `content://fake<abs path>`, that can be
/// "unplugged" like a USB stick: every call then fails the way the Kotlin folder does.
struct FakeFolder {
    unplugged: Mutex<std::collections::HashSet<String>>,
}

/// What the host path follows. On Windows the path starts with a drive letter, so the slash
/// after the host name belongs to the prefix.
const FAKE: &str = if cfg!(windows) { "content://fake/" } else { "content://fake" };
const UNPLUGGED: &str = "[rootvault-folder:removed] The vault folder is on a USB stick that is not connected.";

impl FakeFolder {
    fn path(&self, uri: &str) -> R<std::path::PathBuf> {
        if self.unplugged.lock().unwrap().iter().any(|u| uri.starts_with(u.as_str())) {
            return Err(RvError::Offline { msg: UNPLUGGED.into() });
        }
        let p = std::path::PathBuf::from(uri.strip_prefix(FAKE).expect("fake uri"));
        if !p.is_dir() {
            return Err(RvError::Offline { msg: "[rootvault-folder:missing] Rootvault can't find the vault folder.".into() });
        }
        Ok(p)
    }
}

impl PlatformFolder for FakeFolder {
    fn list(&self, uri: String, dir: String) -> R<Vec<String>> {
        let d = self.path(&uri)?.join(dir);
        let Ok(rd) = std::fs::read_dir(d) else { return Ok(vec![]) };
        Ok(rd.map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect())
    }
    fn read(&self, uri: String, dir: String, name: String) -> R<Option<Vec<u8>>> {
        Ok(std::fs::read(self.path(&uri)?.join(dir).join(name)).ok())
    }
    fn exists(&self, uri: String, dir: String, name: String) -> R<bool> {
        Ok(self.path(&uri)?.join(dir).join(name).exists())
    }
    fn create(&self, uri: String, dir: String, name: String, bytes: Vec<u8>) -> R<bool> {
        let f = self.path(&uri)?.join(dir).join(name);
        if f.exists() {
            return Ok(false);
        }
        std::fs::write(f, bytes).map_err(|e| RvError::Other { msg: e.to_string() })?;
        Ok(true)
    }
    fn delete(&self, uri: String, dir: String, name: String) -> R<()> {
        let _ = std::fs::remove_file(self.path(&uri)?.join(dir).join(name));
        Ok(())
    }
    fn init(&self, uri: String) -> R<()> {
        let p = self.path(&uri)?;
        for d in ["chain", "keys", "snapshots", "pending"] {
            std::fs::create_dir_all(p.join(d)).unwrap();
        }
        Ok(())
    }
    fn is_store(&self, uri: String) -> R<bool> {
        Ok(self.path(&uri)?.join("chain").is_dir())
    }
}

fn fake_folder() -> Arc<FakeFolder> {
    static FAKE: std::sync::OnceLock<Arc<FakeFolder>> = std::sync::OnceLock::new();
    FAKE.get_or_init(|| {
        let f = Arc::new(FakeFolder { unplugged: Mutex::new(Default::default()) });
        assert!(install_platform_folder(f.clone()), "only this test installs a platform folder");
        f
    })
    .clone()
}

fn fake_uri(p: &std::path::Path) -> String {
    format!("{FAKE}{}", p.display().to_string().replace('\\', "/"))
}

#[test]
fn unplugged_folder_keeps_the_vault_usable_and_resumes() {
    let fake = fake_folder();
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("stick");
    std::fs::create_dir_all(&store).unwrap();
    let uri = fake_uri(&store);
    let e = engine(dir.path());
    e.setup(true, "master".into()).unwrap();
    e.create_vault(uri.clone(), String::new(), String::new(), "Stick".into(), "Phone".into(), "master".into()).unwrap();
    assert_eq!(e.store_location().unwrap(), uri);
    let note = |title: &str| Draft { item: None, template: "note".into(), title: title.into(), fields: vec![], tags: vec![] };
    e.save_item(note("Before")).unwrap();

    // Unplugged: sync is not an error, the reason is kept, the cached items stay, and an
    // edit is kept on the phone.
    fake.unplugged.lock().unwrap().insert(uri.clone());
    let v = e.sync().unwrap();
    assert!(v.sync_error.as_deref().unwrap_or_default().contains("[rootvault-folder:removed]"), "{:?}", v.sync_error);
    assert_eq!(v.items.len(), 1);
    e.save_item(note("While unplugged")).unwrap();
    let v = e.view().unwrap();
    assert_eq!(v.items.len(), 2);
    assert!(v.unsynced);

    // Unlocking with the stick away opens the cached vault at once: opening does not
    // reach the store, so it has no sync error yet.
    e.lock();
    e.unlock("master".into()).unwrap();
    let local = e.vaults().unwrap()[0].local_id.clone();
    let Opened::Vault { view, .. } = e.open_vault(local).unwrap() else { panic!("vault expected") };
    assert_eq!(view.items.len(), 2);
    assert_eq!(view.sync_error, None);
    // The sync right after opening says why it cannot reach the folder.
    let view = e.sync().unwrap();
    assert!(view.sync_error.is_some());
    assert_eq!(view.items.len(), 2);

    // Plugged in again: the next sync uploads the edit.
    fake.unplugged.lock().unwrap().remove(&uri);
    let v = e.sync().unwrap();
    assert_eq!(v.sync_error, None);
    assert!(!v.unsynced);
}

#[test]
fn waiting_for_approval_survives_an_unplugged_folder() {
    let fake = fake_folder();
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("stick");
    std::fs::create_dir_all(&store).unwrap();
    let laptop_home = Home::new(dir.path().join("laptop"));
    let mut laptop = flows::setup(&laptop_home, KdfProfile::insecure_test(), UnlockChoice::Separate, b"pin", false).unwrap();
    let spec = rootvault_core::store::StoreSpec::local(&store).unwrap();
    let Added::Created(mut ls, _) = flows::add_vault(&mut laptop, AddVault::Create { store: &spec, name: "Family" }, "Laptop", b"master").unwrap() else { panic!() };

    let uri = fake_uri(&store);
    let phone = engine(dir.path());
    phone.setup(true, "master".into()).unwrap();
    let Opened::Joining { .. } = phone.join_vault(uri.clone(), String::new(), String::new(), "Phone".into()).unwrap() else { panic!("joining expected") };
    assert_eq!(phone.store_location().unwrap(), uri);

    fake.unplugged.lock().unwrap().insert(uri.clone());
    match phone.poll_join() {
        Err(RvError::Offline { msg }) => assert!(msg.contains("[rootvault-folder:removed]"), "{msg}"),
        other => panic!("offline expected, got {other:?}"),
    }
    fake.unplugged.lock().unwrap().remove(&uri);
    assert!(phone.poll_join().unwrap().is_none(), "still waiting");

    let req = ls.pending_requests().unwrap().pop().expect("a request");
    ls.approve_request(&req.id, b"master").unwrap();
    assert_eq!(phone.poll_join().unwrap().expect("joined").view.name, "Family");
}

#[test]
fn a_moved_folder_is_chosen_again() {
    fake_folder();
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("Rootvault");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(true, "master".into()).unwrap();
    e.create_vault(fake_uri(&store), String::new(), String::new(), "Moved".into(), "Phone".into(), "master".into()).unwrap();

    let moved = dir.path().join("Renamed");
    std::fs::rename(&store, &moved).unwrap();
    assert!(e.sync().unwrap().sync_error.as_deref().unwrap_or_default().contains("[rootvault-folder:missing]"));

    let empty = dir.path().join("Empty");
    std::fs::create_dir_all(&empty).unwrap();
    assert!(matches!(e.relocate_folder(fake_uri(&empty)), Err(RvError::Invalid { .. })), "an empty folder is refused");
    assert!(std::fs::read_dir(&empty).unwrap().next().is_none(), "nothing was copied there");
    assert!(matches!(e.relocate_folder("/tmp/x".into()), Err(RvError::Invalid { .. })));

    let v = e.relocate_folder(fake_uri(&moved)).unwrap();
    assert_eq!(v.sync_error, None);
    assert_eq!(e.store_location().unwrap(), fake_uri(&moved));
}

// ---------------------------------------------------------------- picking a store the phone knows

#[test]
fn friendly_locations() {
    let t = "content://com.android.externalstorage.documents/tree/";
    assert_eq!(friendly_location(&format!("{t}primary%3ASync%2FRootvault")), format!("the folder Sync/Rootvault on this {DEVICE}"));
    assert_eq!(friendly_location(&format!("{t}8AAF-12FB%3ARootvault")), "the folder Rootvault on the USB stick or memory card");
    assert_eq!(friendly_location(&format!("{t}8AAF-12FB%3A")), "the main folder on the USB stick or memory card");
    assert_eq!(friendly_location("https://dav.example.com/rv"), "https://dav.example.com/rv");
}

#[test]
fn picking_the_folder_of_a_held_vault_opens_it() {
    fake_folder();
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("Rootvault");
    std::fs::create_dir_all(&store).unwrap();
    let uri = fake_uri(&store);
    let e = engine(dir.path());
    e.setup(true, "master".into()).unwrap();
    e.create_vault(uri.clone(), String::new(), String::new(), "Home".into(), "Phone".into(), "master".into()).unwrap();
    let vaults = e.vaults().unwrap().len();

    // Join, or create, with the very folder this phone already uses: opened, nothing added.
    for o in [
        e.join_vault(uri.clone(), String::new(), String::new(), "Phone".into()).unwrap(),
        e.create_vault(uri.clone(), String::new(), String::new(), "Other".into(), "Phone".into(), "master".into()).unwrap(),
    ] {
        let Opened::Vault { view, notice } = o else { panic!("vault expected, got {o:?}") };
        assert_eq!(view.name, "Home");
        assert!(notice.contains("already uses “Home”"), "{notice}");
    }
    assert_eq!(e.vaults().unwrap().len(), vaults, "no second entry");

    // An empty folder to join, and a vault to create in: explained, not attempted.
    let empty = dir.path().join("Empty");
    std::fs::create_dir_all(&empty).unwrap();
    assert!(matches!(e.join_vault(fake_uri(&empty), String::new(), String::new(), "Phone".into()), Err(RvError::Invalid { msg }) if msg.contains("no vault here")));
}

#[test]
fn another_copy_of_a_held_vault_asks_which_copy_to_use() {
    fake_folder();
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("Sync");
    std::fs::create_dir_all(&home).unwrap();
    let e = engine(dir.path());
    e.setup(true, "master".into()).unwrap();
    e.create_vault(fake_uri(&home), String::new(), String::new(), "Home".into(), "Phone".into(), "master".into()).unwrap();
    let note = |title: &str| Draft { item: None, template: "note".into(), title: title.into(), fields: vec![], tags: vec![] };
    e.save_item(note("Old")).unwrap();

    // The folder is copied to a USB stick; the phone then gets an edit the copy lacks.
    let stick = dir.path().join("Stick");
    union_copy_into(&home, &stick);
    let copied_snapshots = std::fs::read_dir(stick.join("snapshots")).unwrap().count();
    e.save_item(note("Newer")).unwrap();
    let stick_uri = fake_uri(&stick);

    let ask = |e: &Engine| {
        let o = e.join_vault(stick_uri.clone(), String::new(), String::new(), "Phone".into()).unwrap();
        let Opened::Copy { name, old_location, message } = o else { panic!("copy expected, got {o:?}") };
        assert_eq!(name, "Home");
        assert!(message.contains("All devices of a vault have to use the same copy"), "{message}");
        assert!(message.contains(&old_location), "{message}");
    };

    // Keep the old location: opened as before, still stored there.
    ask(&e);
    let Opened::Vault { view, notice } = e.resolve_copy(false).unwrap() else { panic!() };
    assert!(notice.contains("as before"), "{notice}");
    assert_eq!(view.store, fake_uri(&home));
    assert!(matches!(e.resolve_copy(true), Err(RvError::Invalid { .. })), "the choice is used up");

    // Use the stick from now on: brought up to date with what the phone knows.
    ask(&e);
    let Opened::Vault { view, notice } = e.resolve_copy(true).unwrap() else { panic!() };
    assert_eq!(view.store, stick_uri);
    assert!(notice.contains("Point the vault's other devices to this folder too"), "{notice}");
    assert_eq!(view.items.len(), 2);
    assert_eq!(e.vaults().unwrap().len(), 1, "still one vault on the phone");

    // The stick now has everything: the old folder's files and the phone's newer state.
    let names = |p: &std::path::Path| std::fs::read_dir(p.join("snapshots")).unwrap().map(|e| e.unwrap().file_name()).collect::<std::collections::HashSet<_>>();
    let (on_stick, at_home) = (names(&stick), names(&home));
    assert!(at_home.is_subset(&on_stick));
    assert!(on_stick.len() > copied_snapshots, "the phone wrote its state to the stick");
}

/// Copy a whole folder (what a person does when they copy the vault to a USB stick).
fn union_copy_into(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    union_copy(from, to);
}

#[test]
fn links_a_sub_vault() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.setup(true, "main pw".into()).unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    let Opened::Vault { view: main, .. } = e.create_vault(a.display().to_string(), String::new(), String::new(), "Main".into(), "Phone".into(), "main pw".into()).unwrap() else { panic!() };
    let Opened::Vault { view: sub, .. } = e.create_vault(b.display().to_string(), String::new(), String::new(), "Travel".into(), "Phone".into(), "sub pw".into()).unwrap() else { panic!() };
    e.open_vault(main.local_id.clone()).unwrap();
    let l = e.links().unwrap();
    assert!(l.links.is_empty());
    assert_eq!(l.linkable.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(), ["Travel"]);
    assert!(matches!(e.create_link(sub.local_id.clone(), "wrong".into()), Err(RvError::WrongPassword)));
    e.create_link(sub.local_id.clone(), "sub pw".into()).unwrap();
    let l = e.links().unwrap();
    assert_eq!((l.links.len(), l.links[0].name.as_str(), l.links[0].here), (1, "Travel", true));
    assert!(l.linkable.is_empty());
    e.open_vault(sub.local_id.clone()).unwrap();
    assert!(e.members().unwrap().iter().any(|m| m.name == "Linked access"));
    e.open_vault(main.local_id.clone()).unwrap();
    e.remove_link(l.links[0].id.clone()).unwrap();
    assert!(e.links().unwrap().links.is_empty());
}

#[test]
fn travel_mode_and_back() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.setup(true, "main pw".into()).unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let loc = store.display().to_string();
    e.create_vault(loc.clone(), String::new(), String::new(), "Main".into(), "Phone".into(), "main pw".into()).unwrap();
    e.save_item(Draft { item: None, template: "note".into(), title: "Secret plans".into(), fields: vec![], tags: vec![] }).unwrap();
    assert!(!travel_checklist().is_empty());
    assert!(matches!(e.enter_travel("main pw".into(), "trip".into(), "trap".into()), Err(RvError::Invalid { .. })));
    assert!(matches!(e.enter_travel("wrong".into(), "trip".into(), "trip".into()), Err(RvError::WrongPassword)));
    e.enter_travel("main pw".into(), "trip".into(), "trip".into()).unwrap();
    assert!(e.vaults().unwrap().is_empty(), "the vault is off the phone");
    assert!(!e.unlock_linked_to_master().unwrap());
    e.lock();
    assert!(matches!(e.unlock("main pw".into()), Err(RvError::WrongPassword)), "the unlock secret changed");
    e.unlock("trip".into()).unwrap();
    assert!(e.return_from_travel(loc.clone(), String::new(), String::new(), "wrong".into()).is_err());
    let Opened::Vault { view, .. } = e.return_from_travel(loc, String::new(), String::new(), "main pw".into()).unwrap() else { panic!("vault expected") };
    assert_eq!((view.name.as_str(), view.items.len()), ("Main", 1));
}

#[test]
fn join_with_qr_codes_and_with_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let old = engine(&dir.path().join("old"));
    old.setup(true, "master".into()).unwrap();
    old.create_vault(store.display().to_string(), String::new(), String::new(), "Mine".into(), "Phone".into(), "master".into()).unwrap();

    // QR codes: the new phone shows its request, the old one scans and answers.
    let new = engine(&dir.path().join("new"));
    new.setup(true, "master".into()).unwrap();
    let req = new.join_without_store("Tablet".into()).unwrap();
    assert!(req.frames.len() > 1);
    assert_eq!(new.join_request().unwrap().bytes, req.bytes, "shown again after coming back");
    let scan = QrScanner::new();
    let scanned = req.frames.iter().rev().find_map(|f| scan.push(f.clone()).unwrap()).unwrap();
    assert_eq!(inspect_request(scanned.clone()).unwrap().name, "Tablet");
    assert!(matches!(old.approve_request_qr(scanned.clone(), "wrong".into()), Err(RvError::WrongPassword)));
    let answer = old.approve_request_qr(scanned, "master".into()).unwrap();
    let scan = QrScanner::new();
    let answer = answer.iter().find_map(|f| scan.push(f.clone()).unwrap()).unwrap();
    // The vault is in a folder: the new phone picks it itself.
    let QrJoin::NeedsFolder { .. } = new.finish_qr(answer.clone(), None).unwrap() else { panic!("folder expected") };
    let QrJoin::Joined { joined } = new.finish_qr(answer, Some(store.display().to_string())).unwrap() else { panic!("joined expected") };
    assert_eq!(joined.view.name, "Mine");
    assert!(new.members().unwrap().iter().any(|m| m.name == "Tablet"));

    // Files: the same request, shared as a file; the sign-in file comes back.
    let third = engine(&dir.path().join("third"));
    third.setup(true, "master".into()).unwrap();
    let req = third.join_without_store("Laptop".into()).unwrap();
    let info = inspect_request(req.bytes.clone()).unwrap();
    assert_eq!(info.code.letters, req.code.letters, "both devices show the same first code");
    let signin = old.approve_request_file(req.bytes, "master".into()).unwrap();
    assert!(!third.signin_file_store(signin.bytes.clone()).unwrap().is_empty(), "the file names the store");
    let k = third.open_signin_file(signin.bytes, store.display().to_string(), String::new(), String::new()).unwrap();
    assert_eq!(k.letters, signin.code.letters, "both devices show the same second code");
    let j = third.confirm_signin().unwrap();
    assert_eq!(j.view.name, "Mine");
}

#[test]
fn sftp_password_needs_a_confirmed_host_key() {
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    let loc = "sftp://me@example.org:2222/vaults/Personal";
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    assert!(e.store_from_form(loc, "", "pw").is_err(), "no key confirmed yet");
    // Without a password the system's ssh is used (desktop), no pin needed.
    assert!(e.store_from_form(loc, "", "").unwrap().auth.is_none());
    assert!(e.trust_host_key(loc.into(), "not a key".into()).is_err());
    e.trust_host_key(loc.into(), key.into()).unwrap();
    let spec = e.store_from_form(loc, "", "pw").unwrap();
    assert!(matches!(&spec.auth, Some(rootvault_core::store::StoreAuth::Ssh { host_key, .. }) if host_key == key));
    // Another port is another server.
    assert!(e.store_from_form("sftp://me@example.org/vaults/Personal", "", "pw").is_err());
}

#[test]
fn asset_links_verify_a_guess() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(false, "pin".into()).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "V".into(), "P".into(), "m".into()).unwrap();
    let add = |title: &str, url: &str| {
        e.save_item(Draft {
            item: None,
            template: "login".into(),
            title: title.into(),
            fields: vec![DraftField { name: "url".into(), value: url.into(), kind: None }],
            tags: vec![],
        })
        .unwrap()
    };
    let shop = add("Shop", "https://login.shopexample.com/signin");
    let cert = "AB".repeat(32);
    let file = format!(
        r#"[{{"relation":["delegate_permission/common.get_login_creds"],"target":{{"namespace":"android_app","package_name":"com.shopexample.app","sha256_cert_fingerprints":["{cert}"]}}}}]"#
    );
    // Only the registrable domain has the file; the host has none (cached, no network).
    let now = std::time::Instant::now();
    let ttl = std::time::Duration::from_secs(3600);
    e.asset_links.lock().unwrap().insert("login.shopexample.com".into(), (now, None, ttl));
    e.asset_links.lock().unwrap().insert("shopexample.com".into(), (now, Some(file.into_bytes()), ttl));

    let m = e.autofill_matches_for_app("com.shopexample.app".into(), vec![cert.to_lowercase()]).unwrap();
    assert_eq!(m.iter().map(|x| (x.id.as_str(), x.website, x.verified)).collect::<Vec<_>>(), [(shop.as_str(), true, true)]);
    // Another signing certificate: still only a guess.
    let m = e.autofill_matches_for_app("com.shopexample.app".into(), vec!["CD".repeat(32)]).unwrap();
    assert_eq!(m.iter().map(|x| (x.website, x.verified)).collect::<Vec<_>>(), [(false, false)]);
}

#[test]
fn generator_presets_prefs_history() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(true, "master pw".into()).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "Personal".into(), "Phone".into(), "master pw".into()).unwrap();

    let pw = PasswordOpts { length: 32, lower: true, upper: true, digits: true, symbols: false, avoid_ambiguous: true, exact: Exactly::default() };
    let one = generate_password(PasswordOpts { symbols: true, exact: Exactly { symbols: Some(1), ..Default::default() }, ..pw.clone() }).unwrap();
    assert_eq!(one.value.chars().filter(|c| !c.is_ascii_alphanumeric()).count(), 1, "{}", one.value);
    let g = generate_password(pw.clone()).unwrap();
    assert_eq!(g.value.chars().count(), 32);
    assert!(g.value.chars().all(|c| c.is_ascii_alphanumeric() && !"Il1O0o".contains(c)));
    assert!(g.bits > 150.0 && g.strength.score == 4 && g.strength.crack.len() == 2);
    assert!(generate_password(PasswordOpts { lower: false, upper: false, digits: false, symbols: false, ..pw.clone() }).is_err());
    let pp = PassphraseOpts { words: 5, separator: ".".into(), capitalize: true, number: false, short_words: false };
    assert_eq!(generate_passphrase(pp.clone()).unwrap().value.split('.').count(), 5);
    let u = generate_username(UsernameOpts { memorable: false, length: 9, digits: 0, capitalize: false }).unwrap();
    let m = generate_username(UsernameOpts { memorable: true, length: 9, digits: 5, capitalize: false }).unwrap();
    assert!(m.value.chars().rev().take(5).all(|c| c.is_ascii_digit()), "{}", m.value);
    assert_eq!(u.value.len(), 9);
    assert_eq!(plus_address("bob@example.org".into(), site_label("https://login.github.com".into()).unwrap()).unwrap(), "bob+github@example.org");
    assert!(catch_all_address("@mail.example".into()).unwrap().ends_with("@mail.example"));

    // A typed password is rated by the estimator; the unchanged generated value by its entropy.
    assert!(password_strength("password1".into(), None, None, vec![]).score <= 1);
    assert_eq!(password_strength(g.value.clone(), Some(g.value.clone()), Some(g.bits), vec![]).bits, g.bits);

    e.save_preset("Bank".into(), GenSettings::Passphrase { opts: pp.clone() }).unwrap();
    e.save_preset("Wifi".into(), GenSettings::Password { opts: pw.clone() }).unwrap();
    let presets = e.generator_presets().unwrap();
    assert_eq!(presets.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["Bank", "Wifi"]);
    assert_eq!(presets[0].settings, GenSettings::Passphrase { opts: pp });
    assert!(generate_with(presets[1].settings.clone()).unwrap().value.len() == 32);
    assert_eq!(e.default_preset().unwrap(), None);
    e.set_default_preset(Some("wifi".into())).unwrap();
    assert_eq!(e.default_preset().unwrap(), Some(GenSettings::Password { opts: pw.clone() }));
    assert!(e.generator_presets().unwrap()[1].is_default);
    e.set_default_preset(None).unwrap();
    assert_eq!(e.default_preset().unwrap(), None);
    e.remove_preset("bank".into()).unwrap();
    assert_eq!(e.generator_presets().unwrap().len(), 1);

    let saved = e.set_email_prefs(EmailPrefs { emails: vec![" a@example.org ".into(), "".into()], catch_all: "@example.net".into() }).unwrap();
    assert_eq!(saved, EmailPrefs { emails: vec!["a@example.org".into()], catch_all: "example.net".into() });
    assert_eq!(e.email_prefs().unwrap(), saved);
    assert!(e.set_email_prefs(EmailPrefs { emails: vec!["nope".into()], catch_all: String::new() }).is_err());

    e.record_generated("password".into(), g.value.clone()).unwrap();
    e.record_generated("username".into(), "swiftotter1".into()).unwrap();
    let h = e.generator_history().unwrap();
    assert_eq!(h.iter().map(|x| x.kind.as_str()).collect::<Vec<_>>(), ["username", "password"]);
    assert_eq!(h[0].value.as_deref(), Some("swiftotter1"));
    assert!(h[1].value.is_none(), "secrets stay in Rust until revealed");
    assert_eq!(e.history_value(h[1].id.clone()).unwrap(), g.value);
    e.clear_generator_history().unwrap();
    assert!(e.generator_history().unwrap().is_empty());

    // An SSH key pair for the item form; the public key goes into the history.
    let k = e.generate_ssh_key(" deploy@server ".into(), String::new()).unwrap();
    assert!(k.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert!(k.public_key.starts_with("ssh-ed25519 ") && k.public_key.ends_with(" deploy@server"));
    assert!(k.fingerprint.starts_with("SHA256:"));
    let h = e.generator_history().unwrap();
    assert_eq!(h[0].kind, "ssh");
    assert_eq!(e.history_value(h[0].id.clone()).unwrap(), k.public_key);
    assert!(e.generate_ssh_key("".into(), String::new()).unwrap().public_key.ends_with(" rootvault"));
    // A key made with the form's passphrase; the two are checked before saving.
    let k = e.generate_ssh_key("".into(), "secret".into()).unwrap();
    let draft = |pass: &str| Draft {
        item: None,
        template: "ssh_key".into(),
        title: "Server".into(),
        fields: vec![
            DraftField { name: "private_key".into(), value: k.private_key.clone(), kind: None },
            DraftField { name: "passphrase".into(), value: pass.into(), kind: None },
        ],
        tags: vec![],
    };
    assert!(e.key_warning(draft("secret")).unwrap().is_none());
    assert!(e.key_warning(draft("Secret")).unwrap().unwrap().title.contains("does not fit"));
    assert!(e.key_warning(draft("")).unwrap().unwrap().title.contains("missing"));
}

#[test]
fn trash_archive_and_item_history() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(true, "master pw".into()).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "Personal".into(), "Phone".into(), "master pw".into()).unwrap();
    let login = |item: Option<String>, title: &str, pw: &str| Draft {
        item,
        template: "login".into(),
        title: title.into(),
        fields: vec![DraftField { name: "password".into(), value: pw.into(), kind: None }],
        tags: Vec::new(),
    };
    let id = e.save_item(login(None, "Mail", "first")).unwrap();
    assert!(!e.item(id.clone()).unwrap().has_history);
    e.save_item(login(Some(id.clone()), "Mail account", "second")).unwrap();

    // History: title first, then the password; the current version first, secrets hidden.
    let d = e.item(id.clone()).unwrap();
    assert!(d.has_history && d.trash_note.is_none());
    let h = e.item_history(id.clone()).unwrap();
    assert_eq!(h[0].key, None);
    assert_eq!(h[0].entries.iter().map(|v| v.value.clone().unwrap()).collect::<Vec<_>>(), ["Mail account", "Mail"]);
    let pw = h.iter().find(|g| g.key.as_deref() == Some("password")).expect("password history");
    assert!(pw.entries[0].current && pw.entries.iter().all(|v| v.sensitive && v.value.is_none()));
    let old = pw.entries[1].version.clone();
    assert_eq!(e.item_history_value(id.clone(), "password".into(), old.clone()).unwrap(), "first");
    e.put_back(id.clone(), Some("password".into()), old).unwrap();
    e.put_back(id.clone(), None, h[0].entries[1].version.clone()).unwrap();
    assert_eq!(e.field_value(id.clone(), "password".into()).unwrap(), "first");
    assert_eq!(e.item(id.clone()).unwrap().title, "Mail");
    assert!(e.put_back(id.clone(), None, "garbage".into()).is_err());

    // Archive: still in the list (the app hides it unless searched), marked archived.
    e.set_archived(id.clone(), true).unwrap();
    assert!(e.item(id.clone()).unwrap().archived);
    assert!(e.view().unwrap().items[0].archived);
    e.set_archived(id.clone(), false).unwrap();
    assert!(!e.view().unwrap().items[0].archived);

    // Trash: gone from the list, in the trash with its deadline, restorable.
    let other = e.save_item(login(None, "Bank", "x")).unwrap();
    e.delete_item(id.clone()).unwrap();
    e.delete_item(other.clone()).unwrap();
    assert!(e.view().unwrap().items.is_empty());
    let trash = e.trash().unwrap();
    assert_eq!(trash.iter().map(|t| t.title.as_str()).collect::<Vec<_>>(), ["Bank", "Mail"], "newest deletion first");
    assert_eq!(trash[0].deleted_for_good, "in 30 days");
    assert_eq!(e.item(id.clone()).unwrap().trash_note.as_deref(), Some("in 30 days"));
    e.restore_item(id.clone()).unwrap();
    assert_eq!(e.view().unwrap().items.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["Mail"]);
    assert_eq!(e.trash().unwrap().len(), 1);
}

#[test]
fn search_filters_as_on_the_desktop() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(true, "master pw".into()).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "Personal".into(), "Phone".into(), "master pw".into()).unwrap();
    let draft = |template: &str, title: &str, tags: &[&str]| Draft {
        item: None,
        template: template.into(),
        title: title.into(),
        fields: Vec::new(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
    };
    let mail = e.save_item(draft("login", "Mail", &["Work"])).unwrap();
    e.save_item(draft("note", "Wi-Fi", &["Home", "Work"])).unwrap();
    let bank = e.save_item(draft("login", "Bank", &[])).unwrap();
    let old = e.save_item(draft("login", "Old mail", &[])).unwrap();
    e.set_archived(bank.clone(), true).unwrap();
    e.delete_item(old.clone()).unwrap();

    let all = ItemFilterSpec { active: true, archived: false, trash: false, types: Vec::new(), tags: Vec::new(), all_tags: true };
    let titles = |f: &FoundItems| f.items.iter().map(|i| i.title.clone()).collect::<Vec<_>>();
    // Default: active items only, sorted by title.
    assert_eq!(titles(&e.find_items(String::new(), all.clone()).unwrap()), ["Mail", "Wi-Fi"]);
    // Types and tags come from the vault.
    let choices = e.filter_choices().unwrap();
    let login = choices.types.iter().find(|t| t.name == "Login").unwrap().id.clone();
    let work = choices.tags.iter().find(|t| t.name == "Work").unwrap().id.clone();
    let home = choices.tags.iter().find(|t| t.name == "Home").unwrap().id.clone();
    assert_eq!(titles(&e.find_items(String::new(), ItemFilterSpec { types: vec![login], ..all.clone() }).unwrap()), ["Mail"]);
    let both = ItemFilterSpec { tags: vec![work, home], ..all.clone() };
    assert_eq!(titles(&e.find_items(String::new(), both.clone()).unwrap()), ["Wi-Fi"]);
    assert_eq!(titles(&e.find_items(String::new(), ItemFilterSpec { all_tags: false, ..both }).unwrap()), ["Mail", "Wi-Fi"]);
    // `type:` words, as on the desktop.
    assert_eq!(titles(&e.find_items("type:note".into(), all.clone()).unwrap()), ["Wi-Fi"]);
    // Nothing active matches: the counts say where the matches are.
    let f = e.find_items("bank".into(), all.clone()).unwrap();
    assert!(f.items.is_empty());
    assert_eq!((f.elsewhere_active, f.elsewhere_archived, f.elsewhere_trash), (0, 1, 0));
    let f = e.find_items("old".into(), all.clone()).unwrap();
    assert_eq!((f.elsewhere_archived, f.elsewhere_trash), (0, 1));
    // The trash, marked as such; no state picked shows every state.
    let t = e.find_items("mail".into(), ItemFilterSpec { active: false, trash: true, ..all.clone() }).unwrap();
    assert_eq!(titles(&t), ["Old mail"]);
    assert!(t.items[0].trashed);
    let any = e.find_items(String::new(), ItemFilterSpec { active: false, ..all }).unwrap();
    assert_eq!(any.items.len(), 4);
    assert!(any.items.iter().any(|i| i.id == mail));
}

#[test]
fn manage_tags() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(true, "master pw".into()).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "Personal".into(), "Phone".into(), "master pw".into()).unwrap();
    let id = e
        .save_item(Draft { item: None, template: "login".into(), title: "Mail".into(), fields: Vec::new(), tags: vec!["Work".into()] })
        .unwrap();
    let color = e.next_tag_color().unwrap();
    let home = e.add_tag("Home".into(), color.clone()).unwrap();
    assert!(e.add_tag("home".into(), "red".into()).is_err(), "names are unique, ignoring case");
    assert!(e.add_tag("X".into(), "nope".into()).is_err());
    let tags = e.tags().unwrap();
    assert_eq!(tags.iter().map(|t| (t.name.as_str(), t.items)).collect::<Vec<_>>(), [("Home", 0), ("Work", 1)]);
    assert_eq!(tags[0].color, color);
    let work = tags[1].id.clone();
    e.update_tag(work.clone(), "Job".into(), "#3584e4".into()).unwrap();
    assert!(e.update_tag(work.clone(), "Home".into(), "red".into()).is_err());
    assert_eq!(e.item(id.clone()).unwrap().tags, ["Job"]);
    e.remove_tag(work.clone()).unwrap();
    assert!(e.item(id.clone()).unwrap().tags.is_empty());
    assert!(e.remove_tag(work).is_err());
    assert_eq!(e.tags().unwrap().iter().map(|t| t.id.clone()).collect::<Vec<_>>(), [home]);
}

#[test]
fn item_types_edit_share_import() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let e = engine(dir.path());
    e.setup(true, "master pw".into()).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "Personal".into(), "Phone".into(), "master pw".into()).unwrap();
    assert!(e.templates().unwrap().iter().all(|t| t.builtin));
    let f = |key: Option<&str>, label: &str, kind| TypeFieldSpec { key: key.map(str::to_string), label: label.into(), kind };
    let id = e.save_item_type(None, "Router".into(), vec![f(None, "Admin URL", FieldType::Url), f(None, "Password", FieldType::Secret)], true).unwrap();
    let t = e.templates().unwrap().into_iter().find(|t| t.id == id).unwrap();
    assert!(!t.builtin);
    let pw_key = t.fields[1].key.clone();
    // Items keep their values when the type changes: existing fields keep their keys.
    let item = e
        .save_item(Draft { item: None, template: id.clone(), title: "Home router".into(), fields: vec![DraftField { name: pw_key.clone(), value: "s3cret".into(), kind: None }], tags: Vec::new() })
        .unwrap();
    e.save_item_type(Some(id.clone()), "Wi-Fi router".into(), vec![f(Some(&pw_key), "Admin password", FieldType::Secret), f(None, "Notes", FieldType::Multiline)], true).unwrap();
    assert_eq!(e.field_value(item.clone(), pw_key.clone()).unwrap(), "s3cret");
    assert!(e.save_item_type(None, "login".into(), vec![f(None, "X", FieldType::Text)], true).is_err(), "built-in names are taken");
    assert!(e.save_item_type(Some("login".into()), "Mine".into(), vec![f(None, "X", FieldType::Text)], true).is_err());
    assert!(e.remove_item_type("login".into()).is_err());

    // Watchtower leaves a type alone whose password check is off.
    assert_eq!(e.audit().unwrap().passwords, 1);
    e.save_item_type(Some(id.clone()), "Wi-Fi router".into(), vec![f(Some(&pw_key), "Admin password", FieldType::Secret), f(None, "Notes", FieldType::Multiline)], false).unwrap();
    assert!(!e.templates().unwrap().into_iter().find(|t| t.id == id).unwrap().check_passwords);
    assert_eq!(e.audit().unwrap().passwords, 0);

    // Share as JSON and import into another vault.
    let file = e.export_item_types(vec![id.clone()]).unwrap();
    assert_eq!(file.file_name, "Wi-Fi router.rootvault-type.json");
    assert!(file.json.contains("\"Admin password\"") && !file.json.contains("s3cret"));
    assert!(e.import_item_types(file.json.clone().into_bytes()).unwrap().contains("already in the vault"));
    e.remove_item_type(id.clone()).unwrap();
    assert!(e.templates().unwrap().iter().all(|t| t.id != id));
    assert_eq!(e.item(item).unwrap().template_name, "Wi-Fi router", "items keep the name of a deleted type");
    assert!(e.import_item_types(file.json.into_bytes()).unwrap().starts_with("Added “Wi-Fi router”"));
    assert!(e.import_item_types(b"{\"nope\":1}".to_vec()).is_err());
}

#[test]
fn wifi_networks_on_the_phone() {
    use crate::wifi::*;
    let dir = tempfile::tempdir().unwrap();
    let e = engine(dir.path());
    e.setup(true, "pw".into()).unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    e.create_vault(store.display().to_string(), String::new(), String::new(), "Main".into(), "Phone".into(), "pw".into()).unwrap();
    let before = e.view().unwrap().wifi_mark;

    // A scanned code fills the form.
    let qr = parse_wifi_qr("WIFI:T:WPA;S:home;P:12345678;H:true;;".into()).unwrap();
    assert!(matches!(parse_wifi_qr("https://example.org".into()), Err(RvError::Invalid { .. })));
    let f = |n: &str, v: &str| DraftField { name: n.into(), value: v.into(), kind: None };
    let fields = vec![f("ssid", &qr.ssid), f("password", &qr.password), f("security", &qr.security), f("hidden", if qr.hidden { "yes" } else { "no" })];
    let id = e.save_item(Draft { item: None, template: "wifi".into(), title: "Home".into(), fields, tags: vec![] }).unwrap();
    assert_ne!(e.view().unwrap().wifi_mark, before);

    let w = e.wifi().unwrap();
    assert!(w.suggest, "suggestions are on by default");
    assert_eq!((w.networks.len(), w.networks[0].ask, w.networks[0].saved), (1, true, WifiSaved::No));
    let l = e.wifi_logins(vec![id.clone()]).unwrap().remove(0);
    assert_eq!((l.ssid.as_str(), l.password.as_str(), l.security, l.hidden), ("home", "12345678", WifiSecurity::Wpa, true));
    e.wifi_asked(vec![id.clone()]).unwrap();
    e.wifi_saved(vec![WifiMark { id: id.clone(), mark: l.mark, ssid: l.ssid.clone() }]).unwrap();
    let w = e.wifi().unwrap();
    assert_eq!((w.networks[0].ask, w.networks[0].saved, w.saved_ssids), (false, WifiSaved::Yes, vec!["home".to_string()]));
    assert!(e.wifi_saved(vec![WifiMark { id: id.clone(), mark: "zz".into(), ssid: String::new() }]).is_err());

    let key = WifiKey { ssid: "home".into(), security: WifiSecurity::Wpa };
    e.wifi_set_suggested(vec![key.clone()]).unwrap();
    e.wifi_set_suggest(false).unwrap();
    assert_eq!(e.wifi_suggested().unwrap(), [key]);
    // A sync (which runs with a second session) keeps all of it.
    e.sync().unwrap();
    let w = e.wifi().unwrap();
    assert_eq!((w.suggest, w.networks[0].saved), (false, WifiSaved::Yes));
}

#[test]
fn paper_backup_restores_a_vault() {
    use crate::paper::*;
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    std::fs::create_dir_all(&store).unwrap();
    let location = store.display().to_string();
    let phone = engine(&dir.path().join("a"));
    phone.setup(true, "master".into()).unwrap();
    phone.create_vault(location.clone(), String::new(), String::new(), "Mine".into(), "Phone".into(), "master".into()).unwrap();
    phone.save_item(Draft { item: None, template: "note".into(), title: "Wifi".into(), fields: Vec::new(), tags: Vec::new() }).unwrap();
    phone.sync().unwrap();

    let form = |name: &str| PaperForm { name: name.into(), key: PaperKey::Sheet, protect: true, split: None };
    assert!(paper_risk(form("x")).ok);
    assert!(!paper_risk(PaperForm { split: Some(PaperSplit { need: 3, of: 2 }), ..form("x") }).ok);
    let name = phone.paper_defaults().unwrap().name;
    assert!(matches!(phone.create_paper(form(&name), "wrong".into()), Err(RvError::WrongPassword)));
    assert!(phone.paper_pdf(false).is_err());

    // One that is thrown away again.
    phone.create_paper(form("Thrown away"), "master".into()).unwrap();
    assert_eq!(phone.members().unwrap().len(), 2);
    phone.discard_paper().unwrap();
    assert_eq!(phone.members().unwrap().len(), 1);

    let made = phone.create_paper(form(&name), "master".into()).unwrap();
    let key = made.key.unwrap();
    assert!(made.reminder.unwrap().contains(&key));
    assert!(phone.check_paper_key("nope".into()).is_err());
    phone.check_paper_key(key.to_lowercase()).unwrap();
    let pdf = phone.paper_pdf(false).unwrap();
    assert_ne!(pdf, phone.paper_pdf(true).unwrap());
    let members = phone.members().unwrap();
    assert!(members[0].paper.is_none() && members[1].paper.is_some());
    phone.lock();
    phone.unlock("master".into()).unwrap();
    assert!(phone.paper_pdf(false).is_err(), "gone after a lock");

    let next = engine(&dir.path().join("b"));
    next.setup(true, "new".into()).unwrap();
    assert!(matches!(next.paper_start().unwrap(), PaperNext::Sheets { .. }));
    assert!(!is_paper_code("otpauth://totp/x".into()));
    assert!(next.paper_scan("otpauth://totp/x".into()).is_err());
    assert!(!paper_typing("ABC".into()).complete);
    assert!(matches!(next.paper_read_pdf(pdf.clone()).unwrap(), PaperNext::Unlock { key: true, password: true }));
    assert!(next.paper_unlock(key.clone(), "wrong".into()).is_err());
    let mut step = next.paper_unlock(key, "master".into()).unwrap();
    if let PaperNext::Store { .. } = step {
        assert!(next.paper_reach(dir.path().join("nothing").display().to_string(), String::new(), String::new()).is_err());
        step = next.paper_reach(location, String::new(), String::new()).unwrap();
    }
    let PaperNext::Found { name, items, problem, .. } = step else { panic!("found expected: {step:?}") };
    assert_eq!((name.as_str(), items, problem), ("Mine", 1, None));
    assert!(next.paper_join("New phone".into(), "wrong".into()).is_err());

    // Copying needs no current master password; joining does.
    let other = dir.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    let copied = next.paper_copy(other.display().to_string(), String::new(), String::new(), "Copy".into(), "New phone".into(), "fresh".into()).unwrap();
    assert_eq!((copied.view.name.as_str(), copied.view.items.len()), ("Copy", 1));
    assert!(matches!(next.paper_start().unwrap(), PaperNext::Sheets { .. }), "a new restore starts empty");
}
