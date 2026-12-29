//! Multi-device scenarios. Each device has its own home directory. Devices either share
//! one store folder, or each has its own copy that `sync_dirs` merges (like a sync tool).

use std::fs;
use std::path::{Path, PathBuf};

use rootvault_core::crypto::KdfProfile;
use rootvault_core::vault::{AlertKind, ForkChoice, Status};
use rootvault_core::{App, Error, Home, Session};

const P: KdfProfile = KdfProfile::insecure_test();
const PW: &[u8] = b"master password";

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Env { dir: tempfile::tempdir().unwrap() }
    }
    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }
    fn app(&self, name: &str) -> App {
        let home = Home::new(self.path(&format!("home-{name}")));
        if home.is_set_up() { App::open(&home, b"unlock", P).unwrap() } else { App::setup(&home, b"unlock", P).unwrap() }
    }
}

/// Union of two store folders (files are immutable, so copying missing files is a merge).
fn sync_dirs(a: &Path, b: &Path) {
    for sub in ["chain", "keys", "snapshots", "pending"] {
        let (da, db) = (a.join(sub), b.join(sub));
        fs::create_dir_all(&da).unwrap();
        fs::create_dir_all(&db).unwrap();
        for (from, to) in [(&da, &db), (&db, &da)] {
            for e in fs::read_dir(from).unwrap() {
                let e = e.unwrap();
                let target = to.join(e.file_name());
                if !target.exists() {
                    fs::copy(e.path(), target).unwrap();
                }
            }
        }
    }
}

fn copy_dir(a: &Path, b: &Path) {
    fs::create_dir_all(b).unwrap();
    sync_dirs(a, b);
}

fn add_note(s: &mut Session, title: &str) -> String {
    s.edit(|st, c| {
        let id = st.add_item(c, "note", title)?;
        st.set_value(c, &id, "notes", "body", None)?;
        Ok(id)
    })
    .unwrap()
}

fn titles(s: &Session) -> Vec<String> {
    let mut v: Vec<String> = s.state().unwrap().search("", false).iter().map(|(_, i)| i.title.val.clone()).collect();
    v.sort();
    v
}

/// Pair a new device via the shared store. Returns its session.
fn pair(env: &Env, old: &mut Session, name: &str, store: &Path) -> Session {
    let mut app = env.app(name);
    let (mut new, code) = app.begin_join(store, name).unwrap();
    let reqs = old.pending_requests().unwrap();
    let req = reqs.iter().find(|r| r.name == name).expect("request visible");
    assert_eq!(req.code, code, "both devices show the same code");
    assert!(req.current);
    old.approve_request(&req.id, PW).unwrap();
    let r = new.sync().unwrap();
    assert!(r.joined);
    assert_eq!(new.status(), Status::Active);
    new
}

#[test]
fn create_edit_reopen() {
    let env = Env::new();
    let mut app = env.app("a");
    let store = env.path("store");
    let mut s = app.create_vault(&store, "Personal", "Laptop", PW).unwrap();
    let id = s
        .edit(|st, c| {
            let id = st.add_item(c, "login", "Example")?;
            st.set_value(c, &id, "password", "hunter2", None)?;
            st.set_value(c, &id, "username", "alice", None)?;
            st.set_value(c, &id, "Recovery code", "1234", None)?;
            st.set_item_tags(c, &id, &["Work".into()])?;
            Ok(id)
        })
        .unwrap();
    drop(s);
    let app = env.app("a");
    let mut s = app.open_vault(&app.find_vault(None).unwrap().local_id).unwrap();
    s.sync().unwrap();
    let st = s.state().unwrap();
    let item = st.item(&id).unwrap();
    assert_eq!(item.field("password").unwrap().value, "hunter2");
    assert_eq!(item.field("c_recovery_code").unwrap().label, "Recovery code");
    assert_eq!(st.tag_name(&item.tags.val[0]), Some("Work"));
    assert!(s.alerts().is_empty(), "{:?}", s.alerts());
    assert_eq!(s.heads().len(), 1);

    // Wrong unlock secret.
    assert!(matches!(App::open(&Home::new(env.path("home-a")), b"nope", P), Err(Error::WrongPassword)));
}

#[test]
fn pairing_and_concurrent_merge() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "Personal", "Laptop", PW).unwrap();
    let shared = add_note(&mut a, "Shared");
    copy_dir(&sa, &sb);

    // B joins through its own synced copy of the folder.
    let mut app_b = env.app("b");
    let (mut b, code) = app_b.begin_join(&sb, "Phone").unwrap();
    sync_dirs(&sa, &sb);
    let req = a.pending_requests().unwrap().pop().unwrap();
    assert_eq!(req.code, code);
    assert!(matches!(a.approve_request(&req.id, b"wrong"), Err(Error::WrongPassword)));
    a.approve_request(&req.id, PW).unwrap();
    sync_dirs(&sa, &sb);
    assert!(b.sync().unwrap().joined);
    assert_eq!(titles(&b), vec!["Shared"]);
    assert_eq!(b.name(), "Personal");
    assert_eq!(b.members().unwrap().len(), 2);

    // Offline concurrent edits: same field on both, different items too.
    a.edit(|st, c| st.set_value(c, &shared, "notes", "from A", None)).unwrap();
    add_note(&mut a, "Only A");
    b.edit(|st, c| st.set_value(c, &shared, "notes", "from B", None)).unwrap();
    add_note(&mut b, "Only B");
    sync_dirs(&sa, &sb);
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(a.heads().len(), 2, "concurrent heads are routine");
    assert!(a.alerts().is_empty() && b.alerts().is_empty(), "{:?} {:?}", a.alerts(), b.alerts());
    let (sta, stb) = (a.state().unwrap(), b.state().unwrap());
    assert_eq!(titles(&a), vec!["Only A", "Only B", "Shared"]);
    assert_eq!(sta.items, stb.items, "both devices converge");
    let item = sta.item(&shared).unwrap();
    assert!(item.has_open_conflict());
    let winner = item.field("notes").unwrap().value.clone();
    let loser = if winner == "from A" { "from B" } else { "from A" };
    assert!(item.fields["notes"].hist.iter().any(|h| h.c && h.val.as_ref().unwrap().value == loser));

    // Next writer merges the heads.
    a.edit(|st, c| st.set_title(c, &shared, "Shared!")).unwrap();
    assert_eq!(a.heads().len(), 1);
    sync_dirs(&sa, &sb);
    b.sync().unwrap();
    assert_eq!(b.heads().len(), 1);

    // Notification on A about nothing (A wrote the block); B saw block 1 as its join.
    assert!(a.take_notices().unwrap().is_empty());
}

/// Pair a new device that uses its own copy of the store folder.
fn pair_via_copy(env: &Env, old: &mut Session, old_store: &Path, name: &str, new_store: &Path) -> Session {
    copy_dir(old_store, new_store);
    let mut app = env.app(name);
    let (mut new, code) = app.begin_join(new_store, name).unwrap();
    sync_dirs(old_store, new_store);
    let req = old.pending_requests().unwrap().into_iter().find(|r| r.name == name).unwrap();
    assert_eq!(req.code, code);
    old.approve_request(&req.id, PW).unwrap();
    sync_dirs(old_store, new_store);
    assert!(new.sync().unwrap().joined);
    new
}

fn sync_all(stores: &[&Path]) {
    for w in stores.windows(2) {
        sync_dirs(w[0], w[1]);
    }
    for w in stores.windows(2).rev() {
        sync_dirs(w[0], w[1]);
    }
}

#[test]
fn revocation_and_stale_snapshot_injection() {
    let env = Env::new();
    let (sa, sb, sc) = (env.path("store-a"), env.path("store-b"), env.path("store-c"));
    let mut a = env.app("a").create_vault(&sa, "Family", "Laptop", PW).unwrap();
    add_note(&mut a, "Before");
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    let mut c = pair_via_copy(&env, &mut a, &sa, "Tablet", &sc);
    sync_all(&[&sa, &sb, &sc]);
    b.sync().unwrap();
    c.sync().unwrap();
    assert_eq!(titles(&b), vec!["Before"]);
    let b_id = b.device_id();

    // A revokes B while B and C are offline.
    a.revoke(&b_id, PW).unwrap();
    assert!(!sa.join("keys").join(format!("{b_id}.key")).exists(), "key file is deleted");
    add_note(&mut a, "After revocation");
    // B (not yet aware, possibly malicious) and C (legit) write under the old block.
    add_note(&mut b, "Injected by B");
    add_note(&mut c, "Written by C offline");
    sync_all(&[&sa, &sb, &sc]);

    let r = a.sync().unwrap();
    assert!(r.ignored_snapshots >= 2, "stale snapshots are ignored: {r:?}");
    assert_eq!(titles(&a), vec!["After revocation", "Before"]);

    // C learns about the revocation and re-keys its own offline write.
    let r = c.sync().unwrap();
    assert!(r.wrote_snapshot, "{r:?}");
    assert!(!titles(&c).contains(&"Injected by B".to_string()));
    let notices = c.take_notices().unwrap();
    assert!(notices.iter().any(|n| n.message.contains("revoked a device") && n.message.contains("Phone")), "{notices:?}");

    sync_all(&[&sa, &sb, &sc]);
    a.sync().unwrap();
    assert_eq!(titles(&a), vec!["After revocation", "Before", "Written by C offline"]);

    // B finds out and erases its vault data but keeps its device key.
    b.sync().unwrap();
    assert_eq!(b.status(), Status::Revoked);
    assert!(b.state().is_none());
    assert!(b.alerts().iter().any(|al| al.kind == AlertKind::Revoked));
    assert!(matches!(b.edit(|_, _| Ok(())), Err(Error::Revoked)));
    let app_b = env.app("Phone");
    let reopened = app_b.open_vault(b.local_id()).unwrap();
    assert_eq!(reopened.device_id(), b_id, "device key survives revocation");
}

#[test]
fn rollback_is_detected_and_blocks_writes() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    add_note(&mut a, "One");
    add_note(&mut a, "Two");
    let head = a.heads()[0];
    fs::remove_file(store.join("snapshots").join(format!("{head}.snap"))).unwrap();
    a.sync().unwrap();
    assert!(a.is_read_only());
    let alert = a.alerts().iter().find(|x| x.kind == AlertKind::Rollback).unwrap().clone();
    assert!(matches!(a.edit(|_, _| Ok(())), Err(Error::ReadOnly)));
    assert_eq!(titles(&a), vec!["One", "Two"], "cached data is kept");
    a.dismiss_alert(alert.id).unwrap();
    add_note(&mut a, "Three");
    assert!(!a.is_read_only());

    // Chain rollback: remove the newest block.
    let mut b = pair(&env, &mut a, "Phone", &store);
    let _ = b.sync();
    let h = a.height().unwrap();
    let latest = a.latest_block().unwrap();
    fs::remove_file(store.join("chain").join(format!("{h}-{latest}.blk"))).unwrap();
    a.sync().unwrap();
    assert!(a.alerts().iter().any(|x| x.kind == AlertKind::Rollback && x.message.contains("chain")));
    assert!(a.is_read_only());
    assert!(matches!(a.edit(|_, _| Ok(())), Err(Error::ReadOnly)));
}

#[test]
fn block_with_invalid_signature_is_rejected() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    let height = b.height().unwrap();
    a.change_master_password(PW, b"pw-a").unwrap();
    // B's store gets a copy of A's new block with one changed character: the name
    // matches the content, but the signature does not.
    let latest = a.latest_block().unwrap();
    let mut forged = fs::read(sa.join("chain").join(format!("{}-{latest}.blk", height + 1))).unwrap();
    let pos = forged.windows(8).position(|w| w == b"\"meta\":\"").unwrap() + 10;
    forged[pos] = if forged[pos] == b'A' { b'B' } else { b'A' };
    let id = rootvault_core::crypto::Hash::of(&forged);
    fs::write(sb.join("chain").join(format!("{}-{id}.blk", height + 1)), &forged).unwrap();

    b.sync().unwrap();
    assert!(b.alerts().iter().any(|x| x.kind == AlertKind::Tamper && x.message.contains("invalid signature")), "{:?}", b.alerts());
    assert_eq!(b.height(), Some(height), "the forged block is not accepted");
    assert!(!b.is_read_only());
}

#[test]
fn tampered_files_are_ignored_and_reported() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    add_note(&mut a, "One");
    // A garbage snapshot with a fake name, and a modified copy of a real one.
    fs::write(store.join("snapshots").join(format!("{}.snap", "ab".repeat(32))), b"garbage").unwrap();
    let head = a.heads()[0];
    let real = fs::read(store.join("snapshots").join(format!("{head}.snap"))).unwrap();
    let mut forged = real.clone();
    let pos = forged.len() - 10;
    forged[pos] = if forged[pos] == b'A' { b'B' } else { b'A' };
    let forged_id = rootvault_core::crypto::Hash::of(&forged);
    fs::write(store.join("snapshots").join(format!("{forged_id}.snap")), &forged).unwrap();
    a.sync().unwrap();
    let tamper: Vec<_> = a.alerts().iter().filter(|x| x.kind == AlertKind::Tamper).collect();
    assert_eq!(tamper.len(), 2, "{tamper:?}");
    assert!(!a.is_read_only(), "tampering alone does not block writes");
    assert_eq!(titles(&a), vec!["One"]);

    // A join request whose content doesn't match its name is reported too.
    fs::write(store.join("pending").join(format!("{}.req", "cd".repeat(32))), b"garbage").unwrap();
    a.sync().unwrap();
    let tamper: Vec<_> = a.alerts().iter().filter(|x| x.kind == AlertKind::Tamper).collect();
    assert_eq!(tamper.len(), 3, "{tamper:?}");
    assert!(tamper.iter().any(|x| x.message.contains("pending")), "{tamper:?}");
    assert!(a.pending_requests().unwrap().is_empty());
}

#[test]
fn dismissing_one_of_several_rollbacks_republishes() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    add_note(&mut a, "One");
    let head = a.heads()[0];
    let h = a.height().unwrap();
    let latest = a.latest_block().unwrap();
    fs::remove_file(store.join("snapshots").join(format!("{head}.snap"))).unwrap();
    fs::remove_file(store.join("chain").join(format!("{h}-{latest}.blk"))).unwrap();
    a.sync().unwrap();
    let rollbacks: Vec<u64> = a.alerts().iter().filter(|x| x.kind == AlertKind::Rollback).map(|x| x.id).collect();
    assert!(rollbacks.len() >= 2, "{:?}", a.alerts());
    // Dismiss them one by one with a sync in between, as the CLI does, the snapshot
    // alert first: none comes back.
    for id in rollbacks.into_iter().rev() {
        a.dismiss_alert(id).unwrap();
        a.sync().unwrap();
    }
    assert!(a.alerts().iter().all(|x| x.kind != AlertKind::Rollback), "{:?}", a.alerts());
    assert!(!a.is_read_only());
    add_note(&mut a, "Two");
}

#[test]
fn file_based_onboarding() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    add_note(&mut a, "Hello");
    let mut app_b = env.app("b");
    let (b, request, code1) = app_b.begin_join_file("Air-gapped").unwrap();
    let (req, shown) = Session::inspect_request_file(&request).unwrap();
    assert_eq!(shown, code1);
    assert_eq!(req.name, "Air-gapped");
    let (signin, code2_old) = a.approve_request_file(&request, PW).unwrap();
    let pending = b.open_signin(&signin, Some(&rootvault_core::store::StoreSpec::local(&store).unwrap())).unwrap();
    assert_eq!(pending.code, code2_old);
    let mut b = b;
    let r = b.confirm_signin(pending).unwrap();
    assert!(r.joined);
    assert_eq!(titles(&b), vec!["Hello"]);
    add_note(&mut b, "From B");
    a.sync().unwrap();
    assert_eq!(titles(&a), vec!["From B", "Hello"]);
    assert!(a.take_notices().unwrap().is_empty());

    // A sign-in file for another device is useless.
    let (other, _, _) = env.app("c").begin_join_file("Other").unwrap();
    assert!(other.open_signin(&signin, Some(&rootvault_core::store::StoreSpec::local(&store).unwrap())).is_err());
}

#[test]
fn qr_onboarding() {
    use rootvault_core::pairing::{QrAssembler, qr_frames};
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    add_note(&mut a, "Hello");
    let mut app_b = env.app("b");
    let (b, request, _) = app_b.begin_join_file("Phone").unwrap();
    // First code: the request, animated; the old device collects the frames.
    let mut scan = QrAssembler::new();
    let frames = qr_frames(&request);
    assert!(frames.len() > 1, "a request does not fit one frame");
    let scanned = frames.iter().find_map(|f| scan.push(f).unwrap()).unwrap();
    assert_eq!(scanned, request);
    assert!(matches!(a.approve_request_qr(&scanned, b"wrong"), Err(Error::WrongPassword)));
    let answer = a.approve_request_qr(&scanned, PW).unwrap();
    let mut scan = QrAssembler::new();
    let answer = qr_frames(&answer).iter().find_map(|f| scan.push(f).unwrap()).unwrap();

    // The store comes from the code: nothing to type on the new device.
    let pending = b.open_qr_signin(&answer, None).unwrap();
    let mut b = b;
    assert!(b.confirm_signin(pending).unwrap().joined);
    assert_eq!(titles(&b), vec!["Hello"]);
    add_note(&mut b, "From B");
    a.sync().unwrap();
    assert_eq!(titles(&a), vec!["From B", "Hello"]);

    // The answer only opens on the device it was made for.
    let (other, _, _) = env.app("c").begin_join_file("Other").unwrap();
    assert!(other.open_qr_signin(&answer, None).is_err());
    // A store without the blocks is refused.
    let (mut d, req_d, _) = env.app("d").begin_join_file("Tablet").unwrap();
    let ans_d = a.approve_request_qr(&req_d, PW).unwrap();
    let empty = env.path("empty");
    fs::create_dir_all(&empty).unwrap();
    assert!(d.open_qr_signin(&ans_d, Some(&rootvault_core::store::StoreSpec::local(&empty).unwrap())).is_err());
    let p = d.open_qr_signin(&ans_d, None).unwrap();
    assert!(d.confirm_signin(p).unwrap().joined);
}

#[test]
fn password_change_and_stale_request() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    let mut app_b = env.app("b");
    let (_b, _) = app_b.begin_join(&store, "Phone").unwrap();
    a.change_master_password(PW, b"new password").unwrap();
    let req = a.pending_requests().unwrap().pop().unwrap();
    assert!(!req.current);
    assert!(a.approve_request(&req.id, b"new password").is_err(), "request for an older chain state");
    let mut app_c = env.app("Tablet");
    let (mut c, _) = app_c.begin_join(&store, "Tablet").unwrap();
    let req = a.pending_requests().unwrap().into_iter().find(|r| r.name == "Tablet").unwrap();
    assert!(matches!(a.approve_request(&req.id, PW), Err(Error::WrongPassword)));
    a.approve_request(&req.id, b"new password").unwrap();
    assert!(c.sync().unwrap().joined);
}

#[test]
fn fork_is_detected_when_own_block_is_deleted() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    a.change_master_password(PW, b"pw-a").unwrap();
    b.change_master_password(PW, b"pw-b").unwrap();
    // The storage holds only B's block at the new height: A's own block was deleted.
    let names = |d: &Path| fs::read_dir(d.join("chain")).unwrap().map(|e| e.unwrap().file_name()).collect::<Vec<_>>();
    let only_a: Vec<_> = names(&sa).into_iter().filter(|n| !names(&sb).contains(n)).collect();
    assert_eq!(only_a.len(), 1);
    fs::remove_file(sa.join("chain").join(&only_a[0])).unwrap();
    sync_dirs(&sa, &sb);

    a.sync().unwrap();
    assert!(a.alerts().iter().any(|x| x.kind == AlertKind::Fork), "{:?}", a.alerts());
    assert!(a.is_read_only());
    assert_ne!(a.latest_block(), b.latest_block(), "the rival must not be adopted silently");
    assert_eq!(a.fork_branches().unwrap().unwrap().1.len(), 2);
}

#[test]
fn fork_detection_and_resolution() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    add_note(&mut a, "Base");
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    // Both write a block at the same height while separated.
    a.change_master_password(PW, b"pw-a").unwrap();
    b.change_master_password(PW, b"pw-b").unwrap();
    sync_dirs(&sa, &sb);

    a.sync().unwrap();
    b.sync().unwrap();
    assert!(a.is_read_only() && b.is_read_only());
    assert!(matches!(a.edit(|_, _| Ok(())), Err(Error::ReadOnly)));
    let (height, branches) = a.fork_branches().unwrap().unwrap();
    assert_eq!(branches.len(), 2);
    assert!(branches.iter().all(|br| br.member));
    let fork_alert = a.alerts().iter().find(|x| x.kind == AlertKind::Fork).unwrap().id;
    assert!(a.dismiss_alert(fork_alert).is_err());

    // A keeps its own branch (signing on top of it needs that branch's password).
    let own = branches.iter().position(|br| br.author == "Laptop").unwrap();
    assert!(a.resolve_fork(ForkChoice::Keep(own), b"pw-b", None).is_err());
    a.resolve_fork(ForkChoice::Keep(own), b"pw-a", None).unwrap();
    assert!(!a.is_read_only());
    assert_eq!(a.height(), Some(height + 1));
    a.sync().unwrap();
    assert!(a.alerts().iter().all(|x| x.kind != AlertKind::Fork), "{:?}", a.alerts());

    // B sees the resolution, follows A's branch and leaves read-only mode.
    sync_dirs(&sa, &sb);
    b.sync().unwrap();
    assert_eq!(b.latest_block(), a.latest_block());
    assert!(!b.is_read_only(), "{:?}", b.alerts());
    add_note(&mut b, "After fork");
    sync_dirs(&sa, &sb);
    a.sync().unwrap();
    assert!(titles(&a).contains(&"After fork".to_string()));
    assert!(titles(&a).contains(&"Base".to_string()));
    // The old password and B's branch password no longer work.
    assert!(a.change_master_password(b"pw-b", b"x").is_err());
    a.change_master_password(b"pw-a", b"pw-final").unwrap();
}

#[test]
fn offline_edits_are_stashed_and_uploaded_later() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "Personal", "Laptop", PW).unwrap();
    add_note(&mut a, "online");
    let mut b = pair(&env, &mut a, "Phone", &store);

    // The store folder disappears (unmounted drive, sync tool paused on a moved folder).
    let away = env.path("store-away");
    fs::rename(&store, &away).unwrap();
    add_note(&mut a, "offline one");
    assert!(a.is_unsynced(), "edit is kept locally");
    add_note(&mut a, "offline two");
    assert!(matches!(a.sync(), Err(e) if rootvault_core::vault::is_offline(&e)));
    assert_eq!(titles(&a), vec!["offline one", "offline two", "online"]);

    // Reopening the app keeps the stash.
    drop(a);
    let app = env.app("a");
    let mut a = app.open_vault(&app.find_vault(None).unwrap().local_id).unwrap();
    assert!(a.is_unsynced());

    // Meanwhile the other device edits as well; both sides merge after reconnecting.
    fs::rename(&away, &store).unwrap();
    add_note(&mut b, "phone");
    let r = a.sync().unwrap();
    assert!(r.uploaded_local);
    assert!(!a.is_unsynced());
    b.sync().unwrap();
    assert_eq!(titles(&b), vec!["offline one", "offline two", "online", "phone"]);
    a.sync().unwrap();
    assert_eq!(titles(&a), titles(&b));
}

#[test]
fn settings_remember_one_time_answers() {
    let env = Env::new();
    let home = Home::new(env.path("home"));
    assert_eq!(home.settings().unwrap().v, 1);
    home.update_settings(|s| s.tpm_group_asked = true).unwrap();
    assert_eq!(fs::read_to_string(home.settings_path()).unwrap(), r#"{"tpm_group_asked":true,"v":1}"#);
    let s = home.settings().unwrap();
    assert!(s.tpm_group_asked && !s.tpm_bind_asked);
}

#[test]
fn master_password_as_unlock_secret() {
    use rootvault_core::vault::UnlockLink;
    let env = Env::new();
    let store = env.path("store");
    let home_a = Home::new(env.path("home-a"));
    let mut app_a = App::setup(&home_a, PW, P).unwrap();
    app_a.set_unlock_pending().unwrap();
    assert_eq!(app_a.unlock_link().unwrap(), UnlockLink::Pending);
    assert!(home_a.settings().unwrap().unlock_is_master);
    let mut a = app_a.create_vault(&store, "Personal", "Laptop", PW).unwrap();
    assert!(app_a.link_unlock(&a, b"wrong", true).is_err());
    app_a.link_unlock(&a, PW, true).unwrap();
    assert!(matches!(app_a.unlock_link().unwrap(), UnlockLink::Vault { .. }));

    // A local password change follows the link.
    a.change_master_password(PW, b"new pw").unwrap();
    assert!(app_a.master_password_changed(&a, b"new pw").unwrap());
    assert!(!app_a.unlock_link_outdated(&a).unwrap());
    drop(app_a);
    assert!(matches!(App::open(&home_a, PW, P), Err(Error::WrongPassword)));
    let app_a = App::open(&home_a, b"new pw", P).unwrap();

    // B links too; a change on A leaves B's unlock secret behind, which B notices.
    let home_b = Home::new(env.path("home-b"));
    let mut app_b = App::setup(&home_b, b"new pw", P).unwrap();
    let (mut b, _) = app_b.begin_join(&store, "Phone").unwrap();
    let req = a.pending_requests().unwrap().remove(0);
    a.approve_request(&req.id, b"new pw").unwrap();
    assert!(b.sync().unwrap().joined);
    app_b.link_unlock(&b, b"new pw", true).unwrap();
    a.change_master_password(b"new pw", b"third").unwrap();
    assert!(!app_b.unlock_link_outdated(&b).unwrap());
    b.sync().unwrap();
    assert!(app_b.unlock_link_outdated(&b).unwrap());
    app_b.link_unlock(&b, b"third", true).unwrap();
    assert!(!app_b.unlock_link_outdated(&b).unwrap());
    // Adding a device does not count as a password change.
    let (_c, _) = env.app("c").begin_join(&store, "Tablet").unwrap();
    let req = a.pending_requests().unwrap().remove(0);
    a.approve_request(&req.id, b"third").unwrap();
    b.sync().unwrap();
    assert!(!app_b.unlock_link_outdated(&b).unwrap());

    // Removing the linked vault ends the link; a separate secret ends it as well.
    app_b.remove_vault(b.local_id()).unwrap();
    assert_eq!(app_b.unlock_link().unwrap(), UnlockLink::Separate);
    assert!(!home_b.settings().unwrap().unlock_is_master);
    drop(app_a);
}

#[test]
fn generator_history_is_synced() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    a.record_generated("password", "pw-from-a").unwrap();
    let mut b = pair(&env, &mut a, "Phone", &store);
    b.record_generated("username", "user-from-b").unwrap();
    a.sync().unwrap();
    let values = |s: &Session| s.generator_history().iter().map(|e| e.value.clone()).collect::<Vec<_>>();
    assert_eq!(values(&a), ["user-from-b", "pw-from-a"]);
    assert_eq!(values(&b), values(&a));

    // Clearing on one device clears everywhere; the history survives a reopen.
    b.clear_generator_history().unwrap();
    a.sync().unwrap();
    assert!(a.generator_history().is_empty());
    a.record_generated("email", "x@example.org").unwrap();
    let app = env.app("a");
    let reopened = app.open_vault(a.local_id()).unwrap();
    assert_eq!(values(&reopened), ["x@example.org"]);
}

#[test]
fn rejected_and_withdrawn_requests_and_no_second_join() {
    let env = Env::new();
    let store = env.path("store");
    let a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();

    // A member rejects a request: its file is gone.
    let mut app_b = env.app("b");
    let (_b, _) = app_b.begin_join(&store, "Phone").unwrap();
    let req = a.pending_requests().unwrap().remove(0);
    a.reject_request(&req.id).unwrap();
    assert!(a.pending_requests().unwrap().is_empty());

    // The new device gives up: removing its waiting entry withdraws the request.
    let mut app_c = env.app("Tablet");
    let (c, _) = app_c.begin_join(&store, "Tablet").unwrap();
    assert_eq!(a.pending_requests().unwrap().len(), 1);
    // Asking again from the same device is refused while the first join waits.
    assert!(matches!(app_c.begin_join(&store, "Tablet"), Err(rootvault_core::Error::Exists(_))));
    app_c.remove_vault(c.local_id()).unwrap();
    assert!(a.pending_requests().unwrap().is_empty());

    // A member device cannot join its own vault a second time.
    let mut app_a = env.app("a");
    let held = app_a.held_vault(&store).unwrap().expect("held");
    assert_eq!(held.name, "V");
    assert!(matches!(app_a.begin_join(&store, "Laptop 2"), Err(rootvault_core::Error::Exists(_))));
}

#[test]
fn join_refuses_ambiguous_stores() {
    let env = Env::new();
    let is_security = |r: Result<(Session, rootvault_core::pairing::Code), Error>, what: &str| {
        matches!(r, Err(Error::Security(m)) if m.contains(what))
    };

    // Two valid genesis blocks in one store: the new device can't tell which vault is real.
    let (s1, s2) = (env.path("store-1"), env.path("store-2"));
    env.app("x").create_vault(&s1, "One", "Laptop", PW).unwrap();
    env.app("y").create_vault(&s2, "Two", "Laptop", PW).unwrap();
    for e in fs::read_dir(s2.join("chain")).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), s1.join("chain").join(e.file_name())).unwrap();
    }
    assert!(is_security(env.app("new-1").begin_join(&s1, "Tablet"), "genesis"));

    // An unresolved fork: joining must wait until an existing device resolves it.
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    a.change_master_password(PW, b"pw-a").unwrap();
    b.change_master_password(PW, b"pw-b").unwrap();
    sync_dirs(&sa, &sb);
    assert!(is_security(env.app("new-2").begin_join(&sa, "Tablet"), "fork"));
}

#[test]
fn fork_merge_and_compromised() {
    let names = |s: &Session| {
        let mut v: Vec<String> = s.members().unwrap().into_iter().map(|m| m.name).collect();
        v.sort();
        v
    };
    for compromised in [false, true] {
        let env = Env::new();
        let (sa, sb) = (env.path("store-a"), env.path("store-b"));
        let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
        let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
        // While separated, each side adds a device: two blocks at the same height.
        let _c = pair(&env, &mut a, "Tablet", &sa);
        let _d = pair(&env, &mut b, "Desktop", &sb);
        sync_dirs(&sa, &sb);
        a.sync().unwrap();
        assert!(a.is_read_only());
        if compromised {
            assert!(a.resolve_fork(ForkChoice::Compromised, PW, None).is_err(), "needs a new master password");
            a.resolve_fork(ForkChoice::Compromised, PW, Some(b"new master password")).unwrap();
            assert_eq!(names(&a), ["Laptop", "Phone"], "membership from before the fork");
        } else {
            a.resolve_fork(ForkChoice::Merge, PW, None).unwrap();
            assert_eq!(names(&a), ["Desktop", "Laptop", "Phone", "Tablet"], "union of both additions");
        }
        assert!(!a.is_read_only(), "{:?}", a.alerts());
        sync_dirs(&sa, &sb);
        b.sync().unwrap();
        assert_eq!(b.latest_block(), a.latest_block());
        assert!(!b.is_read_only(), "{:?}", b.alerts());
        add_note(&mut b, "After");
    }
}

#[test]
fn relocate_to_another_store() {
    let env = Env::new();
    let (old, new) = (env.path("old"), env.path("new"));
    let mut a = env.app("a").create_vault(&old, "Personal", "Laptop", PW).unwrap();
    add_note(&mut a, "one");
    let mut b = pair(&env, &mut a, "Phone", &old);
    let mut c = pair(&env, &mut a, "Tablet", &old);
    add_note(&mut c, "from C before the move");

    // A moves first: everything is copied, the new folder is set up.
    let r = a.relocate(&new).unwrap();
    assert!(r.created && r.old_reachable && r.copied > 0, "{r:?}");
    assert_eq!(a.store_path(), new.to_str().unwrap());
    add_note(&mut a, "after A moved");

    // B still uses the old folder meanwhile, then moves too.
    add_note(&mut b, "from B on the old store");
    let r = b.relocate(&new).unwrap();
    assert!(!r.created && r.old_reachable);
    a.sync().unwrap();
    assert_eq!(titles(&a), ["after A moved", "from B on the old store", "from C before the move", "one"]);

    // The old folder is gone before C moves: C brings only what it knows.
    fs::remove_dir_all(&old).unwrap();
    add_note(&mut c, "C offline");
    let r = c.relocate(&new).unwrap();
    assert!(!r.old_reachable);
    for s in [&mut a, &mut b, &mut c] {
        s.sync().unwrap();
        assert!(s.alerts().is_empty(), "{:?}", s.alerts());
    }
    assert_eq!(titles(&b), ["C offline", "after A moved", "from B on the old store", "from C before the move", "one"]);

    // Another vault's store is refused; the same store with new credentials is fine.
    let other = env.path("other");
    env.app("x").create_vault(&other, "Other", "X", PW).unwrap();
    assert!(a.relocate(&other).is_err());
    assert_eq!(a.store_path(), new.to_str().unwrap());
    a.relocate(&new).unwrap();
}

fn snapshot_files(store: &Path) -> usize {
    fs::read_dir(store.join("snapshots")).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".snap")).count()
}

const DAY: u64 = 24 * 3600 * 1000;

#[test]
fn garbage_collection_keeps_recent_snapshots_and_offline_devices_follow() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    let mut b = pair(&env, &mut a, "Phone", &store);
    add_note(&mut b, "From the phone");
    a.sync().unwrap();
    // The phone goes offline (stops syncing); the laptop keeps writing.
    for i in 0..25 {
        add_note(&mut a, &format!("Note {i}"));
    }
    let before = snapshot_files(&store);
    assert!(before > 25, "{before}");
    let dry = a.collect_garbage(true).unwrap();
    assert_eq!(snapshot_files(&store), before, "a dry run deletes nothing");
    let r = a.collect_garbage(false).unwrap();
    assert_eq!(r.deleted_snapshots, dry.deleted_snapshots);
    assert_eq!(r.kept_snapshots, 10, "{r:?}");
    assert_eq!(snapshot_files(&store), 10);
    assert!(a.heads().iter().all(|h| store.join("snapshots").join(format!("{h}.snap")).exists()));

    // The phone's last known head is gone, but a current snapshot includes it: no alert.
    let rb = b.sync().unwrap();
    assert!(rb.new_alerts.is_empty(), "{:?}", rb.new_alerts);
    assert!(!b.is_read_only());
    assert_eq!(titles(&b).len(), 26);
    add_note(&mut b, "Back online");
    a.sync().unwrap();
    assert_eq!(titles(&a).len(), 27);

    // A real rollback is still caught after a collection: hide the newest snapshot.
    let head = a.heads()[0];
    fs::remove_file(store.join("snapshots").join(format!("{head}.snap"))).unwrap();
    b.sync().unwrap();
    assert!(b.alerts().iter().any(|x| x.kind == AlertKind::Rollback), "{:?}", b.alerts());
}

#[test]
fn trash_is_purged_after_30_days_and_stays_purged() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    let mut b = pair(&env, &mut a, "Phone", &store);
    let old = add_note(&mut a, "Old");
    let back = add_note(&mut a, "Comes back");
    add_note(&mut a, "Live");
    a.edit(|st, c| {
        st.delete_item(c, &old)?;
        st.delete_item(c, &back)
    })
    .unwrap();
    b.sync().unwrap();
    // Offline, the phone restores one of the two.
    let b_store = env.path("b-offline");
    copy_dir(&store, &b_store);
    b.relocate(&b_store).unwrap();
    b.edit(|st, c| st.restore_item(c, &back)).unwrap();

    // Not due yet.
    let now = rootvault_core::hlc::now_millis();
    assert_eq!(a.collect_garbage_at(now + 29 * DAY, false).unwrap().purged_items, 0);
    let r = a.collect_garbage_at(now + 31 * DAY, false).unwrap();
    assert_eq!(r.purged_items, 2);
    assert!(!a.state().unwrap().items.contains_key(&old));

    // The phone comes back with its old copy: the purged item does not return, the
    // restored one wins over the purge.
    sync_dirs(&store, &b_store);
    b.relocate(&store).unwrap();
    a.sync().unwrap();
    for s in [&a, &b] {
        let st = s.state().unwrap();
        assert!(!st.items.contains_key(&old), "purged item came back");
        assert!(st.items.get(&back).is_some_and(|i| !i.is_trashed()));
        assert_eq!(titles(s), vec!["Comes back", "Live"]);
    }
}

const PW_T: &[u8] = b"travel vault password";

#[test]
fn travel_mode_round_trip() {
    let env = Env::new();
    let (sm, st) = (env.path("main"), env.path("travel"));
    let mut app = env.app("a");
    let mut m = app.create_vault(&sm, "Main", "Laptop", PW).unwrap();
    add_note(&mut m, "Secret");
    let mut t = app.create_vault(&st, "Travel", "Laptop", PW_T).unwrap();
    add_note(&mut t, "Boarding pass");
    let mut b = pair(&env, &mut m, "Desktop", &sm);
    let m_id = m.local_id().to_string();
    drop(m);

    // The vault opened last opens first after an unlock; other processes see it too.
    assert!(app.start_vault(&app.vaults().unwrap()).is_none(), "two vaults and none was opened yet");
    app.remember_vault(&m_id).unwrap();
    let other = App::open(&Home::new(env.path("home-a")), b"unlock", P).unwrap();
    assert_eq!(other.start_vault(&other.vaults().unwrap()).unwrap().local_id, m_id);

    // The same unlock secret is refused; a wrong master password too.
    assert!(app.enter_travel(&m_id, PW, b"unlock").is_err());
    assert!(matches!(app.enter_travel(&m_id, b"wrong", b"new unlock"), Err(Error::WrongPassword)));
    app.enter_travel(&m_id, PW, b"new unlock").unwrap();
    let names: Vec<String> = app.vaults().unwrap().into_iter().map(|v| v.name).collect();
    assert_eq!(names, vec!["Travel"]);
    assert_eq!(app.start_vault(&app.vaults().unwrap()).unwrap().name, "Travel", "the only vault");
    assert!(!env.path("home-a").join("vaults").join(format!("{m_id}.box")).exists());
    drop(app);
    let home = Home::new(env.path("home-a"));
    assert!(matches!(App::open(&home, b"unlock", P), Err(Error::WrongPassword)));
    let mut app = App::open(&home, b"new unlock", P).unwrap();
    assert_eq!(app.vaults().unwrap().len(), 1);

    // During the trip the desktop writes items and adds a device.
    add_note(&mut b, "Written during the trip");
    let _c = pair(&env, &mut b, "Tablet", &sm);
    for _ in 0..12 {
        add_note(&mut b, "More");
    }
    b.collect_garbage(false).unwrap();

    // Back home: a wrong master password finds nothing, the right one reconnects.
    assert!(matches!(app.return_from_travel(&sm, b"wrong"), Err(Error::NotFound(_))));
    assert!(app.return_from_travel(&st, PW).is_err(), "another vault's store");
    let (m, r) = app.return_from_travel(&sm, PW).unwrap();
    assert!(app.start_vault(&app.vaults().unwrap()).is_none(), "Travel Mode forgot which vault was open");
    assert!(r.new_alerts.is_empty(), "{:?}", r.new_alerts);
    assert_eq!(m.status(), Status::Active);
    assert!(titles(&m).contains(&"Written during the trip".to_string()) && titles(&m).contains(&"Secret".to_string()));
    assert_eq!(m.height(), b.height());
    // The slot is empty again.
    drop(m);
    let only = app.vaults().unwrap().into_iter().find(|v| v.name == "Main").unwrap();
    app.remove_vault(&only.local_id).unwrap();
    assert!(matches!(app.return_from_travel(&sm, PW), Err(Error::NotFound(_))));
    drop(t);
}

#[test]
fn travel_mode_refuses_unsynced_edits_and_a_revoked_device_cannot_return() {
    let env = Env::new();
    let (sm, offline) = (env.path("main"), env.path("unplugged"));
    let mut app = env.app("a");
    let mut m = app.create_vault(&sm, "Main", "Laptop", PW).unwrap();
    let mut b = pair(&env, &mut m, "Desktop", &sm);
    // Edits while the store is unreachable must be uploaded first.
    fs::rename(&sm, &offline).unwrap();
    add_note(&mut m, "Offline");
    assert!(m.is_unsynced());
    let id = m.local_id().to_string();
    let a_dev = m.device_id();
    drop(m);
    let err = app.enter_travel(&id, PW, b"new unlock").unwrap_err();
    assert!(err.to_string().contains("not uploaded"), "{err}");
    fs::rename(&offline, &sm).unwrap();
    app.enter_travel(&id, PW, b"new unlock").unwrap();

    // Revoked during the trip: the device cannot come back.
    b.revoke(&a_dev, PW).unwrap();
    assert!(matches!(app.return_from_travel(&sm, PW), Err(Error::Revoked)));
}

#[test]
fn sub_vault_link_adds_main_vault_devices() {
    let env = Env::new();
    let (sm, st) = (env.path("main"), env.path("shared"));
    let mut app = env.app("a");
    let mut m = app.create_vault(&sm, "Main", "Laptop", PW).unwrap();
    let mut t = app.create_vault(&st, "Family", "Laptop", PW_T).unwrap();
    add_note(&mut t, "Wifi");
    assert!(m.create_link(&mut t, b"wrong", "Linked access").is_err());
    m.create_link(&mut t, PW_T, "Linked access").unwrap();
    assert!(matches!(m.create_link(&mut t, PW_T, "Again"), Err(Error::Exists(_))));
    let names: Vec<String> = t.members().unwrap().into_iter().map(|x| x.name).collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"Linked access".to_string()));
    // The sub-vault's store holds nothing that names the main vault.
    for f in common_walk(&st) {
        assert!(!fs::read(&f).unwrap().windows(m.vault_id().len()).any(|w| w == m.vault_id().as_bytes()), "{f:?}");
    }

    // A second device of the main vault adds itself to the sub-vault through the link.
    let b = pair(&env, &mut m, "Desktop", &sm);
    let mut app_b = env.app("Desktop");
    let tb = app_b.open_link(&b, "family", "Desktop").unwrap();
    assert_eq!(tb.status(), Status::Active);
    assert_eq!(titles(&tb), vec!["Wifi"]);
    assert!(t.sync().unwrap().new_alerts.is_empty());
    assert_eq!(t.members().unwrap().len(), 3);
    assert!(matches!(app_b.open_link(&b, "family", "Desktop"), Err(Error::Exists(_))), "already held");

    // Revoking the link device in the sub-vault disables the link.
    let link_dev = t.members().unwrap().into_iter().find(|x| x.name == "Linked access").unwrap().id;
    t.revoke(&link_dev, PW_T).unwrap();
    let c = pair(&env, &mut m, "Tablet", &sm);
    let mut app_c = env.app("Tablet");
    let Err(e) = app_c.open_link(&c, "family", "Tablet") else { panic!("the revoked link still works") };
    assert!(e.to_string().contains("no longer works"), "{e}");
    assert_eq!(app_c.vaults().unwrap().len(), 1, "no half-joined sub-vault is left behind");

    m.remove_link("family").unwrap();
    assert!(m.state().unwrap().live_links().is_empty());
}

fn common_walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() { out.extend(common_walk(&p)) } else { out.push(p) }
    }
    out
}
