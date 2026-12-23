use rootvault_core::crypto::KdfProfile;
use rootvault_core::{App, Home};
use rootvault_ffi::{Engine, Opened, VaultStatus};

const MASTER: &str = "master password";
const PROFILE: KdfProfile = KdfProfile::insecure_test();

#[test]
fn switching_sessions_discards_a_checked_signin_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let mut owner_app = App::setup_with(&Home::new(dir.path().join("owner")), b"pin", PROFILE, false).unwrap();
    let mut owner = owner_app.create_vault(&store, "Vault", "Owner", MASTER.as_bytes()).unwrap();
    let engine = Engine::new(dir.path().join("phone").to_string_lossy().into_owned(), true);
    engine.setup(false, "pin".into()).unwrap();
    let request = engine.join_without_store("Phone".into()).unwrap();
    let original = engine.vaults().unwrap().pop().unwrap().local_id;
    let (answer, _) = owner.approve_request_file(&request.bytes, MASTER.as_bytes()).unwrap();

    let check = || engine.open_signin_file(answer.clone(), store.to_string_lossy().into_owned(), String::new(), String::new()).unwrap();
    check();
    engine.join_without_store("Other".into()).unwrap();
    assert!(engine.confirm_signin().is_err());
    engine.open_vault(original.clone()).unwrap();
    check();
    engine.lock();
    engine.unlock("pin".into()).unwrap();
    engine.open_vault(original).unwrap();
    assert!(engine.confirm_signin().is_err());
    check();
    assert!(matches!(engine.confirm_signin().unwrap().view.status, VaultStatus::Active));
}

#[test]
fn polling_recovers_a_completed_join_and_password_unlock_finishes_linking() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let phone = dir.path().join("phone");
    let mut owner_app = App::setup_with(&Home::new(dir.path().join("owner")), b"pin", PROFILE, false).unwrap();
    let mut owner = owner_app.create_vault(&store, "Vault", "Owner", MASTER.as_bytes()).unwrap();
    let engine = Engine::new(phone.to_string_lossy().into_owned(), true);
    engine.setup(true, MASTER.into()).unwrap();
    let key = engine.quick_unlock_key().unwrap().unwrap();
    engine.lock();
    engine.unlock_with_key(key).unwrap();
    assert!(matches!(
        engine.join_vault(store.to_string_lossy().into_owned(), String::new(), String::new(), "Phone".into()).unwrap(),
        Opened::Joining { .. }
    ));
    let request = owner.pending_requests().unwrap().pop().unwrap();
    owner.approve_request(&request.id, MASTER.as_bytes()).unwrap();

    let local_id = engine.vaults().unwrap().pop().unwrap().local_id;
    let app = App::open(&Home::new(phone), MASTER.as_bytes(), PROFILE).unwrap();
    assert!(app.open_vault(&local_id).unwrap().sync().unwrap().joined);
    assert!(engine.poll_join().unwrap().is_some());
    assert!(!engine.unlock_info().unwrap().linked);

    engine.lock();
    engine.unlock(MASTER.into()).unwrap();
    engine.open_vault(local_id).unwrap();
    assert!(engine.unlock_info().unwrap().linked);
}

#[test]
fn poll_join_waits_for_the_first_snapshot_even_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let mut owner_app = App::setup_with(&Home::new(dir.path().join("owner")), b"pin", PROFILE, false).unwrap();
    let mut owner = owner_app.create_vault(&store, "Vault", "Owner", MASTER.as_bytes()).unwrap();
    owner.edit(|st, clock| st.add_item(clock, "note", "From the owner")).unwrap();

    let phone = dir.path().join("phone");
    let engine = Engine::new(phone.to_string_lossy().into_owned(), true);
    engine.setup(false, "pin".into()).unwrap();
    let location = store.to_string_lossy().into_owned();
    assert!(matches!(engine.join_vault(location, String::new(), String::new(), "Phone".into()).unwrap(), Opened::Joining { .. }));
    assert!(engine.poll_join().unwrap().is_none());
    assert!(matches!(engine.local_view().unwrap().status, VaultStatus::Joining));
    let local_id = engine.vaults().unwrap().pop().unwrap().local_id;

    let request = owner.pending_requests().unwrap().pop().unwrap();
    owner.approve_request(&request.id, MASTER.as_bytes()).unwrap();
    let snapshots = store.join("snapshots");
    let delayed = dir.path().join("delayed");
    std::fs::rename(&snapshots, &delayed).unwrap();
    std::fs::create_dir(&snapshots).unwrap();

    assert!(engine.poll_join().unwrap().is_none());
    let pending = engine.local_view().unwrap();
    assert!(matches!(pending.status, VaultStatus::Active));
    assert!(pending.items.is_empty());
    assert!(pending.alerts.is_empty());
    engine.close_vault();
    assert!(matches!(engine.open_vault(local_id).unwrap(), Opened::Joining { code: None, file: false }));
    assert!(engine.poll_join().unwrap().is_none());

    std::fs::remove_dir(&snapshots).unwrap();
    std::fs::rename(&delayed, &snapshots).unwrap();
    let joined = engine.poll_join().unwrap().unwrap().view;
    assert!(matches!(joined.status, VaultStatus::Active));
    assert_eq!(joined.items.len(), 1);
    assert_eq!(joined.items[0].title, "From the owner");
    assert_eq!(joined.sync_error, None);
}

#[test]
fn sync_reports_security_block_while_a_phone_edit_is_queued() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let engine = Engine::new(dir.path().join("phone").to_string_lossy().into_owned(), true);
    engine.setup(false, "pin".into()).unwrap();
    engine.create_vault(
        store.to_string_lossy().into_owned(), String::new(), String::new(), "Vault".into(), "Phone".into(), MASTER.into(),
    ).unwrap();
    let draft = rootvault_ffi::Draft { item: None, template: "note".into(), title: "Keep locally".into(), fields: vec![], tags: vec![] };
    engine.save_item(draft).unwrap();
    assert!(engine.local_view().unwrap().unsynced);

    let snapshot = std::fs::read_dir(store.join("snapshots")).unwrap().next().unwrap().unwrap().path();
    let hidden = dir.path().join("missing");
    std::fs::rename(&snapshot, &hidden).unwrap();

    let blocked = engine.sync().unwrap();
    assert!(blocked.unsynced && blocked.read_only);
    assert_eq!(blocked.items[0].title, "Keep locally");
    assert!(blocked.sync_error.as_deref().is_some_and(|e| e.contains("security alert")), "{:?}", blocked.sync_error);
    assert_eq!(std::fs::read_dir(store.join("snapshots")).unwrap().count(), 0);

    std::fs::rename(&hidden, &snapshot).unwrap();
    engine.dismiss_alert(blocked.alerts[0].id).unwrap();
    let uploaded = engine.sync().unwrap();
    assert!(!uploaded.unsynced && !uploaded.read_only);
    assert_eq!(uploaded.items[0].title, "Keep locally");
    assert_eq!(uploaded.sync_error, None);
    assert!(std::fs::read_dir(store.join("snapshots")).unwrap().count() > 1);
}
