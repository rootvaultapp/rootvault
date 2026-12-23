//! A platform folder backend (Android's Storage Access Framework) plugged in through
//! `store::set_platform_folder`. Its own test binary, because the hook is process-wide.

use std::path::PathBuf;
use std::sync::{Arc, atomic::{AtomicBool, AtomicU8, Ordering}};

use rootvault_core::crypto::KdfProfile;
use rootvault_core::store::{self, Backend, Fetched, StoreKind, StoreSpec};
use rootvault_core::{App, Error, Home, Result};

/// Stands in for the Kotlin SAF folder: plain files under a directory.
#[derive(Debug)]
struct DirFolder {
    path: PathBuf,
    fail_snapshot_write: Arc<AtomicBool>,
    block_write_failure: Arc<AtomicU8>,
    fail_snapshot_list: Arc<AtomicBool>,
}

impl Backend for DirFolder {
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        if dir == "snapshots" && self.fail_snapshot_list.load(Ordering::Relaxed) {
            return Err(Error::Unreachable("snapshot listing interrupted".into()));
        }
        match std::fs::read_dir(self.path.join(dir)) {
            Ok(rd) => Ok(rd.filter_map(|e| e.ok()?.file_name().into_string().ok()).collect()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }
    fn get(&self, dir: &str, name: &str) -> Result<Fetched> {
        match std::fs::read(self.path.join(dir).join(name)) {
            Ok(d) => Ok(Fetched::Data(d)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Fetched::Missing),
            Err(e) => Err(e.into()),
        }
    }
    fn exists(&self, dir: &str, name: &str) -> Result<bool> {
        Ok(self.path.join(dir).join(name).exists())
    }
    fn put_new(&self, dir: &str, name: &str, bytes: &[u8]) -> Result<bool> {
        if dir == "snapshots" && self.fail_snapshot_write.load(Ordering::Relaxed) {
            return Err(Error::Format("snapshot write rejected".into()));
        }
        let block_failure = if dir == "chain" { self.block_write_failure.load(Ordering::Relaxed) } else { 0 };
        if block_failure == 1 {
            return Err(Error::Unreachable("interrupted before writing block".into()));
        }
        let p = self.path.join(dir).join(name);
        if p.exists() {
            return if std::fs::read(&p)? == bytes { Ok(false) } else { Err(Error::Exists(format!("{dir}/{name}"))) };
        }
        std::fs::write(p, bytes)?;
        if block_failure == 2 {
            return Err(Error::Unreachable("interrupted after writing block".into()));
        }
        Ok(true)
    }
    fn delete(&self, dir: &str, name: &str) -> Result<()> {
        let _ = std::fs::remove_file(self.path.join(dir).join(name));
        Ok(())
    }
    fn init(&self) -> Result<()> {
        for d in ["chain", "keys", "snapshots", "pending"] {
            std::fs::create_dir_all(self.path.join(d))?;
        }
        Ok(())
    }
    fn open(&self) -> Result<()> {
        if self.path.join("chain").is_dir() { Ok(()) } else { Err(Error::invalid("no vault here")) }
    }
    fn remote(&self) -> bool {
        false
    }
}

#[test]
fn content_uri_opens_through_the_platform_folder() {
    let uri = "content://com.android.externalstorage.documents/tree/primary%3ASync%2FRootvault";
    let spec = StoreSpec::parse(uri, None).unwrap();
    assert_eq!(spec.locator, uri, "kept verbatim");
    assert_eq!(spec.kind().unwrap(), StoreKind::Local);
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path().join("home"));
    let mut app = App::setup_with(&home, b"pin", KdfProfile::insecure_test(), false).unwrap();
    // Without the hook the app says so instead of guessing.
    assert!(app.create_vault(&spec, "V", "Phone", b"master").is_err());

    let folder = dir.path().join("folder");
    let seen = folder.clone();
    let expected = uri.to_string();
    let fail_snapshot_write = Arc::new(AtomicBool::new(false));
    let fail_snapshot_list = Arc::new(AtomicBool::new(false));
    let block_write_failure = Arc::new(AtomicU8::new(0));
    let block_failures = Arc::clone(&block_write_failure);
    let writes = Arc::clone(&fail_snapshot_write);
    let lists = Arc::clone(&fail_snapshot_list);
    assert!(store::set_platform_folder(Box::new(move |u| {
        assert_eq!(u, expected);
        Ok(Box::new(DirFolder {
            path: seen.clone(),
            block_write_failure: Arc::clone(&block_failures),
            fail_snapshot_write: Arc::clone(&writes),
            fail_snapshot_list: Arc::clone(&lists),
        }) as Box<dyn Backend>)
    })));
    let mut s = app.create_vault(&spec, "V", "Phone", b"master").unwrap();
    s.edit(|st, c| st.add_item(c, "note", "Hello").map(|_| ())).unwrap();
    s.sync().unwrap();
    assert!(std::fs::read_dir(folder.join("snapshots")).unwrap().count() > 0);
    assert!(std::fs::read_dir(folder.join("chain")).unwrap().count() > 0);
    let id = s.local_id().to_string();
    drop(s);
    let mut s = app.open_vault(&id).unwrap();
    assert!(s.state().unwrap().items.values().any(|i| i.title.val == "Hello"));

    s.edit(|st, c| {
        fail_snapshot_write.store(true, Ordering::Relaxed);
        st.add_item(c, "note", "Saved locally")
    }).unwrap();
    assert!(s.is_unsynced());
    assert!(s.pending_upload_message().unwrap().contains("snapshot write rejected"));
    let cached = app.open_vault(&id).unwrap();
    assert!(cached.is_unsynced());
    assert!(cached.state().unwrap().items.values().any(|i| i.title.val == "Saved locally"));
    assert!(matches!(s.sync(), Err(Error::Format(_))));
    fail_snapshot_write.store(false, Ordering::Relaxed);
    s.sync().unwrap();
    assert!(!s.is_unsynced());

    let profile = KdfProfile::insecure_test();
    let peer = Home::new(dir.path().join("peer"));
    let mut peer = App::setup_with(&peer, b"pin", profile, false).unwrap();
    let (mut joined, _) = peer.begin_join(&spec, "Peer").unwrap();
    let request = s.pending_requests().unwrap().pop().unwrap();
    fail_snapshot_write.store(true, Ordering::Relaxed);
    let block = s.approve_request(&request.id, b"master").unwrap();
    assert!(s.is_unsynced());
    assert_eq!(s.latest_block(), Some(block));

    fail_snapshot_list.store(true, Ordering::Relaxed);
    assert!(matches!(joined.sync(), Err(Error::Unreachable(_))));
    assert_eq!(joined.status(), rootvault_core::vault::Status::Active);
    fail_snapshot_list.store(false, Ordering::Relaxed);
    fail_snapshot_write.store(false, Ordering::Relaxed);
    let mut s = app.open_vault(&id).unwrap();
    assert!(matches!(s.approve_request(&request.id, b"wrong"), Err(Error::WrongPassword)));
    assert_eq!(s.approve_request(&request.id, b"master").unwrap(), block);
    assert!(!s.is_unsynced());
    joined.sync().unwrap();
    let items = &joined.state().unwrap().items;
    assert_eq!(items.values().filter(|i| i.title.val == "Saved locally").count(), 1);

    let (_, request, _) = peer.begin_join_file("Journal failure").unwrap();
    let approvals = home.dir.join("vaults").join(format!("{id}.approvals"));
    let obstructed = approvals.join(rootvault_core::crypto::Hash::of(&request).to_string());
    std::fs::create_dir(&obstructed).unwrap();
    let chain = store::Store::open(&spec).unwrap();
    let before = chain.block_names().unwrap();
    assert!(matches!(s.approve_request_file(&request, b"master"), Err(Error::Io(_))));
    assert_eq!(chain.block_names().unwrap(), before);
    std::fs::remove_dir(&obstructed).unwrap();
    s.approve_request_file(&request, b"master").unwrap();

    for failure in [1, 2] {
        let (mut joining, request, _) = peer.begin_join_file(&format!("Peer {failure}")).unwrap();
        let height = s.height().unwrap();
        let local_path = home.dir.join("vaults").join(format!("{id}.box"));
        let before = std::fs::read(&local_path).unwrap();
        block_write_failure.store(failure, Ordering::Relaxed);
        assert!(matches!(s.approve_request_file(&request, b"master"), Err(Error::Unreachable(_))));
        assert_eq!(s.height(), Some(height));
        let chain = store::Store::open(&spec).unwrap();
        let published = chain.block_names().unwrap().into_iter().find(|(h, _)| *h == height + 1);
        assert_eq!(published.is_some(), failure == 2);

        // Model termination before the local vault save, retaining only the durable approval.
        std::fs::write(&local_path, before).unwrap();
        drop(s);
        s = app.open_vault(&id).unwrap();
        block_write_failure.store(0, Ordering::Relaxed);
        assert!(matches!(s.approve_request_file(&request, b"wrong"), Err(Error::WrongPassword)));
        let (signin, code) = s.approve_request_file(&request, b"master").unwrap();
        assert_eq!(s.height(), Some(height + 1));
        if let Some((_, hash)) = published {
            assert_eq!(s.latest_block(), Some(hash));
            let pending = joining.open_signin(&signin, None).unwrap();
            assert_eq!(pending.code, code);
            assert!(joining.confirm_signin(pending).unwrap().joined);
            assert!(joining.state().unwrap().items.values().any(|i| i.title.val == "Saved locally"));
        }
        assert_eq!(chain.block_names().unwrap().len() as u64, height + 2);
    }

    app.enter_travel(&id, b"master", b"new pin").unwrap();
    fail_snapshot_list.store(true, Ordering::Relaxed);
    assert!(matches!(app.return_from_travel(&spec, b"master"), Err(Error::Unreachable(_))));
    let interrupted = app.vaults().unwrap().pop().unwrap();
    fail_snapshot_list.store(false, Ordering::Relaxed);
    let (restored, _) = app.return_from_travel(&spec, b"master").unwrap();
    assert_eq!(restored.local_id(), interrupted.local_id);
    assert_eq!(app.vaults().unwrap().len(), 1);
    assert!(matches!(app.return_from_travel(&spec, b"master"), Err(Error::NotFound(_))));
}

#[test]
fn oversize_encoded_edit_keeps_the_previous_queued_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let mut app = App::setup_with(&Home::new(dir.path().join("device")), b"pin", KdfProfile::insecure_test(), false).unwrap();
    let mut vault = app.create_vault(&store, "Vault", "Device", b"master").unwrap();
    let local_id = vault.local_id().to_string();
    vault.defer_uploads(true);
    let id = vault.edit(|st, c| st.add_item(c, "note", "Already queued")).unwrap();
    let before = vault.state().unwrap().clone();
    let heads = vault.heads().to_vec();

    let result = vault.edit(|st, c| {
        // Plaintext is below 64 MiB. The padded, encrypted base64url snapshot is above it.
        st.set_value(c, &id, "notes", &"x".repeat(49 * 1024 * 1024), None)
    });
    assert!(matches!(result, Err(Error::Format(ref reason)) if reason.contains("snapshot exceeds")), "{result:?}");
    assert_eq!(vault.state(), Some(&before));
    assert_eq!(vault.heads(), heads);
    assert!(vault.is_unsynced());

    let mut reopened = app.open_vault(&local_id).unwrap();
    assert_eq!(reopened.state(), Some(&before));
    assert_eq!(reopened.heads(), heads);
    assert!(reopened.sync().unwrap().uploaded_local);
    assert!(!reopened.is_unsynced());
    assert_eq!(reopened.state().unwrap().items[&id].title.val, "Already queued");
}
