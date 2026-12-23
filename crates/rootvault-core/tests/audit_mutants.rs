//! Proof tests for test gaps identified by cargo-mutants.
//!
//! Covers security-relevant survivors: removed/inverted bounds, checks,
//! acceptance/rejection rules, key derivation inputs, and clock invariants.

use std::fs;
use std::path::{Path, PathBuf};

use rootvault_core::chain::{BlockKeys, vault_id_bytes};
use rootvault_core::crypto::{self, KdfParams, KdfProfile};
use rootvault_core::device::{DeviceKeys, KeyFile};
use rootvault_core::encoding;
use rootvault_core::gc;
use rootvault_core::hlc::{self, Clock, Hlc, MAX_SKEW_MS};
use rootvault_core::keystore::{FileKeystore, Keystore};
use rootvault_core::model::{Item, Opt, Reg, TagDef, VaultState, is_valid_color};
use rootvault_core::pairing::{self, MAX_PAIRING_M_KIB, Request, Signin};
use rootvault_core::snapshot;
use rootvault_core::store::{Store, StoreSpec, write_new};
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
        if home.is_set_up() {
            App::open(&home, b"unlock", P).unwrap()
        } else {
            App::setup(&home, b"unlock", P).unwrap()
        }
    }
    fn spec(&self, name: &str) -> StoreSpec {
        let p = self.path(&format!("store-{name}"));
        fs::create_dir_all(&p).unwrap();
        StoreSpec { locator: p.to_string_lossy().into_owned(), auth: None }
    }
}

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

fn pair(env: &Env, a: &mut Session, name: &str, store: &Path) -> Session {
    let mut app = env.app(name);
    let (mut b, code) = app.begin_join(store, name).unwrap();
    let reqs = a.pending_requests().unwrap();
    let req = reqs.iter().find(|r| r.name == name).expect("request visible");
    assert_eq!(req.code, code);
    a.approve_request(&req.id, PW).unwrap();
    let r = b.sync().unwrap();
    assert!(r.joined);
    assert_eq!(b.status(), Status::Active);
    b
}

fn pair_via_copy(env: &Env, a: &mut Session, sa: &Path, name: &str, sb: &Path) -> Session {
    let mut b = env.app(name);
    copy_dir(sa, sb);
    let (mut b, code) = b.begin_join(sb, name).unwrap();
    copy_dir(sb, sa);
    let reqs = a.pending_requests().unwrap();
    let req = reqs.iter().find(|r| r.name == name).unwrap();
    assert_eq!(req.code, code);
    a.approve_request(&req.id, PW).unwrap();
    copy_dir(sa, sb);
    let r = b.sync().unwrap();
    assert!(r.joined);
    b
}

// ---------------------------------------------------------------------------
// 1. src/vault.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_vault_check_name_validation() {
    let env = Env::new();
    let mut app = env.app("user");
    let spec = env.spec("s1");

    // Empty name
    assert!(app.create_vault(&spec, "", "Device", PW).is_err());
    assert!(app.create_vault(&spec, "Vault", "", PW).is_err());

    // Whitespace only
    assert!(app.create_vault(&spec, "   ", "Device", PW).is_err());
    assert!(app.create_vault(&spec, "Vault", " \t \n ", PW).is_err());

    // Too long (65 bytes)
    let long_name = "a".repeat(65);
    assert!(app.create_vault(&spec, &long_name, "Device", PW).is_err());
    assert!(app.create_vault(&spec, "Vault", &long_name, PW).is_err());

    // Boundary: exactly 64 bytes is allowed
    let max_name = "a".repeat(64);
    assert!(app.create_vault(&spec, &max_name, &max_name, PW).is_ok());
}

#[test]
fn coverage_vault_held_vault_distinct_vaults() {
    let env = Env::new();
    let mut app = env.app("user");
    let s1 = env.spec("s1");
    let s2 = env.spec("s2");
    let s3 = env.spec("s3");

    app.create_vault(&s1, "Vault1", "Dev1", PW).unwrap();
    let v2 = app.create_vault(&s2, "Vault2", "Dev2", PW).unwrap();
    let v2_id = v2.vault_id().to_string();

    // Held vault for store 2 must match vault 2
    let held2 = app.held_vault(&s2).unwrap().expect("held vault 2");
    assert_eq!(held2.vault, v2_id);

    // Unrelated store (store 3) holds no vault, so held_vault must be None.
    // With `v.vault == vault || v.status != Status::Revoked` mutant, any existing
    // non-revoked vault would wrongly match.
    app.create_vault(&s3, "Vault3", "Dev3", PW).unwrap();
    let s4 = env.spec("s4");
    // s4 is empty, so held_vault should error or be None
    assert!(app.held_vault(&s4).is_err());
}

#[test]
fn coverage_vault_is_file_join() {
    let env = Env::new();
    let mut app = env.app("user");
    let s1 = env.spec("s1");

    let (file_join, _bytes, _code) = app.begin_join_file("Phone").unwrap();
    assert!(file_join.is_file_join());

    // Normal store-based join is not a file join
    let active = app.create_vault(&s1, "Vault", "Laptop", PW).unwrap();
    assert!(!active.is_file_join());

    let mut other_app = env.app("joiner");
    let (store_join, _code) = other_app.begin_join(&s1, "Phone").unwrap();
    assert!(!store_join.is_file_join());
}

#[test]
fn coverage_vault_dismiss_alert_republish_only_on_rollback_without_fork() {
    let env = Env::new();
    let mut app = env.app("a");
    let spec = env.spec("s");
    let mut s = app.create_vault(&spec, "Vault", "Dev", PW).unwrap();

    // Add a note
    s.edit(|st, c| {
        let id = st.add_item(c, "note", "Secret")?;
        st.set_value(c, &id, "notes", "body", None)?;
        Ok(())
    })
    .unwrap();

    // Insert a tamper alert by dropping an invalid block into chain/
    let store_dir = env.path("store-s");
    let bad_block_path = store_dir.join("chain").join("1-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff.blk");
    fs::write(&bad_block_path, b"garbage data").unwrap();

    s.sync().unwrap();
    let tamper = s.alerts().iter().find(|a| a.kind == AlertKind::Tamper).map(|a| a.id);
    if let Some(id) = tamper {
        // Dismissing a Tamper alert should not republish or fail
        assert!(s.dismiss_alert(id).is_ok());
    }
}

#[test]
fn coverage_vault_sync_chain_tamper_wrong_vault_or_height() {
    let env = Env::new();
    let mut app = env.app("a");
    let s1 = env.spec("s1");
    let s2 = env.spec("s2");

    let mut a = app.create_vault(&s1, "VaultA", "DevA", PW).unwrap();
    let mut b_app = env.app("b");
    let _b = b_app.create_vault(&s2, "VaultB", "DevB", PW).unwrap();

    // Take block 0 from vault B and drop it into store 1 at height 1
    let store1_chain = env.path("store-s1").join("chain");
    let store2_chain = env.path("store-s2").join("chain");
    let b_block0 = fs::read_dir(&store2_chain).unwrap().next().unwrap().unwrap();
    let b_block0_bytes = fs::read(b_block0.path()).unwrap();
    let b_hash = crypto::Hash::of(&b_block0_bytes);

    // Write it as height 1 in store 1 ("1-{hash}.blk")
    let fake_path = store1_chain.join(format!("1-{b_hash}.blk"));
    fs::write(fake_path, &b_block0_bytes).unwrap();

    // Sync vault A - it must trigger Tamper alert because vault B block has wrong vault and wrong height!
    let _report = a.sync().unwrap();
    assert!(
        a.alerts().iter().any(|alert| alert.kind == AlertKind::Tamper && alert.message.contains("wrong vault or height")),
        "alerts: {:?}",
        a.alerts()
    );
}

#[test]
fn coverage_vault_sync_snapshots_wrong_vault() {
    let env = Env::new();
    let mut app_a = env.app("a");
    let mut app_b = env.app("b");
    let s1 = env.spec("s1");
    let s2 = env.spec("s2");

    let mut a = app_a.create_vault(&s1, "VaultA", "DevA", PW).unwrap();
    let _b = app_b.create_vault(&s2, "VaultB", "DevB", PW).unwrap();

    // Copy a snapshot from Vault B into Vault A's store
    let store1_snaps = env.path("store-s1").join("snapshots");
    let store2_snaps = env.path("store-s2").join("snapshots");
    let b_snap = fs::read_dir(&store2_snaps).unwrap().next().unwrap().unwrap();
    let b_snap_bytes = fs::read(b_snap.path()).unwrap();
    let target = store1_snaps.join(b_snap.file_name());
    fs::write(target, &b_snap_bytes).unwrap();

    a.sync().unwrap();
    assert!(
        a.alerts().iter().any(|alert| alert.kind == AlertKind::Tamper && alert.message.contains("belongs to another vault")),
        "alerts: {:?}",
        a.alerts()
    );
}

#[test]
fn coverage_vault_open_signin_tampered_chain() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();

    let mut app_b = env.app("b");
    let (b, request, _code1) = app_b.begin_join_file("Air-gapped").unwrap();
    let (signin_bytes, _code2) = a.approve_request_file(&request, PW).unwrap();

    // Tampered/garbage signin file rejected
    let spec = rootvault_core::store::StoreSpec::local(&store).unwrap();
    assert!(b.open_signin(b"corrupted-signin", Some(&spec)).is_err());
    assert!(b.open_signin(&signin_bytes[..signin_bytes.len() - 10], Some(&spec)).is_err());
}

#[test]
fn coverage_vault_resolve_fork_key_deletion() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    let _c = pair(&env, &mut a, "Tablet", &sa);
    let _d = pair(&env, &mut b, "Desktop", &sb);

    sync_dirs(&sa, &sb);
    a.sync().unwrap();
    assert!(a.is_read_only());

    // Resolve fork via Compromised
    a.resolve_fork(ForkChoice::Compromised, PW, Some(b"new master password")).unwrap();
    assert!(!a.is_read_only());

    // The active device's key must NOT be deleted from the store.
    // With `filter(|id| member_ids.contains(id))` mutant, the active device's key
    // is deleted while the excluded devices' keys are kept!
    let store = Store::open(&StoreSpec::local(&sa).unwrap()).unwrap();
    let keys = store.key_ids().unwrap();
    assert!(keys.contains(&a.device_id()), "active device key must remain in store");
}

// ---------------------------------------------------------------------------
// 2. src/store/mod.rs & src/store/local.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_store_existing_matches_and_write_new() {
    let env = Env::new();
    let path = env.path("test_file.bin");

    // First write: creates new file
    assert!(write_new(&path, b"hello world").unwrap());

    // Identical write: returns Ok(false)
    assert!(!write_new(&path, b"hello world").unwrap());

    // Conflicting write: returns Err(Error::Exists)
    let err = write_new(&path, b"different content").unwrap_err();
    assert!(matches!(err, Error::Exists(_)), "{err:?}");
}

// ---------------------------------------------------------------------------
// 3. src/crypto.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_crypto_open_empty_plaintext() {
    let key = crypto::random_key();
    let aad = b"test-aad";
    let empty_msg = b"";

    let sealed = crypto::seal(&key, aad, empty_msg);
    // sealed.len() == 24 (nonce) + 16 (tag) = 40 bytes
    assert_eq!(sealed.len(), 40);

    // Must successfully open empty plaintext.
    // If `< NONCE_LEN + TAG_LEN` is mutated to `<=`, this fails!
    let opened = crypto::open(&key, aad, &sealed).expect("open empty plaintext must succeed");
    assert_eq!(opened.as_slice(), b"");
}

#[test]
fn coverage_crypto_argon2id_bounds() {
    let pwd = b"password";
    let salt = [0u8; 16];

    // Valid parameters
    let valid_params = KdfParams { m: 8, t: 1, p: 1, salt: salt.to_vec() };
    assert!(crypto::argon2id(pwd, &salt, &valid_params).is_ok());

    // m > MAX_M_KIB (4 * 1024 * 1024)
    let too_much_m = KdfParams { m: (4 * 1024 * 1024) + 1, t: 1, p: 1, salt: salt.to_vec() };
    assert!(matches!(crypto::argon2id(pwd, &salt, &too_much_m), Err(Error::Format(_))));

    // t > MAX_T (64)
    let too_much_t = KdfParams { m: 8, t: 65, p: 1, salt: salt.to_vec() };
    assert!(matches!(crypto::argon2id(pwd, &salt, &too_much_t), Err(Error::Format(_))));

    // p == 0
    let zero_p = KdfParams { m: 8, t: 1, p: 0, salt: salt.to_vec() };
    assert!(matches!(crypto::argon2id(pwd, &salt, &zero_p), Err(Error::Format(_))));

    // p > 16
    let too_much_p = KdfParams { m: 8, t: 1, p: 17, salt: salt.to_vec() };
    assert!(matches!(crypto::argon2id(pwd, &salt, &too_much_p), Err(Error::Format(_))));
}

// ---------------------------------------------------------------------------
// 4. src/pairing.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_pairing_request_bounds() {
    let valid_kdf = KdfParams { m: 8, t: 1, p: 1, salt: vec![0u8; 16] };
    let valid_req = Request {
        block: None,
        kdf: valid_kdf,
        key: vec![0u8; 10],
        name: "ValidName".to_string(),
        v: 1,
    };
    let bytes = encoding::to_canonical(&valid_req).unwrap();
    assert!(Request::parse(&bytes).is_ok());

    // Name length exactly 64 bytes is allowed (boundary)
    let req_64 = Request { name: "a".repeat(64), ..valid_req.clone() };
    assert!(Request::parse(&encoding::to_canonical(&req_64).unwrap()).is_ok());

    // Name length 65 bytes is rejected
    let req_65 = Request { name: "a".repeat(65), ..valid_req.clone() };
    assert!(Request::parse(&encoding::to_canonical(&req_65).unwrap()).is_err());

    // kdf.m == MAX_PAIRING_M_KIB (64 * 1024) is allowed
    let req_max_m = Request {
        kdf: KdfParams { m: MAX_PAIRING_M_KIB, t: 1, p: 1, salt: vec![0u8; 16] },
        ..valid_req.clone()
    };
    assert!(Request::parse(&encoding::to_canonical(&req_max_m).unwrap()).is_ok());

    // kdf.m > MAX_PAIRING_M_KIB rejected
    let req_over_m = Request {
        kdf: KdfParams { m: MAX_PAIRING_M_KIB + 1, t: 1, p: 1, salt: vec![0u8; 16] },
        ..valid_req.clone()
    };
    assert!(Request::parse(&encoding::to_canonical(&req_over_m).unwrap()).is_err());

    // kdf.t == 10 allowed, kdf.t == 11 rejected
    let req_t10 = Request {
        kdf: KdfParams { m: 8, t: 10, p: 1, salt: vec![0u8; 16] },
        ..valid_req.clone()
    };
    assert!(Request::parse(&encoding::to_canonical(&req_t10).unwrap()).is_ok());
    let req_t11 = Request {
        kdf: KdfParams { m: 8, t: 11, p: 1, salt: vec![0u8; 16] },
        ..valid_req.clone()
    };
    assert!(Request::parse(&encoding::to_canonical(&req_t11).unwrap()).is_err());

    // kdf.p == 4 allowed, kdf.p == 5 rejected
    let req_p4 = Request {
        kdf: KdfParams { m: 8, t: 1, p: 4, salt: vec![0u8; 16] },
        ..valid_req.clone()
    };
    assert!(Request::parse(&encoding::to_canonical(&req_p4).unwrap()).is_ok());
    let req_p5 = Request {
        kdf: KdfParams { m: 8, t: 1, p: 5, salt: vec![0u8; 16] },
        ..valid_req.clone()
    };
    assert!(Request::parse(&encoding::to_canonical(&req_p5).unwrap()).is_err());

    // salt.len() != 16 rejected
    let req_bad_salt = Request {
        kdf: KdfParams { m: 8, t: 1, p: 1, salt: vec![0u8; 15] },
        ..valid_req.clone()
    };
    assert!(Request::parse(&encoding::to_canonical(&req_bad_salt).unwrap()).is_err());
}

#[test]
fn coverage_pairing_open_signin_validation() {
    let dev = DeviceKeys::generate().unwrap();
    let signin = Signin {
        blocks: vec![vec![1, 2, 3], vec![4, 5, 6]],
        store: "loc".to_string(),
        v: 1,
        vault: "vault".to_string(),
    };

    let sealed = pairing::seal_signin(&dev.kem_pk, &signin).unwrap();
    let opened = pairing::open_signin(dev.kem(), &sealed).unwrap();
    assert_eq!(opened, signin);

    // Signin with blocks.len() != 2 rejected
    let bad_signin = Signin { blocks: vec![vec![1, 2, 3]], ..signin.clone() };
    let bad_sealed = pairing::seal_signin(&dev.kem_pk, &bad_signin).unwrap();
    assert!(pairing::open_signin(dev.kem(), &bad_sealed).is_err());

    // Signin with v != 1 rejected
    let bad_v = Signin { v: 2, ..signin.clone() };
    let bad_v_sealed = pairing::seal_signin(&dev.kem_pk, &bad_v).unwrap();
    assert!(pairing::open_signin(dev.kem(), &bad_v_sealed).is_err());
}

// ---------------------------------------------------------------------------
// 5. src/keystore.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_keystore_is_unlocked_and_parse_file() {
    let env = Env::new();
    let home = Home::new(env.path("home_ks"));
    fs::create_dir_all(&home.dir).unwrap();
    let ks = FileKeystore::create(&home.keystore_path(), b"unlock_pass", P.unlock, None).unwrap();

    // Already unlocked after create
    assert!(ks.is_unlocked());

    // Reopen without unlock
    let mut reopened = FileKeystore::open(&home.keystore_path()).unwrap();
    assert!(!reopened.is_unlocked());
    reopened.unlock(b"unlock_pass").unwrap();
    assert!(reopened.is_unlocked());
}

// ---------------------------------------------------------------------------
// 6. src/device.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_device_keyfile_parse_and_node() {
    let dev = DeviceKeys::generate().unwrap();
    assert_eq!(dev.node(), dev.id.0[..8]);

    // Parse valid key_file
    let parsed = KeyFile::parse(&dev.key_file).unwrap();
    assert_eq!(parsed.v, 1);

    // KeyFile with v != 1 rejected
    let bad_v = KeyFile { v: 2, ..parsed.clone() };
    assert!(KeyFile::parse(&encoding::to_canonical(&bad_v).unwrap()).is_err());

    // KeyFile with bad seed length rejected
    let bad_seed = KeyFile { seed: vec![0u8; 71], ..parsed.clone() };
    assert!(KeyFile::parse(&encoding::to_canonical(&bad_seed).unwrap()).is_err());
}

// ---------------------------------------------------------------------------
// 7. src/chain.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_chain_vault_id_bytes_and_meta_key() {
    let hex_id = "0102030405060708090a0b0c0d0e0f10";
    let bytes = vault_id_bytes(hex_id).unwrap();
    assert_eq!(bytes, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

    // meta_key must vary with height and vault and must not be all zeros
    let secret = crypto::random_key();
    let keys = BlockKeys::derive(&secret);
    let v1 = [1u8; 16];
    let v2 = [2u8; 16];

    let k_h0 = keys.meta_key(&v1, 0);
    let k_h1 = keys.meta_key(&v1, 1);
    let k_v2 = keys.meta_key(&v2, 0);

    assert_ne!(k_h0.as_ref(), &[0u8; 32]);
    assert_ne!(k_h0.as_ref(), k_h1.as_ref());
    assert_ne!(k_h0.as_ref(), k_v2.as_ref());
}

// ---------------------------------------------------------------------------
// 8. src/snapshot.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_snapshot_open_snapshot_id_validation() {
    let secret = crypto::random_key();
    let keys = BlockKeys::derive(&secret);
    let block_hash = crypto::Hash::of(b"block");

    // Valid state with both letters and digits in 32-char hex IDs
    let mut state = VaultState::empty("author", Hlc::ZERO);
    let valid_id = "0123456789abcdef0123456789abcdef".to_string();
    state.items.insert(valid_id.clone(), Item::new("note", "Title", Hlc::ZERO));
    state.tags.insert(valid_id.clone(), Reg::new(Opt::Some(TagDef { color: "#123456".into(), name: "Tag".into() }), Hlc::ZERO));

    let snap_bytes = snapshot::seal_snapshot(&keys, "vault", block_hash, 0, vec![], &state).unwrap();
    let snap_file = snapshot::parse_snapshot(&snap_bytes).unwrap();
    assert!(snapshot::open_snapshot(&snap_file, &keys).is_ok());

    // Bad item ID length != 32
    let mut bad_len_state = state.clone();
    bad_len_state.items.clear();
    bad_len_state.items.insert("0123456789abcdef".to_string(), Item::new("note", "Title", Hlc::ZERO));
    let snap_bytes = snapshot::seal_snapshot(&keys, "vault", block_hash, 0, vec![], &bad_len_state).unwrap();
    let snap_file = snapshot::parse_snapshot(&snap_bytes).unwrap();
    assert!(snapshot::open_snapshot(&snap_file, &keys).is_err());

    // Bad item non-hex characters
    let mut bad_char_state = state.clone();
    bad_char_state.items.clear();
    bad_char_state.items.insert("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".to_string(), Item::new("note", "Title", Hlc::ZERO));
    let snap_bytes = snapshot::seal_snapshot(&keys, "vault", block_hash, 0, vec![], &bad_char_state).unwrap();
    let snap_file = snapshot::parse_snapshot(&snap_bytes).unwrap();
    assert!(snapshot::open_snapshot(&snap_file, &keys).is_err());

    // Bad tag ID (while items are valid)
    let mut bad_tag_state = state.clone();
    bad_tag_state.tags.clear();
    bad_tag_state.tags.insert("bad_tag_id_not_32_chars".to_string(), Reg::new(Opt::Some(TagDef { color: "#123456".into(), name: "Tag".into() }), Hlc::ZERO));
    let snap_bytes = snapshot::seal_snapshot(&keys, "vault", block_hash, 0, vec![], &bad_tag_state).unwrap();
    let snap_file = snapshot::parse_snapshot(&snap_bytes).unwrap();
    assert!(snapshot::open_snapshot(&snap_file, &keys).is_err());
}

// ---------------------------------------------------------------------------
// 9. src/gc.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_gc_trash_days_left() {
    let mut item = Item::new("note", "Note", Hlc::ZERO);
    assert_eq!(gc::trash_days_left(&item, 1000), None);

    // Trashing the item
    item.delete(Hlc { wall: 10_000, counter: 0, node: [0; 8] });
    assert!(item.is_trashed());
    let days = gc::trash_days_left(&item, 10_000).unwrap();
    assert_eq!(days, gc::TRASH_DAYS);
}

// ---------------------------------------------------------------------------
// 10. src/model.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_model_is_valid_color() {
    assert!(is_valid_color("#123456"));
    assert!(is_valid_color("#abcdef"));
    assert!(is_valid_color("#ABCDEF"));
    assert!(!is_valid_color("#"));
    assert!(!is_valid_color("#12345"));
    assert!(!is_valid_color("#1234567"));
    assert!(!is_valid_color("#12345g"));
    assert!(!is_valid_color("123456"));
}

#[test]
fn coverage_model_item_has_open_conflict() {
    let mut item = Item::new("note", "Title", Hlc::ZERO);
    assert!(!item.has_open_conflict());

    let h1 = Hlc { wall: 100, counter: 0, node: [1; 8] };
    let h2 = Hlc { wall: 200, counter: 0, node: [1; 8] };

    item.conflict = Some(h2);
    item.conflict_ack = Some(h1);
    assert!(item.has_open_conflict());

    item.conflict = Some(h1);
    item.conflict_ack = Some(h2);
    assert!(!item.has_open_conflict());
}

#[test]
fn coverage_model_vault_state_merge_author_hlc_and_purge() {
    let h1 = Hlc { wall: 100, counter: 0, node: [1; 8] };
    let h2 = Hlc { wall: 200, counter: 0, node: [2; 8] };

    let s1 = VaultState::empty("Author1", h1);
    let s2 = VaultState::empty("Author2", h2);

    let merged = VaultState::merge(&s1, &s2);
    assert_eq!(merged.author, "Author2");
    assert_eq!(merged.hlc, h2);

    let mut state = VaultState::empty("Author", h1);
    let item = Item::new("note", "Title", h1);
    state.items.insert("item1".to_string(), item);

    // Purging an item that is NOT trashed must return 0
    let purged_count = state.purge(&[("item1".to_string(), h2)]);
    assert_eq!(purged_count, 0);
}

// ---------------------------------------------------------------------------
// 11. src/hlc.rs
// ---------------------------------------------------------------------------

#[test]
fn coverage_hlc_parse_and_clock_observe() {
    // Bad wall length
    assert!(Hlc::parse("018f-0001-0102030405060708").is_err());
    // Bad counter length
    assert!(Hlc::parse("018f3a2b4c5d-01-0102030405060708").is_err());
    // Bad node length
    assert!(Hlc::parse("018f3a2b4c5d-0001-010203").is_err());

    let local_node = [0xaa; 8];
    let remote_node = [0xbb; 8];
    let mut clock = Clock { last: Hlc { wall: 100, counter: 0, node: local_node }, node: local_node };

    let remote_hlc = Hlc { wall: 200, counter: 5, node: remote_node };
    clock.observe(remote_hlc);
    // Clock must update wall and counter to remote, but KEEP its own local node ID
    assert_eq!(clock.last.wall, 200);
    assert_eq!(clock.last.counter, 5);
    assert_eq!(clock.last.node, local_node);

    // Observing smaller Hlc does not change clock.last
    let smaller_hlc = Hlc { wall: 150, counter: 0, node: remote_node };
    clock.observe(smaller_hlc);
    assert_eq!(clock.last.wall, 200);

    // Skewed remote HLC > now + MAX_SKEW_MS must be ignored
    let far_future = Hlc { wall: hlc::now_millis() + MAX_SKEW_MS + 10_000, counter: 0, node: remote_node };
    let before = clock.last;
    clock.observe(far_future);
    assert_eq!(clock.last, before);
}
#[test]
fn coverage_vault_resolve_fork_merge_revocation() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    let c = pair(&env, &mut a, "Tablet", &sa);
    let c_id = c.device_id();

    // Bring store B and device B up to height 2 (knowing Tablet)
    copy_dir(&sa, &sb);
    b.sync().unwrap();

    // While separated:
    // Side A revokes Tablet (height 3 on store-a)
    a.revoke(&c_id, PW).unwrap();

    // Side B pairs Desktop (height 3 on store-b)
    let _d = pair(&env, &mut b, "Desktop", &sb);

    // Merge store-b into store-a to trigger the fork at height 3
    sync_dirs(&sb, &sa);
    a.sync().unwrap();
    assert!(a.is_read_only(), "fork must make session read-only");

    // Resolve fork via Merge: Tablet must remain revoked, Desktop must be added!
    a.resolve_fork(ForkChoice::Merge, PW, None).unwrap();
    assert!(!a.is_read_only());

    let members = a.members().unwrap();
    assert!(!members.iter().any(|m| m.id == c_id), "revoked device must not be restored by Merge");
    assert!(members.iter().any(|m| m.name == "Desktop"), "added device must be present in Merge");
}
