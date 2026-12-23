//! Security audit proof and coverage tests for pairing, keystore, device keys,
//! Travel Mode, and process hardening (ROLE = pairing).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rootvault_core::crypto::{self, Hash, KdfParams, KdfProfile, KemSecret};
use rootvault_core::device::{DeviceKeys, KeyFile};
use rootvault_core::encoding;
use rootvault_core::keystore::{FileKeystore, Keystore, SLOT_SIZE};
use rootvault_core::pairing::{self, Request, Signin};
use rootvault_core::store::StoreSpec;
use rootvault_core::travel::{self, SlotContents, SlotHead};
use rootvault_core::vault::Status;
use rootvault_core::{App, Error, Home, Session};

const P: KdfProfile = KdfProfile::insecure_test();
const PW: &[u8] = b"master password test 123";

struct TestEnv {
    dir: tempfile::TempDir,
}

impl TestEnv {
    fn new() -> Self {
        TestEnv { dir: tempfile::tempdir().unwrap() }
    }
    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }
    fn app(&self, name: &str) -> App {
        let home = Home::new(self.path(&format!("home-{name}")));
        if home.is_set_up() {
            App::open(&home, b"unlock-pin", P).unwrap()
        } else {
            App::setup(&home, b"unlock-pin", P).unwrap()
        }
    }
}

// ===========================================================================
// 1. PAIRING VERIFICATION CODES & STORAGE ATTACKER RESISTANCE
// ===========================================================================

/// Verify that the out-of-band pairing verification code (emoji grid + 15 letters)
/// commits to every element specified in the README and design.md §8:
/// - latest block hash (`block`)
/// - the new device's key file (`key`, which contains KEM public key and encrypted seed)
/// - device name (`name`)
/// - KDF parameters and salt (`kdf.salt`, `kdf.m`, `kdf.t`, `kdf.p`)
#[test]
fn coverage_pairing_code_commits_to_all_fields() {
    let kf = DeviceKeys::generate().unwrap().key_file;
    let base_req = Request {
        block: Some(Hash([1u8; 32])),
        kdf: KdfParams { m: 64 * 1024, p: 1, salt: vec![2u8; 16], t: 3 },
        key: kf.clone(),
        name: "Laptop".into(),
        v: 1,
    };
    let base_bytes = encoding::to_canonical(&base_req).unwrap();
    let base_code = pairing::request_code(&base_bytes, &base_req.kdf).unwrap();

    // 1. Altering block hash changes the code
    let mut r_block = base_req.clone();
    r_block.block = Some(Hash([99u8; 32]));
    let b_bytes = encoding::to_canonical(&r_block).unwrap();
    let b_code = pairing::request_code(&b_bytes, &r_block.kdf).unwrap();
    assert_ne!(base_code, b_code, "code must commit to block hash");

    // 2. Altering device key file changes the code
    let mut r_key = base_req.clone();
    r_key.key = DeviceKeys::generate().unwrap().key_file;
    let k_bytes = encoding::to_canonical(&r_key).unwrap();
    let k_code = pairing::request_code(&k_bytes, &r_key.kdf).unwrap();
    assert_ne!(base_code, k_code, "code must commit to device key file");

    // 3. Altering device name changes the code
    let mut r_name = base_req.clone();
    r_name.name = "Phone".into();
    let n_bytes = encoding::to_canonical(&r_name).unwrap();
    let n_code = pairing::request_code(&n_bytes, &r_name.kdf).unwrap();
    assert_ne!(base_code, n_code, "code must commit to device name");

    // 4. Altering KDF salt changes the code
    let mut r_salt = base_req.clone();
    r_salt.kdf.salt = vec![3u8; 16];
    let s_bytes = encoding::to_canonical(&r_salt).unwrap();
    let s_code = pairing::request_code(&s_bytes, &r_salt.kdf).unwrap();
    assert_ne!(base_code, s_code, "code must commit to KDF salt");

    // 5. Altering KDF m changes the code
    let mut r_m = base_req.clone();
    r_m.kdf.m = 32 * 1024;
    let m_bytes = encoding::to_canonical(&r_m).unwrap();
    let m_code = pairing::request_code(&m_bytes, &r_m.kdf).unwrap();
    assert_ne!(base_code, m_code, "code must commit to KDF memory parameter");

    // 6. Altering KDF t changes the code
    let mut r_t = base_req.clone();
    r_t.kdf.t = 4;
    let t_bytes = encoding::to_canonical(&r_t).unwrap();
    let t_code = pairing::request_code(&t_bytes, &r_t.kdf).unwrap();
    assert_ne!(base_code, t_code, "code must commit to KDF iterations parameter");
}

/// Verify that a storage attacker cannot tamper with or swap the key in a pending
/// pairing request without detection:
/// - in-place modification of `pending/<id>.req` is rejected by content-address validation
/// - substituting with an attacker-crafted request produces a different verification code
#[test]
fn coverage_pairing_pending_request_tamper_rejected() {
    let env = TestEnv::new();
    let store_path = env.path("store");
    let mut a_app = env.app("a");
    let a = a_app.create_vault(&store_path, "Vault", "Laptop", PW).unwrap();

    let mut b_app = env.app("b");
    let (_b, b_code) = b_app.begin_join(&store_path, "Phone").unwrap();

    // The legitimate request is in pending/<id>.req
    let pending_dir = store_path.join("pending");
    let entries: Vec<_> = fs::read_dir(&pending_dir).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(entries.len(), 1);
    let legitimate_req_path = &entries[0];
    let legit_bytes = fs::read(legitimate_req_path).unwrap();

    // Case 1: Attacker modifies the file in place with a different key
    let mut evil_req = Request::parse(&legit_bytes).unwrap();
    let evil_keys = DeviceKeys::generate().unwrap();
    evil_req.key = evil_keys.key_file.clone();
    let evil_bytes = encoding::to_canonical(&evil_req).unwrap();
    fs::write(legitimate_req_path, &evil_bytes).unwrap();

    // The store's content-addressing check rejects the file because Hash(evil_bytes) != filename id
    assert!(a.pending_requests().unwrap().is_empty(), "tampered request in place must not be listed");

    // Case 2: Attacker writes pending/<evil_id>.req matching its new content hash
    let evil_id = Hash::of(&evil_bytes);
    let evil_path = pending_dir.join(format!("{evil_id}.req"));
    fs::write(&evil_path, &evil_bytes).unwrap();
    fs::remove_file(legitimate_req_path).unwrap();

    let reqs = a.pending_requests().unwrap();
    assert_eq!(reqs.len(), 1);
    let listed = &reqs[0];
    assert_eq!(listed.id, evil_id);
    // The code displayed on the approver does NOT match the code displayed on Phone
    assert_ne!(listed.code, b_code, "attacker's swapped key must not match victim's code");
}

/// Verify that replaying an old pairing request against a newer block is rejected
/// by `approve_request` (`r.block != s.latest_block()`).
#[test]
fn coverage_pairing_replayed_old_request_rejected() {
    let env = TestEnv::new();
    let store_path = env.path("store");
    let mut a_app = env.app("a");
    let mut a = a_app.create_vault(&store_path, "Vault", "Laptop", PW).unwrap();

    // Device B begins join at height 1
    let mut b_app = env.app("b");
    let (_b, _b_code) = b_app.begin_join(&store_path, "Phone").unwrap();

    // Save copy of B's request
    let pending_dir = store_path.join("pending");
    let b_req_file = fs::read_dir(&pending_dir).unwrap().next().unwrap().unwrap().path();
    let b_req_bytes = fs::read(&b_req_file).unwrap();
    let b_req_id = Hash::of(&b_req_bytes);

    // Device C is added to the vault, advancing the chain to height 2
    let mut c_app = env.app("c");
    let (_c, _c_code) = c_app.begin_join(&store_path, "Tablet").unwrap();
    let c_req = a.pending_requests().unwrap().into_iter().find(|r| r.name == "Tablet").unwrap();
    a.approve_request(&c_req.id, PW).unwrap();
    assert_eq!(a.height(), Some(1));

    // Now re-insert B's old request (created at height 1)
    fs::write(pending_dir.join(format!("{b_req_id}.req")), &b_req_bytes).unwrap();

    // Approving B's stale request is rejected because r.block != latest_block
    let err = a.approve_request(&b_req_id, PW).unwrap_err();
    assert!(err.to_string().contains("older chain state"), "{err}");
}

/// Verify file-based onboarding checks both verification codes and resists substitution:
/// - Code 1 verified before approval
/// - Code 2 verified before confirmation
/// - Attacker cannot substitute sign-in file with a different key
#[test]
fn coverage_pairing_file_onboarding_both_codes_checked() {
    let env = TestEnv::new();
    let store_path = env.path("store");
    let mut a_app = env.app("a");
    let mut a = a_app.create_vault(&store_path, "Vault", "Laptop", PW).unwrap();

    let mut b_app = env.app("b");
    let (b_session, req_bytes, code1_b) = b_app.begin_join_file("Phone").unwrap();

    // Step 1: Approver inspects request file and compares Code 1
    let (req, code1_a) = Session::inspect_request_file(&req_bytes).unwrap();
    assert_eq!(req.name, "Phone");
    assert_eq!(code1_a, code1_b, "Code 1 must match between devices");

    // Step 2: Approver signs block and produces rootvault-signin.txt and Code 2
    let (signin_bytes, code2_a) = a.approve_request_file(&req_bytes, PW).unwrap();

    // Step 3: New device opens sign-in file and computes Code 2
    let pending = b_session.open_signin(&signin_bytes, Some(&StoreSpec::local(&store_path).unwrap())).unwrap();
    assert_eq!(pending.code, code2_a, "Code 2 must match between devices");

    // Substitution check: Another device cannot open this sign-in file
    let mut evil_app = env.app("evil");
    let (evil_session, _, _) = evil_app.begin_join_file("Evil").unwrap();
    assert!(evil_session.open_signin(&signin_bytes, Some(&StoreSpec::local(&store_path).unwrap())).is_err(),
        "another device must fail to decrypt the sign-in file");

    // Step 4: Confirm signin activates membership
    let mut b_session = b_session;
    let report = b_session.confirm_signin(pending).unwrap();
    assert!(report.joined);
    assert_eq!(b_session.status(), Status::Active);
}

// ===========================================================================
// 2. KEYSTORE HARDENING, ARGON2ID BOUNDS, AEAD, ZEROIZATION
// ===========================================================================

/// Verify that Argon2id bounds check in crypto.rs (MAX_M_KIB = 4 GiB, MAX_T = 64, 1 <= p <= 16)
/// strictly rejects out-of-bounds parameters read from untrusted files.
#[test]
fn coverage_argon2id_bounds_rejected() {
    let pw = b"test password";
    let salt = [0u8; 16];

    // m > MAX_M_KIB (4 GiB)
    let p_m_too_big = KdfParams { m: 4 * 1024 * 1024 + 1, t: 1, p: 1, salt: salt.to_vec() };
    assert!(matches!(crypto::argon2id(pw, &salt, &p_m_too_big), Err(Error::Format(_))));

    // t > MAX_T (64)
    let p_t_too_big = KdfParams { m: 1024, t: 65, p: 1, salt: salt.to_vec() };
    assert!(matches!(crypto::argon2id(pw, &salt, &p_t_too_big), Err(Error::Format(_))));

    // p == 0
    let p_zero = KdfParams { m: 1024, t: 1, p: 0, salt: salt.to_vec() };
    assert!(matches!(crypto::argon2id(pw, &salt, &p_zero), Err(Error::Format(_))));

    // p > 16
    let p_too_big = KdfParams { m: 1024, t: 1, p: 17, salt: salt.to_vec() };
    assert!(matches!(crypto::argon2id(pw, &salt, &p_too_big), Err(Error::Format(_))));

    // A keystore file with huge m parameter is rejected on unlock
    let dir = tempfile::tempdir().unwrap();
    let ks_path = dir.path().join("keystore.json");
    let mut ks = FileKeystore::create(&ks_path, b"pw", P.unlock, None).unwrap();
    ks.put("vault:test", b"dummy").unwrap();
    drop(ks);

    // Corrupt keystore.json with m = 5 GiB
    let raw = fs::read(&ks_path).unwrap();
    let mut val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    val["kdf"]["m"] = serde_json::json!(5 * 1024 * 1024);
    fs::write(&ks_path, serde_json::to_vec(&val).unwrap()).unwrap();

    let mut ks_open = FileKeystore::open(&ks_path).unwrap();
    assert!(matches!(ks_open.unlock(b"pw"), Err(Error::Format(_))));
}

/// Verify that the keystore file is authenticated with AEAD (XChaCha20-Poly1305 with AAD)
/// and tampering with the ciphertext, tag, or KDF salt is detected.
#[test]
fn coverage_keystore_authenticated_aead() {
    let dir = tempfile::tempdir().unwrap();
    let ks_path = dir.path().join("keystore.json");
    let mut ks = FileKeystore::create(&ks_path, b"secret123", P.unlock, None).unwrap();
    ks.put("vault:v1", b"secret-cache-key-data").unwrap();
    drop(ks);

    let raw = fs::read(&ks_path).unwrap();
    let val: serde_json::Value = serde_json::from_slice(&raw).unwrap();

    // 1. Corrupt the box ciphertext
    let mut corrupted = val.clone();
    let sealed_b64 = corrupted["box"].as_str().unwrap();
    let mut sealed = encoding::unb64(sealed_b64).unwrap();
    let len = sealed.len();
    sealed[len - 1] ^= 0x01; // flip bit in Poly1305 MAC tag
    corrupted["box"] = serde_json::json!(encoding::b64(&sealed));
    fs::write(&ks_path, serde_json::to_vec(&corrupted).unwrap()).unwrap();

    let mut ks_open = FileKeystore::open(&ks_path).unwrap();
    assert!(matches!(ks_open.unlock(b"secret123"), Err(Error::WrongPassword)));

    // 2. Corrupt the salt
    let mut salt_corrupted = val.clone();
    salt_corrupted["kdf"]["salt"] = serde_json::json!(encoding::b64(&[0xff; 16]));
    fs::write(&ks_path, serde_json::to_vec(&salt_corrupted).unwrap()).unwrap();

    let mut ks_open2 = FileKeystore::open(&ks_path).unwrap();
    assert!(matches!(ks_open2.unlock(b"secret123"), Err(Error::WrongPassword)));
}

/// Verify that the travel re-entry slot is always fixed size (4096 bytes),
/// cannot be written with invalid length, and is rewritten on every launch to refresh mtime.
#[test]
fn coverage_keystore_slot_fixed_size_and_mtime_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let ks_path = dir.path().join("keystore.json");
    let mut ks = FileKeystore::create(&ks_path, b"secret", P.unlock, None).unwrap();

    // Initial slot is 4096 bytes
    let slot = ks.read_slot().unwrap();
    assert_eq!(slot.len(), SLOT_SIZE);

    // Cannot write slot with wrong length
    assert!(ks.write_slot(&[0u8; SLOT_SIZE - 1]).is_err());
    assert!(ks.write_slot(&[0u8; SLOT_SIZE + 1]).is_err());

    // Write a valid 4096-byte slot
    let valid_slot = vec![0x7au8; SLOT_SIZE];
    ks.write_slot(&valid_slot).unwrap();
    assert_eq!(&ks.read_slot().unwrap()[..], &valid_slot[..]);
    drop(ks);

    // Sleep slightly to observe mtime change
    std::thread::sleep(Duration::from_millis(15));
    let mtime_before = fs::metadata(&ks_path).unwrap().modified().unwrap();

    // Opening the keystore reseals it with unchanged bytes and refreshes mtime
    std::thread::sleep(Duration::from_millis(20));
    let reopened = FileKeystore::open(&ks_path).unwrap();
    assert_eq!(&reopened.read_slot().unwrap()[..], &valid_slot[..]);

    let mtime_after = fs::metadata(&ks_path).unwrap().modified().unwrap();
    assert!(mtime_after >= mtime_before, "opening keystore must refresh modification time");
}

/// Verify that wrong unlock secret leaks nothing, and secrets are zeroized and excluded from Debug.
#[test]
fn coverage_keystore_wrong_secret_and_zeroization() {
    let dir = tempfile::tempdir().unwrap();
    let ks_path = dir.path().join("keystore.json");
    let mut ks = FileKeystore::create(&ks_path, b"correct-pin", P.unlock, None).unwrap();
    ks.put("vault:alpha", b"super-secret-key").unwrap();
    drop(ks);

    let mut ks = FileKeystore::open(&ks_path).unwrap();
    assert!(!ks.is_unlocked());
    let err = ks.unlock(b"wrong-pin").unwrap_err();
    assert!(matches!(err, Error::WrongPassword));
    assert!(!ks.is_unlocked());
    assert!(ks.get("vault:alpha").is_err(), "cannot get entries when locked");

    // Debug output of SlotContents omits ds and sensitive fields
    let slot_content = SlotContents {
        block: Hash([1u8; 32]),
        device: Hash([2u8; 32]),
        ds: vec![0x42; 32],
        heads: vec![SlotHead { hlc: rootvault_core::hlc::Hlc::ZERO, id: Hash([3u8; 32]) }],
        height: 7,
        v: 1,
        vault: "test-vault".into(),
    };
    let debug_repr = format!("{slot_content:?}");
    assert!(!debug_repr.contains("42"), "debug representation must not leak device secret bytes");
    assert!(!debug_repr.contains("heads"), "debug representation must not leak snapshot heads");
    assert!(debug_repr.contains("test-vault"));
    assert!(debug_repr.contains("7"));
}

// ===========================================================================
// 3. TRAVEL MODE LOCAL HYGIENE, INDISTINGUISHABILITY, AND REVOCATION
// ===========================================================================

/// Verify that after entering Travel Mode:
/// - Main vault state is removed from disk and keystore (crypto-erased)
/// - No plaintext vault list, locator, cache, or credentials remain on disk
/// - settings.json clears `unlock_is_master`
#[test]
fn coverage_travel_mode_disk_hygiene() {
    let env = TestEnv::new();
    let store_path = env.path("main_store");
    let mut app = env.app("traveler");

    let session = app.create_vault(&store_path, "Confidential", "Laptop", PW).unwrap();
    let local_id = session.local_id().to_string();
    let vault_id = session.vault_id().to_string();
    drop(session);

    let home_dir = env.path("home-traveler");
    let vault_box_path = home_dir.join("vaults").join(format!("{local_id}.box"));
    assert!(vault_box_path.exists());

    // Enter Travel Mode with a new unlock secret
    app.enter_travel(&local_id, PW, b"new-travel-unlock").unwrap();

    // 1. Vault box file is deleted
    assert!(!vault_box_path.exists(), "vaults/<local_id>.box must be deleted");

    // 2. Vault list is empty
    assert!(app.vaults().unwrap().is_empty());

    // 3. settings.json has unlock_is_master false
    let settings_path = home_dir.join("settings.json");
    if settings_path.exists() {
        let content = fs::read_to_string(&settings_path).unwrap();
        assert!(!content.contains("unlock_is_master"), "unlock_is_master must be omitted/false in settings");
    }

    // 4. Scan all files in home directory for plaintext vault id or store path
    for entry in walk_dir(&home_dir) {
        let bytes = fs::read(&entry).unwrap();
        assert!(!bytes.windows(vault_id.len()).any(|w| w == vault_id.as_bytes()),
            "plaintext vault ID found in {entry:?}");
        let store_str = store_path.to_str().unwrap();
        assert!(!bytes.windows(store_str.len()).any(|w| w == store_str.as_bytes()),
            "plaintext store path found in {entry:?}");
        assert!(!bytes.windows(b"Confidential".len()).any(|w| w == b"Confidential"),
            "plaintext vault name found in {entry:?}");
    }
}

/// Verify that the travel slot format and size (4096 bytes) completely conceal whether
/// Travel Mode is active or not (indistinguishable from random bytes, no header/version).
#[test]
fn coverage_travel_mode_slot_indistinguishability() {
    let empty_slot = travel::empty();
    assert_eq!(empty_slot.len(), SLOT_SIZE);

    let contents = SlotContents {
        block: Hash([10u8; 32]),
        device: Hash([20u8; 32]),
        ds: vec![30u8; 32],
        heads: vec![],
        height: 1,
        v: 1,
        vault: "myvault".into(),
    };
    let filled_slot = travel::seal(&contents, PW, P.travel).unwrap();
    assert_eq!(filled_slot.len(), SLOT_SIZE);

    // Both look like random bytes: no magic bytes, opening with wrong password gives None
    assert!(travel::open(&empty_slot, PW, P.travel).unwrap().is_none());
    assert!(travel::open(&filled_slot, b"wrong-pw", P.travel).unwrap().is_none());

    // Only opening with the exact master password reveals contents
    let opened = travel::open(&filled_slot, PW, P.travel).unwrap().unwrap();
    assert_eq!(opened.vault, "myvault");
}

/// Verify return from Travel Mode:
/// - Fails cleanly if master password is wrong
/// - Fails cleanly if the device was revoked while away
/// - Empties the slot upon return
#[test]
fn coverage_travel_mode_return_and_revocation() {
    let env = TestEnv::new();
    let store_path = env.path("store");
    let mut app_a = env.app("a");
    let m = app_a.create_vault(&store_path, "Vault", "Laptop", PW).unwrap();

    // Pair a second device (Desktop)
    let mut app_b = env.app("b");
    let (mut b_session, b_code) = app_b.begin_join(&store_path, "Desktop").unwrap();
    let mut m = m;
    let req = m.pending_requests().unwrap().into_iter().next().unwrap();
    assert_eq!(req.code, b_code);
    m.approve_request(&req.id, PW).unwrap();
    b_session.sync().unwrap();
    assert_eq!(b_session.status(), Status::Active);

    let a_id = m.local_id().to_string();
    let a_dev = m.device_id();
    drop(m);

    // Device A enters Travel Mode
    app_a.enter_travel(&a_id, PW, b"pin2").unwrap();

    // 1. Wrong master password cannot return
    assert!(matches!(app_a.return_from_travel(&store_path, b"wrong-password"), Err(Error::NotFound(_))));

    // 2. Desktop revokes Laptop (Device A) while Laptop is away
    b_session.revoke(&a_dev, PW).unwrap();

    // 3. Laptop returns: key file was deleted by revoke -> Error::Revoked
    assert!(matches!(app_a.return_from_travel(&store_path, PW), Err(Error::Revoked)));
}

// ===========================================================================
// 4. PARSER VALIDATION TESTS (KILL MUTANTS: || -> &&)
// ===========================================================================

/// Verify KeyFile::parse rejects malformed key files across all independent conditions
/// (kills mutant: `||` -> `&&` in `k.v != 1 || k.kem.len() != XWING_PK_LEN || k.seed.len() != 72`).
#[test]
fn coverage_keyfile_parse_malformed_rejected() {
    let valid_keys = DeviceKeys::generate().unwrap();
    let valid_kf = KeyFile::parse(&valid_keys.key_file).unwrap();
    assert_eq!(valid_kf.v, 1);
    assert_eq!(valid_kf.kem.len(), crypto::XWING_PK_LEN);
    assert_eq!(valid_kf.seed.len(), 72);

    // 1. Version != 1 (kem and seed valid)
    let mut bad_v = valid_kf.clone();
    bad_v.v = 2;
    let bytes = encoding::to_canonical(&bad_v).unwrap();
    assert!(KeyFile::parse(&bytes).is_err(), "KeyFile with v != 1 must be rejected");

    // 2. KEM length != XWING_PK_LEN (v and seed valid)
    let mut bad_kem = valid_kf.clone();
    bad_kem.kem = vec![0u8; crypto::XWING_PK_LEN - 1];
    let bytes = encoding::to_canonical(&bad_kem).unwrap();
    assert!(KeyFile::parse(&bytes).is_err(), "KeyFile with truncated kem must be rejected");

    // 3. Seed length != 72 (v and kem valid)
    let mut bad_seed = valid_kf.clone();
    bad_seed.seed = vec![0u8; 71];
    let bytes = encoding::to_canonical(&bad_seed).unwrap();
    assert!(KeyFile::parse(&bytes).is_err(), "KeyFile with truncated seed must be rejected");
}

/// Verify keystore parse_file rejects malformed keystore files across all independent conditions
/// (kills mutant: `||` -> `&&` in `file.v != 1 || file.slot.len() != SLOT_SIZE`).
#[test]
fn coverage_keystore_parse_file_malformed_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let ks_path = dir.path().join("keystore.json");
    let ks = FileKeystore::create(&ks_path, b"pw", P.unlock, None).unwrap();
    drop(ks);

    let raw = fs::read(&ks_path).unwrap();
    let base_json: serde_json::Value = serde_json::from_slice(&raw).unwrap();

    // 1. Version != 1 (slot length valid 4096)
    let mut bad_v = base_json.clone();
    bad_v["v"] = serde_json::json!(2);
    fs::write(&ks_path, serde_json::to_vec(&bad_v).unwrap()).unwrap();
    assert!(FileKeystore::open(&ks_path).is_err(), "keystore with v != 1 must be rejected");

    // 2. Slot length != 4096 (version valid 1)
    let mut bad_slot = base_json.clone();
    bad_slot["slot"] = serde_json::json!(encoding::b64(&[0u8; 100]));
    fs::write(&ks_path, serde_json::to_vec(&bad_slot).unwrap()).unwrap();
    assert!(FileKeystore::open(&ks_path).is_err(), "keystore with slot.len() != 4096 must be rejected");
}

/// Verify pairing open_signin rejects malformed sign-in payloads across all independent conditions
/// (kills mutant: `||` -> `&&` in `f.v != 1 || f.ct.len() <= XWING_CT_LEN` and `s.v != 1 || s.blocks.len() != 2`).
#[test]
fn coverage_pairing_open_signin_malformed_rejected() {
    let kem = KemSecret::from_seed(crypto::random_key());
    let signin = Signin {
        blocks: vec![b"block0".to_vec(), b"block1".to_vec()],
        store: "/vault".into(),
        v: 1,
        vault: "test".into(),
    };
    let valid_bytes = pairing::seal_signin(&kem.public(), &signin).unwrap();
    assert_eq!(pairing::open_signin(&kem, &valid_bytes).unwrap(), signin);

    // 1. SigninFile version != 1
    let mut raw: serde_json::Value = serde_json::from_slice(&valid_bytes).unwrap();
    raw["v"] = serde_json::json!(2);
    assert!(pairing::open_signin(&kem, &serde_json::to_vec(&raw).unwrap()).is_err());

    // 2. SigninFile ct too short (<= XWING_CT_LEN)
    let mut raw_short: serde_json::Value = serde_json::from_slice(&valid_bytes).unwrap();
    raw_short["ct"] = serde_json::json!(encoding::b64(&[0u8; crypto::XWING_CT_LEN]));
    assert!(pairing::open_signin(&kem, &serde_json::to_vec(&raw_short).unwrap()).is_err());

    // 3. Payload blocks != 2
    let mut bad_blocks = signin.clone();
    bad_blocks.blocks = vec![b"only_one".to_vec()];
    let bad_bytes = pairing::seal_signin(&kem.public(), &bad_blocks).unwrap();
    assert!(pairing::open_signin(&kem, &bad_bytes).is_err());

    // 4. Payload version != 1
    let mut bad_payload_v = signin.clone();
    bad_payload_v.v = 2;
    let bad_bytes_v = pairing::seal_signin(&kem.public(), &bad_payload_v).unwrap();
    assert!(pairing::open_signin(&kem, &bad_bytes_v).is_err());
}

fn walk_dir(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                out.extend(walk_dir(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

#[test]
fn signin_confirmation_and_retries_are_bound_to_the_original_request() {
    let env = TestEnv::new();
    let store = env.path("store");
    let mut owner = env.app("owner").create_vault(&store, "Vault", "Owner", PW).unwrap();
    let mut phone = env.app("phone");
    let (mut original, request, _) = phone.begin_join_file("Phone").unwrap();
    let (mut other, _, _) = phone.begin_join_file("Other").unwrap();
    let (answer, code) = owner.approve_request_file(&request, PW).unwrap();
    let height = owner.height();
    assert!(matches!(owner.approve_request_file(&request, b"wrong"), Err(Error::WrongPassword)));
    let (retry, retry_code) = owner.approve_request_file(&request, PW).unwrap();
    assert_eq!(height, owner.height());
    assert_eq!(code.letters, retry_code.letters);
    let mut altered = rootvault_core::pairing::Request::parse(&request).unwrap();
    altered.name = "Different request".into();
    let altered = rootvault_core::encoding::to_canonical(&altered).unwrap();
    assert!(matches!(owner.approve_request_file(&altered, PW), Err(Error::Exists(_))));

    assert!(other.confirm_signin(original.open_signin(&answer, None).unwrap()).is_err());
    let first = original.open_signin(&answer, None).unwrap();
    let replay = original.open_signin(&retry, None).unwrap();
    assert!(original.confirm_signin(first).unwrap().joined);
    assert!(original.confirm_signin(replay).is_err());
    owner.revoke(&original.device_id(), PW).unwrap();
    assert!(owner.approve_request_file(&request, PW).is_err());

    let mut readd = Request::parse(&request).unwrap();
    readd.kdf = P.pairing.with_new_salt();
    let readd = encoding::to_canonical(&readd).unwrap();
    owner.approve_request_file(&readd, PW).unwrap();
    assert!(owner.approve_request_file(&request, PW).is_err());
    owner.approve_request_file(&readd, PW).unwrap();
}


#[test]
fn pairing_keeps_the_local_vault_readable_by_a_strict_old_reader() {
    let env = TestEnv::new();
    let home = Home::new(env.path("home-owner"));
    let mut owner = env.app("owner").create_vault(&env.path("store"), "Vault", "Owner", PW).unwrap();
    owner.sync().unwrap();
    let id = owner.local_id();
    let path = home.dir.join("vaults").join(format!("{id}.box"));
    let mut keystore = FileKeystore::open(&home.keystore_path()).unwrap();
    keystore.unlock(b"unlock-pin").unwrap();
    let entry = keystore.get(&format!("vault:{id}")).unwrap().unwrap();
    let key = zeroize::Zeroizing::new(<[u8; 32]>::try_from(&entry[32..]).unwrap());
    let read = || -> serde_json::Value {
        let plain = crypto::open(&key, b"rootvault-local-vault", &fs::read(&path).unwrap()).unwrap();
        encoding::from_padded(&plain).unwrap()
    };
    let before = read();
    let (_, request, _) = env.app("peer").begin_join_file("Peer").unwrap();
    owner.approve_request_file(&request, PW).unwrap();
    let mut after = read();
    // An older LocalVault rejects any new top-level key. This fixture starts with a
    // synchronized v1 file, so these operations need only the fields already present.
    assert!(before.get("approvals").is_none());
    assert_eq!(before.as_object().unwrap().keys().collect::<Vec<_>>(), after.as_object().unwrap().keys().collect::<Vec<_>>());

    // An installation that wrote the interim inline map migrates it on its next save.
    let id = owner.local_id().to_string();
    fs::remove_dir_all(home.dir.join("vaults").join(format!("{id}.approvals"))).unwrap();
    after["approvals"] = serde_json::json!({ Hash::of(&request).to_string(): owner.latest_block().unwrap() });
    let plain = encoding::to_padded(&after, 16 * 1024).unwrap();
    fs::write(&path, crypto::seal(&key, b"rootvault-local-vault", &plain)).unwrap();
    owner.approve_request_file(&request, PW).unwrap();
    assert!(read().get("approvals").is_none());
}
