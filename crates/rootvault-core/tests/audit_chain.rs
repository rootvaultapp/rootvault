//! Security audit proof and coverage tests for the membership chain and signatures.
//! ROLE = chain.

use std::fs;
use std::path::{Path, PathBuf};

use rootvault_core::chain::{self, BlockKind, BlockMeta, BlockKeys, Member, NewBlock};
use rootvault_core::crypto::{self, Hash, KdfProfile, KemSecret, SigningKey};
use rootvault_core::encoding;
use rootvault_core::vault::{AlertKind, ForkChoice, Status};
use rootvault_core::{App, Home, Session};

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

fn make_member(kem: &KemSecret, name: &str) -> Member {
    Member {
        added: 1,
        by: Hash([0; 32]),
        id: Hash::of(name.as_bytes()),
        kem: kem.public(),
        name: name.into(),
    }
}

// ===========================================================================
// Findings (fail on current code as proof of vulnerability)
// ===========================================================================

/// Attack: A storage attacker drops an intermediate block (e.g. height 1 when height 2 exists).
/// Expected: Design §2 & Format §6.4: "Every tampering, rollback or mix-and-match is detected."
///           When the store contains a block at height 2, but block 1 is missing, the device at
///           height 0 cannot advance to the latest block. It must detect the missing block/rollback,
///           raise a Rollback or Tamper alert, and enter read-only mode (`is_read_only() == true`).
/// Actual:   `sync_chain` computes `max_present = Some(2)`. Because `max_present >= known_tip (0)`,
///           the check `max_present < known_tip` does not fire. The forward pass stops at height 0
///           because height 1 is missing. No alert is generated (`alerts.is_empty()`),
///           `is_read_only()` remains false, and the device stays writable at an obsolete height.
#[test]
fn coverage_dropped_intermediate_block_detected() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();

    // B pairs (B joins at height 1).
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    assert_eq!(b.height(), Some(1));

    // A advances the chain: height 2 (pw1) then height 3 (pw2).
    a.change_master_password(PW, b"pw1").unwrap();
    assert_eq!(a.height(), Some(2));
    a.change_master_password(b"pw1", b"pw2").unwrap();
    assert_eq!(a.height(), Some(3));

    // Storage attacker copies blocks to B's store but DELETES intermediate block 2,
    // leaving block 0, block 1, and block 3 in store B.
    sync_dirs(&sa, &sb);
    let mut deleted = false;
    for entry in fs::read_dir(sb.join("chain")).unwrap() {
        let entry = entry.unwrap();
        let fname = entry.file_name().to_string_lossy().to_string();
        if fname.starts_with("2-") {
            fs::remove_file(entry.path()).unwrap();
            deleted = true;
            break;
        }
    }
    assert!(deleted, "setup: intermediate block 2 deleted from B's store");

    // Device B syncs against the tampered store.
    let report = b.sync().unwrap();
    assert_eq!(report.new_blocks, 0);
    // Within the grace period (files may arrive out of order) there is no alert yet.
    assert!(b.alerts().is_empty(), "{:?}", b.alerts());
    b.backdate_missing_blocks(rootvault_core::vault::MISSING_GRACE_MS).unwrap();
    b.sync().unwrap();

    // Expected: Device B must detect the missing block / gap to height 3 and raise an alert + go read-only.
    // Fails on current code: alerts is empty and is_read_only() is false.
    assert!(
        b.alerts().iter().any(|al| al.kind == AlertKind::Rollback || al.kind == AlertKind::Tamper),
        "expected a Rollback or Tamper alert for the missing intermediate block, but alerts: {:?}",
        b.alerts()
    );
    assert!(
        b.is_read_only(),
        "device should be read-only when store chain has a missing intermediate block"
    );
}


/// C1, second half: every block above the lagging device's height is withheld, but a snapshot
/// written under the newest block is still in the store. The device must notice that newer
/// blocks exist; once the blocks are back it catches up and reads the snapshot.
#[test]
fn coverage_snapshot_under_withheld_block_detected_and_recovered() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    assert_eq!(b.height(), Some(1));
    a.change_master_password(PW, b"pw1").unwrap();
    a.edit(|st, clock| st.add_item(clock, "login", "After the block")).unwrap();

    // The attacker passes everything on to B's store except block 2.
    sync_dirs(&sa, &sb);
    for e in fs::read_dir(sb.join("chain")).unwrap() {
        let e = e.unwrap();
        if e.file_name().to_string_lossy().starts_with("2-") {
            fs::remove_file(e.path()).unwrap();
        }
    }
    b.sync().unwrap();
    assert_eq!(b.height(), Some(1));
    assert!(b.alerts().is_empty(), "{:?}", b.alerts());
    b.backdate_missing_blocks(rootvault_core::vault::MISSING_GRACE_MS).unwrap();
    b.sync().unwrap();
    assert!(
        b.alerts().iter().any(|al| al.kind == AlertKind::Rollback && al.message.contains("missing from the store")),
        "alerts: {:?}",
        b.alerts()
    );
    assert!(b.is_read_only());

    // The block comes back (an up-to-date device republishes it): B catches up and the
    // snapshot it skipped is accepted now.
    sync_dirs(&sa, &sb);
    b.sync().unwrap();
    assert_eq!(b.height(), Some(2));
    assert!(b.state().unwrap().items.values().any(|i| i.title.val == "After the block"));
}

/// Attack/Scenario: Device A has chain `[block 0, block 1A, block 2A]`, where block 2A added Device C.
///                  A rival block `1B` appears at height 1.
///                  When Device A syncs, `sync_chain` rewinds `self.state.chain` to height 0 via
///                  `self.state.chain.truncate(1)` to raise the fork alert.
///                  When Device A resolves the fork choosing branch 1A (`ForkChoice::Keep(own)`),
///                  `resolve_fork` writes a `Resolve` block at `tip.height + 1 = 2`.
/// Expected:        Resolving the fork on branch 1A should preserve block 2A (which was already extending 1A)
///                  and resolve on top of the latest tip (height 3), retaining Device C as a member.
/// Actual:          `resolve_fork` writes the resolution block at height 2, colliding with existing block 2A.
///                  Block 2A is permanently orphaned and Device C is dropped from membership.
#[test]
fn coverage_fork_resolution_keeps_whole_branch() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();

    // B pairs (block 1). Both are at height 1.
    let _b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    assert_eq!(a.height(), Some(1));

    // Branch A: Laptop changes password (block 2A) and then adds Tablet (block 3A).
    a.change_master_password(PW, b"pw-a").unwrap();
    assert_eq!(a.height(), Some(2));

    let mut app_c = env.app("c");
    let (mut c, code_c) = app_c.begin_join(&sa, "Tablet").unwrap();
    let req_c = a.pending_requests().unwrap().into_iter().find(|r| r.name == "Tablet").unwrap();
    assert_eq!(req_c.code, code_c);
    a.approve_request(&req_c.id, b"pw-a").unwrap();
    assert!(c.sync().unwrap().joined);
    assert_eq!(a.height(), Some(3));
    assert_eq!(a.members().unwrap().len(), 3); // Laptop, Phone, Tablet

    // Branch B: Phone (offline on store-b) changes password (block 2B, competing with block 2A).
    let app_b = env.app("Phone");
    let mut b_session = app_b.open_vault(&app_b.find_vault(None).unwrap().local_id).unwrap();
    b_session.change_master_password(PW, b"pw-b").unwrap();
    assert_eq!(b_session.height(), Some(2));

    // Sync stores: A now sees competing block 2B at height 2.
    sync_dirs(&sb, &sa);

    // A syncs: detects fork at height 2.
    a.sync().unwrap();
    assert!(a.alerts().iter().any(|al| al.kind == AlertKind::Fork));
    assert!(a.is_read_only());

    // A resolves fork by choosing its own branch (branch extending block 2A).
    let (fork_height, branches) = a.fork_branches().unwrap().unwrap();
    assert_eq!(fork_height, 2);
    let own = branches.iter().position(|br| br.author == "Laptop").unwrap();
    a.resolve_fork(ForkChoice::Keep(own), b"pw-a", None).unwrap();

    // Expected: Device C (Tablet) added in block 3A on Laptop's branch must still be a member after resolution.
    // Fails on current code: resolve_fork truncated to block 2A and wrote a resolve block at height 3,
    // colliding with and orphaning block 3A; Device C is missing!
    let members = a.members().unwrap();
    assert!(
        members.iter().any(|m| m.name == "Tablet"),
        "Device C (Tablet) added in block 3A was dropped after fork resolution! Members: {:?}",
        members
    );
}

/// C3 follow-up: after keeping a longer branch, no new fork appears, and the device added
/// on that branch follows the resolution.
fn fork_with_longer_branch(env: &Env) -> (Session, Session, Session, PathBuf, PathBuf) {
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    let _ = pair_via_copy(env, &mut a, &sa, "Phone", &sb);
    a.change_master_password(PW, b"pw-a").unwrap();
    let mut app_c = env.app("c");
    let (mut c, _) = app_c.begin_join(&sa, "Tablet").unwrap();
    let req = a.pending_requests().unwrap().into_iter().find(|r| r.name == "Tablet").unwrap();
    a.approve_request(&req.id, b"pw-a").unwrap();
    assert!(c.sync().unwrap().joined);
    let app_b = env.app("Phone");
    let mut b = app_b.open_vault(&app_b.find_vault(None).unwrap().local_id).unwrap();
    b.change_master_password(PW, b"pw-b").unwrap();
    sync_dirs(&sb, &sa);
    (a, b, c, sa, sb)
}

#[test]
fn coverage_kept_branch_resolution_is_final() {
    let env = Env::new();
    let (mut a, _b, mut c, _sa, _sb) = fork_with_longer_branch(&env);
    a.sync().unwrap();
    let (_, branches) = a.fork_branches().unwrap().unwrap();
    let own = branches.iter().position(|br| br.author == "Laptop").unwrap();
    assert_eq!(branches[own].blocks, 2);
    assert_eq!(branches[own].members.len(), 3);
    a.resolve_fork(ForkChoice::Keep(own), b"pw-a", None).unwrap();
    assert_eq!(a.height(), Some(4));

    a.sync().unwrap();
    assert!(a.alerts().is_empty(), "alerts after resync: {:?}", a.alerts());
    assert!(!a.is_read_only());
    c.sync().unwrap();
    assert_eq!(c.height(), Some(4));
    assert!(!c.alerts().iter().any(|al| al.kind == AlertKind::Fork), "Tablet alerts: {:?}", c.alerts());
    assert!(!c.is_read_only());
}

#[test]
fn coverage_merge_from_shorter_branch_keeps_device_of_other_branch() {
    let env = Env::new();
    let (mut a, mut b, mut c, sa, sb) = fork_with_longer_branch(&env);
    sync_dirs(&sa, &sb);
    b.sync().unwrap();
    assert!(b.alerts().iter().any(|al| al.kind == AlertKind::Fork));
    // Merge goes on the first branch whose tip includes this device; its password applies.
    if b.resolve_fork(ForkChoice::Merge, b"pw-b", None).is_err() {
        b.resolve_fork(ForkChoice::Merge, b"pw-a", None).unwrap();
    }
    sync_dirs(&sb, &sa);
    for s in [&mut a, &mut c] {
        s.sync().unwrap();
        assert!(!s.alerts().iter().any(|al| al.kind == AlertKind::Fork), "alerts: {:?}", s.alerts());
        assert_eq!(s.members().unwrap().len(), 3);
        assert!(!s.is_read_only());
    }
}

/// Attack: Storage attacker injects a block with an invalid signature at a height the device already knows
///         (e.g., `1-<forged>.blk` when device is at height 1).
/// Expected: Format §4: "Files whose hash does not match their name, or that fail to parse or verify,
///           are ignored and reported as tampering." A `Tamper` alert must be raised.
/// Actual:   `sync_chain` lines 1645-1656 only check if rivals at `mine.height` are valid (`verify_block.is_ok()`).
///           If `verify_block` fails, the rival is skipped and NO Tamper alert is generated.
///           Line 1682 only checks invalid signatures at `tip.height + 1`.
///           Thus, forged blocks at known heights pass without any alert.
#[test]
fn coverage_invalid_block_at_known_height_reported() {
    let env = Env::new();
    let store = env.path("store");
    let mut a = env.app("a").create_vault(&store, "V", "Laptop", PW).unwrap();
    a.change_master_password(PW, b"pw2").unwrap();
    assert_eq!(a.height(), Some(1));

    // Device A is at height 1. Attacker puts another block at height 1 with an invalid signature.
    let valid_b1_bytes = fs::read(store.join("chain").read_dir().unwrap().find_map(|e| {
        let e = e.unwrap();
        if e.file_name().to_string_lossy().starts_with("1-") {
            Some(e.path())
        } else {
            None
        }
    }).unwrap()).unwrap();

    let mut forged = valid_b1_bytes.clone();
    // Tamper with meta field bytes inside forged block.
    let pos = forged.windows(8).position(|w| w == b"\"meta\":\"").unwrap() + 10;
    forged[pos] = if forged[pos] == b'A' { b'B' } else { b'A' };
    let forged_hash = Hash::of(&forged);
    fs::write(store.join("chain").join(format!("1-{forged_hash}.blk")), &forged).unwrap();

    // Device A syncs.
    a.sync().unwrap();

    // Expected: Format §4 requires reporting unverified/tampered store files as Tamper.
    // Fails on current code: rivals at known heights only filter for valid signatures; invalid ones are dropped without alert.
    assert!(
        a.alerts().iter().any(|al| al.kind == AlertKind::Tamper && al.message.contains("signature")),
        "expected Tamper alert for invalid signature at known height 1, got alerts: {:?}",
        a.alerts()
    );
}

/// Attack/Trigger: Untrusted block metadata contains device or vault names exceeding 64 bytes (or empty).
/// Expected: Docs §10: "Device and vault names: 1 to 64 bytes." Readers enforce this bound on untrusted input.
///           `open_meta` should reject names exceeding 64 bytes with `Error::Format`.
/// Actual:   `open_meta` only deserializes JSON and checks `meta.v == 1`. It never enforces the 1 to 64 byte limit.
#[test]
fn coverage_oversized_name_rejected_in_block_meta() {
    let vault = encoding::hex(&crypto::random::<16>());
    let dev = KemSecret::from_seed(crypto::random_key());
    let s0 = crypto::random_key();
    let k0 = BlockKeys::derive(&s0);
    let kdf = P.signing.with_new_salt();
    let sk0 = chain::signing_key(b"pw", &kdf, &k0.pepper).unwrap();

    // Member with a 1000-byte name (violating the 1 to 64 byte limit).
    let oversized_name = "A".repeat(1000);
    let meta0 = BlockMeta {
        author: Hash([1; 32]),
        kind: BlockKind::Genesis,
        members: vec![make_member(&dev, &oversized_name)],
        name: "ValidVaultName".into(),
        resolves: None,
        time: 1,
        v: 1,
    };
    let (b0, _) = chain::build_block(NewBlock {
        vault: &vault,
        height: 0,
        prev: None,
        kdf,
        secret: &s0,
        meta: &meta0,
        spk: sk0.public().clone(),
        signer: &sk0,
    })
    .unwrap();

    let blk0 = chain::parse_block(&b0).unwrap();

    // Expected: `open_meta` must reject names exceeding 64 bytes per format limits.
    // Fails on current code: open_meta succeeds and returns the 1000-byte name.
    assert!(
        chain::open_meta(&blk0, &k0).is_err(),
        "open_meta should reject device/vault names exceeding 64 bytes"
    );
}

// ===========================================================================
// Coverage tests (must pass and pin down security invariants)
// ===========================================================================

/// Mutants killed:
/// - `BlockKeys::meta_key -> Default::default()`
/// - `vault_id_bytes -> Ok([0; 16])`
///
/// Pins down domain separation of meta keys and wrap keys by (vault_id, height).
#[test]
fn coverage_meta_key_and_wrap_bound_to_vault_and_height() {
    let secret = crypto::random_key();
    let keys = BlockKeys::derive(&secret);

    let v1 = [1u8; 16];
    let v2 = [2u8; 16];
    let v_zero = [0u8; 16];

    // 1. meta_key must not be all zeros and must differ across vault IDs and heights.
    let k_v1_h0 = keys.meta_key(&v1, 0);
    let k_v1_h1 = keys.meta_key(&v1, 1);
    let k_v2_h0 = keys.meta_key(&v2, 0);
    let k_v0_h0 = keys.meta_key(&v_zero, 0);

    assert_ne!(*k_v1_h0, [0u8; 32], "meta_key must not be default/zero");
    assert_ne!(*k_v1_h0, *k_v1_h1, "meta_key must differ across heights");
    assert_ne!(*k_v1_h0, *k_v2_h0, "meta_key must differ across vault IDs");
    assert_ne!(*k_v1_h0, *k_v0_h0, "meta_key must not equal zero-vault key");

    // 2. vault_id_bytes must parse hex accurately and reject invalid strings.
    let hex_v1 = encoding::hex(&v1);
    let parsed_v1 = chain::vault_id_bytes(&hex_v1).unwrap();
    assert_eq!(parsed_v1, v1);
    assert_ne!(parsed_v1, [0u8; 16], "vault_id_bytes must not return all zeros for non-zero hex");

    assert!(chain::vault_id_bytes("not-hex").is_err());
    assert!(chain::vault_id_bytes("01").is_err(), "too short");
    assert!(chain::vault_id_bytes(&"01".repeat(17)).is_err(), "too long");

    // 3. open_meta must fail if vault ID or height does not match.
    let dev = KemSecret::from_seed(crypto::random_key());
    let kdf = P.signing.with_new_salt();
    let sk0 = chain::signing_key(b"pw", &kdf, &keys.pepper).unwrap();
    let meta = BlockMeta {
        author: Hash([1; 32]),
        kind: BlockKind::Genesis,
        members: vec![make_member(&dev, "dev")],
        name: "TestVault".into(),
        resolves: None,
        time: 1,
        v: 1,
    };

    let (b_bytes, _) = chain::build_block(NewBlock {
        vault: &hex_v1,
        height: 0,
        prev: None,
        kdf,
        secret: &secret,
        meta: &meta,
        spk: sk0.public().clone(),
        signer: &sk0,
    })
    .unwrap();

    let blk = chain::parse_block(&b_bytes).unwrap();
    assert_eq!(chain::open_meta(&blk, &keys).unwrap(), meta);
    assert!(chain::open_wrap(&blk, &dev).unwrap().is_some());

    // Modified vault string on the block: open_meta and open_wrap must fail.
    let mut blk_diff_vault = blk.clone();
    blk_diff_vault.vault = encoding::hex(&v2);
    assert!(chain::open_meta(&blk_diff_vault, &keys).is_err(), "open_meta must fail with wrong vault");
    assert!(chain::open_wrap(&blk_diff_vault, &dev).unwrap().is_none(), "open_wrap must fail with wrong vault");

    // Modified height on the block: open_meta and open_wrap must fail.
    let mut blk_diff_height = blk.clone();
    blk_diff_height.height = 1;
    assert!(chain::open_meta(&blk_diff_height, &keys).is_err(), "open_meta must fail with wrong height");
    assert!(chain::open_wrap(&blk_diff_height, &dev).unwrap().is_none(), "open_wrap must fail with wrong height");
}

/// Verifies that composite Ed25519 + ML-DSA-65 signatures require both halves to verify
/// and bind all fields of the block.
#[test]
fn coverage_composite_signature_tampering() {
    let vault = encoding::hex(&crypto::random::<16>());
    let dev = KemSecret::from_seed(crypto::random_key());
    let kdf = P.signing.with_new_salt();
    let s0 = crypto::random_key();
    let k0 = BlockKeys::derive(&s0);
    let sk0 = chain::signing_key(b"pw", &kdf, &k0.pepper).unwrap();
    let meta0 = BlockMeta {
        author: Hash([1; 32]),
        kind: BlockKind::Genesis,
        members: vec![make_member(&dev, "dev")],
        name: "V".into(),
        resolves: None,
        time: 1,
        v: 1,
    };
    let (b0, _) = chain::build_block(NewBlock {
        vault: &vault,
        height: 0,
        prev: None,
        kdf: kdf.clone(),
        secret: &s0,
        meta: &meta0,
        spk: sk0.public().clone(),
        signer: &sk0,
    })
    .unwrap();
    let blk = chain::parse_block(&b0).unwrap();
    chain::verify_block(&blk, &blk.spk).unwrap();

    // 1. Corrupt Ed25519 half only.
    let mut bad_ed = blk.clone();
    let mut sig = bad_ed.sig.unwrap();
    sig.ed25519[0] ^= 1;
    bad_ed.sig = Some(sig);
    assert!(chain::verify_block(&bad_ed, &blk.spk).is_err(), "corrupted ed25519 must fail");

    // 2. Corrupt ML-DSA half only.
    let mut bad_ml = blk.clone();
    let mut sig = bad_ml.sig.unwrap();
    sig.mldsa65[0] ^= 1;
    bad_ml.sig = Some(sig);
    assert!(chain::verify_block(&bad_ml, &blk.spk).is_err(), "corrupted mldsa65 must fail");

    // 3. Signature by different key.
    let other_sk = SigningKey::from_seed(&crypto::random::<32>());
    assert!(chain::verify_block(&blk, other_sk.public()).is_err(), "signature by wrong key must fail");

    // 4. Modifying public block fields breaks verification.
    let mut t_height = blk.clone();
    t_height.height = 1;
    assert!(chain::verify_block(&t_height, &blk.spk).is_err(), "height tampering must fail");

    let mut t_meta = blk.clone();
    t_meta.meta[0] ^= 1;
    assert!(chain::verify_block(&t_meta, &blk.spk).is_err(), "meta tampering must fail");

    let mut t_wraps = blk.clone();
    t_wraps.wraps.clear();
    assert!(chain::verify_block(&t_wraps, &blk.spk).is_err(), "wraps tampering must fail");

    let mut t_spk = blk.clone();
    t_spk.spk = other_sk.public().clone();
    assert!(chain::verify_block(&t_spk, &blk.spk).is_err(), "spk tampering must fail");
}

/// Verifies that a revoked device cannot decrypt new blocks, obtain the new pepper,
/// or sign new blocks.
#[test]
fn coverage_revoked_device_cannot_decrypt_or_sign() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "Family", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    let b_id = b.device_id();

    // A revokes B (block 2).
    let rev_hash = a.revoke(&b_id, PW).unwrap();
    assert_eq!(a.height(), Some(2));

    // blk2 has only 1 wrap (for A), none for B.
    let blk2_bytes = fs::read(sa.join("chain").join(format!("2-{rev_hash}.blk"))).unwrap();
    let blk2 = chain::parse_block(&blk2_bytes).unwrap();
    let meta2 = a.latest_meta().unwrap().unwrap();
    assert!(meta2.member(&b_id).is_none(), "b must be removed from meta members");
    assert_eq!(blk2.wraps.len(), 1, "only 1 wrap for A, Phone has no wrap");

    // A revoked device knowing the master password cannot sign block 3 because it lacks Block Pepper 2.
    let dummy_secret = crypto::random_key();
    let bad_pepper = BlockKeys::derive(&dummy_secret).pepper;
    let attempted_sk = chain::signing_key(PW, &blk2.kdf, &bad_pepper).unwrap();
    assert_ne!(
        attempted_sk.public(),
        &blk2.spk,
        "cannot derive block 2 signing key without genuine block 2 pepper"
    );

    // Syncing updates B's status to Revoked and zeroizes its cached data.
    sync_dirs(&sa, &sb);
    b.sync().unwrap();
    assert_eq!(b.status(), Status::Revoked);
    assert!(b.state().is_none());
}

/// Verifies strict canonical JSON and structure checks in block parsing.
#[test]
fn coverage_block_parsing_canonical_and_validation() {
    let vault = encoding::hex(&crypto::random::<16>());
    let dev = KemSecret::from_seed(crypto::random_key());
    let kdf = P.signing.with_new_salt();
    let s0 = crypto::random_key();
    let k0 = BlockKeys::derive(&s0);
    let sk0 = chain::signing_key(b"pw", &kdf, &k0.pepper).unwrap();
    let meta0 = BlockMeta {
        author: Hash([1; 32]),
        kind: BlockKind::Genesis,
        members: vec![make_member(&dev, "dev")],
        name: "V".into(),
        resolves: None,
        time: 1,
        v: 1,
    };
    let (b0, _) = chain::build_block(NewBlock {
        vault: &vault,
        height: 0,
        prev: None,
        kdf,
        secret: &s0,
        meta: &meta0,
        spk: sk0.public().clone(),
        signer: &sk0,
    })
    .unwrap();

    // Valid canonical parse.
    assert!(chain::parse_block(&b0).is_ok());

    // Non-canonical: whitespace added.
    let mut non_canonical = b0.clone();
    non_canonical.insert(1, b' ');
    assert!(chain::parse_block(&non_canonical).is_err());

    // Unknown field in block JSON.
    let mut json: serde_json::Value = serde_json::from_slice(&b0).unwrap();
    json["unknown_field"] = serde_json::json!("attacker");
    let unknown_field_bytes = serde_json::to_vec(&json).unwrap();
    assert!(chain::parse_block(&unknown_field_bytes).is_err());

    // Height 0 with prev != None is rejected.
    let mut b_prev_on_genesis = chain::parse_block(&b0).unwrap();
    b_prev_on_genesis.prev = Some(Hash([1; 32]));
    let b_prev_bytes = encoding::to_canonical(&b_prev_on_genesis).unwrap();
    assert!(chain::parse_block(&b_prev_bytes).is_err());

    // Height > 0 without prev is rejected.
    let mut b_no_prev_on_h1 = chain::parse_block(&b0).unwrap();
    b_no_prev_on_h1.height = 1;
    b_no_prev_on_h1.prev = None;
    let b_no_prev_bytes = encoding::to_canonical(&b_no_prev_on_h1).unwrap();
    assert!(chain::parse_block(&b_no_prev_bytes).is_err());

    // Version != 1 is rejected.
    let mut b_bad_v = chain::parse_block(&b0).unwrap();
    b_bad_v.v = 2;
    let b_bad_v_bytes = encoding::to_canonical(&b_bad_v).unwrap();
    assert!(chain::parse_block(&b_bad_v_bytes).is_err());
}

/// Phase 3 (post-patch variant of C1): instead of deleting block 2 the attacker overwrites
/// it with garbage under the same name. The forward pass rejects the file (Tamper alert),
/// but the C1 gap check sees the file name and treats the block as present, so the device
/// stays writable under block 1 (whose key a revoked device may still hold).
#[test]
fn coverage_corrupted_intermediate_block_detected() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    a.change_master_password(PW, b"pw1").unwrap();
    a.change_master_password(b"pw1", b"pw2").unwrap();
    sync_dirs(&sa, &sb);
    for e in fs::read_dir(sb.join("chain")).unwrap() {
        let e = e.unwrap();
        if e.file_name().to_string_lossy().starts_with("2-") {
            fs::write(e.path(), b"garbage").unwrap();
        }
    }
    b.sync().unwrap();
    b.backdate_missing_blocks(rootvault_core::vault::MISSING_GRACE_MS).unwrap();
    b.sync().unwrap();
    assert_eq!(b.height(), Some(1));
    assert!(b.is_read_only(), "device stays writable at height 1; alerts: {:?}", b.alerts());
}

/// Phase 3 variant: the only newer block is overwritten with garbage; a snapshot bound to it
/// is in the store. The snapshot check finds the block's name listed above the tip and waits
/// for it forever instead of reporting it.
#[test]
fn coverage_corrupted_newest_block_under_snapshot_detected() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "V", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    a.change_master_password(PW, b"pw1").unwrap();
    a.edit(|st, clock| st.add_item(clock, "login", "After the block")).unwrap();
    sync_dirs(&sa, &sb);
    for e in fs::read_dir(sb.join("chain")).unwrap() {
        let e = e.unwrap();
        if e.file_name().to_string_lossy().starts_with("2-") {
            fs::write(e.path(), b"garbage").unwrap();
        }
    }
    b.sync().unwrap();
    b.backdate_missing_blocks(rootvault_core::vault::MISSING_GRACE_MS).unwrap();
    b.sync().unwrap();
    assert_eq!(b.height(), Some(1));
    assert!(b.is_read_only(), "device stays writable at height 1; alerts: {:?}", b.alerts());
}
