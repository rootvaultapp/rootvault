use std::fs;
use std::path::{Path, PathBuf};

use rootvault_core::crypto::{Hash, KdfProfile};
use rootvault_core::hlc::{self, Clock, Hlc, MAX_SKEW_MS};
use rootvault_core::model::{Field, FieldKind, Item, VaultState};
use rootvault_core::snapshot;
use rootvault_core::vault::AlertKind;
use rootvault_core::{App, Home, Session};

const P: KdfProfile = KdfProfile::insecure_test();
const PW: &[u8] = b"master password for tests 1";

fn h(wall: u64, node: u8) -> Hlc {
    Hlc { wall, counter: 0, node: [node; 8] }
}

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

fn add_note(s: &mut Session, title: &str) -> String {
    s.edit(|st, c| {
        let id = st.add_item(c, "note", title)?;
        st.set_value(c, &id, "notes", "body", None)?;
        Ok(id)
    })
    .unwrap()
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

// =========================================================================
// FINDINGS (Proof Tests)
// =========================================================================

/// Finding 1: An item permanently purged from the trash returns to life when merging
/// with an offline device that last saw the item before it was trashed.
///
/// Design §4 requires:
/// "The state keeps a small tombstone per purged item (its id and the trash hlc),
/// so merging an older copy from an offline device does not bring the item back.
/// A device that restored or edited the item meanwhile wins over the purge."
///
/// In current code, `drop_purged` checks:
/// `items.retain(|id, i| !(i.is_trashed() && purged.get(id).is_some_and(|p| i.trash.hlc <= *p)));`
/// If the offline device last saw the item before it was moved to trash, the item's
/// `trash` register is `Opt::None` (`!i.is_trashed()`).
/// Therefore `drop_purged` ignores the tombstone and restores the item to the active vault.
#[test]
fn coverage_purged_item_stays_gone_after_pre_trash_offline_copy() {
    let item_id = "a".repeat(32);
    let item = Item::new("login", "Secret Token", h(2, 1));

    // Device B's state: held the item before it was trashed, made no edits while offline.
    let mut state_b = VaultState::empty("device_b", h(2, 2));
    state_b.items.insert(item_id.clone(), item);

    // Device A's state: trashed item at t=5, then purged it 30 days later.
    let mut state_a = VaultState::empty("device_a", h(100, 1));
    state_a.purged.insert(item_id.clone(), h(5, 1)); // tombstone at t=5

    // Merge A and B
    let merged = VaultState::merge(&state_a, &state_b);

    // Expected: The item must NOT return because it was purged and B made no edits newer than t=5.
    assert!(
        !merged.items.contains_key(&item_id),
        "Purged item was resurrected by merging an older copy from an offline device!"
    );
}


/// Finding 3: A snapshot with a far-future `history_cleared` permanently destroys the generator history.
///
/// In `model.rs`, `history_cleared` monotonically advances using `.max()`:
/// `let history_cleared = a.history_cleared.max(b.history_cleared);`
/// And entries in `record_generated` are filtered with:
/// `filter(|e| e.hlc > cleared)`
/// If an attacker or malicious member sets `history_cleared` to a future HLC (or `u64::MAX`),
/// all devices that merge this state will have `history_cleared` set to the future.
/// Consequently, any generated passwords/emails/usernames on honest devices (whose local clock
/// is at the current wall time) are immediately and permanently dropped.
#[test]
fn coverage_far_future_history_cleared_not_adopted() {
    let state = VaultState::empty("laptop", h(100, 1));

    // Malicious member injects a snapshot with history_cleared set far in the future
    let mut hostile = VaultState::empty("attacker", h(100, 2));
    hostile.history_cleared = h(u64::MAX / 2, 2);

    // Merge the states; a device drops markers beyond now + MAX_SKEW_MS (here: 1000).
    let mut merged = VaultState::merge(&state, &hostile);
    merged.drop_future_markers(1000);
    assert_eq!(merged.history_cleared, Hlc::ZERO);

    // Honest user on laptop generates a password at the current wall clock
    let current_hlc = h(150, 1);
    merged.record_generated("password", "generated_secret_123", current_hlc);

    // Expected: The generated password should be recorded in generator history.
    // Actual: `e.hlc > cleared` fails because cleared is in the far future, so history remains empty!
    assert!(
        !merged.history.is_empty(),
        "Generator history was permanently disabled by hostile future history_cleared!"
    );
}

/// Finding 4: A snapshot with a far-future `purged` entry destroys the 30-day trash retention.
///
/// In `model.rs`, `drop_purged` deletes an item if:
/// `i.is_trashed() && purged.get(id).is_some_and(|p| i.trash.hlc <= *p)`
/// If an attacker/member sets `purged[victim_item_id] = Hlc { wall: u64::MAX, ... }`,
/// then whenever the victim trashes `victim_item_id` in the future, its `trash.hlc` will always
/// be `<= *p`.
/// The item is instantly purged on the next sync/merge without the mandatory 30-day grace period,
/// preventing the user from ever recovering it from trash.
#[test]
fn coverage_far_future_purged_tombstone_not_adopted() {
    let item_id = "b".repeat(32);
    let item = Item::new("login", "My Bank", h(100, 1));

    let mut state = VaultState::empty("laptop", h(100, 1));
    state.items.insert(item_id.clone(), item);

    // Hostile state with future purge tombstone for item_id
    let mut hostile = VaultState::empty("attacker", h(100, 2));
    hostile.purged.insert(item_id.clone(), h(u64::MAX / 2, 2));

    hostile.drop_future_markers(1000);
    let mut merged = VaultState::merge(&state, &hostile);
    assert!(merged.purged.is_empty());

    // Now the user trashes the item today (at t=200)
    merged.items.get_mut(&item_id).unwrap().delete(h(200, 1));
    assert!(merged.items.get(&item_id).unwrap().is_trashed());

    // Another merge or sync happens on the same day (e.g. with another device)
    let other = VaultState::empty("other", h(201, 3));
    let after_sync = VaultState::merge(&merged, &other);

    // Expected: The item should still be in trash for 30 days.
    // Actual: It is immediately purged because trash.hlc (200) <= purged tombstone (u64::MAX/2)!
    assert!(
        after_sync.items.contains_key(&item_id),
        "Item in trash was immediately purged without waiting 30 days due to future tombstone!"
    );
}

// =========================================================================
// COVERAGE TESTS (Passing Tests)
// =========================================================================

/// Verify that tampering with any field of a SnapshotFile header is detected via AAD.
#[test]
fn coverage_snapshot_tampering_header_aad() {
    let keys = rootvault_core::chain::BlockKeys::derive(&rootvault_core::crypto::random::<32>());
    let block = Hash([3; 32]);
    let state = VaultState::empty("dev", Hlc::ZERO);
    let bytes = snapshot::seal_snapshot(&keys, "00112233445566778899aabbccddeeff", block, 1, vec![], &state).unwrap();
    let mut f = snapshot::parse_snapshot(&bytes).unwrap();

    // Modifying vault id in header must fail decryption
    f.vault = "ffeeddccbbaa99887766554433221100".into();
    assert!(snapshot::open_snapshot(&f, &keys).is_err());

    // Modifying height must fail decryption
    let mut f2 = snapshot::parse_snapshot(&bytes).unwrap();
    f2.height = 2;
    assert!(snapshot::open_snapshot(&f2, &keys).is_err());

    // Modifying parents must fail decryption
    let mut f3 = snapshot::parse_snapshot(&bytes).unwrap();
    f3.parents.push(Hash([7; 32]));
    assert!(snapshot::open_snapshot(&f3, &keys).is_err());
}

/// Verify that snapshots from one vault are rejected when placed in another vault.
#[test]
fn coverage_snapshot_cross_vault_rejection() {
    let env = Env::new();
    let (s1, s2) = (env.path("store-1"), env.path("store-2"));
    let mut v1 = env.app("1").create_vault(&s1, "Vault1", "Device1", PW).unwrap();
    let mut v2 = env.app("2").create_vault(&s2, "Vault2", "Device2", PW).unwrap();

    add_note(&mut v1, "Secret in V1");
    let snap_v1 = v1.heads()[0];
    let snap_path_1 = s1.join("snapshots").join(format!("{snap_v1}.snap"));
    let snap_bytes = fs::read(snap_path_1).unwrap();

    // Copy snapshot from V1 into V2's store
    let snap_path_2 = s2.join("snapshots").join(format!("{snap_v1}.snap"));
    fs::write(snap_path_2, snap_bytes).unwrap();

    // V2 syncs: must reject the foreign snapshot and alert on tamper
    let _r = v2.sync().unwrap();
    assert!(
        v2.alerts().iter().any(|al| al.kind == AlertKind::Tamper && al.message.contains("belongs to another vault")),
        "Cross-vault snapshot was not flagged as tampering: {:?}",
        v2.alerts()
    );
}

/// Verify that a snapshot bound to an outdated block is ignored by devices at the latest block.
#[test]
fn coverage_snapshot_outdated_block_ignored() {
    let env = Env::new();
    let (sa, sb) = (env.path("store-a"), env.path("store-b"));
    let mut a = env.app("a").create_vault(&sa, "Family", "Laptop", PW).unwrap();
    let mut b = pair_via_copy(&env, &mut a, &sa, "Phone", &sb);
    sync_dirs(&sa, &sb);

    let b_id = b.device_id();
    // A revokes B -> creates block 2
    a.revoke(&b_id, PW).unwrap();
    assert_eq!(a.height(), Some(2));

    // B (offline, still on block 1) writes a snapshot bound to block 1
    add_note(&mut b, "Offline write by revoked B");
    sync_dirs(&sb, &sa);

    // A syncs: A is at block 2, so the snapshot bound to block 1 must be ignored
    let r = a.sync().unwrap();
    assert!(r.ignored_snapshots >= 1, "Snapshot under outdated block must be ignored");
}

/// Verify HLC properties: counter overflow wraps to wall+1, boundary checks, and parse validation.
#[test]
fn coverage_hlc_tick_and_monotonicity_boundaries() {
    let node = [7u8; 8];
    let mut clock = Clock::new(node, Hlc::ZERO);

    // 1. Monotonic tick
    let t1 = clock.tick_at(1000);
    assert_eq!(t1.wall, 1000);
    assert_eq!(t1.counter, 0);

    // 2. Same wall clock -> counter increments
    let t2 = clock.tick_at(1000);
    assert_eq!(t2.wall, 1000);
    assert_eq!(t2.counter, 1);
    assert!(t2 > t1);

    // 3. Counter overflow at u16::MAX -> wall time advances by 1 ms and counter resets to 0
    clock.last = Hlc { wall: 1000, counter: u16::MAX, node };
    let t3 = clock.tick_at(1000);
    assert_eq!(t3.wall, 1001);
    assert_eq!(t3.counter, 0);
    assert!(t3 > Hlc { wall: 1000, counter: u16::MAX, node });

    // 4. Observe within MAX_SKEW_MS is adopted
    let now = hlc::now_millis();
    let skewed = Hlc { wall: now + 3600 * 1000, counter: 5, node: [9; 8] };
    clock.observe(skewed);
    assert_eq!(clock.last.wall, skewed.wall);
    assert_eq!(clock.last.counter, skewed.counter);

    // 5. Observe beyond MAX_SKEW_MS is ignored
    let far_future = Hlc { wall: now + MAX_SKEW_MS + 10000, counter: 0, node: [9; 8] };
    let prev = clock.last;
    clock.observe(far_future);
    assert_eq!(clock.last, prev);

    // 6. Strict HLC string parse checks
    assert!(Hlc::parse("0000000003e8-0000-0707070707070707").is_ok());
    // Reject uppercase hex
    assert!(Hlc::parse("0000000003E8-0000-0707070707070707").is_err());
    // Reject extra parts
    assert!(Hlc::parse("0000000003e8-0000-0707070707070707-extra").is_err());
    // Reject wrong field lengths
    assert!(Hlc::parse("0003e8-0000-0707070707070707").is_err());
}

/// Verify that multi-device register and item merges are deterministic and commutative.
#[test]
fn coverage_merge_deterministic_commutative_idempotent() {
    let mut item_a = Item::new("login", "Title A", h(10, 1));
    item_a.set_field("username", Field { kind: FieldKind::Text, label: "User".into(), order: 0, value: "alice".into() }, h(12, 1));

    let mut item_b = Item::new("login", "Title B", h(10, 2));
    item_b.set_field("password", Field { kind: FieldKind::Secret, label: "Pass".into(), order: 1, value: "secret".into() }, h(15, 2));

    let merge_ab = Item::merge(&item_a, &item_b);
    let merge_ba = Item::merge(&item_b, &item_a);

    assert_eq!(merge_ab.title.val, merge_ba.title.val);
    assert_eq!(merge_ab.fields.len(), merge_ba.fields.len());
    assert_eq!(merge_ab.field("username").unwrap().value, "alice");
    assert_eq!(merge_ab.field("password").unwrap().value, "secret");
}
