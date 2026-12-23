//! Garbage collection policy (design.md §4 Garbage collection): which snapshots stay in
//! the store and when trashed items are purged.

use std::collections::BTreeSet;

use crate::crypto::Hash;
use crate::hlc::Hlc;

pub const DAY_MS: u64 = 24 * 3600 * 1000;

/// Items stay in the trash this long before they are deleted for good.
pub const TRASH_DAYS: u64 = 30;

/// The newest snapshots that always stay ("continuous" history).
pub const KEEP_RECENT: usize = 10;

/// For each age, the newest snapshot at least that old stays ("milestones").
pub const MILESTONE_AGES_DAYS: [u64; 10] = [1, 3, 7, 14, 30, 60, 90, 180, 365, 730];

/// Automatic collection runs at most this often per device.
pub const INTERVAL_MS: u64 = DAY_MS;

/// Most files deleted in one run, so that a sync against a slow remote store stays short;
/// the rest follows in later runs.
pub const MAX_DELETIONS: usize = 200;

/// The snapshots (id, hlc of the writer) that the retention policy keeps: the
/// [`KEEP_RECENT`] newest plus one milestone per age in [`MILESTONE_AGES_DAYS`].
/// Deterministic, so devices that see the same snapshots keep the same ones.
pub fn retained(snaps: &[(Hash, Hlc)], now_ms: u64) -> BTreeSet<Hash> {
    let mut by_time = snaps.to_vec();
    by_time.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let mut keep: BTreeSet<Hash> = by_time.iter().take(KEEP_RECENT).map(|s| s.0).collect();
    for days in MILESTONE_AGES_DAYS {
        let cutoff = now_ms.saturating_sub(days * DAY_MS);
        if let Some(s) = by_time.iter().find(|s| s.1.millis() <= cutoff) {
            keep.insert(s.0);
        }
    }
    keep
}

/// Whole days until a trashed item is deleted for good (0 = at the next collection);
/// `None` if the item is not in the trash.
pub fn trash_days_left(item: &crate::model::Item, now_ms: u64) -> Option<u64> {
    if !item.is_trashed() {
        return None;
    }
    let due = item.trash.hlc.millis() + TRASH_DAYS * DAY_MS;
    Some(due.saturating_sub(now_ms).div_ceil(DAY_MS))
}

/// When a trashed item goes, as the apps show it: "in 3 days", "within a day", …
pub fn trash_days_text(days: u64) -> String {
    match days {
        0 => "at the next cleanup".into(),
        1 => "within a day".into(),
        n => format!("in {n} days"),
    }
}

/// What a garbage collection run did (or, as a dry run, would do).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Items deleted from the trash for good.
    pub purged_items: usize,
    /// Snapshot files deleted (or to delete) from the store.
    pub deleted_snapshots: Vec<Hash>,
    /// Snapshot files that stay.
    pub kept_snapshots: usize,
    /// The deletion limit was reached; the next run continues.
    pub more: bool,
    /// Snapshot collection was skipped (a head is missing from the listing, or the
    /// store could not be listed); the trash purge may still have run.
    pub skipped: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(wall: u64) -> Hlc {
        Hlc { wall, counter: 0, node: [1; 8] }
    }

    #[test]
    fn keeps_recent_and_milestones() {
        let now = 1000 * DAY_MS;
        // One snapshot per hour for 900 days.
        let snaps: Vec<(Hash, Hlc)> = (0..900 * 24u64)
            .map(|i| (Hash::of(&i.to_be_bytes()), h(now - i * 3600 * 1000)))
            .collect();
        let keep = retained(&snaps, now);
        assert_eq!(keep.len(), KEEP_RECENT + MILESTONE_AGES_DAYS.len());
        for s in &snaps[..KEEP_RECENT] {
            assert!(keep.contains(&s.0));
        }
        // The milestone for 30 days is exactly 30 days old.
        assert!(keep.contains(&snaps[30 * 24].0));
        // Fewer snapshots than the limit: all stay.
        assert_eq!(retained(&snaps[..5], now).len(), 5);
    }

    #[test]
    fn milestones_can_coincide_with_recent() {
        let now = 100 * DAY_MS;
        // Twelve snapshots, all older than two years.
        let snaps: Vec<(Hash, Hlc)> = (0..12u64).map(|i| (Hash::of(&i.to_be_bytes()), h(i))).collect();
        let keep = retained(&snaps, now + 800 * DAY_MS);
        assert_eq!(keep.len(), KEEP_RECENT, "every milestone is the newest snapshot, already kept");
    }
}
