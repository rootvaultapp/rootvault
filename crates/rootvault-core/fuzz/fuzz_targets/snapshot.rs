//! Snapshot files come from the vault store (storage attacker).
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootvault_core::{chain::BlockKeys, snapshot};

fuzz_target!(|data: &[u8]| {
    let Ok(f) = snapshot::parse_snapshot(data) else { return };
    let _ = snapshot::open_snapshot(&f, &BlockKeys::derive(&[3u8; 32]));
});
