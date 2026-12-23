//! Check commutativity of decrypted vault states (design.md §4).
//! Two JSON states can be supplied with a 0xFF separator. Other inputs generate
//! overlapping states so mutations regularly reach merges and timestamp ties.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootvault_core::encoding;
use rootvault_core::hlc::Hlc;
use rootvault_core::model::{HistEntry, Item, Reg, VaultState, decode_state};

fn generated(bytes: &[u8]) -> VaultState {
    let mut bytes = bytes.iter().copied().chain(std::iter::repeat(0));
    // A small clock space makes equal timestamps and overlapping history common.
    let mut next = || bytes.next().unwrap();
    let clock = |n: u8| Hlc { wall: 1 + u64::from(n & 7), counter: 0, node: [n >> 7; 8] };
    let mut state = VaultState::empty(&next().to_string(), clock(next()));
    let mut item = Item::new("login", "initial", clock(next()));
    item.title = Reg::new(next().to_string(), clock(next()));
    for _ in 0..4 {
        let hlc = clock(next());
        let val = next().to_string();
        let c = next() & 1 != 0;
        item.title.hist.push(HistEntry { c, hlc, val });
        state.seen.push(clock(next()));
    }
    state.prefs.val.catch_all = next().to_string();
    state.record_generated("password", &next().to_string(), clock(next()));
    state.extra.insert("future".into(), serde_json::to_value(&item.title).unwrap());
    state.items.insert("shared".into(), item);
    state
}

fuzz_target!(|data: &[u8]| {
    let (a, b) = if let Some(i) = data.iter().position(|&b| b == 0xFF) {
        let decode = |bytes: &[u8]| encoding::from_padded(bytes).and_then(decode_state);
        let (Ok(a), Ok(b)) = (decode(&data[..i]), decode(&data[i + 1..])) else { return };
        (a, b)
    } else {
        let (a, b) = data.split_at(data.len() / 2);
        (generated(a), generated(b))
    };
    let ab = VaultState::merge(&a, &b);
    let ba = VaultState::merge(&b, &a);
    assert_eq!(ab, ba, "merge is not commutative");
    assert!(encoding::to_canonical(&ab).unwrap() == encoding::to_canonical(&ba).unwrap());
    let _ = ab.max_hlc();
});
