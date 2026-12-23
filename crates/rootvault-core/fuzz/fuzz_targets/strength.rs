//! The strength meter runs on every keystroke; it must not panic or blow up on odd input.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if s.len() > 512 {
        return;
    }
    let _ = rootvault_core::strength::estimate(s, None, &["alice", "example.com"]);
});
