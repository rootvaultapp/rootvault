//! SSH public keys are pasted into items; the fingerprint is shown in every app.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let _ = rootvault_core::ssh::fingerprint(s);
});
