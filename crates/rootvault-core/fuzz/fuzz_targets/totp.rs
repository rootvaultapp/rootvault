//! TOTP secrets / otpauth:// URIs are pasted by the user or imported.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootvault_core::totp::Totp;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(t) = Totp::parse(s) {
        for now in [0, 59, 1_700_000_000, u64::MAX / 2, u64::MAX] {
            let _ = t.code_at(now);
        }
    }
});
