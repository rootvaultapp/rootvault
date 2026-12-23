//! Pairing requests (`pending/`) and sign-in files come from the store or from a file the user got.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootvault_core::crypto::KemSecret;
use rootvault_core::pairing;

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = pairing::Request::parse(data) {
        let _ = rootvault_core::encoding::to_canonical(&r);
    }
    let _ = pairing::open_signin(&KemSecret::from_seed(zeroize::Zeroizing::new([9u8; 32])), data);
});
