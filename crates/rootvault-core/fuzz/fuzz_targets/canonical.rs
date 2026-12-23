//! Canonical JSON (format.md §1): whatever the strict reader accepts must re-encode to the same bytes,
//! so hashes and signatures over the stored bytes stay unambiguous.
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootvault_core::encoding;

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = encoding::from_canonical::<serde_json::Value>(data) {
        let again = encoding::to_canonical(&v).expect("accepted value must encode");
        assert_eq!(again, data, "accepted bytes are not the canonical encoding");
    }
    if let Ok(b) = encoding::from_canonical::<rootvault_core::chain::Block>(data) {
        assert_eq!(encoding::to_canonical(&b).unwrap(), data);
    }
});
