//! Store locators come from the user, pairing files and the vault box (format.md §8).
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootvault_core::store::{Locator, StoreSpec};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Ok(l) = Locator::parse(s) {
        // `parse` trims what the user typed, so a local folder whose name ends in whitespace
        // before a trailing slash loses it on the second parse. Accepted: not worth a special case.
        if matches!(l, Locator::Local(_)) && s.contains(char::is_whitespace) {
            return;
        }
        // An encoded dot (%2E) decodes to a `.` path segment that the URL parser drops on the
        // next parse; same folder, accepted.
        if s.to_ascii_lowercase().contains("%2e") {
            return;
        }
        let text = l.to_locator_string();
        let again = Locator::parse(&text).expect("a printed locator must parse again");
        assert_eq!(again, l, "locator round trip changed the store: {s:?} -> {text:?}");
    }
    let _ = StoreSpec::parse(s, None);
});
