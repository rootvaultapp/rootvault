//! Membership-chain blocks come from the vault store (storage attacker, design.md §2).
#![no_main]
use libfuzzer_sys::fuzz_target;
use rootvault_core::chain::{self, BlockKeys};
use rootvault_core::crypto::{KemSecret, SigningKey};

fuzz_target!(|data: &[u8]| {
    let Ok(block) = chain::parse_block(data) else { return };
    // A parsed block must survive every later step without panicking.
    let sk = SigningKey::from_seed(&[7u8; 32]);
    let signer = sk.public();
    let _ = chain::verify_block(&block, &signer);
    let _ = chain::open_wrap(&block, &KemSecret::from_seed(zeroize::Zeroizing::new([9u8; 32])));
    let _ = chain::open_meta(&block, &BlockKeys::derive(&[3u8; 32]));
    let _ = chain::signed_message(&block);
});
