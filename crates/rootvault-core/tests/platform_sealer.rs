//! The platform sealer hook and the quick-unlock key (design.md §14). Own test binary,
//! because the platform sealer is process-wide.

use rootvault_core::crypto::{self, KdfProfile, Key};
use rootvault_core::tpm::{self, Sealer, TpmBlob};
use rootvault_core::{App, Error, Home, Result};

/// Stand-in for the Android Keystore sealer: AEAD under a process key, bound to `auth`.
struct SoftSealer;

const PROCESS_KEY: [u8; 32] = [9; 32];

impl Sealer for SoftSealer {
    fn seal(&mut self, auth: &[u8; 32], secret: &[u8; 32]) -> Result<TpmBlob> {
        let k = crypto::hkdf(&PROCESS_KEY, &[auth]);
        Ok(TpmBlob { private: crypto::seal(&k, b"soft", secret), public: b"rootvault-sealer-v1".to_vec() })
    }
    fn unseal(&mut self, blob: &TpmBlob, auth: &[u8; 32]) -> Result<Key> {
        let k = crypto::hkdf(&PROCESS_KEY, &[auth]);
        let plain = crypto::open(&k, b"soft", &blob.private).map_err(|_| Error::WrongPassword)?;
        Ok(zeroize::Zeroizing::new(plain.as_slice().try_into().unwrap()))
    }
}

#[test]
fn platform_sealer_binds_and_pin_key_unlocks() {
    assert!(tpm::set_platform_sealer(Box::new(|| Ok(Box::new(SoftSealer) as Box<dyn Sealer>))));
    assert!(tpm::has_platform_sealer());
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path().join("home"));
    let profile = KdfProfile::insecure_test();

    let app = App::setup_with(&home, b"secret", profile, true).unwrap();
    assert!(app.is_tpm_bound(), "setup with tpm=true uses the platform sealer");
    let k_pin = app.pin_key().expect("pin key while unlocked");
    drop(app);

    let app = App::open_with_pin_key(&home, &k_pin, profile).unwrap();
    assert_eq!(*app.pin_key().unwrap(), *k_pin);
    drop(app);
    App::open(&home, b"secret", profile).unwrap();

    let wrong: Key = zeroize::Zeroizing::new([1; 32]);
    assert!(matches!(App::open_with_pin_key(&home, &wrong, profile), Err(Error::WrongPassword)));

    let mut app = App::open(&home, b"secret", profile).unwrap();
    app.change_unlock_secret(b"other").unwrap();
    let new_pin = app.pin_key().unwrap();
    assert_ne!(*new_pin, *k_pin);
    drop(app);
    assert!(matches!(App::open_with_pin_key(&home, &k_pin, profile), Err(Error::WrongPassword)), "old quick-unlock key stops working");
    App::open_with_pin_key(&home, &new_pin, profile).unwrap();
}
