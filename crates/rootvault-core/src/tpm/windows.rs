//! The TPM of a Windows computer through the "Microsoft Platform Crypto Provider"
//! (design.md §7, format.md §8).
//!
//! It cannot seal data like the TPM library of Linux does, so an RSA key of the TPM encrypts the
//! secret. The key has the authorization value as its password, and the TPM counts a wrong one.
//! It is made without a name and exported in the form that only this TPM can load again, so
//! everything is in the keystore file and Windows keeps nothing that could stay behind.

use std::sync::Arc;

use windows_sys::Win32::Foundation::{
    NTE_DEVICE_NOT_FOUND, NTE_DEVICE_NOT_READY, NTE_PERM, TPM_20_E_LOCKOUT, TPM_E_DEFEND_LOCK_RUNNING,
};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_OAEP_PADDING_INFO, BCRYPT_OPAQUE_KEY_BLOB, BCRYPT_SHA256_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ALLOW_DECRYPT_FLAG,
    NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_OAEP_FLAG, NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY, NCRYPT_PCP_USAGEAUTH_PROPERTY,
    NCRYPT_SILENT_FLAG,
};
use windows_sys::Win32::System::TpmBaseServices::{TPM_DEVICE_INFO, Tbsi_GetDeviceInfo};
use zeroize::Zeroizing;

use super::{Access, Sealer, TpmBlob};
use crate::error::{Error, Result};
use crate::ncrypt::{Code, Key, Padding, Provider};

const BITS: u32 = 2048;
/// How an exported key of this provider starts. The object of a Linux TPM does not.
const MAGIC: &[u8] = b"PCPM";
const TBS_E_TPM_NOT_FOUND: u32 = 0x8028_400F;
const TPM_2_0: u32 = 2;

pub(super) fn probe() -> Access {
    let mut info = TPM_DEVICE_INFO::default();
    // SAFETY: `info` has the given size and is writable.
    match unsafe { Tbsi_GetDeviceInfo(size_of::<TPM_DEVICE_INFO>() as u32, (&raw mut info).cast()) } {
        0 if info.tpmVersion != TPM_2_0 => Access::Absent,
        0 => match Provider::open(MS_PLATFORM_CRYPTO_PROVIDER) {
            Ok(_) => Access::Ready,
            Err(e) => Access::Error(problem(e)),
        },
        TBS_E_TPM_NOT_FOUND => Access::Absent,
        e => Access::Error(problem(Code(e as i32))),
    }
}

/// What went wrong when it was not the unlock secret.
fn problem(code: Code) -> String {
    match code.0 {
        NTE_DEVICE_NOT_FOUND | NTE_DEVICE_NOT_READY => format!("Windows cannot use the TPM right now ({code}); restart the computer and try again"),
        _ => format!("Windows reports {code}"),
    }
}

fn failed(code: Code) -> Error {
    match code.0 {
        TPM_20_E_LOCKOUT | TPM_E_DEFEND_LOCK_RUNNING => Error::Tpm(
            "it is locked after too many wrong tries; wait and try again. Every program of this computer that uses the TPM counts, not only Rootvault".into(),
        ),
        _ => Error::Tpm(problem(code)),
    }
}

/// The key does not load: this says nothing about the unlock secret.
fn not_loaded(code: Code) -> Error {
    match failed(code) {
        Error::Tpm(m) if !m.starts_with("it is locked") && !matches!(code.0, NTE_DEVICE_NOT_FOUND | NTE_DEVICE_NOT_READY) => Error::Tpm(format!(
            "this computer's TPM cannot open the keystore ({code}). The keystore comes from another computer, or the TPM was cleared. {}",
            super::WAY_BACK
        )),
        e => e,
    }
}

fn unexpected() -> Error {
    Error::Format("unexpected TPM object in the keystore; it was made on another computer or system".into())
}

/// OAEP with SHA-256 and no label.
fn oaep() -> BCRYPT_OAEP_PADDING_INFO {
    BCRYPT_OAEP_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM, pbLabel: std::ptr::null_mut(), cbLabel: 0 }
}

fn padding(info: &BCRYPT_OAEP_PADDING_INFO) -> Padding {
    Padding { flag: NCRYPT_PAD_OAEP_FLAG, info: (&raw const *info).cast() }
}

/// Opens the TPM for every operation, so that nothing of it stays open meanwhile.
pub(super) struct Platform;

impl Platform {
    fn provider() -> Result<Arc<Provider>> {
        Provider::open(MS_PLATFORM_CRYPTO_PROVIDER).map_err(failed)
    }
}

impl Sealer for Platform {
    fn seal(&mut self, auth: &[u8; 32], secret: &[u8; 32]) -> Result<TpmBlob> {
        let key = Key::create(&Self::provider()?, None).map_err(failed)?;
        key.set(NCRYPT_LENGTH_PROPERTY, &BITS.to_le_bytes()).map_err(failed)?;
        key.set(NCRYPT_KEY_USAGE_PROPERTY, &NCRYPT_ALLOW_DECRYPT_FLAG.to_le_bytes()).map_err(failed)?;
        key.set(NCRYPT_PCP_USAGEAUTH_PROPERTY, auth).map_err(failed)?;
        key.finalize(NCRYPT_SILENT_FLAG).map_err(failed)?;
        let info = oaep();
        let private = key.encrypt(secret, padding(&info), NCRYPT_SILENT_FLAG).map_err(failed)?;
        let public = key.export(BCRYPT_OPAQUE_KEY_BLOB).map_err(failed)?;
        if !public.starts_with(MAGIC) {
            return Err(Error::Tpm("Windows gave its key in an unknown form".into()));
        }
        Ok(TpmBlob { private, public })
    }

    fn unseal(&mut self, blob: &TpmBlob, auth: &[u8; 32]) -> Result<crate::crypto::Key> {
        if !blob.public.starts_with(MAGIC) || blob.private.len() != BITS as usize / 8 {
            return Err(unexpected());
        }
        let key = Key::import(&Self::provider()?, BCRYPT_OPAQUE_KEY_BLOB, &blob.public, NCRYPT_SILENT_FLAG).map_err(not_loaded)?;
        // A key that does not count wrong tries was not made by `seal`.
        if key.number(NCRYPT_LENGTH_PROPERTY).map_err(not_loaded)? != BITS || key.number(NCRYPT_PCP_NO_DA_PROTECTION_PROPERTY).map_err(not_loaded)? != 0 {
            return Err(unexpected());
        }
        key.set(NCRYPT_PCP_USAGEAUTH_PROPERTY, auth).map_err(failed)?;
        let info = oaep();
        let secret = key.decrypt(&blob.private, padding(&info), NCRYPT_SILENT_FLAG).map_err(|code| match code.0 {
            NTE_PERM => Error::WrongPassword,
            _ => not_loaded(code),
        })?;
        let secret: [u8; 32] = secret.as_slice().try_into().map_err(|_| Error::Format("unexpected sealed secret size".into()))?;
        Ok(Zeroizing::new(secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_never_a_wrong_password() {
        for code in [TPM_20_E_LOCKOUT, TPM_E_DEFEND_LOCK_RUNNING] {
            assert!(failed(Code(code)).to_string().contains("too many wrong tries"));
            assert!(not_loaded(Code(code)).to_string().contains("too many wrong tries"));
        }
        assert!(not_loaded(Code(NTE_DEVICE_NOT_READY)).to_string().contains("restart"));
        let other = not_loaded(Code(0x8009_0027_u32 as i32)).to_string();
        assert!(other.contains("0x80090027") && other.contains(super::super::WAY_BACK), "{other}");
    }

    #[test]
    fn foreign_objects_do_not_reach_the_tpm() {
        let blob = |public: &[u8], len| TpmBlob { private: vec![1; len], public: public.to_vec() };
        for b in [blob(b"\0\x08\0\x0b\0\0\x04\x12", 256), blob(b"PCPM....", 32), blob(b"", 256)] {
            assert!(matches!(Platform.unseal(&b, &[1; 32]), Err(Error::Format(_))));
        }
    }

    /// The TPM's counter of wrong tries, which Windows' own PIN and BitLocker share.
    fn wrong_tries() -> u32 {
        use windows_sys::Win32::System::TpmBaseServices::{
            TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, TBS_CONTEXT_PARAMS2, TBS_CONTEXT_PARAMS2_0, TBS_CONTEXT_VERSION_TWO, Tbsi_Context_Create,
            Tbsip_Context_Close, Tbsip_Submit_Command,
        };
        const INCLUDE_TPM20: u32 = 4;
        // TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, TPM_PT_LOCKOUT_COUNTER, 1)
        const COMMAND: [u8; 22] = [0x80, 1, 0, 0, 0, 22, 0, 0, 1, 0x7a, 0, 0, 0, 6, 0, 0, 2, 0x0e, 0, 0, 0, 1];
        let params = TBS_CONTEXT_PARAMS2 { version: TBS_CONTEXT_VERSION_TWO, Anonymous: TBS_CONTEXT_PARAMS2_0 { asUINT32: INCLUDE_TPM20 } };
        let mut context = std::ptr::null_mut();
        let mut out = [0u8; 256];
        let mut len = out.len() as u32;
        // SAFETY: every buffer has the given length, and the context is closed after its use.
        unsafe {
            assert_eq!(Tbsi_Context_Create((&raw const params).cast(), &mut context), 0);
            let sent = Tbsip_Submit_Command(context, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL, COMMAND.as_ptr(), COMMAND.len() as u32, out.as_mut_ptr(), &mut len);
            Tbsip_Context_Close(context);
            assert_eq!(sent, 0);
        }
        assert_eq!((&out[6..10], &out[19..23]), (&[0, 0, 0, 0][..], &[0, 0, 2, 0x0e][..]), "{:02x?}", &out[..len as usize]);
        u32::from_be_bytes(out[23..27].try_into().unwrap())
    }

    /// Uses the real TPM and makes one wrong try, so it needs `ROOTVAULT_TEST_TPM=1` too:
    /// Windows' PIN and BitLocker share the counter.
    #[test]
    #[ignore]
    fn tpm_seal_unseal_wrong_auth() {
        if std::env::var_os("ROOTVAULT_TEST_TPM").is_none() {
            eprintln!("skipped: ROOTVAULT_TEST_TPM is not set");
            return;
        }
        let before = wrong_tries();
        assert!(before < 10, "{before} wrong tries already; not adding one");
        assert_eq!(probe(), Access::Ready);
        let blob = Platform.seal(&[1; 32], &[42; 32]).unwrap();
        assert_eq!(*Platform.unseal(&blob, &[1; 32]).unwrap(), [42; 32]);
        // Damaged, or of another TPM: no wrong password, and the TPM does not count it.
        let mut damaged = 0;
        for at in [8, 100, 300, 400, 500] {
            let mut b = blob.clone();
            b.public[at] ^= 1;
            match Platform.unseal(&b, &[1; 32]) {
                Ok(secret) => assert_eq!(*secret, [42; 32], "byte {at}"),
                Err(Error::WrongPassword) => panic!("byte {at}: a wrong password"),
                Err(e) => {
                    eprintln!("byte {at}: {e}");
                    damaged += 1;
                }
            }
        }
        assert!(damaged > 0);
        let mut b = blob.clone();
        b.private[100] ^= 1;
        assert!(!matches!(Platform.unseal(&b, &[1; 32]), Ok(_) | Err(Error::WrongPassword)));
        assert_eq!(wrong_tries(), before, "only a wrong password counts");
        assert!(matches!(Platform.unseal(&blob, &[2; 32]), Err(Error::WrongPassword)));
        assert_eq!(*Platform.unseal(&blob, &[1; 32]).unwrap(), [42; 32]);
        eprintln!("wrong tries: {before} before, {} after", wrong_tries());
    }
}
