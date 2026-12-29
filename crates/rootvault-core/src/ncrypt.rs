//! The part of Windows' key storage (`ncrypt.dll`) that the TPM binding ([`crate::tpm`]) and
//! unlocking with Windows Hello ([`crate::hello`]) use. A failed call returns the code of
//! Windows, because only the caller knows what it means for the user.

use std::ptr::{null, null_mut};
use std::sync::Arc;

use windows_sys::Win32::Security::Cryptography::{
    NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE, NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey, NCryptEncrypt,
    NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject, NCryptGetProperty, NCryptImportKey, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty,
};
use windows_sys::core::{HRESULT, PCWSTR, w};
use zeroize::Zeroizing;

/// The code of a call that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Code(pub HRESULT);

impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "0x{:08X}", self.0)
    }
}

type Outcome<T> = std::result::Result<T, Code>;

fn check(code: HRESULT) -> Outcome<()> {
    if code == 0 { Ok(()) } else { Err(Code(code)) }
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// How a message is padded for RSA: the flag, and what it points to.
#[derive(Clone, Copy)]
pub(crate) struct Padding {
    pub flag: NCRYPT_FLAGS,
    pub info: *const core::ffi::c_void,
}

pub(crate) struct Provider(NCRYPT_PROV_HANDLE);

impl Drop for Provider {
    fn drop(&mut self) {
        // SAFETY: the handle is this object's own and is not used again.
        unsafe { NCryptFreeObject(self.0) };
    }
}

pub(crate) struct Key {
    handle: NCRYPT_KEY_HANDLE,
    /// Freed after the key.
    _provider: Arc<Provider>,
}

impl Drop for Key {
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: the handle is this object's own and is not used again.
            unsafe { NCryptFreeObject(self.handle) };
        }
    }
}

fn set(object: NCRYPT_HANDLE, name: PCWSTR, value: &[u8]) -> Outcome<()> {
    // SAFETY: `name` is a constant that ends with zero, and the length is that of `value`.
    check(unsafe { NCryptSetProperty(object, name, value.as_ptr(), value.len() as u32, 0) })
}

/// Call `f` for the length of what it writes and then for the content.
fn sized(f: impl Fn(*mut u8, u32, *mut u32) -> HRESULT) -> Outcome<Zeroizing<Vec<u8>>> {
    let mut len = 0;
    check(f(null_mut(), 0, &mut len))?;
    filled(len, f)
}

fn filled(len: u32, f: impl Fn(*mut u8, u32, *mut u32) -> HRESULT) -> Outcome<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![0u8; len as usize]);
    let mut len = len;
    check(f(out.as_mut_ptr(), len, &mut len))?;
    out.truncate(len as usize);
    Ok(out)
}

impl Provider {
    pub fn open(name: PCWSTR) -> Outcome<Arc<Self>> {
        let mut handle = 0;
        // SAFETY: `name` is a constant that ends with zero.
        check(unsafe { NCryptOpenStorageProvider(&mut handle, name, 0) })?;
        Ok(Arc::new(Provider(handle)))
    }

    pub fn set(&self, name: PCWSTR, value: &[u8]) -> Outcome<()> {
        set(self.0, name, value)
    }
}

impl Key {
    /// A new RSA key, which exists only after [`Key::finalize`]. Without a name Windows keeps
    /// no file for it.
    pub fn create(provider: &Arc<Provider>, name: Option<&str>) -> Outcome<Self> {
        let name = name.map(wide);
        let mut handle = 0;
        // SAFETY: the texts end with zero and live until the call returns.
        check(unsafe { NCryptCreatePersistedKey(provider.0, &mut handle, w!("RSA"), name.as_ref().map_or(null(), |n| n.as_ptr()), 0, 0) })?;
        Ok(Key { handle, _provider: provider.clone() })
    }

    pub fn open(provider: &Arc<Provider>, name: &str, flags: NCRYPT_FLAGS) -> Outcome<Self> {
        let name = wide(name);
        let mut handle = 0;
        // SAFETY: the name ends with zero and lives until the call returns.
        check(unsafe { NCryptOpenKey(provider.0, &mut handle, name.as_ptr(), 0, flags) })?;
        Ok(Key { handle, _provider: provider.clone() })
    }

    pub fn import(provider: &Arc<Provider>, kind: PCWSTR, blob: &[u8], flags: NCRYPT_FLAGS) -> Outcome<Self> {
        let mut handle = 0;
        // SAFETY: `kind` is a constant that ends with zero, and the length is that of `blob`.
        check(unsafe { NCryptImportKey(provider.0, 0, kind, null(), &mut handle, blob.as_ptr(), blob.len() as u32, flags) })?;
        Ok(Key { handle, _provider: provider.clone() })
    }

    pub fn export(&self, kind: PCWSTR) -> Outcome<Vec<u8>> {
        // SAFETY: `kind` is a constant that ends with zero; `sized` passes a buffer of the given length.
        sized(|out, len, used| unsafe { NCryptExportKey(self.handle, 0, kind, null(), out, len, used, 0) }).map(|b| b.to_vec())
    }

    pub fn set(&self, name: PCWSTR, value: &[u8]) -> Outcome<()> {
        set(self.handle, name, value)
    }

    pub fn number(&self, name: PCWSTR) -> Outcome<u32> {
        let mut value = [0u8; 4];
        let mut len = 0;
        // SAFETY: `name` is a constant that ends with zero, and the length is that of `value`.
        check(unsafe { NCryptGetProperty(self.handle, name, value.as_mut_ptr(), 4, &mut len, 0) })?;
        Ok(u32::from_le_bytes(value))
    }

    pub fn finalize(&self, flags: NCRYPT_FLAGS) -> Outcome<()> {
        // SAFETY: the handle is valid.
        check(unsafe { NCryptFinalizeKey(self.handle, flags) })
    }

    pub fn encrypt(&self, plain: &[u8], padding: Padding, flags: NCRYPT_FLAGS) -> Outcome<Vec<u8>> {
        // SAFETY: the lengths are those of the buffers, and `padding` is what its flag needs.
        let call = |out, len, used| unsafe { NCryptEncrypt(self.handle, plain.as_ptr(), plain.len() as u32, padding.info, out, len, used, padding.flag | flags) };
        sized(call).map(|b| b.to_vec())
    }

    /// The output of RSA is never longer than its input, so one call is enough: a second one
    /// would ask the user, or the TPM, twice.
    pub fn decrypt(&self, sealed: &[u8], padding: Padding, flags: NCRYPT_FLAGS) -> Outcome<Zeroizing<Vec<u8>>> {
        // SAFETY: the lengths are those of the buffers, and `padding` is what its flag needs.
        let call = |out, len, used| unsafe { NCryptDecrypt(self.handle, sealed.as_ptr(), sealed.len() as u32, padding.info, out, len, used, padding.flag | flags) };
        filled(sealed.len() as u32, call)
    }

    pub fn delete(mut self) -> Outcome<()> {
        // SAFETY: the handle is valid. Windows frees it when this works.
        check(unsafe { NCryptDeleteKey(self.handle, 0) })?;
        self.handle = 0;
        Ok(())
    }
}
