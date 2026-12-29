//! TPM 2.0 binding for the keystore (design.md §7, format.md §8).
//!
//! The TPM seals one random 32-byte secret per keystore. Its authorization value is
//! derived from the unlock secret, so wrong guesses count towards the TPM's
//! dictionary-attack lockout. The keystore key combines that sealed secret with the
//! Argon2id output of the unlock secret: the keystore file is useless without this TPM,
//! and a broken TPM still leaves the Argon2id work to an attacker.

#[cfg(unix)]
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::crypto::Key;
use crate::encoding::b64_bytes;
use crate::error::Result;

/// What a user who binds the keystore has to know.
pub const WAY_BACK: &str = "If the TPM breaks or is cleared, only pairing this device again from another one, or a paper backup, brings the vaults back.";

/// The kernel's TPM resource manager device.
pub const DEVICE: &str = "/dev/tpmrm0";

/// A sealed object as stored in the keystore file (marshalled TPM2B_PRIVATE / TPMT_PUBLIC).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TpmBlob {
    #[serde(with = "b64_bytes")]
    pub private: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub public: Vec<u8>,
}

/// Seals and unseals 32-byte secrets. Implemented by the TPM (on Linux with the feature `tpm`) and by
/// a software stand-in in tests. `Send`, so an [`crate::App`] can live on a worker thread
/// (the desktop app keeps every slow call off its UI thread).
pub trait Sealer: Send {
    fn seal(&mut self, auth: &[u8; 32], secret: &[u8; 32]) -> Result<TpmBlob>;
    /// Fails with [`Error::WrongPassword`] when `auth` does not match.
    fn unseal(&mut self, blob: &TpmBlob, auth: &[u8; 32]) -> Result<Key>;
}

/// Whether this process can use the TPM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access {
    /// This device has no TPM 2.0.
    Absent,
    /// The device is usable.
    Ready,
    /// The device exists, but this build has no TPM support (feature `tpm`).
    NotBuilt,
    /// The device belongs to `group` and this process is not in it. `listed` tells whether
    /// the user database already lists the user in that group (then only a new login is
    /// missing).
    NoPermission { group: String, user: String, listed: bool },
    Error(String),
}

impl Access {
    /// The exact command that adds the user to the TPM group, when that is the fix.
    pub fn group_command(&self) -> Option<Vec<String>> {
        match self {
            Access::NoPermission { group, user, listed: false } if safe_name(group) && safe_name(user) => {
                Some(vec!["sudo".into(), "usermod".into(), "-aG".into(), group.clone(), user.clone()])
            }
            _ => None,
        }
    }
}

fn safe_name(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

/// Check whether the TPM can be used by this process.
pub fn probe() -> Access {
    #[cfg(unix)]
    {
        probe_device(Path::new(DEVICE))
    }
    #[cfg(windows)]
    {
        windows::probe()
    }
}

#[cfg(unix)]
fn probe_device(path: &Path) -> Access {
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Access::Absent,
        Err(e) => return Access::Error(e.to_string()),
    };
    match std::fs::OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) if cfg!(all(feature = "tpm", target_os = "linux")) => Access::Ready,
        Ok(_) => Access::NotBuilt,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            let group = group_name(meta.gid()).unwrap_or_else(|| meta.gid().to_string());
            let user = current_user().unwrap_or_default();
            let listed = !user.is_empty() && group_members(&group).contains(&user);
            Access::NoPermission { group, user, listed }
        }
        Err(e) => Access::Error(e.to_string()),
    }
}

/// `getent group <name>` (covers NSS sources), else `/etc/group`.
#[cfg(unix)]
fn group_entry(key: &str) -> Option<String> {
    if let Ok(out) = Command::new("getent").args(["group", key]).output()
        && out.status.success()
    {
        return String::from_utf8(out.stdout).ok().map(|s| s.trim().to_string());
    }
    let groups = std::fs::read_to_string("/etc/group").ok()?;
    groups.lines().find(|l| {
        let mut f = l.split(':');
        let name = f.next();
        let gid = f.nth(1);
        name == Some(key) || gid == Some(key)
    }).map(str::to_string)
}

#[cfg(unix)]
fn group_name(gid: u32) -> Option<String> {
    group_entry(&gid.to_string()).and_then(|l| l.split(':').next().map(str::to_string))
}

#[cfg(unix)]
fn group_members(group: &str) -> Vec<String> {
    group_entry(group)
        .and_then(|l| l.split(':').nth(3).map(|m| m.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect()))
        .unwrap_or_default()
}

#[cfg(unix)]
fn current_user() -> Option<String> {
    // Not the owner of /proc/self: that is root once the process is not dumpable
    // (`harden::disable_core_dumps`).
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    let passwd = std::fs::read_to_string("/etc/passwd").ok();
    passwd
        .and_then(|p| {
            p.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.len() > 2 && f[2] == uid.to_string()).then(|| f[0].to_string())
            })
        })
        .or_else(|| std::env::var("USER").ok())
}

/// Run a command with the terminal attached (used for the group command, which asks for
/// the sudo password).
pub fn run_command(cmd: &[String]) -> Result<bool> {
    let (prog, args) = cmd.split_first().ok_or_else(|| crate::error::Error::invalid("empty command"))?;
    Ok(Command::new(prog).args(args).status()?.success())
}

/// Opens the platform's sealer. Set once at startup by apps whose hardware sealer is not
/// the TPM (the Android Keystore, design.md §14); [`open_device`] then uses it.
pub type SealerFactory = Box<dyn Fn() -> Result<Box<dyn Sealer>> + Send + Sync>;

static PLATFORM_SEALER: std::sync::OnceLock<SealerFactory> = std::sync::OnceLock::new();

/// Install the platform sealer. Only the first call has an effect; returns whether it did.
pub fn set_platform_sealer(factory: SealerFactory) -> bool {
    PLATFORM_SEALER.set(factory).is_ok()
}

/// Whether a platform sealer was installed with [`set_platform_sealer`].
pub fn has_platform_sealer() -> bool {
    PLATFORM_SEALER.get().is_some()
}

/// Open the hardware sealer: the platform sealer when one is installed, else the TPM.
pub fn open_device() -> Result<Box<dyn Sealer>> {
    if let Some(factory) = PLATFORM_SEALER.get() {
        return factory();
    }
    #[cfg(all(feature = "tpm", target_os = "linux"))]
    {
        Ok(Box::new(device::Device::open()?))
    }
    #[cfg(windows)]
    {
        Ok(Box::new(windows::Platform))
    }
    #[cfg(not(any(windows, all(feature = "tpm", target_os = "linux"))))]
    {
        Err(crate::error::Error::Tpm("this build of Rootvault has no TPM support (cargo feature `tpm`)".into()))
    }
}

#[cfg(windows)]
mod windows;

#[cfg(all(feature = "tpm", target_os = "linux"))]
mod device {
    use std::str::FromStr;

    use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
    use tss_esapi::constants::SessionType;
    use tss_esapi::constants::response_code::Tss2ResponseCodeKind;
    use tss_esapi::handles::{KeyHandle, ObjectHandle};
    use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::interface_types::resource_handles::Hierarchy;
    use tss_esapi::interface_types::session_handles::AuthSession;
    use tss_esapi::structures::{
        Auth, EccPoint, KeyedHashScheme, Private, Public, PublicBuilder, PublicEccParametersBuilder,
        PublicKeyedHashParameters, SensitiveData, SymmetricDefinition, SymmetricDefinitionObject,
    };
    use tss_esapi::tcti_ldr::DeviceConfig;
    use tss_esapi::traits::{Marshall, UnMarshall};
    use tss_esapi::{Context, TctiNameConf};
    use zeroize::Zeroizing;

    use super::{DEVICE, Sealer, TpmBlob};
    use crate::crypto::Key;
    use crate::error::{Error, Result};

    fn tpm_err(e: tss_esapi::Error) -> Error {
        if let tss_esapi::Error::Tss2Error(rc) = e {
            match rc.kind() {
                Some(Tss2ResponseCodeKind::AuthFail | Tss2ResponseCodeKind::BadAuth) => return Error::WrongPassword,
                Some(Tss2ResponseCodeKind::Lockout) => {
                    return Error::Security(
                        "the TPM is in dictionary-attack lockout after too many wrong unlock secrets; wait and try again".into(),
                    );
                }
                _ => {}
            }
        }
        Error::Tpm(e.to_string())
    }

    /// Storage primary key in the owner hierarchy. The template is fixed, so the TPM
    /// recreates the same key from its seed on every use and nothing is stored in NV.
    fn primary_template() -> tss_esapi::Result<Public> {
        let attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_restricted(true)
            .with_decrypt(true)
            .build()?;
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::Ecc)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attrs)
            .with_ecc_parameters(
                PublicEccParametersBuilder::new_restricted_decryption_key(SymmetricDefinitionObject::AES_128_CFB, EccCurve::NistP256)
                    .build()?,
            )
            .with_ecc_unique_identifier(EccPoint::default())
            .build()
    }

    /// Sealed data object: no `noDA`, so failed authorizations hit the lockout counter.
    fn sealed_template() -> tss_esapi::Result<Public> {
        let attrs = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_user_with_auth(true)
            .build()?;
        PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(attrs)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
            .with_keyed_hash_unique_identifier(Default::default())
            .build()
    }

    pub struct Device {
        ctx: Context,
    }

    /// Handles to flush when an operation ends, whatever its outcome.
    struct Scope<'a> {
        ctx: &'a mut Context,
        handles: Vec<ObjectHandle>,
    }

    impl Drop for Scope<'_> {
        fn drop(&mut self) {
            for h in self.handles.drain(..).rev() {
                let _ = self.ctx.flush_context(h);
            }
        }
    }

    impl Scope<'_> {
        /// Primary key plus a session salted to it, with parameter encryption, so the
        /// unlock-derived authorization and the sealed secret never cross the bus in clear.
        fn begin(&mut self) -> tss_esapi::Result<(KeyHandle, AuthSession)> {
            let primary = self
                .ctx
                .execute_with_nullauth_session(|c| c.create_primary(Hierarchy::Owner, primary_template()?, None, None, None, None))?
                .key_handle;
            self.handles.push(primary.into());
            let session = self
                .ctx
                .start_auth_session(
                    Some(primary),
                    None,
                    None,
                    SessionType::Hmac,
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )?
                .ok_or(tss_esapi::Error::WrapperError(tss_esapi::WrapperErrorKind::WrongValueFromTpm))?;
            let handle: tss_esapi::handles::SessionHandle = session.into();
            self.handles.push(handle.into());
            Ok((primary, session))
        }

        fn set_attributes(&mut self, session: AuthSession, decrypt: bool) -> tss_esapi::Result<()> {
            let (attrs, mask) =
                SessionAttributesBuilder::new().with_continue_session(true).with_decrypt(decrypt).with_encrypt(true).build();
            self.ctx.tr_sess_set_attributes(session, attrs, mask)
        }
    }

    impl Device {
        pub fn open() -> Result<Self> {
            let conf = DeviceConfig::from_str(DEVICE).map_err(tpm_err)?;
            let ctx = Context::new(TctiNameConf::Device(conf)).map_err(tpm_err)?;
            Ok(Device { ctx })
        }
    }

    impl Sealer for Device {
        fn seal(&mut self, auth: &[u8; 32], secret: &[u8; 32]) -> Result<TpmBlob> {
            let mut scope = Scope { ctx: &mut self.ctx, handles: Vec::new() };
            let (primary, session) = scope.begin().map_err(tpm_err)?;
            scope.set_attributes(session, true).map_err(tpm_err)?;
            let auth = Auth::try_from(auth.to_vec()).map_err(tpm_err)?;
            let data = SensitiveData::try_from(secret.to_vec()).map_err(tpm_err)?;
            let template = sealed_template().map_err(tpm_err)?;
            let created = scope
                .ctx
                .execute_with_session(Some(session), |c| c.create(primary, template, Some(auth), Some(data), None, None))
                .map_err(tpm_err)?;
            Ok(TpmBlob {
                private: created.out_private.value().to_vec(),
                public: created.out_public.marshall().map_err(tpm_err)?,
            })
        }

        fn unseal(&mut self, blob: &TpmBlob, auth: &[u8; 32]) -> Result<Key> {
            let private = Private::try_from(blob.private.clone()).map_err(tpm_err)?;
            let public = Public::unmarshall(&blob.public).map_err(tpm_err)?;
            if !same_shape(&public) {
                return Err(Error::Format("unexpected TPM object in the keystore".into()));
            }
            let mut scope = Scope { ctx: &mut self.ctx, handles: Vec::new() };
            let (primary, session) = scope.begin().map_err(tpm_err)?;
            scope.set_attributes(session, true).map_err(tpm_err)?;
            let object = scope.ctx.execute_with_session(Some(session), |c| c.load(primary, private, public)).map_err(tpm_err)?;
            scope.handles.push(object.into());
            scope.ctx.tr_set_auth(object.into(), Auth::try_from(auth.to_vec()).map_err(tpm_err)?).map_err(tpm_err)?;
            // Unseal has no command parameters, so only the response is encrypted.
            scope.set_attributes(session, false).map_err(tpm_err)?;
            let data = scope.ctx.execute_with_session(Some(session), |c| c.unseal(object.into())).map_err(tpm_err)?;
            let data = Zeroizing::new(data.value().to_vec());
            let key: [u8; 32] = data.as_slice().try_into().map_err(|_| Error::Format("unexpected sealed secret size".into()))?;
            Ok(Zeroizing::new(key))
        }
    }

    /// A sealed object created by [`sealed_template`] carries the TPM-computed unique
    /// field, so compare the attributes that matter instead of the whole structure.
    fn same_shape(p: &Public) -> bool {
        match p {
            Public::KeyedHash { object_attributes, name_hashing_algorithm, .. } => {
                *name_hashing_algorithm == HashingAlgorithm::Sha256
                    && object_attributes.fixed_tpm()
                    && object_attributes.fixed_parent()
                    && object_attributes.user_with_auth()
                    && !object_attributes.no_da()
            }
            _ => false,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Needs a real TPM and access to /dev/tpmrm0 (group `tss`):
        /// `echo 'cargo test -p rootvault-core --features tpm -- --ignored tpm_' | newgrp tss`
        #[test]
        #[ignore]
        fn tpm_seal_unseal_wrong_auth() {
            let mut d = Device::open().unwrap();
            let blob = d.seal(&[1; 32], &[42; 32]).unwrap();
            assert_eq!(*d.unseal(&blob, &[1; 32]).unwrap(), [42; 32]);
            assert!(matches!(d.unseal(&blob, &[2; 32]), Err(Error::WrongPassword)));
            assert_eq!(*Device::open().unwrap().unseal(&blob, &[1; 32]).unwrap(), [42; 32]);
        }
    }
}

/// Software stand-in for tests: seals with a process-local key and checks `auth`.
#[cfg(test)]
pub(crate) struct FakeTpm(pub [u8; 32]);

#[cfg(test)]
impl Sealer for FakeTpm {
    fn seal(&mut self, auth: &[u8; 32], secret: &[u8; 32]) -> Result<TpmBlob> {
        let k = crate::crypto::hkdf(&self.0, &[auth]);
        Ok(TpmBlob { private: crate::crypto::seal(&k, b"fake-tpm", secret), public: b"fake".to_vec() })
    }
    fn unseal(&mut self, blob: &TpmBlob, auth: &[u8; 32]) -> Result<Key> {
        let k = crate::crypto::hkdf(&self.0, &[auth]);
        let plain = crate::crypto::open(&k, b"fake-tpm", &blob.private).map_err(|_| crate::error::Error::WrongPassword)?;
        Ok(zeroize::Zeroizing::new(plain.as_slice().try_into().map_err(|_| crate::error::Error::invalid("size"))?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_command_only_for_safe_names() {
        let a = Access::NoPermission { group: "tss".into(), user: "alice".into(), listed: false };
        assert_eq!(a.group_command().unwrap().join(" "), "sudo usermod -aG tss alice");
        let listed = Access::NoPermission { group: "tss".into(), user: "alice".into(), listed: true };
        assert!(listed.group_command().is_none());
        let evil = Access::NoPermission { group: "tss".into(), user: "-o; rm".into(), listed: false };
        assert!(evil.group_command().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn absent_device() {
        assert_eq!(probe_device(Path::new("/nonexistent/tpmrm0")), Access::Absent);
    }
}
