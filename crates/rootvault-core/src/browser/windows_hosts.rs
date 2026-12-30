//! Native messaging host manifests on Windows: the browsers look up the manifest's path in
//! the registry of the current user, so the manifests can live in one folder of Rootvault.

use std::io;
use std::path::{Path, PathBuf};
use std::ptr::null;

use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegDeleteKeyW, RegSetKeyValueW};

use super::{BrowserFamily, HOST_NAME, Installed, manifest};
use crate::error::{Error, Result};

/// The browsers and the registry key (below `HKEY_CURRENT_USER`) they read. All are always
/// written: a key for a browser that is not installed does no harm, and one installed later
/// then finds the host. Forks mostly read the key of the browser they are built from.
const KEYS: &[(&str, BrowserFamily, &str)] = &[
    ("Firefox-based browsers", BrowserFamily::Firefox, r"Software\Mozilla\NativeMessagingHosts"),
    ("Chrome, Brave, Vivaldi", BrowserFamily::Chromium, r"Software\Google\Chrome\NativeMessagingHosts"),
    ("Chromium", BrowserFamily::Chromium, r"Software\Chromium\NativeMessagingHosts"),
    ("Microsoft Edge", BrowserFamily::Chromium, r"Software\Microsoft\Edge\NativeMessagingHosts"),
];

/// How Rootvault writes the root of a custom key.
const ROOT: &str = r"HKCU\";

/// A key the user typed for a browser Rootvault does not know, as `HKCU\…`.
pub(super) fn parse(typed: &str) -> Result<PathBuf> {
    let typed = typed.trim().trim_end_matches('\\');
    [ROOT, r"HKEY_CURRENT_USER\", r"Computer\HKEY_CURRENT_USER\"]
        .iter()
        .find_map(|root| typed.get(..root.len()).filter(|t| t.eq_ignore_ascii_case(root)).map(|_| &typed[root.len()..]))
        .filter(|key| !key.is_empty())
        .map(|key| PathBuf::from(format!("{ROOT}{key}")))
        .ok_or_else(|| Error::invalid(r"give the registry key the browser reads, for example HKCU\Software\MyBrowser\NativeMessagingHosts"))
}

/// Where Rootvault's keys and manifests go; tests use their own places.
pub(super) struct Places {
    /// Put in front of every key: empty, or a key of the test ending in `\`.
    pub keys: String,
    pub manifests: PathBuf,
}

impl Places {
    pub fn new() -> Result<Places> {
        let base = dirs::data_local_dir().ok_or_else(|| Error::invalid("no data directory found"))?;
        Ok(Places { keys: String::new(), manifests: base.join("rootvault").join("native-messaging") })
    }

    /// The key of this host for the browser that reads `key`.
    fn host_key(&self, key: &str) -> Vec<u16> {
        format!("{}{key}\\{HOST_NAME}", self.keys).encode_utf16().chain([0]).collect()
    }

    fn write_manifest(&self, family: BrowserFamily, host: &Path) -> io::Result<PathBuf> {
        std::fs::create_dir_all(&self.manifests)?;
        let path = self.manifests.join(match family {
            BrowserFamily::Firefox => "firefox.json",
            BrowserFamily::Chromium => "chromium.json",
        });
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&manifest(family, host)).expect("a manifest serializes"))?;
        std::fs::rename(&tmp, &path)?;
        Ok(path)
    }

    pub fn install(&self, host: &Path, custom: &[PathBuf]) -> Installed {
        let mut out = Installed::default();
        let custom = custom.iter().filter_map(|k| k.to_str()).map(|k| (k, BrowserFamily::Chromium, k.strip_prefix(ROOT).unwrap_or(k)));
        for (browser, family, key) in KEYS.iter().copied().chain(custom) {
            match self.write_manifest(family, host).and_then(|path| self.register(key, &path).map(|()| path)) {
                Ok(path) => out.done.push((browser.to_string(), path)),
                Err(e) => out.failed.push((browser.to_string(), e.to_string())),
            }
        }
        out
    }

    /// Remove the keys and manifests; returns the keys that existed.
    pub fn uninstall(&self, custom: &[PathBuf]) -> Vec<PathBuf> {
        let custom = custom.iter().filter_map(|k| k.to_str()).map(|k| k.strip_prefix(ROOT).unwrap_or(k));
        let removed = KEYS.iter().map(|(_, _, key)| *key).chain(custom).filter(|key| self.unregister(key).is_ok()).map(|key| PathBuf::from(format!("{ROOT}{key}\\{HOST_NAME}"))).collect();
        for name in ["firefox.json", "chromium.json"] {
            let _ = std::fs::remove_file(self.manifests.join(name));
        }
        removed
    }

    /// The host the manifests name.
    pub fn registered(&self) -> Option<PathBuf> {
        ["chromium.json", "firefox.json"].iter().find_map(|name| {
            let manifest: serde_json::Value = serde_json::from_slice(&std::fs::read(self.manifests.join(name)).ok()?).ok()?;
            Some(PathBuf::from(manifest["path"].as_str()?))
        })
    }

    /// Point the browser that reads `key` to the manifest at `path`.
    fn register(&self, key: &str, path: &Path) -> io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        let key = self.host_key(key);
        let value: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let bytes = u32::try_from(value.len() * 2).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: `key` ends with a zero, a null name means the default value, and `value`
        // is valid for `bytes` bytes. The call creates missing keys.
        check(unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, key.as_ptr(), null(), REG_SZ, value.as_ptr().cast(), bytes) })
    }

    pub fn unregister(&self, key: &str) -> io::Result<()> {
        let key = self.host_key(key);
        // SAFETY: `key` ends with a zero. Only this key is deleted, never one with subkeys.
        check(unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, key.as_ptr()) })
    }
}

/// Remove the key written for one custom browser. No error when it does not exist.
pub(super) fn remove_custom(key: &Path) -> io::Result<()> {
    let Some(key) = key.to_str() else { return Ok(()) };
    let places = Places { keys: String::new(), manifests: PathBuf::new() };
    match places.unregister(key.strip_prefix(ROOT).unwrap_or(key)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::System::Registry::{RRF_RT_REG_SZ, RegDeleteTreeW, RegGetValueW};

    use super::*;
    use crate::browser::{CHROMIUM_ID, FIREFOX_ID};

    fn read(places: &Places, key: &str) -> Option<String> {
        let key = places.host_key(key);
        let mut value = vec![0u16; 1024];
        let mut bytes = (value.len() * 2) as u32;
        // SAFETY: `key` ends with a zero and `value` is writable for `bytes` bytes.
        let r = unsafe { RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), null(), RRF_RT_REG_SZ, std::ptr::null_mut(), value.as_mut_ptr().cast(), &mut bytes) };
        (r == 0).then(|| String::from_utf16(&value[..bytes as usize / 2 - 1]).unwrap())
    }

    /// Deletes the test's key even when the test fails.
    struct TestKey(String);

    impl Drop for TestKey {
        fn drop(&mut self) {
            let key: Vec<u16> = self.0.encode_utf16().chain([0]).collect();
            // SAFETY: `key` ends with a zero and names the test's own key.
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, key.as_ptr()) };
        }
    }

    #[test]
    fn install_and_uninstall() {
        let dir = tempfile::tempdir().unwrap();
        let test = TestKey(format!(r"Software\RootvaultTest-{}", std::process::id()));
        let places = Places { keys: format!("{}\\", test.0), manifests: dir.path().join("native-messaging") };
        let custom = [parse(r"HKEY_CURRENT_USER\Software\Fork\NativeMessagingHosts\").unwrap()];
        let host = Path::new(r"C:\Program Files\Rootvault\rootvault-native-host.exe");

        let done = places.install(host, &custom);
        assert!(done.failed.is_empty(), "{:?}", done.failed);
        assert_eq!(done.done.len(), 5);
        assert_eq!(done.done[4].0, r"HKCU\Software\Fork\NativeMessagingHosts");
        let manifest = |key: &str| -> serde_json::Value { serde_json::from_slice(&std::fs::read(read(&places, key).unwrap()).unwrap()).unwrap() };
        let firefox = manifest(r"Software\Mozilla\NativeMessagingHosts");
        assert_eq!(firefox["allowed_extensions"][0], FIREFOX_ID);
        assert_eq!(firefox["path"], host.to_str().unwrap());
        for key in [r"Software\Google\Chrome\NativeMessagingHosts", r"Software\Microsoft\Edge\NativeMessagingHosts", r"Software\Fork\NativeMessagingHosts"] {
            assert_eq!(manifest(key)["allowed_origins"][0], format!("chrome-extension://{CHROMIUM_ID}/"));
        }

        assert_eq!(places.registered().as_deref(), Some(host));
        assert_eq!(places.uninstall(&custom).len(), 5);
        assert_eq!(places.registered(), None);
        assert!(read(&places, r"Software\Mozilla\NativeMessagingHosts").is_none());
        assert!(places.uninstall(&custom).is_empty(), "nothing left");
    }

    #[test]
    fn custom_keys() {
        for typed in [r"HKCU\Software\Fork\NativeMessagingHosts", r" hkcu\Software\Fork\NativeMessagingHosts\ ", r"Computer\HKEY_CURRENT_USER\Software\Fork\NativeMessagingHosts"] {
            assert_eq!(parse(typed).unwrap(), Path::new(r"HKCU\Software\Fork\NativeMessagingHosts"));
        }
        for typed in ["", r"HKCU\", r"HKLM\Software\Fork", r"C:\Fork", "é"] {
            assert!(parse(typed).is_err(), "{typed}");
        }
    }
}
