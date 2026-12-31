//! Updates of the Windows app (design.md §9): a signed manifest names the newest installer.
//!
//! Nothing here trusts the server. It can hold back a new version, but not pass off another
//! file as one: the manifest carries a composite signature ([`crypto::verify`]) by a key that
//! is built into the app, checked over the exact bytes before anything in them is read, and it
//! names the installer's size and SHA-256.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Home;
use crate::crypto::{self, SigPublicKey, Signature, SigningKey};
use crate::encoding;
use crate::error::{Error, Result};

/// In front of the manifest when it is signed: a signature made for anything else does not
/// count here, nor the other way round.
const DOMAIN: &[u8] = b"rootvault-windows-update-v1\0";
/// The version of the manifest's format this build reads.
pub const FORMAT: u32 = 1;
/// The releases for everybody. Test builds may get a channel of their own.
pub const CHANNEL: &str = "stable";
const SERVER: &str = "https://rootvault.sprei.cloud/windows/";
/// The keys updates are signed with: none yet, one, or two while one takes over from the
/// other. As long as there is none, nothing is an update.
const KEYS: &str = include_str!("../keys/windows-update.json");

// What a server may send. A real manifest has a few kilobytes and an installer some 30 MB.
const MAX_ENVELOPE: u64 = 256 << 10;
const MAX_INSTALLER: u64 = 1 << 30;
const MAX_SIGNATURES: usize = 4;
const MAX_CHANGES: usize = 50;
const MAX_CHANGE: usize = 500;

/// What the signed text says about the newest version. Fields this build does not know are no
/// reason to refuse it: the format gets a new number only when old apps must not read it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub format: u32,
    pub channel: String,
    /// `0.1.<build>`
    pub version: String,
    /// Rises with every version (`tools/release/build-number.sh`).
    pub build: u64,
    /// The installer, in the same folder on the server.
    pub file: String,
    pub size: u64,
    /// Lowercase hex.
    pub sha256: String,
    /// The build number of the oldest Windows it runs on.
    pub min_windows: u32,
    /// When it was made, in seconds since 1970.
    pub published: u64,
    /// For the user, a line each.
    pub changes: Vec<String>,
}

/// `latest.json`. The manifest is a text in it, so that its bytes stay exactly as they were
/// signed. During a change of keys it is signed with both.
#[derive(Serialize, Deserialize)]
struct Envelope {
    manifest: String,
    signatures: Vec<Signature>,
}

/// The name an installer must have. Nothing else is accepted, so it cannot be a path.
pub fn installer_name(version: &str) -> String {
    format!("rootvault-setup-{version}.exe")
}

impl Manifest {
    fn check(&self) -> Result<()> {
        let bad = |what: &str| Err(Error::Format(format!("the update information is not valid: {what}")));
        if self.channel != CHANNEL {
            return bad("another channel");
        }
        if self.version != format!("0.1.{}", self.build) {
            return bad("the version");
        }
        if self.file != installer_name(&self.version) {
            return bad("the name of the file");
        }
        if self.size == 0 || self.size > MAX_INSTALLER {
            return bad("the size");
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return bad("the checksum");
        }
        if self.changes.len() > MAX_CHANGES || self.changes.iter().any(|c| c.chars().count() > MAX_CHANGE || c.chars().any(char::is_control)) {
            return bad("the list of changes");
        }
        Ok(())
    }
}

fn message(manifest: &[u8]) -> Vec<u8> {
    [DOMAIN, manifest].concat()
}

/// Sign the text of a manifest with one key, or with two while they change. Returns `latest.json`.
pub fn seal(manifest: &str, keys: &[SigningKey]) -> Result<Vec<u8>> {
    if keys.is_empty() || keys.len() > MAX_SIGNATURES {
        return Err(Error::invalid("give the key to sign with"));
    }
    let message = message(manifest.as_bytes());
    let signatures = keys.iter().map(|k| k.sign(&message)).collect::<Result<_>>()?;
    let envelope = Envelope { manifest: manifest.to_string(), signatures };
    let bytes = serde_json::to_vec_pretty(&envelope).map_err(|e| Error::Format(e.to_string()))?;
    // Never publish what the apps would refuse.
    open(&bytes, &keys.iter().map(|k| k.public().clone()).collect::<Vec<_>>())?;
    Ok(bytes)
}

/// The manifest in `latest.json`, if one of `keys` signed it. The signature comes first; only
/// then the text is read.
pub fn open(envelope: &[u8], keys: &[SigPublicKey]) -> Result<Manifest> {
    let envelope: Envelope = serde_json::from_slice(envelope).map_err(|_| Error::Format("the server did not send update information".into()))?;
    let message = message(envelope.manifest.as_bytes());
    let signed = envelope.signatures.iter().take(MAX_SIGNATURES).any(|s| keys.iter().any(|k| crypto::verify(k, &message, s).is_ok()));
    if !signed {
        return Err(Error::Security("the update information is not signed by Rootvault".into()));
    }
    // A later format may look different. This part of it stays as it is.
    #[derive(Deserialize)]
    struct Format {
        format: u32,
    }
    let bad = |_| Error::Format("the update information is not valid".into());
    let Format { format } = serde_json::from_str(&envelope.manifest).map_err(bad)?;
    if format != FORMAT {
        return Err(Error::Format("this version of Rootvault cannot read the update information any more. Get the new version from the website".into()));
    }
    let manifest: Manifest = serde_json::from_str(&envelope.manifest).map_err(bad)?;
    manifest.check()?;
    Ok(manifest)
}

/// Read a file of public keys, as `examples/update_sign.rs` writes it.
pub fn parse_keys(json: &str) -> Result<Vec<SigPublicKey>> {
    serde_json::from_str(json).map_err(|e| Error::Format(format!("not a list of public keys: {e}")))
}

/// Where updates come from and who must have signed them.
#[derive(Clone)]
pub struct Source {
    server: String,
    keys: Vec<SigPublicKey>,
    /// Only a test may talk to a server on this computer without TLS.
    plain: bool,
}

impl Source {
    /// The one of this build, or `None` as long as it has no key.
    ///
    /// The feature `update-test` takes key and address from variables while the program is
    /// *compiled*. No variable changes them in a finished program.
    pub fn built_in() -> Option<Source> {
        #[cfg(feature = "update-test")]
        if let (Some(keys), Some(server)) = (option_env!("ROOTVAULT_UPDATE_TEST_KEYS"), option_env!("ROOTVAULT_UPDATE_TEST_SERVER")) {
            return Some(Source { server: server.into(), keys: parse_keys(keys).ok()?, plain: true });
        }
        let keys = parse_keys(KEYS).ok()?;
        (!keys.is_empty()).then(|| Source { server: SERVER.into(), keys, plain: false })
    }

    fn agent(&self) -> ureq::Agent {
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
        ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!self.plain)
            .http_status_as_error(false)
            // Not to another server, and not to another file here either.
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_recv_response(Some(Duration::from_secs(30)))
            // No limit for the whole: a slow connection may take its time, a dead one not.
            .timeout_per_read(Some(Duration::from_secs(30)))
            // Says nothing about this computer, not even which version is on it.
            .user_agent("rootvault")
            .accept_encoding("identity")
            .build()
            .into()
    }

    /// `None` when the server does not have the file.
    fn get(&self, file: &str) -> Result<Option<ureq::Body>> {
        let away = |e: ureq::Error| Error::Unreachable(format!("the update server did not answer: {e}"));
        let answer = self.agent().get(format!("{}{file}", self.server)).call().map_err(away)?;
        match answer.status().as_u16() {
            200 => Ok(Some(answer.into_body())),
            404 => Ok(None),
            status => Err(Error::Unreachable(format!("the update server does not work at the moment (HTTP {status})"))),
        }
    }

    /// Ask the server for the newest version. Returns `latest.json` too, to keep it, and `None`
    /// when there is none: nothing has been published yet.
    pub fn fetch(&self) -> Result<Option<(Manifest, String)>> {
        let Some(body) = self.get("latest.json")? else { return Ok(None) };
        let mut text = Vec::new();
        body.into_reader().take(MAX_ENVELOPE + 1).read_to_end(&mut text).map_err(broke)?;
        if text.len() as u64 > MAX_ENVELOPE {
            return Err(Error::Format("the update information is too large".into()));
        }
        let manifest = self.open(&text)?;
        // It was read as JSON, so it is UTF-8.
        Ok(Some((manifest, String::from_utf8_lossy(&text).into_owned())))
    }

    pub fn open(&self, envelope: &[u8]) -> Result<Manifest> {
        open(envelope, &self.keys)
    }

    /// Download the installer into a new folder below `into`. `progress` gets the number of
    /// bytes so far and says whether to go on.
    pub fn download(&self, manifest: &Manifest, into: &Path, progress: impl FnMut(u64) -> bool) -> Result<Installer> {
        manifest.check()?;
        let body = self.get(&manifest.file)?.ok_or_else(|| Error::Unreachable("the update server does not have this version at the moment".into()))?;
        Installer::save(manifest, into, body.into_reader(), progress)
    }
}

/// The size and the SHA-256 of everything `from` holds.
pub fn digest(mut from: impl Read) -> std::io::Result<(u64, String)> {
    let (mut hash, mut size, mut block) = (Sha256::new(), 0, vec![0u8; 64 << 10]);
    loop {
        let n = from.read(&mut block)?;
        if n == 0 {
            return Ok((size, encoding::hex(&hash.finalize())));
        }
        hash.update(&block[..n]);
        size += n as u64;
    }
}

fn broke(e: std::io::Error) -> Error {
    Error::Unreachable(format!("the connection to the update server broke off: {e}"))
}

/// The downloaded installer. The open file keeps other programs from changing, moving or
/// replacing it (Windows), so what runs is what was checked.
#[derive(Debug)]
pub struct Installer {
    path: PathBuf,
    file: Option<File>,
}

impl Installer {
    fn save(manifest: &Manifest, into: &Path, from: impl Read, mut progress: impl FnMut(u64) -> bool) -> Result<Installer> {
        std::fs::create_dir_all(into)?;
        // A folder of its own: programs load libraries from the folder they are in.
        let folder = into.join(encoding::hex(&crypto::random::<8>()));
        std::fs::create_dir(&folder)?;
        // From here on, an error removes the folder.
        let mut this = Installer { path: folder.join(&manifest.file), file: None };
        let mut out = OpenOptions::new().write(true).create_new(true).open(&this.path)?;
        let mut from = from.take(manifest.size + 1);
        let mut block = vec![0u8; 64 << 10];
        let mut done = 0;
        loop {
            if !progress(done) {
                return Err(Error::invalid("the download was stopped"));
            }
            let n = from.read(&mut block).map_err(broke)?;
            if n == 0 {
                break;
            }
            out.write_all(&block[..n])?;
            done += n as u64;
        }
        out.sync_all()?;
        drop(out);
        // Windows does not start a program somebody has open for writing. So it is opened again,
        // and what counts is what is read from there.
        let mut held = OpenOptions::new();
        held.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            held.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
        }
        let mut file = held.open(&this.path)?;
        let (size, sha256) = digest(&mut file)?;
        file.seek(SeekFrom::Start(0))?;
        this.file = Some(file);
        if size != manifest.size || sha256 != manifest.sha256 {
            return Err(Error::Security("the download is not the file Rootvault signed. It was deleted".into()));
        }
        Ok(this)
    }

    /// Start it. It has the file to itself then and stays when this value goes.
    pub fn start(mut self, arguments: &[&str]) -> Result<()> {
        #[cfg(windows)]
        if let Some(file) = &self.file {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
            // The installer reads its own file until the end. With the handle, nobody can
            // replace it until then either.
            // SAFETY: the handle belongs to the open `file`.
            unsafe { SetHandleInformation(file.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        }
        std::process::Command::new(&self.path).args(arguments).spawn()?;
        self.path = PathBuf::new();
        Ok(())
    }
}

impl Drop for Installer {
    fn drop(&mut self) {
        self.file = None;
        if let Some(folder) = self.path.parent() {
            let _ = std::fs::remove_file(&self.path);
            let _ = std::fs::remove_dir(folder);
        }
    }
}

/// What the app remembers about updates (`updates.json` in the Rootvault home).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// Look once a day.
    pub automatic: bool,
    /// The last time the server answered with something valid, in milliseconds since 1970.
    pub checked: Option<u64>,
    /// The `latest.json` of that time. Its signature is checked again whenever it is used.
    pub latest: Option<String>,
    /// The newest build the app offered by itself. It does that once for each.
    pub offered: u64,
}

impl Default for State {
    fn default() -> Self {
        State { automatic: true, checked: None, latest: None, offered: 0 }
    }
}

impl State {
    fn path(home: &Home) -> PathBuf {
        home.settings_path().with_file_name("updates.json")
    }

    /// Where downloads go.
    pub fn downloads(home: &Home) -> PathBuf {
        home.settings_path().with_file_name("updates")
    }

    pub fn load(home: &Home) -> State {
        std::fs::read(Self::path(home)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        let path = Self::path(home);
        std::fs::create_dir_all(&home.dir)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(|e| Error::Format(e.to_string()))?)?;
        Ok(std::fs::rename(tmp, path)?)
    }

    /// The newest version the server has named, if it is newer than `build`.
    pub fn newer(&self, source: &Source, build: u64) -> Option<Manifest> {
        source.open(self.latest.as_deref()?.as_bytes()).ok().filter(|m| m.build > build)
    }

    /// Take over what the server answered at the time `now`. It may not go back behind what it
    /// said before: the signature of an old manifest stays valid, so somebody who controls the
    /// server could offer an old version again.
    pub fn answered(&mut self, source: &Source, (manifest, text): (Manifest, String), now: u64) -> Result<()> {
        if self.newer(source, manifest.build).is_some() {
            return Err(Error::Security("the update server offers an older version than before".into()));
        }
        (self.checked, self.latest) = (Some(now), Some(text));
        Ok(())
    }
}

/// Remove what earlier updates left. What is in use stays until the next time.
pub fn clean(home: &Home) {
    let folder = State::downloads(home);
    for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
        let _ = std::fs::remove_dir_all(entry.path());
    }
    let _ = std::fs::remove_dir(folder);
}

#[cfg(test)]
mod tests;
