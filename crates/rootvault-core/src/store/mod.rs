//! Vault store: immutable, content-addressed files (format.md §4) in a local folder or a
//! remote store (design.md §10). `Store` does every check; a [`Backend`] only moves bytes.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::crypto::Hash;
use crate::error::{Error, Result};

pub(crate) mod http;
mod local;
mod locator;
mod s3;
mod sftp;
mod ssh;
mod webdav;

pub use locator::{Locator, StoreAuth, StoreKind, StoreSpec, sftp_address};
pub use ssh::{HostKey, fingerprint as ssh_fingerprint};

/// Connect to the server of an `sftp://` store address without logging in and return
/// its host key, for the user to check before it is pinned in `StoreAuth::Ssh`.
pub fn sftp_host_key(locator: &str) -> Result<HostKey> {
    match Locator::parse(locator)? {
        Locator::Sftp { host, port, .. } => ssh::host_key(&host, port),
        _ => Err(Error::invalid("not an sftp:// address")),
    }
}

/// Builds the backend for a platform folder locator (`content://…`, an Android
/// Storage Access Framework tree). Set once by the app that can open such folders.
pub type PlatformFolderFactory = Box<dyn Fn(&str) -> Result<Box<dyn Backend>> + Send + Sync>;

static PLATFORM_FOLDER: std::sync::OnceLock<PlatformFolderFactory> = std::sync::OnceLock::new();

/// Install the platform folder backend; `false` if one was installed already.
pub fn set_platform_folder(factory: PlatformFolderFactory) -> bool {
    PLATFORM_FOLDER.set(factory).is_ok()
}

pub(crate) fn platform_folder(uri: &str) -> Result<Box<dyn Backend>> {
    match PLATFORM_FOLDER.get() {
        Some(f) => f(uri),
        None => Err(Error::invalid("this app cannot open content:// folders")),
    }
}
pub use webdav::{NextcloudAccount, NextcloudLogin, nextcloud_login_poll, nextcloud_login_start, nextcloud_store};

/// Entry points for the fuzz targets in `fuzz/` (built only with `--cfg fuzzing`).
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzz_hooks {
    pub fn webdav_multistatus(xml: &[u8]) {
        let _ = super::webdav::parse_multistatus(xml);
    }
    pub fn s3_xml_texts(xml: &[u8]) {
        let _ = super::s3::xml_texts(xml, b"Key");
        let _ = super::s3::xml_texts(xml, b"IsTruncated");
    }
}
/// Write `bytes` to `path` without ever overwriting an existing file.
/// Returns `Ok(false)` if an identical file already exists.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<bool> {
    if let Ok(existing) = fs::read(path) {
        if existing == bytes {
            return Ok(false);
        }
        return Err(Error::Exists(path.display().to_string()));
    }
    let tmp = tmp_path(path);
    write_and_sync(&tmp, bytes)?;
    let res = match fs::hard_link(&tmp, path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if fs::read(path)? == bytes { Ok(false) } else { Err(Error::Exists(path.display().to_string())) }
        }
        // FAT32/exFAT (USB sticks) have no hard links. Fall back to a rename after an
        // existence check; the small race only matters if two writers create the same
        // name, which for content-addressed files means the same bytes.
        Err(_) if !path.exists() => fs::rename(&tmp, path).map(|()| true).map_err(Error::from),
        Err(_) => {
            if fs::read(path)? == bytes { Ok(false) } else { Err(Error::Exists(path.display().to_string())) }
        }
    };
    let _ = fs::remove_file(&tmp);
    res
}

/// Atomically replace a local (non-store) file.
pub fn write_atomic_replace(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = tmp_path(path);
    let res = write_and_sync(&tmp, bytes).and_then(|()| Ok(fs::rename(&tmp, path)?));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn tmp_path(path: &Path) -> PathBuf {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let rnd = crate::encoding::hex(&crate::crypto::random::<6>());
    path.with_file_name(format!(".{name}.{rnd}.tmp"))
}

fn write_and_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// A file read from the store whose name did not match its content or that could not
/// be read or parsed. Reported to the user as possible tampering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejected {
    /// `<dir>/<name>` inside the store.
    pub file: String,
    pub reason: String,
}

/// Block files as (height, hash, bytes), plus rejected files.
pub type BlockFiles = (Vec<(u64, Hash, Vec<u8>)>, Vec<Rejected>);
/// Pairing requests as (id, bytes), plus rejected files.
pub type RequestFiles = (Vec<(Hash, Vec<u8>)>, Vec<Rejected>);

/// Largest file read from the store (protects against memory exhaustion).
pub const MAX_FILE_SIZE: u64 = 64 * 1024 * 1024;

pub(crate) fn check_snapshot_size(len: u64) -> Result<()> {
    if len > MAX_FILE_SIZE {
        return Err(Error::Format(format!("snapshot exceeds the {MAX_FILE_SIZE}-byte store limit")));
    }
    Ok(())
}

pub(crate) const DIRS: [&str; 4] = ["chain", "keys", "snapshots", "pending"];

/// Anything that names a store: a [`StoreSpec`] or a local folder path.
pub trait IntoStoreSpec {
    fn into_spec(self) -> Result<StoreSpec>;
}

impl IntoStoreSpec for &StoreSpec {
    fn into_spec(self) -> Result<StoreSpec> {
        Ok(self.clone())
    }
}

impl IntoStoreSpec for StoreSpec {
    fn into_spec(self) -> Result<StoreSpec> {
        Ok(self)
    }
}

impl IntoStoreSpec for &Path {
    fn into_spec(self) -> Result<StoreSpec> {
        StoreSpec::local(self)
    }
}

impl IntoStoreSpec for &PathBuf {
    fn into_spec(self) -> Result<StoreSpec> {
        StoreSpec::local(self)
    }
}

/// Result of reading one file from a backend.
#[derive(Debug)]
pub enum Fetched {
    Data(Vec<u8>),
    Missing,
    /// The file exists but cannot be used (too large, not a regular file, unreadable).
    Bad(String),
}

/// What a store needs to offer. Errors are transport errors (`Unreachable`, `Auth`,
/// `Io`); problems with a single file are reported as [`Fetched::Bad`].
pub trait Backend: Send + Sync + std::fmt::Debug {
    /// Names of the regular files in `dir` (one of `chain`, `keys`, `snapshots`, `pending`).
    fn list(&self, dir: &str) -> Result<Vec<String>>;
    /// Read a file, refusing more than [`MAX_FILE_SIZE`] bytes.
    fn get(&self, dir: &str, name: &str) -> Result<Fetched>;
    /// Look a file up by name (not through a listing, which may lag on remote stores).
    fn exists(&self, dir: &str, name: &str) -> Result<bool>;
    /// Create a file without overwriting: `Ok(false)` if an identical file exists,
    /// `Err(Exists)` if a different one does.
    fn put_new(&self, dir: &str, name: &str, bytes: &[u8]) -> Result<bool>;
    /// Delete a file; a missing file is not an error.
    fn delete(&self, dir: &str, name: &str) -> Result<()>;
    /// Create an empty store; the location must be empty or missing.
    fn init(&self) -> Result<()>;
    /// Check that a store is here (and create missing directories where needed).
    fn open(&self) -> Result<()>;
    /// Listings may lag behind writes, and every call costs a round trip.
    fn remote(&self) -> bool {
        true
    }
}

/// Shared conflict rule for backends without an atomic "create if absent" that tells
/// identical from different content: read the existing file and compare.
pub(crate) fn existing_matches(b: &dyn Backend, dir: &str, name: &str, bytes: &[u8]) -> Result<bool> {
    match b.get(dir, name)? {
        Fetched::Data(d) if d == bytes => Ok(false),
        _ => Err(Error::Exists(format!("{dir}/{name}"))),
    }
}

#[derive(Debug)]
pub struct Store {
    backend: Box<dyn Backend>,
    locator: String,
}

impl Store {
    /// Create an empty vault store.
    pub fn init(spec: &StoreSpec) -> Result<Store> {
        let backend = spec.backend()?;
        backend.init()?;
        Ok(Store { backend, locator: spec.locator.clone() })
    }

    pub fn open(spec: &StoreSpec) -> Result<Store> {
        let backend = spec.backend()?;
        backend.open()?;
        Ok(Store { backend, locator: spec.locator.clone() })
    }

    pub fn locator(&self) -> &str {
        &self.locator
    }

    pub fn is_remote(&self) -> bool {
        self.backend.remote()
    }

    /// Names in `dir` ending in `ext`, without the extension; temporary and hidden
    /// files are skipped.
    fn list(&self, dir: &str, ext: &str) -> Result<Vec<String>> {
        let mut out: Vec<String> = self
            .backend
            .list(dir)?
            .into_iter()
            .filter(|n| !n.starts_with('.'))
            .filter_map(|n| n.strip_suffix(ext).map(str::to_string))
            .collect();
        out.sort();
        Ok(out)
    }

    /// Read a content-addressed file and verify that its hash matches. The outer error
    /// is a transport error, the inner one a rejected file.
    fn read_addressed(&self, dir: &str, name: &str, expected: &Hash) -> Result<std::result::Result<Vec<u8>, Rejected>> {
        let reject = |reason: String| Rejected { file: format!("{dir}/{name}"), reason };
        Ok(match self.backend.get(dir, name)? {
            Fetched::Missing => Err(reject("disappeared while reading".into())),
            Fetched::Bad(r) => Err(reject(r)),
            Fetched::Data(b) if b.len() as u64 > MAX_FILE_SIZE => Err(reject("file too large".into())),
            Fetched::Data(b) if Hash::of(&b) != *expected => Err(reject("content does not match its hash".into())),
            Fetched::Data(b) => Ok(b),
        })
    }

    /// Ask the backend directly, and once more after a second on a remote store whose
    /// listings may lag (design.md §4 Rollback detection).
    fn exists_rechecked(&self, dir: &str, name: &str) -> Result<bool> {
        if self.backend.exists(dir, name)? {
            return Ok(true);
        }
        if self.backend.remote() {
            std::thread::sleep(std::time::Duration::from_secs(1));
            return self.backend.exists(dir, name);
        }
        Ok(false)
    }

    // ---- chain

    /// Block names as (height, hash). Names that do not match the pattern (e.g.
    /// sync-tool conflict copies) are ignored.
    pub fn block_names(&self) -> Result<Vec<(u64, Hash)>> {
        let mut out: Vec<(u64, Hash)> = self
            .list("chain", ".blk")?
            .into_iter()
            .filter_map(|stem| {
                let (h, hash) = stem.split_once('-')?;
                Some((h.parse::<u64>().ok()?, Hash::from_hex(hash).ok()?))
            })
            .collect();
        out.sort();
        Ok(out)
    }

    pub fn read_block(&self, height: u64, hash: &Hash) -> Result<std::result::Result<Vec<u8>, Rejected>> {
        self.read_addressed("chain", &format!("{height}-{hash}.blk"), hash)
    }

    /// Whether a block file exists, looked up by name with one retry on remote stores.
    pub fn has_block(&self, height: u64, hash: &Hash) -> Result<bool> {
        self.exists_rechecked("chain", &format!("{height}-{hash}.blk"))
    }

    /// All block files: (height, hash, bytes) for well-formed names with matching hashes.
    pub fn blocks(&self) -> Result<BlockFiles> {
        let mut ok = Vec::new();
        let mut bad = Vec::new();
        for (height, hash) in self.block_names()? {
            match self.read_block(height, &hash)? {
                Ok(bytes) => ok.push((height, hash, bytes)),
                Err(r) => bad.push(r),
            }
        }
        Ok((ok, bad))
    }

    pub fn write_block(&self, height: u64, bytes: &[u8]) -> Result<Hash> {
        let hash = Hash::of(bytes);
        self.backend.put_new("chain", &format!("{height}-{hash}.blk"), bytes)?;
        Ok(hash)
    }

    // ---- keys

    pub fn key_ids(&self) -> Result<Vec<Hash>> {
        Ok(self.list("keys", ".key")?.into_iter().filter_map(|s| Hash::from_hex(&s).ok()).collect())
    }

    pub fn read_key(&self, id: &Hash) -> Result<std::result::Result<Vec<u8>, Rejected>> {
        self.read_addressed("keys", &format!("{id}.key"), id)
    }

    pub fn write_key(&self, bytes: &[u8]) -> Result<Hash> {
        let id = Hash::of(bytes);
        self.backend.put_new("keys", &format!("{id}.key"), bytes)?;
        Ok(id)
    }

    pub fn delete_key(&self, id: &Hash) -> Result<()> {
        self.backend.delete("keys", &format!("{id}.key"))
    }

    // ---- snapshots

    /// Snapshot ids by file name; names that are not a hash are ignored. Content is
    /// checked on read, so nothing is rejected here.
    pub fn snapshot_ids(&self) -> Result<(Vec<Hash>, Vec<Rejected>)> {
        let ok = self.list("snapshots", ".snap")?.into_iter().filter_map(|stem| Hash::from_hex(&stem).ok()).collect();
        Ok((ok, Vec::new()))
    }

    pub fn read_snapshot(&self, id: &Hash) -> Result<std::result::Result<Vec<u8>, Rejected>> {
        self.read_addressed("snapshots", &format!("{id}.snap"), id)
    }

    /// Whether a snapshot exists, looked up by name with one retry on remote stores.
    pub fn has_snapshot(&self, id: &Hash) -> Result<bool> {
        self.exists_rechecked("snapshots", &format!("{id}.snap"))
    }

    /// Delete a snapshot file (garbage collection); a missing file is not an error.
    pub fn delete_snapshot(&self, id: &Hash) -> Result<()> {
        self.backend.delete("snapshots", &format!("{id}.snap"))
    }

    pub fn write_snapshot(&self, bytes: &[u8]) -> Result<Hash> {
        check_snapshot_size(bytes.len() as u64)?;
        let id = Hash::of(bytes);
        self.backend.put_new("snapshots", &format!("{id}.snap"), bytes)?;
        Ok(id)
    }

    // ---- pairing requests

    pub fn requests(&self) -> Result<RequestFiles> {
        let mut ok = Vec::new();
        let mut bad = Vec::new();
        for stem in self.list("pending", ".req")? {
            let Ok(id) = Hash::from_hex(&stem) else { continue };
            match self.read_addressed("pending", &format!("{stem}.req"), &id)? {
                Ok(b) => ok.push((id, b)),
                Err(r) => bad.push(r),
            }
        }
        Ok((ok, bad))
    }

    pub fn write_request(&self, bytes: &[u8]) -> Result<Hash> {
        let id = Hash::of(bytes);
        self.backend.put_new("pending", &format!("{id}.req"), bytes)?;
        Ok(id)
    }

    pub fn delete_request(&self, id: &Hash) -> Result<()> {
        self.backend.delete("pending", &format!("{id}.req"))
    }

    // ---- moving

    /// Copy every verified block, key file and snapshot of `from` that this store lacks
    /// (pairing requests stay behind). Returns the number of files copied.
    pub fn copy_missing_from(&self, from: &Store) -> Result<usize> {
        let mut copied = 0;
        let have: std::collections::BTreeSet<(u64, Hash)> = self.block_names()?.into_iter().collect();
        for (h, hash) in from.block_names()? {
            if !have.contains(&(h, hash))
                && let Ok(b) = from.read_block(h, &hash)?
            {
                copied += usize::from(self.backend.put_new("chain", &format!("{h}-{hash}.blk"), &b)?);
            }
        }
        let have: std::collections::BTreeSet<Hash> = self.key_ids()?.into_iter().collect();
        for id in from.key_ids()? {
            if !have.contains(&id)
                && let Ok(b) = from.read_key(&id)?
            {
                copied += usize::from(self.backend.put_new("keys", &format!("{id}.key"), &b)?);
            }
        }
        let have: std::collections::BTreeSet<Hash> = self.snapshot_ids()?.0.into_iter().collect();
        for id in from.snapshot_ids()?.0 {
            if !have.contains(&id)
                && let Ok(b) = from.read_snapshot(&id)?
            {
                copied += usize::from(self.backend.put_new("snapshots", &format!("{id}.snap"), &b)?);
            }
        }
        Ok(copied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_new_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        assert!(write_new(&p, b"a").unwrap());
        assert!(!write_new(&p, b"a").unwrap());
        assert!(write_new(&p, b"b").is_err());
        assert_eq!(fs::read(&p).unwrap(), b"a");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "no temp files left");
    }

    #[test]
    fn oversized_snapshot_is_rejected_before_publication() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault");
        let store = Store::init(&StoreSpec::local(&path).unwrap()).unwrap();
        let bytes = vec![0; MAX_FILE_SIZE as usize + 1];
        assert!(matches!(store.write_snapshot(&bytes), Err(Error::Format(_))));
        assert_eq!(fs::read_dir(path.join("snapshots")).unwrap().count(), 0);
    }

    #[test]
    fn ignores_foreign_names_and_special_files() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::init(&StoreSpec::local(&dir.path().join("v")).unwrap()).unwrap();
        let id = s.write_snapshot(b"hello").unwrap();
        let snaps = dir.path().join("v/snapshots");
        fs::write(snaps.join(format!("{id}.sync-conflict-20261109-200000-XYZ.snap")), b"x").unwrap();
        fs::write(dir.path().join("v/chain").join(format!("0-{id} (conflicted copy).blk")), b"x").unwrap();
        let (ids, bad) = s.snapshot_ids().unwrap();
        assert_eq!((ids, bad), (vec![id], vec![]));
        assert_eq!(s.blocks().unwrap(), (vec![], vec![]));
        #[cfg(unix)]
        {
            let other = Hash::of(b"other");
            std::os::unix::fs::symlink("/dev/zero", snaps.join(format!("{other}.snap"))).unwrap();
            assert_eq!(s.snapshot_ids().unwrap().0, vec![id], "symlinks are not listed");
            assert!(s.read_snapshot(&other).unwrap().is_err());
        }
    }

    #[test]
    fn detects_mismatched_content() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::init(&StoreSpec::local(&dir.path().join("v")).unwrap()).unwrap();
        let id = s.write_snapshot(b"hello").unwrap();
        assert_eq!(s.read_snapshot(&id).unwrap().unwrap(), b"hello");
        let path = dir.path().join("v/snapshots").join(format!("{id}.snap"));
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"evil").unwrap();
        assert!(s.read_snapshot(&id).unwrap().is_err());
    }
}
