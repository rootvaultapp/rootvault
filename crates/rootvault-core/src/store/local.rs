//! Local folder backend (also any folder kept up to date by a sync client or a mount).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use super::{Backend, DIRS, Fetched, MAX_FILE_SIZE, write_new};
use crate::error::{Error, Result};

#[derive(Debug)]
pub struct Local {
    root: PathBuf,
}

impl Local {
    pub fn new(root: &Path) -> Local {
        Local { root: root.to_path_buf() }
    }

    /// A store folder (`chain`, `snapshots`, ...). A symbolic link there is refused: the folder
    /// may be filled by a sync client, and a planted link would send reads, writes and
    /// deletions to a folder outside the store.
    fn dir(&self, dir: &str) -> Result<PathBuf> {
        let p = self.root.join(dir);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(Error::Format(format!("{} is a symbolic link; a vault store must not contain links", p.display())));
        }
        Ok(p)
    }

    fn path(&self, dir: &str, name: &str) -> Result<PathBuf> {
        Ok(self.dir(dir)?.join(name))
    }
}

impl Backend for Local {
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for e in fs::read_dir(self.dir(dir)?)? {
            let e = e?;
            // Regular files only: no symlinks, FIFOs or devices (a FIFO would block a read).
            if e.file_type().is_ok_and(|t| t.is_file()) {
                out.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        Ok(out)
    }

    fn get(&self, dir: &str, name: &str) -> Result<Fetched> {
        let path = match self.path(dir, name) {
            Ok(p) => p,
            Err(e) => return Ok(Fetched::Bad(e.to_string())),
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Fetched::Missing),
            Err(e) => return Ok(Fetched::Bad(format!("unreadable: {e}"))),
        };
        if !meta.is_file() {
            return Ok(Fetched::Bad("not a regular file".into()));
        }
        if meta.len() > MAX_FILE_SIZE {
            return Ok(Fetched::Bad(format!("file too large ({} bytes)", meta.len())));
        }
        let mut bytes = Vec::new();
        if let Err(e) = fs::File::open(&path).and_then(|f| f.take(MAX_FILE_SIZE + 1).read_to_end(&mut bytes)) {
            return Ok(Fetched::Bad(format!("unreadable: {e}")));
        }
        if bytes.len() as u64 > MAX_FILE_SIZE {
            return Ok(Fetched::Bad("file too large".into()));
        }
        Ok(Fetched::Data(bytes))
    }

    fn exists(&self, dir: &str, name: &str) -> Result<bool> {
        Ok(fs::symlink_metadata(self.path(dir, name)?).is_ok_and(|m| m.is_file()))
    }

    fn put_new(&self, dir: &str, name: &str, bytes: &[u8]) -> Result<bool> {
        write_new(&self.path(dir, name)?, bytes)
    }

    fn delete(&self, dir: &str, name: &str) -> Result<()> {
        match fs::remove_file(self.path(dir, name)?) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    fn init(&self) -> Result<()> {
        if self.root.exists() && fs::read_dir(&self.root)?.next().is_some() {
            return Err(Error::invalid(format!("{} is not empty", self.root.display())));
        }
        for d in DIRS {
            fs::create_dir_all(self.root.join(d))?;
        }
        Ok(())
    }

    fn open(&self) -> Result<()> {
        for d in DIRS {
            self.dir(d)?;
        }
        if !self.root.join("chain").is_dir() {
            return Err(Error::NotFound(format!("no vault store at {}", self.root.display())));
        }
        // Only create what is missing, so a read-only store stays readable.
        for d in DIRS {
            if !self.root.join(d).is_dir() {
                fs::create_dir_all(self.root.join(d))?;
            }
        }
        Ok(())
    }

    fn remote(&self) -> bool {
        false
    }
}
