//! SFTP backend: a minimal SFTP v3 client (draft-ietf-secsh-filexfer-02).
//!
//! Without a stored login it runs over the system's `ssh -s <host> sftp`: OpenSSH does
//! authentication, host keys, the agent and `~/.ssh/config`. With a password login
//! (`StoreAuth::Ssh`, Android) it runs over the built-in client in `ssh.rs`, which
//! checks the pinned host key (design.md §10).
//!
//! `ROOTVAULT_SSH` names another program to run instead of `ssh` (like `GIT_SSH`); it
//! gets the same arguments.

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use super::ssh::SshPipe;
use super::{Backend, DIRS, Fetched, MAX_FILE_SIZE, StoreAuth, existing_matches};
use crate::error::{Error, Result};

const FXP_INIT: u8 = 1;
const FXP_VERSION: u8 = 2;
const FXP_OPEN: u8 = 3;
const FXP_CLOSE: u8 = 4;
const FXP_READ: u8 = 5;
const FXP_WRITE: u8 = 6;
const FXP_LSTAT: u8 = 7;
const FXP_OPENDIR: u8 = 11;
const FXP_READDIR: u8 = 12;
const FXP_REMOVE: u8 = 13;
const FXP_MKDIR: u8 = 14;
const FXP_RENAME: u8 = 18;
const FXP_STATUS: u8 = 101;
const FXP_HANDLE: u8 = 102;
const FXP_DATA: u8 = 103;
const FXP_NAME: u8 = 104;
const FXP_ATTRS: u8 = 105;

const FX_OK: u32 = 0;
const FX_EOF: u32 = 1;
const FX_NO_SUCH_FILE: u32 = 2;
const FX_PERMISSION_DENIED: u32 = 3;

const PF_READ: u32 = 1;
const PF_WRITE: u32 = 2;
const PF_CREAT: u32 = 8;
const PF_EXCL: u32 = 0x20;

const ATTR_SIZE: u32 = 1;
const ATTR_UIDGID: u32 = 2;
const ATTR_PERMISSIONS: u32 = 4;
const ATTR_ACMODTIME: u32 = 8;
const ATTR_EXTENDED: u32 = 0x8000_0000;

const S_IFMT: u32 = 0o170_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;

/// Largest packet accepted from the server.
const MAX_PACKET: usize = 1 << 20;
const CHUNK: usize = 32 * 1024;

#[derive(Debug, Default, Clone, Copy)]
struct Attrs {
    size: Option<u64>,
    perms: Option<u32>,
}

impl Attrs {
    fn is_file(&self) -> bool {
        self.perms.is_none_or(|p| p & S_IFMT == S_IFREG)
    }
    fn is_dir(&self) -> bool {
        self.perms.is_some_and(|p| p & S_IFMT == S_IFDIR)
    }
}

/// Reader over a packet payload.
struct Buf<'a> {
    b: &'a [u8],
}

impl<'a> Buf<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(Error::Format("SFTP: short packet".into()));
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn attrs(&mut self) -> Result<Attrs> {
        let flags = self.u32()?;
        let mut a = Attrs::default();
        if flags & ATTR_SIZE != 0 {
            a.size = Some(self.u64()?);
        }
        if flags & ATTR_UIDGID != 0 {
            self.u32()?;
            self.u32()?;
        }
        if flags & ATTR_PERMISSIONS != 0 {
            a.perms = Some(self.u32()?);
        }
        if flags & ATTR_ACMODTIME != 0 {
            self.u32()?;
            self.u32()?;
        }
        if flags & ATTR_EXTENDED != 0 {
            for _ in 0..self.u32()? {
                self.string()?;
                self.string()?;
            }
        }
        Ok(a)
    }
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    put_u32(out, s.len() as u32);
    out.extend_from_slice(s);
}

/// A server reply to one request.
enum Reply {
    Status(u32, String),
    Handle(Vec<u8>),
    Data(Vec<u8>),
    Name(Vec<(String, Attrs)>),
    Attrs(Attrs),
}

/// The byte stream the SFTP packets travel over.
enum Pipe {
    Process { child: Child, stdin: ChildStdin, stdout: ChildStdout },
    Ssh(Box<SshPipe>),
}

impl Pipe {
    fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        match self {
            Pipe::Process { stdin, .. } => {
                stdin.write_all(b)?;
                stdin.flush()
            }
            Pipe::Ssh(s) => s.write_all(b),
        }
    }

    fn read_exact(&mut self, b: &mut [u8]) -> std::io::Result<()> {
        match self {
            Pipe::Process { stdout, .. } => stdout.read_exact(b),
            Pipe::Ssh(s) => s.read_exact(b),
        }
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        if let Pipe::Process { child, .. } = self {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Conn {
    pipe: Pipe,
    next_id: u32,
}

impl Conn {
    fn send(&mut self, kind: u8, body: &[u8]) -> std::io::Result<()> {
        let mut p = Vec::with_capacity(body.len() + 5);
        put_u32(&mut p, body.len() as u32 + 1);
        p.push(kind);
        p.extend_from_slice(body);
        self.pipe.write_all(&p)
    }

    fn recv(&mut self) -> std::io::Result<(u8, Vec<u8>)> {
        let mut len = [0u8; 4];
        self.pipe.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len == 0 || len > MAX_PACKET {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "SFTP: bad packet length"));
        }
        let mut p = vec![0u8; len];
        self.pipe.read_exact(&mut p)?;
        let kind = p.remove(0);
        Ok((kind, p))
    }

    /// Send a request (`body` without the id) and wait for its reply.
    fn call(&mut self, kind: u8, body: &[u8]) -> Result<Reply> {
        self.next_id = self.next_id.wrapping_add(1);
        let id = self.next_id;
        let mut b = Vec::with_capacity(body.len() + 4);
        put_u32(&mut b, id);
        b.extend_from_slice(body);
        self.send(kind, &b).map_err(lost)?;
        let (rk, payload) = self.recv().map_err(lost)?;
        let mut r = Buf { b: &payload };
        if r.u32()? != id {
            return Err(Error::Format("SFTP: reply to another request".into()));
        }
        Ok(match rk {
            FXP_STATUS => {
                let code = r.u32()?;
                let msg = r.string().map(|m| String::from_utf8_lossy(m).into_owned()).unwrap_or_default();
                Reply::Status(code, msg)
            }
            FXP_HANDLE => Reply::Handle(r.string()?.to_vec()),
            FXP_DATA => Reply::Data(r.string()?.to_vec()),
            FXP_NAME => {
                let n = r.u32()?;
                let mut v = Vec::new();
                for _ in 0..n {
                    let name = String::from_utf8_lossy(r.string()?).into_owned();
                    r.string()?; // long name
                    v.push((name, r.attrs()?));
                }
                Reply::Name(v)
            }
            FXP_ATTRS => Reply::Attrs(r.attrs()?),
            k => return Err(Error::Format(format!("SFTP: unexpected reply type {k}"))),
        })
    }
}

fn lost(e: std::io::Error) -> Error {
    Error::Unreachable(format!("SFTP connection lost: {e}"))
}

fn status_err(code: u32, msg: &str, what: &str) -> Error {
    let m = if msg.is_empty() { format!("{what}: SFTP status {code}") } else { format!("{what}: {msg}") };
    match code {
        FX_NO_SUCH_FILE => Error::NotFound(m),
        FX_PERMISSION_DENIED => Error::Auth(m),
        _ => Error::Invalid(m),
    }
}

/// Classify what ssh printed on stderr when the connection failed.
fn ssh_error(stderr: &str) -> Error {
    let line = stderr.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("ssh exited").trim().to_string();
    let lower = stderr.to_lowercase();
    if lower.contains("permission denied") || lower.contains("too many authentication failures") {
        Error::Auth(format!("{line} (Rootvault uses your SSH keys or agent; passwords and passphrase prompts are not supported)"))
    } else if lower.contains("host key verification failed") || lower.contains("remote host identification has changed") {
        Error::Security(format!("{line}: connect once with `ssh` in a terminal to check and accept the host key"))
    } else {
        Error::Unreachable(line)
    }
}

#[derive(Debug)]
pub struct Sftp {
    user: Option<String>,
    host: String,
    port: Option<u16>,
    /// Base folder; relative paths start in the login directory.
    base: String,
    /// Password login over the built-in SSH client (`StoreAuth::Ssh`).
    login: Option<StoreAuth>,
    conn: Mutex<Option<ConnBox>>,
}

/// `Conn` without `Debug` noise.
struct ConnBox(Conn);

impl std::fmt::Debug for ConnBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Conn")
    }
}

impl Sftp {
    pub fn new(user: Option<String>, host: String, port: Option<u16>, path: String, auth: Option<&StoreAuth>) -> Result<Sftp> {
        let login = match auth {
            None => None,
            Some(a @ StoreAuth::Ssh { .. }) => Some(a.clone()),
            Some(_) => return Err(Error::invalid("an SFTP store takes an SSH password login")),
        };
        Ok(Sftp { user, host, port, base: path, login, conn: Mutex::new(None) })
    }

    fn path(&self, rel: &str) -> String {
        match (self.base.as_str(), rel) {
            ("", "") => ".".into(),
            ("", r) => r.into(),
            (b, "") => b.into(),
            (b, r) => format!("{b}/{r}"),
        }
    }

    fn connect(&self) -> Result<Conn> {
        if let Some(StoreAuth::Ssh { password, host_key }) = &self.login {
            let user = self.user.as_deref().ok_or_else(|| {
                Error::invalid("an SFTP password login needs the user name in the address (sftp://user@host/…)")
            })?;
            let pipe = SshPipe::connect(user, &self.host, self.port, password, host_key)?;
            let mut conn = Conn { pipe: Pipe::Ssh(Box::new(pipe)), next_id: 0 };
            let mut init = Vec::new();
            put_u32(&mut init, 3);
            return match conn.send(FXP_INIT, &init).and_then(|()| conn.recv()) {
                Ok((FXP_VERSION, p)) if Buf { b: &p }.u32().is_ok_and(|v| v >= 3) => Ok(conn),
                Ok(_) => Err(Error::Format("SFTP: the server does not speak version 3".into())),
                Err(e) => Err(Error::Unreachable(format!("{}: SFTP did not start: {e}", self.host))),
            };
        }
        if self.host.starts_with('-') || self.user.as_deref().is_some_and(|u| u.starts_with('-')) {
            return Err(Error::invalid("invalid SFTP host or user"));
        }
        let program = std::env::var_os("ROOTVAULT_SSH").unwrap_or_else(|| "ssh".into());
        let mut cmd = Command::new(program);
        cmd.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2"]);
        if let Some(p) = self.port {
            cmd.arg("-p").arg(p.to_string());
        }
        if let Some(u) = &self.user {
            cmd.arg("-l").arg(u);
        }
        cmd.args(["-s", "--", &self.host, "sftp"]);
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        // A program without a console would otherwise open one for `ssh`.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        let mut child = cmd.spawn().map_err(|e| Error::Unreachable(format!("cannot start ssh: {e}")))?;
        let stdin = child.stdin.take().expect("piped");
        let stdout = child.stdout.take().expect("piped");
        let mut stderr = child.stderr.take().expect("piped");
        let mut conn = Conn { pipe: Pipe::Process { child, stdin, stdout }, next_id: 0 };
        let mut init = Vec::new();
        put_u32(&mut init, 3);
        let hello = conn.send(FXP_INIT, &init).and_then(|()| conn.recv());
        match hello {
            Ok((FXP_VERSION, p)) if Buf { b: &p }.u32().is_ok_and(|v| v >= 3) => {
                // Keep reading stderr so a chatty ssh can never block on a full pipe.
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut stderr, &mut std::io::sink());
                });
                Ok(conn)
            }
            Ok(_) => Err(Error::Format("SFTP: the server does not speak version 3".into())),
            Err(_) => {
                if let Pipe::Process { child, .. } = &mut conn.pipe {
                    let _ = child.wait();
                }
                let mut msg = String::new();
                let _ = stderr.take(8192).read_to_string(&mut msg);
                Err(ssh_error(&msg))
            }
        }
    }

    /// Run `f` on the connection, connecting first; a lost connection is retried once.
    fn with<R>(&self, f: impl Fn(&mut Conn) -> Result<R>) -> Result<R> {
        let mut guard = self.conn.lock().unwrap_or_else(|p| p.into_inner());
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(ConnBox(self.connect()?));
            }
            let conn = &mut guard.as_mut().expect("connected").0;
            match f(conn) {
                Err(Error::Unreachable(m)) if m.starts_with("SFTP connection lost") => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(Error::Unreachable(m));
                    }
                }
                r => return r,
            }
        }
        unreachable!("loop returns")
    }

    fn lstat(conn: &mut Conn, path: &str) -> Result<Option<Attrs>> {
        let mut b = Vec::new();
        put_str(&mut b, path.as_bytes());
        match conn.call(FXP_LSTAT, &b)? {
            Reply::Attrs(a) => Ok(Some(a)),
            Reply::Status(FX_NO_SUCH_FILE, _) => Ok(None),
            Reply::Status(c, m) => Err(status_err(c, &m, path)),
            _ => Err(Error::Format("SFTP: unexpected reply".into())),
        }
    }

    fn status_ok(r: Reply, what: &str) -> Result<()> {
        match r {
            Reply::Status(FX_OK, _) => Ok(()),
            Reply::Status(c, m) => Err(status_err(c, &m, what)),
            _ => Err(Error::Format("SFTP: unexpected reply".into())),
        }
    }

    fn open(conn: &mut Conn, path: &str, flags: u32) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        put_str(&mut b, path.as_bytes());
        put_u32(&mut b, flags);
        if flags & PF_CREAT != 0 {
            put_u32(&mut b, ATTR_PERMISSIONS);
            put_u32(&mut b, 0o600);
        } else {
            put_u32(&mut b, 0);
        }
        match conn.call(FXP_OPEN, &b)? {
            Reply::Handle(h) => Ok(h),
            Reply::Status(c, m) => Err(status_err(c, &m, path)),
            _ => Err(Error::Format("SFTP: unexpected reply".into())),
        }
    }

    fn close(conn: &mut Conn, handle: &[u8]) -> Result<()> {
        let mut b = Vec::new();
        put_str(&mut b, handle);
        Self::status_ok(conn.call(FXP_CLOSE, &b)?, "close")
    }

    fn mkdir(conn: &mut Conn, path: &str) -> Result<()> {
        let mut b = Vec::new();
        put_str(&mut b, path.as_bytes());
        put_u32(&mut b, ATTR_PERMISSIONS);
        put_u32(&mut b, 0o700);
        match conn.call(FXP_MKDIR, &b)? {
            Reply::Status(FX_OK, _) => Ok(()),
            // Created meanwhile (or already there): fine if it is a directory now.
            Reply::Status(c, m) => match Self::lstat(conn, path)? {
                Some(a) if a.is_dir() => Ok(()),
                _ => Err(status_err(c, &m, path)),
            },
            _ => Err(Error::Format("SFTP: unexpected reply".into())),
        }
    }

    fn mkdir_all(conn: &mut Conn, path: &str) -> Result<()> {
        let mut cur = String::new();
        for (i, part) in path.split('/').enumerate() {
            if i > 0 || path.starts_with('/') {
                cur.push('/');
            }
            cur.push_str(part);
            if part.is_empty() || part == "." {
                continue;
            }
            if !Self::lstat(conn, &cur)?.is_some_and(|a| a.is_dir()) {
                Self::mkdir(conn, &cur)?;
            }
        }
        Ok(())
    }

    fn read_dir(conn: &mut Conn, path: &str) -> Result<Option<Vec<(String, Attrs)>>> {
        let mut b = Vec::new();
        put_str(&mut b, path.as_bytes());
        let handle = match conn.call(FXP_OPENDIR, &b)? {
            Reply::Handle(h) => h,
            Reply::Status(FX_NO_SUCH_FILE, _) => return Ok(None),
            Reply::Status(c, m) => return Err(status_err(c, &m, path)),
            _ => return Err(Error::Format("SFTP: unexpected reply".into())),
        };
        let mut out = Vec::new();
        let res = loop {
            let mut b = Vec::new();
            put_str(&mut b, &handle);
            match conn.call(FXP_READDIR, &b) {
                Ok(Reply::Name(v)) => out.extend(v.into_iter().filter(|(n, _)| n != "." && n != "..")),
                Ok(Reply::Status(FX_EOF, _)) => break Ok(()),
                Ok(Reply::Status(c, m)) => break Err(status_err(c, &m, path)),
                Ok(_) => break Err(Error::Format("SFTP: unexpected reply".into())),
                Err(e) => break Err(e),
            }
        };
        let _ = Self::close(conn, &handle);
        res.map(|()| Some(out))
    }

    fn read_file(conn: &mut Conn, path: &str) -> Result<Vec<u8>> {
        let h = Self::open(conn, path, PF_READ)?;
        let mut data = Vec::new();
        let res = loop {
            let mut b = Vec::new();
            put_str(&mut b, &h);
            b.extend_from_slice(&(data.len() as u64).to_be_bytes());
            put_u32(&mut b, CHUNK as u32);
            match conn.call(FXP_READ, &b) {
                Ok(Reply::Data(d)) if !d.is_empty() => {
                    data.extend_from_slice(&d);
                    if data.len() as u64 > MAX_FILE_SIZE {
                        break Ok(());
                    }
                }
                Ok(Reply::Data(_)) | Ok(Reply::Status(FX_EOF, _)) => break Ok(()),
                Ok(Reply::Status(c, m)) => break Err(status_err(c, &m, path)),
                Ok(_) => break Err(Error::Format("SFTP: unexpected reply".into())),
                Err(e) => break Err(e),
            }
        };
        let _ = Self::close(conn, &h);
        res.map(|()| data)
    }

    fn write_file(conn: &mut Conn, path: &str, bytes: &[u8]) -> Result<()> {
        let h = Self::open(conn, path, PF_WRITE | PF_CREAT | PF_EXCL)?;
        let mut res = Ok(());
        for (i, chunk) in bytes.chunks(CHUNK).enumerate() {
            let mut b = Vec::new();
            put_str(&mut b, &h);
            b.extend_from_slice(&((i * CHUNK) as u64).to_be_bytes());
            put_str(&mut b, chunk);
            res = conn.call(FXP_WRITE, &b).and_then(|r| Self::status_ok(r, path));
            if res.is_err() {
                break;
            }
        }
        let closed = Self::close(conn, &h);
        res.and(closed)
    }

    fn remove(conn: &mut Conn, path: &str) -> Result<()> {
        let mut b = Vec::new();
        put_str(&mut b, path.as_bytes());
        match conn.call(FXP_REMOVE, &b)? {
            Reply::Status(FX_OK | FX_NO_SUCH_FILE, _) => Ok(()),
            Reply::Status(c, m) => Err(status_err(c, &m, path)),
            _ => Err(Error::Format("SFTP: unexpected reply".into())),
        }
    }
}

impl Backend for Sftp {
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let p = self.path(dir);
        self.with(|c| {
            let entries = Self::read_dir(c, &p)?.ok_or_else(|| Error::NotFound(format!("{dir}/ is missing in the store")))?;
            Ok(entries.into_iter().filter(|(_, a)| a.is_file()).map(|(n, _)| n).collect())
        })
    }

    fn get(&self, dir: &str, name: &str) -> Result<Fetched> {
        let p = self.path(&format!("{dir}/{name}"));
        self.with(|c| {
            let Some(a) = Self::lstat(c, &p)? else { return Ok(Fetched::Missing) };
            if !a.is_file() {
                return Ok(Fetched::Bad("not a regular file".into()));
            }
            if a.size.is_some_and(|s| s > MAX_FILE_SIZE) {
                return Ok(Fetched::Bad("file too large".into()));
            }
            match Self::read_file(c, &p) {
                Ok(d) if d.len() as u64 > MAX_FILE_SIZE => Ok(Fetched::Bad("file too large".into())),
                Ok(d) => Ok(Fetched::Data(d)),
                Err(Error::NotFound(_)) => Ok(Fetched::Missing),
                Err(e @ (Error::Unreachable(_) | Error::Auth(_))) => Err(e),
                Err(e) => Ok(Fetched::Bad(e.to_string())),
            }
        })
    }

    fn exists(&self, dir: &str, name: &str) -> Result<bool> {
        let p = self.path(&format!("{dir}/{name}"));
        self.with(|c| Ok(Self::lstat(c, &p)?.is_some_and(|a| a.is_file())))
    }

    fn put_new(&self, dir: &str, name: &str, bytes: &[u8]) -> Result<bool> {
        let fin = self.path(&format!("{dir}/{name}"));
        let tmp = self.path(&format!("{dir}/.{name}.{}.tmp", crate::encoding::hex(&crate::crypto::random::<6>())));
        let created = self.with(|c| {
            if Self::lstat(c, &fin)?.is_some() {
                return Ok(false);
            }
            Self::write_file(c, &tmp, bytes).inspect_err(|_| {
                let _ = Self::remove(c, &tmp);
            })?;
            let mut b = Vec::new();
            put_str(&mut b, tmp.as_bytes());
            put_str(&mut b, fin.as_bytes());
            let r = c.call(FXP_RENAME, &b)?;
            let _ = Self::remove(c, &tmp);
            match r {
                Reply::Status(FX_OK, _) => Ok(true),
                // OpenSSH renames by hard link and refuses an existing target.
                Reply::Status(c2, m) => match Self::lstat(c, &fin)? {
                    Some(_) => Ok(false),
                    None => Err(status_err(c2, &m, &fin)),
                },
                _ => Err(Error::Format("SFTP: unexpected reply".into())),
            }
        })?;
        if created { Ok(true) } else { existing_matches(self, dir, name, bytes) }
    }

    fn delete(&self, dir: &str, name: &str) -> Result<()> {
        let p = self.path(&format!("{dir}/{name}"));
        self.with(|c| Self::remove(c, &p))
    }

    fn init(&self) -> Result<()> {
        let base = self.path("");
        self.with(|c| {
            match Self::read_dir(c, &base)? {
                Some(e) if !e.is_empty() => return Err(Error::invalid(format!("{base} is not empty"))),
                Some(_) => {}
                None => Self::mkdir_all(c, &base)?,
            }
            for d in DIRS {
                Self::mkdir(c, &self.path(d))?;
            }
            Ok(())
        })
    }

    fn open(&self) -> Result<()> {
        self.with(|c| {
            if !Self::lstat(c, &self.path("chain"))?.is_some_and(|a| a.is_dir()) {
                return Err(Error::NotFound(format!("no vault store at {}:{}", self.host, self.path(""))));
            }
            for d in DIRS {
                if !Self::lstat(c, &self.path(d))?.is_some_and(|a| a.is_dir()) {
                    Self::mkdir(c, &self.path(d))?;
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ssh_errors() {
        assert!(matches!(ssh_error("me@h: Permission denied (publickey).\n"), Error::Auth(_)));
        assert!(matches!(ssh_error("Host key verification failed.\n"), Error::Security(_)));
        assert!(matches!(ssh_error("ssh: Could not resolve hostname x: Name or service not known\n"), Error::Unreachable(_)));
    }

    #[test]
    fn paths() {
        let s = Sftp::new(None, "h".into(), None, String::new(), None).unwrap();
        assert_eq!(s.path(""), ".");
        assert_eq!(s.path("chain/x"), "chain/x");
        let s = Sftp::new(None, "h".into(), None, "/srv/v".into(), None).unwrap();
        assert_eq!(s.path("chain"), "/srv/v/chain");
    }
}
