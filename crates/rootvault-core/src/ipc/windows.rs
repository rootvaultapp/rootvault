//! A named pipe that only this user can open.
//!
//! Who can connect: the pipe's access list names this user alone (the default list would let
//! everyone read), and clients on other computers are refused. Who can answer: any program
//! may create a pipe with our name while the app does not run, so a client checks that the
//! pipe belongs to its own user before it sends anything, and it never lets the server act
//! in its name (`SECURITY_IDENTIFICATION`).
//!
//! All transfers are overlapped. On a synchronous pipe handle, Windows runs one operation at
//! a time, so a thread waiting for a message would block another one that wants to write.

use std::cell::UnsafeCell;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::{EqualSid, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, SetEvent, WaitForMultipleObjects};

const PIPE_PREFIX: &str = r"\\.\pipe\";
/// The size of the pipe's buffers. A longer message is passed on in pieces.
const BUFFER: u32 = 64 * 1024;
/// How long [`Listener::bind`] waits for the connections of a listener that just stopped,
/// and [`Stream::connect`] for a listener that is busy with another client.
const PATIENCE: Duration = Duration::from_secs(2);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// The pipe for `path`. Pipes live in a namespace of their own: a path elsewhere (tests)
/// stands for a pipe whose name is derived from it.
fn pipe_name(path: &Path) -> Vec<u16> {
    let shown = path.to_string_lossy();
    if shown.starts_with(PIPE_PREFIX) {
        return wide(&shown);
    }
    let tag = blake3::hash(path.as_os_str().as_encoded_bytes()).to_hex();
    wide(&format!("{PIPE_PREFIX}rootvault-{}", &tag[..32]))
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// The last error of the calling thread as a Windows error code.
fn last_error() -> u32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

/// Take ownership of a handle from a call that returns null or `INVALID_HANDLE_VALUE` when
/// it fails.
fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle is valid, was just returned to us and nothing else closes it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// A manual-reset event, not set.
fn event() -> io::Result<OwnedHandle> {
    // SAFETY: null attributes and a null name are allowed.
    owned(unsafe { CreateEventW(null(), 1, 0, null()) })
}

/// Memory the security functions allocated with `LocalAlloc`.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a function that asks for LocalFree, or is null.
        unsafe { LocalFree(self.0) };
    }
}

/// The security identifier of the user this process runs as.
struct OwnUser {
    /// A `TOKEN_USER` followed by the identifier it points to (`u64` for its alignment).
    token_user: Vec<u64>,
}

impl OwnUser {
    fn new() -> io::Result<OwnUser> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the pseudo handle of this process is always valid; `token` is writable.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = owned(token)?;
        let mut len = 0u32;
        // SAFETY: a null buffer of length 0 only asks for the needed length.
        unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut len) };
        if (len as usize) < std::mem::size_of::<TOKEN_USER>() {
            return Err(io::Error::last_os_error());
        }
        let mut token_user = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: the buffer holds at least `len` bytes.
        if unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, token_user.as_mut_ptr().cast(), len, &mut len) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnUser { token_user })
    }

    fn sid(&self) -> PSID {
        // SAFETY: `new` filled the buffer with a TOKEN_USER; it is large enough and aligned.
        unsafe { (*self.token_user.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// The identifier in its text form (`S-1-5-…`).
    fn text(&self) -> io::Result<String> {
        let mut text: *mut u16 = null_mut();
        // SAFETY: the identifier is valid for the lifetime of `self`; `text` is writable.
        if unsafe { ConvertSidToStringSidW(self.sid(), &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _free = Local(text.cast());
        // SAFETY: on success `text` is a string that ends with a zero.
        let len = (0..).take_while(|i| unsafe { *text.add(*i) } != 0).count();
        // SAFETY: the `len` units before the zero belong to the string.
        Ok(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) }))
    }
}

pub(crate) fn own_user_id() -> io::Result<String> {
    OwnUser::new()?.text()
}

/// Create one instance of the pipe `name`. `first`: fail when the pipe exists already.
fn create(name: &[u16], first: bool) -> io::Result<OwnedHandle> {
    let user = own_user_id()?;
    // Owned by this user (an elevated program would otherwise create objects owned by the
    // administrators group), full access for this user, nobody else, nothing inherited.
    let sddl = wide(&format!("O:{user}D:P(A;;GA;;;{user})"));
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl` ends with a zero and `descriptor` is writable.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _free = Local(descriptor);
    let attributes = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor, bInheritHandle: 0 };
    let open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
    let mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY: `name` ends with a zero; `attributes` and the descriptor outlive the call.
    owned(unsafe { CreateNamedPipeW(name.as_ptr(), open, mode, PIPE_UNLIMITED_INSTANCES, BUFFER, BUFFER, 0, &attributes) })
}

/// Fail unless the pipe `handle` is owned by the user of this process. Only that user (or
/// an administrator) can create a pipe with this owner.
fn check_owner(handle: &OwnedHandle) -> io::Result<()> {
    let mut owner: PSID = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: the handle is open and the two out pointers are writable; the rest may be null.
    let r = unsafe { GetSecurityInfo(handle.as_raw_handle(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null_mut(), null_mut(), null_mut(), &mut descriptor) };
    if r != 0 {
        return Err(os_error(r));
    }
    let _free = Local(descriptor);
    let me = OwnUser::new()?;
    // SAFETY: both identifiers are valid; `owner` points into `descriptor`, freed later.
    if owner.is_null() || unsafe { EqualSid(owner, me.sid()) } == 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the pipe belongs to another user"));
    }
    Ok(())
}

struct Inner {
    /// `None` once the connection was shut down. A transfer holds the read lock until the
    /// system is done with its buffer.
    pipe: RwLock<Option<OwnedHandle>>,
    /// Set by [`Stream::shutdown`]: ends the transfers in progress.
    closed: OwnedHandle,
    /// Milliseconds, or `INFINITE`.
    read_timeout: AtomicU32,
    write_timeout: AtomicU32,
}

/// One end of a connection. Clones share the connection, its timeouts and its shutdown.
pub struct Stream(Arc<Inner>);

impl Stream {
    /// Connect to the pipe at `path`, if it belongs to the user of this process.
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Stream> {
        let name = pipe_name(path.as_ref());
        let deadline = Instant::now() + PATIENCE;
        loop {
            let flags = FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;
            // SAFETY: `name` ends with a zero; null attributes and template are allowed.
            match owned(unsafe { CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, null(), OPEN_EXISTING, flags, null_mut()) }) {
                Ok(pipe) => {
                    check_owner(&pipe)?;
                    return Stream::new(pipe);
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < deadline => {
                    // SAFETY: `name` ends with a zero. The result does not matter: the next
                    // round tries again until the deadline.
                    unsafe { WaitNamedPipeW(name.as_ptr(), 100) };
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Two connected streams (tests).
    pub fn pair() -> io::Result<(Stream, Stream)> {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|e| io::Error::other(e.to_string()))?;
        let tag: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = format!("{PIPE_PREFIX}rootvault-pair-{tag}");
        let listener = Listener::bind(&path)?;
        let a = Stream::connect(&path)?;
        Ok((a, listener.accept()?))
    }

    fn new(pipe: OwnedHandle) -> io::Result<Stream> {
        Ok(Stream(Arc::new(Inner { pipe: RwLock::new(Some(pipe)), closed: event()?, read_timeout: AtomicU32::new(INFINITE), write_timeout: AtomicU32::new(INFINITE) })))
    }

    pub fn try_clone(&self) -> io::Result<Stream> {
        Ok(Stream(self.0.clone()))
    }

    /// `None`: wait for ever. A read that takes longer fails with `TimedOut`.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.read_timeout.store(milliseconds(timeout), Ordering::Relaxed);
        Ok(())
    }

    /// `None`: wait for ever. A write that takes longer fails with `TimedOut`.
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.write_timeout.store(milliseconds(timeout), Ordering::Relaxed);
        Ok(())
    }

    /// Close the connection for every clone. Transfers in progress end, later reads return
    /// the end of the stream and later writes fail. A pipe has no half-closed state, so
    /// `how` makes no difference. The other end can still read what was written before.
    pub fn shutdown(&self, _how: Shutdown) -> io::Result<()> {
        // SAFETY: the event is open as long as `self`.
        if unsafe { SetEvent(self.0.closed.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // Waits for the transfers in progress, which the event just ended.
        *self.0.pipe.write().unwrap_or_else(PoisonError::into_inner) = None;
        Ok(())
    }

    /// Run one overlapped transfer to its end. `start` calls ReadFile or WriteFile with the
    /// given handle and OVERLAPPED; its buffer must stay valid until this returns.
    fn transfer(&self, timeout: &AtomicU32, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> i32) -> io::Result<usize> {
        let guard = self.0.pipe.read().unwrap_or_else(PoisonError::into_inner);
        let Some(pipe) = guard.as_ref() else { return Err(os_error(ERROR_PIPE_NOT_CONNECTED)) };
        let pipe = pipe.as_raw_handle();
        let done = event()?;
        // SAFETY: OVERLAPPED is plain data, for which all zeros is a valid value.
        let overlapped = UnsafeCell::new(OVERLAPPED { hEvent: done.as_raw_handle(), ..unsafe { std::mem::zeroed() } });
        let mut ended = None;
        if start(pipe, overlapped.get()) == 0 {
            let code = last_error();
            if code != ERROR_IO_PENDING {
                return Err(os_error(code));
            }
            let events = [done.as_raw_handle(), self.0.closed.as_raw_handle()];
            // SAFETY: both events are open for the whole call.
            let which = unsafe { WaitForMultipleObjects(2, events.as_ptr(), 0, timeout.load(Ordering::Relaxed)) };
            if which != WAIT_OBJECT_0 {
                ended = Some(match which {
                    WAIT_TIMEOUT => io::ErrorKind::TimedOut.into(),
                    w if w == WAIT_OBJECT_0 + 1 => os_error(ERROR_PIPE_NOT_CONNECTED),
                    _ => io::Error::last_os_error(),
                });
                // SAFETY: the handle is open and `overlapped` belongs to this transfer.
                unsafe { CancelIoEx(pipe, overlapped.get()) };
            }
        }
        let mut n = 0u32;
        // Always wait here, also after cancelling: until then the system may still write to
        // the buffer and to `overlapped`.
        // SAFETY: the handle is open and `overlapped` belongs to this transfer.
        if unsafe { GetOverlappedResult(pipe, overlapped.get(), &mut n, 1) } == 0 {
            let code = last_error();
            return Err(ended.unwrap_or_else(|| os_error(code)));
        }
        // It may have finished just before it was cancelled: then its bytes count.
        Ok(n as usize)
    }
}

fn milliseconds(timeout: Option<Duration>) -> u32 {
    // The largest value means "for ever"; a timeout never rounds down to "do not wait".
    timeout.map_or(INFINITE, |t| u32::try_from(t.as_millis()).unwrap_or(INFINITE - 1).clamp(1, INFINITE - 1))
}

impl Read for &Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `buf` is valid for `len` bytes and stays borrowed until `transfer` returns.
        let read = self.transfer(&self.0.read_timeout, |pipe, o| unsafe { ReadFile(pipe, buf.as_mut_ptr(), len, null_mut(), o) });
        match read {
            // The other end closed the pipe, or this end was shut down.
            Err(e) if e.raw_os_error().is_some_and(|c| [ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED, ERROR_NO_DATA].contains(&(c as u32))) => Ok(0),
            r => r,
        }
    }
}

impl Write for &Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // An empty write would look like the end of the stream to the reader.
        if buf.is_empty() {
            return Ok(0);
        }
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `buf` is valid for `len` bytes and stays borrowed until `transfer` returns.
        self.transfer(&self.0.write_timeout, |pipe, o| unsafe { WriteFile(pipe, buf.as_ptr(), len, null_mut(), o) })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The listening side: always one free instance of the pipe, so its name stays taken.
pub struct Listener {
    name: Vec<u16>,
    next: Mutex<Option<OwnedHandle>>,
}

impl Listener {
    /// Listen on `path`. Fails when a pipe of this name exists, whoever created it.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Listener> {
        let name = pipe_name(path.as_ref());
        let deadline = Instant::now() + PATIENCE;
        let first = loop {
            match create(&name, true) {
                // The name is taken. A listener that just stopped may still be closing its
                // last connections.
                Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                    if Instant::now() >= deadline {
                        return Err(io::Error::new(io::ErrorKind::AddrInUse, "another program uses this pipe name"));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                r => break r?,
            }
        };
        Ok(Listener { name, next: Mutex::new(Some(first)) })
    }

    /// Wait for the next connection. The access list lets in only this user.
    pub fn accept(&self) -> io::Result<Stream> {
        let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        let pipe = match next.take() {
            Some(p) => p,
            None => create(&self.name, false)?,
        };
        let connected = wait_for_client(&pipe);
        // Before `pipe` can be closed: the name must not become free in between.
        *next = create(&self.name, false).ok();
        connected?;
        Stream::new(pipe)
    }

    /// Nothing to do: a pipe disappears with its last handle.
    pub fn remove(_path: &Path) {}
}

fn wait_for_client(pipe: &OwnedHandle) -> io::Result<()> {
    let done = event()?;
    // SAFETY: OVERLAPPED is plain data, for which all zeros is a valid value.
    let overlapped = UnsafeCell::new(OVERLAPPED { hEvent: done.as_raw_handle(), ..unsafe { std::mem::zeroed() } });
    // SAFETY: the handle is open; `overlapped` stays valid until the wait below ends.
    if unsafe { ConnectNamedPipe(pipe.as_raw_handle(), overlapped.get()) } == 0 {
        match last_error() {
            ERROR_IO_PENDING => {}
            // The client was faster than this call.
            ERROR_PIPE_CONNECTED => return Ok(()),
            code => return Err(os_error(code)),
        }
    }
    let mut n = 0u32;
    // SAFETY: as above.
    if unsafe { GetOverlappedResult(pipe.as_raw_handle(), overlapped.get(), &mut n, 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let shown = |p: &str| String::from_utf16(&pipe_name(Path::new(p))).unwrap();
        assert_eq!(shown(r"\\.\pipe\rootvault-browser-1"), "\\\\.\\pipe\\rootvault-browser-1\0");
        let derived = shown(r"C:\temp\app.sock");
        assert!(derived.starts_with(r"\\.\pipe\rootvault-"));
        assert_ne!(derived, shown(r"C:\temp\other.sock"));
    }

    #[test]
    fn own_user() {
        assert!(OwnUser::new().unwrap().text().unwrap().starts_with("S-1-5-"));
    }

    /// Creating a pipe with a foreign owner needs a privilege, so this uses a file and a pipe
    /// of the system. The pipe lets everyone connect: only the owner check refuses it.
    #[test]
    fn foreign_owner_is_refused() {
        let system = std::env::var("SystemRoot").unwrap() + r"\System32\kernel32.dll";
        let file = std::fs::File::open(system).unwrap();
        assert_eq!(check_owner(&OwnedHandle::from(file)).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let e = Stream::connect(r"\\.\pipe\lsass").err().unwrap();
        assert_eq!((e.kind(), e.raw_os_error()), (io::ErrorKind::PermissionDenied, None), "{e}");
    }

    #[test]
    fn timeouts() {
        assert_eq!(milliseconds(None), INFINITE);
        assert_eq!(milliseconds(Some(Duration::ZERO)), 1);
        assert_eq!(milliseconds(Some(Duration::from_secs(5))), 5000);
        assert_eq!(milliseconds(Some(Duration::MAX)), INFINITE - 1);
    }
}
