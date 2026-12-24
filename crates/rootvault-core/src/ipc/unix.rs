//! A Unix socket in a directory only this user can open.

use std::io;
use std::os::unix::net::UnixListener;
use std::path::Path;

pub use std::os::unix::net::UnixStream as Stream;

/// The listening socket. Dropping it does not remove the socket file; see
/// [`Listener::remove`].
pub struct Listener(UnixListener);

impl Listener {
    /// Listen on `path`: its directory becomes 0700, the socket 0600. A socket file left by
    /// an app that ended without cleaning up is replaced, so check first with
    /// [`Stream::connect`] that nobody listens.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Listener> {
        use std::os::unix::fs::PermissionsExt;
        let path = path.as_ref();
        let dir = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no directory"))?;
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        Ok(Listener(listener))
    }

    /// Wait for the next connection. A peer that runs as another user is an error.
    pub fn accept(&self) -> io::Result<Stream> {
        let (stream, _) = self.0.accept()?;
        if peer_uid(&stream)? != own_uid() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(stream)
    }

    /// Remove the socket file at `path`.
    pub fn remove(path: &Path) {
        let _ = std::fs::remove_file(path);
    }
}

/// The user id of the process at the other end of a Unix socket.
fn peer_uid(s: &Stream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are valid for writing and `len` holds the size of `cred`.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

fn own_uid() -> u32 {
    // SAFETY: getuid has no preconditions and cannot fail.
    unsafe { libc::getuid() }
}
