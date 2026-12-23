//! SSH transport for the SFTP backend when the store login holds a password
//! (`StoreAuth::Ssh`, design.md §10): a pure-Rust client (`russh`), used where there is
//! no `ssh` program (Android) and for vaults whose login came from such a device.
//!
//! The server's host key is pinned in the login. It is never accepted silently: the
//! apps call [`host_key`] first, show the fingerprint, and store the key the user
//! confirmed. A different key later is a security error.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::{HashAlg, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// One SFTP packet read or written; longer means the connection is gone.
const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// A server's host key: the OpenSSH public key line (what gets pinned) and its
/// SHA-256 fingerprint as `ssh-keygen -l` prints it (what the user compares).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKey {
    pub key: String,
    pub fingerprint: String,
}

impl HostKey {
    fn of(key: &PublicKey) -> Result<HostKey> {
        let mut key = key.clone();
        key.set_comment("");
        let line = key.to_openssh().map_err(|e| Error::Format(format!("SSH host key: {e}")))?;
        Ok(HostKey { fingerprint: key.fingerprint(HashAlg::Sha256).to_string(), key: line.trim().to_string() })
    }
}

/// Fingerprint of a pinned key line, for messages and the apps' store details.
pub fn fingerprint(pinned: &str) -> Result<String> {
    let key = PublicKey::from_openssh(pinned.trim()).map_err(|e| Error::Format(format!("pinned SSH host key: {e}")))?;
    Ok(key.fingerprint(HashAlg::Sha256).to_string())
}

/// What the server's key check saw.
#[derive(Default)]
struct Seen {
    key: Option<PublicKey>,
}

struct Checker {
    /// `None`: only record the key and refuse the connection (probe).
    pinned: Option<PublicKey>,
    seen: Arc<Mutex<Seen>>,
}

impl client::Handler for Checker {
    type Error = russh::Error;

    async fn check_server_key(&mut self, server: &russh::keys::PublicKeyOrCertificate) -> std::result::Result<bool, Self::Error> {
        let key = match server {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            // A host certificate: pin the host's own key inside it, like a plain key.
            russh::keys::PublicKeyOrCertificate::Certificate(c) => PublicKey::new(c.public_key().clone(), ""),
        };
        let ok = self.pinned.as_ref().is_some_and(|p| p.key_data() == key.key_data());
        self.seen.lock().unwrap_or_else(|p| p.into_inner()).key = Some(key);
        Ok(ok)
    }
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::Unreachable(format!("cannot start the SSH client: {e}")))
}

fn config() -> Arc<client::Config> {
    Arc::new(client::Config { inactivity_timeout: None, ..Default::default() })
}

async fn tcp_connect(host: &str, port: u16, checker: Checker) -> std::result::Result<client::Handle<Checker>, Error> {
    // The locator keeps an IPv6 address in brackets, as in the URL.
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let fut = client::connect(config(), (bare, port), checker);
    match tokio::time::timeout(CONNECT_TIMEOUT, fut).await {
        Err(_) => Err(Error::Unreachable(format!("{host}:{port}: no answer within {} s", CONNECT_TIMEOUT.as_secs()))),
        Ok(Ok(h)) => Ok(h),
        // Refused by `check_server_key`; the caller looks at what it saw.
        Ok(Err(russh::Error::UnknownKey)) => Err(Error::Security(String::new())),
        Ok(Err(russh::Error::IO(e))) => Err(Error::Unreachable(format!("{host}:{port}: {e}"))),
        Ok(Err(e)) => Err(Error::Unreachable(format!("{host}:{port}: SSH: {e}"))),
    }
}

/// Connect without logging in and return the server's host key, for the user to check
/// before it is pinned.
pub fn host_key(host: &str, port: Option<u16>) -> Result<HostKey> {
    let rt = runtime()?;
    let seen = Arc::new(Mutex::new(Seen::default()));
    let port = port.unwrap_or(22);
    let res = rt.block_on(tcp_connect(host, port, Checker { pinned: None, seen: seen.clone() }));
    let key = seen.lock().unwrap_or_else(|p| p.into_inner()).key.take();
    let _in_runtime = rt.enter();
    match (res, key) {
        (_, Some(k)) => HostKey::of(&k),
        (Err(e), None) => Err(e),
        (Ok(_), None) => Err(Error::Format("SSH: the server sent no host key".into())),
    }
}

/// An open `sftp` subsystem channel; reads and writes block on its own runtime.
pub(super) struct SshPipe {
    rt: tokio::runtime::Runtime,
    /// `Some` until drop, which closes them inside the runtime (russh spawns a task
    /// for the channel close).
    open: Option<(russh::ChannelStream<client::Msg>, client::Handle<Checker>)>,
}

impl Drop for SshPipe {
    fn drop(&mut self) {
        let _in_runtime = self.rt.enter();
        drop(self.open.take());
    }
}

impl SshPipe {
    pub(super) fn connect(user: &str, host: &str, port: Option<u16>, password: &str, pinned: &str) -> Result<SshPipe> {
        let pinned_key =
            PublicKey::from_openssh(pinned.trim()).map_err(|e| Error::Format(format!("pinned SSH host key: {e}")))?;
        let rt = runtime()?;
        let seen = Arc::new(Mutex::new(Seen::default()));
        let port = port.unwrap_or(22);
        let password = Zeroizing::new(password.to_string());
        let checker = Checker { pinned: Some(pinned_key), seen: seen.clone() };
        let res = rt.block_on(async {
            let mut session = tcp_connect(host, port, checker).await?;
            login(&mut session, user, &password).await?;
            let channel = session.channel_open_session().await.map_err(|e| ssh_err(host, e))?;
            channel.request_subsystem(true, "sftp").await.map_err(|e| ssh_err(host, e))?;
            Ok::<_, Error>((session, channel.into_stream()))
        });
        match res {
            Ok((session, stream)) => Ok(SshPipe { rt, open: Some((stream, session)) }),
            Err(Error::Security(m)) if m.is_empty() => {
                let got = seen.lock().unwrap_or_else(|p| p.into_inner()).key.take();
                let got = got.map(|k| k.fingerprint(HashAlg::Sha256).to_string()).unwrap_or_else(|| "none".into());
                Err(Error::Security(format!(
                    "the host key of {host} changed (now {got}, pinned {}). Someone may be intercepting the \
                     connection; if the server was reinstalled, check the new key and pin it again (on Android: Settings → Storage → Server key)",
                    fingerprint(pinned).unwrap_or_default()
                )))
            }
            Err(e) => Err(e),
        }
    }

    fn stream(&mut self) -> (&tokio::runtime::Runtime, &mut russh::ChannelStream<client::Msg>) {
        (&self.rt, &mut self.open.as_mut().expect("open until drop").0)
    }

    pub(super) fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        let (rt, stream) = self.stream();
        rt.block_on(async {
            tokio::time::timeout(IO_TIMEOUT, async {
                stream.write_all(b).await?;
                stream.flush().await
            })
            .await
            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
        })
    }

    pub(super) fn read_exact(&mut self, b: &mut [u8]) -> std::io::Result<()> {
        let (rt, stream) = self.stream();
        rt.block_on(async {
            tokio::time::timeout(IO_TIMEOUT, stream.read_exact(b))
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
                .map(|_| ())
        })
    }
}

fn ssh_err(host: &str, e: russh::Error) -> Error {
    Error::Unreachable(format!("{host}: SSH: {e}"))
}

/// Password login; servers that ask through keyboard-interactive (PAM) get the same
/// password for each hidden prompt.
async fn login(session: &mut client::Handle<Checker>, user: &str, password: &str) -> Result<()> {
    let host = "SSH";
    let res = session.authenticate_password(user, password).await.map_err(|e| ssh_err(host, e))?;
    if res.success() {
        return Ok(());
    }
    let mut step = session
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await
        .map_err(|e| ssh_err(host, e))?;
    // Bound against a hostile server that keeps asking (untrusted input); three rounds
    // cover a password prompt plus notices.
    for _ in 0..3 {
        match step {
            client::KeyboardInteractiveAuthResponse::Success => return Ok(()),
            client::KeyboardInteractiveAuthResponse::Failure { .. } => break,
            client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = prompts.iter().map(|p| if p.echo { String::new() } else { password.to_string() }).collect();
                step = session.authenticate_keyboard_interactive_respond(answers).await.map_err(|e| ssh_err(host, e))?;
            }
        }
    }
    Err(Error::Auth(format!("the SFTP server refused the password for {user}")))
}
