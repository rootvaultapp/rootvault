//! SFTP store against OpenSSH's `sftp-server`, started through a stand-in for `ssh`
//! (`ROOTVAULT_SSH`). Its own test binary, because it sets an environment variable.
//! Skipped when `sftp-server` is not installed.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use common::*;
use rootvault_core::Error;
use rootvault_core::store::{Store, StoreSpec};

fn sftp_server() -> Option<&'static str> {
    ["/usr/lib/ssh/sftp-server", "/usr/lib/openssh/sftp-server", "/usr/libexec/sftp-server", "/usr/libexec/openssh/sftp-server"]
        .into_iter()
        .find(|p| Path::new(p).exists())
}

#[test]
fn sftp_store() {
    let Some(server) = sftp_server() else {
        eprintln!("skipped: sftp-server is not installed");
        return;
    };
    let env = Env::new();
    // A fake ssh that ignores its arguments and speaks SFTP on stdin/stdout. The
    // failing one behaves like ssh with a rejected key.
    let fake = env.path("fake-ssh");
    fs::write(&fake, format!("#!/bin/sh\nexec {server}\n")).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let denied = env.path("denied-ssh");
    fs::write(&denied, "#!/bin/sh\necho 'me@host: Permission denied (publickey).' >&2\nexit 255\n").unwrap();
    fs::set_permissions(&denied, fs::Permissions::from_mode(0o755)).unwrap();

    let files = env.path("remote/vaults/Remote");
    let spec = StoreSpec::parse(&format!("sftp://me@example.invalid:2222{}", files.display()), None).unwrap();

    // SAFETY: this test binary has a single test, so nothing reads the environment concurrently.
    unsafe { std::env::set_var("ROOTVAULT_SSH", &denied) };
    let e = Store::open(&spec).unwrap_err();
    assert!(matches!(e, Error::Auth(_)), "{e:?}");

    unsafe { std::env::set_var("ROOTVAULT_SSH", &fake) };
    assert!(matches!(Store::open(&spec).unwrap_err(), Error::NotFound(_)), "no store yet");
    scenario(&env, &spec, None, &files);
    // No temporary files are left behind.
    let leftovers: Vec<String> = walk(&files).into_iter().filter(|p| p.ends_with(".tmp")).collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}
