//! Makes the key that signs updates of the Windows app, and `latest.json` for a release
//! (`rootvault_core::update`). It is not part of any release and runs on every system.
//!
//! ```text
//! cargo run --release -p rootvault-core --example update_sign -- <command>
//!
//! keygen <key file>                       make a key; prints its public half
//! public <key file>…                      print the public halves again
//! manifest <installer> [<changes file>]   print the manifest of a release
//! sign <manifest> <latest.json> <key file>…   sign it, with two keys while they change
//! verify <latest.json> <public keys> [<installer>]   check it as the app does
//! ```
//!
//! The public halves go into `crates/rootvault-core/keys/windows-update.json`. A key file holds
//! the private half. It is read from the file only, never from an argument, and never printed.
//! Keep a copy of it somewhere safe and offline: without it, installed apps accept no update
//! any more.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use rootvault_core::crypto::{self, SigPublicKey, SigningKey};
use rootvault_core::error::{Error, Result};
use rootvault_core::{encoding, hlc, update};
use zeroize::Zeroizing;

/// In front of the key in its file, so that nobody mistakes it for something else.
const MARK: &str = "rootvault-update-private-key-v1:";
/// Windows 10, version 2004: the oldest the app is built for (windows/Directory.Build.props).
const MIN_WINDOWS: u32 = 19041;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    // ML-DSA keeps large values on the stack, more so in debug builds.
    let done = std::thread::scope(|s| std::thread::Builder::new().stack_size(32 << 20).spawn_scoped(s, || run(&arguments)).expect("cannot start a thread").join());
    match done {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(e)) => {
            eprintln!("update_sign: {e}");
            ExitCode::FAILURE
        }
        Err(_) => ExitCode::FAILURE,
    }
}

fn run(arguments: &[&str]) -> Result<()> {
    match *arguments {
        ["keygen", file] => {
            write_key(file.as_ref(), &crypto::random_key())?;
            print_public(&[file])
        }
        ["public", ref files @ ..] if !files.is_empty() => print_public(files),
        ["manifest", installer] => print_manifest(installer.as_ref(), None),
        ["manifest", installer, changes] => print_manifest(installer.as_ref(), Some(changes.as_ref())),
        ["sign", manifest, to, ref files @ ..] if !files.is_empty() => {
            let keys = files.iter().map(|f| read_key(f.as_ref())).collect::<Result<Vec<_>>>()?;
            fs::write(to, update::seal(&fs::read_to_string(manifest)?, &keys)?)?;
            println!("signed {to} with {} key(s)", keys.len());
            Ok(())
        }
        ["verify", envelope, keys] => verify(envelope.as_ref(), keys.as_ref(), None),
        ["verify", envelope, keys, installer] => verify(envelope.as_ref(), keys.as_ref(), Some(installer.as_ref())),
        _ => Err(Error::invalid("see the top of examples/update_sign.rs for the commands")),
    }
}

fn write_key(path: &Path, key: &crypto::Key) -> Result<()> {
    let mut options = OpenOptions::new();
    // Never over an existing key.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let text = Zeroizing::new(format!("{MARK}{}\n", *Zeroizing::new(encoding::b64(&key[..]))));
    file.write_all(text.as_bytes())?;
    Ok(file.sync_all()?)
}

fn read_key(path: &Path) -> Result<SigningKey> {
    let mut file = File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(Error::invalid(format!("others can read {} (mode {mode:o}). Run: chmod 600", path.display())));
        }
    }
    let mut text = Zeroizing::new(String::with_capacity(256));
    // Not the text in the error: it may be the key.
    let bad = || Error::invalid(format!("{} is not a key file of this tool", path.display()));
    file.read_to_string(&mut text).map_err(|_| bad())?;
    let bytes = Zeroizing::new(text.trim_end().strip_prefix(MARK).and_then(|k| encoding::unb64(k).ok()).ok_or_else(bad)?);
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(bytes[..].try_into().map_err(|_| bad())?);
    Ok(SigningKey::from_seed(&seed))
}

fn print_public(files: &[&str]) -> Result<()> {
    let keys: Vec<SigPublicKey> = files.iter().map(|f| Ok(read_key(f.as_ref())?.public().clone())).collect::<Result<_>>()?;
    println!("{}", serde_json::to_string_pretty(&keys).map_err(|e| Error::Format(e.to_string()))?);
    Ok(())
}

fn print_manifest(installer: &Path, changes: Option<&Path>) -> Result<()> {
    let file = installer.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
    let bad = || Error::invalid(format!("{file:?} is not named rootvault-setup-0.1.<build>.exe"));
    let version = file.strip_prefix("rootvault-setup-").and_then(|n| n.strip_suffix(".exe")).ok_or_else(bad)?.to_string();
    let build = version.strip_prefix("0.1.").and_then(|b| b.parse().ok()).ok_or_else(bad)?;
    let (size, sha256) = update::digest(File::open(installer)?)?;
    let changes = match changes {
        Some(path) => fs::read_to_string(path)?.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect(),
        None => vec![],
    };
    let manifest = update::Manifest { format: update::FORMAT, channel: update::CHANNEL.into(), version, build, file, size, sha256, min_windows: MIN_WINDOWS, published: hlc::now_millis() / 1000, changes };
    println!("{}", serde_json::to_string_pretty(&manifest).map_err(|e| Error::Format(e.to_string()))?);
    Ok(())
}

fn verify(envelope: &Path, keys: &Path, installer: Option<&Path>) -> Result<()> {
    let manifest = update::open(&fs::read(envelope)?, &update::parse_keys(&fs::read_to_string(keys)?)?)?;
    if let Some(installer) = installer
        && update::digest(File::open(installer)?)? != (manifest.size, manifest.sha256.clone())
    {
        return Err(Error::Security(format!("{} is not the installer the manifest names", installer.display())));
    }
    println!("good: {} ({} bytes)", manifest.file, manifest.size);
    Ok(())
}
