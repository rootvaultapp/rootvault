//! SSH key generation in OpenSSH format (Ed25519).
//!
//! The private key is written unencrypted in the `openssh-key-v1` container: it lives
//! inside the encrypted vault, so a second passphrase layer would only add friction.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub struct SshKeyPair {
    /// `-----BEGIN OPENSSH PRIVATE KEY-----` block.
    pub private_key: Zeroizing<String>,
    /// `ssh-ed25519 AAAA… comment`
    pub public_key: String,
    /// `SHA256:…` as printed by `ssh-keygen -l`.
    pub fingerprint: String,
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn public_blob(pk: &[u8; 32]) -> Vec<u8> {
    let mut b = Vec::with_capacity(51);
    put_string(&mut b, b"ssh-ed25519");
    put_string(&mut b, pk);
    b
}

fn blob_fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

/// Generate a new Ed25519 key pair. The comment usually names the key ("alice@laptop").
pub fn generate_ed25519(comment: &str) -> Result<SshKeyPair> {
    if comment.contains(['\n', '\r']) {
        return Err(Error::invalid("the key comment must be a single line"));
    }
    let seed = Zeroizing::new(crate::crypto::random::<32>());
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let blob = public_blob(&pk);

    let check = crate::crypto::random::<4>();
    let mut private = Zeroizing::new(Vec::with_capacity(160));
    private.extend_from_slice(&check);
    private.extend_from_slice(&check);
    put_string(&mut private, b"ssh-ed25519");
    put_string(&mut private, &pk);
    let mut secret = Zeroizing::new([0u8; 64]);
    secret[..32].copy_from_slice(seed.as_ref());
    secret[32..].copy_from_slice(&pk);
    put_string(&mut private, secret.as_ref());
    put_string(&mut private, comment.as_bytes());
    let mut pad = 1u8;
    while private.len() % 8 != 0 {
        private.push(pad);
        pad += 1;
    }

    let mut body = Zeroizing::new(Vec::with_capacity(300));
    body.extend_from_slice(b"openssh-key-v1\0");
    put_string(&mut body, b"none");
    put_string(&mut body, b"none");
    put_string(&mut body, b"");
    body.extend_from_slice(&1u32.to_be_bytes());
    put_string(&mut body, &blob);
    put_string(&mut body, &private);

    let b64 = Zeroizing::new(STANDARD.encode(body.as_slice()));
    let mut pem = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

    let mut public_key = format!("ssh-ed25519 {}", STANDARD.encode(&blob));
    if !comment.trim().is_empty() {
        public_key.push(' ');
        public_key.push_str(comment.trim());
    }
    Ok(SshKeyPair { private_key: pem, public_key, fingerprint: blob_fingerprint(&blob) })
}

/// Read an SSH length-prefixed string and advance past it.
fn take_string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = input.split_at_checked(4)?;
    let len = u32::from_be_bytes(len.try_into().ok()?) as usize;
    let (value, rest) = rest.split_at_checked(len)?;
    *input = rest;
    Some(value)
}

fn valid_key_payload(kind: &str, mut data: &[u8]) -> bool {
    let mut field = || take_string(&mut data).filter(|s| !s.is_empty());
    let valid = match kind {
        "ssh-ed25519" => field().is_some_and(|key| key.len() == 32),
        "ssh-rsa" => field().is_some() && field().is_some(),
        "ssh-dss" => (0..4).all(|_| field().is_some()),
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            field() == Some(kind["ecdsa-sha2-".len()..].as_bytes()) && field().is_some()
        }
        "sk-ssh-ed25519@openssh.com" => {
            field().is_some_and(|key| key.len() == 32) && take_string(&mut data).is_some()
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            field() == Some(b"nistp256") && field().is_some() && take_string(&mut data).is_some()
        }
        // Certificates and extension algorithms have their own wire formats.
        _ => return !data.is_empty(),
    };
    valid && data.is_empty()
}

/// Fingerprint of a public key line (`<type> <base64> [comment]`), for keys the user pastes.
pub fn fingerprint(public_key: &str) -> Result<String> {
    let mut parts = public_key.split_whitespace();
    let (Some(kind), Some(b64)) = (parts.next(), parts.next()) else {
        return Err(Error::invalid("not an SSH public key line"));
    };
    let blob = if b64.ends_with('=') { STANDARD.decode(b64) } else { STANDARD_NO_PAD.decode(b64) }
        .map_err(|_| Error::invalid("the SSH public key is not valid base64"))?;
    let mut data = blob.as_slice();
    if take_string(&mut data) != Some(kind.as_bytes()) {
        return Err(Error::invalid("the SSH public key type does not match its data"));
    }
    if !valid_key_payload(kind, data) {
        return Err(Error::invalid("the SSH public key data is incomplete or malformed"));
    }
    Ok(blob_fingerprint(&blob))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_is_consistent() {
        let k = generate_ed25519("alice@laptop").unwrap();
        assert!(k.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        assert!(k.public_key.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA") && k.public_key.ends_with(" alice@laptop"));
        assert_eq!(fingerprint(&k.public_key).unwrap(), k.fingerprint);
        assert!(fingerprint("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAA").is_err());
        assert!(generate_ed25519("a\nb").is_err());
    }

    #[test]
    fn incomplete_ed25519_blobs_have_no_fingerprint() {
        let blob = public_blob(&[0x42; 32]);
        for len in [4, 15, 19, blob.len() - 1] {
            let line = format!("ssh-ed25519 {}", STANDARD.encode(&blob[..len]));
            assert!(fingerprint(&line).is_err());
        }
        let mut trailing = blob;
        trailing.push(0);
        let line = format!("ssh-ed25519 {}", STANDARD.encode(trailing));
        assert!(fingerprint(&line).is_err());
    }

    #[test]
    fn openssh_rsa_and_ecdsa_fingerprints_accept_unpadded_base64() {
        if std::process::Command::new("ssh-keygen").arg("-?").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        for kind in ["rsa", "ecdsa"] {
            let path = dir.path().join(kind);
            let generated = std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", kind, "-N", "", "-f"])
                .arg(&path).output().unwrap();
            assert!(generated.status.success(), "{}", String::from_utf8_lossy(&generated.stderr));
            let path = path.with_extension("pub");
            let source = std::fs::read_to_string(&path).unwrap();
            let output = std::process::Command::new("ssh-keygen")
                .args(["-l", "-f"]).arg(path).output().unwrap();
            assert!(output.status.success());
            let expected = String::from_utf8(output.stdout).unwrap();
            let expected = expected.split_whitespace().nth(1).unwrap();
            assert_eq!(fingerprint(&source).unwrap(), expected);
            let mut fields = source.split_whitespace();
            let normalized = format!("{} {}", fields.next().unwrap(), fields.next().unwrap().trim_end_matches('='));
            assert_eq!(fingerprint(&normalized).unwrap(), expected);
        }
    }

    /// Cross-check with OpenSSH when it is installed.
    #[test]
    fn openssh_accepts_the_key() {
        if std::process::Command::new("ssh-keygen").arg("-?").output().is_err() {
            return;
        }
        let k = generate_ed25519("test@rootvault").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_ed25519");
        std::fs::write(&path, k.private_key.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let out = std::process::Command::new("ssh-keygen").arg("-y").arg("-f").arg(&path).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let derived = String::from_utf8(out.stdout).unwrap();
        assert_eq!(derived.split_whitespace().take(2).collect::<Vec<_>>(), k.public_key.split_whitespace().take(2).collect::<Vec<_>>());
        let out = std::process::Command::new("ssh-keygen").arg("-l").arg("-f").arg(&path).output().unwrap();
        assert!(String::from_utf8(out.stdout).unwrap().contains(&k.fingerprint));
    }
}
