//! SSH keys: generation in OpenSSH format (Ed25519), fingerprints, and whether the
//! passphrase of an SSH key item belongs to its private key.
//!
//! A new private key is encrypted only when the item has a passphrase. Without one it is
//! written unencrypted: it lives inside the encrypted vault already.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use russh::keys::ssh_key::{self, Cipher, Kdf, PrivateKey};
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

/// Rounds of bcrypt-pbkdf for a new encrypted key, as `ssh-keygen` uses them.
const BCRYPT_ROUNDS: u32 = 24;

/// Generate a new Ed25519 key pair. The comment usually names the key ("alice@laptop").
/// The private key is encrypted with `passphrase` unless that is empty.
pub fn generate_ed25519(comment: &str, passphrase: &str) -> Result<SshKeyPair> {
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

    if !passphrase.is_empty() {
        let failed = |e: ssh_key::Error| Error::Format(format!("cannot encrypt the SSH key: {e}"));
        let kdf = Kdf::Bcrypt { salt: crate::crypto::random::<16>().to_vec(), rounds: BCRYPT_ROUNDS };
        let checkint = u32::from_be_bytes(crate::crypto::random::<4>());
        let key = PrivateKey::from_bytes(&body).map_err(failed)?;
        let key = key.encrypt_with(Cipher::Aes256Ctr, kdf, checkint, passphrase).map_err(failed)?;
        body = key.to_bytes().map_err(failed)?;
    }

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

/// What does not fit between a private key and the passphrase stored with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyProblem {
    /// There is a passphrase, but the key is not encrypted.
    NotEncrypted,
    /// The key is encrypted, but there is no passphrase.
    PassphraseMissing,
    /// The passphrase does not open the key.
    WrongPassphrase,
}

impl KeyProblem {
    /// A short heading for a question before saving.
    pub fn title(self) -> &'static str {
        match self {
            KeyProblem::NotEncrypted => "This key has no passphrase",
            KeyProblem::PassphraseMissing => "The passphrase is missing",
            KeyProblem::WrongPassphrase => "The passphrase does not fit the key",
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            KeyProblem::NotEncrypted => {
                "The private key is not encrypted, so the passphrase in this item does not protect it and is never asked for."
            }
            KeyProblem::PassphraseMissing => "The private key is encrypted. Without its passphrase nobody can use it.",
            KeyProblem::WrongPassphrase => "The private key cannot be opened with the passphrase in this item.",
        }
    }
}

/// Whether `passphrase` belongs to `private_key`. `None` when they fit, when there is no
/// private key, and when the key's format is unknown or too costly to try. Slow for an
/// encrypted key (its key derivation), so not for a user interface's own thread.
pub fn passphrase_problem(private_key: &str, passphrase: &str) -> Option<KeyProblem> {
    let encrypted = match read_private(private_key)? {
        Private::Plain => return (!passphrase.is_empty()).then_some(KeyProblem::NotEncrypted),
        Private::Encrypted(e) => e,
    };
    if passphrase.is_empty() {
        return Some(KeyProblem::PassphraseMissing);
    }
    (encrypted.opens(passphrase) == Some(false)).then_some(KeyProblem::WrongPassphrase)
}

enum Private {
    Plain,
    Encrypted(Encrypted),
}

/// An encrypted private key by its file format.
enum Encrypted {
    OpenSsh(Zeroizing<Vec<u8>>),
    /// `-----BEGIN ENCRYPTED PRIVATE KEY-----`
    Pkcs8(Zeroizing<Vec<u8>>),
    /// `DEK-Info` in the headers of an old OpenSSL file: cipher, IV and data.
    Pem { cipher: String, iv: Vec<u8>, data: Zeroizing<Vec<u8>> },
    Putty(Zeroizing<String>),
}

/// Recognize a private key. Line ends and spaces around the lines do not matter.
fn read_private(text: &str) -> Option<Private> {
    let text = Zeroizing::new(text.replace("\r\n", "\n").replace('\r', "\n"));
    let text = text.trim();
    if text.starts_with("PuTTY-User-Key-File-") {
        let encryption = text.lines().find_map(|l| l.trim().strip_prefix("Encryption:"))?;
        return Some(match encryption.trim() {
            "none" => Private::Plain,
            _ => Private::Encrypted(Encrypted::Putty(Zeroizing::new(text.to_string()))),
        });
    }
    let (kind, rest) = text.split_once("-----BEGIN ")?.1.split_once("-----")?;
    let body = rest.split_once("-----END ")?.0;
    let mut data = Zeroizing::new(String::with_capacity(body.len()));
    let mut dek = None;
    for line in body.lines() {
        match line.split_once(':') {
            Some((name, value)) if name.trim() == "DEK-Info" => dek = Some(value.trim()),
            Some(_) => {}
            None => data.extend(line.split_whitespace()),
        }
    }
    let data = Zeroizing::new(STANDARD.decode(data.as_bytes()).ok()?);
    match kind {
        "OPENSSH PRIVATE KEY" => {
            let mut rest = data.strip_prefix(b"openssh-key-v1\0")?;
            Some(match take_string(&mut rest)? {
                b"none" => Private::Plain,
                _ => Private::Encrypted(Encrypted::OpenSsh(data)),
            })
        }
        "ENCRYPTED PRIVATE KEY" => Some(Private::Encrypted(Encrypted::Pkcs8(data))),
        _ if !kind.ends_with("PRIVATE KEY") => None,
        _ => match dek {
            None => Some(Private::Plain),
            Some(dek) => {
                let (cipher, iv) = dek.split_once(',')?;
                Some(Private::Encrypted(Encrypted::Pem { cipher: cipher.trim().to_string(), iv: unhex(iv.trim())?, data }))
            }
        },
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = s.chars().map(|c| c.to_digit(16).map(|d| d as u8)).collect();
    Some(digits?.chunks(2).map(|p| p[0] << 4 | p.get(1).copied().unwrap_or(0)).collect())
}

/// The key comes from the clipboard or another device: settings beyond these would keep
/// the app busy for minutes, so such a key is not tried.
const MAX_BCRYPT_ROUNDS: u32 = 2_000;
const MAX_PBKDF2_ROUNDS: u32 = 20_000_000;
const MAX_ARGON2_KIB: u64 = 1 << 20;
const MAX_ARGON2_PASSES: u64 = 100;

impl Encrypted {
    /// Whether `passphrase` opens the key; `None` when that cannot be told.
    fn opens(&self, passphrase: &str) -> Option<bool> {
        match self {
            Encrypted::OpenSsh(data) => {
                let key = PrivateKey::from_bytes(data).ok()?;
                if matches!(key.kdf(), Kdf::Bcrypt { rounds, .. } if *rounds > MAX_BCRYPT_ROUNDS) {
                    return None;
                }
                if key.cipher() == Cipher::TdesCbc {
                    return None; // not built in
                }
                match key.decrypt(passphrase) {
                    Ok(_) => Some(true),
                    Err(ssh_key::Error::Crypto) => Some(false),
                    Err(_) => None,
                }
            }
            Encrypted::Pkcs8(data) => {
                use pkcs8::EncryptedPrivateKeyInfoRef;
                let key = EncryptedPrivateKeyInfoRef::try_from(data.as_slice()).ok()?;
                let kdf = &key.encryption_algorithm.pbes2()?.kdf;
                if kdf.pbkdf2().is_some_and(|k| k.iteration_count > MAX_PBKDF2_ROUNDS) {
                    return None;
                }
                match key.decrypt(passphrase) {
                    Ok(_) => Some(true),
                    // Decrypted to something that is no key, or the padding is wrong.
                    Err(pkcs8::Error::Asn1(_)) => Some(false),
                    Err(pkcs8::Error::EncryptedPrivateKey(pkcs8::pkcs5::Error::DecryptFailed)) => Some(false),
                    Err(_) => None,
                }
            }
            Encrypted::Pem { cipher, iv, data } => open_pem(cipher, iv, data, passphrase),
            Encrypted::Putty(text) => {
                let number = |name: &str| {
                    let line = text.lines().find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(':'));
                    line.map(|v| v.trim().parse::<u64>().unwrap_or(u64::MAX)).unwrap_or(0)
                };
                if number("Argon2-Memory") > MAX_ARGON2_KIB || number("Argon2-Passes") > MAX_ARGON2_PASSES {
                    return None;
                }
                match PrivateKey::from_ppk(text.as_str(), Some(passphrase.to_string())) {
                    Ok(_) => Some(true),
                    // The type of this error is private to the library.
                    Err(e @ ssh_key::Error::Ppk(_)) if e.to_string().ends_with("incorrect MAC") => Some(false),
                    Err(_) => None,
                }
            }
        }
    }
}

/// The old OpenSSL file encryption: one round of MD5 over passphrase and salt, AES-CBC.
/// The right passphrase leaves a DER sequence of exactly the data's length.
fn open_pem(cipher: &str, iv: &[u8], data: &[u8], passphrase: &str) -> Option<bool> {
    use aes::cipher::block_padding::Pkcs7;
    use aes::cipher::{BlockModeDecrypt, KeyIvInit};

    let salt = iv.get(..8).filter(|_| iv.len() == 16)?;
    let mut key = Zeroizing::new([0u8; 32]);
    let mut last = Zeroizing::new([0u8; 16]);
    for (i, part) in key.chunks_mut(16).enumerate() {
        let mut h = md5::Context::new();
        if i > 0 {
            h.consume(last.as_slice());
        }
        h.consume(passphrase.as_bytes());
        h.consume(salt);
        last.copy_from_slice(&h.finalize().0);
        part.copy_from_slice(last.as_slice());
    }
    let mut data = Zeroizing::new(data.to_vec());
    let plain = match cipher {
        "AES-128-CBC" => cbc::Decryptor::<aes::Aes128>::new_from_slices(&key[..16], iv).ok()?.decrypt_padded::<Pkcs7>(&mut data),
        "AES-192-CBC" => cbc::Decryptor::<aes::Aes192>::new_from_slices(&key[..24], iv).ok()?.decrypt_padded::<Pkcs7>(&mut data),
        "AES-256-CBC" => cbc::Decryptor::<aes::Aes256>::new_from_slices(&key[..], iv).ok()?.decrypt_padded::<Pkcs7>(&mut data),
        _ => return None,
    };
    Some(plain.is_ok_and(is_der_sequence))
}

fn is_der_sequence(b: &[u8]) -> bool {
    let (len, head) = match b {
        [0x30, n @ 0..=0x7f, ..] => (usize::from(*n), 2),
        [0x30, 0x81, n, ..] => (usize::from(*n), 3),
        [0x30, 0x82, a, b, ..] => (usize::from(u16::from_be_bytes([*a, *b])), 4),
        _ => return false,
    };
    b.len() == head + len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_is_consistent() {
        let k = generate_ed25519("alice@laptop", "").unwrap();
        assert!(k.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        assert!(k.public_key.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA") && k.public_key.ends_with(" alice@laptop"));
        assert_eq!(fingerprint(&k.public_key).unwrap(), k.fingerprint);
        assert!(fingerprint("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAA").is_err());
        assert!(generate_ed25519("a\nb", "").is_err());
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
        let k = generate_ed25519("test@rootvault", "").unwrap();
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

    #[test]
    fn a_passphrase_encrypts_the_new_key() {
        let k = generate_ed25519("alice@laptop", " pass phrase ").unwrap();
        assert_eq!(fingerprint(&k.public_key).unwrap(), k.fingerprint);
        assert_eq!(passphrase_problem(&k.private_key, " pass phrase "), None);
        assert_eq!(passphrase_problem(&k.private_key, "pass phrase"), Some(KeyProblem::WrongPassphrase));
        assert_eq!(passphrase_problem(&k.private_key, ""), Some(KeyProblem::PassphraseMissing));
        // As text boxes and other files hand it over.
        assert_eq!(passphrase_problem(&k.private_key.replace('\n', "\r"), " pass phrase "), None);
        assert_eq!(passphrase_problem(&format!("\n  {}", k.private_key.replace('\n', "\r\n  ")), "x"), Some(KeyProblem::WrongPassphrase));

        let k = generate_ed25519("alice@laptop", "").unwrap();
        assert_eq!(passphrase_problem(&k.private_key, ""), None);
        assert_eq!(passphrase_problem(&k.private_key, "x"), Some(KeyProblem::NotEncrypted));
    }

    #[test]
    fn unknown_text_is_no_problem() {
        let k = generate_ed25519("a", "secret").unwrap();
        for text in ["", "   ", "my key", "ssh-ed25519 AAAA", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----\n!!\n-----END OPENSSH PRIVATE KEY-----", &k.private_key[..200]] {
            assert_eq!(passphrase_problem(text, "x"), None, "{text}");
            assert_eq!(passphrase_problem(text, ""), None, "{text}");
        }
    }

    /// A key whose derivation would take hours is not tried.
    #[test]
    fn costly_keys_are_not_tried() {
        let k = generate_ed25519("a", "secret").unwrap();
        let b64: String = k.private_key.lines().filter(|l| !l.starts_with('-')).collect();
        let mut raw = STANDARD.decode(b64).unwrap();
        // magic, "aes256-ctr", "bcrypt", options (16-byte salt, rounds)
        let at = 15 + 4 + 10 + 4 + 6 + 4 + 4 + 16;
        assert_eq!(raw[at..at + 4], BCRYPT_ROUNDS.to_be_bytes());
        raw[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        let pem = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", STANDARD.encode(raw));
        assert_eq!(passphrase_problem(&pem, "secret"), None);
        assert_eq!(passphrase_problem(&pem, ""), Some(KeyProblem::PassphraseMissing));
    }

    /// A PuTTY file (version 2) as PuTTYgen writes it.
    fn putty_file(passphrase: &str) -> String {
        use aes::cipher::block_padding::NoPadding;
        use aes::cipher::{BlockModeEncrypt, KeyIvInit};
        use hmac::{Hmac, KeyInit, Mac};
        use sha1::Sha1;
        let sha = |parts: &[&[u8]]| parts.iter().fold(Sha1::new(), |h, p| h.chain_update(p)).finalize().to_vec();
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let public = public_blob(&key.verifying_key().to_bytes());
        let mut private = Vec::new();
        put_string(&mut private, &key.to_bytes());
        private.resize(private.len().next_multiple_of(16), 0);
        let encryption = if passphrase.is_empty() { "none" } else { "aes256-cbc" };
        let mut signed = Vec::new();
        for part in [b"ssh-ed25519".as_slice(), encryption.as_bytes(), b"test", &public, &private] {
            put_string(&mut signed, part);
        }
        let mut mac = Hmac::<Sha1>::new_from_slice(&sha(&[b"putty-private-key-file-mac-key", passphrase.as_bytes()])).unwrap();
        mac.update(&signed);
        let mac: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        if !passphrase.is_empty() {
            let aes_key = [sha(&[&[0; 4], passphrase.as_bytes()]), sha(&[&[0, 0, 0, 1], passphrase.as_bytes()])].concat();
            let n = private.len();
            cbc::Encryptor::<aes::Aes256>::new_from_slices(&aes_key[..32], &[0; 16]).unwrap()
                .encrypt_padded::<NoPadding>(&mut private, n).unwrap();
        }
        let (public, private) = (STANDARD.encode(public), STANDARD.encode(private));
        format!(
            "PuTTY-User-Key-File-2: ssh-ed25519\nEncryption: {encryption}\nComment: test\nPublic-Lines: 2\n{}\n{}\nPrivate-Lines: 1\n{private}\nPrivate-MAC: {mac}\n",
            &public[..64], &public[64..]
        )
    }

    #[test]
    fn putty_keys_are_checked() {
        let ppk = putty_file("secret");
        assert_eq!(passphrase_problem(&ppk, "secret"), None);
        assert!(PrivateKey::from_ppk(&ppk, Some("secret".into())).is_ok());
        assert_eq!(passphrase_problem(&ppk, "Secret"), Some(KeyProblem::WrongPassphrase));
        assert_eq!(passphrase_problem(&ppk, ""), Some(KeyProblem::PassphraseMissing));
        assert_eq!(passphrase_problem(&putty_file(""), ""), None);
        assert_eq!(passphrase_problem(&putty_file(""), "x"), Some(KeyProblem::NotEncrypted));
    }

    /// SHA-1 and 3DES, which older programs encrypt keys with. Made with `openssl pkcs8 -topk8`
    /// for this test.
    #[test]
    fn older_encryptions_are_checked() {
        for (name, body) in [
            ("AES and SHA-1", "MIGVMFEGCSqGSIb3DQEFDTBEMCMGCSqGSIb3DQEFDDAWBBAHLbQcEmX3zNH8QtvAiq6sAgIIADAdBglghkgBZQMEAQIEEMjl5Qb+kk2urCvfle76I/cEQOBKvfFbwuQCzOJWlvgfy1D9I3P2Tnpw7FMkEf4+v9Nuuf7OWzowt9y1yPwxxiMOahfrqijxB3EeJ6LOFIW1w7U="),
            ("3DES and SHA-256", "MIGSMFYGCSqGSIb3DQEFDTBJMDEGCSqGSIb3DQEFDDAkBBCpfShwp+zB0OdzGCbCanEgAgIIADAMBggqhkiG9w0CCQUAMBQGCCqGSIb3DQMHBAjdBaHJu/KY9QQ40QRdaMeeGX9lra/XFS1fxVcKnL8nDs8iWrl/sxY8vI+MIb6uhYcMB7UbShjyUGkGLS1wLoIROsI="),
            ("3DES and SHA-1", "MIGEMEgGCSqGSIb3DQEFDTA7MCMGCSqGSIb3DQEFDDAWBBB5+rDnKM6qc19uA4+73crsAgIIADAUBggqhkiG9w0DBwQIA0xMhBh2lQMEOF1N/HPEGwDamEbs5Yjr3gATGOnqPyDaDH8MrIg2mwy+9oDfm+xeo1cyyi0iAS2Dm0rKX8mKrKCq"),
        ] {
            let key = format!("-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}\n-----END ENCRYPTED PRIVATE KEY-----\n");
            assert_eq!(passphrase_problem(&key, "secret"), None, "{name}");
            for i in 0..20 {
                assert_eq!(passphrase_problem(&key, &format!("wrong {i}")), Some(KeyProblem::WrongPassphrase), "{name}");
            }
        }
    }

    /// Keys of every kind and file format that `ssh-keygen` writes.
    #[test]
    fn openssh_keys_are_checked() {
        if std::process::Command::new("ssh-keygen").arg("-?").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        for kind in ["ed25519", "rsa", "ecdsa"] {
            for format in ["RFC4716", "PKCS8", "PEM"] {
                if kind == "ed25519" && format != "RFC4716" {
                    continue; // ssh-keygen has no other format for these
                }
                for pass in ["", "tö pass"] {
                    let path = dir.path().join(format!("{kind}-{format}-{}", pass.len()));
                    let out = std::process::Command::new("ssh-keygen")
                        .args(["-q", "-t", kind, "-m", format, "-a", "1", "-N", pass, "-f"])
                        .arg(&path).output().unwrap();
                    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
                    let key = std::fs::read_to_string(&path).unwrap();
                    let what = format!("{kind} {format} {pass:?} {}", key.lines().next().unwrap());
                    if pass.is_empty() {
                        assert_eq!(passphrase_problem(&key, ""), None, "{what}");
                        assert_eq!(passphrase_problem(&key, "x"), Some(KeyProblem::NotEncrypted), "{what}");
                    } else {
                        assert_eq!(passphrase_problem(&key, pass), None, "{what}");
                        assert_eq!(passphrase_problem(&key, ""), Some(KeyProblem::PassphraseMissing), "{what}");
                        for i in 0..20 {
                            assert_eq!(passphrase_problem(&key, &format!("wrong {i}")), Some(KeyProblem::WrongPassphrase), "{what}");
                        }
                    }
                }
            }
        }
    }

    /// `ssh-keygen` opens our encrypted keys with their passphrase.
    #[test]
    fn openssh_opens_an_encrypted_key() {
        if std::process::Command::new("ssh-keygen").arg("-?").output().is_err() {
            return;
        }
        let k = generate_ed25519("test@rootvault", "secret").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, k.private_key.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let derive = |pass: &str| std::process::Command::new("ssh-keygen").args(["-y", "-P", pass, "-f"]).arg(&path).output().unwrap();
        let out = derive("secret");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), k.public_key);
        assert!(!derive("other").status.success());
    }
}
