//! Remote vault stores against local servers: `rclone serve webdav`, `rclone serve s3` and
//! `rclone serve sftp` (password login over the built-in SSH client).
//! A test is skipped (with a note) when rclone is not installed.

mod common;

use std::fs;

use common::*;
use rootvault_core::Error;
use rootvault_core::store::{self, Store, StoreAuth, StoreSpec};

#[test]
fn webdav_store() {
    if !have("rclone") {
        eprintln!("skipped: rclone is not installed");
        return;
    }
    let env = Env::new();
    let root = env.path("served");
    fs::create_dir_all(&root).unwrap();
    let (_server, port) = rclone(&["webdav", "--user", "u", "--pass", "secret"], &root);
    let auth = |pw: &str| Some(StoreAuth::Basic { user: "u".into(), password: pw.into() });
    // The base folder and its parent do not exist yet: init creates them.
    let spec = StoreSpec::parse(&format!("http://127.0.0.1:{port}/vaults/Remote"), auth("secret")).unwrap();
    let wrong = StoreSpec::parse(&spec.locator, auth("wrong")).unwrap();
    scenario(&env, &spec, Some(wrong), &root.join("vaults/Remote"));

    let missing = StoreSpec::parse(&format!("http://127.0.0.1:{port}/nothing"), auth("secret")).unwrap();
    assert!(matches!(Store::open(&missing).unwrap_err(), Error::NotFound(_)));
}

#[test]
fn sftp_password_store() {
    if !have("rclone") {
        eprintln!("skipped: rclone is not installed");
        return;
    }
    let env = Env::new();
    let root = env.path("served");
    fs::create_dir_all(&root).unwrap();
    // rclone keeps its generated host keys in its cache folder.
    let cache = env.path("rclone-cache");
    let (_server, port) =
        rclone(&["sftp", "--user", "u", "--pass", "secret", "--cache-dir", cache.to_str().unwrap()], &root);
    let locator = format!("sftp://u@127.0.0.1:{port}/vaults/Remote");
    let key = store::sftp_host_key(&locator).unwrap();
    assert!(key.fingerprint.starts_with("SHA256:"), "{key:?}");
    assert_eq!(store::ssh_fingerprint(&key.key).unwrap(), key.fingerprint);
    assert_eq!(store::sftp_host_key(&locator).unwrap(), key, "same key on the next connect");

    let auth = |pw: &str, host_key: &str| Some(StoreAuth::Ssh { host_key: host_key.into(), password: pw.into() });
    let spec = StoreSpec::parse(&locator, auth("secret", &key.key)).unwrap();
    let wrong = StoreSpec::parse(&locator, auth("wrong", &key.key)).unwrap();
    scenario(&env, &spec, Some(wrong), &root.join("vaults/Remote"));

    // Another server key than the pinned one: refused before the password is sent.
    let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let e = Store::open(&StoreSpec::parse(&locator, auth("secret", other)).unwrap()).unwrap_err();
    assert!(matches!(&e, Error::Security(m) if m.contains("host key")), "{e:?}");

    // No user in the address.
    let e = Store::open(&StoreSpec::parse(&format!("sftp://127.0.0.1:{port}/vaults/Remote"), auth("secret", &key.key)).unwrap())
        .unwrap_err();
    assert!(matches!(e, Error::Invalid(_)), "{e:?}");
}

/// The full scenario against `rclone serve s3`. Ignored by default because that server
/// slows down with every object it holds (minutes for this test); run it with
/// `cargo test -p rootvault-core --test remote_stores -- --ignored`.
#[test]
#[ignore = "slow: rclone serve s3 takes minutes"]
fn s3_store() {
    if !have("rclone") {
        eprintln!("skipped: rclone is not installed");
        return;
    }
    let env = Env::new();
    let root = env.path("served");
    fs::create_dir_all(root.join("bucket")).unwrap();
    let (_server, port) = rclone(&["s3", "--auth-key", "AKTEST,s3cret"], &root);
    let auth = |secret: &str| Some(StoreAuth::S3 { access_key: "AKTEST".into(), secret_key: secret.into(), session_token: None });
    let spec = StoreSpec::parse(&format!("s3://bucket/vaults/Remote?endpoint=http://127.0.0.1:{port}"), auth("s3cret")).unwrap();
    let wrong = StoreSpec::parse(&spec.locator, auth("wrong")).unwrap();
    scenario(&env, &spec, Some(wrong), &root.join("bucket/vaults/Remote"));
}

/// Single operations and errors (fast). The full two-device scenario is `s3_store`.
#[test]
fn s3_basics() {
    if !have("rclone") {
        eprintln!("skipped: rclone is not installed");
        return;
    }
    let env = Env::new();
    let root = env.path("served");
    fs::create_dir_all(root.join("bucket")).unwrap();
    let (_server, port) = rclone(&["s3", "--auth-key", "AKTEST,s3cret"], &root);
    let auth = |secret: &str| Some(StoreAuth::S3 { access_key: "AKTEST".into(), secret_key: secret.into(), session_token: None });
    let spec = StoreSpec::parse(&format!("s3://bucket/a b/v?endpoint=http://127.0.0.1:{port}"), auth("s3cret")).unwrap();
    assert!(matches!(Store::open(&spec).unwrap_err(), Error::NotFound(_)), "no store yet");
    let s = Store::init(&spec).unwrap();
    let block = s.write_block(0, b"genesis").unwrap();
    let id = s.write_snapshot(b"snap").unwrap();
    assert_eq!(s.write_snapshot(b"snap").unwrap(), id, "identical rewrite is fine");
    assert!(Store::init(&spec).is_err());
    let s = Store::open(&spec).unwrap();
    assert_eq!(s.block_names().unwrap(), [(0, block)]);
    assert_eq!(s.snapshot_ids().unwrap().0, [id]);
    assert_eq!(s.read_snapshot(&id).unwrap().unwrap(), b"snap");
    assert!(s.has_snapshot(&id).unwrap());
    let req = s.write_request(b"request").unwrap();
    assert_eq!(s.requests().unwrap().0.len(), 1);
    s.delete_request(&req).unwrap();
    assert!(s.requests().unwrap().0.is_empty());
    let found: Vec<_> = walk(&root);
    assert!(found.iter().any(|p| p.ends_with(&format!("a b/v/chain/0-{block}.blk"))), "keys map to files: {found:?}");

    let wrong = StoreSpec::parse(&spec.locator, auth("wrong")).unwrap();
    let e = Store::open(&wrong).unwrap_err();
    assert!(matches!(e, Error::Auth(_)), "{e:?}");
    let nobucket = StoreSpec::parse(&format!("s3://nobucket?endpoint=http://127.0.0.1:{port}"), auth("s3cret")).unwrap();
    assert!(matches!(Store::open(&nobucket).unwrap_err(), Error::NotFound(_)));
}
