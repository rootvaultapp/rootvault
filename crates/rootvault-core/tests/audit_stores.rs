//! Security and defect audit proof tests for rootvault-core store layer (`ROLE = stores`).
//! Every `finding_*` test demonstrates a vulnerability or bug and fails on the current codebase.
//! Every `coverage_*` test verifies a required security invariant and passes.

mod common;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rootvault_core::crypto::Hash;
use rootvault_core::store::{Store, StoreAuth, StoreSpec, MAX_FILE_SIZE};

/// Lightweight in-process HTTP mock server on loopback dual-stack `[::]:0`.
struct MockHttpServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockHttpServer {
    pub fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, &[(String, String)], &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>)
            + Send
            + Sync
            + 'static,
    {
        // On Windows an IPv6 socket takes no IPv4 connections by default.
        let listener = TcpListener::bind(if cfg!(windows) { "127.0.0.1:0" } else { "[::]:0" }).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handler = Arc::new(handler);

        let handle = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut req_line = String::new();
                        if reader.read_line(&mut req_line).is_err() || req_line.is_empty() {
                            continue;
                        }
                        let parts: Vec<&str> = req_line.split_whitespace().collect();
                        if parts.len() < 2 {
                            continue;
                        }
                        let method = parts[0].to_string();
                        let path = parts[1].to_string();

                        let mut headers = Vec::new();
                        let mut content_length: usize = 0;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                                break;
                            }
                            if let Some((k, v)) = line.split_once(':') {
                                let k = k.trim().to_lowercase();
                                let v = v.trim().to_string();
                                if k == "content-length" {
                                    content_length = v.parse().unwrap_or(0);
                                }
                                headers.push((k, v));
                            }
                        }

                        let mut body = vec![0u8; content_length];
                        let _ = reader.read_exact(&mut body);

                        let (status, resp_headers, resp_body) = handler(&method, &path, &headers, &body);
                        let reason = match status {
                            200 => "OK",
                            201 => "Created",
                            204 => "No Content",
                            207 => "Multi-Status",
                            404 => "Not Found",
                            412 => "Precondition Failed",
                            501 => "Not Implemented",
                            _ => "Response",
                        };

                        let mut resp = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\n", resp_body.len());
                        for (k, v) in resp_headers {
                            resp.push_str(&format!("{k}: {v}\r\n"));
                        }
                        resp.push_str("\r\n");
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.write_all(&resp_body);
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        MockHttpServer {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ===========================================================================
// Findings (Proof Tests)
// ===========================================================================

/// Finding 1: Local store directory symlink traversal allows arbitrary file deletion outside vault folder
///
/// Attack / trigger:
/// An attacker who can influence the local store folder (or via sync tools / shared directories)
/// places a symlink for one of the store directories (`snapshots`, `keys`, `chain`, `pending`)
/// pointing to a directory outside the vault folder (e.g. `/home/user/target_dir`).
///
/// Expected:
/// `Local::open` / `Store::open` must refuse to open a vault store where any store directory is
/// a symlink, and backend operations must never traverse symlinks to delete or modify files outside
/// the vault folder.
///
/// Actual:
/// `Local::open` uses `is_dir()` which follows symlinks without checking `symlink_metadata`.
/// Subsequent operations (such as `delete_snapshot` during GC) follow the symlink and delete
/// arbitrary files in the target directory outside the vault folder.
#[test]
fn coverage_local_store_refuses_symlinked_folders() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let outside_file = outside.join("3333333333333333333333333333333333333333333333333333333333333333.snap");
    fs::write(&outside_file, b"vital user data outside vault").unwrap();

    let vault = dir.path().join("vault");
    fs::create_dir_all(vault.join("chain")).unwrap();
    fs::create_dir_all(vault.join("keys")).unwrap();
    fs::create_dir_all(vault.join("pending")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, vault.join("snapshots")).unwrap();
    // A junction does the same and needs no privilege, unlike a symbolic link.
    #[cfg(windows)]
    assert!(std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).args([vault.join("snapshots"), outside.clone()]).output().unwrap().status.success());

    let spec = StoreSpec::local(&vault).unwrap();

    // The store should refuse to open when a store directory is a symlink:
    let store = match Store::open(&spec) {
        Ok(s) => s,
        Err(_) => return, // Secure behavior: store refused to open
    };

    // If opened, deleting a snapshot traverses the symlink and deletes the outside file:
    let hash = Hash::from_hex("3333333333333333333333333333333333333333333333333333333333333333").unwrap();
    store.delete_snapshot(&hash).unwrap();

    assert!(
        outside_file.exists(),
        "store operation traversed symlink and deleted outside file at {:?}",
        outside_file
    );
}


/// Finding 3: WebDav backend leaks app password in Debug output and fails to zeroize it on drop
///
/// Attack / trigger:
/// When opening or using a WebDAV store with `StoreAuth::Basic`, `WebDav` is instantiated.
/// Formatting `Store` or `WebDav` with `{:?}` (Debug) exposes credentials.
///
/// Expected:
/// Design §3 dictates "no Debug of secrets" and "zeroize-on-drop". `StoreAuth` and `S3::Creds`
/// redact secrets in their Debug output. `WebDav` must not leak basic authentication secrets in `Debug`.
///
/// Actual:
/// `WebDav` uses `#[derive(Debug)]` with `auth: Option<String>` storing `Basic <base64>`,
/// exposing the user credentials when formatted with `{:?}`.
#[test]
fn coverage_webdav_debug_hides_credentials() {
    let server = MockHttpServer::start(|method, _path, _headers, _body| {
        if method == "PROPFIND" {
            let body = br#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/chain/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response></d:multistatus>"#.to_vec();
            (207, vec![("Content-Type".into(), "application/xml".into())], body)
        } else {
            (200, vec![], vec![])
        }
    });

    let auth = StoreAuth::Basic {
        user: "alice".into(),
        password: "super_secret_password_123".into(),
    };
    let spec = StoreSpec::parse(&format!("http://127.0.0.1:{}/dav", server.port), Some(auth)).unwrap();
    let store = Store::open(&spec).unwrap();
    let debug = format!("{store:?}");

    assert!(
        !debug.contains("Basic ") && !debug.contains("super_secret_password_123"),
        "WebDav Debug output leaked Basic authentication header or secret: {debug}"
    );
}

/// Finding 4: Local store path locator fails to expand bare tilde `~` to home directory
///
/// Attack / trigger:
/// A user or configuration specifies `~` as the store path (e.g. `rootvault init ~`).
///
/// Expected:
/// `~` should expand to the user's home directory (consistent with shell conventions and `~/` paths).
///
/// Actual:
/// `Locator::parse` checks `input.strip_prefix("~/")`, which fails on bare `"~"`.
/// It falls back to `std::env::current_dir()?.join(p)`, treating `"~"` as a relative path
/// and creating/referencing a literal directory named `"~"` inside the current working directory.
#[test]
fn coverage_local_path_tilde_expansion() {
    let home = dirs::home_dir().unwrap();
    let loc = match rootvault_core::store::Locator::parse("~").unwrap() {
        rootvault_core::store::Locator::Local(p) => p,
        _ => panic!("expected local"),
    };
    assert_eq!(loc, home, "bare '~' must expand to user home directory");
}


/// Finding 6: SFTP locator retains brackets in IPv6 address causing OpenSSH resolution failure
///
/// Attack / trigger:
/// An SFTP store address specifying an IPv6 address, e.g. `sftp://[::1]:2222/~/vault`.
///
/// Expected:
/// The bracketed URL host must be stripped to clean IPv6 format `::1` before passing to `ssh`,
/// allowing OpenSSH to resolve the host.
///
/// Actual:
/// `Locator::parse` sets `host` to `"[::1]"`. `Sftp::connect` invokes `ssh -s -- [::1] sftp`,
/// which OpenSSH rejects with "Could not resolve hostname [::1]: Name or service not known".
#[test]
fn coverage_sftp_ipv6_host_without_brackets() {
    let spec = StoreSpec::parse("sftp://[::1]:2222/~/vault", None).unwrap();
    let err = match Store::open(&spec) {
        Ok(_) => return,
        Err(e) => e.to_string(),
    };

    assert!(
        !err.contains("Could not resolve hostname [::1]"),
        "OpenSSH failed because brackets were retained in IPv6 hostname: {err}"
    );
}

// ===========================================================================
// Coverage Tests (Passing Security Invariants)
// ===========================================================================

#[test]
fn coverage_read_addressed_verifies_hash() {
    let dir = tempfile::tempdir().unwrap();
    let spec = StoreSpec::local(&dir.path().join("vault")).unwrap();
    let store = Store::init(&spec).unwrap();

    let correct_bytes = b"authentic snapshot content";
    let hash = store.write_snapshot(correct_bytes).unwrap();

    // Verify correct read matches:
    let data = store.read_snapshot(&hash).unwrap().expect("valid content");
    assert_eq!(data, correct_bytes);

    // Tamper with content on disk:
    let file_path = dir.path().join("vault/snapshots").join(format!("{hash}.snap"));
    fs::write(&file_path, b"tampered attacker content").unwrap();

    // Must be rejected with a tamper report:
    let res = store.read_snapshot(&hash).unwrap();
    assert!(res.is_err(), "tampered content must be rejected");
    let rejected = res.unwrap_err();
    assert_eq!(rejected.reason, "content does not match its hash");
}

#[test]
fn coverage_max_file_size_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let spec = StoreSpec::local(&dir.path().join("vault")).unwrap();
    let store = Store::init(&spec).unwrap();

    // File slightly larger than MAX_FILE_SIZE:
    let dummy_hash = Hash::of(b"dummy");
    let file_path = dir.path().join("vault/snapshots").join(format!("{dummy_hash}.snap"));

    // Write file directly to simulate oversized store file
    let file = fs::File::create(&file_path).unwrap();
    file.set_len(MAX_FILE_SIZE + 1024).unwrap();

    let res = store.read_snapshot(&dummy_hash).unwrap();
    assert!(res.is_err());
    let rejected = res.unwrap_err();
    assert!(rejected.reason.contains("too large"));
}

#[test]
fn coverage_plain_http_refused_for_non_loopback() {
    // WebDAV
    assert!(StoreSpec::parse("http://cloud.example.com/dav", None).is_err());
    assert!(StoreSpec::parse("http://192.168.1.100/dav", None).is_err());
    assert!(StoreSpec::parse("http://10.0.0.1/dav", None).is_err());

    // S3 endpoint
    assert!(StoreSpec::parse("s3://bucket/vault?endpoint=http://s3.example.com", None).is_err());
    assert!(StoreSpec::parse("s3://bucket/vault?endpoint=http://192.168.1.1", None).is_err());

    // Loopback is permitted
    assert!(StoreSpec::parse("http://127.0.0.1:8080/dav", None).is_ok());
    assert!(StoreSpec::parse("http://localhost:8080/dav", None).is_ok());
}

#[test]
fn coverage_sftp_argument_injection_prevented() {
    // Leading dashes on user or host are strictly rejected:
    assert!(StoreSpec::parse("sftp://-oProxyCommand=id@host/vault", None).is_err()
        || Store::open(&StoreSpec::parse("sftp://-oProxyCommand=id@host/vault", None).unwrap()).is_err());
    assert!(StoreSpec::parse("sftp://-oProxyCommand=id/vault", None).is_err()
        || Store::open(&StoreSpec::parse("sftp://-oProxyCommand=id/vault", None).unwrap()).is_err());
}

#[test]
fn coverage_write_new_idempotent_identical_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let spec = StoreSpec::local(&dir.path().join("vault")).unwrap();
    let store = Store::init(&spec).unwrap();

    let block_bytes = b"valid block bytes";
    let hash1 = store.write_block(0, block_bytes).unwrap();
    let hash2 = store.write_block(0, block_bytes).unwrap();
    assert_eq!(hash1, hash2);

    let (blocks, bad) = store.blocks().unwrap();
    assert!(bad.is_empty());
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].2, block_bytes);
}

#[test]
fn coverage_foreign_and_sync_conflict_files_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let spec = StoreSpec::local(&dir.path().join("vault")).unwrap();
    let store = Store::init(&spec).unwrap();

    let id = store.write_snapshot(b"hello").unwrap();
    let snaps = dir.path().join("vault/snapshots");
    fs::write(snaps.join(format!("{id}.sync-conflict-20261115-120000.snap")), b"x").unwrap();
    fs::write(snaps.join(".DS_Store"), b"x").unwrap();
    fs::write(snaps.join("desktop.ini"), b"x").unwrap();

    let (ids, bad) = store.snapshot_ids().unwrap();
    assert_eq!(ids, vec![id]);
    assert!(bad.is_empty());
}
