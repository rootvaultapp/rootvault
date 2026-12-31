use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use super::*;

const NOW: u64 = 1_800_000_000_000;

fn key(n: u8) -> SigningKey {
    SigningKey::from_seed(&[n; 32])
}

fn public(keys: &[&SigningKey]) -> Vec<SigPublicKey> {
    keys.iter().map(|k| k.public().clone()).collect()
}

fn manifest(build: u64, installer: &[u8]) -> Manifest {
    Manifest {
        format: FORMAT,
        channel: CHANNEL.into(),
        version: format!("0.1.{build}"),
        build,
        file: installer_name(&format!("0.1.{build}")),
        size: installer.len() as u64,
        sha256: encoding::hex(&Sha256::digest(installer)),
        min_windows: 19041,
        published: 1_800_000_000,
        changes: vec!["Dates in the format of your region".into(), "Ein Eintrag mit Umlauten: äöü".into()],
    }
}

fn text(m: &Manifest) -> String {
    serde_json::to_string_pretty(m).unwrap()
}

/// Signed as it is, also when it says something the tool would never publish.
fn sealed(text: &str, keys: &[&SigningKey]) -> Vec<u8> {
    let signatures = keys.iter().map(|k| k.sign(&message(text.as_bytes())).unwrap()).collect();
    serde_json::to_vec(&Envelope { manifest: text.into(), signatures }).unwrap()
}

fn refused(envelope: &[u8], keys: &[SigPublicKey]) -> Error {
    open(envelope, keys).expect_err("must be refused")
}

#[test]
fn a_signed_manifest_opens() {
    let (k, m) = (key(1), manifest(500, b"MZ"));
    let envelope = seal(&text(&m), std::slice::from_ref(&k)).unwrap();
    assert_eq!(open(&envelope, &public(&[&k])).unwrap(), m);
    // A field that comes later does not stop this build.
    let more = text(&m).replacen('{', r#"{"note": "new","#, 1);
    assert_eq!(open(&sealed(&more, &[&k]), &public(&[&k])).unwrap(), m);
}

#[test]
fn both_halves_of_the_signature_count() {
    let (k, other) = (key(1), key(2));
    let keys = public(&[&k]);
    let good: Envelope = serde_json::from_slice(&seal(&text(&manifest(500, b"MZ")), std::slice::from_ref(&k)).unwrap()).unwrap();
    let wrong = |change: &dyn Fn(&mut Signature)| {
        let mut e = Envelope { manifest: good.manifest.clone(), signatures: good.signatures.clone() };
        change(&mut e.signatures[0]);
        assert!(matches!(refused(&serde_json::to_vec(&e).unwrap(), &keys), Error::Security(_)));
    };
    wrong(&|s| s.ed25519[5] ^= 1);
    wrong(&|s| s.mldsa65[5] ^= 1);
    // A valid half of somebody else's signature.
    let theirs = other.sign(&message(good.manifest.as_bytes())).unwrap();
    wrong(&|s| s.ed25519 = theirs.ed25519.clone());
    wrong(&|s| s.mldsa65 = theirs.mldsa65.clone());
    wrong(&|s| s.mldsa65.clear());
    // And public keys whose halves belong to two different keys.
    let mixed = SigPublicKey { ed25519: k.public().ed25519, mldsa65: other.public().mldsa65.clone() };
    assert!(matches!(refused(&serde_json::to_vec(&good).unwrap(), &[mixed]), Error::Security(_)));
}

#[test]
fn only_the_signed_bytes_count() {
    let k = key(1);
    let keys = public(&[&k]);
    let signed = text(&manifest(500, b"MZ"));
    let envelope = |manifest: String, signatures| serde_json::to_vec(&Envelope { manifest, signatures }).unwrap();
    let signature = || vec![k.sign(&message(signed.as_bytes())).unwrap()];
    assert!(open(&envelope(signed.clone(), signature()), &keys).is_ok());
    // The same JSON, written in another way.
    for changed in [signed.replace("500", "501"), format!("{signed} "), signed.replace(": ", ":"), String::new()] {
        assert!(matches!(refused(&envelope(changed, signature()), &keys), Error::Security(_)));
    }
    // Signed without the domain, or for another purpose.
    for other in ["", "rootvault-windows-update-v2\0", "rootvault-windows-update-v1"] {
        let s = k.sign(&[other.as_bytes(), signed.as_bytes()].concat()).unwrap();
        assert!(matches!(refused(&envelope(signed.clone(), vec![s]), &keys), Error::Security(_)), "{other:?}");
    }
    assert!(matches!(refused(&envelope(signed.clone(), vec![]), &keys), Error::Security(_)));
    assert!(matches!(refused(b"<html>", &keys), Error::Format(_)));
}

/// Text that is not signed is not even looked at.
#[test]
fn the_signature_comes_before_the_content() {
    let envelope = serde_json::to_vec(&Envelope { manifest: "{ not json".into(), signatures: vec![key(2).sign(b"x").unwrap()] }).unwrap();
    assert!(matches!(refused(&envelope, &public(&[&key(1)])), Error::Security(_)));
    assert!(matches!(refused(&sealed("{ not json", &[&key(1)]), &public(&[&key(1)])), Error::Format(_)));
}

#[test]
fn keys_can_change() {
    let (old, new) = (key(1), key(2));
    let m = text(&manifest(500, b"MZ"));
    // An app that knows both takes either; one that knows only the old one takes what both signed.
    for signer in [&old, &new] {
        assert!(open(&sealed(&m, &[signer]), &public(&[&old, &new])).is_ok());
    }
    assert!(open(&sealed(&m, &[&new, &old]), &public(&[&old])).is_ok());
    assert!(matches!(refused(&sealed(&m, &[&new]), &public(&[&old])), Error::Security(_)));
    assert!(matches!(refused(&sealed(&m, &[&key(3)]), &public(&[&old, &new])), Error::Security(_)));
}

#[test]
fn without_a_key_nothing_is_an_update() {
    assert!(matches!(refused(&sealed(&text(&manifest(500, b"MZ")), &[&key(1)]), &[]), Error::Security(_)));
    let built_in = parse_keys(KEYS).unwrap();
    assert!(built_in.len() <= 2);
    #[cfg(not(feature = "update-test"))]
    assert_eq!(Source::built_in().is_some(), !built_in.is_empty());
    assert!(SERVER.starts_with("https://") && SERVER.ends_with('/'));
}

#[test]
fn a_manifest_that_makes_no_sense_is_refused() {
    let k = key(1);
    let refuse = |change: &dyn Fn(&mut Manifest)| {
        let mut m = manifest(500, b"MZ");
        change(&mut m);
        assert!(matches!(refused(&sealed(&text(&m), &[&k]), &public(&[&k])), Error::Format(_)), "{m:?}");
        // The tool does not sign it either.
        assert!(seal(&text(&m), std::slice::from_ref(&k)).is_err());
    };
    for file in [r"..\rootvault-setup-0.1.500.exe", "../x.exe", r"C:\x.exe", "x/rootvault-setup-0.1.500.exe", "rootvault-setup-0.1.501.exe", "rootvault-setup-0.1.500.exe:x", "rootvault-setup-0.1.500.exe ", ""] {
        refuse(&|m| m.file = file.into());
    }
    // A version that brings a path into the name.
    refuse(&|m| {
        m.version = r"..\0.1.500".into();
        m.file = installer_name(&m.version);
    });
    refuse(&|m| m.version = "0.1.0500".into());
    refuse(&|m| m.format = 2);
    refuse(&|m| m.format = 0);
    refuse(&|m| m.channel = "test".into());
    refuse(&|m| m.size = 0);
    refuse(&|m| m.size = MAX_INSTALLER + 1);
    refuse(&|m| m.sha256 = m.sha256.to_uppercase());
    refuse(&|m| m.sha256.truncate(62));
    refuse(&|m| m.changes = vec!["x".repeat(MAX_CHANGE + 1)]);
    refuse(&|m| m.changes = vec!["x".into(); MAX_CHANGES + 1]);
    refuse(&|m| m.changes = vec!["one\ntwo".into()]);
}

#[test]
fn an_unknown_format_says_what_to_do() {
    let k = key(1);
    let e = refused(&sealed(r#"{"format": 2, "everything": "else"}"#, &[&k]), &public(&[&k]));
    assert!(e.to_string().contains("Get the new version from the website"), "{e}");
}

fn source(server: &str, k: &SigningKey) -> Source {
    Source { server: server.into(), keys: public(&[k]), plain: true }
}

#[test]
fn only_newer_builds_are_updates() {
    let k = key(1);
    let source = source("http://127.0.0.1:9/", &k);
    let answer = |build| {
        let envelope = seal(&text(&manifest(build, b"MZ")), std::slice::from_ref(&k)).unwrap();
        (source.open(&envelope).unwrap(), String::from_utf8(envelope).unwrap())
    };
    let mut state = State::default();
    assert!(state.newer(&source, 1).is_none());
    state.answered(&source, answer(500), NOW).unwrap();
    assert_eq!(state.newer(&source, 499).unwrap().build, 500);
    assert!(state.newer(&source, 500).is_none(), "the same");
    assert!(state.newer(&source, 501).is_none(), "an older one");
    // The server goes back. That is no answer, and the time of the last one stays.
    let before = state.clone();
    assert!(matches!(state.answered(&source, answer(499), NOW + 1), Err(Error::Security(_))));
    assert_eq!(state, before);
    state.answered(&source, answer(500), NOW + 2).unwrap();
    assert_eq!(state.checked, Some(NOW + 2));

    // What is kept on disk is checked again.
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path().join("home"));
    assert_eq!(State::load(&home), State::default());
    state.save(&home).unwrap();
    let mut back = State::load(&home);
    assert_eq!(back, state);
    back.latest = back.latest.map(|t| t.replace("0.1.500", "0.1.900"));
    assert!(back.newer(&source, 499).is_none());
}

/// Answers each request with the next of `answers` and keeps what was asked.
fn serve(answers: Vec<(&'static str, Vec<u8>)>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let server = format!("http://{}/windows/", listener.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    std::thread::spawn(move || {
        for (head, body) in answers {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = String::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            while !request.ends_with("\r\n\r\n") && reader.read_line(&mut request).unwrap() > 0 {}
            log.lock().unwrap().push(request);
            let _ = write!(stream, "HTTP/1.1 {head}\r\nConnection: close\r\n\r\n").and_then(|()| stream.write_all(&body));
        }
    });
    (server, asked)
}

#[test]
fn asks_the_server_without_saying_who_asks() {
    let k = key(1);
    let envelope = seal(&text(&manifest(500, b"MZ")), std::slice::from_ref(&k)).unwrap();
    let (server, asked) = serve(vec![("200 OK", envelope.clone())]);
    let (m, text) = source(&server, &k).fetch().unwrap().unwrap();
    assert_eq!((m.build, text.as_bytes()), (500, &envelope[..]));
    let asked = asked.lock().unwrap()[0].to_lowercase();
    let mut lines: Vec<&str> = asked.trim_end().lines().filter(|l| !l.starts_with("host:")).collect();
    lines.sort_unstable();
    assert_eq!(lines, ["accept-encoding: identity", "accept: */*", "get /windows/latest.json http/1.1", "user-agent: rootvault"]);
}

#[test]
fn other_answers_are_no_updates() {
    let k = key(1);
    // Nothing is published yet, which is no error.
    assert!(source(&serve(vec![("404 Not Found", vec![])]).0, &k).fetch().unwrap().is_none());
    let fetch = |head, body| source(&serve(vec![(head, body)]).0, &k).fetch().unwrap_err();
    assert!(matches!(fetch("503 Service Unavailable", vec![]), Error::Unreachable(_)));
    // Never to another server, whatever is there.
    assert!(matches!(fetch("302 Found\r\nLocation: http://127.0.0.1:9/latest.json", vec![]), Error::Unreachable(_)));
    assert!(matches!(fetch("200 OK", vec![b' '; MAX_ENVELOPE as usize + 5]), Error::Format(_)));
    assert!(matches!(source("http://127.0.0.1:9/", &k).fetch(), Err(Error::Unreachable(_))));
    // The real source asks with TLS only.
    let secure = Source { plain: false, ..source("http://127.0.0.1:9/", &k) };
    assert!(secure.fetch().unwrap_err().to_string().contains("https"));
}

#[test]
fn the_download_is_what_was_signed() {
    let k = key(1);
    let installer: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
    let m = manifest(500, &installer);
    let dir = tempfile::tempdir().unwrap();
    let into = dir.path().join("updates");
    let left = || std::fs::read_dir(&into).unwrap().count();
    let get = |head, body: &[u8], go: &mut dyn FnMut(u64) -> bool| source(&serve(vec![(head, body.to_vec())]).0, &k).download(&m, &into, go);

    let mut seen = 0;
    let done = get("200 OK", &installer, &mut |n| {
        seen = n;
        true
    })
    .unwrap();
    assert_eq!(seen, installer.len() as u64);
    assert_eq!(done.path.file_name().unwrap(), "rootvault-setup-0.1.500.exe");
    assert_eq!(std::fs::read(&done.path).unwrap(), installer);
    #[cfg(windows)]
    {
        // Held: nobody changes, removes or replaces it, nor the folder around it.
        assert!(OpenOptions::new().write(true).open(&done.path).is_err());
        assert!(std::fs::remove_file(&done.path).is_err());
        assert!(std::fs::rename(&done.path, into.join("x")).is_err());
        assert!(std::fs::rename(done.path.parent().unwrap(), into.join("y")).is_err());
    }
    drop(done);
    assert_eq!(left(), 0, "thrown away with the value");

    let mut other = installer.clone();
    other[100_000] ^= 1;
    let mut longer = installer.clone();
    longer.push(0);
    for wrong in [&other[..], &longer, &installer[..1000], b""] {
        assert!(matches!(get("200 OK", wrong, &mut |_| true), Err(Error::Security(_))));
    }
    // It says it is longer than what comes.
    assert!(get("200 OK\r\nContent-Length: 300000", &installer[..1000], &mut |_| true).is_err());
    assert!(matches!(get("404 Not Found", b"", &mut |_| true), Err(Error::Unreachable(_))));
    assert!(matches!(get("200 OK", &installer, &mut |n| n < 100_000), Err(Error::Invalid(_))));
    assert_eq!(left(), 0, "nothing stays");

    std::fs::create_dir(into.join("old")).unwrap();
    std::fs::write(into.join("old/setup.exe"), b"MZ").unwrap();
    clean(&Home::new(dir.path()));
    assert!(!into.exists());
}
