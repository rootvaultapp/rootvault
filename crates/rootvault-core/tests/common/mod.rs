//! Helpers shared by the remote store tests.
#![allow(dead_code)]

use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rootvault_core::crypto::KdfProfile;
use rootvault_core::store::{Store, StoreSpec};
use rootvault_core::vault::{AlertKind, Status, is_offline};
use rootvault_core::{App, Error, Home, Session};

pub const P: KdfProfile = KdfProfile::insecure_test();
pub const PW: &[u8] = b"master password";

pub struct Server {
    pub child: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn have(program: &str) -> bool {
    Command::new(program).arg("version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
}

pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub fn wait_port(port: u16) {
    let start = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(start.elapsed() < Duration::from_secs(15), "server on port {port} did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn rclone(args: &[&str], dir: &Path) -> (Server, u16) {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let mut cmd = Command::new("rclone");
    cmd.arg("serve").args(args).args(["--dir-cache-time", "0s", "--poll-interval", "0"]).arg("--addr").arg(&addr).arg(dir).env("RCLONE_CONFIG", "/dev/null");
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let child = cmd.spawn().unwrap();
    let server = Server { child };
    wait_port(port);
    (server, port)
}

pub struct Env {
    pub dir: tempfile::TempDir,
}

impl Env {
    pub fn new() -> Self {
        Env { dir: tempfile::tempdir().unwrap() }
    }
    pub fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }
    pub fn app(&self, name: &str) -> App {
        let home = Home::new(self.path(&format!("home-{name}")));
        if home.is_set_up() { App::open(&home, b"unlock", P).unwrap() } else { App::setup(&home, b"unlock", P).unwrap() }
    }
}

pub fn add_note(s: &mut Session, title: &str) {
    s.edit(|st, c| {
        let id = st.add_item(c, "note", title)?;
        st.set_value(c, &id, "notes", "body", None)?;
        Ok(())
    })
    .unwrap();
}

pub fn titles(s: &Session) -> Vec<String> {
    let mut v: Vec<String> = s.state().unwrap().search("", false).iter().map(|(_, i)| i.title.val.clone()).collect();
    v.sort();
    v
}

/// Create, pair, edit on two devices, then delete the head snapshot behind the store's
/// back (`files` is where the server keeps the store) and expect a rollback alert.
pub fn scenario(env: &Env, spec: &StoreSpec, wrong: Option<StoreSpec>, files: &Path) {
    let mut a_app = env.app("a");
    let mut a = a_app.create_vault(spec, "Remote", "Laptop", PW).unwrap();
    assert_eq!(a.store_path(), spec.locator);
    add_note(&mut a, "from A");
    assert!(Store::init(spec).is_err(), "init refuses a non-empty store");

    let mut b_app = env.app("b");
    let (mut b, code) = b_app.begin_join(spec, "Phone").unwrap();
    let reqs = a.pending_requests().unwrap();
    let req = reqs.iter().find(|r| r.name == "Phone").expect("request visible");
    assert_eq!(req.code, code);
    a.approve_request(&req.id, PW).unwrap();
    let r = b.sync().unwrap();
    assert!(r.joined);
    assert_eq!(b.status(), Status::Active);
    assert_eq!(b.store_spec(), *spec, "credentials kept on the new device");
    assert_eq!(titles(&b), ["from A"]);
    assert!(a.pending_requests().unwrap().is_empty(), "request deleted after approval");

    add_note(&mut b, "from B");
    a.sync().unwrap();
    assert_eq!(titles(&a), ["from A", "from B"]);
    assert!(a.alerts().is_empty(), "{:?}", a.alerts());
    assert!(b.alerts().is_empty(), "{:?}", b.alerts());

    // A sync of an unchanged store reports nothing new.
    let r = a.sync().unwrap();
    assert_eq!((r.new_blocks, r.new_snapshots), (0, 0));

    if let Some(wrong) = wrong {
        let e = Store::open(&wrong).and_then(|s| s.snapshot_ids()).unwrap_err();
        assert!(matches!(e, Error::Auth(_)), "{e:?}");
        assert!(is_offline(&e));
    }

    // Rollback: the head snapshot disappears from the store.
    let head = a.heads()[0];
    let path = files.join("snapshots").join(format!("{head}.snap"));
    fs::remove_file(&path).unwrap();
    a.sync().unwrap();
    assert!(a.alerts().iter().any(|x| x.kind == AlertKind::Rollback), "{:?}", a.alerts());
}


pub fn walk(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() { out.extend(walk(&p)) } else { out.push(p.to_string_lossy().into_owned()) }
    }
    out
}
