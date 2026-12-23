//! `rootvault-native-host`: the browser starts it for the Rootvault extension and talks to
//! it over native messaging (standard input and output). It relays every message to the
//! desktop app's socket and the app's answers and events back (design.md §15). It opens
//! no vault and holds no keys; by itself it only answers `status` while the app does not
//! run and starts the app on `launch`.
//!
//! `rootvault-native-host --install` / `--uninstall` write or remove the browsers' host
//! manifests, as the desktop app does when Browser extension is switched on or off.

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use rootvault_core::Home;
use rootvault_core::browser::{self, read_message, write_message};
use serde_json::{Value, json};

/// The id of the `hello` the host sends by itself after reconnecting; its answer is not
/// passed on. The extension numbers its requests from 1.
const REPLAY_ID: u64 = 0;

fn main() -> ExitCode {
    // The host relays passwords; a crash must not write them to disk.
    rootvault_core::harden::disable_core_dumps();
    let home = match Home::from_env() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("rootvault-native-host: {e}");
            return ExitCode::FAILURE;
        }
    };
    match std::env::args().nth(1).as_deref() {
        Some("--install") => return install(&home),
        Some("--uninstall") => {
            let Some(user) = std::env::home_dir() else { return fail("no home directory") };
            for p in browser::uninstall_manifests(&user, &browser::CustomHostDirs::load(&home).chromium) {
                println!("removed {}", p.display());
            }
            return ExitCode::SUCCESS;
        }
        Some("--help" | "-h") => {
            println!("rootvault-native-host: started by the browser for the Rootvault extension.\n  --install    write the host manifests: the shared Firefox one, the Chromium-based browsers found\n               and the folders added in Rootvault's settings\n  --uninstall  remove them");
            return ExitCode::SUCCESS;
        }
        // Browsers pass the manifest path and the extension's id or origin.
        _ => {}
    }
    let stdout = Arc::new(Mutex::new(io::stdout()));
    match relay(&mut io::stdin().lock(), &stdout, &browser::socket_path(&home)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e.to_string()),
    }
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("rootvault-native-host: {msg}");
    ExitCode::FAILURE
}

fn install(home: &Home) -> ExitCode {
    let Some(user) = std::env::home_dir() else { return fail("no home directory") };
    let Ok(me) = std::env::current_exe() else { return fail("cannot find this program's path") };
    match browser::install_manifests(&user, &me, &browser::CustomHostDirs::load(home).chromium) {
        Ok(installed) => {
            for (b, p) in &installed.done {
                println!("{b}: {}", p.display());
            }
            for (dir, why) in &installed.failed {
                eprintln!("rootvault-native-host: could not write to {dir}: {why}");
            }
            if installed.failed.is_empty() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(e) => fail(&e.to_string()),
    }
}

fn send(out: &Mutex<impl Write>, v: &Value) -> io::Result<()> {
    write_message(&mut *out.lock().unwrap(), &serde_json::to_vec(v).expect("JSON serializes"))
}

/// The credentials confirmed by the app and the requests awaiting its decision.
#[derive(Default)]
struct Auth {
    hello: Option<Value>,
    pending: HashMap<u64, (bool, Value)>,
}

impl Auth {
    fn confirm(&mut self, reply: &Value) {
        let Some(id) = reply.get("id").and_then(Value::as_u64) else { return };
        let Some((is_hello, credentials)) = self.pending.remove(&id) else { return };
        if reply["ok"] == true {
            self.hello = Some(credentials);
        } else if is_hello {
            // A rejected hello clears app-side authentication. A denied pair leaves
            // any previously authenticated browser in place.
            self.hello = None;
        }
    }
}

/// The connection to the app, made on the first request and again after the app restarted.
struct Link {
    socket: PathBuf,
    conn: Option<(UnixStream, JoinHandle<()>)>,
    auth: Arc<Mutex<Auth>>,
}

impl Link {
    fn connect(&mut self, out: &Arc<Mutex<impl Write + Send + 'static>>) -> io::Result<()> {
        if self.conn.is_some() {
            return Ok(());
        }
        let mut stream = UnixStream::connect(&self.socket)?;
        let reader = stream.try_clone()?;
        if let Some(hello) = &self.auth.lock().unwrap().hello {
            write_message(&mut stream, &serde_json::to_vec(hello).expect("JSON serializes"))?;
        }
        let out = out.clone();
        let auth = self.auth.clone();
        let task = std::thread::spawn(move || pass_back(reader, &out, &auth));
        self.conn = Some((stream, task));
        Ok(())
    }

    fn forward(&mut self, msg: &[u8], head: &Value) -> io::Result<()> {
        let Some((stream, _)) = self.conn.as_mut() else { return Err(io::ErrorKind::NotConnected.into()) };
        let kind = head["type"].as_str();
        if let Some(id) = head["id"].as_u64().filter(|id| *id != REPLAY_ID)
            && matches!(kind, Some("hello" | "pair"))
        {
            let hello = json!({ "id": REPLAY_ID, "type": "hello", "client": head["client"], "key": head["key"] });
            self.auth.lock().unwrap().pending.insert(id, (kind == Some("hello"), hello));
        }
        if let Err(error) = write_message(stream, msg) {
            let (stream, task) = self.conn.take().unwrap();
            let _ = stream.shutdown(Shutdown::Both);
            let _ = task.join();
            self.auth.lock().unwrap().pending.clear();
            return Err(error);
        }
        Ok(())
    }
}

/// Pass the app's answers and events to the browser until the app closes the socket.
fn pass_back(mut reader: UnixStream, out: &Mutex<impl Write>, auth: &Mutex<Auth>) {
    while let Ok(Some(msg)) = read_message(&mut reader) {
        if let Ok(reply) = serde_json::from_slice::<Value>(&msg) {
            if reply.get("id").and_then(Value::as_u64) == Some(REPLAY_ID) {
                continue;
            }
            auth.lock().unwrap().confirm(&reply);
        }
        if write_message(&mut *out.lock().unwrap(), &msg).is_err() {
            break;
        }
    }
    let _ = reader.shutdown(Shutdown::Both);
    let _ = send(out, &json!({ "event": "app_closed" }));
}

fn not_running(id: u64, kind: &str) -> Value {
    if kind == "status" {
        json!({ "id": id, "ok": true, "result": { "running": false, "unlocked": false, "vault": null, "paired": false, "version": env!("CARGO_PKG_VERSION") } })
    } else {
        json!({ "id": id, "ok": false, "error": "not_running", "message": "Rootvault is not running." })
    }
}

/// Read the browser's messages and relay them until the browser closes the pipe.
fn relay(input: &mut impl io::Read, out: &Arc<Mutex<impl Write + Send + 'static>>, socket: &Path) -> io::Result<()> {
    let mut link = Link { socket: socket.to_path_buf(), conn: None, auth: Arc::new(Mutex::new(Auth::default())) };
    while let Some(msg) = read_message(input)? {
        let head: Value = serde_json::from_slice(&msg).unwrap_or(Value::Null);
        let id = head.get("id").and_then(Value::as_u64).unwrap_or(0);
        let kind = head.get("type").and_then(Value::as_str).unwrap_or("").to_string();
        if kind == "launch" {
            let reply = match launch() {
                Ok(()) => json!({ "id": id, "ok": true, "result": {} }),
                Err(e) => json!({ "id": id, "ok": false, "error": "failed", "message": format!("Could not start Rootvault: {e}") }),
            };
            send(out, &reply)?;
            continue;
        }
        // A failed write means the app closed the old connection (it restarted): try once
        // more on a new one.
        let sent = (0..2).any(|_| link.connect(out).is_ok() && link.forward(&msg, &head).is_ok());
        if !sent {
            send(out, &not_running(id, &kind))?;
        }
    }
    Ok(())
}

/// Start the desktop app that fits the desktop (`rootvault-kde` on KDE Plasma and LXQt,
/// else `rootvault-gnome`; `ROOTVAULT_GUI` overrides), detached from the browser: its own
/// session, no inherited pipes (standard output is the browser's message channel).
fn launch() -> io::Result<()> {
    let program = rootvault_core::desktop_app::find().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "neither rootvault-gnome nor rootvault-kde is installed"))?;
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    use std::os::unix::process::CommandExt;
    // SAFETY: setsid is async-signal-safe and touches no memory of this process.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    // The host can stay connected while the desktop app exits and is launched again.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn frame(v: Value) -> Vec<u8> {
        let mut b = Vec::new();
        write_message(&mut b, &serde_json::to_vec(&v).unwrap()).unwrap();
        b
    }

    fn frames(mut b: &[u8]) -> Vec<Value> {
        let mut v = Vec::new();
        while let Some(m) = read_message(&mut b).unwrap() {
            v.push(serde_json::from_slice(&m).unwrap());
        }
        v
    }

    #[test]
    fn without_the_app() {
        let dir = tempfile::tempdir().unwrap();
        let mut input = frame(json!({"id": 1, "type": "status"}));
        input.extend(frame(json!({"id": 2, "type": "matches", "url": "https://x"})));
        let out = Arc::new(Mutex::new(Vec::new()));
        relay(&mut &input[..], &out, &dir.path().join("none.sock")).unwrap();
        let got = frames(&out.lock().unwrap());
        assert_eq!(got[0]["result"]["running"], false);
        assert_eq!(got[1]["error"], "not_running");
    }

    fn receive(stream: &mut UnixStream) -> Value {
        serde_json::from_slice(&read_message(stream).unwrap().unwrap()).unwrap()
    }

    fn reconnect_after_denial(authenticate_with: Option<&str>) {
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("app.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let (mut requests, rx) = UnixStream::pair().unwrap();
        let (tx, mut replies) = UnixStream::pair().unwrap();
        replies.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let host = std::thread::spawn(move || relay(&mut &rx, &Arc::new(Mutex::new(tx)), &sock).unwrap());

        if let Some(kind) = authenticate_with {
            requests.write_all(&frame(json!({"id": 1, "type": kind, "client": "original", "key": "original-key"}))).unwrap();
        } else {
            requests.write_all(&frame(json!({"id": 1, "type": "status"}))).unwrap();
        }

        let (mut first, _) = listener.accept().unwrap();
        first.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(receive(&mut first)["id"], 1);
        first.write_all(&frame(json!({"id": 1, "ok": true}))).unwrap();
        assert_eq!(receive(&mut replies)["id"], 1);

        requests.write_all(&frame(json!({"id": 2, "type": "pair", "client": "denied", "key": "denied-key"}))).unwrap();
        assert_eq!(receive(&mut first)["client"], "denied");
        first.write_all(&frame(json!({"id": 2, "ok": false, "error": "denied"}))).unwrap();
        drop(first);
        assert_eq!(receive(&mut replies)["error"], "denied");
        assert_eq!(receive(&mut replies)["event"], "app_closed");

        requests.write_all(&frame(json!({"id": 3, "type": "status"}))).unwrap();
        let (mut second, _) = listener.accept().unwrap();
        second.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        if authenticate_with.is_some() {
            assert_eq!(receive(&mut second), json!({"id": 0, "type": "hello", "client": "original", "key": "original-key"}));
            second.write_all(&frame(json!({"id": 0, "ok": true}))).unwrap();
        }
        assert_eq!(receive(&mut second), json!({"id": 3, "type": "status"}));
        second.write_all(&frame(json!({"id": 3, "ok": true}))).unwrap();
        assert_eq!(receive(&mut replies)["id"], 3);
        drop(requests);
        host.join().unwrap();
    }

    #[test]
    fn denied_pair_on_unpaired_connection_is_never_replayed() {
        reconnect_after_denial(None);
    }

    #[test]
    fn denied_pair_does_not_replace_confirmed_credentials() {
        reconnect_after_denial(Some("pair"));
    }

    #[test]
    fn relays_and_replays_hello() {
        reconnect_after_denial(Some("hello"));
    }
}
