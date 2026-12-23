use std::os::unix::net::UnixStream;

use crossterm::event::KeyModifiers;
use rootvault_core::browser::{read_message, write_message};

use super::*;

/// A browser's end of the socket, as the native host would talk to it.
pub(crate) struct Client(UnixStream, u64);

impl Client {
    pub(crate) fn connect(path: &std::path::Path) -> Client {
        Client(UnixStream::connect(path).unwrap(), 0)
    }

    /// Send a request and return its answer (events in between are skipped).
    pub(crate) fn ask(&mut self, mut req: serde_json::Value) -> serde_json::Value {
        self.1 += 1;
        req["id"] = self.1.into();
        write_message(&mut self.0, &serde_json::to_vec(&req).unwrap()).unwrap();
        loop {
            let msg = read_message(&mut self.0).unwrap().unwrap();
            let v: serde_json::Value = serde_json::from_slice(&msg).unwrap();
            if v.get("event").is_none() {
                assert_eq!(v["id"], self.1);
                return v;
            }
        }
    }

    /// Pair with a fixed key (the main loop must answer the question).
    pub(crate) fn pair(&mut self) -> serde_json::Value {
        self.ask(serde_json::json!({"type": "pair", "client": "0123456789abcdef0123456789abcdef", "key": "11".repeat(32), "name": "Test browser"}))
    }
}

pub(crate) fn key(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
}

#[test]
fn settings_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path());
    assert!(!TuiSettings::load(&home).browser_extension, "off by default");
    TuiSettings { browser_extension: true }.save(&home).unwrap();
    assert!(TuiSettings::load(&home).browser_extension);
    std::fs::write(dir.path().join("tui.json"), b"{\"browser_extension\": true, \"from_a_newer_version\": 1}").unwrap();
    assert!(TuiSettings::load(&home).browser_extension, "unknown keys of a newer version are kept out of the way");
    std::fs::write(dir.path().join("tui.json"), b"not json").unwrap();
    assert!(!TuiSettings::load(&home).browser_extension);

    assert!(!desktop_wants_host(&home));
    std::fs::write(dir.path().join("gui.json"), b"{\"browser_extension\": true, \"tray\": false}").unwrap();
    assert!(desktop_wants_host(&home));
}

#[test]
fn locked_pairing_and_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::new(dir.path().join("home"));
    std::fs::create_dir_all(&home.dir).unwrap();
    let sock = dir.path().join("run").join("browser.sock");
    let mut bridge = Bridge::off();
    bridge.listen_at(&sock, &home);
    bridge.set_state(None);

    let client = std::thread::spawn({
        let sock = sock.clone();
        move || {
            let mut c = Client::connect(&sock);
            let st = c.ask(serde_json::json!({"type": "status"}));
            assert_eq!(st["result"]["app"], "terminal");
            assert_eq!(st["result"]["unlocked"], false);
            assert_eq!(c.pair()["error"], "denied", "the first question is answered no");
            assert_eq!(c.pair()["ok"], true);
            let matches = c.ask(serde_json::json!({"type": "matches", "url": "https://example.com"}));
            assert_eq!(matches["error"], "locked");
            assert_eq!(c.ask(serde_json::json!({"type": "unlock"}))["ok"], true);
        }
    });
    let (mut answers, mut asked_unlock) = (vec!['y', 'n'], false);
    while !client.is_finished() {
        bridge.wait(Duration::from_millis(20)).ok();
        for m in bridge.drain() {
            match m {
                Msg::Job(job) => job.run(None, false),
                Msg::ShowUnlock => asked_unlock = true,
                _ => {}
            }
        }
        if !bridge.pairings.is_empty() {
            let mut out = ratatui::Terminal::new(ratatui::backend::TestBackend::new(100, 30)).unwrap();
            out.draw(|f| bridge.draw(f)).unwrap();
            let text: String = out.backend().buffer().content.iter().map(|c| c.symbol()).collect();
            assert!(text.contains("Test browser") && text.contains(&browser::pairing_code(&"11".repeat(32)).unwrap().letters), "the popup shows the code");
            assert!(bridge.key(&key('x')), "other keys are swallowed while asking");
            assert!(bridge.key(&key(answers.pop().unwrap())));
        }
    }
    client.join().unwrap();
    assert!(asked_unlock);
    assert_eq!(bridge.paired().len(), 1);
    bridge.forget("0123456789abcdef0123456789abcdef").unwrap();
    assert!(bridge.paired().is_empty());
}

#[test]
fn a_late_request_is_dropped() {
    let (start, started) = mpsc::sync_channel(0);
    let (reply, answer) = mpsc::sync_channel(1);
    let job = Job { job: Box::new(|_| Reply::err(ErrorCode::Failed, "ran")), queued: Instant::now() - QUEUE_WAIT, start, reply };
    job.run(None, true);
    assert!(started.try_recv().is_err() && answer.try_recv().is_err(), "a request older than the queue wait does not run");
}
