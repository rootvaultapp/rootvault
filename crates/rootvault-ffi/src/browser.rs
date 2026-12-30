//! The browser extension's connection in the Windows app (design.md §15): the server of the
//! core, and what it needs from the app's window. Compiled for Windows alone, like `desktop`.
//!
//! The window says when the vault is open ([`BrowserLink::set_state`]). A request belongs to
//! the state it came in: after a lock or with another vault it is refused, also when it was
//! already waiting for the worker.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rootvault_core::browser::{self, CustomHostDirs, ErrorCode, Frontend, PairedBrowsers, Reply, Server, VaultJob};
use rootvault_core::pairing::Code;
use rootvault_core::{Error, Home};
use zeroize::Zeroizing;

use crate::{Engine, Job, PairingCode, R, code, invalid};

/// Drop jobs that are still queued before the extension's 15-second request timeout.
const QUEUE_WAIT: Duration = Duration::from_secs(10);

/// Total wait for a job once it has started. The job may finish after a timeout.
const WORKER_WAIT: Duration = Duration::from_secs(60);

/// The app's window. Called on threads of the core, so nothing here may wait for the window.
#[uniffi::export(with_foreign)]
pub trait BrowserWindow: Send + Sync {
    /// Ask whether to allow a browser; the answer goes to [`BrowserLink::answer`]. The
    /// browser waits until then.
    fn ask_pairing(&self, question: u64, name: String, code: PairingCode);
    /// Come to the front so that the user can unlock.
    fn show_unlock(&self);
    /// Copy a value the user picked in the browser.
    fn copy(&self, value: String, what: String);
    /// The user did something through the browser, which counts as input. Called before the
    /// request is answered: an app whose idle time is over says so with `set_state` first.
    fn touched(&self);
    /// The open vault changed (a login was saved).
    fn changed(&self);
}

/// What the window said last. `turn` tells the times between two locks apart.
#[derive(Default)]
struct State {
    turn: u64,
    unlocked: bool,
    vault: Option<String>,
}

struct Shared {
    engine: Arc<Engine>,
    window: Arc<dyn BrowserWindow>,
    state: Arc<Mutex<State>>,
    questions: Mutex<Questions>,
}

#[derive(Default)]
struct Questions {
    last: u64,
    /// Not listening: every question is answered no at once.
    off: bool,
    /// Dropping one answers no.
    open: HashMap<u64, mpsc::Sender<bool>>,
}

fn hold<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // The data is whole after every line that changes it.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn refused(state: &State) -> Reply {
    if state.unlocked { Reply::err(ErrorCode::NoVault, "No vault is open in Rootvault.") } else { Reply::err(ErrorCode::Locked, "Rootvault is locked.") }
}

impl Frontend for Shared {
    fn ask_pairing(&self, name: &str, asked: &Code) -> bool {
        let (tx, rx) = mpsc::channel();
        let id = {
            let mut q = hold(&self.questions);
            if q.off {
                return false;
            }
            q.last += 1;
            let id = q.last;
            q.open.insert(id, tx);
            id
        };
        self.window.ask_pairing(id, name.into(), code(asked.clone()));
        rx.recv().unwrap_or(false)
    }

    fn unlocked(&self) -> Option<Option<String>> {
        let s = hold(&self.state);
        s.unlocked.then(|| s.vault.clone())
    }

    fn show_unlock(&self) {
        self.window.show_unlock();
    }

    fn with_session(&self, job: VaultJob) -> Option<Reply> {
        let turn = {
            let s = hold(&self.state);
            if s.vault.is_none() {
                return Some(refused(&s));
            }
            s.turn
        };
        let late = || Some(Reply::err(ErrorCode::Failed, "Rootvault did not answer in time."));
        let queued = Instant::now();
        // Without a buffer: the job starts only while somebody still waits for it.
        let (start, started) = mpsc::sync_channel::<()>(0);
        let (reply, answer) = mpsc::sync_channel(1);
        let state = self.state.clone();
        let run: Job = Box::new(move |core| {
            if start.send(()).is_err() {
                return;
            }
            let current = hold(&state).turn == turn;
            let done = match core.session() {
                Ok(session) if current => {
                    Some(catch_unwind(AssertUnwindSafe(|| job(session))).unwrap_or_else(|_| Reply::err(ErrorCode::Failed, "Rootvault could not answer this request.")))
                }
                _ => None,
            };
            let _ = reply.send(done);
        });
        if hold(&self.engine.tx).send(run).is_err() || started.recv_timeout(QUEUE_WAIT).is_err() {
            return late();
        }
        match answer.recv_timeout(WORKER_WAIT.saturating_sub(queued.elapsed())) {
            // Locked in the meantime, maybe open again: nothing goes out for the old request.
            Ok(_) if hold(&self.state).turn != turn => Some(Reply::err(ErrorCode::Locked, "Rootvault was locked in the meantime.")),
            Ok(Some(done)) => Some(done),
            Ok(None) => Some(Reply::err(ErrorCode::NoVault, "No vault is open in Rootvault.")),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => late(),
        }
    }

    fn copy(&self, value: Zeroizing<String>, what: &str) {
        self.window.copy(value.as_str().into(), what.into());
    }

    fn touched(&self) {
        self.window.touched();
    }

    fn changed(&self) {
        self.window.changed();
    }
}

/// A browser the user allowed.
#[derive(uniffi::Record, Clone, Debug)]
pub struct AllowedBrowser {
    pub id: String,
    pub name: String,
    /// Unix seconds.
    pub added: u64,
}

/// The connection for the whole run of the app. It listens between [`BrowserLink::listen`]
/// and [`BrowserLink::stop`]; these and the methods for the browsers may block.
#[derive(uniffi::Object)]
pub struct BrowserLink {
    home: Home,
    shared: Arc<Shared>,
    server: Arc<Mutex<Option<Server>>>,
    events: Mutex<mpsc::Sender<&'static str>>,
}

fn user_home() -> R<std::path::PathBuf> {
    std::env::home_dir().ok_or_else(|| invalid("no home directory"))
}

#[uniffi::export]
impl BrowserLink {
    #[uniffi::constructor]
    pub fn new(engine: Arc<Engine>, window: Arc<dyn BrowserWindow>) -> Arc<Self> {
        let home = engine.home.clone();
        let server = Arc::new(Mutex::new(None::<Server>));
        // A browser that does not read can hold up an event for seconds, but never the window.
        let (events, queue) = mpsc::channel();
        let listening = server.clone();
        std::thread::Builder::new()
            .name("rootvault-browser-events".into())
            .spawn(move || {
                while let Ok(event) = queue.recv() {
                    if let Some(server) = hold(&listening).as_ref() {
                        server.notify(event);
                    }
                }
            })
            .expect("cannot start the browser thread");
        let questions = Mutex::new(Questions { off: true, ..Default::default() });
        Arc::new(BrowserLink { home, shared: Arc::new(Shared { engine, window, state: Arc::default(), questions }), server, events: Mutex::new(events) })
    }

    /// Tell the browsers of this user where the connector is; returns a line for the user.
    pub fn register(&self) -> R<String> {
        let host = browser::host_next_to_exe().ok_or_else(|| invalid("rootvault-native-host.exe is missing in Rootvault's folder, and browsers cannot connect without it; install Rootvault again"))?;
        Ok(browser::install_manifests(&user_home()?, &host, &CustomHostDirs::load(&self.home).chromium)?.summary())
    }

    /// Undo [`BrowserLink::register`].
    pub fn unregister(&self) -> R<()> {
        browser::uninstall_manifests(&user_home()?, &CustomHostDirs::load(&self.home).chromium);
        Ok(())
    }

    /// Accept browsers. `false`: another Rootvault app of this user serves them; try again later.
    pub fn listen(&self) -> R<bool> {
        let mut server = hold(&self.server);
        if server.is_some() {
            return Ok(true);
        }
        hold(&self.shared.questions).off = false;
        match Server::start(&self.home, self.shared.clone()) {
            Ok(s) => {
                *server = Some(s);
                Ok(true)
            }
            Err(e) => {
                hold(&self.shared.questions).off = true;
                if matches!(e, Error::Exists(_)) { Ok(false) } else { Err(e.into()) }
            }
        }
    }

    /// Close every connection and answer open questions with no.
    pub fn stop(&self) {
        let mut q = hold(&self.shared.questions);
        q.off = true;
        q.open.clear();
        drop(q);
        *hold(&self.server) = None;
    }

    /// The vault was opened (its name), locked, or the app is unlocked without a vault. Does
    /// not block. Requests from before are refused from now on.
    pub fn set_state(&self, unlocked: bool, vault: Option<String>) {
        let mut s = hold(&self.shared.state);
        if s.unlocked == unlocked && s.vault == vault {
            return;
        }
        *s = State { turn: s.turn + 1, unlocked, vault };
        // While the state is held, so that events come in the order of the states.
        let _ = hold(&self.events).send(if unlocked { "unlocked" } else { "locked" });
    }

    /// The user's answer to [`BrowserWindow::ask_pairing`].
    pub fn answer(&self, question: u64, allow: bool) {
        if let Some(waiting) = hold(&self.shared.questions).open.remove(&question) {
            let _ = waiting.send(allow);
        }
    }

    pub fn browsers(&self) -> Vec<AllowedBrowser> {
        PairedBrowsers::load(&self.home).browsers.into_iter().map(|b| AllowedBrowser { id: b.id, name: b.name, added: b.added }).collect()
    }

    /// Take a browser's permission back; its connections are closed.
    pub fn forget(&self, id: String) -> R<()> {
        match hold(&self.server).as_ref() {
            Some(server) => server.forget(&id)?,
            None => PairedBrowsers::forget(&self.home, &id)?,
        }
        Ok(())
    }

    /// The registry keys the user added for browsers Rootvault does not know.
    pub fn keys(&self) -> Vec<String> {
        CustomHostDirs::load(&self.home).chromium.iter().map(|k| k.to_string_lossy().into_owned()).collect()
    }

    /// Add such a key, and register there at once if `active`. Returns a line for the user.
    pub fn add_key(&self, typed: String, active: bool) -> R<String> {
        let host = if active { browser::host_next_to_exe() } else { None };
        Ok(browser::add_custom_dir(&self.home, &user_home()?, &typed, host.as_deref())?)
    }

    pub fn remove_key(&self, key: String) -> R<()> {
        Ok(browser::remove_custom_dir(&self.home, key.as_ref())?)
    }
}

/// For uninstalling: undo [`BrowserLink::register`] without an engine. The registration of another
/// copy of Rootvault stays.
#[uniffi::export]
pub fn unregister_browsers(home: String) -> R<()> {
    let same = |a: &std::path::Path, b: &std::path::Path| a.as_os_str().eq_ignore_ascii_case(b.as_os_str());
    if let (Some(registered), Some(ours)) = (browser::registered_host(), browser::host_next_to_exe())
        && !same(&registered, &ours)
        && registered.exists()
    {
        return Ok(());
    }
    browser::uninstall_manifests(&user_home()?, &CustomHostDirs::load(&Home::new(home)).chromium);
    Ok(())
}

#[cfg(test)]
mod tests {
    use rootvault_core::browser::{read_message, socket_path, write_message};
    use rootvault_core::ipc::Stream;

    use super::*;
    use crate::{Draft, DraftField};

    /// Writes down what it is told; pairing is answered by the test.
    #[derive(Default)]
    struct Window {
        said: Mutex<Vec<String>>,
        questions: Mutex<Vec<(u64, String)>>,
        /// Idle for too long: lock when the browser does something.
        lock: Mutex<Option<Arc<BrowserLink>>>,
    }

    impl Window {
        fn say(&self, what: impl Into<String>) {
            hold(&self.said).push(what.into());
        }

        fn said(&self) -> Vec<String> {
            std::mem::take(&mut *hold(&self.said))
        }

        fn question(&self) -> (u64, String) {
            loop {
                if let Some(q) = hold(&self.questions).pop() {
                    return q;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl BrowserWindow for Window {
        fn ask_pairing(&self, question: u64, name: String, code: PairingCode) {
            assert_eq!(code.emojis.len(), 9);
            hold(&self.questions).push((question, name));
        }
        fn show_unlock(&self) {
            self.say("show");
        }
        fn copy(&self, value: String, what: String) {
            self.say(format!("copy {what}: {value}"));
        }
        fn touched(&self) {
            self.say("touched");
            if let Some(link) = hold(&self.lock).take() {
                link.set_state(false, None);
            }
        }
        fn changed(&self) {
            self.say("changed");
        }
    }

    /// The native host's end of a connection.
    struct Browser(Stream);

    impl Browser {
        fn connect(home: &Home) -> Browser {
            let s = Stream::connect(socket_path(home)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            Browser(s)
        }

        fn send(&mut self, request: &str) {
            write_message(&mut self.0, request.as_bytes()).unwrap();
        }

        fn read(&mut self) -> String {
            String::from_utf8(read_message(&mut self.0).unwrap().expect("open").to_vec()).unwrap()
        }

        fn ask(&mut self, request: &str) -> String {
            self.send(request);
            loop {
                // Events come in between.
                let got = self.read();
                if !got.contains("\"event\"") {
                    return got;
                }
            }
        }
    }

    fn pair(id: char) -> String {
        format!(r#"{{"id":1,"type":"pair","client":"{}","key":"{}","name":"Test browser"}}"#, id.to_string().repeat(32), "ab".repeat(32))
    }

    #[test]
    fn a_browser_from_pairing_to_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        std::fs::create_dir_all(&store).unwrap();
        let home = Home::new(dir.path().join("home"));
        let e = Engine::new(home.dir.display().to_string(), true);
        e.setup(true, "pw".into()).unwrap();
        e.create_vault(store.display().to_string(), String::new(), String::new(), "V".into(), "PC".into(), "pw".into()).unwrap();
        let field = |name: &str, value: &str| DraftField { name: name.into(), value: value.into(), kind: None };
        let fields = vec![field("username", "me"), field("password", "one"), field("url", "https://example.com")];
        let item = e.save_item(Draft { item: None, template: "login".into(), title: "Mail".into(), fields, tags: vec![] }).unwrap();

        let window = Arc::new(Window::default());
        let link = BrowserLink::new(e.clone(), window.clone());
        assert!(link.listen().unwrap() && link.listen().unwrap());
        let other = BrowserLink::new(e.clone(), window.clone());
        assert!(!other.listen().unwrap(), "another app has the pipe");

        let mut b = Browser::connect(&home);
        let fill = format!(r#"{{"id":2,"type":"fill","item":"{item}","url":"https://example.com/login"}}"#);
        assert!(b.ask(&fill).contains("not_paired"));
        b.send(&pair('1'));
        let (question, name) = window.question();
        assert_eq!(name, "Test browser");
        link.answer(question, false);
        assert!(b.read().contains("denied"));
        b.send(&pair('1'));
        link.answer(window.question().0, true);
        assert!(b.read().contains("\"ok\":true"));
        assert_eq!(link.browsers().iter().map(|b| b.name.as_str()).collect::<Vec<_>>(), ["Test browser"]);

        // Unlocked is what the window says, not what the engine has.
        assert!(b.ask(&fill).contains("locked"));
        b.send(r#"{"id":3,"type":"unlock"}"#);
        assert!(b.read().contains("\"ok\":true"));
        link.set_state(true, None);
        assert!(b.read().contains("\"unlocked\""));
        assert!(b.ask(&fill).contains("no_vault"));
        link.set_state(true, Some("V".into()));
        window.said();
        assert!(b.ask(&fill).contains("\"one\""));
        assert!(b.ask(&format!(r#"{{"id":4,"type":"copy","item":"{item}","field":"password"}}"#)).contains("\"ok\":true"));
        assert!(b.ask(r#"{"id":5,"type":"save","url":"https://new.example","username":"me","password":"two","item":null}"#).contains("\"ok\":true"));
        assert_eq!(window.said(), ["touched", "touched", "copy Password: one", "touched", "changed"]);

        // The idle time was over when the browser asked.
        *hold(&window.lock) = Some(link.clone());
        assert!(b.ask(&fill).contains("locked"));
        link.set_state(true, Some("V".into()));

        // A request that waits for the worker while the vault is locked gets nothing, also when
        // it is open again by the time it runs.
        let (go, wait) = mpsc::channel::<()>();
        hold(&e.tx).send(Box::new(move |_| wait.recv().unwrap())).unwrap();
        b.send(&fill);
        while window.said().last().is_none_or(|s| s != "touched") {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(200));
        link.set_state(false, None);
        link.set_state(true, Some("V".into()));
        go.send(()).unwrap();
        let got = loop {
            let got = b.read();
            if !got.contains("\"event\"") {
                break got;
            }
        };
        assert!(!got.contains("\"one\"") && got.contains("\"ok\":false"), "{got}");

        // A question that is open when it stops is answered with no, and the pipe is free.
        let mut c = Browser::connect(&home);
        c.send(&pair('2'));
        window.question();
        link.stop();
        assert!(read_message(&mut b.0).map_or(true, |m| m.is_none()), "closed");
        assert_eq!(link.browsers().len(), 1);
        assert!(other.listen().unwrap());
        other.stop();
        link.forget("1".repeat(32)).unwrap();
        assert!(link.browsers().is_empty());
    }
}
