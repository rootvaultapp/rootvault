//! The browser extension's socket in the TUI (design.md §15). Off by default; `B` in the
//! vault view switches it on and stores the choice in `tui.json` in the Rootvault home.
//!
//! The socket server runs connection threads in the core. The TUI has no worker thread:
//! the session belongs to the main loop. So vault requests come to the main loop as
//! [`Msg::Job`] and run between two key presses, and the loop waits for keys in short
//! slices while the socket listens, so a request does not wait for the next key. The
//! [`Bridge`] lives as long as the TUI: on the unlock screen it answers "locked", in the
//! vault view it serves the open vault.

use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossterm::event::{self, KeyCode, KeyEvent};
use ratatui::{
    Frame,
    style::Stylize,
    text::{Line, Text},
};
use rootvault_core::browser::{self, CustomHostDirs, ErrorCode, Frontend, PairedBrowser, PairedBrowsers, Reply, Server, VaultJob};
use rootvault_core::pairing::Code;
use rootvault_core::{Error, Home, Session};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Drop requests that wait longer than this for the main loop (a slow sync or a key
/// derivation runs), before the extension's own 15-second timeout.
pub const QUEUE_WAIT: Duration = Duration::from_secs(10);

/// Total wait for a request once it has started. It may finish after a timeout.
pub const RUN_WAIT: Duration = Duration::from_secs(60);

/// How often the main loop looks for requests while it waits for a key.
const SLICE: Duration = Duration::from_millis(50);

/// After this long, try again to listen when another Rootvault app had the socket.
const RETRY: Duration = Duration::from_secs(5);

/// The TUI's own settings (`tui.json` in the Rootvault home). They hold no vault data.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TuiSettings {
    /// Listen for the browser extension.
    pub browser_extension: bool,
}

impl TuiSettings {
    fn path(home: &Home) -> PathBuf {
        home.settings_path().with_file_name("tui.json")
    }

    pub fn load(home: &Home) -> TuiSettings {
        std::fs::read(Self::path(home)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, home: &Home) -> std::io::Result<()> {
        let path = Self::path(home);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, path)
    }
}

/// Whether the desktop app has Browser extension switched on (its `gui.json`): then the
/// TUI leaves the browsers' host manifests in place when it stops listening.
fn desktop_wants_host(home: &Home) -> bool {
    std::fs::read(home.settings_path().with_file_name("gui.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.get("browser_extension").and_then(serde_json::Value::as_bool))
        .unwrap_or(false)
}

/// A vault request of a browser, to run on the main loop.
pub struct Job {
    job: VaultJob,
    queued: Instant,
    start: mpsc::SyncSender<()>,
    reply: mpsc::SyncSender<Reply>,
}

impl Job {
    /// Run the request on the open vault, or answer that there is none. `unlocked`: the
    /// keystore is open (the vault picker), so the answer is "no vault" rather than "locked".
    pub fn run(self, session: Option<&mut Session>, unlocked: bool) {
        // The connection must still be waiting for this request to start.
        if self.queued.elapsed() >= QUEUE_WAIT || self.start.send(()).is_err() {
            return;
        }
        let reply = match session {
            Some(s) => {
                let job = self.job;
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || job(s)))
                    .unwrap_or_else(|_| Reply::err(ErrorCode::Failed, "Rootvault could not answer this request."))
            }
            None if unlocked => Reply::err(ErrorCode::NoVault, "No vault is open in Rootvault."),
            None => Reply::err(ErrorCode::Locked, "Rootvault is locked."),
        };
        let _ = self.reply.send(reply);
    }
}

/// What a connection thread hands to the main loop.
pub enum Msg {
    Job(Job),
    /// Copy a value the user picked in the browser.
    Copy(Zeroizing<String>, String),
    /// The browser asks the user to unlock.
    ShowUnlock,
    /// The open vault changed (a login was saved).
    Changed,
    Pair { name: String, code: Code, reply: mpsc::Sender<bool> },
}

/// `None` while locked; else the name of the open vault (`Some(None)`: none open).
type State = Arc<Mutex<Option<Option<String>>>>;

struct TuiFrontend {
    tx: mpsc::Sender<Msg>,
    state: State,
}

impl Frontend for TuiFrontend {
    fn ask_pairing(&self, name: &str, code: &Code) -> bool {
        let (tx, rx) = mpsc::channel();
        if self.tx.send(Msg::Pair { name: name.into(), code: code.clone(), reply: tx }).is_err() {
            return false;
        }
        // A pairing the TUI dropped (it quit) is a no.
        rx.recv().unwrap_or(false)
    }

    fn unlocked(&self) -> Option<Option<String>> {
        self.state.lock().unwrap().clone()
    }

    fn show_unlock(&self) {
        let _ = self.tx.send(Msg::ShowUnlock);
    }

    fn with_session(&self, job: VaultJob) -> Option<Reply> {
        let queued = Instant::now();
        let (start, started) = mpsc::sync_channel(0);
        let (reply, answer) = mpsc::sync_channel(1);
        let timeout = || Some(Reply::err(ErrorCode::Failed, "Rootvault did not answer in time. Try again when the terminal UI is idle."));
        if self.tx.send(Msg::Job(Job { job, queued, start, reply })).is_err() {
            return timeout();
        }
        if started.recv_timeout(QUEUE_WAIT.saturating_sub(queued.elapsed())).is_err() {
            return timeout();
        }
        answer.recv_timeout(RUN_WAIT.saturating_sub(queued.elapsed())).ok().or_else(timeout)
    }

    fn copy(&self, value: Zeroizing<String>, what: &str) {
        let _ = self.tx.send(Msg::Copy(value, what.into()));
    }

    /// The TUI has no idle lock: it stays unlocked while it is open (design.md §1).
    fn touched(&self) {}

    fn changed(&self) {
        let _ = self.tx.send(Msg::Changed);
    }

    fn app(&self) -> &'static str {
        "terminal"
    }
}

/// The browser extension's socket for the whole run of the TUI.
pub struct Bridge {
    /// `None`: a stand-in that never listens (tests, and while the bridge is handed over).
    home: Option<Home>,
    settings: TuiSettings,
    server: Option<Server>,
    /// Why the socket is not open although the switch is on.
    error: Option<String>,
    /// Another Rootvault app listens: try again from time to time.
    retry_at: Option<Instant>,
    tx: mpsc::Sender<Msg>,
    rx: mpsc::Receiver<Msg>,
    state: State,
    /// Messages read while waiting for a key, for the next [`Bridge::drain`].
    queue: VecDeque<Msg>,
    /// Pairing questions, the first one on screen.
    pairings: VecDeque<(String, Code, mpsc::Sender<bool>)>,
    /// What the last switch-on set up ("set up for Firefox, Zen, Chromium").
    installed: Option<String>,
}

impl Bridge {
    /// A bridge that never listens.
    pub fn off() -> Bridge {
        let (tx, rx) = mpsc::channel();
        Bridge {
            home: None,
            settings: TuiSettings::default(),
            server: None,
            error: None,
            retry_at: None,
            tx,
            rx,
            state: Arc::default(),
            queue: VecDeque::new(),
            pairings: VecDeque::new(),
            installed: None,
        }
    }

    /// The bridge of `home`; listens right away when the switch is on.
    pub fn new(home: &Home) -> Bridge {
        let mut b = Bridge::off();
        b.settings = TuiSettings::load(home);
        b.home = Some(home.clone());
        if b.settings.browser_extension {
            b.start();
        }
        b
    }

    pub fn enabled(&self) -> bool {
        self.settings.browser_extension
    }

    pub fn listening(&self) -> bool {
        self.server.is_some()
    }

    /// Why the socket is closed although the switch is on.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// What the switch set up: the browsers and folders, and folders that failed.
    pub fn installed(&self) -> Option<&str> {
        self.installed.as_deref()
    }

    /// The user's folders for Chromium-based browsers, as shown (`~/...`), with the paths.
    pub fn custom_dirs(&self) -> Vec<(String, std::path::PathBuf)> {
        let (Some(home), Some(user)) = (&self.home, std::env::home_dir()) else { return Vec::new() };
        CustomHostDirs::load(home).chromium.into_iter().map(|d| (browser::display_dir(&user, &d), d)).collect()
    }

    /// Add a folder for a Chromium-based browser (written at once while the switch is on).
    pub fn add_custom_dir(&mut self, typed: &str) -> Result<String, String> {
        let Some(home) = &self.home else { return Err("the browser extension is not available here".into()) };
        let user = std::env::home_dir().ok_or("no home directory")?;
        let host = if self.settings.browser_extension { browser::host_next_to_exe() } else { None };
        browser::add_custom_dir(home, &user, typed, host.as_deref()).map_err(|e| e.to_string())
    }

    /// Remove one of the user's folders and the manifest written there.
    pub fn remove_custom_dir(&mut self, dir: &std::path::Path) -> Result<(), String> {
        let Some(home) = &self.home else { return Ok(()) };
        browser::remove_custom_dir(home, dir).map_err(|e| e.to_string())
    }

    /// Switch listening on or off and remember it. Returns a status message.
    pub fn set_enabled(&mut self, on: bool) -> String {
        let Some(home) = self.home.clone() else { return "the browser extension is not available here".into() };
        self.settings.browser_extension = on;
        let saved = self.settings.save(&home);
        if on {
            self.start();
        } else {
            self.stop();
        }
        match (saved, on, &self.error) {
            (Err(e), _, _) => format!("could not save the setting: {e}"),
            (Ok(()), true, Some(e)) => e.clone(),
            (Ok(()), true, None) => "browser extension on: pair the browser from its Rootvault button".into(),
            (Ok(()), false, _) => "browser extension off".into(),
        }
    }

    fn start(&mut self) {
        let Some(home) = self.home.clone() else { return };
        self.retry_at = None;
        let host = match browser::host_next_to_exe() {
            Some(h) => h,
            None => {
                self.error = Some("rootvault-native-host was not found next to rootvault-tui; install it there to use the browser extension".into());
                return;
            }
        };
        let Some(user) = std::env::home_dir() else {
            self.error = Some("no home directory".into());
            return;
        };
        match browser::install_manifests(&user, &host, &CustomHostDirs::load(&home).chromium) {
            Ok(installed) => {
                let names: Vec<&str> = installed.done.iter().map(|(b, _)| b.as_str()).collect();
                let mut text = format!("Set up for {}.", names.join(", "));
                for (dir, why) in &installed.failed {
                    text.push_str(&format!(" Could not write to {dir}: {why}."));
                }
                self.installed = Some(text);
            }
            Err(e) => {
                self.error = Some(format!("could not set up the browsers: {e}"));
                return;
            }
        }
        let frontend = Arc::new(TuiFrontend { tx: self.tx.clone(), state: self.state.clone() });
        match Server::start(&home, frontend) {
            Ok(server) => {
                self.server = Some(server);
                self.error = None;
            }
            Err(Error::Exists(_)) => {
                self.error = Some("another Rootvault app (the desktop app or another rootvault-tui) serves the browser now; this one takes over when it quits".into());
                self.retry_at = Some(Instant::now() + RETRY);
            }
            Err(e) => self.error = Some(format!("could not open the browser extension's socket: {e}")),
        }
    }

    /// Listen on `path` without touching the browsers' manifests (tests).
    #[cfg(test)]
    pub fn listen_at(&mut self, path: &std::path::Path, home: &Home) {
        self.home = Some(home.clone());
        self.settings.browser_extension = true;
        let frontend = Arc::new(TuiFrontend { tx: self.tx.clone(), state: self.state.clone() });
        self.server = Some(Server::start_at(path, home, frontend).unwrap());
    }

    fn stop(&mut self) {
        self.server = None;
        self.error = None;
        self.installed = None;
        self.retry_at = None;
        for (_, _, reply) in self.pairings.drain(..) {
            let _ = reply.send(false);
        }
        if let Some(home) = &self.home
            && !desktop_wants_host(home)
            && let Some(user) = std::env::home_dir()
        {
            browser::uninstall_manifests(&user, &CustomHostDirs::load(home).chromium);
        }
    }

    /// Tell the bridge whether the TUI is unlocked and which vault is open; connected
    /// browsers get a `locked` or `unlocked` event when that changes.
    pub fn set_state(&mut self, now: Option<Option<String>>) {
        let event = if matches!(now, Some(Some(_))) { "unlocked" } else { "locked" };
        {
            let mut state = self.state.lock().unwrap();
            if *state == now {
                return;
            }
            *state = now;
        }
        if let Some(server) = &self.server {
            server.notify(event);
        }
    }

    /// Wait up to `total` for a key; `Ok(true)` when one is ready. Returns early when a
    /// browser request came in, so the loop can answer it.
    pub fn wait(&mut self, total: Duration) -> std::io::Result<bool> {
        if self.server.is_none() && self.pairings.is_empty() {
            return event::poll(total);
        }
        let end = Instant::now() + total;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if event::poll(left.min(SLICE))? {
                return Ok(true);
            }
            while let Ok(m) = self.rx.try_recv() {
                self.queue.push_back(m);
            }
            if !self.queue.is_empty() || left.is_zero() {
                return Ok(false);
            }
        }
    }

    /// The messages that came in since the last call. Pairing questions stay here (the
    /// popup of [`Bridge::draw`]).
    pub fn drain(&mut self) -> Vec<Msg> {
        if self.retry_at.is_some_and(|t| Instant::now() >= t) {
            self.start();
        }
        while let Ok(m) = self.rx.try_recv() {
            self.queue.push_back(m);
        }
        let mut out = Vec::new();
        for m in self.queue.drain(..) {
            match m {
                // Asked just before the switch went off.
                Msg::Pair { reply, .. } if self.server.is_none() => {
                    let _ = reply.send(false);
                }
                Msg::Pair { name, code, reply } => self.pairings.push_back((name, code, reply)),
                m => out.push(m),
            }
        }
        out
    }

    /// Keys for the pairing question. Returns whether the key was used.
    pub fn key(&mut self, k: &KeyEvent) -> bool {
        if self.pairings.is_empty() {
            return false;
        }
        let answer = match k.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => Some(true),
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => Some(false),
            _ => None,
        };
        if let Some(a) = answer
            && let Some((_, _, reply)) = self.pairings.pop_front()
        {
            let _ = reply.send(a);
        }
        true
    }

    /// The pairing question, over whatever the TUI shows.
    pub fn draw(&self, frame: &mut Frame) {
        let Some((name, code, _)) = self.pairings.front() else { return };
        let area = frame.area();
        if crate::ui::is_too_small(area.width, area.height) {
            return;
        }
        let mut lines = vec![
            Line::from(format!("“{name}” asks to fill and save logins with Rootvault.")),
            Line::from(""),
            Line::from("Allow it only if the browser shows the same emoji and letters:"),
            Line::from(""),
        ];
        lines.extend(crate::ui::code_lines(code));
        lines.extend([
            Line::from(""),
            Line::from("A browser you allow can ask for any login of the open vault while this terminal UI runs unlocked; it gets one only when you pick it there.".dim()),
            Line::from(""),
            Line::from("y = allow · n/Esc = deny".dim()),
        ]);
        crate::ui::popup_fit(frame, "Pair a browser", Text::from(lines), 70);
    }

    /// Ring the terminal's bell: many terminals then mark their window or tab.
    pub fn bell(&self) {
        let mut out = std::io::stdout();
        let _ = out.write_all(b"\x07").and_then(|()| out.flush());
    }

    /// The paired browsers of this installation.
    pub fn paired(&self) -> Vec<PairedBrowser> {
        self.home.as_ref().map(|h| PairedBrowsers::load(h).browsers).unwrap_or_default()
    }

    /// Remove a paired browser and close its connections.
    pub fn forget(&self, client: &str) -> Result<(), String> {
        let Some(home) = &self.home else { return Ok(()) };
        match &self.server {
            Some(server) => server.forget(client),
            None => PairedBrowsers::forget(home, client),
        }
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
pub(crate) mod tests;
