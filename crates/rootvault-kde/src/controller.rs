//! The one QObject QML talks to. QML sends an operation name and JSON arguments with
//! `request`; the operation runs on the shared worker thread and the answer comes back on
//! the Qt thread as `replied(id, ok, json)`. Locking bumps an epoch, so answers to jobs
//! sent before the lock are dropped.
//!
//! The controller keeps a copy of the open vault (like the GNOME app's `Ui::view`); the
//! list, the detail pane and copying read it on the Qt thread without a worker job.

#[cxx_qt::bridge]
pub mod qobject {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    #[auto_cxx_name]
    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qml_singleton]
        #[qproperty(bool, unlocked)]
        #[qproperty(QString, view)]
        #[qproperty(i32, revision)]
        #[qproperty(bool, hardened)]
        #[qproperty(QString, sync_error)]
        #[qproperty(QString, settings)]
        #[qproperty(QString, version)]
        #[qproperty(bool, tray_active)]
        type Controller = super::ControllerRust;

        /// Start `op` with JSON `args`; the answer arrives as `replied` with the returned id.
        #[qinvokable]
        fn request(self: Pin<&mut Controller>, op: &QString, args: &QString) -> i32;

        /// A read-only question answered from the open vault on the Qt thread (JSON in and
        /// out); see `queries`.
        #[qinvokable]
        fn query(self: &Controller, name: &QString, args: &QString) -> QString;

        /// The labels of the login a store address needs ("user\tsecret"), or "".
        #[qinvokable]
        fn store_login_labels(self: &Controller, location: &QString) -> QString;

        /// The list rows for a search and a filter (JSON).
        #[qinvokable]
        fn items(self: &Controller, query: &QString, filter: &QString) -> QString;

        /// The detail pane of an item (JSON, without secret values).
        #[qinvokable]
        fn detail(self: &Controller, id: &QString) -> QString;

        /// One secret value, for showing it on request.
        #[qinvokable]
        fn reveal(self: &Controller, id: &QString, key: &QString) -> QString;

        /// The current one-time code of a TOTP field.
        #[qinvokable]
        fn totp(self: &Controller, id: &QString, key: &QString) -> QString;

        #[qinvokable]
        fn copy_field(self: Pin<&mut Controller>, id: &QString, key: &QString, what: &QString);

        /// The shortcuts: "username", "password", "totp", "reference:<key>".
        #[qinvokable]
        fn copy_item(self: Pin<&mut Controller>, id: &QString, which: &QString);

        /// The web address of an item ("" when it has none).
        #[qinvokable]
        fn item_url(self: &Controller, id: &QString) -> QString;

        #[qinvokable]
        fn history(self: &Controller, id: &QString) -> QString;

        #[qinvokable]
        fn copy_history(self: Pin<&mut Controller>, id: &QString, key: &QString, index: i32, what: &QString);

        /// Copy a value QML holds (generator results, codes).
        #[qinvokable]
        fn copy_text(self: Pin<&mut Controller>, text: &QString, secret: bool, what: &QString);

        /// The item form for item `id` or a new item of `template` (JSON).
        #[qinvokable]
        fn editor_form(self: &Controller, id: &QString, type_id: &QString) -> QString;

        /// The strength note of a secret value (JSON).
        #[qinvokable]
        fn strength(self: &Controller, value: &QString) -> QString;

        /// Usernames used often in the vault (JSON list).
        #[qinvokable]
        fn usernames(self: &Controller) -> QString;

        /// The user's addresses and plus addresses for the site of `url` (JSON).
        #[qinvokable]
        fn emails(self: &Controller, url: &QString) -> QString;

        /// A random address at a catch-all domain.
        #[qinvokable]
        fn catch_all_address(self: &Controller, domain: &QString) -> QString;

        /// A new Ed25519 key pair (JSON: privateKey, publicKey, fingerprint, or error).
        /// The private key is encrypted unless `passphrase` is empty.
        #[qinvokable]
        fn generate_ssh(self: &Controller, comment: &QString, passphrase: &QString) -> QString;

        /// Sync the open vault in the background; overlapping requests are merged.
        #[qinvokable]
        fn sync(self: Pin<&mut Controller>);

        /// Store the GUI settings (JSON).
        #[qinvokable]
        fn save_settings(self: Pin<&mut Controller>, json: &QString);

        /// Drop every key and show the unlock screen.
        #[qinvokable]
        fn lock(self: Pin<&mut Controller>);

        /// Lock and say why.
        #[qinvokable]
        fn lock_because(self: Pin<&mut Controller>, reason: &QString);

        #[qsignal]
        fn replied(self: Pin<&mut Controller>, id: i32, ok: bool, json: QString);

        /// The vault was locked (by the user, a timer, the session or from outside).
        #[qsignal]
        fn locked(self: Pin<&mut Controller>, reason: QString);

        /// A short message for the user.
        #[qsignal]
        fn notice(self: Pin<&mut Controller>, text: QString);

        /// Show the window (a second start, the tray, `rootvault gui`).
        #[qsignal]
        fn activate_requested(self: Pin<&mut Controller>);

        #[qsignal]
        fn quit_requested(self: Pin<&mut Controller>);

        /// A browser asks to be allowed; answer with `answerPairing`. `code` is the
        /// pairing code as JSON (grid, letters).
        #[qsignal]
        fn pairing_requested(self: Pin<&mut Controller>, question: QString, code: QString);

        #[qinvokable]
        fn answer_pairing(self: Pin<&mut Controller>, allow: bool);

        /// Read a QR code with camera `index`: `purpose` "request" (a new device's
        /// request, kept for approving it), "answer" (the answer for this joining
        /// device), "paper" (a paper backup, kept for restoring it) or "wifi" (a Wi-Fi
        /// network for the item form). Ends with `scanDone`.
        #[qinvokable]
        fn scan_start(self: Pin<&mut Controller>, purpose: &QString, index: i32);

        #[qinvokable]
        fn scan_stop(self: Pin<&mut Controller>);

        #[qsignal]
        fn scan_frame(self: Pin<&mut Controller>, picture: QString, progress: QString);

        #[qsignal]
        fn scan_problem(self: Pin<&mut Controller>, text: QString);

        /// `json`: for a request `{name, code}`, for an answer or a paper backup `{}`, for a Wi-Fi network
        /// its item fields; an error text when not `ok`.
        #[qsignal]
        fn scan_done(self: Pin<&mut Controller>, ok: bool, json: QString);

        /// Print the paper backup on screen with the system's print dialog; ends with
        /// `paperPrinted`.
        #[qinvokable]
        fn print_paper(self: Pin<&mut Controller>);

        /// `printed` is false when the user cancelled or there was an `error`.
        #[qsignal]
        fn paper_printed(self: Pin<&mut Controller>, printed: bool, error: QString);

        /// The window is being closed: lock. True when Rootvault keeps running in the
        /// tray (QML then hides the window instead of quitting).
        #[qinvokable]
        fn window_closing(self: Pin<&mut Controller>) -> bool;

        /// Keep the window size for the next start (shared with the GNOME app).
        #[qinvokable]
        fn remember_size(self: Pin<&mut Controller>, width: i32, height: i32);
    }

    impl cxx_qt::Initialize for Controller {}
    impl cxx_qt::Threading for Controller {}
}

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use cxx_qt::{CxxQtThread, CxxQtType, Threading};
use cxx_qt_lib::QString;
use rootvault_core::Home;
use rootvault_core::crypto::KdfProfile;
use rootvault_core::model::FieldKind;
use rootvault_core::totp::Totp;
use rootvault_desktop::clipboard::{self, Served};
use rootvault_desktop::lock_watch::{self, LockEvent};
use rootvault_desktop::{Backend, Core, GuiSettings, View};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::dbus::AppEvent;
use crate::{app, ops, view};

/// The D-Bus events of `main`'s connection, picked up once the controller exists.
pub static APP_EVENTS: Mutex<Option<async_channel::Receiver<AppEvent>>> = Mutex::new(None);

/// What Rootvault put on the clipboard last.
enum Copied {
    DataControl(Served),
    Qt(Zeroizing<String>),
}

#[derive(Default)]
pub struct ControllerRust {
    unlocked: bool,
    /// The header of the open vault as JSON ("" when none is open).
    view: QString,
    /// Bumped whenever the open vault changed: QML asks for the list again.
    revision: i32,
    hardened: bool,
    /// The last sync error ("" when the last sync worked).
    sync_error: QString,
    /// The GUI settings as JSON.
    settings: QString,
    version: QString,
    home: Option<Home>,
    gui: GuiSettings,
    backend: Option<Backend>,
    epoch: u64,
    next_id: i32,
    data: Option<Arc<View>>,
    clip: Option<(Copied, u64)>,
    clip_gen: u64,
    sync_running: bool,
    sync_again: bool,
    last_sync: Option<Instant>,
    /// The vault folder being watched for changes (local stores only).
    watched: Arc<Mutex<Option<String>>>,
    tray_active: bool,
    tray: Option<rootvault_desktop::tray::TrayHandle>,
    /// The browser extension's socket while it is switched on.
    browser: Option<rootvault_desktop::browser::Link>,
    /// The answer channel of the pairing question on screen.
    pairing: Option<std::sync::mpsc::Sender<bool>>,
    /// The vault's Wi-Fi items as last seen (`rootvault_core::wifi::vault_mark`): a change
    /// runs the Wi-Fi sync.
    wifi_mark: Option<rootvault_core::crypto::Hash>,
    /// The last time the user did something through a paired browser (ms).
    touched_ms: i64,
    camera: Option<crate::qr::Camera>,
    /// Bumped per scan, so events of a stopped camera are dropped.
    scan_gen: u64,
}

fn qs(s: &str) -> QString {
    QString::from(s)
}

impl cxx_qt::Initialize for qobject::Controller {
    fn initialize(mut self: Pin<&mut Self>) {
        // Not first thing in `main`: a process that is not dumpable owns its /proc entries
        // as root, and xdg-desktop-portal then cannot identify it and refuses every call.
        // QApplication has talked to the portal by now, and printing (paper backups) has a
        // connection of its own. No secret is in memory yet.
        rootvault_desktop::print::connect();
        let hardened = rootvault_core::harden::disable_core_dumps();
        self.as_mut().set_hardened(hardened);
        self.as_mut().set_version(qs(env!("CARGO_PKG_VERSION")));
        let home = match Home::from_env() {
            Ok(h) => h,
            Err(e) => {
                eprintln!("rootvault-kde: {e}");
                std::process::exit(1);
            }
        };
        let insecure = cfg!(debug_assertions) && std::env::var_os("ROOTVAULT_INSECURE_TEST").is_some();
        let profile = if insecure { KdfProfile::insecure_test() } else { KdfProfile::standard() };
        let gui = GuiSettings::load(&home);
        self.as_mut().set_settings(qs(&settings_json(&gui).to_string()));
        {
            let mut r = self.as_mut().rust_mut();
            r.gui = gui;
            r.home = Some(home.clone());
            r.backend = Some(Backend::start(Core::new(home, profile, !insecure)));
        }
        let thread = self.qt_thread();
        if let Some(rx) = APP_EVENTS.lock().ok().and_then(|mut e| e.take()) {
            let thread = thread.clone();
            std::thread::spawn(move || {
                while let Ok(ev) = rx.recv_blocking() {
                    let _ = thread.queue(move |mut c| match ev {
                        AppEvent::Activate => c.as_mut().activate_requested(),
                        AppEvent::Lock => c.as_mut().lock(),
                        AppEvent::Quit => c.as_mut().quit_requested(),
                    });
                }
            });
        }
        // Suspend always locks; a locked screen does when the setting says so.
        let rx = lock_watch::start();
        {
            let thread = thread.clone();
            std::thread::spawn(move || {
                while let Ok(ev) = rx.recv_blocking() {
                    let _ = thread.queue(move |mut c| {
                        if ev == LockEvent::Suspend || c.rust().gui.lock_on_screen_lock {
                            c.as_mut().lock();
                        }
                    });
                }
            });
        }
        start_timers(thread.clone());
        watch_wifi(thread.clone());
        watch_store(thread, self.rust().watched.clone());
        self.as_mut().apply_tray();
        self.as_mut().apply_browser(false);
    }
}

fn settings_json(s: &GuiSettings) -> Value {
    serde_json::to_value(s).unwrap_or(Value::Null)
}

/// The idle lock (checked every 10 s) and the sync timer (every 30 s).
fn start_timers(thread: CxxQtThread<qobject::Controller>) {
    std::thread::spawn(move || {
        let mut tick = 0u32;
        loop {
            std::thread::sleep(Duration::from_secs(10));
            tick += 1;
            let sync = tick.is_multiple_of(3);
            if thread
                .queue(move |mut c| {
                    let minutes = c.rust().gui.idle_lock_minutes;
                    let last = app::ffi::last_input_ms().max(c.rust().touched_ms);
                    let idle_ms = rootvault_core::hlc::now_millis() as i64 - last;
                    if *c.unlocked() && minutes > 0 && idle_ms >= i64::from(minutes) * 60_000 {
                        let reason = format!("Locked after {minutes} minute{} without input.", if minutes == 1 { "" } else { "s" });
                        c.as_mut().lock_because(&qs(&reason));
                        return;
                    }
                    if sync && c.rust().last_sync.is_none_or(|t| t.elapsed() >= Duration::from_secs(25)) {
                        c.as_mut().sync();
                    }
                })
                .is_err()
            {
                return;
            }
        }
    });
}

/// Run the Wi-Fi sync when NetworkManager's saved networks change (a second after the
/// last signal: one change sends several).
fn watch_wifi(thread: CxxQtThread<qobject::Controller>) {
    let rx = rootvault_desktop::wifi::watch();
    std::thread::spawn(move || {
        while rx.recv_blocking().is_ok() {
            std::thread::sleep(Duration::from_secs(1));
            while rx.try_recv().is_ok() {}
            let queued = thread.queue(|mut c| {
                if *c.unlocked() && c.rust().data.is_some() {
                    c.as_mut().wifi_run(true);
                }
            });
            if queued.is_err() {
                return;
            }
        }
    });
}

/// Sync soon after files change in the vault folder (a sync tool delivered them). A
/// remote store is polled by the sync timer instead.
fn watch_store(thread: CxxQtThread<qobject::Controller>, watched: Arc<Mutex<Option<String>>>) {
    std::thread::spawn(move || {
        let mut last: Option<(String, Vec<Option<SystemTime>>)> = None;
        let mut changed_at: Option<Instant> = None;
        loop {
            std::thread::sleep(Duration::from_millis(1000));
            let store = watched.lock().ok().and_then(|w| w.clone());
            let Some(store) = store else {
                last = None;
                continue;
            };
            let stamps: Vec<Option<SystemTime>> = ["chain", "snapshots", "pending", "keys"]
                .iter()
                .map(|d| std::fs::metadata(std::path::Path::new(&store).join(d)).and_then(|m| m.modified()).ok())
                .collect();
            if let Some((s, old)) = &last
                && *s == store
                && *old != stamps
            {
                changed_at = Some(Instant::now());
            }
            last = Some((store, stamps));
            // Debounce: a sync tool writes several files in a row.
            if changed_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(1500)) {
                changed_at = None;
                if thread.queue(|mut c| c.as_mut().sync()).is_err() {
                    return;
                }
            }
        }
    });
}

/// A desktop notification (sync messages, security alerts).
fn notify(title: String, body: String) {
    std::thread::spawn(move || {
        let Ok(conn) = zbus::blocking::Connection::session() else { return };
        let app_id = rootvault_core::desktop_app::APP_ID;
        let hints: std::collections::HashMap<&str, zbus::zvariant::Value> = [("desktop-entry", zbus::zvariant::Value::from(app_id))].into();
        let _ = conn.call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &("Rootvault", 0u32, app_id, title.as_str(), body.as_str(), Vec::<&str>::new(), hints, -1i32),
        );
    });
}

impl qobject::Controller {
    fn data(&self) -> Option<Arc<View>> {
        self.rust().data.clone()
    }

    /// The open vault changed: keep the copy and tell QML.
    fn set_data(mut self: Pin<&mut Self>, v: Option<View>) {
        let header = v.as_ref().map(|v| view::header(v).to_string()).unwrap_or_default();
        // Unlocked, edited here or synced from elsewhere: the worker decides whether the
        // Wi-Fi sync is on and has something to do.
        let mark = v.as_ref().and_then(|v| v.state.as_ref()).map(rootvault_core::wifi::vault_mark);
        let wifi_changed = mark.is_some() && mark != self.rust().wifi_mark;
        self.as_mut().rust_mut().wifi_mark = mark;
        let store = v.as_ref().map(|v| v.store.clone()).filter(|s| !s.contains("://"));
        if let Ok(mut w) = self.rust().watched.lock() {
            *w = store;
        }
        self.as_mut().rust_mut().data = v.map(Arc::new);
        self.as_mut().set_view(qs(&header));
        let r = self.rust().revision.wrapping_add(1);
        self.as_mut().set_revision(r);
        if wifi_changed {
            self.as_mut().wifi_run(false);
        }
    }

    /// Run the Wi-Fi sync in the background and tell the user what changed.
    fn wifi_run(self: Pin<&mut Self>, system_changed: bool) {
        use rootvault_desktop::wifi;
        let Some(backend) = self.rust().backend.clone() else { return };
        let epoch = self.rust().epoch;
        let thread = self.qt_thread();
        backend.send(move |c| {
            let out = if system_changed { wifi::system_changed(c) } else { wifi::background(c) };
            let Some(out) = out else { return };
            let view = out.summary.is_some().then(|| c.view());
            let _ = thread.queue(move |mut c| {
                if c.rust().epoch != epoch {
                    return;
                }
                for m in out.summary.into_iter().chain(out.problems) {
                    notify("Rootvault".into(), m);
                }
                if let Some(v) = view {
                    c.as_mut().set_data(v);
                }
            });
        });
    }

    pub fn request(mut self: Pin<&mut Self>, op: &QString, args: &QString) -> i32 {
        let id = {
            let mut r = self.as_mut().rust_mut();
            r.next_id = r.next_id.wrapping_add(1);
            r.next_id
        };
        let Some(backend) = self.rust().backend.clone() else { return id };
        let epoch = self.rust().epoch;
        let op = op.to_string();
        let args = Zeroizing::new(args.to_string());
        let thread = self.qt_thread();
        backend.send(move |core| {
            let mut a: Value = serde_json::from_str(&args).unwrap_or(Value::Null);
            drop(args);
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ops::run(core, &op, &a)))
                .unwrap_or_else(|_| Err(format!("Rootvault hit an internal error during “{op}”.")));
            ops::wipe(&mut a);
            let (ok, data, view, unlocked) = match r {
                Ok(r) => {
                    let view = r.view.then(|| core.view());
                    (true, r.data.to_string(), view, r.unlocked)
                }
                Err(e) => (false, Value::String(e).to_string(), None, None),
            };
            let _ = thread.queue(move |mut c| {
                if c.rust().epoch != epoch {
                    return;
                }
                if let Some(u) = unlocked {
                    c.as_mut().set_unlocked(u);
                    if u {
                        c.as_mut().rust_mut().touched_ms = rootvault_core::hlc::now_millis() as i64;
                        c.as_mut().unlocked_changed_extras();
                    }
                }
                if let Some(v) = view {
                    let first = v.is_some() && c.rust().data.is_none();
                    c.as_mut().set_data(v);
                    // A vault opened: sync it right away; the browsers can list its logins.
                    if first {
                        c.as_mut().sync();
                        c.notify_browsers("unlocked");
                    }
                }
                c.as_mut().replied(id, ok, qs(&data));
            });
        });
        id
    }

    pub fn query(&self, name: &QString, args: &QString) -> QString {
        let a = Zeroizing::new(args.to_string());
        let mut a: Value = serde_json::from_str(&a).unwrap_or(Value::Null);
        let name = name.to_string();
        let data = self.data();
        let r = match name.as_str() {
            "browserInfo" => self.browser_info(),
            "browserForget" | "browserAddDir" | "browserRemoveDir" => self.browser_change(&name, &a),
            _ => crate::queries::run(data.as_deref(), &name, &a),
        };
        ops::wipe(&mut a);
        qs(&r.to_string())
    }

    pub fn store_login_labels(&self, location: &QString) -> QString {
        match rootvault_core::flows::store_login_labels(location.to_string().trim()) {
            Some((user, secret)) => qs(&format!("{user}\t{secret}")),
            None => QString::default(),
        }
    }

    pub fn items(&self, query: &QString, filter: &QString) -> QString {
        let Some(v) = self.data() else { return qs("{\"rows\":[],\"other\":[0,0,0]}") };
        let f = view::filter_from(&serde_json::from_str(&filter.to_string()).unwrap_or(Value::Null));
        qs(&view::items(&v, &query.to_string(), &f).to_string())
    }

    pub fn detail(&self, id: &QString) -> QString {
        let Some(v) = self.data() else { return qs("null") };
        qs(&view::detail(&v, &id.to_string()).to_string())
    }

    pub fn reveal(&self, id: &QString, key: &QString) -> QString {
        let Some(v) = self.data() else { return QString::default() };
        view::field(&v, &id.to_string(), &key.to_string()).map(|f| qs(&f.value)).unwrap_or_default()
    }

    pub fn totp(&self, id: &QString, key: &QString) -> QString {
        let Some(v) = self.data() else { return QString::default() };
        qs(&view::totp_text(&v, &id.to_string(), &key.to_string()))
    }

    pub fn copy_field(self: Pin<&mut Self>, id: &QString, key: &QString, what: &QString) {
        let Some(v) = self.data() else { return };
        if let Some((value, secret)) = view::copy_value(&v, &id.to_string(), &key.to_string()) {
            self.copy(&value, secret, &what.to_string());
        }
    }

    pub fn copy_item(mut self: Pin<&mut Self>, id: &QString, which: &QString) {
        let Some(v) = self.data() else { return };
        let id = id.to_string();
        let which = which.to_string();
        let (found, what) = match which.as_str() {
            "username" => (view::first_value(&v, &id, &["username", "email"], false), "Username"),
            "password" => (view::first_value(&v, &id, &["password"], true), "Password"),
            "totp" => (view::first_of_kind(&v, &id, FieldKind::Totp).and_then(|t| Totp::parse(&t).ok()).map(|t| (t.now().0, true)), "One-time code"),
            w => match w.strip_prefix("reference:") {
                Some(key) => match v.state.as_ref().map(|st| st.reference(&id, key)) {
                    Some(Ok(r)) => (Some((r.to_string(), false)), "Secret reference"),
                    Some(Err(e)) => {
                        self.as_mut().notice(qs(&e.to_string()));
                        return;
                    }
                    None => (None, "Secret reference"),
                },
                None => return,
            },
        };
        match found {
            Some((value, secret)) => self.copy(&value, secret, what),
            None if which == "totp" => self.as_mut().notice(qs("This item has no one-time code.")),
            None => self.as_mut().notice(qs(&format!("This item has no {}.", what.to_lowercase()))),
        }
    }

    pub fn item_url(&self, id: &QString) -> QString {
        let Some(v) = self.data() else { return QString::default() };
        view::first_of_kind(&v, &id.to_string(), FieldKind::Url).and_then(|u| view::web_url(&u)).map(|u| qs(&u)).unwrap_or_default()
    }

    pub fn history(&self, id: &QString) -> QString {
        let Some(v) = self.data() else { return qs("null") };
        qs(&view::history(&v, &id.to_string()).to_string())
    }

    pub fn copy_history(self: Pin<&mut Self>, id: &QString, key: &QString, index: i32, what: &QString) {
        let Some(v) = self.data() else { return };
        if let Some((value, secret)) = view::history_value(&v, &id.to_string(), &key.to_string(), index.max(0) as usize) {
            self.copy(&value, secret, &what.to_string());
        }
    }

    pub fn editor_form(&self, id: &QString, type_id: &QString) -> QString {
        let Some(v) = self.data() else { return qs("null") };
        qs(&crate::editor::form(&v, &id.to_string(), &type_id.to_string()).to_string())
    }

    pub fn strength(&self, value: &QString) -> QString {
        let v = Zeroizing::new(value.to_string());
        qs(&crate::editor::strength_json(&v).to_string())
    }

    pub fn usernames(&self) -> QString {
        let Some(v) = self.data() else { return qs("[]") };
        qs(&crate::editor::usernames(&v).to_string())
    }

    pub fn emails(&self, url: &QString) -> QString {
        let Some(v) = self.data() else { return qs("{}") };
        qs(&crate::editor::emails(&v, &url.to_string()).to_string())
    }

    pub fn catch_all_address(&self, domain: &QString) -> QString {
        rootvault_core::generator::catch_all(&domain.to_string()).map(|g| qs(&g.value)).unwrap_or_default()
    }

    pub fn generate_ssh(&self, comment: &QString, passphrase: &QString) -> QString {
        let c = comment.to_string();
        let passphrase = Zeroizing::new(passphrase.to_string());
        let j = match rootvault_core::ssh::generate_ed25519(if c.trim().is_empty() { "rootvault" } else { c.trim() }, &passphrase) {
            Ok(k) => serde_json::json!({ "privateKey": k.private_key.as_str(), "publicKey": k.public_key, "fingerprint": k.fingerprint }),
            Err(e) => serde_json::json!({ "error": e.to_string() }),
        };
        qs(&j.to_string())
    }

    pub fn copy_text(self: Pin<&mut Self>, text: &QString, secret: bool, what: &QString) {
        let text = Zeroizing::new(text.to_string());
        self.copy(&text, secret, &what.to_string());
    }

    /// Copy `value`. Secrets are marked so clipboard managers (Klipper) skip them, and
    /// are cleared after the configured time if the clipboard still holds them.
    fn copy(mut self: Pin<&mut Self>, value: &str, secret: bool, what: &str) {
        self.as_mut().clear_clipboard();
        // The data-control protocol keeps serving the value while the window is not
        // focused; without it (X11, some compositors) the Qt clipboard does.
        let copied = match clipboard::copy(value, secret) {
            Ok(s) => Copied::DataControl(s),
            Err(_) => {
                app::ffi::set_clipboard(&qs(value), secret);
                Copied::Qt(Zeroizing::new(value.to_string()))
            }
        };
        let secs = self.rust().gui.clipboard_seconds;
        let generation = {
            let mut r = self.as_mut().rust_mut();
            r.clip_gen += 1;
            let g = r.clip_gen;
            r.clip = Some((copied, g));
            g
        };
        let msg = if secret && secs > 0 { format!("{what} copied; cleared in {secs} s") } else { format!("{what} copied") };
        self.as_mut().notice(qs(&msg));
        // 0: never cleared on a timer (still when Rootvault locks).
        if secs == 0 {
            return;
        }
        let thread = self.qt_thread();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(u64::from(secs)));
            let _ = thread.queue(move |mut c| {
                if c.rust().clip.as_ref().is_some_and(|(_, g)| *g == generation) {
                    c.as_mut().clear_clipboard();
                }
            });
        });
    }

    /// Empty the clipboard if it still holds what Rootvault copied last.
    fn clear_clipboard(mut self: Pin<&mut Self>) {
        match self.as_mut().rust_mut().clip.take() {
            Some((Copied::DataControl(s), _)) => s.clear(),
            Some((Copied::Qt(text), _)) => app::ffi::clear_clipboard_if(&qs(&text)),
            None => {}
        }
    }

    pub fn sync(mut self: Pin<&mut Self>) {
        if self.rust().data.is_none() {
            return;
        }
        if self.rust().sync_running {
            self.as_mut().rust_mut().sync_again = true;
            return;
        }
        {
            let mut r = self.as_mut().rust_mut();
            r.sync_running = true;
            r.last_sync = Some(Instant::now());
        }
        let Some(backend) = self.rust().backend.clone() else { return };
        let epoch = self.rust().epoch;
        let thread = self.qt_thread();
        backend.send(move |c| {
            let out = ops::sync(c);
            let view = c.view();
            let _ = thread.queue(move |mut c| {
                if c.rust().epoch != epoch {
                    return;
                }
                c.as_mut().rust_mut().sync_running = false;
                for m in out.messages {
                    notify("Rootvault".into(), m);
                }
                for a in out.alerts {
                    notify("Rootvault security alert".into(), a);
                }
                c.as_mut().set_sync_error(qs(out.error.as_deref().unwrap_or("")));
                if view.is_some() {
                    c.as_mut().set_data(view);
                }
                if std::mem::take(&mut c.as_mut().rust_mut().sync_again) {
                    c.as_mut().sync();
                }
            });
        });
    }

    pub fn save_settings(mut self: Pin<&mut Self>, json: &QString) {
        let Ok(s) = serde_json::from_str::<GuiSettings>(&json.to_string()) else { return };
        if let Some(home) = self.rust().home.as_ref()
            && let Err(e) = s.save(home)
        {
            let msg = format!("Could not save the settings: {e}");
            self.as_mut().notice(qs(&msg));
        }
        self.as_mut().set_settings(qs(&settings_json(&s).to_string()));
        let browser_changed = self.rust().gui.browser_extension != s.browser_extension;
        self.as_mut().rust_mut().gui = s;
        self.as_mut().apply_tray();
        if browser_changed {
            self.as_mut().apply_browser(true);
        }
    }

    fn unlocked_changed_extras(mut self: Pin<&mut Self>) {
        self.as_mut().update_tray();
        self.notify_browsers("unlocked");
    }

    fn notify_browsers(&self, event: &str) {
        if let Some(l) = self.rust().browser.as_ref() {
            l.notify(event);
        }
    }

    fn update_tray(self: Pin<&mut Self>) {
        if let Some(t) = self.rust().tray.as_ref() {
            t.set_lock_state(*self.unlocked(), false);
        }
    }

    /// Show or remove the tray icon to match the settings.
    fn apply_tray(mut self: Pin<&mut Self>) {
        use rootvault_desktop::tray::{self, TrayEvent};
        let want = self.rust().gui.tray;
        let have = self.rust().tray.is_some();
        if want && !have {
            match tray::start(*self.unlocked()) {
                Ok((handle, rx)) => {
                    self.as_mut().rust_mut().tray = Some(handle);
                    let thread = self.qt_thread();
                    std::thread::spawn(move || {
                        while let Ok(ev) = rx.recv_blocking() {
                            let r = thread.queue(move |mut c| match ev {
                                TrayEvent::Open => c.as_mut().activate_requested(),
                                TrayEvent::Lock => c.as_mut().lock_because(&qs("Locked.")),
                                TrayEvent::Quit => c.as_mut().quit_requested(),
                            });
                            if r.is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(e) => {
                    let msg = format!("No system tray available: {e}");
                    self.as_mut().notice(qs(&msg));
                }
            }
        } else if !want
            && have
            && let Some(h) = self.as_mut().rust_mut().tray.take()
        {
            h.shutdown();
        }
        let active = self.rust().tray.is_some();
        self.as_mut().set_tray_active(active);
        self.update_tray();
    }

    /// Start or stop the browser extension's socket to match the settings. `report`: say
    /// what happened (the user just switched it).
    fn apply_browser(mut self: Pin<&mut Self>, report: bool) {
        use rootvault_desktop::browser::{self, UiMsg};
        let Some(home) = self.rust().home.clone() else { return };
        if !self.rust().gui.browser_extension {
            if self.rust().browser.is_some() || report {
                let link = self.as_mut().rust_mut().browser.take();
                browser::stop(&home, link);
            }
            return;
        }
        if self.rust().browser.is_some() {
            return;
        }
        let Some(backend) = self.rust().backend.clone() else { return };
        match browser::start(&home, &backend) {
            Ok((link, installed, rx)) => {
                self.as_mut().rust_mut().browser = Some(link);
                if report || !installed.failed.is_empty() {
                    self.as_mut().notice(qs(&installed.summary()));
                }
                let thread = self.qt_thread();
                std::thread::spawn(move || {
                    while let Ok(msg) = rx.recv_blocking() {
                        let r = thread.queue(move |mut c| match msg {
                            UiMsg::Pair { name, code, reply } => {
                                if let Some(old) = c.as_mut().rust_mut().pairing.replace(reply) {
                                    let _ = old.send(false);
                                }
                                c.as_mut().activate_requested();
                                let code = ops::code_json(&code).to_string();
                                c.as_mut().pairing_requested(qs(&browser::pairing_question(&name)), qs(&code));
                            }
                            UiMsg::ShowUnlock => c.as_mut().activate_requested(),
                            UiMsg::Copy { value, what, epoch } => {
                                if *c.unlocked() && c.rust().epoch == epoch {
                                    c.as_mut().copy(&value, what != "User name", &what);
                                }
                            }
                            UiMsg::Touch => {
                                if *c.unlocked() {
                                    c.as_mut().rust_mut().touched_ms = rootvault_core::hlc::now_millis() as i64;
                                }
                            }
                            UiMsg::Changed => c.as_mut().refresh_view(),
                        });
                        if r.is_err() {
                            break;
                        }
                    }
                });
            }
            Err(e) => {
                eprintln!("rootvault-kde: {e}");
                self.as_mut().notice(qs(&e));
            }
        }
    }

    /// Fetch a fresh copy of the open vault (something outside the UI changed it).
    fn refresh_view(self: Pin<&mut Self>) {
        let Some(backend) = self.rust().backend.clone() else { return };
        let epoch = self.rust().epoch;
        let thread = self.qt_thread();
        backend.send(move |core| {
            let view = core.view();
            let _ = thread.queue(move |mut c| {
                if c.rust().epoch == epoch && view.is_some() {
                    c.as_mut().set_data(view);
                }
            });
        });
    }

    pub fn scan_start(self: Pin<&mut Self>, purpose: &QString, index: i32) {
        use rootvault_desktop::qr::{paper_reader, payload_reader, wifi_reader};
        match purpose.to_string().as_str() {
            "wifi" => self.scan_for(index, wifi_reader(), |n| Ok(ops::wifi::fields_json(&n).to_string())),
            "request" => self.scan_for(index, payload_reader(), |p| ops::take_request(p).map(|v| v.to_string())),
            "paper" => self.scan_for(index, paper_reader(), |t| {
                ops::paper::keep_scan(t);
                Ok("{}".to_string())
            }),
            _ => self.scan_for(index, payload_reader(), |p| {
                ops::keep_answer(p);
                Ok("{}".to_string())
            }),
        }
    }

    /// Run camera `index` until `reader` is done; `finish` turns the find into the JSON of
    /// `scanDone`.
    fn scan_for<T: Send + 'static>(mut self: Pin<&mut Self>, index: i32, reader: rootvault_desktop::qr::Reader<T>, finish: fn(T) -> Result<String, String>) {
        use crate::qr::ScanEvent;
        self.as_mut().scan_stop();
        let generation = self.rust().scan_gen;
        let thread = self.qt_thread();
        let started = crate::qr::start(index.max(0) as usize, reader, move |ev| {
            let _ = thread.queue(move |mut c| {
                if c.rust().scan_gen != generation || c.rust().camera.is_none() {
                    return;
                }
                match ev {
                    ScanEvent::Frame { picture, progress } => c.as_mut().scan_frame(qs(&picture), qs(&progress)),
                    ScanEvent::Problem(text) => c.as_mut().scan_problem(qs(&text)),
                    ScanEvent::Done(found) => {
                        c.as_mut().scan_stop();
                        match finish(found) {
                            Ok(j) => c.as_mut().scan_done(true, qs(&j)),
                            Err(e) => c.as_mut().scan_done(false, qs(&e)),
                        }
                    }
                }
            });
        });
        match started {
            Ok(cam) => self.as_mut().rust_mut().camera = Some(cam),
            Err(e) => self.as_mut().scan_problem(qs(&e)),
        }
    }

    pub fn scan_stop(mut self: Pin<&mut Self>) {
        let mut r = self.as_mut().rust_mut();
        r.scan_gen += 1;
        r.camera = None;
    }

    pub fn print_paper(mut self: Pin<&mut Self>) {
        let (pdf, size) = match ops::paper::pdf() {
            Ok(p) => p,
            Err(e) => return self.as_mut().paper_printed(false, qs(&e)),
        };
        let epoch = self.rust().epoch;
        let thread = self.qt_thread();
        // The dialog can stay open for a while: not on the worker.
        std::thread::spawn(move || {
            let r = rootvault_desktop::print::print_pdf("Print the paper backup", pdf, size);
            let _ = thread.queue(move |mut c| {
                if c.rust().epoch == epoch {
                    let error = r.as_ref().err().map(|e| ops::sentence(e)).unwrap_or_default();
                    c.as_mut().paper_printed(r == Ok(true), qs(&error));
                }
            });
        });
    }

    pub fn answer_pairing(mut self: Pin<&mut Self>, allow: bool) {
        if let Some(reply) = self.as_mut().rust_mut().pairing.take() {
            let _ = reply.send(allow);
        }
    }

    /// Closing the window always locks (design.md §9).
    pub fn window_closing(mut self: Pin<&mut Self>) -> bool {
        self.as_mut().lock();
        if self.rust().tray.is_some() {
            return true;
        }
        self.as_mut().rust_mut().browser = None;
        if let Some(b) = self.rust().backend.as_ref() {
            b.send(|c| c.lock());
        }
        false
    }

    pub fn remember_size(mut self: Pin<&mut Self>, width: i32, height: i32) {
        if width <= 0 || height <= 0 || (self.rust().gui.width == width && self.rust().gui.height == height) {
            return;
        }
        let mut s = self.rust().gui.clone();
        s.width = width;
        s.height = height;
        if let Some(home) = self.rust().home.as_ref() {
            let _ = s.save(home);
        }
        self.as_mut().set_settings(qs(&settings_json(&s).to_string()));
        self.as_mut().rust_mut().gui = s;
    }

    /// Paired browsers and the user's folders for other Chromium-based browsers.
    fn browser_info(&self) -> Value {
        let Some(home) = self.rust().home.as_ref() else { return Value::Null };
        let paired: Vec<Value> = rootvault_desktop::browser::paired(home)
            .into_iter()
            .map(|b| serde_json::json!({ "id": b.id, "name": b.name, "added": b.added }))
            .collect();
        let dirs: Vec<Value> = rootvault_desktop::browser::custom_dirs(home)
            .into_iter()
            .map(|(label, dir)| serde_json::json!({ "label": label, "dir": dir.to_string_lossy() }))
            .collect();
        serde_json::json!({ "paired": paired, "dirs": dirs, "onGnome": false })
    }

    /// Browser settings changes, answered at once: `browserForget {id}`,
    /// `browserAddDir {dir}`, `browserRemoveDir {dir}`.
    fn browser_change(&self, name: &str, a: &Value) -> Value {
        use rootvault_desktop::browser;
        let Some(home) = self.rust().home.as_ref() else { return Value::Null };
        let r = match name {
            "browserForget" => browser::forget(home, self.rust().browser.as_ref(), ops::s(a, "id")).map(|_| String::new()),
            "browserAddDir" => browser::add_custom_dir(home, ops::s(a, "dir"), self.rust().browser.is_some()),
            _ => browser::remove_custom_dir(home, std::path::Path::new(ops::s(a, "dir"))).map(|_| String::new()),
        };
        match r {
            Ok(m) => serde_json::json!({ "message": m }),
            Err(e) => serde_json::json!({ "error": e }),
        }
    }

    pub fn lock(self: Pin<&mut Self>) {
        self.lock_because(&QString::default());
    }

    /// Lock: clear the clipboard if it holds a copied value, forget the vault copy, drop
    /// all keys on the worker, and let QML show the unlock screen.
    pub fn lock_because(mut self: Pin<&mut Self>, reason: &QString) {
        let epoch = {
            let mut r = self.as_mut().rust_mut();
            r.epoch += 1;
            r.sync_running = false;
            r.sync_again = false;
            r.epoch
        };
        self.as_mut().clear_clipboard();
        self.as_mut().scan_stop();
        crate::queries::forget();
        if let Some(b) = self.rust().backend.as_ref() {
            b.lock(epoch);
        }
        self.as_mut().set_data(None);
        self.as_mut().set_sync_error(QString::default());
        self.as_mut().set_unlocked(false);
        if let Some(reply) = self.as_mut().rust_mut().pairing.take() {
            let _ = reply.send(false);
        }
        self.as_mut().update_tray();
        self.notify_browsers("locked");
        self.as_mut().locked(reason.clone());
    }
}
