//! The application window and the state shared by all pages: worker handle, the copy of
//! the open vault, locking, sync, clipboard and dialogs.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use adw::prelude::*;
use gtk::{gio, glib};
use rootvault_core::Home;
use rootvault_core::crypto::KdfProfile;

use crate::backend::{Backend, Core, View};
use crate::config::GuiSettings;
use crate::vault::VaultPage;
use crate::{browser, clipboard, launcher, session_watch, tray};

/// Result of a background sync, for the UI thread.
pub struct SyncOutcome {
    pub view: Option<View>,
    pub messages: Vec<String>,
    pub alerts: Vec<String>,
    pub error: Option<String>,
}

pub struct Ui {
    pub app: adw::Application,
    pub window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    stack: gtk::Stack,
    pub backend: Backend,
    pub home: Home,
    pub use_tpm: bool,
    pub settings: RefCell<GuiSettings>,
    /// The open vault as last reported by the worker.
    pub view: RefCell<Option<Rc<View>>>,
    pub vault: RefCell<Option<Rc<VaultPage>>>,
    /// Incremented on every lock; results of jobs started before are dropped.
    epoch: Cell<u64>,
    unlocked: Cell<bool>,
    unlocking: Cell<bool>,
    last_input: Cell<Instant>,
    /// Keeps the pages of a restore from paper alive while they are shown.
    pub restore: RefCell<Option<Rc<crate::paper::Restore>>>,
    dialogs: RefCell<Vec<glib::WeakRef<adw::Dialog>>>,
    /// The clipboard content Rootvault set last, and its generation.
    clip: RefCell<Option<(clipboard::Copied, u64)>>,
    clip_gen: Cell<u64>,
    monitors: RefCell<Vec<gio::FileMonitor>>,
    sync_running: Cell<bool>,
    sync_again: Cell<bool>,
    last_sync: Cell<Instant>,
    busy: Cell<u32>,
    tray: RefCell<Option<tray::TrayHandle>>,
    hold: RefCell<Option<gio::ApplicationHoldGuard>>,
    /// The browser extension's socket while it is switched on.
    pub browser: RefCell<Option<browser::Link>>,
    /// The vault's Wi-Fi items as last seen (`rootvault_core::wifi::vault_mark`): a change
    /// runs the Wi-Fi sync.
    wifi_mark: Cell<Option<rootvault_core::crypto::Hash>>,
    /// The key of a paper backup that is not finished; outlives a lock (`paper::remind`).
    pub paper_reminder: RefCell<Option<zeroize::Zeroizing<String>>>,
}

impl Ui {
    pub fn new(app: &adw::Application, home: Home, profile: KdfProfile, use_tpm: bool) -> Rc<Ui> {
        let settings = GuiSettings::load(&home);
        let stack = gtk::Stack::builder().transition_type(gtk::StackTransitionType::Crossfade).build();
        let toasts = adw::ToastOverlay::new();
        toasts.set_child(Some(&stack));
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("Rootvault")
            .default_width(settings.width)
            .default_height(settings.height)
            .width_request(360)
            .height_request(400)
            .content(&toasts)
            .build();
        let backend = Backend::start(Core::new(home.clone(), profile, use_tpm));
        let ui = Rc::new(Ui {
            app: app.clone(),
            window,
            toasts,
            stack,
            backend,
            home,
            use_tpm,
            settings: RefCell::new(settings),
            view: RefCell::new(None),
            vault: RefCell::new(None),
            epoch: Cell::new(0),
            unlocked: Cell::new(false),
            unlocking: Cell::new(false),
            last_input: Cell::new(Instant::now()),
            restore: RefCell::new(None),
            dialogs: RefCell::new(Vec::new()),
            clip: RefCell::new(None),
            clip_gen: Cell::new(0),
            monitors: RefCell::new(Vec::new()),
            sync_running: Cell::new(false),
            sync_again: Cell::new(false),
            last_sync: Cell::new(Instant::now()),
            busy: Cell::new(0),
            tray: RefCell::new(None),
            hold: RefCell::new(None),
            browser: RefCell::new(None),
            wifi_mark: Cell::new(None),
            paper_reminder: RefCell::new(None),
        });
        ui.install_actions();
        ui.track_input();
        ui.connect_close();
        ui.start_timers();
        session_watch::start(&ui);
        crate::wifi::start_watch(&ui);
        ui.apply_tray();
        ui.apply_browser(false);
        ui
    }

    /// First screen: setup on a new installation, else the unlock screen.
    pub fn start(self: &Rc<Self>) {
        self.window.present();
        launcher::start(self);
    }

    // ---- pages, toasts, dialogs

    /// Show `widget` as the page `name`, replacing an older page of that name.
    pub fn show(&self, name: &str, widget: &impl IsA<gtk::Widget>) {
        if let Some(old) = self.stack.child_by_name(name)
            && old != *widget.as_ref()
        {
            self.stack.remove(&old);
        }
        if self.stack.child_by_name(name).is_none() {
            self.stack.add_named(widget, Some(name));
        }
        self.stack.set_visible_child_name(name);
        if name != "paper" {
            self.restore.take();
        }
        // Pages that are not shown hold no data worth keeping.
        for other in ["setup", "unlock", "vaults", "joining", "paper", "vault"] {
            if other != name
                && let Some(w) = self.stack.child_by_name(other)
            {
                self.stack.remove(&w);
            }
        }
    }

    pub fn toast(&self, msg: &str) {
        let t = adw::Toast::builder().title(msg).use_markup(false).timeout(5).build();
        self.toasts.add_toast(t);
    }

    /// Present a dialog over the window; it is closed when Rootvault locks.
    pub fn present(&self, dialog: &impl IsA<adw::Dialog>) {
        let d: &adw::Dialog = dialog.upcast_ref();
        self.dialogs.borrow_mut().retain(|w| w.upgrade().is_some());
        self.dialogs.borrow_mut().push(d.downgrade());
        d.present(Some(&self.window));
    }

    /// Show a notification when the window is not in front, else a toast.
    pub fn notify(&self, title: &str, body: &str) {
        if self.window.is_active() && self.window.is_visible() {
            self.toast(&format!("{title}: {body}"));
            return;
        }
        let n = gio::Notification::new(title);
        n.set_body(Some(body));
        n.set_priority(gio::NotificationPriority::High);
        self.app.send_notification(None, &n);
    }

    // ---- worker calls

    /// Run `f` on the worker. Returns `None` if Rootvault locked meanwhile: the result
    /// belongs to a session that no longer exists.
    pub fn call<R: Send + 'static>(self: &Rc<Self>, f: impl FnOnce(&mut Core) -> R + Send + 'static) -> impl Future<Output = Option<R>> + 'static {
        let ui = self.clone();
        let epoch = self.epoch.get();
        async move {
            if ui.epoch() != epoch {
                return None;
            }
            ui.set_busy(1);
            let r = ui.backend.call(f).await;
            ui.set_busy(-1);
            (ui.epoch.get() == epoch).then_some(r)
        }
    }

    /// Spawn a future on the UI thread.
    pub fn spawn(fut: impl Future<Output = ()> + 'static) {
        glib::spawn_future_local(fut);
    }

    fn set_busy(&self, d: i32) {
        let n = (self.busy.get() as i32 + d).max(0) as u32;
        self.busy.set(n);
        if let Some(v) = self.vault.borrow().as_ref() {
            v.set_busy(n > 0);
        }
    }

    // ---- unlocked state

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.get()
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.get()
    }

    pub fn set_unlocking(&self, unlocking: bool) {
        self.unlocking.set(unlocking);
        self.update_tray();
    }

    /// The keystore is open now (after setup or unlock).
    pub fn set_unlocked(&self) {
        self.unlocked.set(true);
        self.last_input.set(Instant::now());
        self.update_tray();
        self.notify_browsers("unlocked");
    }

    /// Something the user did in a paired browser (fill, copy, save) counts as input for
    /// the idle lock (design.md §15).
    pub fn touch(&self) {
        if self.unlocked.get() {
            self.last_input.set(Instant::now());
        }
    }

    fn notify_browsers(&self, event: &str) {
        if let Some(l) = self.browser.borrow().as_ref() {
            l.notify(event);
        }
    }

    /// Lock: close every dialog, forget the vault copy, clear the clipboard if it holds a
    /// copied value, drop all keys on the worker, and show the unlock screen.
    pub fn lock(self: &Rc<Self>, reason: &str) {
        if !self.unlocked.get() && !self.unlocking.get() && self.view.borrow().is_none() {
            return;
        }
        self.epoch.set(self.epoch.get() + 1);
        self.unlocked.set(false);
        self.unlocking.set(false);
        for d in self.dialogs.take() {
            if let Some(d) = d.upgrade() {
                d.force_close();
            }
        }
        self.clear_clipboard();
        self.monitors.borrow_mut().clear();
        self.wifi_mark.set(None);
        self.view.replace(None);
        self.vault.replace(None);
        self.backend.lock(self.epoch());
        self.update_tray();
        self.notify_browsers("locked");
        launcher::show_unlock(self);
        if !reason.is_empty() {
            self.toast(reason);
        }
    }

    /// The open vault changed: keep the copy and redraw the vault view.
    pub fn set_view(self: &Rc<Self>, view: Option<View>) {
        let Some(view) = view else { return };
        let view = Rc::new(view);
        // Unlocked, edited here or synced from elsewhere: the worker decides whether the
        // Wi-Fi sync is on and has something to do.
        let mark = view.state.as_ref().map(rootvault_core::wifi::vault_mark);
        if mark.is_some() && self.wifi_mark.replace(mark) != mark {
            crate::wifi::run(self, crate::wifi::Mode::Background, None);
        }
        let store_changed = self.view.borrow().as_ref().is_none_or(|v| v.store != view.store || v.local_id != view.local_id);
        self.view.replace(Some(view.clone()));
        if store_changed {
            self.watch_store(&view.store);
        }
        let page = self.vault.borrow().clone();
        match page {
            Some(p) if p.local_id() == view.local_id => p.update(&view),
            _ => {
                let p = VaultPage::new(self, &view);
                self.vault.replace(Some(p.clone()));
                self.show("vault", p.widget());
                p.update(&view);
                // A vault opened: the browsers can list its logins now.
                self.notify_browsers("unlocked");
                crate::paper::remind(self);
            }
        }
    }

    pub fn view(&self) -> Option<Rc<View>> {
        self.view.borrow().clone()
    }

    /// Forget the open vault on the UI side; the worker closes its session separately.
    pub fn close_vault(&self) {
        self.monitors.borrow_mut().clear();
        self.wifi_mark.set(None);
        self.view.replace(None);
        self.vault.replace(None);
    }

    // ---- sync

    /// Sync the open vault in the background; overlapping requests are merged.
    pub fn sync(self: &Rc<Self>) {
        if self.view.borrow().is_none() {
            return;
        }
        if self.sync_running.get() {
            self.sync_again.set(true);
            return;
        }
        self.sync_running.set(true);
        self.last_sync.set(Instant::now());
        let ui = self.clone();
        let job = self.call(|c| {
            let Some(s) = c.session.as_mut() else { return SyncOutcome { view: None, messages: vec![], alerts: vec![], error: None } };
            let mut out = SyncOutcome { view: None, messages: vec![], alerts: vec![], error: None };
            match s.sync() {
                Ok(r) => {
                    if let Ok(n) = s.take_notices() {
                        out.messages.extend(n.into_iter().map(|n| n.message));
                    }
                    if r.uploaded_local {
                        out.messages.push("Uploaded the pending local changes.".into());
                    }
                    out.alerts.extend(r.new_alerts.iter().map(|a| a.message.clone()));
                }
                Err(e @ rootvault_core::Error::Auth(_)) => {
                    out.error = Some(format!("{e}. Log in again under Vault store in the menu."))
                }
                Err(e) => out.error = Some(format!("Sync failed: {e} (showing the copy on this device)")),
            }
            out.view = c.view();
            out
        });
        Ui::spawn(async move {
            let res = job.await;
            ui.sync_running.set(false);
            let Some(out) = res else { return };
            for m in &out.messages {
                ui.notify("Rootvault", m);
            }
            for a in &out.alerts {
                ui.notify("Rootvault security alert", a);
            }
            if let Some(v) = ui.vault.borrow().as_ref() {
                v.set_sync_error(out.error.as_deref());
            }
            ui.set_view(out.view);
            if ui.sync_again.replace(false) {
                ui.sync();
            }
        });
    }

    /// Sync soon after files change in the vault folder (a sync tool delivered them).
    fn watch_store(self: &Rc<Self>, store: &str) {
        let mut monitors = Vec::new();
        // A remote store is polled by the sync timer instead.
        if store.contains("://") {
            self.monitors.replace(monitors);
            return;
        }
        for sub in ["chain", "snapshots", "pending", "keys"] {
            let dir = gio::File::for_path(Path::new(store).join(sub));
            let Ok(m) = dir.monitor_directory(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE) else { continue };
            m.set_rate_limit(1000);
            let ui = Rc::downgrade(self);
            m.connect_changed(move |_, _, _, ev| {
                if matches!(ev, gio::FileMonitorEvent::Created | gio::FileMonitorEvent::Deleted | gio::FileMonitorEvent::ChangesDoneHint)
                    && let Some(ui) = ui.upgrade()
                {
                    // Debounce: a sync tool writes several files in a row.
                    let weak = Rc::downgrade(&ui);
                    glib::timeout_add_local_once(Duration::from_millis(1500), move || {
                        if let Some(ui) = weak.upgrade()
                            && ui.last_sync.get().elapsed() > Duration::from_millis(1200)
                        {
                            ui.sync();
                        }
                    });
                }
            });
            monitors.push(m);
        }
        self.monitors.replace(monitors);
    }

    // ---- clipboard

    /// Copy `value`. Secrets are marked so clipboard managers (Klipper) skip them, and
    /// are cleared after the configured time if the clipboard still holds them.
    pub fn copy(self: &Rc<Self>, value: &str, secret: bool, what: &str) {
        let display = WidgetExt::display(&self.window);
        let copied = match clipboard::copy(&display, value, secret) {
            Ok(c) => c,
            Err(e) => {
                self.toast(&format!("Could not copy: {e}"));
                return;
            }
        };
        let secs = self.settings.borrow().clipboard_seconds;
        let generation = self.clip_gen.get() + 1;
        self.clip_gen.set(generation);
        self.clip.replace(Some((copied, generation)));
        if secret && secs > 0 {
            self.toast(&format!("{what} copied; cleared in {secs} s"));
        } else {
            self.toast(&format!("{what} copied"));
        }
        // 0: never cleared on a timer (still when Rootvault locks).
        if secs == 0 {
            return;
        }
        let ui = Rc::downgrade(self);
        glib::timeout_add_seconds_local_once(secs, move || {
            if let Some(ui) = ui.upgrade()
                && ui.clip.borrow().as_ref().is_some_and(|(_, g)| *g == generation)
            {
                ui.clear_clipboard();
            }
        });
    }

    /// Empty the clipboard if it still holds what Rootvault copied last.
    pub fn clear_clipboard(&self) {
        let Some((copied, _)) = self.clip.take() else { return };
        clipboard::clear(&WidgetExt::display(&self.window), copied);
    }

    // ---- window, input, timers

    fn track_input(self: &Rc<Self>) {
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        let ui = Rc::downgrade(self);
        keys.connect_key_pressed(move |_, _, _, _| {
            if let Some(ui) = ui.upgrade() {
                ui.last_input.set(Instant::now());
            }
            glib::Propagation::Proceed
        });
        self.window.add_controller(keys);
        let click = gtk::GestureClick::new();
        click.set_propagation_phase(gtk::PropagationPhase::Capture);
        let ui = Rc::downgrade(self);
        click.connect_pressed(move |_, _, _, _| {
            if let Some(ui) = ui.upgrade() {
                ui.last_input.set(Instant::now());
            }
        });
        self.window.add_controller(click);
        let scroll = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::BOTH_AXES);
        scroll.set_propagation_phase(gtk::PropagationPhase::Capture);
        let ui = Rc::downgrade(self);
        scroll.connect_scroll(move |_, _, _| {
            if let Some(ui) = ui.upgrade() {
                ui.last_input.set(Instant::now());
            }
            glib::Propagation::Proceed
        });
        self.window.add_controller(scroll);
        // Back in front after a while: look for changes right away.
        let ui = Rc::downgrade(self);
        self.window.connect_is_active_notify(move |w| {
            if let Some(ui) = ui.upgrade()
                && w.is_active()
                && ui.last_sync.get().elapsed() > Duration::from_secs(5)
            {
                ui.sync();
            }
        });
    }

    fn connect_close(self: &Rc<Self>) {
        let ui = Rc::downgrade(self);
        self.window.connect_close_request(move |w| {
            let Some(ui) = ui.upgrade() else { return glib::Propagation::Proceed };
            ui.save_size();
            // Closing the window always locks (design.md §9).
            ui.lock("");
            if ui.settings.borrow().tray && ui.tray.borrow().is_some() {
                w.set_visible(false);
                glib::Propagation::Stop
            } else {
                ui.backend.send(|c| c.lock());
                glib::Propagation::Proceed
            }
        });
    }

    fn save_size(&self) {
        let (w, h) = self.window.default_size();
        let mut s = self.settings.borrow_mut();
        if !self.window.is_maximized() && w > 0 && h > 0 {
            s.width = w;
            s.height = h;
        }
        let _ = s.save(&self.home);
    }

    fn start_timers(self: &Rc<Self>) {
        let ui = Rc::downgrade(self);
        glib::timeout_add_seconds_local(10, move || {
            let Some(ui) = ui.upgrade() else { return glib::ControlFlow::Break };
            let minutes = ui.settings.borrow().idle_lock_minutes;
            if ui.unlocked.get() && minutes > 0 && ui.last_input.get().elapsed() >= Duration::from_secs(u64::from(minutes) * 60) {
                ui.lock(&format!("Locked after {minutes} minute{} without input.", if minutes == 1 { "" } else { "s" }));
            }
            glib::ControlFlow::Continue
        });
        let ui = Rc::downgrade(self);
        glib::timeout_add_seconds_local(30, move || {
            let Some(ui) = ui.upgrade() else { return glib::ControlFlow::Break };
            if ui.last_sync.get().elapsed() >= Duration::from_secs(25) {
                ui.sync();
            }
            glib::ControlFlow::Continue
        });
    }

    // ---- settings and tray

    pub fn save_settings(self: &Rc<Self>, s: GuiSettings) {
        if let Err(e) = s.save(&self.home) {
            self.toast(&format!("Could not save the settings: {e}"));
        }
        let browser_changed = self.settings.borrow().browser_extension != s.browser_extension;
        self.settings.replace(s);
        self.apply_tray();
        if browser_changed {
            self.apply_browser(true);
        }
    }

    /// Start or stop the browser extension's socket to match the settings. `report`: say
    /// what happened (the user just switched it).
    fn apply_browser(self: &Rc<Self>, report: bool) {
        let want = self.settings.borrow().browser_extension;
        if !want {
            if self.browser.borrow().is_some() || report {
                browser::stop(&self.home, self.browser.take());
            }
            return;
        }
        if self.browser.borrow().is_some() {
            return;
        }
        match browser::start(self) {
            Ok((link, installed)) => {
                self.browser.replace(Some(link));
                if report || !installed.failed.is_empty() {
                    self.toast(&installed.summary());
                }
            }
            Err(e) => {
                eprintln!("rootvault-gnome: {e}");
                self.toast(&e);
            }
        }
    }

    fn apply_tray(self: &Rc<Self>) {
        let want = self.settings.borrow().tray;
        let have = self.tray.borrow().is_some();
        if want && !have {
            match tray::start(self) {
                Ok(h) => {
                    self.tray.replace(Some(h));
                    self.hold.replace(Some(self.app.hold()));
                    self.update_tray();
                }
                Err(e) => self.toast(&format!("No system tray available: {e}")),
            }
        } else if !want && have {
            if let Some(h) = self.tray.take() {
                h.shutdown();
            }
            self.hold.replace(None);
            if !self.window.is_visible() {
                self.app.quit();
            }
        }
        self.update_tray();
    }

    fn update_tray(&self) {
        if let Some(t) = self.tray.borrow().as_ref() {
            t.set_lock_state(self.unlocked.get(), self.unlocking.get());
        }
    }

    pub fn show_window(&self) {
        self.window.set_visible(true);
        self.window.present();
    }

    pub fn quit(self: &Rc<Self>) {
        self.browser.replace(None);
        self.save_size();
        self.lock("");
        self.backend.send(|c| c.lock());
        if let Some(h) = self.tray.take() {
            h.shutdown();
        }
        self.hold.replace(None);
        self.app.quit();
    }

    fn install_actions(self: &Rc<Self>) {
        let add = |name: &str, f: fn(&Rc<Ui>)| {
            let a = gio::SimpleAction::new(name, None);
            let ui = Rc::downgrade(self);
            a.connect_activate(move |_, _| {
                if let Some(ui) = ui.upgrade() {
                    f(&ui);
                }
            });
            self.app.add_action(&a);
        };
        add("lock", |ui| ui.lock("Locked."));
        add("quit", |ui| ui.quit());
        add("preferences", crate::prefs::show);
        add("about", show_about);
        add("show", |ui| ui.show_window());
        self.app.set_accels_for_action("app.lock", &["<Control>l"]);
        self.app.set_accels_for_action("app.quit", &["<Control>q"]);
        self.app.set_accels_for_action("app.preferences", &["<Control>comma"]);
    }
}

fn show_about(ui: &Rc<Ui>) {
    let about = adw::AboutDialog::builder()
        .application_name("Rootvault")
        .application_icon(crate::config::APP_ID)
        .version(env!("CARGO_PKG_VERSION"))
        .comments("Serverless password manager with a signed membership chain and post-quantum hybrid encryption.")
        .license_type(gtk::License::MitX11)
        .website("https://github.com/rootvaultapp/rootvault")
        .build();
    ui.present(&about);
}
