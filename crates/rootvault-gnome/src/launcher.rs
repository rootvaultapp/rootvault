//! Everything before a vault is open: first-run setup, unlock, the vault picker, adding
//! a vault and waiting for a join.

use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gtk::{gio, glib};
use rootvault_core::flows::{self, AddVault, Added, FoundStore, UnlockChoice};
use rootvault_core::keystore::FileKeystore;
use rootvault_core::pairing::Code;
use rootvault_core::store::StoreSpec;
use rootvault_core::tpm::{self, Access};
use rootvault_core::vault::{Status, TpmOffer, VaultSummary};
use rootvault_core::{App, Error, Session};
use zeroize::Zeroizing;

use crate::backend::{Core, View};
use crate::ui::Ui;
use crate::widgets;

/// What opening or adding a vault led to.
// Short-lived: one value per opened vault, moved once from the worker to the UI.
#[allow(clippy::large_enum_variant)]
enum Opened {
    Vault(Option<View>, String),
    /// A vault that was just created: offer a paper backup.
    Created(Option<View>, String),
    /// Go on with the paper backup.
    Paper,
    Joining(Joining),
    /// The picked folder is another copy of a vault this device holds: ask which one to
    /// use (`flows::FoundStore::Copy`).
    Copy(VaultSummary, StoreSpec),
}

/// Make `s` the open vault: the vault view, or the joining page while it waits.
fn open_session(c: &mut Core, s: Session, msg: String) -> Opened {
    let joining = (s.status() == Status::Joining).then(|| Joining::of(&s));
    c.signin = None;
    c.open_session(s);
    match joining {
        Some(j) => Opened::Joining(j),
        None => Opened::Vault(c.view(), msg),
    }
}

/// A join in progress, waiting for approval (folder) or for the other device's answer
/// (QR code or sign-in file).
struct Joining {
    code: Option<Code>,
    /// The request of a join without a store, shown as QR codes and saved as a file.
    request: Option<Vec<u8>>,
}

impl Joining {
    fn of(s: &Session) -> Joining {
        Joining { code: s.join_code(), request: s.join_request().filter(|_| s.is_file_join()).map(<[u8]>::to_vec) }
    }
}

pub fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "This device".into())
}

/// `~/x` → `$HOME/x`.
pub fn expand(p: &str) -> PathBuf {
    match (p.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(h)) => PathBuf::from(h).join(rest),
        _ => PathBuf::from(p),
    }
}

/// The group command for a desktop session: `pkexec` asks for the password in a
/// dialog, where `sudo` would need a terminal.
fn gui_command(cmd: &[String]) -> Option<Vec<String>> {
    let pkexec = ["/usr/bin/pkexec", "/bin/pkexec"].into_iter().find(|p| std::path::Path::new(p).exists())?;
    match cmd.split_first() {
        Some((first, rest)) if first == "sudo" => Some(std::iter::once(pkexec.to_string()).chain(rest.iter().cloned()).collect()),
        _ => None,
    }
}

fn tpm_access(ui: &Ui) -> Access {
    if ui.use_tpm { tpm::probe() } else { Access::Absent }
}

/// A header bar with the window title and the app menu.
pub fn header(title: &str, subtitle: &str) -> adw::HeaderBar {
    let h = adw::HeaderBar::new();
    h.set_title_widget(Some(&adw::WindowTitle::new(title, subtitle)));
    let menu = gio::Menu::new();
    menu.append(Some("Preferences"), Some("app.preferences"));
    menu.append(Some("About Rootvault"), Some("app.about"));
    menu.append(Some("Quit"), Some("app.quit"));
    let b = gtk::MenuButton::builder().icon_name("open-menu-symbolic").menu_model(&menu).tooltip_text("Main menu").build();
    h.pack_end(&b);
    h
}

fn clamp(child: &impl IsA<gtk::Widget>) -> gtk::ScrolledWindow {
    let c = adw::Clamp::builder().maximum_size(560).child(child).build();
    c.set_margin_top(24);
    c.set_margin_bottom(24);
    c.set_margin_start(12);
    c.set_margin_end(12);
    gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&c).vexpand(true).build()
}

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::builder().label(text).wrap(true).xalign(0.0).build();
    for c in classes {
        l.add_css_class(c);
    }
    l
}

fn focus_later(w: &impl IsA<gtk::Widget>) {
    let w = w.clone().upcast::<gtk::Widget>();
    glib::idle_add_local_once(move || {
        w.grab_focus();
    });
}

/// First screen: the setup wizard on a new installation, else the unlock screen.
pub fn start(ui: &Rc<Ui>) {
    if ui.home.is_set_up() {
        show_unlock(ui);
        return;
    }
    show_add(ui, true, false);
    // The TPM exists but this user may not use it: offer the group command once.
    if ui.use_tpm
        && let Ok(Some(TpmOffer::JoinGroup(cmd))) = ui.home.tpm_offer(None)
    {
        let ui = ui.clone();
        Ui::spawn(async move { group_offer(&ui, cmd).await });
    }
}

pub async fn group_offer(ui: &Rc<Ui>, cmd: Vec<String>) {
    let Some(gui) = gui_command(&cmd) else {
        // No polkit: record the answer, the message names the command for a terminal.
        if let Some(Ok(msg)) = ui.call(move |c| c.home.answer_group_offer(&cmd, false)).await {
            widgets::message(ui, "TPM", &format!("{}\n\n{msg}", TpmOffer::JoinGroup(Vec::new()).explanation()));
        }
        return;
    };
    let offer = TpmOffer::JoinGroup(gui.clone());
    let body = format!(
        "{}\n\n{}\n\nAfterwards, log out and back in; Rootvault then offers to bind the keystore to the TPM.",
        offer.explanation().replace('\n', " "),
        offer.question()
    );
    let yes = widgets::confirm(ui, "Use the TPM?", &body, "Run", false).await;
    if let Some(r) = ui.call(move |c| c.home.answer_group_offer(&gui, yes)).await {
        ui.toast(&r.unwrap_or_else(|e| e.to_string()));
    }
}

// ---- unlock

pub fn unlock_label(ui: &Ui) -> (&'static str, bool) {
    let master = ui.home.settings().map(|s| s.unlock_is_master).unwrap_or(false);
    let bound = FileKeystore::open(&ui.home.keystore_path()).map(|k| k.is_tpm_bound()).unwrap_or(false);
    let label = match (master, bound) {
        (true, _) => "Master password",
        (false, true) => "TPM PIN",
        (false, false) => "Unlock secret",
    };
    (label, bound)
}

/// The unlock screen. Also shown after every lock.
pub fn show_unlock(ui: &Rc<Ui>) {
    let (what, bound) = unlock_label(ui);
    let status = adw::StatusPage::builder()
        .icon_name(crate::config::APP_ID)
        .title("Rootvault is locked")
        .description(if bound { "The keystore is bound to this device's TPM." } else { "Unlock Rootvault on this device." })
        .build();
    let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
    let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
    list.add_css_class("boxed-list");
    let entry = adw::PasswordEntryRow::builder().title(what).build();
    list.append(&entry);
    body.append(&list);
    let error = label("", &["error"]);
    error.set_visible(false);
    body.append(&error);
    let spinner = adw::Spinner::builder().visible(false).build();
    let button = gtk::Button::builder().label("Unlock").build();
    button.add_css_class("suggested-action");
    button.add_css_class("pill");
    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    actions.set_halign(gtk::Align::Center);
    actions.append(&spinner);
    actions.append(&button);
    body.append(&actions);
    let clamp = adw::Clamp::builder().maximum_size(400).child(&body).build();
    status.set_child(Some(&clamp));
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header("Rootvault", ""));
    view.set_content(Some(&status));

    let submit = {
        // Weak: the button's and the entry's own handlers hold this closure.
        let (ui, entry, error, spinner, button) = (ui.clone(), entry.downgrade(), error.clone(), spinner.clone(), button.downgrade());
        Rc::new(move || {
            let (Some(entry), Some(button)) = (entry.upgrade(), button.upgrade()) else { return };
            if !button.is_sensitive() {
                return;
            }
            let secret = Zeroizing::new(entry.text().to_string());
            if secret.is_empty() {
                return;
            }
            ui.set_unlocking(true);
            let epoch = ui.epoch();
            entry.set_text("");
            button.set_sensitive(false);
            spinner.set_visible(true);
            error.set_visible(false);
            let (ui, entry, error, spinner, button) = (ui.clone(), entry.clone(), error.clone(), spinner.clone(), button.clone());
            let job = ui.call(move |c| -> Result<(Option<TpmOffer>, Vec<VaultSummary>, Option<String>), Error> {
                let app = App::open(&c.home, secret.as_bytes(), c.profile)?;
                let offer = if c.use_tpm { app.tpm_offer().ok().flatten() } else { None };
                let vaults = app.vaults()?;
                let start = app.start_vault(&vaults).map(|v| v.local_id.clone());
                c.app = Some(app);
                c.unlock = Some(secret);
                Ok((offer, vaults, start))
            });
            Ui::spawn(async move {
                let r = job.await;
                if ui.epoch() != epoch {
                    return;
                }
                ui.set_unlocking(false);
                spinner.set_visible(false);
                button.set_sensitive(true);
                match r {
                    None => {}
                    Some(Ok((offer, vaults, start))) => {
                        ui.set_unlocked();
                        if let Some(offer) = offer {
                            tpm_offer(&ui, offer).await;
                        }
                        if ui.epoch() == epoch {
                            route(&ui, vaults, start);
                        }
                    }
                    Some(Err(e)) => {
                        error.set_label(&match e {
                            Error::WrongPassword => format!("Wrong {}.", what.to_lowercase()),
                            e => e.to_string(),
                        });
                        error.set_visible(true);
                        entry.grab_focus();
                    }
                }
            });
        })
    };
    {
        let submit = submit.clone();
        button.connect_clicked(move |_| submit());
    }
    entry.connect_entry_activated(move |_| submit());
    ui.show("unlock", &view);
    focus_later(&entry);
}

/// A one-time TPM offer after unlocking.
async fn tpm_offer(ui: &Rc<Ui>, offer: TpmOffer) {
    match offer {
        TpmOffer::JoinGroup(cmd) => group_offer(ui, cmd).await,
        TpmOffer::Bind => {
            let body = format!("{}\n\n{}", offer.explanation().replace('\n', " "), offer.question());
            let epoch = ui.epoch();
            let yes = widgets::confirm(ui, "Bind to the TPM?", &body, "Bind", false).await;
            if ui.epoch() != epoch {
                return;
            }
            let r = ui
                .call(move |c| {
                    let secret = c.unlock.clone().unwrap_or_default();
                    match c.app.as_mut() {
                        Some(app) => app.answer_tpm_offer(&offer, yes, secret.as_bytes()).map_err(|e| e.to_string()),
                        None => Err("locked".into()),
                    }
                })
                .await;
            if let Some(r) = r {
                ui.toast(&r.unwrap_or_else(|e| format!("Could not bind to the TPM: {e}")));
            }
        }
    }
}

/// After unlocking: open the only or the last vault (`App::start_vault`), offer to add one,
/// or show the picker.
fn route(ui: &Rc<Ui>, vaults: Vec<VaultSummary>, start: Option<String>) {
    match start {
        Some(id) => open(ui, id),
        None if vaults.is_empty() => show_add(ui, false, false),
        None => show_vaults(ui, vaults),
    }
}

// ---- vault picker

/// Close the open vault and show the vaults of this device.
pub fn show_picker(ui: &Rc<Ui>) {
    ui.close_vault();
    let ui = ui.clone();
    Ui::spawn(async move {
        let r = ui
            .call(|c| {
                c.session = None;
                c.signin = None;
                c.app.as_ref().map(|a| a.vaults().map_err(|e| e.to_string()))
            })
            .await;
        match r {
            Some(Some(Ok(v))) => show_vaults(&ui, v),
            Some(Some(Err(e))) => ui.toast(&format!("Cannot list the vaults: {e}")),
            _ => {}
        }
    });
}

/// Leave a page in between: the picker, or the form when there is no vault yet.
pub fn show_add_or_picker(ui: &Rc<Ui>) {
    let ui = ui.clone();
    Ui::spawn(async move {
        match ui.call(|c| c.app.as_ref().and_then(|a| a.vaults().ok())).await {
            Some(Some(v)) if !v.is_empty() => show_vaults(&ui, v),
            Some(_) => show_add(&ui, false, false),
            None => {}
        }
    });
}

fn show_vaults(ui: &Rc<Ui>, vaults: Vec<VaultSummary>) {
    let page = adw::PreferencesPage::new();
    let group = adw::PreferencesGroup::builder().title("Vaults on this device").build();
    if vaults.is_empty() {
        group.set_description(Some("No vault yet."));
    }
    for v in &vaults {
        let (title, subtitle) = match (&v.error, v.status) {
            (Some(e), _) => (v.name.clone(), format!("Cannot be read: {e}")),
            (None, Status::Joining) => (if v.name.is_empty() { "(joining)".into() } else { v.name.clone() }, "Waiting for approval".into()),
            (None, Status::Revoked) => (v.name.clone(), format!("Revoked · {}", v.store)),
            (None, Status::Active) => (v.name.clone(), v.store.clone()),
        };
        let row = widgets::row(&title, &subtitle);
        if v.error.is_none() {
            row.set_activatable(true);
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            let (ui, id) = (ui.clone(), v.local_id.clone());
            row.connect_activated(move |_| open(&ui, id.clone()));
        } else {
            row.add_css_class("error");
        }
        let remove = widgets::icon_button("user-trash-symbolic", "Remove from this device");
        {
            let (ui, id, name) = (ui.clone(), v.local_id.clone(), v.name.clone());
            remove.connect_clicked(move |_| {
                let (ui, id, name) = (ui.clone(), id.clone(), name.clone());
                Ui::spawn(async move {
                    let body = "The vault and its other devices are not changed. To use it here again, pair this device again.";
                    if !widgets::confirm(&ui, &format!("Remove “{name}” from this device?"), body, "Remove", true).await {
                        return;
                    }
                    let r = ui
                        .call(move |c| {
                            let app = c.app.as_mut().ok_or_else(|| "locked".to_string())?;
                            app.remove_vault(&id).map_err(|e| e.to_string())?;
                            app.vaults().map_err(|e| e.to_string())
                        })
                        .await;
                    match r {
                        Some(Ok(v)) => {
                            ui.toast("Removed from this device.");
                            show_vaults(&ui, v);
                        }
                        Some(Err(e)) => ui.toast(&format!("Cannot remove the vault: {e}")),
                        None => {}
                    }
                });
            });
        }
        row.add_prefix(&remove);
        group.add(&row);
    }
    let add = gtk::Button::builder().label("Add a vault").halign(gtk::Align::Center).margin_top(12).build();
    add.add_css_class("pill");
    {
        let ui = ui.clone();
        add.connect_clicked(move |_| show_add(&ui, false, true));
    }
    let wrap = gtk::Box::new(gtk::Orientation::Vertical, 0);
    wrap.append(&group);
    wrap.append(&add);
    let add_group = adw::PreferencesGroup::new();
    add_group.add(&wrap);
    page.add(&add_group);
    let view = adw::ToolbarView::new();
    let h = header("Vaults", "");
    let lock = widgets::icon_button("system-lock-screen-symbolic", "Lock (Ctrl+L)");
    lock.set_action_name(Some("app.lock"));
    h.pack_start(&lock);
    view.add_top_bar(&h);
    view.set_content(Some(&page));
    ui.show("vaults", &view);
}

/// Open a vault of this device: the vault view, or the joining page while it waits.
fn open(ui: &Rc<Ui>, local_id: String) {
    let ui = ui.clone();
    Ui::spawn(async move {
        let r = ui
            .call(move |c| -> Result<Opened, String> {
                let app = c.app.as_ref().ok_or_else(|| "locked".to_string())?;
                let s = app.open_vault(&local_id).map_err(|e| e.to_string())?;
                Ok(open_session(c, s, String::new()))
            })
            .await;
        match r {
            Some(Ok(o)) => opened(&ui, o),
            Some(Err(e)) => ui.toast(&format!("Cannot open the vault: {e}")),
            None => {}
        }
    });
}

fn opened(ui: &Rc<Ui>, o: Opened) {
    match o {
        Opened::Vault(view, msg) => {
            ui.set_view(view);
            ui.sync();
            if !msg.is_empty() {
                ui.toast(&msg);
            }
        }
        Opened::Created(view, msg) => {
            opened(ui, Opened::Vault(view, msg));
            let ui = ui.clone();
            Ui::spawn(async move { crate::paper::offer(&ui).await });
        }
        // Handled by the form, which knows the device's name.
        Opened::Paper => {}
        Opened::Joining(j) => show_joining(ui, j),
        Opened::Copy(v, spec) => {
            let ui = ui.clone();
            Ui::spawn(async move { choose_copy(&ui, v, spec).await });
        }
    }
}

/// The picked folder is another copy of a vault this device holds: use it from now on,
/// or keep the old location.
async fn choose_copy(ui: &Rc<Ui>, v: VaultSummary, spec: StoreSpec) {
    let joining = v.status == Status::Joining;
    let heading = if v.name.is_empty() { "Another copy of a vault you use".to_string() } else { format!("Another copy of “{}”", v.name) };
    let d = adw::AlertDialog::new(Some(&heading), Some(&flows::copy_message(&v)));
    d.add_response("cancel", "Cancel");
    if joining {
        d.add_response("keep", "Show the waiting request");
        d.set_default_response(Some("keep"));
    } else {
        d.add_response("keep", "Keep using the old location");
        d.add_response("use", "Use this folder from now on");
        d.set_response_appearance("use", adw::ResponseAppearance::Suggested);
        d.set_default_response(Some("use"));
    }
    d.set_close_response("cancel");
    ui.present(&d);
    let (tx, rx) = async_channel::bounded::<String>(1);
    d.connect_response(None, move |_, r| {
        let _ = tx.try_send(r.to_string());
    });
    let answer = rx.recv().await.unwrap_or_default();
    if answer != "keep" && answer != "use" {
        return;
    }
    let old = flows::display_location(&v.store);
    let r = ui
        .call(move |c| -> Result<(Opened, Option<String>), String> {
            let app = c.app.as_ref().ok_or_else(|| "locked".to_string())?;
            if answer == "use" {
                // Too long for a toast, and the part about the other devices matters.
                let (s, msg) = flows::use_copy(app, &v.local_id, &spec).map_err(|e| e.to_string())?;
                Ok((open_session(c, s, String::new()), Some(msg)))
            } else {
                let s = app.open_vault(&v.local_id).map_err(|e| e.to_string())?;
                let msg = format!("Opened from {}, as before.", flows::display_location(&v.store));
                Ok((open_session(c, s, msg), None))
            }
        })
        .await;
    match r {
        Some(Ok((o, msg))) => {
            opened(ui, o);
            if let Some(msg) = msg {
                widgets::message(ui, "This folder is the vault's store now", &msg);
            }
        }
        Some(Err(e)) => widgets::message(ui, "Cannot open the vault", &format!("{e}\n\nThis device still uses {old}.")),
        None => {}
    }
}

// ---- setup and adding a vault

const ACTIONS: [&str; 5] = ["Create a new vault", "Join through a shared folder", "Join with QR codes or a file", "Use a paper backup", "Return from Travel Mode"];
/// Get into a vault with a printed sheet (`crate::paper`).
const PAPER: u32 = 3;
/// Reconnect a vault that was taken off this device for Travel Mode (not offered at
/// setup: there is no keystore, so no slot, yet).
const RETURN: u32 = 4;

/// What the store field takes.
const STORES: &str = "A folder (also one a sync tool keeps up to date), or an address: https://… for WebDAV such as Nextcloud (use an app password), s3://bucket/… for S3, sftp://host/path for SFTP with your SSH keys.";

struct AddForm {
    setup: std::cell::Cell<bool>,
    link_pending: std::cell::Cell<bool>,
    title: adw::WindowTitle,
    action: adw::ComboRow,
    vault: adw::PreferencesGroup,
    store: adw::EntryRow,
    store_user: adw::EntryRow,
    store_secret: adw::PasswordEntryRow,
    /// What the picked folder holds (`flows::inspect_store`), for the store text it was
    /// found for; and a counter that drops answers to older texts.
    found: std::cell::RefCell<Option<(String, Result<FoundStore, String>)>>,
    inspect_gen: std::cell::Cell<u32>,
    hint: gtk::Label,
    name: adw::EntryRow,
    device: adw::EntryRow,
    master_group: adw::PreferencesGroup,
    master: adw::PasswordEntryRow,
    master2: adw::PasswordEntryRow,
    unlock_group: adw::PreferencesGroup,
    unlock: adw::ComboRow,
    secret: adw::PasswordEntryRow,
    secret2: adw::PasswordEntryRow,
    tpm: Option<adw::SwitchRow>,
    error: gtk::Label,
    spinner: adw::Spinner,
    button: gtk::Button,
}

impl AddForm {
    /// Show the rows that apply to the chosen action and unlock choice.
    /// What the store field holds, if it was looked at for its current text.
    fn found(&self) -> Option<Result<FoundStore, String>> {
        let f = self.found.borrow();
        let (text, found) = f.as_ref()?;
        (*text == self.store.text().trim() && self.action.selected() <= 1).then(|| found.clone())
    }

    /// The vault of the picked folder is already on this device: the form only opens it.
    fn opens_held(&self) -> bool {
        matches!(self.found(), Some(Ok(FoundStore::Held(_) | FoundStore::Copy(_))))
    }

    fn update(&self) {
        let action = self.action.selected();
        let setup = self.setup.get();
        let held = self.opens_held();
        match self.found() {
            Some(Ok(f)) => self.hint.set_label(&f.hint()),
            Some(Err(e)) => self.hint.set_label(&sentence(&e)),
            None => self.hint.set_label(""),
        }
        self.hint.set_visible(!self.hint.label().is_empty());
        if matches!(self.found(), Some(Err(_))) {
            self.hint.add_css_class("warning");
        } else {
            self.hint.remove_css_class("warning");
        }
        let use_master = setup && self.unlock.selected() == 0;
        let tpm = self.tpm.as_ref().is_some_and(|t| t.is_active());
        self.action.set_visible(!held);
        self.store.set_title(if action == 0 && !held { "New vault folder or address (empty)" } else { "Vault folder or address" });
        let stored = action != 2 && action != PAPER;
        self.store.set_visible(stored);
        self.vault.set_description(stored.then_some(STORES));
        let login = if stored { flows::store_login_labels(self.store.text().trim()) } else { None };
        self.store_user.set_visible(login.is_some());
        self.store_secret.set_visible(login.is_some());
        if let Some((user, secret)) = login {
            self.store_user.set_title(user);
            self.store_secret.set_title(secret);
        }
        self.name.set_visible(action == 0 && !held);
        self.device.set_visible(action != RETURN && !held);
        let join_needs_master = use_master || self.link_pending.get() || action == RETURN;
        self.master_group.set_visible((action == 0 || join_needs_master) && !held);
        self.master_group.set_description(Some(if action == 0 {
            "Every device of this vault uses it to approve new devices. It cannot be recovered."
        } else if action == RETURN {
            "The master password of the vault this device left for Travel Mode. It opens the hidden sign-in."
        } else if action == PAPER {
            "The vault's current master password. It becomes this device's unlock secret. If it is lost, choose a separate passphrase below."
        } else {
            "The master password of the vault you join. It becomes this device's unlock secret."
        }));
        self.master.set_title(if action == 0 { "Master password (new)" } else { "Master password of the vault" });
        self.master2.set_visible(action == 0);
        self.unlock_group.set_visible(setup);
        self.secret.set_visible(setup && !use_master);
        self.secret2.set_visible(setup && !use_master);
        self.secret.set_title(if tpm { "TPM PIN" } else { "Unlock passphrase" });
        self.secret2.set_title(if tpm { "Repeat PIN" } else { "Repeat passphrase" });
        self.title.set_title(if setup { "Set up Rootvault" } else { "Add a vault" });
        let copy = matches!(self.found(), Some(Ok(FoundStore::Copy(_))));
        self.button.set_label(match action {
            _ if copy => "Continue",
            _ if held => "Open vault",
            0 => "Create vault",
            RETURN => "Reconnect",
            PAPER => "Continue",
            _ => "Join vault",
        });
    }

    fn validate(&self) -> Option<&'static str> {
        let action = self.action.selected();
        let setup = self.setup.get();
        if self.device.is_visible() && self.device.text().trim().is_empty() {
            Some("Enter a name for this device.")
        } else if self.store.is_visible() && self.store.text().trim().is_empty() {
            Some("Enter the vault folder or address.")
        } else if self.store_user.is_visible() && (self.store_user.text().trim().is_empty() || self.store_secret.text().is_empty()) {
            Some("Enter the login for the vault store.")
        } else if self.name.is_visible() && self.name.text().trim().is_empty() {
            Some("Enter a vault name.")
        } else if self.master_group.is_visible() && self.master.text().is_empty() {
            Some("Enter the master password.")
        } else if action == 0 && self.master.text() != self.master2.text() {
            Some("The master passwords differ.")
        } else if setup && self.unlock.selected() == 1 && self.secret.text().is_empty() {
            Some("Enter the unlock passphrase.")
        } else if setup && self.unlock.selected() == 1 && self.secret.text() != self.secret2.text() {
            Some("The unlock passphrases differ.")
        } else {
            None
        }
    }

    fn clear_secrets(&self) {
        for e in [&self.master, &self.master2, &self.secret, &self.secret2, &self.store_secret] {
            e.set_text("");
        }
    }
}

/// An error text as a sentence: capital first letter, full stop.
pub fn sentence(e: &str) -> String {
    let mut c = e.chars();
    let mut s: String = c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default();
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

/// Look at the folder in the store field a moment after it changed (only local folders:
/// a remote store needs its login and the network, so it is looked at on submit), show
/// what it holds and pick the action that fits: create in an empty folder, join a vault.
fn inspect_later(ui: &Rc<Ui>, f: &Rc<AddForm>) {
    let round = f.inspect_gen.get().wrapping_add(1);
    f.inspect_gen.set(round);
    let text = f.store.text().trim().to_string();
    if f.action.selected() > 1 || text.is_empty() || text.contains("://") {
        return;
    }
    if f.found.borrow().as_ref().is_some_and(|(t, _)| *t == text) {
        return;
    }
    let (ui, w) = (ui.clone(), Rc::downgrade(f));
    Ui::spawn(async move {
        glib::timeout_future(Duration::from_millis(350)).await;
        if w.upgrade().is_none_or(|f| f.inspect_gen.get() != round) {
            return;
        }
        let t = text.clone();
        let Some(found) = ui
            .call(move |c| StoreSpec::parse(&t, None).and_then(|spec| flows::inspect_store(c.app.as_ref(), &spec)).map_err(|e| e.to_string()))
            .await
        else {
            return;
        };
        let Some(f) = w.upgrade() else { return };
        if f.inspect_gen.get() != round {
            return;
        }
        let switch = match (&found, f.action.selected()) {
            (Ok(FoundStore::Empty), 1) => Some(0),
            (Ok(FoundStore::Joinable), 0) => Some(1),
            _ => None,
        };
        *f.found.borrow_mut() = Some((text, found));
        if let Some(a) = switch {
            f.action.set_selected(a);
        }
        f.update();
    });
}

pub fn folder_button(ui: &Rc<Ui>, row: &adw::EntryRow, title: &'static str) {
    let b = widgets::icon_button("folder-open-symbolic", "Choose a folder");
    row.add_suffix(&b);
    let (ui, row) = (ui.clone(), row.clone());
    b.connect_clicked(move |_| {
        let (ui, row) = (ui.clone(), row.clone());
        Ui::spawn(async move {
            let d = gtk::FileDialog::builder().title(title).modal(true).build();
            if let Ok(f) = d.select_folder_future(Some(&ui.window)).await
                && let Some(p) = f.path()
            {
                row.set_text(&p.to_string_lossy());
            }
        });
    });
}

/// The setup wizard (`setup`) or the "add a vault" page. `back` shows a back button to
/// the vault picker.
fn show_add(ui: &Rc<Ui>, setup: bool, back: bool) {
    let access = if setup { tpm_access(ui) } else { Access::Absent };
    let page = adw::PreferencesPage::new();

    let intro = adw::PreferencesGroup::new();
    let mut text = String::from(if setup {
        "Welcome to Rootvault. Create a vault, join one you already use on another device, or restore one from a paper backup."
    } else {
        "Create another vault, join one you use on another device, or restore one from a paper backup."
    });
    if setup {
        text.push_str("\n\n");
        text.push_str(&match &access {
            Access::Ready => "This device has a TPM. Bound to it, the keystore file is useless on another machine and wrong guesses are throttled.".to_string(),
            Access::NoPermission { group, listed: true, .. } => format!("This device has a TPM. You are in the group “{group}”; log out and back in to use it."),
            Access::NoPermission { .. } => "This device has a TPM, but this user may not use it yet.".to_string(),
            Access::NotBuilt => "This device has a TPM, but this build has no TPM support.".to_string(),
            _ => "No TPM found: the keystore is protected by Argon2id over the unlock secret.".to_string(),
        });
    }
    intro.add(&label(&text, &[]));
    page.add(&intro);

    let vault = adw::PreferencesGroup::builder().title("Vault").build();
    let actions: &[&str] = if setup { &ACTIONS[..RETURN as usize] } else { &ACTIONS };
    let action = adw::ComboRow::builder().title("Action").model(&gtk::StringList::new(actions)).build();
    let store = adw::EntryRow::builder().title("New vault folder (empty)").text("~/Sync/rootvault").build();
    folder_button(ui, &store, "Vault folder");
    let store_user = adw::EntryRow::builder().title("User name").visible(false).build();
    let store_secret = adw::PasswordEntryRow::builder().title("Password").visible(false).build();
    let name = adw::EntryRow::builder().title("Vault name").text("Personal").build();
    let device = adw::EntryRow::builder().title("This device's name").text(hostname()).build();
    for r in [
        action.upcast_ref::<gtk::Widget>(),
        store.upcast_ref(),
        store_user.upcast_ref(),
        store_secret.upcast_ref(),
        name.upcast_ref(),
        device.upcast_ref(),
    ] {
        vault.add(r);
    }
    page.add(&vault);
    let hint_group = adw::PreferencesGroup::new();
    let hint = label("", &[]);
    hint.set_visible(false);
    hint_group.add(&hint);
    page.add(&hint_group);

    let master_group = adw::PreferencesGroup::builder().title("Master password").build();
    let master = adw::PasswordEntryRow::builder().title("Master password (new)").build();
    let master2 = adw::PasswordEntryRow::builder().title("Repeat master password").build();
    master_group.add(&master);
    master_group.add(&master2);
    page.add(&master_group);

    let unlock_group = adw::PreferencesGroup::builder()
        .title("Unlocking this device")
        .description("With the master password there is one secret to remember. A separate passphrase keeps the master password off this device: someone who learns the unlock secret here cannot approve new devices.")
        .build();
    let unlock = adw::ComboRow::builder()
        .title("Unlock this device with")
        .model(&gtk::StringList::new(&["The master password", "A separate passphrase"]))
        .build();
    let secret = adw::PasswordEntryRow::builder().title("Unlock passphrase").build();
    let secret2 = adw::PasswordEntryRow::builder().title("Repeat passphrase").build();
    unlock_group.add(&unlock);
    unlock_group.add(&secret);
    unlock_group.add(&secret2);
    let tpm = (setup && access == Access::Ready).then(|| {
        let t = adw::SwitchRow::builder().title("Bind the keystore to the TPM").active(true).build();
        unlock_group.add(&t);
        t
    });
    page.add(&unlock_group);

    let bottom = adw::PreferencesGroup::new();
    let error = label("", &["error"]);
    error.set_visible(false);
    let spinner = adw::Spinner::builder().visible(false).build();
    let button = gtk::Button::builder().label("Create vault").build();
    button.add_css_class("suggested-action");
    button.add_css_class("pill");
    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    actions.set_halign(gtk::Align::Center);
    actions.append(&spinner);
    actions.append(&button);
    let b = gtk::Box::new(gtk::Orientation::Vertical, 12);
    b.append(&error);
    b.append(&actions);
    bottom.add(&b);
    page.add(&bottom);

    let title = adw::WindowTitle::new("", "");
    let h = header("", "");
    h.set_title_widget(Some(&title));
    if back {
        let bb = widgets::icon_button("go-previous-symbolic", "Back to the vaults");
        let ui = ui.clone();
        bb.connect_clicked(move |_| show_picker(&ui));
        h.pack_start(&bb);
    }
    let view = adw::ToolbarView::new();
    view.add_top_bar(&h);
    view.set_content(Some(&page));

    let form = Rc::new(AddForm {
        setup: std::cell::Cell::new(setup),
        link_pending: std::cell::Cell::new(false),
        title,
        action,
        vault,
        store,
        store_user,
        store_secret,
        found: std::cell::RefCell::new(None),
        inspect_gen: std::cell::Cell::new(0),
        hint,
        name,
        device,
        master_group,
        master,
        master2,
        unlock_group,
        unlock,
        secret,
        secret2,
        tpm,
        error,
        spinner,
        button,
    });
    form.update();
    inspect_later(ui, &form);
    // The form's own widgets reach it through weak references (no reference cycle);
    // the page keeps it alive (handler below).
    {
        let update = || {
            let f = Rc::downgrade(&form);
            move || {
                if let Some(f) = f.upgrade() {
                    f.update();
                }
            }
        };
        let u = update();
        form.action.connect_selected_notify(move |_| u());
        let u = update();
        form.unlock.connect_selected_notify(move |_| u());
        let u = update();
        form.store.connect_changed(move |_| u());
        let inspect = || {
            let (ui, f) = (ui.clone(), Rc::downgrade(&form));
            move || {
                if let Some(f) = f.upgrade() {
                    inspect_later(&ui, &f);
                }
            }
        };
        let i = inspect();
        form.store.connect_changed(move |_| i());
        let i = inspect();
        form.action.connect_selected_notify(move |_| i());
        if let Some(t) = &form.tpm {
            let u = update();
            t.connect_active_notify(move |_| u());
        }
    }
    {
        let (ui2, f) = (ui.clone(), Rc::downgrade(&form));
        form.button.connect_clicked(move |_| {
            if let Some(f) = f.upgrade() {
                submit_add(&ui2, &f);
            }
        });
    }
    for e in [&form.master, &form.master2, &form.secret, &form.secret2] {
        let (ui2, f) = (ui.clone(), Rc::downgrade(&form));
        e.connect_entry_activated(move |_| {
            if let Some(f) = f.upgrade() {
                submit_add(&ui2, &f);
            }
        });
    }
    {
        let f = form.clone();
        view.connect_unrealize(move |_| f.clear_secrets());
    }
    ui.show("setup", &view);
    if !setup {
        // Whether a join needs the master password depends on the unlock choice made at setup.
        let (ui, f) = (ui.clone(), form.clone());
        Ui::spawn(async move {
            if let Some(Some(p)) = ui.call(|c| c.app.as_ref().map(flows::join_needs_master)).await {
                f.link_pending.set(p);
                f.update();
            }
        });
    }
}

fn submit_add(ui: &Rc<Ui>, f: &Rc<AddForm>) {
    if !f.button.is_sensitive() {
        return;
    }
    if let Some(e) = f.validate() {
        f.error.set_label(e);
        f.error.set_visible(true);
        return;
    }
    let setup = f.setup.get();
    let action = f.action.selected();
    let (store, store_user, store_secret) =
        (f.store.text().trim().to_string(), f.store_user.text().trim().to_string(), Zeroizing::new(f.store_secret.text().to_string()));
    let name = f.name.text().trim().to_string();
    let device = f.device.text().trim().to_string();
    let master = Zeroizing::new(if f.master_group.is_visible() { f.master.text().to_string() } else { String::new() });
    let use_master = f.unlock.selected() == 0;
    let secret = Zeroizing::new(f.secret.text().to_string());
    let tpm = f.tpm.as_ref().is_some_and(|t| t.is_active());
    let (paper_device, paper_password) = (device.clone(), master.clone());
    f.button.set_sensitive(false);
    f.spinner.set_visible(true);
    f.error.set_visible(false);
    let (ui, f) = (ui.clone(), f.clone());
    Ui::spawn(async move {
        let r = ui
            .call(move |c: &mut Core| -> Result<Opened, (String, bool)> {
                // Look at the picked store first: a vault this device holds is opened (or,
                // for another copy of it, the user chooses which copy), and a mismatch
                // between the folder and the chosen action is explained.
                if action <= 1 {
                    let spec = flows::store_from_form(&store, &store_user, &store_secret).map_err(|e| (sentence(&e.to_string()), false))?;
                    match flows::inspect_store(c.app.as_ref(), &spec) {
                        Ok(FoundStore::Held(v)) => {
                            let app = c.app.as_ref().ok_or_else(|| ("locked".to_string(), false))?;
                            let s = app.open_vault(&v.local_id).map_err(|e| (e.to_string(), false))?;
                            let msg = if v.name.is_empty() { "This device already uses this vault.".to_string() } else { format!("This device already uses “{}”.", v.name) };
                            return Ok(open_session(c, s, msg));
                        }
                        Ok(FoundStore::Copy(v)) => return Ok(Opened::Copy(v, spec)),
                        Ok(FoundStore::Joinable) if action == 0 => {
                            return Err(("This folder already holds a vault, so no new one can be created in it. To use that vault on this device, choose “Join through a shared folder”.".into(), false));
                        }
                        Ok(FoundStore::Empty) if action == 1 => {
                            return Err(("There is no vault in this folder yet. Pick the folder the vault's other devices use, or choose “Create a new vault”.".into(), false));
                        }
                        Err(e) if spec.is_local() => return Err((sentence(&e.to_string()), false)),
                        // A remote store: the step below reports its own errors.
                        _ => {}
                    }
                }
                let mut set_up = false;
                if setup {
                    let (choice, secret) = if use_master { (UnlockChoice::MasterPassword, master.clone()) } else { (UnlockChoice::Separate, secret) };
                    let app = flows::setup(&c.home, c.profile, choice, secret.as_bytes(), tpm).map_err(|e| (format!("Cannot create the keystore: {e}"), false))?;
                    c.app = Some(app);
                    c.unlock = Some(secret);
                    set_up = true;
                }
                let app = c.app.as_mut().ok_or_else(|| ("locked".to_string(), set_up))?;
                if action == PAPER {
                    return Ok(Opened::Paper);
                }
                let spec = if action == 2 {
                    None
                } else {
                    Some(flows::store_from_form(&store, &store_user, &store_secret).map_err(|e| (e.to_string(), set_up))?)
                };
                if let (RETURN, Some(spec)) = (action, &spec) {
                    let (s, _) = app.return_from_travel(spec, master.as_bytes()).map_err(|e| match e {
                        rootvault_core::Error::Revoked => ("This device was removed from the vault during the trip; pair it again.".to_string(), set_up),
                        e => (e.to_string(), set_up),
                    })?;
                    c.open_session(s);
                    return Ok(Opened::Vault(c.view(), "Back from Travel Mode.".into()));
                }
                let what = match (action, &spec) {
                    (0, Some(spec)) => AddVault::Create { store: spec, name: &name },
                    (1, Some(spec)) => AddVault::JoinStore { store: spec },
                    // No store: the request goes out as QR codes or a file the joining page
                    // offers to save.
                    _ => {
                        let (session, _, _) = app.begin_join_file(&device).map_err(|e| (e.to_string(), set_up))?;
                        let j = Joining::of(&session);
                        c.open_session(session);
                        return Ok(Opened::Joining(j));
                    }
                };
                match flows::add_vault(app, what, &device, master.as_bytes()).map_err(|e| (e.to_string(), set_up))? {
                    Added::Created(s, msg) => {
                        c.open_session(s);
                        Ok(Opened::Created(c.view(), msg))
                    }
                    Added::Joining { session, .. } => {
                        let j = Joining::of(&session);
                        c.open_session(session);
                        Ok(Opened::Joining(j))
                    }
                    // Only when the store changed since it was looked at above.
                    Added::AlreadyHeld(v) => Ok(Opened::Copy(v, spec.expect("a join through a store"))),
                }
            })
            .await;
        f.spinner.set_visible(false);
        f.button.set_sensitive(true);
        match r {
            None => {}
            Some(Ok(o @ Opened::Copy(..))) => opened(&ui, o),
            Some(Ok(Opened::Paper)) => {
                f.clear_secrets();
                ui.set_unlocked();
                crate::paper::restore(&ui, paper_device, paper_password);
            }
            Some(Ok(o)) => {
                f.clear_secrets();
                ui.set_unlocked();
                opened(&ui, o);
            }
            Some(Err((e, set_up))) => {
                if set_up {
                    // The keystore exists now; what is left is adding the vault.
                    ui.set_unlocked();
                    f.setup.set(false);
                    f.link_pending.set(use_master);
                    f.update();
                }
                f.error.set_label(&e);
                f.error.set_visible(true);
            }
        }
    });
}

// ---- joining

fn show_joining(ui: &Rc<Ui>, j: Joining) {
    let body = gtk::Box::new(gtk::Orientation::Vertical, 18);
    let file = j.request.is_some();
    if let Some(request) = &j.request {
        body.append(&label("Finish on a device that is already a member", &["title-2"]));
        body.append(&label(
            "1. There, open Devices and choose “Scan a new device's QR code”. Hold this screen in front of its camera until it has read every part.\n\
             2. After the master password it shows an answer: choose “Scan the answer” here and hold it in front of this computer's camera.",
            &[],
        ));
        body.append(&crate::qr::animated(&rootvault_core::pairing::qr_frames(request)));
    } else {
        body.append(&label("Waiting for approval…", &["title-2"]));
        body.append(&label(
            "On a device that is already a member, open Devices and approve this request after checking that it shows exactly this code.",
            &[],
        ));
    }
    let msg = label("", &["warning"]);
    msg.set_visible(false);
    if file {
        let scan = gtk::Button::builder().label("Scan the answer…").halign(gtk::Align::Center).build();
        scan.add_css_class("suggested-action");
        scan.add_css_class("pill");
        let ui2 = ui.clone();
        scan.connect_clicked(move |_| {
            let ui = ui2.clone();
            Ui::spawn(async move { finish_with_qr(&ui).await });
        });
        body.append(&scan);
        body.append(&label("Without a camera on one of the devices", &["heading"]));
        body.append(&label(
            "Save the request file and bring it to the other device. There, open Devices, choose “Approve a request file” and select it; it writes rootvault-signin.txt. Bring that file back and open it here. Both devices show a code for the request: it must be the same.",
            &[],
        ));
    }
    match &j.code {
        Some(c) if file => {
            let e = gtk::Expander::new(Some("Code for the request file"));
            e.set_child(Some(&widgets::code_widget(c)));
            body.append(&e);
        }
        Some(c) => {
            body.append(&label("This device's code:", &["heading"]));
            body.append(&widgets::code_widget(c));
        }
        None => body.append(&label("(code unavailable)", &["dim-label"])),
    }
    body.append(&msg);
    if let Some(request) = j.request {
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        buttons.set_halign(gtk::Align::Center);
        let save = gtk::Button::builder().label("Save the request file…").build();
        save.add_css_class("pill");
        let (ui2, request) = (ui.clone(), Rc::new(request));
        save.connect_clicked(move |_| {
            let (ui, request) = (ui2.clone(), request.clone());
            Ui::spawn(async move { save_request(&ui, &request).await });
        });
        let open = gtk::Button::builder().label("Open sign-in file…").build();
        open.add_css_class("pill");
        let ui2 = ui.clone();
        open.connect_clicked(move |_| {
            let ui = ui2.clone();
            Ui::spawn(async move { finish_with_file(&ui).await });
        });
        buttons.append(&save);
        buttons.append(&open);
        body.append(&buttons);
    } else {
        body.append(&label("The request stays when you go back: open the vault again to keep waiting.", &["dim-label"]));
    }
    let view = adw::ToolbarView::new();
    let h = header("Join a vault", "");
    let bb = widgets::icon_button("go-previous-symbolic", "Back to the vaults");
    {
        let ui = ui.clone();
        bb.connect_clicked(move |_| show_picker(&ui));
    }
    h.pack_start(&bb);
    view.add_top_bar(&h);
    view.set_content(Some(&clamp(&body)));
    ui.show("joining", &view);
    if !file {
        poll_join(ui, &view, &msg);
    }
}

async fn save_request(ui: &Rc<Ui>, request: &[u8]) {
    let d = gtk::FileDialog::builder().title("Save the request file").initial_name("rootvault-new-device.txt").modal(true).build();
    let Ok(f) = d.save_future(Some(&ui.window)).await else { return };
    let Some(path) = f.path() else { return };
    match std::fs::write(&path, request) {
        Ok(()) => ui.toast("Request file saved."),
        Err(e) => widgets::message(ui, "Cannot write the file", &e.to_string()),
    }
}

/// What reading the other device's answer code led to.
// Short-lived, moved once from the worker to the UI.
#[allow(clippy::large_enum_variant)]
enum QrStep {
    Joined(Option<View>, String),
    /// The vault folder the code names is not on this computer, or holds other blocks:
    /// ask where it is here. `why` is the error of the last try, if any.
    NeedsFolder { named: String, why: Option<String> },
}

/// QR join, last step: scan the answer of the device that approved, then join (asking
/// for the vault folder on this computer when the named one is not here).
async fn finish_with_qr(ui: &Rc<Ui>) {
    let intro = "Hold the answer the other device shows in front of this computer's camera until every part is read.";
    let Some(payload) = crate::qr::scan(ui, "Scan the answer", intro).await else { return };
    let payload = Rc::new(payload);
    let mut folder: Option<String> = None;
    loop {
        let (bytes, chosen) = (payload.to_vec(), folder.clone());
        let r = ui
            .call(move |c| -> Result<QrStep, String> {
                let s = c.session.as_ref().ok_or_else(|| "no vault open".to_string())?;
                let named = s.qr_signin_store(&bytes).map_err(|e| e.to_string())?;
                let spec = match &chosen {
                    Some(f) => Some(flows::store_from_form(f, "", "").map_err(|e| sentence(&e.to_string()))?),
                    // A folder path of the other device: use it only when it is here too.
                    None if named.is_local() && !std::path::Path::new(&named.locator).is_dir() => {
                        return Ok(QrStep::NeedsFolder { named: named.locator, why: None });
                    }
                    None => None,
                };
                let p = match s.open_qr_signin(&bytes, spec.as_ref()) {
                    Ok(p) => p,
                    Err(e) if named.is_local() => return Ok(QrStep::NeedsFolder { named: named.locator, why: Some(sentence(&e.to_string())) }),
                    Err(e) => return Err(e.to_string()),
                };
                let s = c.session.as_mut().ok_or_else(|| "no vault open".to_string())?;
                s.confirm_signin(p).map_err(|e| e.to_string())?;
                let unlock = c.unlock.clone().unwrap_or_default();
                let msg = match c.app.as_mut() {
                    Some(app) => flows::finish_join(app, s, unlock.as_bytes()),
                    None => String::new(),
                };
                Ok(QrStep::Joined(c.view(), msg))
            })
            .await;
        match r {
            Some(Ok(QrStep::Joined(view, msg))) => return opened(ui, Opened::Vault(view, msg)),
            Some(Ok(QrStep::NeedsFolder { named, why })) => {
                let Some(f) = ask_folder(ui, &named, folder.as_deref().unwrap_or(&named), why.as_deref()).await else { return };
                folder = Some(f);
            }
            Some(Err(e)) => return widgets::message(ui, "Cannot join", &e),
            None => return,
        }
    }
}

/// Where the vault folder `named` (a path on the other device) is on this computer.
async fn ask_folder(ui: &Rc<Ui>, named: &str, prefill: &str, why: Option<&str>) -> Option<String> {
    let mut body = format!("The other device keeps the vault in {named}. Pick the same folder on this computer (for example the folder a sync tool keeps up to date here).");
    if let Some(why) = why {
        body.push_str("\n\n");
        body.push_str(why);
    }
    let ask = adw::AlertDialog::new(Some("Vault folder on this computer"), Some(&body));
    let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
    list.add_css_class("boxed-list");
    let folder = adw::EntryRow::builder().title("Vault folder").text(prefill).build();
    folder_button(ui, &folder, "Vault folder");
    list.append(&folder);
    ask.set_extra_child(Some(&list));
    ask.add_response("cancel", "Cancel");
    ask.add_response("ok", "Join");
    ask.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    ask.set_default_response(Some("ok"));
    ask.set_close_response("cancel");
    ui.present(&ask);
    let (tx, rx) = async_channel::bounded::<bool>(1);
    ask.connect_response(None, move |_, r| {
        let _ = tx.try_send(r == "ok");
    });
    if !rx.recv().await.unwrap_or(false) {
        return None;
    }
    let text = folder.text().trim().to_string();
    (!text.is_empty()).then(|| expand(&text).display().to_string())
}

/// Ask the vault folder every 2 s whether the request was approved, while the joining
/// page is shown.
fn poll_join(ui: &Rc<Ui>, page: &adw::ToolbarView, msg: &gtk::Label) {
    let (ui, page, msg) = (Rc::downgrade(ui), page.downgrade(), msg.clone());
    let running = Rc::new(std::cell::Cell::new(false));
    glib::timeout_add_local(Duration::from_secs(2), move || {
        let (Some(ui), Some(page)) = (ui.upgrade(), page.upgrade()) else { return glib::ControlFlow::Break };
        if page.parent().is_none() {
            return glib::ControlFlow::Break;
        }
        if running.get() {
            return glib::ControlFlow::Continue;
        }
        running.set(true);
        let (running, msg) = (running.clone(), msg.clone());
        Ui::spawn(async move {
            let r = ui
                .call(|c| -> Result<Option<(Option<View>, String)>, String> {
                    let s = c.session.as_mut().ok_or_else(|| "no vault open".to_string())?;
                    let r = s.sync().map_err(|e| format!("Cannot reach the vault folder: {e}"))?;
                    if r.join_stale {
                        return Err("The vault changed before this request was approved. Go back and start the join again.".into());
                    }
                    if !r.joined {
                        return Ok(None);
                    }
                    let unlock = c.unlock.clone().unwrap_or_default();
                    let msg = match c.app.as_mut() {
                        Some(app) => flows::finish_join(app, s, unlock.as_bytes()),
                        None => String::new(),
                    };
                    Ok(Some((c.view(), msg)))
                })
                .await;
            running.set(false);
            if page.parent().is_none() {
                return;
            }
            match r {
                Some(Ok(Some((view, m)))) => opened(&ui, Opened::Vault(view, m)),
                Some(Err(e)) => {
                    msg.set_label(&e);
                    msg.set_visible(true);
                }
                _ => {}
            }
        });
        glib::ControlFlow::Continue
    });
}

/// File-based join, last step: open the sign-in file, compare the second code, join.
async fn finish_with_file(ui: &Rc<Ui>) {
    let d = gtk::FileDialog::builder().title("Open the sign-in file").modal(true).build();
    let Ok(file) = d.open_future(Some(&ui.window)).await else { return };
    let Some(path) = file.path() else { return };

    // The vault folder may be mounted elsewhere on this device than on the other one,
    // and a remote store needs this device's own login.
    let ask = adw::AlertDialog::new(
        Some("Vault store on this device"),
        Some("Leave the folder empty if it has the same path or address as on the other device. A remote store (WebDAV, S3) needs this device's own login."),
    );
    let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
    list.add_css_class("boxed-list");
    let folder = adw::EntryRow::builder().title("Vault folder or address").build();
    folder_button(ui, &folder, "Vault folder");
    let user = adw::EntryRow::builder().title("Store login: user name or access key").build();
    let pass = adw::PasswordEntryRow::builder().title("Store login: password or secret").build();
    list.append(&folder);
    list.append(&user);
    list.append(&pass);
    ask.set_extra_child(Some(&list));
    ask.add_response("cancel", "Cancel");
    ask.add_response("ok", "Continue");
    ask.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    ask.set_default_response(Some("ok"));
    ask.set_close_response("cancel");
    ui.present(&ask);
    let (tx, rx) = async_channel::bounded::<bool>(1);
    ask.connect_response(None, move |_, r| {
        let _ = tx.try_send(r == "ok");
    });
    if !rx.recv().await.unwrap_or(false) {
        return;
    }
    let store = folder.text().trim().to_string();
    let user = user.text().trim().to_string();
    let pass = Zeroizing::new(pass.text().to_string());

    let r = ui
        .call(move |c| -> Result<Code, String> {
            let bytes = std::fs::read(&path).map_err(|e| format!("Cannot read the file: {e}"))?;
            let s = c.session.as_ref().ok_or_else(|| "no vault open".to_string())?;
            let mut p = s.open_signin(&bytes, None).map_err(|e| e.to_string())?;
            if !store.is_empty() {
                p.set_store(flows::store_from_form(&store, &user, &pass).map_err(|e| e.to_string())?);
            } else if p.store().locator.is_empty() {
                return Err("The sign-in file names no store; enter the vault folder.".into());
            } else if flows::store_login_labels(&p.store().locator).is_some() {
                let loc = p.store().locator.clone();
                let spec = flows::store_from_form(&loc, &user, &pass)
                    .map_err(|_| format!("The vault is stored at {loc}; enter this device's login for it."))?;
                p.set_store(spec);
            }
            let code = p.code.clone();
            c.signin = Some(p);
            Ok(code)
        })
        .await;
    let code = match r {
        Some(Ok(code)) => code,
        Some(Err(e)) => {
            widgets::message(ui, "Cannot use the sign-in file", &e);
            return;
        }
        None => return,
    };

    let cmp = adw::AlertDialog::new(Some("Compare the second code"), Some("Does the device that approved the request show exactly this code?"));
    cmp.set_extra_child(Some(&widgets::code_widget(&code)));
    cmp.add_response("no", "No, abort");
    cmp.add_response("yes", "Yes, join");
    cmp.set_response_appearance("no", adw::ResponseAppearance::Destructive);
    cmp.set_response_appearance("yes", adw::ResponseAppearance::Suggested);
    cmp.set_close_response("no");
    ui.present(&cmp);
    let (tx, rx) = async_channel::bounded::<bool>(1);
    cmp.connect_response(None, move |_, r| {
        let _ = tx.try_send(r == "yes");
    });
    let yes = rx.recv().await.unwrap_or(false);
    let r = ui
        .call(move |c| -> Result<Option<(Option<View>, String)>, String> {
            let p = c.signin.take().ok_or_else(|| "the sign-in expired".to_string())?;
            if !yes {
                return Ok(None);
            }
            let s = c.session.as_mut().ok_or_else(|| "no vault open".to_string())?;
            s.confirm_signin(p).map_err(|e| e.to_string())?;
            let unlock = c.unlock.clone().unwrap_or_default();
            let msg = match c.app.as_mut() {
                Some(app) => flows::finish_join(app, s, unlock.as_bytes()),
                None => String::new(),
            };
            Ok(Some((c.view(), msg)))
        })
        .await;
    match r {
        Some(Ok(Some((view, msg)))) => opened(ui, Opened::Vault(view, msg)),
        Some(Ok(None)) => ui.toast("Sign-in aborted. If the codes differ, the file did not come from your device."),
        Some(Err(e)) => widgets::message(ui, "Cannot join", &e),
        None => {}
    }
}
