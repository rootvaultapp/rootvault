//! Start screens: setup wizard, unlock, one-time TPM questions, vault picker and the
//! join (sign-in) flows. They end with an open vault session for the vault view.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::{
    DefaultTerminal, Frame,
    style::{Color, Style, Stylize},
    text::{Line, Span, Text},
    widgets::Block,
};
use rootvault_core::crypto::KdfProfile;
use rootvault_core::flows;
use rootvault_core::keystore::FileKeystore;
use rootvault_core::pairing::Code;
use rootvault_core::store::StoreSpec;
use rootvault_core::tpm::{self, Access};
use rootvault_core::vault::{PendingSignin, Status, TpmOffer, UnlockLink, VaultSummary};
use rootvault_core::{App as Installation, Error, Home, Session};
use zeroize::Zeroizing;

use crate::browser::{Bridge, Msg};
use paper::PaperRestore;

use crate::ui::{Dialog, DialogEvent, Row, code_lines, expand, popup};

mod paper;

/// What the launcher hands to the main loop (once per screen change, so size does not matter).
#[allow(clippy::large_enum_variant)]
pub enum Step {
    /// Open the vault view; the string is a status message for it.
    Open(Installation, Box<Session>, String),
    /// Run this privileged command outside the TUI (the TPM group question), then call
    /// `after_shell`.
    Shell(Vec<String>),
    Quit,
}

const ACTIONS: &[&str] = &["New vault", "Join via folder", "Join via file", "Paper backup", "Return from Travel Mode"];
/// The wizard's action that gets into a vault with a paper backup.
const PAPER: usize = 3;
/// The wizard's action that reconnects a vault taken off for Travel Mode (not at setup:
/// there is no keystore, so no slot, yet).
const RETURN: usize = 4;

/// Setup or "add a vault" form. `setup` adds the keystore rows.
struct Wizard {
    d: Dialog,
    setup: bool,
}

struct Joining {
    session: Session,
    code: Option<Code>,
    request_file: Option<PathBuf>,
    last_poll: Instant,
    msg: String,
}

enum Screen {
    Wizard(Wizard),
    Unlock(Dialog),
    Offer(TpmOffer),
    Vaults(usize),
    Joining(Joining),
    FinishFile(Dialog, Joining),
    ConfirmSignin(Joining, Box<PendingSignin>),
    ConfirmRemove(VaultSummary),
    /// The picked folder is another copy of a vault this device holds: use it from now
    /// on (`true` once chosen, then it runs as a pending job) or keep the old location.
    ConfirmCopy(Box<Wizard>, VaultSummary, StoreSpec, bool),
    Paper(Box<PaperRestore>),
}

pub struct Launcher {
    home: Home,
    profile: KdfProfile,
    use_tpm: bool,
    vault_hint: Option<String>,
    app: Option<Installation>,
    /// Kept while the launcher runs: TPM binding and the master-password link need it.
    unlock: Option<Zeroizing<String>>,
    screen: Screen,
    status: String,
    busy: Option<String>,
    pending: bool,
    step: Option<Step>,
    /// The vault that was open when the user pressed V: Esc in the picker returns to it.
    back_to: Option<String>,
    /// The vault handed over was just created: offer a paper backup.
    created: bool,
    /// The browser extension's socket: answers "locked" or "no vault" here.
    bridge: Bridge,
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "This device".into())
}

impl Launcher {
    /// `use_tpm = false` skips all TPM probing (tests, insecure test mode).
    pub fn new(home: Home, profile: KdfProfile, vault_hint: Option<String>, use_tpm: bool) -> Self {
        let mut l = Launcher {
            home,
            profile,
            use_tpm,
            vault_hint,
            app: None,
            unlock: None,
            screen: Screen::Vaults(0),
            status: String::new(),
            busy: None,
            pending: false,
            step: None,
            back_to: None,
            created: false,
            bridge: Bridge::off(),
        };
        l.screen = if l.home.is_set_up() {
            Screen::Unlock(l.unlock_dialog())
        } else {
            match l.group_offer_before_setup() {
                Some(o) => Screen::Offer(o),
                None => Screen::Wizard(l.wizard(true)),
            }
        };
        l
    }

    /// Back from the vault view: show the vault picker.
    pub fn with_app(mut self, app: Installation, back_to: Option<String>) -> Self {
        self.app = Some(app);
        self.back_to = back_to;
        self.vault_hint = None;
        self.status.clear();
        self.screen = Screen::Vaults(0);
        self
    }

    pub fn set_bridge(&mut self, bridge: Bridge) {
        self.bridge = bridge;
    }

    /// Hand the browser extension's socket to the vault view.
    pub fn take_bridge(&mut self) -> Bridge {
        std::mem::replace(&mut self.bridge, Bridge::off())
    }

    /// Whether the vault of the last [`Step::Open`] was just created.
    pub fn take_created(&mut self) -> bool {
        std::mem::take(&mut self.created)
    }

    pub fn home(&self) -> &Home {
        &self.home
    }

    fn tpm_access(&self) -> Access {
        if self.use_tpm { tpm::probe() } else { Access::Absent }
    }

    fn group_offer_before_setup(&self) -> Option<TpmOffer> {
        if !self.use_tpm {
            return None;
        }
        self.home.tpm_offer(None).ok().flatten()
    }

    // ---- dialogs

    fn unlock_dialog(&self) -> Dialog {
        let master = self.home.settings().map(|s| s.unlock_is_master).unwrap_or(false);
        let bound = FileKeystore::open(&self.home.keystore_path()).map(|k| k.is_tpm_bound()).unwrap_or(false);
        let label = match (master, bound) {
            (true, _) => "Master password",
            (false, true) => "TPM PIN",
            (false, false) => "Unlock secret",
        };
        let mut intro = vec![Line::from("Unlock Rootvault on this device.")];
        if bound {
            intro.push(Line::from("The keystore is bound to this device's TPM.".green()));
        }
        let mut d = Dialog::new("Rootvault", vec![Row::secret("secret", label)]).intro(intro).width(60);
        d.footer = "Enter unlock · Ctrl+R show · Esc quit".into();
        d
    }

    fn wizard(&self, setup: bool) -> Wizard {
        let link_pending = self.app.as_ref().and_then(|a| a.unlock_link().ok()) == Some(UnlockLink::Pending);
        let mut rows = vec![
            Row::choice("action", "Action", if setup { &ACTIONS[..RETURN] } else { ACTIONS }, 0),
            Row::text("store", "New vault folder (empty)", "~/Sync/rootvault"),
            Row::text("store_user", "User name", ""),
            Row::secret("store_secret", "Password"),
            Row::text("request", "Write the request file to", "~/rootvault-new-device.txt"),
            Row::text("name", "Vault name", "Personal"),
            Row::text("device", "This device's name", &hostname()),
            Row::secret("master", "Master password"),
            Row::secret("master2", "Repeat master password"),
        ];
        let access = if setup { self.tpm_access() } else { Access::Absent };
        if setup {
            rows.push(Row::choice("unlock", "Unlock this device with", &["the master password", "a separate passphrase"], 0));
            rows.push(Row::secret("secret", "Unlock passphrase"));
            rows.push(Row::secret("secret2", "Repeat passphrase"));
            if access == Access::Ready {
                rows.push(Row::check("tpm", "Bind the keystore to the TPM", true));
            }
        }
        let mut intro = vec![if setup {
            Line::from("Welcome to Rootvault. Create a vault, join one you already use on another device, or restore one from a paper backup.".bold())
        } else {
            Line::from("Create another vault or join one on this device.".bold())
        }];
        intro.push(Line::from(
            "The vault can live in a folder, on WebDAV (https://…, e.g. Nextcloud with an app password), S3 (s3://bucket/…) or SFTP (sftp://host/path).".dim(),
        ));
        if setup {
            intro.push(Line::from(match &access {
                Access::Ready => "This device has a TPM: bound to it, the keystore file is useless elsewhere and wrong guesses are throttled.".to_string(),
                Access::NoPermission { group, listed: true, .. } => format!("This device has a TPM. You are in the group {group:?}; log out and in again to use it."),
                Access::NoPermission { .. } => "This device has a TPM, but this user may not use it yet.".to_string(),
                Access::NotBuilt => "This device has a TPM, but this build has no TPM support.".to_string(),
                _ => "No TPM found: the keystore is protected by Argon2id over the unlock secret.".to_string(),
            }));
        }
        let mut d = Dialog::new(if setup { "Set up Rootvault" } else { "Add a vault" }, rows).intro(intro).width(80);
        d.footer = "Tab/↑↓ move · ←→ change · Enter next · Ctrl+S start · Ctrl+R show · Esc back".into();
        let mut w = Wizard { d, setup };
        w.update(link_pending);
        w
    }

    // ---- loop

    pub fn run(&mut self, terminal: &mut DefaultTerminal) -> anyhow::Result<Step> {
        loop {
            if let Some(step) = self.step.take() {
                return Ok(step);
            }
            self.bridge.set_state(self.app.is_some().then_some(None));
            terminal.draw(|f| {
                self.draw(f);
                self.bridge.draw(f);
            })?;
            if self.pending {
                self.run_pending();
                continue;
            }
            if self.bridge.wait(Duration::from_millis(300))?
                && let Event::Key(k) = event::read()?
                && k.kind == KeyEventKind::Press
            {
                match crate::ui::small_terminal_key(terminal, &k) {
                    None if self.bridge.key(&k) => {}
                    None => self.key(k),
                    Some(true) => self.step = Some(Step::Quit),
                    Some(false) => {}
                }
            }
            self.browser_messages();
            self.poll();
        }
    }

    /// Answer what browsers asked: no vault is open here.
    fn browser_messages(&mut self) {
        for m in self.bridge.drain() {
            match m {
                Msg::Job(job) => job.run(None, self.app.is_some()),
                Msg::ShowUnlock => {
                    self.bridge.bell();
                    self.status = if self.app.is_some() { "A browser asks for a vault: open one here." } else { "A browser asks to unlock Rootvault: unlock it here." }.into();
                }
                // Nothing is copied or changed without an open vault.
                Msg::Copy(..) | Msg::Changed | Msg::Pair { .. } => {}
            }
        }
    }

    /// Called after a `Step::Shell` command ran.
    pub fn after_shell(&mut self) {
        self.screen = if self.app.is_some() { Screen::Vaults(0) } else { Screen::Wizard(self.wizard(true)) };
        if self.app.is_some() {
            self.route();
        }
    }

    fn queue(&mut self, note: &str) {
        self.busy = Some(note.into());
        self.pending = true;
    }

    pub fn run_pending(&mut self) {
        self.pending = false;
        let screen = std::mem::replace(&mut self.screen, Screen::Vaults(0));
        self.screen = match screen {
            Screen::Wizard(w) => self.submit_wizard(w),
            Screen::Unlock(d) => self.submit_unlock(d),
            Screen::FinishFile(d, j) => self.submit_finish_file(d, j),
            Screen::ConfirmSignin(j, p) => self.confirm_signin(j, *p),
            Screen::ConfirmCopy(w, v, spec, true) => self.use_copy(*w, &v, &spec),
            Screen::Paper(mut p) => {
                let unlock = self.unlock.clone().unwrap_or_default();
                match self.app.as_mut().and_then(|app| p.submit(app, unlock.as_bytes())) {
                    Some((session, msg)) => {
                        if let Some(app) = self.app.take() {
                            self.step = Some(Step::Open(app, Box::new(session), msg));
                        }
                        Screen::Vaults(0)
                    }
                    None => Screen::Paper(p),
                }
            }
            other => other,
        };
        self.busy = None;
    }

    /// Joining: ask the store whether the request was approved (every 2 s).
    pub fn poll(&mut self) {
        let Screen::Joining(j) = &mut self.screen else { return };
        if j.request_file.is_some() || j.session.is_file_join() || j.last_poll.elapsed() < Duration::from_secs(2) {
            return;
        }
        j.last_poll = Instant::now();
        match j.session.sync() {
            Ok(r) if r.joined => {
                let Screen::Joining(j) = std::mem::replace(&mut self.screen, Screen::Vaults(0)) else { unreachable!() };
                self.finish_join(j.session);
            }
            Ok(r) if r.join_stale => j.msg = "The vault changed before approval. Press Esc, select this pending vault, and press d to remove it. Then press n to join again.".into(),
            Ok(_) => {}
            Err(e) => j.msg = format!("cannot reach the vault folder: {e}"),
        }
    }

    pub fn key(&mut self, k: KeyEvent) {
        if self.busy.is_some() {
            return;
        }
        let screen = std::mem::replace(&mut self.screen, Screen::Vaults(0));
        self.screen = match screen {
            Screen::Wizard(mut w) => match w.d.handle(k) {
                DialogEvent::Cancel if w.setup => {
                    self.step = Some(Step::Quit);
                    Screen::Wizard(w)
                }
                DialogEvent::Cancel => Screen::Vaults(0),
                DialogEvent::Submit => {
                    if w.validate() {
                        self.queue("Creating keys (this takes a few seconds)…");
                    }
                    Screen::Wizard(w)
                }
                DialogEvent::Changed => {
                    let pending = self.app.as_ref().and_then(|a| a.unlock_link().ok()) == Some(UnlockLink::Pending);
                    w.update(pending);
                    Screen::Wizard(w)
                }
                DialogEvent::None => Screen::Wizard(w),
            },
            Screen::Unlock(mut d) => match d.handle(k) {
                DialogEvent::Cancel => {
                    self.step = Some(Step::Quit);
                    Screen::Unlock(d)
                }
                DialogEvent::Submit => {
                    self.queue("Unlocking…");
                    Screen::Unlock(d)
                }
                _ => Screen::Unlock(d),
            },
            Screen::Offer(offer) => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.answer_offer(offer, true),
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => self.answer_offer(offer, false),
                _ => Screen::Offer(offer),
            },
            Screen::Vaults(i) => self.key_vaults(k, i),
            Screen::Joining(j) => match k.code {
                KeyCode::Esc | KeyCode::Char('q') => Screen::Vaults(0),
                KeyCode::Char('f') if j.session.is_file_join() => {
                    let mut d = Dialog::new(
                        "Finish with the sign-in file",
                        vec![
                            Row::text("file", "Sign-in file", "~/rootvault-signin.txt"),
                            Row::text("store", "Vault folder or address on this device", ""),
                            Row::text("store_user", "Store login (remote stores): user", ""),
                            Row::secret("store_secret", "Store login: password or secret"),
                        ],
                    )
                    .intro(vec![
                        Line::from("Leave the store empty to use the one the other device uses."),
                        Line::from("A remote store (WebDAV, S3) needs this device's own login.".dim()),
                    ])
                    .width(75);
                    d.footer = "Enter next/confirm · Esc back".into();
                    Screen::FinishFile(d, j)
                }
                _ => Screen::Joining(j),
            },
            Screen::FinishFile(mut d, j) => match d.handle(k) {
                DialogEvent::Cancel => Screen::Joining(j),
                DialogEvent::Submit => {
                    self.queue("Reading the sign-in file…");
                    Screen::FinishFile(d, j)
                }
                _ => Screen::FinishFile(d, j),
            },
            Screen::Paper(mut p) => match p.d.handle(k) {
                DialogEvent::Cancel => Screen::Wizard(self.wizard(false)),
                DialogEvent::Submit => {
                    self.queue(p.note());
                    Screen::Paper(p)
                }
                DialogEvent::Changed => {
                    p.update();
                    Screen::Paper(p)
                }
                DialogEvent::None => Screen::Paper(p),
            },
            Screen::ConfirmSignin(j, p) => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.queue("Joining…");
                    Screen::ConfirmSignin(j, p)
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.status = "codes do not match; sign-in aborted".into();
                    Screen::Joining(j)
                }
                _ => Screen::ConfirmSignin(j, p),
            },
            Screen::ConfirmCopy(w, v, spec, chosen) => match k.code {
                KeyCode::Char('u') | KeyCode::Char('U') if v.status != Status::Joining => {
                    self.queue("Switching to this folder…");
                    Screen::ConfirmCopy(w, v, spec, true)
                }
                KeyCode::Char('k') | KeyCode::Char('K') => {
                    self.status = format!("opened from {}, as before", flows::display_location(&v.store));
                    self.open(&v)
                }
                KeyCode::Esc => Screen::Wizard(*w),
                _ => Screen::ConfirmCopy(w, v, spec, chosen),
            },
            Screen::ConfirmRemove(v) => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    if let Some(app) = self.app.as_mut() {
                        self.status = match app.remove_vault(&v.local_id) {
                            Ok(()) => format!("removed {:?} from this device", v.name),
                            Err(e) => format!("error: {e}"),
                        };
                    }
                    Screen::Vaults(0)
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => Screen::Vaults(0),
                _ => Screen::ConfirmRemove(v),
            },
        };
    }

    /// The vaults on this device; an error means the list itself could not be read.
    fn vaults(&self) -> Result<Vec<VaultSummary>, String> {
        match self.app.as_ref() {
            Some(a) => a.vaults().map_err(|e| format!("cannot list the vaults on this device: {e}")),
            None => Ok(Vec::new()),
        }
    }

    fn key_vaults(&mut self, k: KeyEvent, i: usize) -> Screen {
        let vaults = self.vaults().unwrap_or_default();
        match k.code {
            KeyCode::Esc if let Some(v) = self.back_to.as_ref().and_then(|id| vaults.iter().find(|v| v.local_id == *id)) => {
                let v = v.clone();
                self.open(&v)
            }
            KeyCode::Esc | KeyCode::Char('q') => {
                self.step = Some(Step::Quit);
                Screen::Vaults(i)
            }
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                self.step = Some(Step::Quit);
                Screen::Vaults(i)
            }
            KeyCode::Up | KeyCode::Char('k') => Screen::Vaults(i.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => Screen::Vaults((i + 1).min(vaults.len().saturating_sub(1))),
            KeyCode::Char('n') | KeyCode::Char('a') => Screen::Wizard(self.wizard(false)),
            KeyCode::Char('d') | KeyCode::Delete if i < vaults.len() => Screen::ConfirmRemove(vaults[i].clone()),
            KeyCode::Enter if i < vaults.len() => self.open(&vaults[i]),
            _ => Screen::Vaults(i),
        }
    }

    // ---- actions

    fn answer_offer(&mut self, offer: TpmOffer, yes: bool) -> Screen {
        match (&offer, yes) {
            (TpmOffer::JoinGroup(cmd), true) => {
                // sudo needs the real terminal: the main loop leaves the TUI for it.
                self.step = Some(Step::Shell(cmd.clone()));
                return Screen::Offer(offer);
            }
            (TpmOffer::JoinGroup(cmd), false) => {
                self.status = self.home.answer_group_offer(cmd, false).unwrap_or_else(|e| format!("error: {e}"));
            }
            (TpmOffer::Bind, _) => {
                if yes {
                    self.busy = Some("Binding the keystore to the TPM…".into());
                }
                let unlock = self.unlock.clone().unwrap_or_default();
                if let Some(app) = self.app.as_mut() {
                    self.status = app.answer_tpm_offer(&offer, yes, unlock.as_bytes()).unwrap_or_else(|e| format!("TPM: {e}"));
                }
                self.busy = None;
            }
        }
        if self.app.is_some() {
            self.route();
            std::mem::replace(&mut self.screen, Screen::Vaults(0))
        } else {
            Screen::Wizard(self.wizard(true))
        }
    }

    fn submit_unlock(&mut self, mut d: Dialog) -> Screen {
        let secret = d.secret("secret");
        match Installation::open(&self.home, secret.as_bytes(), self.profile) {
            Ok(app) => {
                self.app = Some(app);
                self.unlock = Some(secret);
                if self.use_tpm
                    && let Some(offer) = self.app.as_ref().and_then(|a| a.tpm_offer().ok().flatten())
                {
                    return Screen::Offer(offer);
                }
                self.route();
                std::mem::replace(&mut self.screen, Screen::Vaults(0))
            }
            Err(e) => {
                d.error = Some(match e {
                    Error::WrongPassword => "Wrong unlock secret.".into(),
                    e => e.to_string(),
                });
                if let Some(r) = d.rows.first_mut() {
                    r.input = crate::ui::Input::Secret(Zeroizing::new(String::new()));
                }
                Screen::Unlock(d)
            }
        }
    }

    /// After unlocking: open the only vault, the one from `--vault`, or show the picker.
    /// The "add a vault" wizard comes only when the device holds no vault at all, never
    /// because a vault could not be read.
    fn route(&mut self) {
        let vaults = match self.vaults() {
            Ok(v) => v,
            Err(e) => {
                self.status = e;
                self.screen = Screen::Vaults(0);
                return;
            }
        };
        let pick = match &self.vault_hint {
            Some(h) => self.app.as_ref().and_then(|a| a.find_vault(Some(h)).ok()),
            None if vaults.len() == 1 && vaults[0].error.is_none() => vaults.first().cloned(),
            None => None,
        };
        self.screen = match pick {
            Some(v) => self.open(&v),
            None if vaults.is_empty() => Screen::Wizard(self.wizard(false)),
            None => Screen::Vaults(0),
        };
    }

    fn open(&mut self, v: &VaultSummary) -> Screen {
        let Some(app) = self.app.as_ref() else { return Screen::Vaults(0) };
        if let Some(e) = &v.error {
            self.status = format!("cannot open {:?}: {e}", v.name);
            return Screen::Vaults(0);
        }
        let session = match app.open_vault(&v.local_id) {
            Ok(s) => s,
            Err(e) => {
                self.status = format!("cannot open {:?}: {e}", v.name);
                return Screen::Vaults(0);
            }
        };
        if v.status == Status::Joining {
            let code = session.join_code();
            return Screen::Joining(Joining { session, code, request_file: None, last_poll: Instant::now() - Duration::from_secs(5), msg: String::new() });
        }
        let app = self.app.take().unwrap();
        self.step = Some(Step::Open(app, Box::new(session), String::new()));
        Screen::Vaults(0)
    }

    /// "Use this folder from now on" for another copy of a held vault.
    fn use_copy(&mut self, w: Wizard, v: &VaultSummary, spec: &StoreSpec) -> Screen {
        let Some(app) = self.app.as_ref() else { return Screen::Wizard(w) };
        match flows::use_copy(app, &v.local_id, spec) {
            Ok((s, msg)) => {
                let app = self.app.take().unwrap();
                self.step = Some(Step::Open(app, Box::new(s), msg));
                Screen::Vaults(0)
            }
            Err(e) => {
                self.status = format!("cannot switch: {e}; this device still uses {}", flows::display_location(&v.store));
                Screen::Wizard(w)
            }
        }
    }

    fn submit_wizard(&mut self, mut w: Wizard) -> Screen {
        let action = w.d.choice("action");
        let master = w.d.secret("master");
        if w.setup {
            let use_master = w.d.choice("unlock") == 0;
            let secret = if use_master { master.clone() } else { w.d.secret("secret") };
            match Installation::setup_with(&self.home, secret.as_bytes(), self.profile, w.d.check("tpm")) {
                Ok(mut app) => {
                    if use_master
                        && let Err(e) = app.set_unlock_pending()
                    {
                        self.status = format!("error: {e}");
                    }
                    self.app = Some(app);
                    self.unlock = Some(secret);
                    // The keystore exists now; a failure below leaves the "add a vault" step.
                    w.setup = false;
                    w.d.title = "Add a vault".into();
                    w.update(use_master);
                }
                Err(e) => {
                    w.d.error = Some(format!("cannot create the keystore: {e}"));
                    return Screen::Wizard(w);
                }
            }
        }
        let Some(app) = self.app.as_mut() else { return Screen::Wizard(w) };
        let device = w.d.text("device");
        if action == PAPER {
            return Screen::Paper(Box::new(PaperRestore::new(device, master)));
        }
        let joining = |session: Session, code: Code, request_file: Option<PathBuf>| {
            Screen::Joining(Joining { session, code: Some(code), request_file, last_poll: Instant::now(), msg: String::new() })
        };
        let spec = if action == 2 {
            None
        } else {
            match flows::store_from_form(&w.d.text("store"), &w.d.text("store_user"), &w.d.secret("store_secret")) {
                Ok(spec) => Some(spec),
                Err(e) => {
                    w.d.error = Some(e.to_string());
                    return Screen::Wizard(w);
                }
            }
        };
        // Look at the picked store first: a vault this device holds is opened (another copy
        // of it asks which copy to use), and a folder that does not fit the action is
        // explained. Remote stores that cannot be looked at report their own errors below.
        if let (0 | 1, Some(spec)) = (action, &spec) {
            match flows::inspect_store(Some(app), spec) {
                Ok(flows::FoundStore::Held(v)) => {
                    self.status = format!("this device already uses {:?}", v.name);
                    return self.open(&v);
                }
                Ok(flows::FoundStore::Copy(v)) => return Screen::ConfirmCopy(Box::new(w), v, spec.clone(), false),
                Ok(flows::FoundStore::Joinable) if action == 0 => {
                    w.d.error = Some("This folder already holds a vault, so no new one can be created in it. To use that vault here, choose “Join through a shared folder”.".into());
                    return Screen::Wizard(w);
                }
                Ok(flows::FoundStore::Empty) if action == 1 => {
                    w.d.error = Some("There is no vault in this folder yet. Pick the folder the vault's other devices use, or choose “Create a new vault”.".into());
                    return Screen::Wizard(w);
                }
                Err(e) if spec.is_local() => {
                    w.d.error = Some(e.to_string());
                    return Screen::Wizard(w);
                }
                _ => {}
            }
        }
        let res = match (action, spec) {
            (0, Some(spec)) => app.create_vault(&spec, &w.d.text("name"), &device, master.as_bytes()).and_then(|s| {
                if app.unlock_link()? == UnlockLink::Pending {
                    app.link_unlock(&s, master.as_bytes(), false)?;
                }
                Ok(Err(Box::new(s)))
            }),
            (RETURN, Some(spec)) => match app.return_from_travel(&spec, master.as_bytes()) {
                Ok((s, _)) => {
                    let app = self.app.take().unwrap();
                    self.step = Some(Step::Open(app, Box::new(s), "Back from Travel Mode.".into()));
                    return Screen::Vaults(0);
                }
                Err(Error::Revoked) => Err(Error::invalid("this device was removed from the vault during the trip; pair it again")),
                Err(e) => Err(e),
            },
            (1, Some(spec)) => app.begin_join(&spec, &device).map(|(s, code)| Ok(joining(s, code, None))),
            _ => {
                let out = expand(&w.d.text("request"));
                app.begin_join_file(&device).and_then(|(s, bytes, code)| {
                    if let Err(e) = rootvault_core::export::write_file(&out, &bytes) {
                        let id = s.local_id().to_string();
                        drop(s);
                        let message = format!("Writing {} failed: {e}", out.display());
                        return Err(Error::invalid(match app.remove_vault(&id) {
                            Ok(()) => message,
                            Err(cleanup) => format!("{message}. Could not remove pending join {id}: {cleanup}"),
                        }));
                    }
                    Ok(Ok(joining(s, code, Some(out))))
                })
            }
        };
        match res {
            Ok(Ok(screen)) => screen,
            Ok(Err(session)) => {
                let app = self.app.take().unwrap();
                self.step = Some(Step::Open(app, session, "Vault created. Add items with n; pair more devices under D.".into()));
                self.created = true;
                Screen::Vaults(0)
            }
            Err(e) => {
                w.d.error = Some(e.to_string());
                Screen::Wizard(w)
            }
        }
    }

    fn submit_finish_file(&mut self, mut d: Dialog, j: Joining) -> Screen {
        let path = expand(&d.text("file"));
        let (store, user, secret) = (d.text("store"), d.text("store_user"), d.secret("store_secret"));
        let res = std::fs::read(&path).map_err(Error::from).and_then(|bytes| {
            let mut p = j.session.open_signin(&bytes, None)?;
            if !store.is_empty() {
                p.set_store(flows::store_from_form(&store, &user, &secret)?);
            } else if p.store().locator.is_empty() {
                return Err(Error::invalid("the sign-in file names no store; enter one"));
            } else if flows::store_login_labels(&p.store().locator).is_some() {
                let loc = p.store().locator.clone();
                p.set_store(flows::store_from_form(&loc, &user, &secret).map_err(|_| {
                    Error::invalid(format!("the vault is stored at {loc}; enter this device's login for it"))
                })?);
            }
            Ok(p)
        });
        match res {
            Ok(p) => Screen::ConfirmSignin(j, Box::new(p)),
            Err(e) => {
                d.error = Some(e.to_string());
                Screen::FinishFile(d, j)
            }
        }
    }

    fn confirm_signin(&mut self, mut j: Joining, p: PendingSignin) -> Screen {
        match j.session.confirm_signin(p) {
            Ok(_) => {
                self.finish_join(j.session);
                Screen::Vaults(0)
            }
            Err(e) => {
                j.msg = format!("sign-in failed: {e}");
                Screen::Joining(j)
            }
        }
    }

    /// The join is complete: link the unlock secret if setup chose the master password.
    fn finish_join(&mut self, session: Session) {
        let Some(mut app) = self.app.take() else { return };
        let mut msg = format!("Joined {:?}.", session.name());
        if app.unlock_link().ok() == Some(UnlockLink::Pending) {
            let unlock = self.unlock.clone().unwrap_or_default();
            match app.link_unlock(&session, unlock.as_bytes(), true) {
                Ok(()) => msg.push_str(" This device unlocks with the vault's master password."),
                Err(Error::WrongPassword) => {
                    let _ = app.set_unlock_separate();
                    msg.push_str(" The unlock secret you chose is not this vault's master password; it stays a separate secret (S: security settings).");
                }
                Err(e) => msg.push_str(&format!(" Could not link the unlock secret: {e}")),
            }
        }
        self.step = Some(Step::Open(app, Box::new(session), msg));
    }

    // ---- drawing

    pub fn draw(&self, frame: &mut Frame) {
        if crate::ui::too_small(frame) {
            return;
        }
        let title = Line::from(" Rootvault ".bold());
        let mut block = Block::bordered().title(title);
        if !self.status.is_empty() {
            block = block.title_bottom(Line::from(format!(" {} ", self.status)).yellow());
        }
        frame.render_widget(block, frame.area());
        match &self.screen {
            Screen::Wizard(w) => w.d.draw(frame),
            Screen::Unlock(d) => d.draw(frame),
            Screen::Paper(p) => p.d.draw(frame),
            Screen::Offer(o) => {
                let mut lines: Vec<Line> = o.explanation().lines().map(|l| Line::from(l.to_string())).collect();
                lines.push(Line::from(""));
                lines.push(Line::from(o.question().bold()));
                lines.push(Line::from(""));
                lines.push(Line::from("y = yes · n = no (this question is not asked again)".dim()));
                popup(frame, "TPM", Text::from(lines), 80, 50);
            }
            Screen::Vaults(i) => self.draw_vaults(frame, *i),
            Screen::Joining(j) | Screen::FinishFile(_, j) => draw_joining(frame, j),
            Screen::ConfirmSignin(_, p) => {
                let mut lines = vec![Line::from("Compare this second code with the one the approving device showed:"), Line::from("")];
                lines.extend(code_lines(&p.code));
                lines.push(Line::from(""));
                lines.push(Line::from("Do both codes match? y = yes, join · n = no, abort".bold()));
                popup(frame, "Sign in", Text::from(lines), 70, 12);
            }
            Screen::ConfirmCopy(w, v, ..) => {
                w.d.draw(frame);
                let mut lines: Vec<Line> = flows::copy_message(v).lines().map(|l| Line::from(l.to_string())).collect();
                lines.push(Line::from(""));
                lines.push(Line::from(if v.status == Status::Joining {
                    "k = show the waiting request · Esc = back".bold()
                } else {
                    "u = use this folder from now on · k = keep using the old location · Esc = back".bold()
                }));
                crate::ui::popup_fit(frame, "Another copy of this vault", Text::from(lines), 70);
            }
            Screen::ConfirmRemove(v) => popup(
                frame,
                "Remove vault",
                Text::from(vec![
                    Line::from(format!("Erase the copy of {:?} on this device?", v.name)),
                    Line::from("The vault and its other devices are not changed; to come back you pair again.".dim()),
                    Line::from(""),
                    Line::from("y = yes, n/Esc = no".dim()),
                ]),
                70,
                7,
            ),
        }
        if let Screen::FinishFile(d, _) = &self.screen {
            d.draw(frame);
        }
        if let Some(b) = &self.busy {
            popup(frame, "Working", Text::from(vec![Line::from(b.as_str()), Line::from(""), Line::from("Please wait…".dim())]), 60, 5);
        }
    }

    fn draw_vaults(&self, frame: &mut Frame, sel: usize) {
        let mut lines = vec![Line::from("Vaults on this device".bold()), Line::from("")];
        let vaults = match self.vaults() {
            Ok(v) => v,
            Err(e) => {
                lines.push(Line::from(e.red()));
                Vec::new()
            }
        };
        if vaults.is_empty() {
            lines.push(Line::from("No vault yet: press n to create, join or restore one."));
        }
        for (i, v) in vaults.iter().enumerate() {
            let mark = if i == sel { "> " } else { "  " };
            if let Some(e) = &v.error {
                let name = if i == sel { Span::raw(v.name.clone()).bold() } else { Span::raw(v.name.clone()) };
                lines.push(Line::from(vec![Span::raw(mark), name, Span::raw(format!("  cannot be read: {e}")).red()]));
                continue;
            }
            let (state, style) = match v.status {
                Status::Active => ("", Style::default()),
                Status::Joining => ("  waiting for approval", Style::default().fg(Color::Yellow)),
                Status::Revoked => ("  revoked", Style::default().fg(Color::Red)),
            };
            let name = if i == sel { Span::raw(v.name.clone()).bold() } else { Span::raw(v.name.clone()) };
            let name = if v.name.is_empty() { Span::raw("(joining)") } else { name };
            lines.push(Line::from(vec![Span::raw(mark), name, Span::styled(state, style), Span::raw(format!("  {}", v.store)).dim()]));
        }
        lines.push(Line::from(""));
        let back = if self.back_to.is_some() { " · Esc back" } else { "" };
        lines.push(Line::from(format!("↑/↓ select · Enter open · n create, join or restore a vault · d remove from this device{back} · q quit").dim()));
        popup(frame, "Vaults", Text::from(lines), 80, 60);
    }
}


fn draw_joining(frame: &mut Frame, j: &Joining) {
    let mut lines = Vec::new();
    if j.session.is_file_join() {
        let file = j.request_file.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "the request file".into());
        lines.push(Line::from(format!("Transfer {file} to a device that is already a member.")));
        lines.push(Line::from("There: open Devices (D), press f and choose the file. It writes rootvault-signin.txt."));
        lines.push(Line::from("Bring that file back to this device and press f here."));
    } else {
        lines.push(Line::from("Waiting for approval…".bold()));
        lines.push(Line::from("On a device that is already a member: open Devices (D) and approve this request"));
        lines.push(Line::from("after checking that it shows exactly this code."));
    }
    lines.push(Line::from(""));
    match &j.code {
        Some(c) => {
            lines.push(Line::from("This device's code:"));
            lines.extend(code_lines(c));
        }
        None => lines.push(Line::from("(code unavailable)")),
    }
    if !j.msg.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(j.msg.clone().yellow()));
    }
    lines.push(Line::from(""));
    let keys = if j.session.is_file_join() { "f finish with the sign-in file · Esc back" } else { "Esc back (the request stays; open the vault again to keep waiting)" };
    lines.push(Line::from(keys.dim()));
    popup(frame, "Join a vault", Text::from(lines), 85, 60);
}

impl Wizard {
    /// Show the rows that apply to the chosen action and unlock choice.
    fn update(&mut self, link_pending: bool) {
        let d = &mut self.d;
        let action = d.choice("action");
        let use_master = self.setup && d.choice("unlock") == 0;
        let tpm = d.check("tpm");
        d.set_label("store", if action == 0 { "New vault folder or address (empty)" } else { "Vault folder or address" });
        d.set_hidden("store", action == 2 || action == PAPER);
        let login = if action == 2 || action == PAPER { None } else { flows::store_login_labels(&d.text("store")) };
        d.set_hidden("store_user", login.is_none());
        d.set_hidden("store_secret", login.is_none());
        if let Some((user, secret)) = login {
            d.set_label("store_user", user);
            d.set_label("store_secret", secret);
        }
        d.set_hidden("request", action != 2);
        d.set_hidden("name", action != 0);
        d.set_hidden("device", action == RETURN);
        let join_needs_master = use_master || link_pending || action == RETURN;
        d.set_hidden("master", action != 0 && !join_needs_master);
        d.set_label("master", if action == 0 { "Master password (new)" } else { "Current master password of the vault" });
        d.set_hidden("master2", action != 0);
        for id in ["unlock", "tpm"] {
            d.set_hidden(id, !self.setup);
        }
        for id in ["secret", "secret2"] {
            d.set_hidden(id, !self.setup || use_master);
        }
        d.set_label("secret", if tpm { "TPM PIN" } else { "Unlock passphrase" });
        d.set_label("secret2", if tpm { "Repeat PIN" } else { "Repeat passphrase" });
    }

    fn validate(&mut self) -> bool {
        let d = &self.d;
        let action = d.choice("action");
        let err = if action != RETURN && d.text("device").is_empty() {
            Some("Enter a name for this device.")
        } else if action != 2 && action != PAPER && d.text("store").is_empty() {
            Some("Enter the vault folder or address.")
        } else if action == 0 && d.text("name").is_empty() {
            Some("Enter a vault name.")
        } else if !d.rows.iter().any(|r| r.id == "master" && r.hidden) && d.secret("master").is_empty() {
            Some("Enter the master password.")
        } else if action == 0 && d.secret("master") != d.secret("master2") {
            Some("The master passwords differ.")
        } else if self.setup && d.choice("unlock") == 1 && d.secret("secret").is_empty() {
            Some("Enter the unlock passphrase.")
        } else if self.setup && d.choice("unlock") == 1 && d.secret("secret") != d.secret("secret2") {
            Some("The unlock passphrases differ.")
        } else {
            None
        };
        self.d.error = err.map(str::to_string);
        err.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::Input;

    const P: KdfProfile = KdfProfile::insecure_test();

    fn press(l: &mut Launcher, code: KeyCode) {
        l.key(KeyEvent::new(code, KeyModifiers::NONE));
        if l.pending {
            l.run_pending();
        }
    }

    fn ctrl(l: &mut Launcher, c: char) {
        l.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
        if l.pending {
            l.run_pending();
        }
    }

    fn typ(l: &mut Launcher, s: &str) {
        for c in s.chars() {
            press(l, KeyCode::Char(c));
        }
    }

    /// Set a row of the current dialog directly (rows with defaults).
    fn set(l: &mut Launcher, id: &str, v: &str) {
        let d = match &mut l.screen {
            Screen::Wizard(w) => &mut w.d,
            Screen::Unlock(d) | Screen::FinishFile(d, _) => d,
            Screen::Paper(p) => &mut p.d,
            _ => panic!("no dialog"),
        };
        let row = d.rows.iter_mut().find(|r| r.id == id).unwrap();
        match &mut row.input {
            Input::Text(s) => *s = v.into(),
            Input::Secret(s) => *s = Zeroizing::new(v.into()),
            Input::Choice { opts, sel } => *sel = opts.iter().position(|o| o == v).unwrap(),
            _ => panic!("unsupported"),
        }
        let pending = l.app.as_ref().and_then(|a| a.unlock_link().ok()) == Some(UnlockLink::Pending);
        match &mut l.screen {
            Screen::Wizard(w) => w.update(pending),
            Screen::Paper(p) => p.update(),
            _ => {}
        }
    }

    fn opened(l: &mut Launcher) -> (Installation, Session, String) {
        match l.step.take() {
            Some(Step::Open(a, s, m)) => (a, *s, m),
            _ => panic!("expected an open vault; status {:?}", l.status),
        }
    }

    #[test]
    fn setup_creates_vault_with_master_password_as_unlock_secret() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let mut l = Launcher::new(home.clone(), P, None, false);
        assert!(matches!(l.screen, Screen::Wizard(Wizard { setup: true, .. })));
        set(&mut l, "store", dir.path().join("store").to_str().unwrap());
        set(&mut l, "master", "pw");
        set(&mut l, "master2", "other");
        ctrl(&mut l, 's');
        let Screen::Wizard(w) = &l.screen else { panic!() };
        assert_eq!(w.d.error.as_deref(), Some("The master passwords differ."));
        set(&mut l, "master2", "pw");
        ctrl(&mut l, 's');
        let (app, s, _) = opened(&mut l);
        assert_eq!(s.name(), "Personal");
        assert!(matches!(app.unlock_link().unwrap(), UnlockLink::Vault { .. }));
        drop(app);
        assert!(home.settings().unwrap().unlock_is_master);

        // Next start: unlock screen, labelled for the master password.
        let mut l = Launcher::new(home.clone(), P, None, false);
        let Screen::Unlock(d) = &l.screen else { panic!("unlock screen") };
        assert_eq!(d.rows[0].label, "Master password");
        typ(&mut l, "nope");
        press(&mut l, KeyCode::Enter);
        let Screen::Unlock(d) = &l.screen else { panic!() };
        assert_eq!(d.error.as_deref(), Some("Wrong unlock secret."));
        typ(&mut l, "pw");
        press(&mut l, KeyCode::Enter);
        let (app, _, _) = opened(&mut l);

        // Two vaults: back from the vault view, the picker lists both.
        let mut l = l.with_app(app, None);
        press(&mut l, KeyCode::Char('n'));
        set(&mut l, "store", dir.path().join("work").to_str().unwrap());
        set(&mut l, "name", "Work");
        set(&mut l, "master", "w");
        set(&mut l, "master2", "w");
        ctrl(&mut l, 's');
        let (app, s, _) = opened(&mut l);
        assert_eq!(s.name(), "Work");
        let mut l = l.with_app(app, None);
        assert_eq!(l.vaults().unwrap().len(), 2);
        press(&mut l, KeyCode::Down);
        press(&mut l, KeyCode::Enter);
        let (app, work, _) = opened(&mut l);
        assert_eq!(work.name(), "Work");

        // Esc in the picker returns to the vault that was open; q still quits.
        let mut l = l.with_app(app, Some(work.local_id().to_string()));
        press(&mut l, KeyCode::Esc);
        let (app, back, _) = opened(&mut l);
        assert_eq!(back.name(), "Work");
        drop(back);

        // Joining a folder whose vault this device holds opens that vault.
        let mut l = l.with_app(app, None);
        press(&mut l, KeyCode::Char('n'));
        set(&mut l, "action", ACTIONS[1]);
        set(&mut l, "store", dir.path().join("store").to_str().unwrap());
        ctrl(&mut l, 's');
        let (app, s, _) = opened(&mut l);
        assert_eq!(s.name(), "Personal");
        assert_eq!(app.vaults().unwrap().len(), 2, "no second entry");
        drop((app, s));

        // A copy of that folder (a USB stick): asked which copy to use; Esc goes back to
        // the form, k keeps the old location, u switches.
        let usb = dir.path().join("usb");
        for sub in ["chain", "keys", "snapshots", "pending"] {
            std::fs::create_dir_all(usb.join(sub)).unwrap();
            for e in std::fs::read_dir(dir.path().join("store").join(sub)).unwrap() {
                let e = e.unwrap();
                std::fs::copy(e.path(), usb.join(sub).join(e.file_name())).unwrap();
            }
        }
        let mut l = Launcher::new(home.clone(), P, None, false);
        typ(&mut l, "pw");
        press(&mut l, KeyCode::Enter);
        press(&mut l, KeyCode::Char('n'));
        set(&mut l, "action", ACTIONS[1]);
        set(&mut l, "store", usb.to_str().unwrap());
        ctrl(&mut l, 's');
        assert!(matches!(l.screen, Screen::ConfirmCopy(..)), "status {:?}", l.status);
        let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
        term.draw(|f| l.draw(f)).unwrap();
        let shown: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        assert!(shown.contains("another copy") && shown.contains("u = use this folder"), "{shown}");
        press(&mut l, KeyCode::Esc);
        assert!(matches!(l.screen, Screen::Wizard(_)));
        ctrl(&mut l, 's');
        press(&mut l, KeyCode::Char('k'));
        let (app, s, _) = opened(&mut l);
        assert_eq!(s.store_path(), dir.path().join("store").to_str().unwrap(), "kept the old location");
        drop(s);
        let mut l = l.with_app(app, None);
        press(&mut l, KeyCode::Char('n'));
        set(&mut l, "action", ACTIONS[1]);
        set(&mut l, "store", usb.to_str().unwrap());
        ctrl(&mut l, 's');
        press(&mut l, KeyCode::Char('u'));
        let (app, s, msg) = opened(&mut l);
        assert_eq!(s.store_path(), usb.to_str().unwrap());
        assert!(msg.contains("other devices"), "{msg}");
        assert_eq!(app.vaults().unwrap().len(), 2, "no second entry");
        drop((app, s));

        // An unreadable vault is listed with its error; it neither hides the other
        // vault nor sends the user to the "create or join" wizard.
        std::fs::write(dir.path().join("home").join("vaults").join(format!("{}.box", work.local_id())), b"garbage").unwrap();
        let mut l = Launcher::new(home.clone(), P, None, false);
        typ(&mut l, "pw");
        press(&mut l, KeyCode::Enter);
        assert!(matches!(l.screen, Screen::Vaults(_)), "picker, not the wizard");
        let vaults = l.vaults().unwrap();
        assert_eq!(vaults.iter().filter(|v| v.error.is_some()).count(), 1);
        use ratatui::{Terminal, backend::TestBackend};
        let mut term = Terminal::new(TestBackend::new(120, 30)).unwrap();
        term.draw(|f| l.draw(f)).unwrap();
        let shown: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        assert!(shown.contains("cannot be read") && shown.contains("Personal"), "{shown}");
        let personal = vaults.iter().position(|v| v.name == "Personal").unwrap();
        for _ in 0..personal {
            press(&mut l, KeyCode::Down);
        }
        press(&mut l, KeyCode::Enter);
        assert_eq!(opened(&mut l).1.name(), "Personal");
    }

    #[test]
    fn return_from_travel_mode() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let store = dir.path().join("main");
        let mut app = Installation::setup(&home, b"u", P).unwrap();
        let mut m = app.create_vault(&store, "Main", "Laptop", b"pw").unwrap();
        m.edit(|st, c| st.add_item(c, "note", "Hidden").map(|_| ())).unwrap();
        app.create_vault(&dir.path().join("trip"), "Trip", "Laptop", b"t").unwrap();
        let id = m.local_id().to_string();
        drop(m);
        app.enter_travel(&id, b"pw", b"trip secret").unwrap();
        drop(app);

        let mut l = Launcher::new(home.clone(), P, None, false);
        typ(&mut l, "trip secret");
        press(&mut l, KeyCode::Enter);
        let (app, _, _) = opened(&mut l);
        let mut l = l.with_app(app, None);
        press(&mut l, KeyCode::Char('n'));
        set(&mut l, "action", ACTIONS[RETURN]);
        let Screen::Wizard(w) = &l.screen else { panic!() };
        assert!(w.d.rows.iter().any(|r| r.id == "device" && r.hidden), "no device name needed");
        set(&mut l, "store", store.to_str().unwrap());
        set(&mut l, "master", "wrong");
        ctrl(&mut l, 's');
        let Screen::Wizard(w) = &l.screen else { panic!() };
        assert!(w.d.error.as_deref().is_some_and(|e| e.contains("no Travel Mode sign-in")), "{:?}", w.d.error);
        set(&mut l, "master", "pw");
        ctrl(&mut l, 's');
        let (_, s, msg) = opened(&mut l);
        assert_eq!(s.name(), "Main");
        assert!(msg.contains("Back from Travel Mode"));
        assert_eq!(s.state().unwrap().search("", false).len(), 1);
    }

    #[test]
    fn join_via_folder_and_via_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let mut inst_a = Installation::setup(&Home::new(dir.path().join("a")), b"u", P).unwrap();
        let mut a = inst_a.create_vault(&store, "Personal", "Laptop", b"pw").unwrap();

        // B joins through the shared folder; setup chose the master password.
        let mut l = Launcher::new(Home::new(dir.path().join("b")), P, None, false);
        set(&mut l, "action", "Join via folder");
        set(&mut l, "store", store.to_str().unwrap());
        set(&mut l, "device", "Phone");
        set(&mut l, "master", "pw");
        ctrl(&mut l, 's');
        let Screen::Joining(j) = &mut l.screen else { panic!("joining screen, status {:?}", l.status) };
        let code = j.code.clone().unwrap();
        let req = a.pending_requests().unwrap().remove(0);
        assert_eq!(req.code, code);
        a.approve_request(&req.id, b"pw").unwrap();
        j.last_poll = Instant::now() - Duration::from_secs(5);
        l.poll();
        let (app, s, msg) = opened(&mut l);
        assert_eq!(s.status(), Status::Active);
        assert!(msg.contains("unlocks with the vault's master password"), "{msg}");
        assert!(matches!(app.unlock_link().unwrap(), UnlockLink::Vault { .. }));

        // C joins with files and a separate passphrase.
        let mut l = Launcher::new(Home::new(dir.path().join("c")), P, None, false);
        let request = dir.path().join("request.txt");
        set(&mut l, "action", "Join via file");
        set(&mut l, "request", request.to_str().unwrap());
        set(&mut l, "device", "Tablet");
        set(&mut l, "unlock", "a separate passphrase");
        set(&mut l, "secret", "c");
        set(&mut l, "secret2", "c");
        std::fs::write(&request, b"existing file").unwrap();
        ctrl(&mut l, 's');
        let Screen::Wizard(w) = &l.screen else { panic!("failed output should return to setup") };
        assert!(w.d.error.as_deref().is_some_and(|e| e.contains("Writing")));
        assert!(l.vaults().unwrap().is_empty());
        assert_eq!(std::fs::read(&request).unwrap(), b"existing file");
        std::fs::remove_file(&request).unwrap();
        ctrl(&mut l, 's');
        assert!(matches!(l.screen, Screen::Joining(_)), "status {:?}", l.status);
        let (signin, _) = a.approve_request_file(&std::fs::read(&request).unwrap(), b"pw").unwrap();
        let signin_path = dir.path().join("signin.txt");
        std::fs::write(&signin_path, signin).unwrap();
        press(&mut l, KeyCode::Char('f'));
        set(&mut l, "file", signin_path.to_str().unwrap());
        ctrl(&mut l, 's');
        assert!(matches!(l.screen, Screen::ConfirmSignin(..)), "status {:?}", l.status);
        press(&mut l, KeyCode::Char('y'));
        let (app, s, _) = opened(&mut l);
        assert_eq!(s.device_name(), "Tablet");
        assert_eq!(app.unlock_link().unwrap(), UnlockLink::Separate);
    }

    #[test]
    fn restore_from_paper() {
        use rootvault_core::paper::{KeyPlace, PageSize, PaperOptions, Split};
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let mut a = Installation::setup(&Home::new(dir.path().join("a")), b"u", P).unwrap().create_vault(&store, "Main", "Laptop", b"pw").unwrap();
        a.edit(|st, c| st.add_item(c, "note", "Saved").map(|_| ())).unwrap();
        let sheet = a.create_paper(&PaperOptions::default(), b"pw").unwrap();
        let options = PaperOptions { name: "Split".into(), key: KeyPlace::None, protect: false, split: Some(Split { need: 2, of: 2 }) };
        let split = a.create_paper(&options, b"pw").unwrap();
        a.change_master_password(b"pw", b"new").unwrap();
        let pdf = dir.path().join("sheet.pdf");
        std::fs::write(&pdf, sheet.pdf(PageSize::A4).unwrap()).unwrap();
        let error = |l: &Launcher| match &l.screen {
            Screen::Paper(p) => p.d.error.clone(),
            _ => panic!("paper screen, status {:?}", l.status),
        };

        // First start on a new device, with the PDF.
        let mut l = Launcher::new(Home::new(dir.path().join("b")), P, None, false);
        set(&mut l, "action", ACTIONS[PAPER]);
        set(&mut l, "device", "Phone");
        set(&mut l, "master", "pw");
        ctrl(&mut l, 's');
        ctrl(&mut l, 's');
        assert!(error(&l).unwrap().contains("type the code"));
        set(&mut l, "file", pdf.to_str().unwrap());
        ctrl(&mut l, 's');
        set(&mut l, "key", "nonsense");
        ctrl(&mut l, 's');
        assert!(error(&l).unwrap().contains("20 characters"));
        set(&mut l, "key", sheet.key().unwrap());
        ctrl(&mut l, 's');
        assert!(error(&l).is_none());
        // The vault is a local folder, so the sheet cannot say where it is here.
        set(&mut l, "store", store.to_str().unwrap());
        ctrl(&mut l, 's');
        use ratatui::{Terminal, backend::TestBackend};
        let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
        term.draw(|f| l.draw(f)).unwrap();
        let shown: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        assert!(shown.contains("with 1 entry") && shown.contains("Last change"), "{shown}");
        // The old password was filled in; the vault has a new one.
        ctrl(&mut l, 's');
        assert!(error(&l).unwrap().contains("current master password"));
        set(&mut l, "current", "new");
        ctrl(&mut l, 's');
        let (_, s, msg) = opened(&mut l);
        assert_eq!((s.name(), s.device_name().as_str()), ("Main", "Phone"));
        assert!(msg.contains("Joined"), "{msg}");

        // Two typed sheets, then a copy into a new vault.
        let mut l = Launcher::new(Home::new(dir.path().join("c")), P, None, false);
        set(&mut l, "action", ACTIONS[PAPER]);
        set(&mut l, "master", "third");
        ctrl(&mut l, 's');
        let codes = split.typed_codes();
        for (i, line) in codes[0].lines().chain(codes[1].lines().skip(6)).enumerate() {
            if i == 1 {
                set(&mut l, "line", &line.replacen(&line[..1], if line.starts_with('A') { "B" } else { "A" }, 1));
                ctrl(&mut l, 's');
                assert!(error(&l).unwrap().contains("line 2"), "{:?}", error(&l));
            }
            set(&mut l, "line", line);
            ctrl(&mut l, 's');
            assert_eq!(error(&l), None);
        }
        set(&mut l, "store", store.to_str().unwrap());
        ctrl(&mut l, 's');
        set(&mut l, "what", "copy into a new vault");
        set(&mut l, "store", dir.path().join("copy").to_str().unwrap());
        set(&mut l, "master", "third");
        set(&mut l, "master2", "third");
        ctrl(&mut l, 's');
        let (app, s, msg) = opened(&mut l);
        assert!(msg.contains("Copied 1 entry") && msg.contains("unlocks with"), "{msg}");
        assert_eq!(s.members().unwrap().len(), 1);
        assert!(matches!(app.unlock_link().unwrap(), UnlockLink::Vault { .. }));
    }

    #[test]
    fn screens_render() {
        use ratatui::{Terminal, backend::TestBackend};
        let dir = tempfile::tempdir().unwrap();
        let mut l = Launcher::new(Home::new(dir.path().join("home")), P, None, false);
        let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
        term.draw(|f| l.draw(f)).unwrap();
        let text: String = term.backend().buffer().content().iter().map(|c| c.symbol()).collect();
        assert!(text.contains("Set up Rootvault") && text.contains("Unlock this device with"), "{text}");
        set(&mut l, "unlock", "a separate passphrase");
        press(&mut l, KeyCode::Esc);
        assert!(matches!(l.step, Some(Step::Quit)));
    }
}
