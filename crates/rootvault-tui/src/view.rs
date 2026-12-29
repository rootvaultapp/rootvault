//! Vault view: item list, details, forms and the vault-level dialogs.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::{
    DefaultTerminal, Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span, Text},
    widgets::{Block, Clear, List, ListItem, ListState, Paragraph, Wrap},
};
use rootvault_core::crypto::Hash;
use rootvault_core::flows;
use rootvault_core::model::{FieldKind, VaultState};
use rootvault_core::pairing::Code;
use rootvault_core::vault::{AlertKind, ForkBranch, ForkChoice, PendingRequest, Status};
use rootvault_core::{App as Installation, Error, Session, totp::Totp};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
use arboard::SetExtLinux;
#[cfg(windows)]
use arboard::SetExtWindows;

mod autofill;
mod browser;
mod form;
mod generate;
mod audit;
mod links;
mod paper;
mod security;
mod tags;
mod transfer;
mod types;

use crate::browser::Bridge;
use crate::edit::{self, Cursor, Edit};
use crate::ui::{Dialog, DialogEvent, Row, code_lines, expand, fmt_time, popup, popup_fit, short, tag_span};

#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    Items,
    Archived,
    Trash,
}

enum Mode {
    Normal,
    Search,
    Form(Box<form::Form>),
    /// Security popup (`S`): TPM, unlock secret, master password; the selected row.
    Security(usize),
    /// Tag manager (`T`).
    Tags(tags::TagManager),
    /// Detail view `f`: pick a field of the item to copy.
    CopyField(String, usize),
    Prompt(Prompt),
    Confirm(String, Action),
    /// `n`: choose an item type (and create or edit custom types).
    Types(types::TypePicker),
    Devices(usize),
    /// Sub-vault links (`K`); the selected row.
    Links(usize),
    /// Browser extension (`B`): the selected row (0 = the switch, then the browsers, then
    /// the user's folders for Chromium-based browsers).
    Browser(usize),
    /// Watchtower `W`: the selected finding.
    Audit(usize),
    Alerts(usize),
    Fork(ForkView),
    /// Item history: item id and scroll offset in rows.
    History(String, u16),
    Generator(Box<generate::GenView>),
    Help,
    /// A dialog; what its submit does depends on the kind.
    Dialog(Box<Dialog>, DialogKind),
    /// A message popup; any key closes it.
    Info(String, Vec<Line<'static>>),
    /// A request file was read: compare its code before approving.
    FileCode(Box<FileRequest>),
    /// A new paper backup: print it, write down its key.
    Paper(Box<paper::Finished>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DialogKind {
    /// Devices `f`: request file path and sign-in file path.
    ApproveFile,
    /// `L`: the vault store (move it, or log in again).
    Store,
    /// Links `a`: link another vault of this device.
    AddLink,
    /// Links Enter: add this device to a linked sub-vault.
    OpenLink,
    /// Security: enter Travel Mode.
    Travel,
    /// `E`: export items to a file.
    Export,
    /// `I`: import a file.
    Import,
    /// `o`: where the selected login is offered for autofill.
    Autofill,
    /// Browser extension `a`: a NativeMessagingHosts folder for a Chromium-based browser.
    BrowserDir,
    /// Devices `p`: a new paper backup.
    Paper,
}

struct FileRequest {
    name: String,
    code: Code,
    bytes: Vec<u8>,
    out: PathBuf,
}

#[derive(Clone)]
enum Action {
    Delete(String),
    Restore(String),
    Approve(Hash),
    Revoke(Hash),
    DismissAlert(u64),
    ResolveFork(ForkChoice),
    /// Remove a pairing request from the vault store.
    RejectRequest(Hash),
    /// Approve a request file and write the sign-in file to `out`.
    ApproveFile { request: Vec<u8>, out: PathBuf, name: String },
    /// Bind the keystore to the TPM (true) or release it; input: the unlock secret.
    SetTpm(bool),
    /// Inputs: current unlock secret, new secret, repeat.
    NewUnlock,
    /// Input: the master password, which becomes the unlock secret.
    LinkMaster,
    /// Inputs: current master password, new one, repeat.
    ChangeMaster,
    /// Link the vault with this local id; inputs: its master password, the link's name.
    AddLink(String),
    /// Add this device through the link with this id; input: the device name.
    OpenLink(String),
    RemoveLink(String),
    /// Inputs: master password, new unlock secret.
    EnterTravel,
    /// Input: the passphrase (encrypted format only).
    Export { query: String, tag: Option<String>, format: rootvault_core::export::ExportFormat, path: PathBuf },
    /// Input: the passphrase (may be empty).
    Import(PathBuf),
    /// Watchtower: the online breach check.
    Breaches,
    /// Offered after a vault was created: open the paper backup dialog.
    OfferPaper,
    /// Remove a paired browser: its id and name.
    ForgetBrowser(String, String),
}

/// Masked input dialog: one title per input of the same action. In a security prompt
/// with more than one input, the first one is the current secret; it is checked before
/// the next input is asked for (see [`Tui::check_current`]).
struct Prompt {
    titles: Vec<String>,
    input: Zeroizing<String>,
    cur: Cursor,
    action: Action,
    got: Vec<Zeroizing<String>>,
    /// The last two inputs are a new secret and its repetition.
    repeat: bool,
    /// Why the last entry was refused; shown in the prompt, which asks again.
    error: Option<String>,
}

impl Prompt {
    fn new(title: String, action: Action) -> Self {
        Prompt { titles: vec![title], input: Zeroizing::new(String::new()), cur: Cursor::default(), action, got: Vec::new(), repeat: false, error: None }
    }
    /// Ask for a new secret twice after the current one.
    fn new_secret(mut self, choose: &str, repeat: &str) -> Self {
        self.titles.extend([choose.to_string(), repeat.to_string()]);
        self.repeat = true;
        self
    }
    fn title(&self) -> &str {
        &self.titles[self.got.len().min(self.titles.len() - 1)]
    }
    /// Ask again from input `step` on, with `error` shown.
    fn retry(mut self, step: usize, error: impl Into<String>) -> Self {
        self.got.truncate(step);
        self.input = Zeroizing::new(String::new());
        self.cur = Cursor::default();
        self.error = Some(error.into());
        self
    }
}

/// Slow work to run after the next draw, so the "working" note is visible.
enum Pending {
    Run(Action, Vec<Zeroizing<String>>),
    /// Check the current secret (the first input) before asking for the new one.
    Check(Prompt),
    /// Make the paper backup this dialog describes.
    Paper(Box<Dialog>),
}

/// What the first input of a prompt for `action` is.
fn secret_name(action: &Action) -> &'static str {
    match action {
        Action::SetTpm(_) | Action::NewUnlock => "unlock secret",
        _ => "master password",
    }
}

/// An action of the security popup (`S`).
fn is_security(action: &Action) -> bool {
    matches!(action, Action::SetTpm(_) | Action::NewUnlock | Action::LinkMaster | Action::ChangeMaster)
}

/// Where Esc (or an error) leads from a prompt for `action`.
fn prompt_exit(action: &Action) -> Mode {
    match action {
        a if is_security(a) => Mode::Security(security::security_row(a)),
        Action::Approve(_) | Action::ApproveFile { .. } | Action::Revoke(_) => Mode::Devices(0),
        Action::ResolveFork(_) => Mode::Alerts(0),
        _ => Mode::Normal,
    }
}

/// Fork resolution dialog: one "keep" option per branch, then merge and compromised.
struct ForkView {
    height: u64,
    branches: Vec<ForkBranch>,
    sel: usize,
}

impl ForkView {
    fn choice(&self) -> ForkChoice {
        match self.sel.checked_sub(self.branches.len()) {
            None => ForkChoice::Keep(self.sel),
            Some(0) => ForkChoice::Merge,
            Some(_) => ForkChoice::Compromised,
        }
    }
}

struct Clip {
    value: Zeroizing<String>,
    /// `None`: never cleared on a timer (`--clear-after 0`, or a time past what `Instant`
    /// can hold), only when quitting.
    until: Option<Instant>,
}

/// Why the vault view ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Quit,
    SwitchVault,
}

pub struct Tui {
    /// Largest scroll offset of the history popup at the last draw, so Down stops there.
    history_max: std::cell::Cell<u16>,
    inst: Installation,
    s: Session,
    view: View,
    query: String,
    query_cur: Cursor,
    ids: Vec<String>,
    list: ListState,
    reveal: bool,
    mode: Mode,
    status: String,
    clipboard: Option<arboard::Clipboard>,
    clip: Option<Clip>,
    clear_after: Duration,
    last_sync: Instant,
    requests: Vec<PendingRequest>,
    /// Show only items with this tag id (tag manager, Enter).
    tag_filter: Option<String>,
    /// The last Watchtower result of this session.
    audit: Option<rootvault_core::audit::Audit>,
    breaches: Option<audit::BreachResults>,
    audit_online: bool,
    tpm: rootvault_core::tpm::Access,
    /// The unlock secret is the master password from before a change on another device.
    unlock_outdated: bool,
    exit: Option<Exit>,
    pending: Option<Pending>,
    busy: Option<String>,
    /// The browser extension's socket (lives as long as the TUI, handed over between
    /// the launcher and the vault view).
    bridge: Bridge,
}

impl Tui {
    pub fn new(inst: Installation, s: Session, clear_after: Duration) -> Self {
        let tpm = if std::env::var_os("ROOTVAULT_INSECURE_TEST").is_some() { rootvault_core::tpm::Access::Absent } else { rootvault_core::tpm::probe() };
        let unlock_outdated = inst.unlock_link_outdated(&s).unwrap_or(false);
        Tui {
            history_max: std::cell::Cell::new(u16::MAX),
            inst,
            s,
            view: View::Items,
            query: String::new(),
            query_cur: Cursor::default(),
            ids: Vec::new(),
            list: ListState::default(),
            reveal: false,
            mode: Mode::Normal,
            status: String::new(),
            clipboard: arboard::Clipboard::new().ok(),
            clip: None,
            clear_after,
            last_sync: Instant::now(),
            requests: Vec::new(),
            tag_filter: None,
            audit: None,
            breaches: None,
            audit_online: false,
            tpm,
            unlock_outdated,
            exit: None,
            pending: None,
            busy: None,
            bridge: Bridge::off(),
        }
    }

    /// Serve the browser extension from this vault view.
    pub fn with_bridge(mut self, bridge: Bridge) -> Self {
        self.bridge = bridge;
        self
    }

    pub fn set_status(&mut self, msg: String) {
        self.status = msg;
    }

    /// Hand the installation back (to switch vaults or quit).
    /// Local id of the open vault.
    pub fn vault_id(&self) -> String {
        self.s.local_id().to_string()
    }

    pub fn into_parts(self) -> (Installation, Exit, Bridge) {
        (self.inst, self.exit.unwrap_or(Exit::Quit), self.bridge)
    }

    /// Run the slow action queued by a dialog (after the "working" note was drawn).
    pub fn run_pending(&mut self) {
        match self.pending.take() {
            Some(Pending::Run(action, inputs)) => self.perform(action, inputs),
            Some(Pending::Paper(d)) => self.mode = self.make_paper(d),
            Some(Pending::Check(p)) => {
                self.mode = match self.check_current(&p.action, p.got[0].as_bytes()) {
                    Ok(()) => Mode::Prompt(p),
                    Err(Error::WrongPassword) => {
                        let msg = format!("wrong {}, try again", secret_name(&p.action));
                        Mode::Prompt(p.retry(0, msg))
                    }
                    Err(e) => {
                        self.status = format!("error: {e}");
                        prompt_exit(&p.action)
                    }
                };
            }
            None => {}
        }
        self.busy = None;
    }

    /// Check the current secret (the first input) of a security prompt on its own.
    /// Fork resolution has no such check: its password belongs to the branch it extends.
    fn check_current(&self, action: &Action, secret: &[u8]) -> rootvault_core::Result<()> {
        match action {
            Action::SetTpm(_) | Action::NewUnlock => self.inst.verify_unlock_secret(secret),
            Action::LinkMaster | Action::ChangeMaster => self.s.verify_master_password(secret),
            _ => Ok(()),
        }
    }

    fn st(&self) -> Option<&VaultState> {
        self.s.state()
    }

    fn selected(&self) -> Option<String> {
        self.list.selected().and_then(|i| self.ids.get(i).cloned())
    }

    fn refresh(&mut self) {
        let keep = self.selected();
        self.ids = match self.st() {
            None => Vec::new(),
            Some(st) => match self.view {
                View::Items => st.search(&self.query, false).iter().map(|(id, _)| id.to_string()).collect(),
                View::Trash => st.search(&self.query, true).iter().map(|(id, _)| id.to_string()).collect(),
                View::Archived => st.archived_items().iter().map(|(id, _)| id.to_string()).collect(),
            },
        };
        if let (Some(t), Some(st)) = (&self.tag_filter, self.s.state()) {
            self.ids.retain(|id| st.items.get(id).is_some_and(|i| i.tags.val.contains(t)));
        }
        let idx = keep.and_then(|k| self.ids.iter().position(|i| *i == k)).or(if self.ids.is_empty() { None } else { Some(0) });
        self.list.select(idx.map(|i| i.min(self.ids.len().saturating_sub(1))));
    }

    pub fn sync(&mut self) {
        self.last_sync = Instant::now();
        match self.s.sync() {
            Ok(r) => {
                let mut msgs: Vec<String> = Vec::new();
                if let Ok(notices) = self.s.take_notices() {
                    msgs.extend(notices.into_iter().map(|n| n.message));
                }
                if r.uploaded_local {
                    msgs.push("uploaded the pending local changes".into());
                }
                msgs.extend(r.new_alerts.iter().map(|a| format!("ALERT: {}", a.message)));
                if let Some(message) = self.s.pending_upload_message() {
                    msgs.push(message);
                }
                if !msgs.is_empty() {
                    self.status = msgs.join(" | ");
                }
            }
            Err(_) if self.s.is_unsynced() => {
                self.status = self.s.pending_upload_message().unwrap_or_default();
            }
            Err(e @ rootvault_core::Error::Auth(_)) => {
                self.status = format!("{e} (showing cached data; press L to log in again)")
            }
            Err(e) => self.status = format!("sync failed: {e} (showing cached data)"),
        }
        self.requests = self.s.pending_requests().unwrap_or_default();
        self.unlock_outdated = self.inst.unlock_link_outdated(&self.s).unwrap_or(false);
        self.refresh();
    }

    /// Tell the user when an edit only reached the local cache.
    fn mark_local(&mut self) {
        if let Some(message) = self.s.pending_upload_message() {
            self.status.push_str(" · ");
            self.status.push_str(&message);
        }
    }

    fn edit<R>(&mut self, f: impl FnOnce(&mut VaultState, &mut rootvault_core::hlc::Clock) -> rootvault_core::Result<R>) -> Option<R> {
        match self.s.edit(f) {
            Ok(r) => {
                self.refresh();
                Some(r)
            }
            Err(e) => {
                self.status = format!("error: {e}");
                None
            }
        }
    }

    fn copy(&mut self, value: &str, what: &str) {
        let Some(cb) = self.clipboard.as_mut() else {
            self.status = "clipboard unavailable".into();
            return;
        };
        #[cfg(target_os = "linux")]
        let set = cb.set().exclude_from_history();
        // Neither the clipboard history (Win+V) nor the cloud clipboard gets it.
        #[cfg(windows)]
        let set = cb.set().exclude_from_monitoring();
        #[cfg(not(any(target_os = "linux", windows)))]
        let set = cb.set();
        match set.text(value.to_string()) {
            Ok(()) => {
                let until = clear_at(self.clear_after);
                self.clip = Some(Clip { value: Zeroizing::new(value.to_string()), until });
                self.status = match until {
                    Some(_) => format!("{what} copied; clearing in {} s", self.clear_after.as_secs()),
                    None => format!("{what} copied; cleared when you quit"),
                };
            }
            Err(e) => self.status = format!("copy failed: {e}"),
        }
    }

    pub fn clear_clipboard(&mut self, force: bool) {
        let due = self.clip.as_ref().is_some_and(|c| force || c.until.is_some_and(|u| Instant::now() >= u));
        if !due {
            return;
        }
        if let (Some(cb), Some(c)) = (self.clipboard.as_mut(), self.clip.take())
            && cb.get_text().map(|t| t == *c.value).unwrap_or(false) {
                let _ = cb.clear();
                if !force {
                    self.status = "clipboard cleared".into();
                }
            }
    }

    pub fn run(&mut self, terminal: &mut DefaultTerminal) -> anyhow::Result<()> {
        while self.exit.is_none() {
            self.bridge.set_state(Some(Some(self.s.name().to_string())));
            terminal.draw(|f| {
                self.draw(f);
                self.bridge.draw(f);
            })?;
            if self.pending.is_some() {
                self.run_pending();
                continue;
            }
            if self.bridge.wait(Duration::from_millis(500))?
                && let Event::Key(k) = event::read()?
                    && k.kind == KeyEventKind::Press
                {
                    match crate::ui::small_terminal_key(terminal, &k) {
                        None if self.bridge.key(&k) => {}
                        None => self.key(k),
                        Some(true) => self.exit = Some(Exit::Quit),
                        Some(false) => {}
                    }
                }
            self.browser_messages();
            self.clear_clipboard(false);
            if matches!(self.mode, Mode::Normal) && self.last_sync.elapsed() > Duration::from_secs(30) {
                self.sync();
            }
        }
        Ok(())
    }

    // ---- input

    fn key(&mut self, k: KeyEvent) {
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        self.mode = match mode {
            Mode::Normal => {
                self.key_normal(k);
                return;
            }
            Mode::Search => match k.code {
                KeyCode::Esc => {
                    self.query.clear();
                    self.refresh();
                    Mode::Normal
                }
                KeyCode::Enter => Mode::Normal,
                _ => {
                    if edit::edit(&mut self.query, &mut self.query_cur, &k) == Edit::Changed {
                        self.refresh();
                    }
                    Mode::Search
                }
            },
            Mode::Help => Mode::Normal,
            Mode::History(id, top) => match k.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('h') => Mode::Normal,
                KeyCode::Up | KeyCode::Char('k') => Mode::History(id, top.saturating_sub(1)),
                KeyCode::Down | KeyCode::Char('j') => Mode::History(id, top.saturating_add(1).min(self.history_max.get())),
                KeyCode::PageUp => Mode::History(id, top.saturating_sub(10)),
                KeyCode::PageDown => Mode::History(id, top.saturating_add(10).min(self.history_max.get())),
                KeyCode::Home | KeyCode::Char('g') => Mode::History(id, 0),
                _ => Mode::History(id, top),
            },
            Mode::Confirm(text, action) => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') if matches!(action, Action::Breaches) => {
                    self.busy = Some("Checking passwords against known breaches…".into());
                    self.pending = Some(Pending::Run(action, Vec::new()));
                    Mode::Normal
                }
                KeyCode::Char('y') | KeyCode::Char('Y') if matches!(action, Action::OfferPaper) => Mode::Dialog(Box::new(self.paper_dialog()), DialogKind::Paper),
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') if matches!(action, Action::Breaches) => Mode::Audit(0),
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    let devices = matches!(action, Action::RejectRequest(_));
                    let links = matches!(action, Action::RemoveLink(_));
                    let browsers = matches!(action, Action::ForgetBrowser(..));
                    self.perform(action, Vec::new());
                    if devices {
                        Mode::Devices(0)
                    } else if links {
                        Mode::Links(0)
                    } else if browsers {
                        Mode::Browser(0)
                    } else {
                        Mode::Normal
                    }
                }
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') if matches!(action, Action::ForgetBrowser(..)) => Mode::Browser(0),
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => Mode::Normal,
                _ => Mode::Confirm(text, action),
            },
            Mode::Prompt(mut p) => match k.code {
                KeyCode::Esc => prompt_exit(&p.action),
                KeyCode::Enter => {
                    p.got.push(std::mem::take(&mut p.input));
                    p.cur = Cursor::default();
                    p.error = None;
                    let n = p.got.len();
                    if n == 1 && p.titles.len() > 1 && is_security(&p.action) {
                        self.busy = Some(format!("Checking the {} (this takes a few seconds)…", secret_name(&p.action)));
                        self.pending = Some(Pending::Check(p));
                        Mode::Normal
                    } else if n < p.titles.len() {
                        Mode::Prompt(p)
                    } else if p.repeat && p.got[n - 2].is_empty() {
                        Mode::Prompt(p.retry(n - 2, "the new secret must not be empty"))
                    } else if p.repeat && p.got[n - 2] != p.got[n - 1] {
                        Mode::Prompt(p.retry(n - 2, "the two entries differ, choose the new one again"))
                    } else {
                        self.busy = Some(match p.action {
                            Action::Approve(_) | Action::ApproveFile { .. } | Action::Revoke(_) | Action::ResolveFork(_) | Action::ChangeMaster => {
                                "Signing a new block (this takes a few seconds)…".into()
                            }
                            Action::SetTpm(_) | Action::NewUnlock | Action::LinkMaster => "Deriving keys (this takes a few seconds)…".into(),
                            _ => "Working…".into(),
                        });
                        self.pending = Some(Pending::Run(p.action, std::mem::take(&mut p.got)));
                        Mode::Normal
                    }
                }
                _ => {
                    edit::edit(&mut p.input, &mut p.cur, &k);
                    Mode::Prompt(p)
                }
            },
            Mode::Devices(i) => self.key_devices(k, i),
            Mode::Links(i) => self.key_links(k, i),
            Mode::Browser(i) => self.key_browser(k, i),
            Mode::Audit(i) => self.key_audit(k, i),
            Mode::Alerts(i) => match k.code {
                KeyCode::Esc | KeyCode::Char('q') => Mode::Normal,
                KeyCode::Up | KeyCode::Char('k') => Mode::Alerts(i.saturating_sub(1)),
                KeyCode::Down | KeyCode::Char('j') => Mode::Alerts((i + 1).min(self.s.alerts().len().saturating_sub(1))),
                KeyCode::Char('x') => match self.s.alerts().get(i) {
                    Some(a) if a.kind == AlertKind::Fork => match self.s.fork_branches() {
                        Ok(Some((height, branches))) => Mode::Fork(ForkView { height, branches, sel: 0 }),
                        Ok(None) => Mode::Alerts(i),
                        Err(e) => {
                            self.status = format!("cannot read the fork branches: {e}");
                            Mode::Alerts(i)
                        }
                    },
                    Some(a) => Mode::Confirm(
                        format!("Dismiss alert {}? A rollback dismissal republishes this device's data.", a.id),
                        Action::DismissAlert(a.id),
                    ),
                    None => Mode::Alerts(i),
                },
                _ => Mode::Alerts(i),
            },
            Mode::Fork(mut f) => match k.code {
                KeyCode::Esc | KeyCode::Char('q') => Mode::Alerts(0),
                KeyCode::Up | KeyCode::Char('k') => {
                    f.sel = f.sel.saturating_sub(1);
                    Mode::Fork(f)
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    f.sel = (f.sel + 1).min(f.branches.len() + 1);
                    Mode::Fork(f)
                }
                KeyCode::Enter => match f.choice() {
                    ForkChoice::Keep(i) if !f.branches[i].member => {
                        self.status = "this device is not a member of that branch and cannot sign on top of it".into();
                        Mode::Fork(f)
                    }
                    c @ ForkChoice::Keep(_) => Mode::Prompt(Prompt::new(
                        "Keep this branch: enter the master password that belongs to it".into(),
                        Action::ResolveFork(c),
                    )),
                    c @ ForkChoice::Merge => Mode::Prompt(Prompt::new(
                        "Merge the branches: enter the current master password".into(),
                        Action::ResolveFork(c),
                    )),
                    c @ ForkChoice::Compromised => Mode::Prompt(
                        Prompt::new("Compromised: enter the master password from before the fork".into(), Action::ResolveFork(c))
                            .new_secret("Choose a NEW master password", "Repeat the new master password"),
                    ),
                },
                _ => Mode::Fork(f),
            },
            Mode::Generator(mut g) => match self.key_gen(k, &mut g) {
                generate::GenResult::Open => Mode::Generator(g),
                generate::GenResult::Close => Mode::Normal,
                generate::GenResult::Use { value, kind, .. } => {
                    self.copy(&value, "generated value");
                    if let Some(kind) = kind {
                        self.remember(kind, &value);
                    }
                    Mode::Normal
                }
            },
            Mode::Form(f) => self.key_form(k, f),
            Mode::Tags(m) => self.key_tag_manager(k, m),
            Mode::Security(sel) => self.key_security(k, sel),
            Mode::Types(p) => self.key_types(k, p),
            Mode::Dialog(mut d, kind) => match d.handle(k) {
                DialogEvent::Cancel => match kind {
                    DialogKind::ApproveFile | DialogKind::Paper => Mode::Devices(0),
                    DialogKind::Store | DialogKind::Export | DialogKind::Import | DialogKind::Autofill => Mode::Normal,
                    DialogKind::AddLink | DialogKind::OpenLink => Mode::Links(0),
                    DialogKind::Travel => Mode::Security(security::TRAVEL),
                    DialogKind::BrowserDir => Mode::Browser(0),
                },
                DialogEvent::Submit if kind == DialogKind::Paper => self.submit_paper_dialog(d),
                DialogEvent::Submit => self.submit_dialog(d, kind),
                DialogEvent::Changed if kind == DialogKind::Paper => {
                    self.paper_dialog_update(&mut d);
                    Mode::Dialog(d, kind)
                }
                DialogEvent::Changed if kind == DialogKind::Store => {
                    store_dialog_update(&mut d);
                    Mode::Dialog(d, kind)
                }
                DialogEvent::Changed if kind == DialogKind::Export => {
                    Tui::export_dialog_update(&mut d);
                    Mode::Dialog(d, kind)
                }
                DialogEvent::Changed if kind == DialogKind::Autofill => {
                    self.autofill_dialog_update(&mut d);
                    Mode::Dialog(d, kind)
                }
                _ => Mode::Dialog(d, kind),
            },
            Mode::Info(..) => Mode::Normal,
            Mode::Paper(f) => self.key_paper(k, f),
            Mode::CopyField(id, sel) => {
                let fields: Vec<(String, Zeroizing<String>)> = self
                    .st()
                    .and_then(|st| st.items.get(&id))
                    .map(|i| i.live_fields().into_iter().map(|(_, f)| (f.label.clone(), Zeroizing::new(f.value.clone()))).collect())
                    .unwrap_or_default();
                match k.code {
                    KeyCode::Up | KeyCode::Char('k') => Mode::CopyField(id, sel.saturating_sub(1)),
                    KeyCode::Down | KeyCode::Char('j') => Mode::CopyField(id, (sel + 1).min(fields.len().saturating_sub(1))),
                    KeyCode::Enter | KeyCode::Char('c') => {
                        if let Some((label, v)) = fields.get(sel) {
                            self.copy(v, label);
                        }
                        Mode::Normal
                    }
                    KeyCode::Char('r') => {
                        let key = self.st().and_then(|st| st.items.get(&id)).and_then(|i| i.live_fields().get(sel).map(|(k, _)| k.to_string()));
                        match key.and_then(|k| self.st().map(|st| st.reference(&id, &k))) {
                            Some(Ok(r)) => self.copy(&r.to_string(), "secret reference"),
                            Some(Err(e)) => self.status = format!("error: {e}"),
                            None => {}
                        }
                        Mode::Normal
                    }
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('f') => Mode::Normal,
                    _ => Mode::CopyField(id, sel),
                }
            }
            Mode::FileCode(r) => match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => Mode::Prompt(Prompt::new(
                    format!("Codes match. Enter the master password to add {:?}", r.name),
                    Action::ApproveFile { request: r.bytes, out: r.out, name: r.name },
                )),
                KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => Mode::Devices(0),
                _ => Mode::FileCode(r),
            },
        };
    }

    fn submit_dialog(&mut self, mut d: Box<Dialog>, kind: DialogKind) -> Mode {
        let res: Result<Mode, String> = match kind {
            DialogKind::ApproveFile => self.read_request_file(&d),
            DialogKind::Store => self.submit_store(&d),
            DialogKind::AddLink | DialogKind::OpenLink | DialogKind::Travel => self.submit_links_dialog(&d, kind),
            DialogKind::Export | DialogKind::Import => self.submit_transfer_dialog(&mut d, kind),
            DialogKind::Autofill => self.submit_autofill(&d),
            DialogKind::BrowserDir => self.submit_browser_dir(&d),
            DialogKind::Paper => return self.submit_paper_dialog(d),
        };
        match res {
            Ok(m) => m,
            Err(e) => {
                d.error = Some(e);
                Mode::Dialog(d, kind)
            }
        }
    }

    fn store_dialog(&self) -> Dialog {
        let spec = self.s.store_spec();
        let mut d = Dialog::new(
            "Vault store",
            vec![
                Row::text("store", "Folder or address", &spec.locator),
                Row::text("store_user", "User name", &flows::store_login_user(&spec)),
                Row::secret("store_secret", "Password"),
            ],
        )
        .intro(vec![
            Line::from(format!("The vault is stored at {}.", spec.locator)),
            Line::from("Enter another folder or address to move it there: an empty one is set up, and what"),
            Line::from("the current store holds is copied. Do this on every device. Or keep the address and"),
            Line::from("enter a new password to log in again."),
            Line::from("Addresses: https://… (WebDAV, e.g. Nextcloud), s3://bucket/…, sftp://host/path".dim()),
        ])
        .width(90);
        d.footer = "Enter next/confirm · Esc back".into();
        store_dialog_update(&mut d);
        d
    }

    fn submit_store(&mut self, d: &Dialog) -> Result<Mode, String> {
        let current = self.s.store_spec();
        let (store, user, secret) = (d.text("store"), d.text("store_user"), d.secret("store_secret"));
        // Same place and no new password: nothing to do.
        let unchanged = rootvault_core::store::StoreSpec::parse(&store, None).is_ok_and(|p| p.locator == current.locator)
            && (secret.is_empty() || current.auth.is_none() && flows::store_login_labels(&store).is_none());
        if unchanged {
            return Ok(Mode::Normal);
        }
        let spec = flows::store_from_form(&store, &user, &secret).map_err(|e| e.to_string())?;
        let same = spec.locator == current.locator;
        let r = self.s.relocate(&spec).map_err(|e| e.to_string())?;
        self.status = if same {
            "Login updated.".into()
        } else if r.old_reachable {
            format!("Moved to {} ({} file(s) copied). Move the other devices too (L).", spec.locator, r.copied)
        } else {
            format!("Now using {}; the old store was not reachable, so this device's copy was written.", spec.locator)
        };
        self.requests = self.s.pending_requests().unwrap_or_default();
        self.refresh();
        Ok(Mode::Normal)
    }

    fn read_request_file(&mut self, d: &Dialog) -> Result<Mode, String> {
        let path = expand(&d.text("request"));
        let out = expand(&d.text("out"));
        let bytes = std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let (req, code) = Session::inspect_request_file(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        if out.exists() {
            return Err(format!("{} already exists; choose another name or remove it", out.display()));
        }
        Ok(Mode::FileCode(Box::new(FileRequest { name: req.name, code, bytes, out })))
    }

    fn key_normal(&mut self, k: KeyEvent) {
        let n = self.ids.len();
        let sel = self.list.selected().unwrap_or(0);
        match k.code {
            KeyCode::Char('q') => self.exit = Some(Exit::Quit),
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => self.exit = Some(Exit::Quit),
            KeyCode::Char('V') => self.exit = Some(Exit::SwitchVault),
            KeyCode::Down | KeyCode::Char('j') if n > 0 => self.list.select(Some((sel + 1).min(n - 1))),
            KeyCode::Up | KeyCode::Char('k') if n > 0 => self.list.select(Some(sel.saturating_sub(1))),
            KeyCode::Home | KeyCode::Char('g') if n > 0 => self.list.select(Some(0)),
            KeyCode::End | KeyCode::Char('G') if n > 0 => self.list.select(Some(n - 1)),
            KeyCode::Char('/') => self.mode = Mode::Search,
            KeyCode::Char('T') => self.mode = Mode::Tags(tags::TagManager::new()),
            KeyCode::Char('S') => self.mode = Mode::Security(self.security_start()),
            KeyCode::Char('L') => self.mode = Mode::Dialog(Box::new(self.store_dialog()), DialogKind::Store),
            KeyCode::Esc if self.tag_filter.is_some() || !self.query.is_empty() => {
                self.tag_filter = None;
                self.query.clear();
                self.refresh();
            }
            KeyCode::Char('?') => self.mode = Mode::Help,
            KeyCode::Char('r') => self.reveal = !self.reveal,
            KeyCode::Char('s') => {
                self.sync();
                if self.status.is_empty() {
                    self.status = "synchronized".into();
                }
            }
            KeyCode::Char('1') => self.set_view(View::Items),
            KeyCode::Char('2') => self.set_view(View::Archived),
            KeyCode::Char('3') => self.set_view(View::Trash),
            KeyCode::Char('n') => self.mode = Mode::Types(types::TypePicker::new()),
            KeyCode::Char('D') => {
                self.requests = self.s.pending_requests().unwrap_or_default();
                self.mode = Mode::Devices(0);
            }
            KeyCode::Char('K') => self.mode = Mode::Links(0),
            KeyCode::Char('B') => self.mode = Mode::Browser(0),
            KeyCode::Char('W') => self.mode = self.open_audit(),
            KeyCode::Char('E') => {
                let mut d = self.export_dialog();
                Tui::export_dialog_update(&mut d);
                self.mode = Mode::Dialog(Box::new(d), DialogKind::Export);
            }
            KeyCode::Char('I') if self.s.is_read_only() => self.status = "this vault is read-only on this device; nothing can be imported".into(),
            KeyCode::Char('I') => self.mode = Mode::Dialog(Box::new(self.import_dialog()), DialogKind::Import),
            KeyCode::Char('!') => self.mode = Mode::Alerts(0),
            KeyCode::Char('p') => self.mode = Mode::Generator(self.open_generator(generate::GenMode::Password, false, "")),
            _ => {}
        }
        let Some(id) = self.selected() else { return };
        match k.code {
            KeyCode::Char('c') if !k.modifiers.contains(KeyModifiers::CONTROL) => self.copy_field(&id, &["password", "key", "number", "private_key", "notes"]),
            KeyCode::Char('u') => self.copy_field(&id, &["username", "email", "cardholder"]),
            KeyCode::Char('t') => self.copy_totp(&id),
            KeyCode::Char('f') => self.mode = Mode::CopyField(id, 0),
            KeyCode::Char('h') => self.mode = Mode::History(id, 0),
            KeyCode::Char('o') => match self.autofill_dialog() {
                Ok(d) => self.mode = Mode::Dialog(Box::new(d), DialogKind::Autofill),
                Err(e) => self.status = e,
            },
            KeyCode::Char('e') | KeyCode::Enter => {
                let template = self.st().and_then(|s| s.items.get(&id)).map(|i| i.template.clone()).unwrap_or_default();
                self.mode = Mode::Form(Box::new(self.new_form(Some(id), &template)));
            }
            KeyCode::Char('a') => {
                let archived = self.st().and_then(|s| s.items.get(&id)).is_some_and(|i| i.archived.val);
                if self.edit(|st, c| st.set_archived(c, &id, !archived)).is_some() {
                    self.status = if archived { "unarchived".into() } else { "archived".into() };
                    self.mark_local();
                }
            }
            KeyCode::Char('x') => {
                let title = self.st().and_then(|s| s.items.get(&id)).map(|i| i.title.val.clone()).unwrap_or_default();
                self.mode = if self.view == View::Trash {
                    Mode::Confirm(format!("Restore {title:?} from the trash?"), Action::Restore(id))
                } else {
                    Mode::Confirm(format!("Move {title:?} to the trash?"), Action::Delete(id))
                };
            }
            KeyCode::Char('A') => {
                self.edit(|st, _| st.ack_conflict(&id));
            }
            _ => {}
        }
    }

    fn set_view(&mut self, v: View) {
        self.view = v;
        self.list.select(Some(0));
        self.refresh();
    }

    fn copy_field(&mut self, id: &str, keys: &[&str]) {
        let found = self.st().and_then(|st| st.items.get(id)).and_then(|item| {
            keys.iter().find_map(|k| item.field(k).filter(|f| !f.value.is_empty()).map(|f| (f.label.clone(), Zeroizing::new(f.value.clone()))))
        });
        match found {
            Some((label, v)) => self.copy(&v, &label),
            None => self.status = "nothing to copy".into(),
        }
    }

    fn copy_totp(&mut self, id: &str) {
        let code = self.st().and_then(|st| st.items.get(id)).and_then(|item| {
            item.live_fields().into_iter().find(|(_, f)| f.kind == FieldKind::Totp && !f.value.is_empty()).and_then(|(_, f)| Totp::parse(&f.value).ok())
        });
        match code {
            Some(t) => {
                let (c, _) = t.now();
                self.copy(&c, "one-time code");
            }
            None => self.status = "item has no one-time code".into(),
        }
    }

    fn key_devices(&mut self, k: KeyEvent, i: usize) -> Mode {
        let members = self.s.members().unwrap_or_default();
        let total = members.len() + self.requests.len();
        match k.code {
            KeyCode::Esc | KeyCode::Char('q') => Mode::Normal,
            KeyCode::Up | KeyCode::Char('k') => Mode::Devices(i.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => Mode::Devices((i + 1).min(total.saturating_sub(1))),
            KeyCode::Char('s') => {
                self.sync();
                Mode::Devices(i)
            }
            KeyCode::Char('a') if i >= members.len() => {
                let r = &self.requests[i - members.len()];
                if !r.current {
                    self.status = "this request is outdated; start pairing again on the new device".into();
                    return Mode::Devices(i);
                }
                Mode::Prompt(Prompt::new(format!("Codes match? Enter the master password to add {:?}", r.name), Action::Approve(r.id)))
            }
            KeyCode::Char('x') if i >= members.len() => {
                let r = &self.requests[i - members.len()];
                Mode::Confirm(format!("Reject the pairing request from {:?}? That device has to ask again.", r.name), Action::RejectRequest(r.id))
            }
            KeyCode::Char('R') if i < members.len() => {
                let m = &members[i];
                Mode::Prompt(Prompt::new(format!("Revoke {:?}? Enter the master password", m.name), Action::Revoke(m.id)))
            }
            KeyCode::Char('f') => {
                let d = Dialog::new(
                    "Approve a request file",
                    vec![
                        Row::text("request", "Request file", "~/rootvault-new-device.txt"),
                        Row::text("out", "Write the sign-in file to", "~/rootvault-signin.txt"),
                    ],
                )
                .intro(vec![
                    Line::from("The new device wrote a request file (pairing without a shared folder)."),
                    Line::from("Rootvault shows its code; approve only if the new device shows the same."),
                ])
                .width(80);
                Mode::Dialog(Box::new(d), DialogKind::ApproveFile)
            }
            KeyCode::Char('p') => Mode::Dialog(Box::new(self.paper_dialog()), DialogKind::Paper),
            _ => Mode::Devices(i),
        }
    }

    /// After a vault was created: one question, answered with a single key.
    pub fn offer_paper(&mut self) {
        self.mode = Mode::Confirm(
            "If you lose all devices of this vault, only a paper backup gets you back in. Print one now? You can also do it later: D, then p.".into(),
            Action::OfferPaper,
        );
    }

    fn perform(&mut self, action: Action, inputs: Vec<Zeroizing<String>>) {
        let pw = inputs.first().map(|p| p.as_bytes()).unwrap_or_default();
        let res: rootvault_core::Result<String> = match action {
            Action::Delete(id) => self.s.edit(|st, c| st.delete_item(c, &id)).map(|_| format!("moved to trash (deleted for good after {} days)", rootvault_core::gc::TRASH_DAYS)),
            Action::Restore(id) => self.s.edit(|st, c| st.restore_item(c, &id)).map(|_| "restored".into()),
            Action::DismissAlert(id) => self.s.dismiss_alert(id).map(|_| "alert dismissed".into()),
            Action::Approve(id) => self.s.approve_request(&id, pw).map(|_| "device added".into()),
            Action::RejectRequest(id) => self.s.reject_request(&id).map(|_| "pairing request rejected".into()),
            Action::ForgetBrowser(id, name) => self.bridge.forget(&id).map(|()| format!("browser {name:?} removed")).map_err(Error::Invalid),
            Action::Revoke(id) => self.s.revoke(&id, pw).map(|_| "device revoked".into()),
            Action::ApproveFile { request, out, name } => self.s.approve_request_file(&request, pw).and_then(|(signin, code)| {
                rootvault_core::export::write_file(&out, &signin).map_err(|e| {
                    Error::invalid(format!("Writing {} failed: {e}. Retry approval with the same request file and a writable output path.", out.display()))
                })?;
                let mut lines = vec![
                    Line::from(format!("{name:?} was added to the vault.")),
                    Line::from(""),
                    Line::from(format!("Transfer {} to the new device and open it there.", out.display())),
                    Line::from("The new device must then show this second code:"),
                    Line::from(""),
                ];
                lines.extend(code_lines(&code));
                lines.push(Line::from(""));
                lines.push(Line::from("Any key closes this window.".dim()));
                self.mode = Mode::Info("Device added".into(), lines);
                Ok(format!("{name:?} added"))
            }),
            Action::ResolveFork(ForkChoice::Compromised) if inputs.get(1).map(|p| p.as_str()) != inputs.get(2).map(|p| p.as_str()) => {
                Err(Error::invalid("the new passwords differ"))
            }
            Action::ResolveFork(ForkChoice::Compromised) if inputs.get(1).is_none_or(|p| p.is_empty()) => {
                Err(Error::invalid("the new master password must not be empty"))
            }
            Action::ResolveFork(c) => {
                let new = inputs.get(1).map(|p| p.as_bytes());
                self.s.resolve_fork(c, pw, new).map(|h| format!("fork resolved with block {}", h.short()))
            }
            a @ (Action::AddLink(_) | Action::OpenLink(_) | Action::RemoveLink(_) | Action::EnterTravel) => {
                let travel = matches!(a, Action::EnterTravel);
                let res = self.perform_links(a, &inputs);
                if travel && res.is_err() {
                    self.mode = Mode::Security(security::TRAVEL);
                } else if res.is_err() {
                    self.mode = Mode::Links(0);
                }
                res
            }
            Action::OfferPaper => Ok(String::new()),
            Action::Breaches => {
                let res = self.perform_breaches();
                if res.is_err() {
                    self.mode = Mode::Audit(0);
                }
                res
            }
            a @ (Action::Export { .. } | Action::Import(_)) => {
                let res = self.perform_transfer(a, &inputs);
                if res.is_err() {
                    self.mode = Mode::Normal;
                }
                res
            }
            a @ (Action::SetTpm(_) | Action::NewUnlock | Action::LinkMaster | Action::ChangeMaster) => {
                let res = self.perform_security(&a, &inputs);
                if let Err(Error::WrongPassword) = res {
                    // Nothing changed: ask again, with the error in the prompt itself.
                    let msg = format!("wrong {}, try again", secret_name(&a));
                    self.mode = Mode::Prompt(self.security_prompt(a).retry(0, msg));
                    return;
                }
                self.mode = Mode::Security(security::security_row(&a));
                res
            }
        };
        self.status = match res {
            Ok(m) => m,
            Err(Error::WrongPassword) => "wrong master password".into(),
            Err(Error::Invalid(m)) => format!("error: {m}"),
            Err(e) => format!("error: {e}"),
        };
        self.mark_local();
        self.requests = self.s.pending_requests().unwrap_or_default();
        self.refresh();
    }

    // ---- drawing

    fn draw(&mut self, frame: &mut Frame) {
        if crate::ui::too_small(frame) {
            return;
        }
        let [main, status] = Layout::vertical([Constraint::Min(3), Constraint::Length(2)]).areas(frame.area());
        let [left, right] = Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)]).areas(main);
        self.draw_list(frame, left);
        self.draw_detail(frame, right);
        self.draw_status(frame, status);
        match &self.mode {
            Mode::Help => draw_help(frame),
            Mode::History(id, top) => self.draw_history(frame, id, *top),
            Mode::Types(p) => self.draw_types(frame, p),
            Mode::Confirm(text, _) => popup_fit(frame, "Confirm", Text::from(vec![Line::from(text.as_str()), Line::from(""), Line::from("y = yes, n/Esc = no".dim())]), 60),
            Mode::Prompt(p) => {
                let mut input = vec![Span::raw("> ")];
                input.extend(edit::line(&p.input, p.cur, true, true, crate::ui::inner_width(frame, 70).saturating_sub(2)));
                let mut lines = vec![Line::from(p.title()), Line::from(""), Line::from(input)];
                if let Some(e) = &p.error {
                    lines.push(Line::from(e.as_str()).red().bold());
                }
                lines.extend([Line::from(""), Line::from("Enter = confirm, Esc = cancel".dim())]);
                let h = lines.len() as u16 + 3;
                popup(frame, "Password", Text::from(lines), 70, h);
            }
            Mode::Devices(i) => self.draw_devices(frame, *i),
            Mode::Links(i) => self.draw_links(frame, *i),
            Mode::Browser(i) => self.draw_browser(frame, *i),
            Mode::Audit(i) => self.draw_audit(frame, *i),
            Mode::Alerts(i) => self.draw_alerts(frame, *i),
            Mode::Fork(f) => draw_fork(frame, f),
            Mode::Generator(g) => self.draw_gen(frame, g),
            Mode::Form(f) => form::draw(self, frame, f),
            Mode::Tags(m) => self.draw_tag_manager(frame, m),
            Mode::Security(sel) => self.draw_security(frame, *sel),
            Mode::CopyField(id, sel) => self.draw_copy_field(frame, id, *sel),
            Mode::Dialog(d, _) => d.draw(frame),
            Mode::Info(title, lines) => popup_fit(frame, title, Text::from(lines.clone()), 80),
            Mode::FileCode(r) => {
                let mut lines = vec![Line::from(format!("Request from {:?}. The new device must show exactly this code:", r.name)), Line::from("")];
                lines.extend(code_lines(&r.code));
                lines.push(Line::from(""));
                lines.push(Line::from("y = the codes match · n/Esc = cancel".dim()));
                popup_fit(frame, "Compare the codes", Text::from(lines), 80);
            }
            Mode::Paper(f) => self.draw_paper(frame, f),
            Mode::Normal | Mode::Search => {}
        }
        if let Some(b) = &self.busy {
            popup(frame, "Working", Text::from(vec![Line::from(b.as_str()), Line::from(""), Line::from("Please wait…".dim())]), 60, 5);
        }
    }

    fn draw_list(&mut self, frame: &mut Frame, area: Rect) {
        let title = match self.view {
            View::Items => "Items",
            View::Archived => "Archived",
            View::Trash => "Trash",
        };
        let searching = matches!(self.mode, Mode::Search);
        let mut head = vec![Span::raw(format!(" {title} ({})", self.ids.len()))];
        if searching || !self.query.is_empty() {
            head.push(Span::raw(" /"));
            let room = usize::from(area.width).saturating_sub(head.iter().map(|s| s.width()).sum::<usize>() + 4);
            head.extend(edit::line(&self.query, self.query_cur, false, searching, room));
            if searching && self.query.is_empty() {
                head.push(Span::raw(" e.g. github type:login").dim());
            }
        }
        if let Some(name) = self.tag_filter.as_ref().and_then(|t| self.s.state().and_then(|st| st.tag_name(t))) {
            head.push(Span::raw(format!(" #{name} (Esc: all)")));
        }
        head.push(Span::raw(" "));
        let items: Vec<ListItem> = match self.s.state() {
            None => vec![ListItem::new("no vault data on this device")],
            Some(st) => self
                .ids
                .iter()
                .filter_map(|id| st.items.get(id).map(|i| (id, i)))
                .map(|(_, i)| {
                    let mut spans = vec![Span::raw(i.title.val.clone())];
                    if i.has_open_conflict() {
                        spans.push(" !".yellow());
                    }
                    for t in i.tags.val.iter().filter_map(|t| st.tags.get(t).and_then(|r| r.val.as_ref())) {
                        spans.push(Span::raw(" "));
                        spans.push(tag_span(&t.name, &t.color));
                    }
                    let user = i.public_login_name().unwrap_or_default();
                    if !user.is_empty() {
                        spans.push(Span::raw(format!("  {user}")).dim());
                    }
                    ListItem::new(Line::from(spans))
                })
                .collect(),
        };
        let list = List::new(items)
            .block(Block::bordered().title(Line::from(head)))
            .highlight_style(Style::default().add_modifier(Modifier::REVERSED))
            .highlight_symbol("> ");
        frame.render_stateful_widget(list, area, &mut self.list);
    }

    fn draw_detail(&self, frame: &mut Frame, area: Rect) {
        let block = Block::bordered().title(" Details ");
        let Some((id, st)) = self.selected().zip(self.st()) else {
            frame.render_widget(Paragraph::new("Press n to add an item, ? for help.").block(block), area);
            return;
        };
        let Some(item) = st.items.get(&id) else { return };
        let tname = st.template_name(&item.template);
        let mut lines = vec![
            Line::from(item.title.val.clone().bold()),
            Line::from(format!("{tname} · {}", short(&id)).dim()),
        ];
        if item.has_open_conflict() {
            lines.push(Line::from("conflict auto-resolved — h: history, A: acknowledge".yellow()));
        }
        if item.archived.val {
            lines.push(Line::from("archived".dim()));
        }
        if let Some(d) = rootvault_core::gc::trash_days_left(item, rootvault_core::hlc::now_millis()) {
            lines.push(Line::from(format!("in the trash — deleted for good {}", rootvault_core::gc::trash_days_text(d)).dim()));
        }
        let tags: Vec<Span> = item
            .tags
            .val
            .iter()
            .filter_map(|t| st.tags.get(t).and_then(|r| r.val.as_ref()))
            .flat_map(|t| [tag_span(&t.name, &t.color), Span::raw(" ")])
            .collect();
        if !tags.is_empty() {
            lines.push(Line::from(tags));
        }
        lines.push(Line::from(""));
        for (_, f) in item.live_fields() {
            if f.value.trim().is_empty() {
                continue;
            }
            let label = Span::styled(format!("{:<16} ", f.label), Style::default().fg(Color::Cyan));
            match f.kind {
                FieldKind::Totp => {
                    let v = match Totp::parse(&f.value) {
                        Ok(t) => {
                            let (c, left) = t.now();
                            format!("{} {}  ({left} s)", &c[..c.len() / 2], &c[c.len() / 2..])
                        }
                        Err(_) => "(invalid)".into(),
                    };
                    lines.push(Line::from(vec![label, Span::raw(v).bold()]));
                }
                k if k.is_sensitive() && !self.reveal => lines.push(Line::from(vec![label, Span::raw("••••••••")])),
                k if k == FieldKind::Multiline || f.value.contains('\n') => {
                    // First line next to the label, the rest aligned under it (also for
                    // multi-line secrets such as SSH private keys).
                    // Long lines wrap inside that column, not back to the left edge.
                    let text = f.value.trim_end();
                    let chars: Vec<char> = text.chars().collect();
                    let width = usize::from(area.width).saturating_sub(2 + 17).max(8);
                    for (j, (a, b)) in edit::wrap(text, width).into_iter().enumerate() {
                        let row: String = chars[a..b].iter().collect();
                        let head = if j == 0 { label.clone() } else { Span::raw(" ".repeat(17)) };
                        lines.push(Line::from(vec![head, Span::raw(row)]));
                    }
                }
                FieldKind::Bool => lines.push(Line::from(vec![label, Span::raw(if f.value == "yes" { "[x] yes" } else { "[ ] no" })])),
                _ => lines.push(Line::from(vec![label, Span::raw(f.value.clone())])),
            }
        }
        // Logins: where they are offered for autofill (`o` changes it).
        let has_site = item.field("url").is_some_and(|f| !f.value.trim().is_empty());
        if has_site || item.page_rule().is_some() || item.autofill.is_some() {
            lines.push(Line::from(""));
            let label = Span::styled(format!("{:<16} ", "Autofill"), Style::default().fg(Color::Cyan));
            lines.push(Line::from(vec![label, Span::raw(rootvault_core::autofill::describe(item)).dim()]));
        }
        frame.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }), area);
    }

    fn draw_status(&self, frame: &mut Frame, area: Rect) {
        let [a, b] = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);
        let mut spans = vec![
            Span::raw(format!(" {} ", self.s.name())).reversed(),
            Span::raw(format!(" {} · block {} ", self.s.device_name(), self.s.height().unwrap_or(0))),
        ];
        let alerts = self.s.alerts().len();
        if self.s.status() == Status::Revoked {
            spans.push(" REVOKED ".on_red());
        } else if self.s.is_read_only() {
            spans.push(" READ-ONLY ".on_red());
        }
        if self.s.is_unsynced() {
            spans.push(" LOCAL ONLY ".black().on_yellow());
        }
        if self.inst.is_tpm_bound() {
            spans.push(" TPM ".black().on_green());
        } else if self.tpm == rootvault_core::tpm::Access::Ready {
            spans.push(" TPM off: S ".black().on_yellow());
        }
        if self.unlock_outdated {
            spans.push(" old unlock password: S ".black().on_yellow());
        }
        if alerts > 0 {
            spans.push(format!(" {alerts} alert(s): ! ").yellow());
        }
        if !self.requests.is_empty() {
            spans.push(format!(" {} pairing request(s): D ", self.requests.len()).green());
        }
        if self.reveal {
            spans.push(" revealed ".magenta());
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), a);
        let text = if self.status.is_empty() { help_line(b.width).to_string() } else { self.status.clone() };
        frame.render_widget(Paragraph::new(Line::from(text).dim()), b);
    }

    fn draw_history(&self, frame: &mut Frame, id: &str, top: u16) {
        let Some(item) = self.st().and_then(|s| s.items.get(id)) else { return };
        let mut lines = Vec::new();
        let ts = |h: rootvault_core::hlc::Hlc| fmt_time(h.millis());
        lines.push(Line::from("Title".bold()));
        lines.push(Line::from(format!("  {}  {}", ts(item.title.hlc), item.title.val)));
        for h in &item.title.hist {
            lines.push(Line::from(format!("  {}  {}{}", ts(h.hlc), h.val, if h.c { "  (lost concurrent edit)" } else { "" })));
        }
        for r in item.fields.values() {
            let label = r.val.as_ref().map(|f| f.label.clone()).or_else(|| r.hist.iter().find_map(|h| h.val.as_ref().map(|f| f.label.clone()))).unwrap_or_default();
            let sensitive = r.val.as_ref().map(|f| f.kind.is_sensitive()).unwrap_or(true);
            let show = |v: &rootvault_core::model::Opt<rootvault_core::model::Field>| match v.as_ref() {
                Some(f) if sensitive && !self.reveal => {
                    let _ = f;
                    "••••••••".to_string()
                }
                Some(f) => f.value.replace('\n', " ⏎ "),
                None => "(removed)".into(),
            };
            lines.push(Line::from(label.bold()));
            lines.push(Line::from(format!("  {}  {}", ts(r.hlc), show(&r.val))));
            for h in &r.hist {
                lines.push(Line::from(format!("  {}  {}{}", ts(h.hlc), show(&h.val), if h.c { "  (lost concurrent edit)" } else { "" })));
            }
        }
        // Scrolling body, footer always visible.
        let area = frame.area().centered(Constraint::Percentage(80), Constraint::Percentage(80));
        frame.render_widget(Clear, area);
        let block = Block::bordered().title(" History ");
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let [body, foot] = Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(inner);
        let para = Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false });
        let max_top = u16::try_from(para.line_count(body.width)).unwrap_or(u16::MAX).saturating_sub(body.height);
        self.history_max.set(max_top);
        frame.render_widget(para.scroll((top.min(max_top), 0)), body);
        frame.render_widget(Paragraph::new(Line::from("↑/↓ PgUp/PgDn scroll · Esc close · r in main view toggles revealing secrets".dim())), foot);
    }

    fn draw_devices(&self, frame: &mut Frame, sel: usize) {
        let members = self.s.members().unwrap_or_default();
        let me = self.s.device_id();
        let papers = self.s.papers().unwrap_or_default();
        let mut lines = vec![Line::from("Members".bold())];
        let mut idx = 0;
        for m in &members {
            let mark = if idx == sel { "> " } else { "  " };
            let this = if m.id == me { "  (this device)" } else { "" };
            lines.push(Line::from(format!("{mark}{:<20} {}  added {}{this}", m.name, m.id.short(), fmt_time(m.added))));
            if let Some(p) = papers.iter().find(|p| p.device == m.id) {
                lines.push(Line::from(format!("      paper backup, {}", p.info.summary())).dim());
                lines.extend(p.hints.iter().map(|h| Line::from(format!("      {h}")).yellow()));
            }
            idx += 1;
        }
        lines.push(Line::from(""));
        lines.push(Line::from("Pairing requests".bold()));
        if self.requests.is_empty() {
            lines.push(Line::from("  none — on the new device start rootvault-tui and choose to join (or run `rootvault vault join <store>`)".dim()));
        }
        for r in &self.requests {
            let mark = if idx == sel { "> " } else { "  " };
            lines.push(Line::from(format!("{mark}{:?}{}", r.name, if r.current { "" } else { " (outdated)" })));
            if idx == sel {
                for row in r.code.grid() {
                    lines.push(Line::from(format!("      {row}")));
                }
                lines.push(Line::from(format!("      {}", r.code.letters)));
            }
            idx += 1;
        }
        lines.push(Line::from(""));
        lines.push(Line::from("a: approve the selected request (compare the code first) · x: reject it · f: approve a request file".dim()));
        lines.push(Line::from("p: print a paper backup · R: revoke the selected device or paper backup · s: refresh · Esc: close".dim()));
        popup(frame, "Devices", Text::from(lines), 80, 70);
    }

    fn draw_copy_field(&self, frame: &mut Frame, id: &str, sel: usize) {
        let Some(item) = self.st().and_then(|s| s.items.get(id)) else { return };
        let mut rows = Vec::new();
        for (i, (_, f)) in item.live_fields().into_iter().enumerate() {
            let mark = if i == sel { "> " } else { "  " };
            let v = if f.kind.is_sensitive() && !self.reveal { "••••••••".to_string() } else { f.value.lines().next().unwrap_or_default().to_string() };
            let style = if i == sel { Style::default().fg(Color::Cyan).bold() } else { Style::default().fg(Color::Cyan) };
            rows.push(Line::from(vec![Span::raw(mark), Span::styled(format!("{:<20} ", f.label), style), Span::raw(v).dim()]));
        }
        let head = if rows.is_empty() { vec![Line::from("This item has no fields.")] } else { Vec::new() };
        let tail = vec![Line::from(""), Line::from("↑/↓ select · Enter copy · r copy its rv:// reference (rootvault run/inject) · Esc close".dim())];
        crate::ui::popup_window(frame, "Copy a field", head, rows, sel, tail, 70);
    }

    fn draw_alerts(&self, frame: &mut Frame, sel: usize) {
        let mut lines = Vec::new();
        if self.s.alerts().is_empty() {
            lines.push(Line::from("No security alerts."));
        }
        for (i, a) in self.s.alerts().iter().enumerate() {
            let mark = if i == sel { "> " } else { "  " };
            let kind = format!("{:?}", a.kind).to_lowercase();
            let style = if a.blocks_writes() { Style::default().fg(Color::Red) } else { Style::default().fg(Color::Yellow) };
            lines.push(Line::from(vec![Span::raw(mark), Span::styled(format!("{kind:<9}"), style), Span::raw(format!(" {}  {}", fmt_time(a.time), a.message))]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from("x dismiss (on a fork: resolve) · Esc close".dim()));
        popup(frame, "Security alerts", Text::from(lines), 85, 60);
    }
}

/// The key help for the bottom line: the longest variant that fits the width.
fn help_line(width: u16) -> &'static str {
    const VARIANTS: [&str; 4] = [
        "? help  / search  n new  e edit  c copy  u user  t code  f field  o autofill  p generator  T tags  D devices  S security  L store  K links  x trash  a archive  1/2/3 views  q quit",
        "? help  / search  n new  e edit  c copy  u user  t code  p generator  D devices  S security  q quit",
        "? help  / search  n new  e edit  c copy  q quit",
        "? help  q quit",
    ];
    VARIANTS.into_iter().find(|v| v.chars().count() <= width as usize).unwrap_or(VARIANTS[3])
}

fn draw_fork(frame: &mut Frame, f: &ForkView) {
    let mut lines = vec![
        Line::from(format!("Two or more valid blocks were written at height {}.", f.height)),
        Line::from("Writes stay blocked until one resolution block is written.".dim()),
        Line::from(""),
    ];
    let mut opts: Vec<(String, String)> = f
        .branches
        .iter()
        .map(|b| {
            let who = if b.member { String::new() } else { "  (this device is not a member)".into() };
            (
                format!("Keep branch {} by {:?} ({})", b.hash.short(), b.author, fmt_time(b.time)),
                format!("members: {}{who}{}", b.members.join(", "), if b.blocks > 1 { format!("  ({} changes)", b.blocks) } else { String::new() }),
            )
        })
        .collect();
    opts.push(("Merge the branches".into(), "keeps devices added on any branch; revocations win".into()));
    opts.push(("Compromised: \"I didn't do this\"".into(), "membership from before the fork, new master password".into()));
    for (i, (head, detail)) in opts.into_iter().enumerate() {
        let mark = if i == f.sel { "> " } else { "  " };
        let head = if i == f.sel { Span::raw(head).bold() } else { Span::raw(head) };
        lines.push(Line::from(vec![Span::raw(mark), head]));
        lines.push(Line::from(format!("    {detail}").dim()));
    }
    lines.push(Line::from(""));
    lines.push(Line::from("↑/↓ select · Enter choose · Esc back".dim()));
    popup(frame, "Resolve fork", Text::from(lines), 85, 60);
}

fn draw_help(frame: &mut Frame) {
    let rows = [
        ("j/k, ↑/↓", "move"),
        ("/", "search (title, tag, username, email, URL); type:login or t:note keeps one item type"),
        ("1 / 2 / 3", "items / archived / trash"),
        ("n", "new item; there also create, edit and delete your own item types"),
        ("e, Enter", "edit item (Ctrl+G generate, Ctrl+T field kind, Ctrl+D remove field, Ctrl+S save)"),
        ("in inputs", "←→ Home End move · Ctrl+←→ word · Del · Ctrl+W/U/K delete word/to start/to end"),
        ("in notes", "Enter new line · ↑↓ lines (leave at the first/last) · an empty title comes from the URL"),
        ("c / u / t", "copy password / username / one-time code"),
        ("f", "copy any field of the item (also hidden custom fields)"),
        ("r", "reveal secrets"),
        ("h", "item history"),
        ("o", "autofill: where a login is offered (site, host, exact address, prefix, regex, never)"),
        ("x", "move to trash / restore"),
        ("a", "archive / unarchive"),
        ("A", "acknowledge conflict marker"),
        ("p", "generator: passwords, passphrases, usernames, email aliases, presets, history"),
        ("T", "tags: create, rename, recolor, delete, show the items of a tag"),
        ("Esc", "clear the search and the tag filter"),
        ("D", "devices and pairing requests (f: approve a request file, p: print a paper backup)"),
        ("S", "security: TPM binding, unlock secret, master password, Travel Mode"),
        ("L", "vault store: where the vault lives; move it or log in again"),
        ("K", "sub-vault links: link another vault, add this device to a linked one"),
        ("B", "browser extension: switch it on, remove paired browsers"),
        ("W", "Watchtower: reused, weak and old passwords, one-time codes, expiry, breaches"),
        ("E / I", "export items to a file / import (Rootvault, Bitwarden, KeePass)"),
        ("V", "switch to another vault"),
        ("!", "security alerts"),
        ("s", "sync now"),
        ("q", "quit (clears the clipboard)"),
    ];
    let lines: Vec<Line> = rows.iter().map(|(k, v)| Line::from(vec![Span::styled(format!("{k:<12}"), Style::default().fg(Color::Cyan)), Span::raw(*v)])).collect();
    popup_fit(frame, "Keys", Text::from(lines), 85);
}

/// When a value copied now is cleared: never for 0 and for a time `Instant` cannot hold.
fn clear_at(after: Duration) -> Option<Instant> {
    if after.is_zero() { None } else { Instant::now().checked_add(after) }
}

/// Show the login rows only for stores that need them.
pub(crate) fn store_dialog_update(d: &mut Dialog) {
    let login = flows::store_login_labels(&d.text("store"));
    d.set_hidden("store_user", login.is_none());
    d.set_hidden("store_secret", login.is_none());
    if let Some((user, secret)) = login {
        d.set_label("store_user", user);
        d.set_label("store_secret", secret);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};
    use rootvault_core::crypto::KdfProfile;
    use rootvault_core::{App as Installation, Home};

    fn screen(t: &mut Tui, term: &mut Terminal<TestBackend>) -> String {
        term.draw(|f| t.draw(f)).unwrap();
        let buf = term.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buf.area.height {
            for x in 0..buf.area.width {
                out.push_str(buf[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn press(t: &mut Tui, code: KeyCode) {
        t.key(KeyEvent::new(code, KeyModifiers::NONE));
        t.run_pending();
    }

    fn typ(t: &mut Tui, s: &str) {
        for c in s.chars() {
            press(t, KeyCode::Char(c));
        }
    }

    #[test]
    fn add_edit_search_trash() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let mut inst = Installation::setup(&home, b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        t.sync();
        let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
        assert!(screen(&mut t, &mut term).contains("Items (0)"));

        // n → template picker → Login → form.
        press(&mut t, KeyCode::Char('n'));
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Form(_)));
        typ(&mut t, "GitHub");
        press(&mut t, KeyCode::Tab); // username
        typ(&mut t, "alice");
        press(&mut t, KeyCode::Tab); // email
        press(&mut t, KeyCode::Tab); // password
        typ(&mut t, "hunter2");
        press(&mut t, KeyCode::Tab); // url
        press(&mut t, KeyCode::Tab); // totp
        typ(&mut t, "JBSWY3DPEHPK3PXP");
        let form = screen(&mut t, &mut term);
        assert!(form.contains("New Login"), "{form}");
        assert!(!form.contains("hunter2"), "secrets are masked in the form");
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Normal), "saved");
        let main = screen(&mut t, &mut term);
        assert!(main.contains("Items (1)") && main.contains("GitHub") && main.contains("alice"), "{main}");
        assert!(main.contains("••••••••") && !main.contains("hunter2"));
        press(&mut t, KeyCode::Char('r'));
        assert!(screen(&mut t, &mut term).contains("hunter2"), "revealed");

        // Edit: change the title.
        press(&mut t, KeyCode::Char('e'));
        for _ in 0..6 {
            press(&mut t, KeyCode::Backspace);
        }
        typ(&mut t, "GitLab");
        press(&mut t, KeyCode::Enter);
        assert!(screen(&mut t, &mut term).contains("GitLab"));

        // Second item, then search.
        press(&mut t, KeyCode::Char('n'));
        press(&mut t, KeyCode::Down);
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "Wifi");
        press(&mut t, KeyCode::Enter);
        assert!(screen(&mut t, &mut term).contains("Items (2)"));
        press(&mut t, KeyCode::Char('/'));
        typ(&mut t, "wif");
        press(&mut t, KeyCode::Enter);
        let s = screen(&mut t, &mut term);
        assert!(s.contains("Items (1) /wif") && s.contains("Wifi"), "{s}");

        // Trash and restore.
        press(&mut t, KeyCode::Char('x'));
        press(&mut t, KeyCode::Char('y'));
        press(&mut t, KeyCode::Esc);
        t.query.clear();
        t.refresh();
        assert!(screen(&mut t, &mut term).contains("Items (1)"));
        press(&mut t, KeyCode::Char('3'));
        assert!(screen(&mut t, &mut term).contains("Trash (1)"));
        press(&mut t, KeyCode::Char('x'));
        press(&mut t, KeyCode::Char('y'));
        press(&mut t, KeyCode::Char('1'));
        assert!(screen(&mut t, &mut term).contains("Items (2)"));

        // Devices, history, generator and help popups render.
        press(&mut t, KeyCode::Char('D'));
        let d = screen(&mut t, &mut term);
        if std::env::var_os("RV_PRINT").is_some() {
            press(&mut t, KeyCode::Esc);
            press(&mut t, KeyCode::Char('k'));
            eprintln!("{}", screen(&mut t, &mut term));
            eprintln!("{d}");
            press(&mut t, KeyCode::Char('D'));
        }
        assert!(d.contains("Laptop") && d.contains("(this device)"), "{d}");
        press(&mut t, KeyCode::Esc);
        press(&mut t, KeyCode::Char('h'));
        assert!(screen(&mut t, &mut term).contains("History"));
        press(&mut t, KeyCode::Esc);
        press(&mut t, KeyCode::Char('p'));
        assert!(screen(&mut t, &mut term).contains("Average time to crack"));
        press(&mut t, KeyCode::Esc);
        press(&mut t, KeyCode::Char('?'));
        let help = screen(&mut t, &mut term);
        if std::env::var_os("RV_PRINT").is_some() {
            eprintln!("{help}");
        }
        assert!(help.contains("Keys") && help.contains("quit (clears the clipboard)"), "{help}");
        press(&mut t, KeyCode::Char('q'));
        press(&mut t, KeyCode::Char('q'));
        assert_eq!(t.into_parts().1, Exit::Quit);
    }

    #[test]
    fn store_dialog_moves_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
        press(&mut t, KeyCode::Char('L'));
        let Mode::Dialog(d, DialogKind::Store) = &t.mode else { panic!("store dialog expected") };
        assert!(d.rows.iter().filter(|r| r.id.starts_with("store_")).all(|r| r.hidden), "a folder needs no login");
        // A WebDAV address shows the login rows.
        press(&mut t, KeyCode::End);
        for _ in 0..200 {
            press(&mut t, KeyCode::Backspace);
        }
        typ(&mut t, "https://cloud.example.com/dav");
        let Mode::Dialog(d, _) = &t.mode else { panic!() };
        assert!(d.rows.iter().filter(|r| r.id.starts_with("store_")).all(|r| !r.hidden));
        assert!(screen(&mut t, &mut term).contains("App password"));
        // Move to another folder.
        for _ in 0..200 {
            press(&mut t, KeyCode::Backspace);
        }
        let new = dir.path().join("moved");
        typ(&mut t, new.to_str().unwrap());
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Normal), "status: {}", t.status);
        assert_eq!(t.s.store_path(), new.to_str().unwrap());
        assert!(new.join("chain").is_dir() && t.status.contains("Moved"), "{}", t.status);
    }

    #[test]
    fn links_and_travel_mode() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let mut inst = Installation::setup(&home, b"u", KdfProfile::insecure_test()).unwrap();
        let mut fam = inst.create_vault(&dir.path().join("family"), "Family", "Laptop", b"fam").unwrap();
        fam.edit(|st, c| st.add_item(c, "note", "Wifi").map(|_| ())).unwrap();
        drop(fam);
        let s = inst.create_vault(&dir.path().join("main"), "Main", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();

        // K → a: link Family (the only other vault).
        press(&mut t, KeyCode::Char('K'));
        assert!(screen(&mut t, &mut term).contains("No links yet"));
        press(&mut t, KeyCode::Char('a'));
        assert!(matches!(t.mode, Mode::Dialog(_, DialogKind::AddLink)));
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "wrong");
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Enter);
        assert!(t.status.contains("wrong master password"), "{}", t.status);
        press(&mut t, KeyCode::Char('a'));
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "fam");
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Enter);
        assert!(t.status.contains("now links to \"Family\""), "{}", t.status);
        let shown = screen(&mut t, &mut term);
        assert!(shown.contains("Family") && shown.contains("on this device"), "{shown}");
        press(&mut t, KeyCode::Enter);
        assert!(t.status.contains("already on this device"), "{}", t.status);
        press(&mut t, KeyCode::Esc);

        // S → Travel Mode: the vault goes, the unlock secret changes.
        press(&mut t, KeyCode::Char('S'));
        for _ in 0..4 {
            press(&mut t, KeyCode::Down);
        }
        press(&mut t, KeyCode::Enter);
        assert!(screen(&mut t, &mut term).contains("sync clients"));
        typ(&mut t, "pw");
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "trip");
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "trip");
        press(&mut t, KeyCode::Enter);
        assert_eq!(t.exit, Some(Exit::SwitchVault), "{}", t.status);
        let (inst, _, _) = t.into_parts();
        let names: Vec<String> = inst.vaults().unwrap().into_iter().map(|v| v.name).collect();
        assert_eq!(names, vec!["Family"]);
        drop(inst);
        assert!(Installation::open(&home, b"trip", KdfProfile::insecure_test()).is_ok());
    }

    #[test]
    fn export_and_import() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        drop(inst.create_vault(&dir.path().join("b"), "B", "Laptop", b"pw").unwrap());
        let mut s = inst.create_vault(&dir.path().join("a"), "A", "Laptop", b"pw").unwrap();
        for title in ["Mail", "Bank"] {
            s.edit(|st, c| st.add_item(c, "login", title).map(|_| ())).unwrap();
        }
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let set_file = |t: &mut Tui, f: &std::path::Path| {
            let Mode::Dialog(d, _) = &mut t.mode else { panic!("dialog expected") };
            d.set_text("file", f.to_str().unwrap());
        };

        // Export from A: CSV hides the passphrase and switches the ending; encrypted needs one.
        press(&mut t, KeyCode::Char('E'));
        for _ in 0..2 {
            press(&mut t, KeyCode::Down);
        }
        press(&mut t, KeyCode::Right);
        {
            let Mode::Dialog(d, DialogKind::Export) = &t.mode else { panic!("export dialog expected") };
            assert!(d.text("file").ends_with(".json"), "{}", d.text("file"));
        }
        press(&mut t, KeyCode::Right);
        let csv = dir.path().join("out.csv");
        set_file(&mut t, &csv);
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Enter);
        assert!(t.status.contains("exported 2 item(s)"), "{}", t.status);
        assert!(matches!(&t.mode, Mode::Info(title, _) if title == "Exported"));
        assert!(std::fs::read_to_string(&csv).unwrap().contains("Bank"));
        press(&mut t, KeyCode::Char('x'));

        press(&mut t, KeyCode::Char('E'));
        let enc = dir.path().join("out.rootvault");
        set_file(&mut t, &enc);
        for _ in 0..4 {
            press(&mut t, KeyCode::Enter);
        }
        typ(&mut t, "secret");
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "other");
        press(&mut t, KeyCode::Enter);
        let Mode::Dialog(d, _) = &t.mode else { panic!("dialog stays open") };
        assert_eq!(d.error.as_deref(), Some("The passphrases differ."));
        press(&mut t, KeyCode::Up);
        if let Mode::Dialog(d, _) = &mut t.mode {
            d.rows.iter_mut().for_each(|r| {
                if r.id == "pass2" {
                    r.input = crate::ui::Input::Secret(Zeroizing::new("secret".into()));
                }
            });
        }
        press(&mut t, KeyCode::Down);
        press(&mut t, KeyCode::Enter);
        assert!(t.status.contains("exported 2 item(s)"), "{}", t.status);
        press(&mut t, KeyCode::Char('x'));

        // Import into B: the passphrase row appears for the encrypted file.
        let (inst, _, _) = t.into_parts();
        let b = inst.vaults().unwrap().into_iter().find(|v| v.name == "B").unwrap();
        let s = inst.open_vault(&b.local_id).unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        press(&mut t, KeyCode::Char('I'));
        set_file(&mut t, &enc);
        press(&mut t, KeyCode::Enter);
        let Mode::Dialog(d, DialogKind::Import) = &t.mode else { panic!("dialog stays open") };
        assert!(d.error.as_deref().unwrap().contains("encrypted"));
        typ(&mut t, "wrong");
        press(&mut t, KeyCode::Enter);
        assert!(t.status.contains("wrong passphrase"), "{}", t.status);
        press(&mut t, KeyCode::Char('I'));
        set_file(&mut t, &enc);
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "secret");
        press(&mut t, KeyCode::Enter);
        assert!(t.status.contains("imported 2 item(s)"), "{}", t.status);
        press(&mut t, KeyCode::Char('x'));
        assert_eq!(t.ids.len(), 2);
    }

    #[test]
    fn watchtower() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let mut s = inst.create_vault(&dir.path().join("a"), "A", "Laptop", b"pw").unwrap();
        for (title, pw) in [("Alpha", "Vq7#kd9!Pz2@xLm4&Wt8"), ("Forum", "password1"), ("Zulu", "Vq7#kd9!Pz2@xLm4&Wt8")] {
            s.edit(|st, c| {
                let id = st.add_item(c, "login", title)?;
                let h = c.tick();
                let f = rootvault_core::model::Field { kind: rootvault_core::model::FieldKind::Secret, label: "Password".into(), order: 2, value: pw.into() };
                st.items.get_mut(&id).unwrap().set_field("password", f, h);
                Ok(())
            })
            .unwrap();
        }
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();
        press(&mut t, KeyCode::Char('W'));
        let shown = screen(&mut t, &mut term);
        assert!(shown.contains("Watchtower") && shown.contains("2 reused") && shown.contains("1 weak"), "{shown}");
        assert!(shown.contains("b checks online"), "{shown}");
        // Findings: reused Alpha, reused Zulu, weak Forum. Enter on the third shows Forum.
        press(&mut t, KeyCode::Down);
        press(&mut t, KeyCode::Down);
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Normal));
        let id = t.selected().unwrap();
        assert_eq!(t.st().unwrap().items[&id].title.val, "Forum");
        // b asks first; n goes back to the popup without going online.
        press(&mut t, KeyCode::Char('W'));
        press(&mut t, KeyCode::Char('b'));
        assert!(matches!(t.mode, Mode::Confirm(_, Action::Breaches)));
        press(&mut t, KeyCode::Char('n'));
        assert!(matches!(t.mode, Mode::Audit(0)));
        press(&mut t, KeyCode::Esc);

        // A strong password can have a breach result even without any offline finding.
        let st = t.st().unwrap();
        let id = st.resolve_item("Alpha", false).unwrap();
        let found = rootvault_core::audit::Finding {
            check: rootvault_core::audit::Check::Breached,
            item: id.clone(),
            title: "Alpha".into(),
            field: Some("password".into()),
            detail: "Found in a known breach".into(),
        };
        t.breaches = Some(audit::BreachResults::new(st, vec![found]));
        t.s.edit(|st, c| {
            let zulu = st.resolve_item("Zulu", false)?;
            st.set_archived(c, &zulu, true)
        }).unwrap();
        press(&mut t, KeyCode::Char('W'));
        assert!(screen(&mut t, &mut term).contains("1 breached"));
        press(&mut t, KeyCode::Esc);

        t.s.edit(|st, c| {
            let item = st.items.get_mut(&id).unwrap();
            let mut password = item.field("password").unwrap().clone();
            password.value = "DifferentPassword2!".into();
            item.set_field("password", password, c.tick());
            Ok(())
        }).unwrap();
        press(&mut t, KeyCode::Char('W'));
        let shown = screen(&mut t, &mut term);
        assert!(!shown.contains("breached") && shown.contains("changed since the last breach check"), "{shown}");
    }

    #[test]
    fn notes_layout_and_empty_notes() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
        // A Login saved with Enter pressed in the notes field: no empty "Notes" row.
        press(&mut t, KeyCode::Char('n'));
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "Apple");
        for _ in 0..6 {
            press(&mut t, KeyCode::Tab);
        }
        press(&mut t, KeyCode::Enter); // newline in "Notes"
        t.key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
        assert!(matches!(t.mode, Mode::Normal));
        let scr = screen(&mut t, &mut term);
        assert!(scr.contains("Apple") && !scr.contains("Notes"), "{scr}");
        // Multiline notes: first line beside the label, the rest aligned under it.
        let id = t.selected().unwrap();
        t.s.edit(|st, c| st.set_value(c, &id, "notes", "green\nblue", None)).unwrap();
        let scr = screen(&mut t, &mut term);
        let row = scr.lines().find(|l| l.contains("Notes")).unwrap();
        let col = row.find("green").unwrap();
        let next = scr.lines().skip_while(|l| !l.contains("Notes")).nth(1).unwrap();
        assert_eq!(next.find("blue"), Some(col), "{scr}");
    }

    #[test]
    fn cursor_url_title_notes_editor_and_type_search() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();

        // New Login, title left empty: the URL fills it in and it follows the URL.
        press(&mut t, KeyCode::Char('n'));
        press(&mut t, KeyCode::Enter);
        for _ in 0..4 {
            press(&mut t, KeyCode::Tab);
        }
        typ(&mut t, "https://www.gitlab.com/x");
        assert_eq!(form(&t).rows[0].value.as_str(), "gitlab");
        // Fix a typo in the middle: ← to the "l" of gitlab, replace it.
        press(&mut t, KeyCode::Home);
        for _ in 0.."https://www.git".len() {
            press(&mut t, KeyCode::Right);
        }
        press(&mut t, KeyCode::Delete);
        press(&mut t, KeyCode::Delete);
        press(&mut t, KeyCode::Delete);
        typ(&mut t, "hub");
        assert_eq!(form(&t).rows[4].value.as_str(), "https://www.github.com/x");
        assert_eq!(form(&t).rows[0].value.as_str(), "github", "an auto title follows the URL");

        // Notes: Enter breaks the line at the cursor, ↑ moves into the line above.
        press(&mut t, KeyCode::Tab);
        press(&mut t, KeyCode::Tab);
        typ(&mut t, "onetwo");
        for _ in 0..3 {
            press(&mut t, KeyCode::Left);
        }
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Up);
        press(&mut t, KeyCode::End);
        typ(&mut t, "!");
        assert_eq!(form(&t).rows[6].value.as_str(), "one!\ntwo");
        let scr = screen(&mut t, &mut term);
        let row = scr.lines().position(|l| l.contains("Notes") && l.contains("one!")).expect(&scr);
        assert!(scr.lines().nth(row + 1).unwrap().contains("two"), "note lines are shown under each other: {scr}");
        // ↓ at the last line leaves the note for the next row (Tags).
        press(&mut t, KeyCode::Down);
        press(&mut t, KeyCode::Down);
        assert_eq!(form(&t).sel, 7);
        ctrl(&mut t, 's');
        assert!(matches!(t.mode, Mode::Normal));
        let id = t.selected().unwrap();
        assert_eq!(t.st().unwrap().items[&id].title.val, "github");

        // A typed title is kept when the URL changes.
        press(&mut t, KeyCode::Char('e'));
        ctrl(&mut t, 'u');
        typ(&mut t, "Code");
        for _ in 0..4 {
            press(&mut t, KeyCode::Tab);
        }
        typ(&mut t, "/more");
        assert_eq!(form(&t).rows[0].value.as_str(), "Code");
        press(&mut t, KeyCode::Esc);

        // A note item, then search by type.
        press(&mut t, KeyCode::Char('n'));
        press(&mut t, KeyCode::Down);
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "Recovery codes");
        ctrl(&mut t, 's');
        press(&mut t, KeyCode::Char('/'));
        assert!(screen(&mut t, &mut term).contains("type:login"), "the search box names the type filter");
        typ(&mut t, "type:note");
        assert_eq!(t.ids.len(), 1);
        // Cursor to the start of the query and a phrase in front of it.
        press(&mut t, KeyCode::Home);
        typ(&mut t, "github ");
        assert_eq!(t.query, "github type:note");
        assert!(t.ids.is_empty());
        press(&mut t, KeyCode::Esc);
        assert_eq!(t.ids.len(), 2);
    }

    fn ctrl(t: &mut Tui, c: char) {
        t.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
        t.run_pending();
    }

    fn form(t: &Tui) -> &form::Form {
        let Mode::Form(f) = &t.mode else { panic!("form expected") };
        f
    }

    fn add_field(t: &mut Tui, label: &str, kind_steps: usize) {
        while form(t).rows[form(t).sel].role != form::Role::AddField {
            press(t, KeyCode::Tab);
        }
        press(t, KeyCode::Enter);
        typ(t, label);
        press(t, KeyCode::Tab);
        for _ in 0..kind_steps {
            press(t, KeyCode::Right);
        }
        press(t, KeyCode::Enter);
    }

    #[test]
    fn form_custom_fields_ssh_key_and_strength() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();

        // SSH key item: Ctrl+G on the key fills private key, public key and fingerprint.
        press(&mut t, KeyCode::Char('n'));
        for _ in 0..3 {
            press(&mut t, KeyCode::Down);
        }
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "deploy@host");
        press(&mut t, KeyCode::Tab);
        ctrl(&mut t, 'g');
        let public = form(&t).value("public_key").to_string();
        assert!(form(&t).value("private_key").starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(public.starts_with("ssh-ed25519 ") && public.ends_with(" deploy@host"));
        assert!(form(&t).value("fingerprint").starts_with("SHA256:"));
        ctrl(&mut t, 'g');
        assert!(form(&t).error.as_deref().unwrap().contains("again"));
        ctrl(&mut t, 'g');
        assert_ne!(form(&t).value("public_key"), public, "replaced after confirmation");

        // A passphrase for a key without one: saving asks once.
        for _ in 0..3 {
            press(&mut t, KeyCode::Tab);
        }
        typ(&mut t, "secret");
        assert_eq!(form(&t).value("passphrase"), "secret");
        ctrl(&mut t, 's');
        assert!(form(&t).error.as_deref().unwrap().contains("not encrypted"));
        // A key made now is encrypted with it.
        press(&mut t, KeyCode::BackTab);
        ctrl(&mut t, 'g');
        ctrl(&mut t, 'g');
        assert_eq!(rootvault_core::ssh::passphrase_problem(form(&t).value("private_key"), "secret"), None);
        press(&mut t, KeyCode::Tab);
        press(&mut t, KeyCode::Backspace);
        ctrl(&mut t, 's');
        assert!(form(&t).error.as_deref().unwrap().contains("cannot be opened"));
        assert!(form(&t).confirm_save);
        typ(&mut t, "t");
        assert!(!form(&t).confirm_save, "asked again after a change");

        // Custom fields: hidden, yes/no, and one removed again.
        add_field(&mut t, "API token", 1);
        typ(&mut t, "tok-123");
        add_field(&mut t, "Active", 6);
        press(&mut t, KeyCode::Char(' '));
        add_field(&mut t, "Temp", 0);
        typ(&mut t, "x");
        ctrl(&mut t, 'd');
        let shown = screen(&mut t, &mut term);
        if std::env::var_os("RV_PRINT").is_some() {
            eprintln!("{shown}");
        }
        assert!(shown.contains("API token · hidden") && shown.contains("[x] yes") && !shown.contains("tok-123"), "{shown}");
        ctrl(&mut t, 's');
        assert!(matches!(t.mode, Mode::Normal), "saved");
        let id = t.selected().unwrap();
        let item = t.st().unwrap().items.get(&id).unwrap().clone();
        let token = item.live_fields().into_iter().find(|(_, f)| f.label == "API token").unwrap().1.clone();
        assert_eq!((token.kind, token.value.as_str()), (FieldKind::Secret, "tok-123"));
        assert!(item.live_fields().iter().any(|(_, f)| f.label == "Active" && f.kind == FieldKind::Bool && f.value == "yes"));
        assert!(!item.live_fields().iter().any(|(_, f)| f.label == "Temp"));
        assert_eq!(t.s.generator_history().iter().filter(|e| e.kind == "ssh").count(), 3);
        let detail = screen(&mut t, &mut term);
        assert!(detail.contains("SSH Key") && detail.contains("API token") && !detail.contains("tok-123"), "{detail}");

        // f: copy picker lists every field, hidden ones masked.
        press(&mut t, KeyCode::Char('f'));
        let picker = screen(&mut t, &mut term);
        assert!(picker.contains("Copy a field") && picker.contains("API token") && !picker.contains("tok-123"), "{picker}");
        press(&mut t, KeyCode::Esc);

        // Fields of the item type keep their kind; the strength line rates passwords.
        press(&mut t, KeyCode::Char('n'));
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "Mail");
        for _ in 0..3 {
            press(&mut t, KeyCode::Tab);
        }
        ctrl(&mut t, 't');
        assert!(form(&t).error.is_some());
        typ(&mut t, "password1");
        let weak = screen(&mut t, &mut term);
        if std::env::var_os("RV_PRINT").is_some() {
            eprintln!("{weak}");
        }
        assert!(weak.contains("Strength: very weak") || weak.contains("Strength: weak"), "{weak}");
        ctrl(&mut t, 'g');
        let popup = screen(&mut t, &mut term);
        assert!(popup.contains("Average time to crack") && popup.contains("Enter insert"), "{popup}");
        press(&mut t, KeyCode::Enter);
        assert!(screen(&mut t, &mut term).contains("Strength: very strong"));
        assert_eq!(t.s.generator_history()[0].value, form(&t).value("password"));
    }

    fn generator(t: &Tui) -> &generate::GenView {
        match &t.mode {
            Mode::Generator(g) => g,
            Mode::Form(f) => match &f.sub {
                Some(form::Sub::Gen(g)) => g,
                _ => panic!("generator expected"),
            },
            _ => panic!("generator expected"),
        }
    }

    fn select_row(t: &mut Tui, id: &str) {
        while generator(t).d.rows[generator(t).d.sel].id != id {
            press(t, KeyCode::Down);
        }
    }

    #[test]
    fn generator_modes_presets_settings_history() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(140, 45)).unwrap();

        press(&mut t, KeyCode::Char('p'));
        assert_eq!(generator(&t).value.chars().count(), 20);
        select_row(&mut t, "length");
        typ(&mut t, "32");
        assert_eq!(generator(&t).value.chars().count(), 32);
        select_row(&mut t, "symbols");
        press(&mut t, KeyCode::Left);
        assert!(generator(&t).value.chars().all(|c| c.is_ascii_alphanumeric()));
        // Exactly two digits: Right turns "on" into "exactly", the count row appears.
        select_row(&mut t, "digits");
        press(&mut t, KeyCode::Right);
        select_row(&mut t, "digits_n");
        press(&mut t, KeyCode::Right);
        for _ in 0..20 {
            assert_eq!(generator(&t).value.chars().filter(char::is_ascii_digit).count(), 2);
            ctrl(&mut t, 'r');
        }
        select_row(&mut t, "digits");
        press(&mut t, KeyCode::Left);
        assert!(generator(&t).d.rows.iter().any(|r| r.id == "digits_n" && r.hidden));

        // Save the options as a preset; it shows up in the Preset row.
        press(&mut t, KeyCode::Char('s'));
        typ(&mut t, "Bank");
        press(&mut t, KeyCode::Enter);
        assert_eq!(t.st().unwrap().live_presets().len(), 1);
        let bank = screen(&mut t, &mut term);
        if std::env::var_os("RV_PRINT").is_some() {
            eprintln!("{bank}");
        }
        assert!(bank.contains("[Bank]"));
        select_row(&mut t, "length");
        press(&mut t, KeyCode::Left);
        assert_eq!(generator(&t).value.chars().count(), 31);
        select_row(&mut t, "preset");
        press(&mut t, KeyCode::Right);
        assert_eq!(generator(&t).value.chars().count(), 32, "the preset was applied");
        // f makes it the default preset: the generator opens with it from now on.
        press(&mut t, KeyCode::Char('f'));
        assert_eq!(t.st().unwrap().default_preset().map(|p| p.name.as_str()), Some("Bank"));
        press(&mut t, KeyCode::Esc);
        press(&mut t, KeyCode::Char('p'));
        assert_eq!(generator(&t).value.chars().count(), 32, "opens with the default preset");
        assert!(generator(&t).value.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(screen(&mut t, &mut term).contains("Default preset: Bank"));

        // The value is editable: typing rates the typed value, Enter copies it.
        select_row(&mut t, "value");
        for _ in 0..32 {
            press(&mut t, KeyCode::Backspace);
        }
        typ(&mut t, "password1");
        assert_eq!(generator(&t).value.as_str(), "password1");
        assert!(screen(&mut t, &mut term).contains("very weak"));
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Normal));
        assert_eq!(t.s.generator_history()[0].value, "password1");
        press(&mut t, KeyCode::Char('p'));

        // Passphrase mode via the Type row.
        select_row(&mut t, "mode");
        press(&mut t, KeyCode::Right);
        assert_eq!(generator(&t).mode, generate::GenMode::Passphrase);
        assert_eq!(generator(&t).value.split('-').count(), 6);

        // Email mode: settings store the address, then plus addresses use it.
        press(&mut t, KeyCode::Right);
        press(&mut t, KeyCode::Right);
        assert_eq!(generator(&t).mode, generate::GenMode::Email);
        press(&mut t, KeyCode::Char('o'));
        typ(&mut t, "alice@example.org");
        press(&mut t, KeyCode::Tab);
        typ(&mut t, "mail.example.org");
        press(&mut t, KeyCode::Enter);
        assert_eq!(t.st().unwrap().prefs.val.emails, ["alice@example.org"]);
        select_row(&mut t, "site");
        typ(&mut t, "github");
        assert_eq!(generator(&t).value.as_str(), "alice+github@example.org");
        let shown = screen(&mut t, &mut term);
        if std::env::var_os("RV_PRINT").is_some() {
            eprintln!("{shown}");
        }
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Normal));
        assert_eq!(t.s.generator_history()[0].value, "alice+github@example.org");

        // History: listed masked, revealed with v, cleared with x + y.
        press(&mut t, KeyCode::Char('p'));
        press(&mut t, KeyCode::Char('h'));
        let h = screen(&mut t, &mut term);
        assert!(h.contains("Generator history") && h.contains("email") && !h.contains("alice+github"), "{h}");
        press(&mut t, KeyCode::Char('v'));
        assert!(screen(&mut t, &mut term).contains("alice+github@example.org"));
        press(&mut t, KeyCode::Char('x'));
        press(&mut t, KeyCode::Char('y'));
        assert!(t.s.generator_history().is_empty());
        press(&mut t, KeyCode::Esc);
        press(&mut t, KeyCode::Esc);
        assert!(matches!(t.mode, Mode::Normal));

        // Usernames from a Login form: Ctrl+G on the username row, Enter inserts.
        press(&mut t, KeyCode::Char('n'));
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "Forum");
        press(&mut t, KeyCode::Tab);
        ctrl(&mut t, 'g');
        assert_eq!(generator(&t).mode, generate::GenMode::Username);
        select_row(&mut t, "udigits");
        press(&mut t, KeyCode::Backspace);
        typ(&mut t, "5");
        let tail = generator(&t).value.chars().rev().take_while(char::is_ascii_digit).count();
        assert!(tail >= 5, "{}", generator(&t).value.as_str());
        let name = generator(&t).value.to_string();
        press(&mut t, KeyCode::Enter);
        assert_eq!(form(&t).value("username"), name);
    }

    #[test]
    fn tags_picker_new_tag_and_manager() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();
        let tags_row = |t: &mut Tui| {
            while form(t).rows[form(t).sel].role != form::Role::Tags {
                press(t, KeyCode::Tab);
            }
        };

        // Typing on the Tags row opens the picker; an unknown name offers "new tag".
        press(&mut t, KeyCode::Char('n'));
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "GitHub");
        tags_row(&mut t);
        typ(&mut t, "work");
        assert!(screen(&mut t, &mut term).contains("+ New tag \"work\""));
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Tab);
        let Mode::Form(f) = &t.mode else { panic!() };
        let Some(form::Sub::Tags(p)) = &f.sub else { panic!("picker") };
        let first = p.new_tag.as_ref().unwrap().color("color");
        press(&mut t, KeyCode::Right);
        press(&mut t, KeyCode::Enter);
        assert_eq!(form(&t).tags, ["work"]);
        press(&mut t, KeyCode::Esc);
        ctrl(&mut t, 's');
        assert!(matches!(t.mode, Mode::Normal));
        let st = t.st().unwrap();
        let color = st.live_tags()[0].1.color.clone();
        assert_ne!(color, first, "the color picked in the dialog is used");

        // A second item picks the existing tag from the list.
        press(&mut t, KeyCode::Char('n'));
        press(&mut t, KeyCode::Down);
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "Diary");
        tags_row(&mut t);
        press(&mut t, KeyCode::Enter);
        let picker = screen(&mut t, &mut term);
        assert!(picker.contains("[ ] ● work"), "{picker}");
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Esc);
        ctrl(&mut t, 's');
        let main = screen(&mut t, &mut term);
        assert_eq!(main.matches(" work ").count(), 3, "chips in both list rows and the detail view: {main}");

        // Ctrl+E in the form's tag list renames a tag of the vault, and one made in the form.
        press(&mut t, KeyCode::Char('e'));
        tags_row(&mut t);
        press(&mut t, KeyCode::Enter);
        ctrl(&mut t, 'e');
        typ(&mut t, "s");
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Enter);
        assert_eq!(t.st().unwrap().live_tags()[0].1.name, "works");
        assert_eq!(form(&t).tags, ["works"]);
        typ(&mut t, "home");
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Enter);
        // "home" is selected after its creation (sorted first); rename it before saving.
        let Mode::Form(f) = &t.mode else { panic!() };
        let Some(form::Sub::Tags(p)) = &f.sub else { panic!("picker") };
        assert!(p.new_tag.is_none());
        ctrl(&mut t, 'e');
        typ(&mut t, "2");
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Enter);
        assert!(form(&t).tags.iter().any(|x| x == "home2"), "{:?}", form(&t).tags);
        press(&mut t, KeyCode::Esc);
        ctrl(&mut t, 's');
        let names: Vec<String> = t.st().unwrap().live_tags().iter().map(|x| x.1.name.clone()).collect();
        assert!(names.contains(&"home2".to_string()) && names.contains(&"works".to_string()), "{names:?}");
        t.s.edit(|st, c| {
            st.update_tag(c, "works", Some("work"), None)?;
            st.remove_tag(c, "home2")
        })
        .unwrap();
        t.refresh();

        // Tag manager: rename, show its items, delete.
        press(&mut t, KeyCode::Char('T'));
        assert!(screen(&mut t, &mut term).contains("2 items"));
        press(&mut t, KeyCode::Char('e'));
        for _ in 0..4 {
            press(&mut t, KeyCode::Backspace);
        }
        typ(&mut t, "job");
        press(&mut t, KeyCode::Enter);
        press(&mut t, KeyCode::Enter);
        assert_eq!(t.st().unwrap().live_tags()[0].1.name, "job");
        assert_eq!(t.st().unwrap().live_tags()[0].1.color, color, "color kept");
        let a = t.ids.len();
        t.s.edit(|st, c| st.add_item(c, "note", "Untagged")).unwrap();
        t.refresh();
        assert_eq!(t.ids.len(), a + 1);
        press(&mut t, KeyCode::Enter);
        assert_eq!(t.ids.len(), 2, "only the tagged items");
        assert!(screen(&mut t, &mut term).contains("#job (Esc: all)"));
        press(&mut t, KeyCode::Esc);
        assert_eq!(t.ids.len(), 3);
        press(&mut t, KeyCode::Char('T'));
        press(&mut t, KeyCode::Char('d'));
        press(&mut t, KeyCode::Char('y'));
        assert!(t.st().unwrap().live_tags().is_empty());
    }

    #[test]
    fn custom_item_types() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();

        // n → "+ New item type…" → name and two fields, the second hidden.
        press(&mut t, KeyCode::Char('n'));
        let builtin = rootvault_core::templates::TEMPLATES.len();
        for _ in 0..builtin {
            press(&mut t, KeyCode::Down);
        }
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "Wifi");
        press(&mut t, KeyCode::Down);
        typ(&mut t, "SSID");
        press(&mut t, KeyCode::Down);
        press(&mut t, KeyCode::Enter);
        typ(&mut t, "Pasword");
        // ←→ move the cursor in the label; Ctrl+T changes the kind.
        for _ in 0..4 {
            press(&mut t, KeyCode::Left);
        }
        typ(&mut t, "s");
        ctrl(&mut t, 't');
        let editor = screen(&mut t, &mut term);
        if std::env::var_os("RV_PRINT").is_some() {
            eprintln!("{editor}");
        }
        assert!(editor.contains("New item type") && editor.contains("Password") && editor.contains("◂ hidden ▸"), "{editor}");
        ctrl(&mut t, 's');
        let picker = screen(&mut t, &mut term);
        assert!(picker.contains("> Wifi  custom"), "{picker}");

        // Enter creates an item of the new type.
        press(&mut t, KeyCode::Enter);
        assert_eq!(form(&t).type_name, "Wifi");
        typ(&mut t, "Home");
        press(&mut t, KeyCode::Tab);
        typ(&mut t, "homenet");
        press(&mut t, KeyCode::Tab);
        typ(&mut t, "secret-pw");
        press(&mut t, KeyCode::Enter);
        let main = screen(&mut t, &mut term);
        assert!(main.contains("Wifi · ") && main.contains("homenet") && !main.contains("secret-pw"), "{main}");

        // Edit the type: one more field. Built-in types stay as they are.
        press(&mut t, KeyCode::Char('n'));
        assert!(matches!(&t.mode, Mode::Types(p) if p.sel == 0));
        press(&mut t, KeyCode::Char('e'));
        assert!(t.status.contains("built-in"));
        for _ in 0..builtin {
            press(&mut t, KeyCode::Down);
        }
        press(&mut t, KeyCode::Char('e'));
        ctrl(&mut t, 'n');
        typ(&mut t, "Band");
        // Down past "+ Add field": the password check for Watchtower.
        assert_eq!(t.st().unwrap().audit(0).passwords, 1);
        press(&mut t, KeyCode::Down);
        press(&mut t, KeyCode::Down);
        assert!(screen(&mut t, &mut term).contains("> Check passwords  ◂ yes ▸"));
        press(&mut t, KeyCode::Enter);
        assert!(screen(&mut t, &mut term).contains("> Check passwords  ◂ no ▸"));
        ctrl(&mut t, 's');
        let wifi = t.st().unwrap().all_templates().into_iter().find(|x| x.name == "Wifi").unwrap();
        assert_eq!(wifi.fields.iter().map(|f| f.label.as_str()).collect::<Vec<_>>(), ["SSID", "Password", "Band"]);
        assert_eq!(wifi.fields[1].kind, FieldKind::Secret);
        assert!(!wifi.check_passwords);
        assert_eq!(t.st().unwrap().audit(0).passwords, 0);

        // Delete it: the item keeps its fields and its type name.
        press(&mut t, KeyCode::Char('d'));
        press(&mut t, KeyCode::Char('y'));
        press(&mut t, KeyCode::Esc);
        assert_eq!(t.st().unwrap().all_templates().len(), builtin);
        let main = screen(&mut t, &mut term);
        assert!(main.contains("Wifi · ") && main.contains("homenet"), "{main}");
    }

    /// Move to `row` of the security popup with the arrow keys, choose it with Enter and
    /// answer its prompt.
    fn choose(t: &mut Tui, row: usize, inputs: &[&str]) {
        let Mode::Security(sel) = t.mode else { panic!("security popup expected; status {:?}", t.status) };
        for _ in row..sel {
            press(t, KeyCode::Up);
        }
        for _ in sel..row {
            press(t, KeyCode::Down);
        }
        assert!(matches!(t.mode, Mode::Security(r) if r == row));
        press(t, KeyCode::Enter);
        enter(t, inputs);
    }

    /// Type into the open prompt, Enter after each input.
    fn enter(t: &mut Tui, inputs: &[&str]) {
        for i in inputs {
            assert!(matches!(t.mode, Mode::Prompt(_)), "prompt expected; status {:?}", t.status);
            typ(t, i);
            press(t, KeyCode::Enter);
        }
    }

    /// Title and error of the open prompt.
    fn asking(t: &Tui) -> (String, Option<String>) {
        let Mode::Prompt(p) = &t.mode else { panic!("no prompt; status {:?}", t.status) };
        (p.title().to_string(), p.error.clone())
    }

    #[test]
    fn security_unlock_secret_master_password_tpm() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        t.tpm = rootvault_core::tpm::Access::Absent;
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();

        press(&mut t, KeyCode::Char('S'));
        let pop = screen(&mut t, &mut term);
        if std::env::var_os("RV_PRINT").is_some() {
            eprintln!("{pop}");
        }
        let no_tpm = "this device has no TPM";
        assert!(pop.contains("a separate unlock secret") && pop.contains(no_tpm), "{pop}");
        assert!(pop.contains("> Bind the keystore to the TPM") && pop.contains("↑/↓ select"), "{pop}");
        // The selection stops at both ends.
        press(&mut t, KeyCode::Up);
        assert!(matches!(t.mode, Mode::Security(security::TPM)));
        for _ in 0..6 {
            press(&mut t, KeyCode::Char('j'));
        }
        assert!(matches!(t.mode, Mode::Security(security::TRAVEL)));
        assert!(screen(&mut t, &mut term).contains("> Travel Mode"));
        for _ in 0..4 {
            press(&mut t, KeyCode::Char('k'));
        }
        // Without a TPM, choosing the TPM row only explains why.
        choose(&mut t, security::TPM, &[]);
        assert!(t.status.contains(no_tpm), "{}", t.status);
        assert!(matches!(t.mode, Mode::Security(security::TPM)));

        // The master password becomes the unlock secret (checked against the chain). A
        // wrong one keeps the prompt open, with the error shown in it.
        choose(&mut t, security::LINK_MASTER, &["wrong"]);
        assert_eq!(asking(&t).1.as_deref(), Some("wrong master password, try again"));
        assert!(screen(&mut t, &mut term).contains("wrong master password, try again"));
        t.inst.verify_unlock_secret(b"u").unwrap();
        enter(&mut t, &["pw"]);
        assert!(matches!(t.mode, Mode::Security(security::LINK_MASTER)), "back in the popup, same row");
        assert!(screen(&mut t, &mut term).contains("the master password of \"Personal\""));
        t.inst.verify_unlock_secret(b"pw").unwrap();

        // A wrong current master password is refused before the new one is asked for.
        choose(&mut t, security::CHANGE_MASTER, &["nope"]);
        assert_eq!(asking(&t), ("Change the master password: enter the CURRENT master password".into(), Some("wrong master password, try again".into())));
        press(&mut t, KeyCode::Esc);
        assert!(matches!(t.mode, Mode::Security(security::CHANGE_MASTER)));
        // A new master password; the unlock secret follows it. Differing entries ask again
        // for the new one, not for the current one.
        choose(&mut t, security::CHANGE_MASTER, &["pw"]);
        assert_eq!(asking(&t), ("Choose the new master password".into(), None));
        enter(&mut t, &["pw2", "pw9"]);
        assert_eq!(asking(&t), ("Choose the new master password".into(), Some("the two entries differ, choose the new one again".into())));
        enter(&mut t, &["", ""]);
        assert_eq!(asking(&t).1.as_deref(), Some("the new secret must not be empty"));
        enter(&mut t, &["pw2", "pw2"]);
        assert!(t.status.contains("now unlocks with the new one"), "{}", t.status);
        t.inst.verify_unlock_secret(b"pw2").unwrap();
        t.s.verify_master_password(b"pw2").unwrap();

        // A separate secret, only with the current one, which is checked first.
        choose(&mut t, security::NEW_UNLOCK, &["nope"]);
        assert_eq!(asking(&t), ("New unlock secret: enter the CURRENT unlock secret".into(), Some("wrong unlock secret, try again".into())));
        enter(&mut t, &["pw2"]);
        assert_eq!(asking(&t), ("Choose the new unlock secret".into(), None));
        enter(&mut t, &["sep", "sep"]);
        t.inst.verify_unlock_secret(b"sep").unwrap();
        assert!(screen(&mut t, &mut term).contains("a separate unlock secret"));

        // A master password change elsewhere leaves the link outdated: badge, and the popup
        // opens on the row that fixes it.
        choose(&mut t, security::LINK_MASTER, &["pw2"]);
        press(&mut t, KeyCode::Esc);
        t.s.change_master_password(b"pw2", b"pw3").unwrap();
        t.sync();
        assert!(screen(&mut t, &mut term).contains("old unlock password: S"));
        press(&mut t, KeyCode::Char('S'));
        assert!(screen(&mut t, &mut term).contains("still unlocks"));
        assert!(matches!(t.mode, Mode::Security(security::LINK_MASTER)));
        press(&mut t, KeyCode::Enter);
        enter(&mut t, &["pw3"]);
        assert!(!t.unlock_outdated);
        t.inst.verify_unlock_secret(b"pw3").unwrap();
    }

    /// Needs a real TPM (on Windows also `ROOTVAULT_TEST_TPM=1`):
    /// `echo 'cargo test -p rootvault-tui -- --ignored tpm_' | newgrp tss`
    #[test]
    #[ignore]
    fn tpm_toggle_in_security_popup() {
        if cfg!(windows) && std::env::var_os("ROOTVAULT_TEST_TPM").is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        assert_eq!(t.tpm, rootvault_core::tpm::Access::Ready, "run in the tss group");
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();
        assert!(screen(&mut t, &mut term).contains("TPM off: S"));
        press(&mut t, KeyCode::Char('S'));
        choose(&mut t, security::TPM, &["wrong"]);
        assert_eq!(asking(&t).1.as_deref(), Some("wrong unlock secret, try again"));
        assert!(!t.inst.is_tpm_bound());
        enter(&mut t, &["u"]);
        assert!(t.inst.is_tpm_bound(), "{}", t.status);
        t.inst.verify_unlock_secret(b"u").unwrap();
        press(&mut t, KeyCode::Esc);
        assert!(screen(&mut t, &mut term).contains(" TPM "));
        press(&mut t, KeyCode::Char('S'));
        assert!(screen(&mut t, &mut term).contains("> Release the TPM binding"));
        choose(&mut t, security::TPM, &["u"]);
        assert!(!t.inst.is_tpm_bound());
    }

    fn set_text(t: &mut Tui, id: &str, v: &str) {
        let Mode::Dialog(d, _) = &mut t.mode else { panic!("no dialog") };
        d.rows.iter_mut().find(|r| r.id == id).unwrap().input = crate::ui::Input::Text(v.into());
    }

    #[test]
    fn clear_after_zero_and_huge_mean_never() {
        assert!(clear_at(Duration::ZERO).is_none());
        assert!(clear_at(Duration::from_secs(u64::MAX)).is_none(), "no overflow panic");
        assert!(clear_at(Duration::from_secs(30)).is_some());
    }

    #[test]
    fn autofill_rule_dialog() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let mut s = inst.create_vault(&dir.path().join("a"), "A", "Laptop", b"pw").unwrap();
        let id = s
            .edit(|st, c| {
                let id = st.add_item(c, "login", "Mail")?;
                let h = c.tick();
                let f = rootvault_core::model::Field { kind: FieldKind::Url, label: "Website".into(), order: 3, value: "https://mail.example.org/login".into() };
                st.items.get_mut(&id).unwrap().set_field("url", f, h);
                Ok(id)
            })
            .unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        t.sync();
        let mut term = Terminal::new(TestBackend::new(140, 40)).unwrap();
        let rule = |t: &Tui| rootvault_core::autofill::RuleChoice::of(&t.st().unwrap().items[&id]);
        let shown = screen(&mut t, &mut term);
        assert!(shown.contains("Offered on example.org and its subdomains"), "{shown}");

        press(&mut t, KeyCode::Char('o'));
        let shown = screen(&mut t, &mut term);
        assert!(shown.contains("Where to offer this login") && shown.contains("[domain]"), "{shown}");
        assert!(!shown.contains("Address or pattern"), "domain takes no pattern");
        // → host, → exact: the pattern row appears; empty means the login's website.
        press(&mut t, KeyCode::Right);
        press(&mut t, KeyCode::Right);
        let shown = screen(&mut t, &mut term);
        assert!(shown.contains("Address or pattern") && shown.contains("Empty: the login's website"), "{shown}");
        // → prefix, then a pattern; an invalid regex is refused with the reason.
        press(&mut t, KeyCode::Right);
        press(&mut t, KeyCode::Right);
        press(&mut t, KeyCode::Tab);
        typ(&mut t, "(");
        assert!(screen(&mut t, &mut term).contains("not a valid regular expression"));
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Dialog(..)), "not saved");
        assert_eq!(rule(&t), rootvault_core::autofill::RuleChoice::Domain);
        press(&mut t, KeyCode::Backspace);
        typ(&mut t, "https://mail\\.example\\.org/.*");
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Normal));
        assert_eq!(rule(&t), rootvault_core::autofill::RuleChoice::Regex);
        assert!(screen(&mut t, &mut term).contains("Offered on addresses that match https://mail"));

        // Esc changes nothing; never hides the pattern again.
        press(&mut t, KeyCode::Char('o'));
        press(&mut t, KeyCode::Right);
        press(&mut t, KeyCode::Esc);
        assert_eq!(rule(&t), rootvault_core::autofill::RuleChoice::Regex);
        press(&mut t, KeyCode::Char('o'));
        press(&mut t, KeyCode::Right);
        press(&mut t, KeyCode::Enter);
        assert_eq!(rule(&t), rootvault_core::autofill::RuleChoice::Never);
        assert!(t.st().unwrap().items[&id].page_rule().is_none());
        assert!(screen(&mut t, &mut term).contains("Never offered"));
    }

    #[test]
    fn paper_backup() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = Installation::setup(&Home::new(dir.path().join("a")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        t.offer_paper();
        let mut term = Terminal::new(TestBackend::new(120, 40)).unwrap();
        assert!(screen(&mut t, &mut term).contains("Print one now?"));
        press(&mut t, KeyCode::Char('n'));
        assert!(matches!(t.mode, Mode::Normal));
        t.offer_paper();
        press(&mut t, KeyCode::Char('y'));
        let shown = screen(&mut t, &mut term);
        assert!(shown.contains("also needs your current master password") && shown.contains("in a folder on this device"), "{shown}");
        press(&mut t, KeyCode::Tab);
        press(&mut t, KeyCode::Char(' '));
        assert!(screen(&mut t, &mut term).contains("can read every entry"));
        press(&mut t, KeyCode::Char(' '));

        let submit = |t: &mut Tui| {
            t.key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
            t.run_pending();
        };
        let file = dir.path().join("sheet.pdf");
        if let Mode::Dialog(d, _) = &mut t.mode {
            let row = d.rows.iter_mut().find(|r| r.id == "target").unwrap();
            row.input = crate::ui::Input::Choice { opts: vec!["print".into(), "save a PDF".into()], sel: 1 };
        }
        set_text(&mut t, "file", file.to_str().unwrap());
        submit(&mut t);
        let Mode::Dialog(d, _) = &mut t.mode else { panic!("dialog expected") };
        assert_eq!(d.error.as_deref(), Some("Wrong master password."));
        d.rows.iter_mut().find(|r| r.id == "master").unwrap().input = crate::ui::Input::Secret(Zeroizing::new("pw".into()));
        submit(&mut t);
        assert!(matches!(t.mode, Mode::Paper(_)), "{}", t.status);
        let shown = screen(&mut t, &mut term);
        assert!(shown.contains("shown only now") && shown.contains("Remember the master password"), "{shown}");
        assert!(std::fs::read(&file).unwrap().starts_with(b"%PDF"));
        typ(&mut t, "ABC");
        press(&mut t, KeyCode::Enter);
        assert!(screen(&mut t, &mut term).contains("20 characters"));
        press(&mut t, KeyCode::Esc);
        assert!(screen(&mut t, &mut term).contains("never shown again"));
        press(&mut t, KeyCode::Esc);
        assert!(matches!(t.mode, Mode::Devices(_)));
        assert!(screen(&mut t, &mut term).contains("paper backup, needs the sheet"));
    }

    #[test]
    fn approve_request_file_in_devices() {
        let dir = tempfile::tempdir().unwrap();
        let p = KdfProfile::insecure_test();
        let mut inst = Installation::setup(&Home::new(dir.path().join("a")), b"u", p).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut inst_b = Installation::setup(&Home::new(dir.path().join("b")), b"u", p).unwrap();
        let (b, request, code) = inst_b.begin_join_file("Phone").unwrap();
        let (req_path, out) = (dir.path().join("request.txt"), dir.path().join("signin.txt"));
        std::fs::write(&req_path, request).unwrap();

        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
        press(&mut t, KeyCode::Char('D'));
        press(&mut t, KeyCode::Char('f'));
        assert!(screen(&mut t, &mut term).contains("Approve a request file"));
        set_text(&mut t, "request", req_path.to_str().unwrap());
        set_text(&mut t, "out", out.to_str().unwrap());
        t.key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
        let Mode::FileCode(r) = &t.mode else { panic!("code expected, status {:?}", t.status) };
        assert_eq!(r.code, code);
        assert!(screen(&mut t, &mut term).contains(&code.letters));
        // A file can appear between choosing the path and confirming the code.
        std::fs::write(&out, b"existing output").unwrap();
        press(&mut t, KeyCode::Char('y'));
        typ(&mut t, "pw");
        press(&mut t, KeyCode::Enter);
        assert!(t.status.contains("Retry approval with the same request file"), "{}", t.status);
        assert_eq!(std::fs::read(&out).unwrap(), b"existing output");
        assert_eq!(t.s.members().unwrap().len(), 2);

        std::fs::remove_file(&out).unwrap();
        press(&mut t, KeyCode::Char('D'));
        press(&mut t, KeyCode::Char('f'));
        set_text(&mut t, "request", req_path.to_str().unwrap());
        set_text(&mut t, "out", out.to_str().unwrap());
        t.key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::CONTROL));
        press(&mut t, KeyCode::Char('y'));
        typ(&mut t, "pw");
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Info(..)), "{}", t.status);
        let pending = b.open_signin(&std::fs::read(&out).unwrap(), None).unwrap();
        assert!(screen(&mut t, &mut term).contains(&pending.code.letters));
        press(&mut t, KeyCode::Esc);
        assert_eq!(t.s.members().unwrap().len(), 2);
    }

    #[test]
    fn resolve_fork_in_tui() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        let p = KdfProfile::insecure_test();
        let mut inst_a = Installation::setup(&Home::new(dir.path().join("a")), b"u", p).unwrap();
        let mut a = inst_a.create_vault(&store, "Personal", "Laptop", b"pw").unwrap();
        let item = a.edit(|st, c| st.add_item(c, "note", "Archive me")).unwrap();
        let mut inst_b = Installation::setup(&Home::new(dir.path().join("b")), b"u", p).unwrap();
        let (mut b, _) = inst_b.begin_join(&store, "Phone").unwrap();
        let req = a.pending_requests().unwrap().remove(0);
        a.approve_request(&req.id, b"pw").unwrap();
        b.sync().unwrap();

        // A writes block 2; while that file is hidden from B, B writes its own block 2.
        a.change_master_password(b"pw", b"pw-a").unwrap();
        let chain = store.join("chain");
        let block_a = std::fs::read_dir(&chain).unwrap().map(|e| e.unwrap().path()).find(|p| p.file_name().unwrap().to_str().unwrap().starts_with("2-")).unwrap();
        let hidden = dir.path().join("hidden.blk");
        std::fs::rename(&block_a, &hidden).unwrap();
        b.change_master_password(b"pw", b"pw-b").unwrap();
        std::fs::rename(&hidden, &block_a).unwrap();

        let mut t = Tui::new(inst_a, a, Duration::from_secs(30));
        t.clipboard = None;
        t.sync();
        assert!(t.s.is_read_only());
        press(&mut t, KeyCode::Char('a'));
        assert!(t.status.starts_with("error:"), "{}", t.status);
        assert!(!t.st().unwrap().items[&item].archived.val);
        let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
        press(&mut t, KeyCode::Char('!'));
        let fork = t.s.alerts().iter().position(|a| a.kind == AlertKind::Fork).unwrap();
        for _ in 0..fork {
            press(&mut t, KeyCode::Down);
        }
        press(&mut t, KeyCode::Char('x'));
        let Mode::Fork(f) = &t.mode else { panic!("fork dialog expected") };
        let own = f.branches.iter().position(|b| b.author == "Laptop").unwrap();
        assert!(screen(&mut t, &mut term).contains("Resolve fork"));
        for _ in 0..own {
            press(&mut t, KeyCode::Down);
        }
        press(&mut t, KeyCode::Enter);
        assert!(matches!(t.mode, Mode::Prompt(_)));
        typ(&mut t, "pw-a");
        press(&mut t, KeyCode::Enter);
        assert!(t.status.starts_with("fork resolved"), "{}", t.status);
        assert!(!t.s.is_read_only());
        assert_eq!(t.s.height(), Some(3));
    }


    #[test]
    fn narrow_and_tiny_terminals() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let mut inst = Installation::setup(&home, b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        t.sync();
        t.status.clear();
        for (w, h) in [(160, 30), (100, 30), (60, 20), (50, 12)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            let out = screen(&mut t, &mut term);
            let last = out.lines().last().unwrap();
            assert!(last.starts_with("? help"), "{w}x{h}: {last:?}");
            assert!(last.trim_end().ends_with("q quit"), "{w}x{h}: help line cut off: {last:?}");
        }
        for (w, h) in [(49, 30), (120, 11), (20, 5)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            let out = screen(&mut t, &mut term);
            assert!(out.contains("Terminal") && out.contains("small"), "{w}x{h}: {out}");
            assert!(!out.contains("Items ("), "{w}x{h}: {out}");
        }
    }

    #[test]
    fn history_scrolls_and_stops_at_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let mut inst = Installation::setup(&home, b"u", KdfProfile::insecure_test()).unwrap();
        let mut s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        s.edit(|st, c| {
            let id = st.add_item(c, "login", "Site")?;
            for i in 0..20 {
                st.set_value(c, &id, "username", &format!("user{i:02}"), None)?;
                st.set_value(c, &id, "password", &format!("secret{i:02}"), None)?;
            }
            Ok(())
        })
        .unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        t.sync();
        let mut term = Terminal::new(TestBackend::new(100, 20)).unwrap();
        screen(&mut t, &mut term);
        press(&mut t, KeyCode::Char('h'));
        let first = screen(&mut t, &mut term);
        assert!(first.contains("History") && !first.contains("secret0") && !first.contains("secret1"), "secrets are masked: {first}");
        for _ in 0..200 {
            press(&mut t, KeyCode::Down);
        }
        let bottom = screen(&mut t, &mut term);
        assert_ne!(first, bottom, "Down scrolls");
        press(&mut t, KeyCode::Up);
        let up = screen(&mut t, &mut term);
        assert_ne!(up, bottom, "one Up moves back right away, also after pressing Down past the end");
        press(&mut t, KeyCode::Home);
        assert_eq!(screen(&mut t, &mut term), first);
        press(&mut t, KeyCode::Esc);
        assert!(matches!(t.mode, Mode::Normal));
    }
}
