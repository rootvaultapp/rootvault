//! Getting into a vault with a paper backup (design.md §16): read the sheets, open them,
//! look at the vault, then add this device or copy the entries into a new vault.

use ratatui::style::Stylize;
use ratatui::text::Line;
use rootvault_core::flows::{self, PaperStep};
use rootvault_core::paper::PaperInput;
use rootvault_core::store::StoreSpec;
use rootvault_core::{Error, Session};
use zeroize::Zeroizing;

use super::Installation;
use crate::ui::{Dialog, Input, Row, expand};

#[derive(PartialEq)]
enum Stage {
    Sheets,
    Unlock,
    Store,
    Found,
}

pub struct PaperRestore {
    pub d: Dialog,
    stage: Stage,
    restore: flows::PaperRestore,
    typed: Zeroizing<String>,
    device: String,
    /// The last password that was entered, tried as the current master password.
    password: Zeroizing<String>,
}

fn set_secret(d: &mut Dialog, id: &str, value: &Zeroizing<String>) {
    if let Some(Row { input: Input::Secret(s), .. }) = d.rows.iter_mut().find(|r| r.id == id) {
        *s = value.clone();
    }
}

impl PaperRestore {
    pub fn new(device: String, password: Zeroizing<String>) -> PaperRestore {
        let mut p = PaperRestore {
            d: Dialog::new("", Vec::new()),
            stage: Stage::Sheets,
            restore: Default::default(),
            typed: Zeroizing::new(String::new()),
            device,
            password,
        };
        p.show_sheets("");
        p
    }

    /// What the wait is for.
    pub fn note(&self) -> &'static str {
        match self.stage {
            Stage::Sheets => "Reading the sheet…",
            Stage::Unlock | Stage::Store => "Opening the paper backup and reading the vault…",
            Stage::Found => "Signing a new block (this takes a few seconds)…",
        }
    }

    fn show(&mut self, step: PaperStep) {
        match step {
            PaperStep::Sheets { status } => self.show_sheets(&status),
            PaperStep::Unlock { key, password } => self.show_unlock(key, password),
            PaperStep::Store { hint, error } => self.show_store(&hint, error),
            PaperStep::Found { name, items, last_change, problem } => self.show_found(&name, items, &last_change, problem),
        }
    }

    fn show_sheets(&mut self, status: &str) {
        let n = self.typed.lines().count();
        let mut intro = vec![
            Line::from("Read the sheet from a photo, a scan or the PDF, or type the code under the QR code line by line."),
            Line::from("Capitals and spaces do not matter; mistakes show after each line.".dim()),
        ];
        if !status.is_empty() {
            intro.push(Line::from(status.to_string()).green());
            if n == 0 {
                intro.push(Line::from("When typing, lines 7 to 9 of the next sheet are enough.".dim()));
            }
        }
        if n > 0 {
            intro.push(Line::from(""));
            intro.extend(self.typed.lines().enumerate().map(|(i, l)| Line::from(format!("{}  {}  ✓", i + 1, l.to_uppercase()))));
        }
        self.d = Dialog::new(
            "Restore from a paper backup",
            vec![Row::text("file", "Picture or PDF of the sheet", ""), Row::text("line", &format!("Or type line {}", n + 1), "")],
        )
        .intro(intro)
        .width(80);
        self.d.sel = usize::from(n > 0);
        self.d.footer = "Tab/↑↓ move · Enter next/read · Esc back".into();
        self.stage = Stage::Sheets;
    }

    fn show_unlock(&mut self, key: bool, password: bool) {
        self.d = Dialog::new(
            "Restore from a paper backup",
            vec![Row::text("key", "Handwritten key", ""), Row::secret("password", "Master password")],
        )
        .intro(vec![Line::from(match (key, password) {
            (true, true) => "The sheet asks for its handwritten key and for the master password from the day it was printed.",
            (true, false) => "The sheet asks for its handwritten key.",
            _ => "The sheet asks for the master password from the day it was printed.",
        })])
        .width(80);
        self.d.set_hidden("key", !key);
        self.d.set_hidden("password", !password);
        set_secret(&mut self.d, "password", &self.password);
        self.stage = Stage::Unlock;
    }

    fn show_store(&mut self, hint: &str, error: Option<String>) {
        self.d = Dialog::new(
            "Where is the vault?",
            vec![Row::text("store", "Vault folder or address", hint), Row::text("store_user", "User name", ""), Row::secret("store_secret", "Password")],
        )
        .intro(vec![Line::from("Enter the folder or address the vault's other devices use, or a copy of the vault folder.")])
        .width(80);
        self.d.error = error;
        self.stage = Stage::Store;
        self.update();
    }

    fn show_found(&mut self, name: &str, items: usize, last_change: &str, problem: Option<String>) {
        let mut intro = vec![
            Line::from(format!("Found the vault {name:?} with {}.", flows::entries(items)).bold()),
            Line::from(format!("{last_change}. If you know of newer changes, the store holds an old copy; stop then.")),
        ];
        if let Some(p) = &problem {
            intro.push(Line::from(p.clone()).yellow());
        }
        self.d = Dialog::new(
            "Restore from a paper backup",
            vec![
                Row::choice("what", "What to do", &["add this device to the vault", "copy into a new vault"], usize::from(problem.is_some())),
                Row::text("device", "This device's name", &self.device),
                Row::secret("current", "Current master password"),
                Row::text("store", "New vault folder or address (empty)", ""),
                Row::text("store_user", "User name", ""),
                Row::secret("store_secret", "Password"),
                Row::text("name", "Name of the new vault", name),
                Row::secret("master", "New master password"),
                Row::secret("master2", "Repeat it"),
            ],
        )
        .intro(intro)
        .width(85);
        set_secret(&mut self.d, "current", &self.password);
        self.stage = Stage::Found;
        self.update();
    }

    /// Show the rows that apply.
    pub fn update(&mut self) {
        let copy = self.stage == Stage::Found && self.d.choice("what") == 1;
        if self.stage == Stage::Found {
            self.d.set_hidden("current", copy);
            for id in ["store", "name", "master", "master2"] {
                self.d.set_hidden(id, !copy);
            }
        }
        if copy || self.stage == Stage::Store {
            crate::view::store_dialog_update(&mut self.d);
        } else {
            self.d.set_hidden("store_user", true);
            self.d.set_hidden("store_secret", true);
        }
    }

    fn form_store(&self) -> Result<StoreSpec, Error> {
        flows::store_from_form(&self.d.text("store"), &self.d.text("store_user"), &self.d.secret("store_secret"))
    }

    /// Do what the current dialog asks for; `Some` when the vault is open.
    pub fn submit(&mut self, app: &mut Installation, unlock: &[u8]) -> Option<(Session, String)> {
        match self.try_submit(app, unlock) {
            Ok(done) => done,
            Err(e) => {
                self.d.error = Some(match e {
                    Error::Invalid(m) => m,
                    e => e.to_string(),
                });
                None
            }
        }
    }

    fn try_submit(&mut self, app: &mut Installation, unlock: &[u8]) -> Result<Option<(Session, String)>, Error> {
        let step = match self.stage {
            Stage::Sheets => {
                let (file, line) = (self.d.text("file"), self.d.text("line"));
                if PaperInput::is_paper_qr(&line) {
                    self.restore.input.add(&line)?;
                } else if !line.is_empty() {
                    let typed = Zeroizing::new(format!("{}{line}\n", *self.typed));
                    let missing = PaperInput::missing_lines(&typed)?;
                    self.typed = typed;
                    if missing == 0 {
                        let all = std::mem::take(&mut self.typed);
                        if let Err(e) = self.restore.input.add(&all) {
                            self.show_sheets("");
                            return Err(e);
                        }
                    }
                } else if !file.is_empty() {
                    self.restore.input.add_file(&expand(&file))?;
                } else {
                    return Err(Error::invalid("Enter a file or type the code."));
                }
                self.restore.next(app)?
            }
            Stage::Unlock => {
                let password = self.d.secret("password");
                let step = self.restore.unlock(app, &Zeroizing::new(self.d.text("key")), password.as_bytes())?;
                if !password.is_empty() {
                    self.password = password;
                }
                step
            }
            Stage::Store => self.restore.reach(app, &self.form_store()?)?,
            Stage::Found => return self.finish(app, unlock).map(Some),
        };
        self.show(step);
        Ok(None)
    }

    fn finish(&mut self, app: &mut Installation, unlock: &[u8]) -> Result<(Session, String), Error> {
        let device = self.d.text("device");
        if self.d.choice("what") == 0 {
            return self.restore.join(app, &device, self.d.secret("current").as_bytes(), unlock);
        }
        let master = self.d.secret("master");
        if master != self.d.secret("master2") {
            return Err(Error::invalid("The master passwords differ."));
        }
        let spec = self.form_store()?;
        self.restore.copy(app, &spec, &self.d.text("name"), &device, master.as_bytes(), unlock)
    }
}
