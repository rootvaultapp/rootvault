//! Paper backups (Devices, `p`; design.md §16): choose, print, write down the key.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{Frame, style::Stylize, text::{Line, Span, Text}};
use rootvault_core::Error;
use rootvault_core::paper::{KeyPlace, PageSize, PaperBackup, PaperOptions, Split, StoreNote};
use zeroize::Zeroizing;

use super::{Mode, Pending, Tui};
use crate::edit::{self, Cursor};
use crate::ui::{Dialog, Row, expand, popup_fit};

const KEYS: [KeyPlace; 3] = [KeyPlace::Sheet, KeyPlace::Separate, KeyPlace::None];
const SIZES: [PageSize; 2] = [PageSize::A4, PageSize::Letter];

/// A new backup that waits to be printed and written on. Closing it forgets the key.
pub(super) struct Finished {
    backup: PaperBackup,
    size: PageSize,
    file: PathBuf,
    note: String,
    typed: Zeroizing<String>,
    cur: Cursor,
    /// Esc was pressed once.
    closing: bool,
}

fn can_print() -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("lp").is_file()))
}

/// Print over CUPS. The sheets hold secrets of their own, so never two on one paper.
fn print(pdf: &[u8]) -> Result<String, String> {
    let mut c = Command::new("lp")
        .args(["-t", "Rootvault", "-o", "sides=one-sided", "-o", "number-up=1", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start lp: {e}"))?;
    let sent = c.stdin.take().map_or(Ok(()), |mut i| i.write_all(pdf));
    let out = c.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("printing failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    sent.map_err(|e| format!("printing failed: {e}"))?;
    Ok("Sent to the printer.".into())
}

fn save(file: &Path, pdf: &[u8]) -> Result<String, String> {
    rootvault_core::export::write_file(file, pdf).map_err(|e| format!("cannot write {}: {e}", file.display()))?;
    Ok(format!("Wrote {}. Print it at actual size, then delete the file.", file.display()))
}

fn options(d: &Dialog) -> PaperOptions {
    PaperOptions {
        name: d.text("name"),
        key: KEYS[d.choice("key")],
        protect: d.check("protect"),
        split: d.check("split").then(|| Split { need: d.number("need") as u8, of: d.number("of") as u8 }),
    }
}

impl Tui {
    pub(super) fn paper_dialog(&self) -> Dialog {
        let print = can_print();
        let mut d = Dialog::new(
            "Paper backup",
            vec![
                Row::text("name", "Name in the device list", &self.s.next_paper_name()),
                Row::check("protect", "Protect with the current master password", true),
                Row::choice("key", "Handwritten key", &["on the sheet", "on a separate page", "none"], 0),
                Row::check("split", "Split over several sheets", false),
                Row::number("need", "Sheets needed to restore", 2, 2, 255),
                Row::number("of", "Sheets to print", 3, 2, 255),
                Row::choice("size", "Paper", &["A4", "Letter"], SIZES.iter().position(|s| *s == PageSize::from_env()).unwrap_or(0)),
                Row::choice("target", "Then", &["print", "save a PDF"], usize::from(!print)),
                Row::text("file", "PDF file", "~/rootvault-paper-backup.pdf"),
                Row::secret("master", "Master password"),
            ],
        )
        .width(85);
        d.set_hidden("target", !print);
        self.paper_dialog_update(&mut d);
        d
    }

    pub(super) fn paper_dialog_update(&self, d: &mut Dialog) {
        d.set_hidden("need", !d.check("split"));
        d.set_hidden("of", !d.check("split"));
        d.set_hidden("file", d.choice("target") == 0);
        d.intro = vec![
            Line::from("A printed sheet that can add a new device when all others are lost. It holds no entries."),
            Line::from(options(d).risk()).yellow(),
        ];
        if let Some(w) = StoreNote::of(&self.s.store_spec()).warning() {
            d.intro.push(Line::from(w).yellow());
        }
    }

    pub(super) fn submit_paper_dialog(&mut self, d: Box<Dialog>) -> Mode {
        self.busy = Some("Adding the backup to the vault (this takes a few seconds)…".into());
        self.pending = Some(Pending::Paper(d));
        Mode::Normal
    }

    pub(super) fn make_paper(&mut self, mut d: Box<Dialog>) -> Mode {
        let o = options(&d);
        let to_file = d.choice("target") == 1;
        let file = expand(&d.text("file"));
        // Look before a device is added that cannot be printed.
        let problem = if !to_file {
            None
        } else if file.symlink_metadata().is_ok() {
            Some(format!("{} exists; choose another file name.", file.display()))
        } else if !file.parent().is_some_and(|p| p.as_os_str().is_empty() || p.is_dir()) {
            Some(format!("{} is not in an existing folder.", file.display()))
        } else {
            None
        };
        if let Some(p) = problem {
            d.error = Some(p);
            return Mode::Dialog(d, super::DialogKind::Paper);
        }
        let backup = match self.s.create_paper(&o, d.secret("master").as_bytes()) {
            Ok(b) => b,
            Err(e) => {
                d.error = Some(if let Error::WrongPassword = e { "Wrong master password.".into() } else { e.to_string() });
                return Mode::Dialog(d, super::DialogKind::Paper);
            }
        };
        let mut f = Box::new(Finished {
            backup,
            size: SIZES[d.choice("size")],
            file,
            note: String::new(),
            typed: Zeroizing::new(String::new()),
            cur: Cursor::default(),
            closing: false,
        });
        f.put_out(to_file);
        self.status = format!("paper backup {:?} added", o.name);
        self.mark_local();
        Mode::Paper(f)
    }

    pub(super) fn key_paper(&mut self, k: KeyEvent, mut f: Box<Finished>) -> Mode {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let closing = std::mem::take(&mut f.closing);
        match k.code {
            KeyCode::Esc if closing => return Mode::Devices(0),
            KeyCode::Esc => {
                f.closing = true;
                f.note = if f.backup.key().is_some() { "The key is never shown again. " } else { "The sheet cannot be printed again. " }.to_string()
                    + "Esc once more closes. If something went wrong, remove the backup in the device list (R) and make a new one.";
            }
            KeyCode::Char('p') if ctrl && can_print() => f.put_out(false),
            KeyCode::Char('s') if ctrl => f.put_out(true),
            KeyCode::Enter if f.backup.key().is_some() => {
                f.note = match f.backup.check_key(&f.typed) {
                    Ok(()) => "Correct: what you typed is the key.".into(),
                    Err(e) => format!("{e}."),
                }
            }
            _ if f.backup.key().is_some() => {
                edit::edit(&mut f.typed, &mut f.cur, &k);
            }
            _ => {}
        }
        Mode::Paper(f)
    }

    pub(super) fn draw_paper(&self, frame: &mut Frame, f: &Finished) {
        let mut lines = Vec::new();
        if !f.note.is_empty() {
            lines.extend([Line::from(f.note.clone()).yellow(), Line::from("")]);
        }
        if let Some(k) = f.backup.key() {
            lines.push(Line::from("Key of this backup, shown only now:"));
            // With the key in view, typing it would only copy it from the screen.
            lines.push(if f.typed.is_empty() { Line::from(format!("    {k}")).bold() } else { Line::from("    hidden while you check it (empty the line to see it)").dim() });
            lines.push(Line::from(""));
        }
        for (n, step) in f.backup.next_steps().into_iter().enumerate() {
            lines.push(Line::from(format!("{}. {step}", n + 1)));
        }
        lines.push(Line::from(""));
        let mut keys = String::new();
        if f.backup.key().is_some() {
            let mut input = vec![Span::raw("Type the key from the paper to check it: ")];
            input.extend(edit::line(&f.typed, f.cur, false, true, 30));
            lines.extend([Line::from(input), Line::from("")]);
            keys.push_str("Enter check · ");
        }
        if can_print() {
            keys.push_str("Ctrl+P print again · ");
        }
        keys.push_str("Ctrl+S save as PDF · Esc close");
        lines.push(Line::from(keys).dim());
        popup_fit(frame, "Paper backup", Text::from(lines), 85);
    }
}

impl Finished {
    fn put_out(&mut self, to_file: bool) {
        let res = self.backup.pdf(self.size).map_err(|e| e.to_string()).and_then(|pdf| if to_file { save(&self.file, &pdf) } else { print(&pdf) });
        self.note = res.unwrap_or_else(|e| {
            // The next try gets a name of its own.
            if to_file && self.file.exists() {
                self.file = (2..).map(|n| self.file.with_file_name(format!("rootvault-paper-backup-{n}.pdf"))).find(|p| !p.exists()).unwrap_or_default();
            }
            e
        });
    }
}
