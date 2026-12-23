//! Export (`E`) and import (`I`), design.md §11.

use ratatui::{style::Stylize, text::Line};
use rootvault_core::Error;
use rootvault_core::export::{self, ExportFormat};
use zeroize::Zeroizing;

use super::{Action, DialogKind, Mode, Pending, Tui};
use crate::ui::{Dialog, Row, expand, fmt_time};

const FORMATS: [ExportFormat; 3] = [ExportFormat::Encrypted, ExportFormat::Json, ExportFormat::Csv];
const FORMAT_NAMES: [&str; 3] = ["encrypted (.rootvault)", "JSON, not encrypted", "CSV, not encrypted"];

impl Tui {
    /// Tag names of the open vault, sorted.
    fn tag_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.st().map(|st| st.tags.values().filter_map(|r| r.val.as_ref().map(|t| t.name.clone())).collect()).unwrap_or_default();
        v.sort_by_key(|n| n.to_lowercase());
        v
    }

    pub(super) fn export_dialog(&self) -> Dialog {
        let tags = self.tag_names();
        let mut opts = vec!["any"];
        opts.extend(tags.iter().map(String::as_str));
        let current = self.tag_filter.as_deref().and_then(|id| self.st().and_then(|st| st.tag_name(id)));
        let tag_sel = current.and_then(|n| tags.iter().position(|t| t == n)).map_or(0, |i| i + 1);
        let date = fmt_time(rootvault_core::hlc::now_millis()).chars().take(10).collect::<String>();
        let mut d = Dialog::new(
            "Export",
            vec![
                Row::text("query", "Only items matching (empty = all)", &self.query),
                Row::choice("tag", "Only items with the tag", &opts, tag_sel),
                Row::choice("format", "Format", &FORMAT_NAMES, 0),
                Row::text("file", "File", &format!("~/rootvault-{date}.rootvault")),
                Row::secret("pass", "Passphrase for the file"),
                Row::secret("pass2", "Repeat the passphrase"),
            ],
        )
        .intro(vec![
            Line::from(format!("Export items of {:?}; items in the trash, history and conflict markers stay out.", self.s.name())),
            Line::from("The encrypted file can be kept as a backup and imported again with I.".dim()),
        ])
        .width(80);
        d.footer = "Tab/↑↓ move · ←→/Space change · Enter next/export · Ctrl+R show · Esc cancel".into();
        d
    }

    /// The format changed: show the passphrase rows only for the encrypted container and
    /// switch the file name ending.
    pub(super) fn export_dialog_update(d: &mut Dialog) {
        let format = FORMATS[d.choice("format").min(FORMATS.len() - 1)];
        let encrypted = format == ExportFormat::Encrypted;
        d.set_hidden("pass", !encrypted);
        d.set_hidden("pass2", !encrypted);
        let file = d.text("file");
        for f in FORMATS {
            if let Some(stem) = file.strip_suffix(&format!(".{}", f.extension())) {
                if f != format {
                    d.set_text("file", &format!("{stem}.{}", format.extension()));
                }
                break;
            }
        }
        d.set_label("format", if encrypted { "Format" } else { "Format (the file holds your passwords in plain text)" });
    }

    pub(super) fn import_dialog(&self) -> Dialog {
        let mut d = Dialog::new("Import", vec![Row::text("file", "File", "~/"), Row::secret("pass", "Passphrase of the export")])
            .intro(vec![
                Line::from(format!("Import into {:?}: a Rootvault export, Bitwarden (JSON or CSV),", self.s.name())),
                Line::from("KeePass 2 XML or KeePassXC CSV. The format is recognized from the content."),
                Line::from("Items equal to one already in the vault are skipped.".dim()),
            ])
            .width(80);
        d.set_hidden("pass", true);
        d
    }

    pub(super) fn submit_transfer_dialog(&mut self, d: &mut Dialog, kind: DialogKind) -> Result<Mode, String> {
        let file = d.text("file");
        if file.is_empty() || file.ends_with('/') {
            return Err("Enter a file name.".into());
        }
        let path = expand(&file);
        match kind {
            DialogKind::Export => {
                let format = FORMATS[d.choice("format").min(FORMATS.len() - 1)];
                if path.exists() {
                    return Err(format!("{} exists; choose another name.", path.display()));
                }
                let mut inputs = Vec::new();
                if format == ExportFormat::Encrypted {
                    if d.secret("pass").is_empty() {
                        return Err("Choose a passphrase for the file.".into());
                    }
                    if d.secret("pass") != d.secret("pass2") {
                        return Err("The passphrases differ.".into());
                    }
                    inputs.push(d.secret("pass"));
                }
                let tags = self.tag_names();
                let tag = d.choice("tag").checked_sub(1).and_then(|i| tags.get(i).cloned());
                let action = Action::Export { query: d.text("query"), tag, format, path };
                self.queue(action, inputs, if format == ExportFormat::Encrypted { "Encrypting the export…" } else { "Exporting…" });
            }
            DialogKind::Import => {
                let bytes = std::fs::read(&path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
                if export::is_encrypted(&bytes) && d.secret("pass").is_empty() {
                    d.set_hidden("pass", false);
                    d.sel = 1;
                    return Err("This export is encrypted: enter its passphrase.".into());
                }
                self.queue(Action::Import(path), vec![d.secret("pass")], "Importing…");
            }
            _ => unreachable!("not a transfer dialog"),
        }
        Ok(Mode::Normal)
    }

    fn queue(&mut self, action: Action, inputs: Vec<Zeroizing<String>>, note: &str) {
        self.busy = Some(note.into());
        self.pending = Some(Pending::Run(action, inputs));
    }

    /// Run an export or import; returns the status message.
    pub(super) fn perform_transfer(&mut self, action: Action, inputs: &[Zeroizing<String>]) -> rootvault_core::Result<String> {
        match action {
            Action::Export { query, tag, format, path } => {
                let pass = inputs.first().map(|p| p.as_bytes());
                let (bytes, r) = self.s.export(&query, tag.as_deref(), format, pass)?;
                export::write_file(&path, &bytes)?;
                let mut lines = vec![Line::from(format!("{} item(s) written to {}.", r.items, path.display()))];
                if r.dropped_fields > 0 {
                    lines.push(Line::from(format!("{} field(s) do not fit the CSV columns and were left out.", r.dropped_fields)));
                }
                if r.formula_cells > 0 {
                    lines.push(Line::from(format!(
                        "{} value(s) start with = + - or @: a spreadsheet may run them as formulas. Import the file with all columns as text.",
                        r.formula_cells
                    )));
                }
                if format == ExportFormat::Encrypted {
                    lines.push(Line::from("The file is encrypted with the passphrase you chose.".dim()));
                } else {
                    lines.push(Line::from(""));
                    lines.push(Line::from("This file is NOT encrypted and holds your passwords.".yellow().bold()));
                    lines.push(Line::from("Only you can read it (mode 0600); delete it when you no longer need it.".yellow()));
                }
                lines.push(Line::from(""));
                lines.push(Line::from("Any key closes this window.".dim()));
                self.mode = Mode::Info("Exported".into(), lines);
                Ok(format!("exported {} item(s)", r.items))
            }
            Action::Import(path) => {
                let bytes = Zeroizing::new(std::fs::read(&path)?);
                let pass = inputs.first().filter(|p| !p.is_empty()).map(|p| p.as_bytes());
                let (file, source) = export::read(&bytes, pass).map_err(|e| match e {
                    Error::WrongPassword => Error::invalid("wrong passphrase"),
                    e => e,
                })?;
                let r = self.s.import(&file)?;
                let mut lines = vec![
                    Line::from(format!("Read {} item(s) from a {}.", file.items.len(), source.name())),
                    Line::from(format!("Added {}; skipped {} already in the vault.", r.added, r.duplicates)),
                ];
                if r.new_tags + r.new_types > 0 {
                    lines.push(Line::from(format!("New: {} tag(s), {} item type(s).", r.new_tags, r.new_types)));
                }
                if r.adjusted > 0 {
                    lines.push(Line::from(format!("{} value(s) could not be stored as given and became text fields.", r.adjusted)));
                }
                lines.push(Line::from(""));
                lines.push(Line::from("Any key closes this window.".dim()));
                self.mode = Mode::Info("Imported".into(), lines);
                Ok(format!("imported {} item(s)", r.added))
            }
            _ => unreachable!("not a transfer action"),
        }
    }
}
