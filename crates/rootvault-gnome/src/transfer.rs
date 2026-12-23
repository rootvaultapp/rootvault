//! Export and import (design.md §11).

use std::rc::Rc;

use adw::prelude::*;
use gtk::gio;
use rootvault_core::Error;
use rootvault_core::export::{self, ExportFormat};
use zeroize::Zeroizing;

use crate::ui::Ui;
use crate::widgets;

const FORMATS: [ExportFormat; 3] = [ExportFormat::Encrypted, ExportFormat::Json, ExportFormat::Csv];
const FORMAT_NAMES: [&str; 3] = ["Encrypted (.rootvault)", "JSON — not encrypted", "CSV — not encrypted"];

pub fn show_export(ui: &Rc<Ui>) {
    let Some(view) = ui.view() else { return };
    let Some(st) = view.state.as_ref() else { return };
    let mut tags: Vec<String> = st.tags.values().filter_map(|r| r.val.as_ref().map(|t| t.name.clone())).collect();
    tags.sort_by_key(|n| n.to_lowercase());

    let page = adw::PreferencesPage::new();
    let what = adw::PreferencesGroup::builder()
        .title("Items")
        .description(format!("Leave both empty to export everything in “{}” outside the trash.", view.name))
        .build();
    let query = adw::EntryRow::builder().title("Only items matching (empty = all)").build();
    let mut tag_opts = vec!["Any tag"];
    tag_opts.extend(tags.iter().map(String::as_str));
    let tag = adw::ComboRow::builder().title("Only items with the tag").model(&gtk::StringList::new(&tag_opts)).build();
    what.add(&query);
    what.add(&tag);

    let file = adw::PreferencesGroup::builder().title("File").build();
    let format = adw::ComboRow::builder().title("Format").model(&gtk::StringList::new(&FORMAT_NAMES)).build();
    let pass = adw::PasswordEntryRow::builder().title("Passphrase for the file").build();
    let pass2 = adw::PasswordEntryRow::builder().title("Repeat the passphrase").build();
    file.add(&format);
    file.add(&pass);
    file.add(&pass2);
    page.add(&file);
    page.add(&what);
    let note = widgets::label("", &["warning"]);
    note.set_visible(false);
    let error = widgets::label("", &["error"]);
    error.set_visible(false);
    let button = gtk::Button::builder().label("Export…").halign(gtk::Align::End).build();
    button.add_css_class("suggested-action");
    let spinner = adw::Spinner::builder().visible(false).build();
    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    actions.set_halign(gtk::Align::End);
    actions.append(&spinner);
    actions.append(&button);
    let tail = gtk::Box::new(gtk::Orientation::Vertical, 12);
    tail.append(&note);
    tail.append(&error);
    tail.append(&actions);
    let g = adw::PreferencesGroup::new();
    g.add(&tail);
    page.add(&g);

    {
        let (pass, pass2, note) = (pass.clone(), pass2.clone(), note.clone());
        format.connect_selected_notify(move |f| {
            let enc = FORMATS[(f.selected() as usize).min(2)] == ExportFormat::Encrypted;
            pass.set_visible(enc);
            pass2.set_visible(enc);
            note.set_label("This file is NOT encrypted: it holds your passwords in plain text. Only you can read it (mode 0600); delete it when you no longer need it.");
            note.set_visible(!enc);
        });
    }

    let (d, _) = widgets::dialog("Export", 520, 640, &page);
    let cancel = gio::Cancellable::new();
    d.connect_closed({
        let (pass, pass2, cancel) = (pass.clone(), pass2.clone(), cancel.clone());
        move |_| {
            cancel.cancel();
            pass.set_text("");
            pass2.set_text("");
        }
    });
    {
        let (ui, d, error, spinner) = (Rc::downgrade(ui), d.downgrade(), error.clone(), spinner.clone());
        let name = view.name.clone();
        let local_id = view.local_id.clone();
        button.connect_clicked(move |b| {
            let Some(ui) = ui.upgrade() else { return };
            let fmt = FORMATS[(format.selected() as usize).min(2)];
            let epoch = ui.epoch();
            if fmt == ExportFormat::Encrypted {
                let fail = if pass.text().is_empty() {
                    Some("Choose a passphrase for the file.")
                } else if pass.text() != pass2.text() {
                    Some("The passphrases differ.")
                } else {
                    None
                };
                if let Some(m) = fail {
                    error.set_label(m);
                    error.set_visible(true);
                    return;
                }
            }
            error.set_visible(false);
            let q = query.text().to_string();
            let t = (tag.selected() as usize).checked_sub(1).and_then(|i| tags.get(i).cloned());
            let (d, error, spinner, b, pass) = (d.clone(), error.clone(), spinner.clone(), b.clone(), pass.clone());
            let (cancelled, local_id) = (cancel.clone(), local_id.clone());
            let date = gtk::glib::DateTime::now_local().ok().and_then(|t| t.format("%Y-%m-%d").ok()).map(|s| s.to_string()).unwrap_or_default();
            let initial = format!("{}-{date}.{}", name.replace(['/', '\\'], "-"), fmt.extension());
            b.set_sensitive(false);
            let fd = gtk::FileDialog::builder().title("Export to").initial_name(initial).modal(true).build();
            let window = ui.window.clone();
            fd.save(Some(&window), Some(&cancel), move |result| {
                if cancelled.is_cancelled() || ui.epoch() != epoch {
                    return;
                }
                let Some(path) = result.ok().and_then(|f| f.path()) else {
                    b.set_sensitive(true);
                    return;
                };
                let p = Zeroizing::new(pass.text().to_string());
                spinner.set_visible(true);
                let shown = path.display().to_string();
                let cancel_export = cancelled.clone();
                let job = ui.call(move |c| -> Result<(usize, usize), String> {
                    if cancel_export.is_cancelled() {
                        return Err("Export cancelled.".into());
                    }
                    let s = c.session.as_ref().filter(|s| s.local_id() == local_id).ok_or("The original vault is no longer open.")?;
                    let pass = (fmt == ExportFormat::Encrypted).then_some(p.as_bytes());
                    let (bytes, r) = s.export(&q, t.as_deref(), fmt, pass).map_err(|e| e.to_string())?;
                    if cancel_export.is_cancelled() {
                        return Err("Export cancelled.".into());
                    }
                    export::write_file(&path, &bytes).map_err(|e| match e {
                        Error::Exists(_) => "That file exists already; exports never replace a file. Choose a new name.".to_string(),
                        e => e.to_string(),
                    })?;
                    Ok((r.items, r.formula_cells))
                });
                Ui::spawn(async move {
                    let r = job.await;
                    if cancelled.is_cancelled() || ui.epoch() != epoch {
                        return;
                    }
                    b.set_sensitive(true);
                    spinner.set_visible(false);
                    match r {
                        Some(Ok((n, formulas))) => {
                            if let Some(d) = d.upgrade() {
                                d.close();
                            }
                            let mut msg = format!("{n} item(s) written to {shown}.");
                            if formulas > 0 {
                                msg.push_str(&format!(
                                    "\n\n{formulas} value(s) start with = + - or @. A spreadsheet may run them as formulas: import the file with all columns as text."
                                ));
                            }
                            if fmt != ExportFormat::Encrypted {
                                msg.push_str("\n\nThis file is NOT encrypted. Delete it when you no longer need it.");
                            }
                            widgets::message(&ui, "Exported", &msg);
                        }
                        Some(Err(e)) => {
                            error.set_label(&e);
                            error.set_visible(true);
                        }
                        None => {}
                    }
                });
            });
        });
    }
    ui.present(&d);
}

pub fn show_import(ui: &Rc<Ui>) {
    let ui = ui.clone();
    Ui::spawn(async move {
        let fd = gtk::FileDialog::builder().title("Import a file").modal(true).build();
        let Ok(f) = fd.open_future(Some(&ui.window)).await else { return };
        let Some(path) = f.path() else { return };
        let bytes = match std::fs::read(&path) {
            Ok(b) => Rc::new(Zeroizing::new(b)),
            Err(e) => return widgets::message(&ui, "Cannot read the file", &e.to_string()),
        };
        if !export::is_encrypted(&bytes) {
            match import(&ui, bytes.to_vec(), None).await {
                Some(Ok(msg)) => widgets::message(&ui, "Imported", &msg),
                Some(Err(e)) => widgets::message(&ui, "Cannot import the file", &e),
                None => {}
            }
            return;
        }
        let ui2 = ui.clone();
        widgets::secret_dialog(&ui, "Import an encrypted export", "Enter the passphrase this export was made with.", &["Passphrase"], "Import", false, move |mut v| {
            let (ui, bytes, pass) = (ui2.clone(), bytes.clone(), v.remove(0));
            async move {
                match import(&ui, bytes.to_vec(), Some(pass)).await {
                    Some(Ok(msg)) => {
                        widgets::message(&ui, "Imported", &msg);
                        Ok(())
                    }
                    Some(Err(e)) => Err(e),
                    None => Ok(()),
                }
            }
        });
    });
}

/// Read and import; the message for the user.
async fn import(ui: &Rc<Ui>, bytes: Vec<u8>, pass: Option<Zeroizing<String>>) -> Option<Result<String, String>> {
    let bytes = Zeroizing::new(bytes);
    let r = ui
        .call(move |c| -> Result<(String, Option<crate::backend::View>), String> {
            let (file, source) = export::read(&bytes, pass.as_ref().map(|p| p.as_bytes())).map_err(|e| match e {
                Error::WrongPassword => "Wrong passphrase.".to_string(),
                e => e.to_string(),
            })?;
            let s = c.session.as_mut().ok_or("No vault is open.")?;
            let r = s.import(&file).map_err(|e| e.to_string())?;
            let mut msg = format!("Read {} item(s) from a {}.\nAdded {}; skipped {} already in the vault.", file.items.len(), source.name(), r.added, r.duplicates);
            if r.new_tags + r.new_types > 0 {
                msg.push_str(&format!("\nNew: {} tag(s), {} item type(s).", r.new_tags, r.new_types));
            }
            if r.adjusted > 0 {
                msg.push_str(&format!("\n{} value(s) could not be stored as given and became text fields.", r.adjusted));
            }
            Ok((msg, c.view()))
        })
        .await?;
    Some(r.map(|(msg, view)| {
        ui.set_view(view);
        msg
    }))
}
