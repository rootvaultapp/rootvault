//! Paper backups (design.md §16): the dialog that makes and prints one, and the pages that
//! get into a vault with one.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};
use rootvault_core::flows::{self, PaperStep};
use rootvault_core::paper::{KeyPlace, PageSize, PaperBackup, PaperInput, PaperOptions, Split, StoreNote};
use rootvault_core::vault::Status;
use rootvault_core::{App, Error, Session};
use zeroize::Zeroizing;

use crate::backend::{Core, View, plain};
use crate::launcher::{self, sentence};
use crate::ui::Ui;
use crate::{qr, vault, widgets};

const KEYS: [KeyPlace; 3] = [KeyPlace::Sheet, KeyPlace::Separate, KeyPlace::None];
const SIZES: [PageSize; 2] = [PageSize::A4, PageSize::Letter];

fn suggested(label: &str) -> gtk::Button {
    let b = gtk::Button::builder().label(label).halign(gtk::Align::Center).build();
    b.add_css_class("suggested-action");
    b.add_css_class("pill");
    b
}

fn wrap(widgets: &[&gtk::Widget]) -> adw::PreferencesGroup {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 12);
    for w in widgets {
        b.append(*w);
    }
    let g = adw::PreferencesGroup::new();
    g.add(&b);
    g
}

// ---------------------------------------------------------------------------
// Making one

/// A vault opened: when Rootvault locked over an unfinished backup, show its key again
/// until the user has written it down.
pub fn remind(ui: &Rc<Ui>) {
    let Some(text) = ui.paper_reminder.borrow().clone() else { return };
    let d = adw::AlertDialog::new(Some("Finish your paper backup"), Some(&text));
    d.add_response("later", "Later");
    d.add_response("done", "I wrote it down");
    d.set_response_appearance("done", adw::ResponseAppearance::Suggested);
    d.set_close_response("later");
    ui.present(&d);
    let ui = Rc::downgrade(ui);
    d.connect_response(Some("done"), move |_, _| {
        if let Some(ui) = ui.upgrade() {
            ui.paper_reminder.replace(None);
        }
    });
}

/// Ask once after a vault was created.
pub async fn offer(ui: &Rc<Ui>) {
    let d = adw::AlertDialog::new(
        Some("Print a paper backup?"),
        Some("If you lose all devices of this vault, only a paper backup gets you back in. It takes a printer and a pen. You can also do it later under Devices."),
    );
    d.add_response("later", "Later");
    d.add_response("make", "Make a paper backup…");
    d.set_response_appearance("make", adw::ResponseAppearance::Suggested);
    d.set_default_response(Some("make"));
    d.set_close_response("later");
    ui.present(&d);
    let (tx, rx) = async_channel::bounded::<bool>(1);
    d.connect_response(None, move |_, r| {
        let _ = tx.try_send(r == "make");
    });
    if rx.recv().await.unwrap_or(false) {
        create(ui, || {});
    }
}

/// The dialog that makes a paper backup. `changed` runs when the device list changed.
pub fn create(ui: &Rc<Ui>, changed: impl Fn() + 'static) {
    let changed = Rc::new(changed);
    let ui = ui.clone();
    Ui::spawn(async move {
        let Some(Ok((name, note))) = vault::session_call(&ui, |s| Ok((s.next_paper_name(), StoreNote::of(&s.store_spec()).warning()))).await else { return };
        show_form(&ui, &name, note, changed);
    });
}

fn show_form(ui: &Rc<Ui>, default_name: &str, note: Option<&'static str>, changed: Rc<dyn Fn()>) {
    let page = adw::PreferencesPage::new();
    page.add(&wrap(&[widgets::label(
        "A printed sheet with a QR code that can add a new device when all others are lost. It holds no entries, only the way to them.",
        &[],
    )
    .upcast_ref()]));

    let g = adw::PreferencesGroup::new();
    let protect = adw::SwitchRow::builder()
        .title("Protect with the current master password")
        .subtitle("Restoring asks for the master password as it is today, also after you change it")
        .active(true)
        .build();
    let key = adw::ComboRow::builder()
        .title("Handwritten key")
        .subtitle("You write it down; the printer never gets it")
        .model(&gtk::StringList::new(&["On the sheet", "Own page", "None"]))
        .build();
    let split = adw::ExpanderRow::builder()
        .title("Split over several sheets")
        .subtitle("Only several sheets together restore the vault")
        .show_enable_switch(true)
        .enable_expansion(false)
        .build();
    let of = adw::SpinRow::with_range(2.0, 255.0, 1.0);
    of.set_title("Sheets to print");
    of.set_value(3.0);
    let need = adw::SpinRow::with_range(2.0, 255.0, 1.0);
    need.set_title("Sheets needed to restore");
    split.add_row(&of);
    split.add_row(&need);
    let name = adw::EntryRow::builder().title("Name in the device list").text(default_name).build();
    let size = adw::ComboRow::builder().title("Paper").model(&gtk::StringList::new(&["A4", "Letter"])).build();
    size.set_selected(SIZES.iter().position(|s| *s == PageSize::from_env()).unwrap_or(0) as u32);
    for r in [protect.upcast_ref::<gtk::Widget>(), key.upcast_ref(), split.upcast_ref(), name.upcast_ref(), size.upcast_ref()] {
        g.add(r);
    }
    page.add(&g);

    let risk = widgets::label("", &["heading"]);
    let store = widgets::label(note.unwrap_or_default(), &["warning"]);
    store.set_visible(note.is_some());
    page.add(&wrap(&[risk.upcast_ref(), store.upcast_ref()]));

    let g = adw::PreferencesGroup::new();
    let master = adw::PasswordEntryRow::builder().title("Master password").build();
    let error = widgets::label("", &["error"]);
    error.set_visible(false);
    error.set_margin_bottom(6);
    g.add(&error);
    g.add(&master);
    page.add(&g);
    let spinner = adw::Spinner::builder().visible(false).build();
    let button = suggested("Create");
    page.add(&wrap(&[spinner.upcast_ref(), button.upcast_ref()]));

    let options = {
        let (protect, key, split, need, of, name) = (protect.downgrade(), key.downgrade(), split.downgrade(), need.downgrade(), of.downgrade(), name.downgrade());
        move || -> Option<PaperOptions> {
            Some(PaperOptions {
                name: name.upgrade()?.text().trim().to_string(),
                key: KEYS[(key.upgrade()?.selected() as usize).min(2)],
                protect: protect.upgrade()?.is_active(),
                split: split.upgrade()?.enables_expansion().then_some(Split { need: need.upgrade()?.value() as u8, of: of.upgrade()?.value() as u8 }),
            })
        }
    };
    let update = {
        let (options, risk) = (options.clone(), risk.downgrade());
        move || {
            if let (Some(o), Some(risk)) = (options(), risk.upgrade()) {
                risk.set_label(&o.check().map_or_else(|e| sentence(&plain(e)), |()| o.risk()));
            }
        }
    };
    update();
    let u = update.clone();
    protect.connect_active_notify(move |_| u());
    let u = update.clone();
    key.connect_selected_notify(move |_| u());
    let u = update.clone();
    split.connect_enable_expansion_notify(move |_| u());
    let u = update.clone();
    need.connect_value_notify(move |_| u());
    of.connect_value_notify(move |_| update());

    let holder = adw::Bin::new();
    holder.set_child(Some(&page));
    let (d, _) = widgets::dialog("Paper backup", 520, 680, &holder);
    let submit = {
        let (ui, d, holder, master, error, spinner, button, size) =
            (Rc::downgrade(ui), d.downgrade(), holder.downgrade(), master.downgrade(), error.downgrade(), spinner.downgrade(), button.downgrade(), size.downgrade());
        move || {
            let (Some(ui), Some(d), Some(holder), Some(master), Some(error), Some(spinner), Some(button), Some(size), Some(o)) =
                (ui.upgrade(), d.upgrade(), holder.upgrade(), master.upgrade(), error.upgrade(), spinner.upgrade(), button.upgrade(), size.upgrade(), options())
            else {
                return;
            };
            if !button.is_sensitive() {
                return;
            }
            let pw = Zeroizing::new(master.text().to_string());
            let size = SIZES[(size.selected() as usize).min(1)];
            button.set_sensitive(false);
            spinner.set_visible(true);
            error.set_visible(false);
            // Closing now would lose the key of a backup that is being added.
            d.set_can_close(false);
            let changed = changed.clone();
            Ui::spawn(async move {
                let job = {
                    let pw = pw.clone();
                    ui.call(move |c| -> Result<(PaperBackup, Option<View>), Error> {
                        let s = c.session.as_mut().ok_or_else(|| Error::invalid("no vault is open"))?;
                        let b = s.create_paper(&o, pw.as_bytes())?;
                        Ok((b, c.view()))
                    })
                };
                let r = job.await;
                spinner.set_visible(false);
                button.set_sensitive(true);
                d.set_can_close(true);
                match r {
                    Some(Ok((backup, view))) => {
                        master.set_text("");
                        ui.set_view(view);
                        changed();
                        show_finished(&ui, &d, &holder, backup, size, pw, changed);
                    }
                    Some(Err(e)) => {
                        error.set_label(&if let Error::WrongPassword = e { "Wrong master password.".into() } else { sentence(&plain(e)) });
                        error.set_visible(true);
                        master.grab_focus();
                    }
                    None => {}
                }
            });
        }
    };
    let s = submit.clone();
    button.connect_clicked(move |_| s());
    master.connect_entry_activated(move |_| submit());
    ui.present(&d);
}

/// Print it, write down the key, check it.
struct Finished {
    backup: PaperBackup,
    size: PageSize,
    /// Printed or saved.
    out: Cell<bool>,
    key_checked: Cell<bool>,
    /// To take the backup out of the vault again when the user gives up.
    master: Zeroizing<String>,
}

fn show_finished(ui: &Rc<Ui>, d: &adw::Dialog, holder: &adw::Bin, backup: PaperBackup, size: PageSize, master: Zeroizing<String>, changed: Rc<dyn Fn()>) {
    ui.paper_reminder.replace(backup.reminder());
    let f = Rc::new(Finished { backup, size, out: Cell::new(false), key_checked: Cell::new(false), master });
    let page = adw::PreferencesPage::new();
    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    buttons.set_halign(gtk::Align::Center);
    let print = suggested("Print…");
    let save = gtk::Button::builder().label("Save as PDF…").build();
    save.add_css_class("pill");
    buttons.append(&print);
    buttons.append(&save);
    let n = f.backup.pages();
    let pages = if n == 1 { "1. Print the sheet, at actual size.".to_string() } else { format!("1. Print the {n} pages, each on its own paper, at actual size.") };
    page.add(&wrap(&[widgets::label(&pages, &["heading"]).upcast_ref(), buttons.upcast_ref()]));
    {
        let (ui, f) = (ui.clone(), f.clone());
        print.connect_clicked(move |_| {
            let (ui, f) = (ui.clone(), f.clone());
            Ui::spawn(async move {
                match print_pdf(&ui, &f).await {
                    Ok(true) => f.out.set(true),
                    Ok(false) => {}
                    Err(e) => widgets::message(&ui, "Cannot print", &format!("{}\n\nSave the backup as a PDF and print that instead.", sentence(&e))),
                }
            });
        });
    }
    {
        let (ui, f) = (ui.clone(), f.clone());
        save.connect_clicked(move |_| {
            let (ui, f) = (ui.clone(), f.clone());
            Ui::spawn(async move {
                match save_pdf(&ui, &f).await {
                    Ok(true) => {
                        f.out.set(true);
                        ui.toast("Saved. Delete the file once it is printed.");
                    }
                    Ok(false) => {}
                    Err(e) => widgets::message(&ui, "Cannot write the file", &sentence(&e)),
                }
            });
        });
    }
    let mut step = 1;
    let shown = widgets::label(f.backup.key().unwrap_or_default(), &["title-2", "secret-value"]);
    if f.backup.key().is_some() {
        shown.set_xalign(0.5);
        shown.set_justify(gtk::Justification::Center);
        shown.set_margin_top(12);
        shown.set_margin_bottom(12);
        let card = gtk::Box::new(gtk::Orientation::Vertical, 0);
        card.add_css_class("card");
        card.append(&shown);
        step += 1;
        page.add(&wrap(&[
            widgets::label(&format!("{step}. Write down this key. It is shown only now."), &["heading"]).upcast_ref(),
            card.upcast_ref(),
        ]));
    }
    let rest = gtk::Box::new(gtk::Orientation::Vertical, 6);
    for s in f.backup.next_steps() {
        rest.append(&widgets::label(&format!("• {}", widgets::dates().in_text(&s)), &[]));
    }
    page.add(&wrap(&[rest.upcast_ref()]));
    if f.backup.key().is_some() {
        let g = adw::PreferencesGroup::builder().title("Check what you wrote (optional)").build();
        let begin = gtk::Button::builder().label("Check what I wrote…").halign(gtk::Align::Start).build();
        g.add(&begin);
        let entry = adw::EntryRow::builder().title("Type the key from the paper").show_apply_button(true).visible(false).build();
        g.add(&entry);
        let result = widgets::label("", &[]);
        result.set_margin_top(6);
        result.set_visible(false);
        g.add(&result);
        let again = gtk::Button::builder().label("Show the key again").halign(gtk::Align::Start).margin_top(6).visible(false).build();
        g.add(&again);
        page.add(&g);
        // With the key in view, typing it would only copy it from the screen.
        {
            let (shown, entry, again) = (shown.downgrade(), entry.downgrade(), again.downgrade());
            begin.connect_clicked(move |b| {
                let (Some(shown), Some(entry), Some(again)) = (shown.upgrade(), entry.upgrade(), again.upgrade()) else { return };
                shown.set_label("Hidden while you check it");
                shown.set_css_classes(&["dim-label"]);
                b.set_visible(false);
                entry.set_visible(true);
                again.set_visible(true);
                entry.grab_focus();
            });
        }
        {
            let (shown, entry, begin, result, f) = (shown.downgrade(), entry.downgrade(), begin.downgrade(), result.downgrade(), f.clone());
            again.connect_clicked(move |b| {
                let (Some(shown), Some(entry), Some(begin), Some(result)) = (shown.upgrade(), entry.upgrade(), begin.upgrade(), result.upgrade()) else { return };
                shown.set_label(f.backup.key().unwrap_or_default());
                shown.set_css_classes(&["title-2", "secret-value"]);
                entry.set_text("");
                entry.set_visible(false);
                result.set_visible(false);
                b.set_visible(false);
                begin.set_visible(true);
                begin.grab_focus();
            });
        }
        let (f, ui) = (f.clone(), Rc::downgrade(ui));
        entry.connect_apply(move |e| {
            let r = f.backup.check_key(&e.text());
            f.key_checked.set(r.is_ok());
            if let (Ok(()), Some(ui)) = (&r, ui.upgrade()) {
                ui.paper_reminder.replace(None);
            }
            result.set_css_classes(&[if r.is_ok() { "success" } else { "error" }]);
            result.set_label(&r.map_or_else(|e| sentence(&plain(e)), |()| "Correct.".into()));
            result.set_visible(true);
        });
    }
    let done = suggested("Done");
    {
        let d = d.downgrade();
        done.connect_clicked(move |_| {
            if let Some(d) = d.upgrade() {
                d.close();
            }
        });
    }
    page.add(&wrap(&[done.upcast_ref()]));
    holder.set_child(Some(&page));

    // The key and the sheet are gone once this closes.
    d.set_can_close(false);
    let ui = Rc::downgrade(ui);
    d.connect_close_attempt(move |d| {
        let Some(ui) = ui.upgrade() else { return };
        if f.out.get() && (f.backup.key().is_none() || f.key_checked.get()) {
            d.force_close();
            return;
        }
        let (d, f, changed) = (d.clone(), f.clone(), changed.clone());
        Ui::spawn(async move { leave(&ui, &d, &f, &changed).await });
    });
}

async fn leave(ui: &Rc<Ui>, d: &adw::Dialog, f: &Rc<Finished>, changed: &Rc<dyn Fn()>) {
    let body = match (f.out.get(), f.backup.key().is_some()) {
        (false, _) => "The backup was not printed or saved yet, and it cannot be shown again.",
        (true, true) => "The key is never shown again. Without it the backup is worthless.",
        (true, false) => "The backup cannot be printed again.",
    };
    let a = adw::AlertDialog::new(Some("Is the paper backup finished?"), Some(body));
    a.add_response("back", "Go back");
    a.add_response("discard", "Discard the backup");
    if f.out.get() {
        a.add_response("done", "It is finished");
        a.set_response_appearance("done", adw::ResponseAppearance::Suggested);
    }
    a.set_response_appearance("discard", adw::ResponseAppearance::Destructive);
    a.set_default_response(Some("back"));
    a.set_close_response("back");
    ui.present(&a);
    let (tx, rx) = async_channel::bounded::<String>(1);
    a.connect_response(None, move |_, r| {
        let _ = tx.try_send(r.to_string());
    });
    match rx.recv().await.unwrap_or_default().as_str() {
        "done" => {
            ui.paper_reminder.replace(None);
            d.force_close();
        }
        "discard" => {
            let (id, pw) = (f.backup.device, f.master.clone());
            match vault::session_call(ui, move |s| s.revoke(&id, pw.as_bytes()).map(|_| ())).await {
                Some(Ok(())) => {
                    ui.paper_reminder.replace(None);
                    d.force_close();
                    changed();
                    ui.toast("The paper backup was removed again.");
                }
                Some(Err(e)) => widgets::message(ui, "Cannot remove the backup", &format!("{}\n\nRemove it later in the device list.", sentence(&e))),
                None => {}
            }
        }
        _ => {}
    }
}

/// The system's print dialog. The PDF goes to it through a pipe, not through a file.
/// `false` when the user cancelled.
async fn print_pdf(ui: &Rc<Ui>, f: &Finished) -> Result<bool, String> {
    let pdf = f.backup.pdf(f.size).map_err(|e| e.to_string())?;
    let settings = gtk::PrintSettings::new();
    // Two sheets of a split backup must not end up on one paper.
    settings.set_duplex(gtk::PrintDuplex::Simplex);
    settings.set_scale(100.0);
    let paper = gtk::PaperSize::new(Some(match f.size {
        PageSize::A4 => "iso_a4",
        PageSize::Letter => "na_letter",
    }));
    settings.set_paper_size(&paper);
    let setup = gtk::PageSetup::new();
    setup.set_paper_size(&paper);
    let d = gtk::PrintDialog::builder().title("Print the paper backup").modal(true).print_settings(&settings).page_setup(&setup).build();
    let stream = match d.print_future(Some(&ui.window), None).await {
        Ok(s) => s,
        Err(e) if e.matches(gtk::DialogError::Dismissed) || e.matches(gtk::DialogError::Cancelled) || e.matches(gio::IOErrorEnum::Cancelled) => return Ok(false),
        Err(e) => return Err(e.to_string()),
    };
    let written = stream.write_all_future(pdf, glib::Priority::DEFAULT).await.map_err(|(_, e)| e.to_string());
    let closed = stream.close_future(glib::Priority::DEFAULT).await.map_err(|e| e.to_string());
    written.and_then(|(_, _, e)| e.map_or(Ok(()), |e| Err(e.to_string())))?;
    closed.map(|()| true)
}

async fn save_pdf(ui: &Rc<Ui>, f: &Finished) -> Result<bool, String> {
    let d = gtk::FileDialog::builder().title("Save the paper backup").initial_name(f.backup.file_name()).modal(true).build();
    let Some(path) = d.save_future(Some(&ui.window)).await.ok().and_then(|f| f.path()) else { return Ok(false) };
    let pdf = f.backup.pdf(f.size).map_err(|e| e.to_string())?;
    rootvault_desktop::save_private(&path, &pdf).map(|()| true)
}

// ---------------------------------------------------------------------------
// Restoring

/// The pages that lead into a vault; one is shown at a time. The steps run on the worker
/// (`Core::paper`), which also keeps the opened sheet.
pub struct Restore {
    ui: std::rc::Weak<Ui>,
    holder: adw::Bin,
    device: String,
    /// The last password entered, offered as the current master password.
    password: RefCell<Zeroizing<String>>,
    error: gtk::Label,
    spinner: adw::Spinner,
    buttons: RefCell<Vec<gtk::Button>>,
}

/// Start restoring; the keystore exists already. `password` is the master password from the
/// setup, if one was entered.
pub fn restore(ui: &Rc<Ui>, device: String, password: Zeroizing<String>) {
    let r = Rc::new(Restore {
        ui: Rc::downgrade(ui),
        holder: adw::Bin::new(),
        device,
        password: RefCell::new(password),
        error: widgets::label("", &["error"]),
        spinner: adw::Spinner::builder().visible(false).build(),
        buttons: RefCell::default(),
    });
    let view = adw::ToolbarView::new();
    let h = launcher::header("Restore from a paper backup", "");
    let back = widgets::icon_button("go-previous-symbolic", "Back");
    {
        let ui = Rc::downgrade(ui);
        back.connect_clicked(move |_| {
            if let Some(ui) = ui.upgrade() {
                ui.backend.send(|c| c.paper = Default::default());
                launcher::show_add_or_picker(&ui);
            }
        });
    }
    h.pack_start(&back);
    view.add_top_bar(&h);
    view.set_content(Some(&r.holder));
    ui.show("paper", &view);
    ui.backend.send(|c| c.paper = Default::default());
    r.sheets("");
    ui.restore.replace(Some(r));
}

impl Restore {
    /// Show a page: `groups`, then the error line and `button`.
    fn page(self: &Rc<Self>, groups: &[&adw::PreferencesGroup], button: &gtk::Button) {
        let page = adw::PreferencesPage::new();
        for g in groups {
            page.add(*g);
        }
        self.error.set_visible(false);
        for w in [self.error.upcast_ref::<gtk::Widget>(), self.spinner.upcast_ref()] {
            if let Some(b) = w.parent().and_downcast::<gtk::Box>() {
                b.remove(w);
            }
        }
        page.add(&wrap(&[self.error.upcast_ref(), self.spinner.upcast_ref(), button.upcast_ref()]));
        self.buttons.borrow_mut().push(button.clone());
        self.holder.set_child(Some(&page));
    }

    fn fail(&self, e: &str) {
        self.error.set_label(&sentence(e));
        self.error.set_visible(true);
        // The error is above the button: this scrolls to it.
        if let Some(b) = self.buttons.borrow().last() {
            b.grab_focus();
        }
    }

    fn busy(&self, on: bool) {
        self.spinner.set_visible(on);
        for b in self.buttons.borrow().iter() {
            b.set_sensitive(!on);
        }
        if on {
            self.error.set_visible(false);
        }
    }

    /// Run a step on the worker and show what comes next, or the error.
    fn advance(self: &Rc<Self>, job: impl FnOnce(&mut flows::PaperRestore, &App) -> Result<PaperStep, Error> + Send + 'static) {
        let Some(ui) = self.ui.upgrade() else { return };
        self.busy(true);
        let r = self.clone();
        Ui::spawn(async move {
            let res = ui.call(move |c| c.paper_step(job)).await;
            r.busy(false);
            match res {
                Some(Ok(step)) => r.show(step),
                Some(Err(e)) => r.fail(&e),
                None => {}
            }
        });
    }

    fn show(self: &Rc<Self>, step: PaperStep) {
        self.buttons.borrow_mut().clear();
        match step {
            PaperStep::Sheets { status } => self.sheets(&status),
            PaperStep::Unlock { key, password } => self.unlock(key, password),
            PaperStep::Store { hint, error } => self.store(&hint, error.as_deref()),
            PaperStep::Found { name, items, last_change, problem } => self.found(&name, items, &last_change, problem.as_deref()),
        }
    }

    fn sheets(self: &Rc<Self>, status: &str) {
        let read = adw::PreferencesGroup::builder()
            .title(if status.is_empty() { "Read the sheet" } else { status })
            .description("Rootvault reads the QR code of the paper backup.")
            .build();
        let scan = adw::ButtonRow::builder().title("Scan with the camera…").start_icon_name("camera-photo-symbolic").build();
        let open = adw::ButtonRow::builder().title("Open photos, scans or the PDF…").start_icon_name("document-open-symbolic").build();
        read.add(&scan);
        read.add(&open);
        let w = Rc::downgrade(self);
        scan.connect_activated(move |_| {
            let Some((r, ui)) = w.upgrade().and_then(|r| r.ui.upgrade().map(|ui| (r, ui))) else { return };
            Ui::spawn(async move {
                let intro = "Hold the sheet in front of this computer's camera, flat and in good light.";
                if let Some(text) = qr::scan_with(&ui, "Scan the paper backup", intro, rootvault_desktop::qr::paper_reader).await {
                    r.advance(move |p, app| p.input.add_scan(&text).and_then(|()| p.next(app)));
                }
            });
        });
        let w = Rc::downgrade(self);
        open.connect_activated(move |_| {
            let Some((r, ui)) = w.upgrade().and_then(|r| r.ui.upgrade().map(|ui| (r, ui))) else { return };
            Ui::spawn(async move {
                let d = gtk::FileDialog::builder().title("Open the paper backup").modal(true).build();
                let Ok(files) = d.open_multiple_future(Some(&ui.window)).await else { return };
                let paths: Vec<PathBuf> = files.iter::<gio::File>().flatten().filter_map(|f| f.path()).collect();
                if !paths.is_empty() {
                    r.advance(move |p, app| paths.iter().try_for_each(|f| p.input.add_file(f)).and_then(|()| p.next(app)));
                }
            });
        });

        let typed = adw::PreferencesGroup::builder()
            .title("Or type the code")
            .description(if status.is_empty() {
                "The lines under the QR code. Capitals and spaces do not matter, and mistakes show at once."
            } else {
                "Lines 7 to 9 of the next sheet are enough."
            })
            .build();
        let text = gtk::TextView::builder().monospace(true).height_request(170).top_margin(10).bottom_margin(10).left_margin(12).right_margin(12).build();
        text.set_input_hints(gtk::InputHints::NO_SPELLCHECK | gtk::InputHints::NO_EMOJI);
        text.update_property(&[gtk::accessible::Property::Label("Code from the sheet")]);
        text.add_css_class("card");
        let help = widgets::label("", &["dim-label"]);
        help.set_margin_top(6);
        typed.add(&text);
        typed.add(&help);
        let button = suggested("Continue");
        button.set_sensitive(false);
        {
            let (button, help) = (button.downgrade(), help.downgrade());
            text.buffer().connect_changed(move |b| {
                let (Some(button), Some(help)) = (button.upgrade(), help.upgrade()) else { return };
                let t = Zeroizing::new(b.text(&b.start_iter(), &b.end_iter(), false).to_string());
                let r = PaperInput::check_typing(&t);
                button.set_sensitive(matches!(r, Ok((true, _))));
                help.set_css_classes(&[if r.is_ok() { "dim-label" } else { "error" }]);
                help.set_label(&r.map_or_else(|e| sentence(&plain(e)), |(_, m)| m));
            });
        }
        let (w, buffer) = (Rc::downgrade(self), text.buffer());
        button.connect_clicked(move |_| {
            let Some(r) = w.upgrade() else { return };
            let t = Zeroizing::new(buffer.text(&buffer.start_iter(), &buffer.end_iter(), false).to_string());
            r.advance(move |p, app| p.input.add(&t).and_then(|()| p.next(app)));
        });
        self.page(&[&read, &typed], &button);
    }

    fn unlock(self: &Rc<Self>, key: bool, password: bool) {
        let g = adw::PreferencesGroup::builder()
            .title("Open the paper backup")
            .description(match (key, password) {
                (true, true) => "It asks for its handwritten key and for the master password from the day it was printed.",
                (true, false) => "It asks for its handwritten key.",
                _ => "It asks for the master password from the day it was printed.",
            })
            .build();
        let k = adw::EntryRow::builder().title("Handwritten key").visible(key).build();
        let p = adw::PasswordEntryRow::builder().title("Master password from that day").visible(password).text(self.password.borrow().as_str()).build();
        g.add(&k);
        g.add(&p);
        let button = suggested("Open");
        let submit = {
            let (w, k, p) = (Rc::downgrade(self), k.downgrade(), p.downgrade());
            move || {
                let (Some(r), Some(k), Some(p)) = (w.upgrade(), k.upgrade(), p.upgrade()) else { return };
                let (key, pw) = (Zeroizing::new(k.text().to_string()), Zeroizing::new(p.text().to_string()));
                if !pw.is_empty() {
                    r.password.replace(pw.clone());
                }
                r.advance(move |p, app| p.unlock(app, &key, pw.as_bytes()));
            }
        };
        let s = submit.clone();
        button.connect_clicked(move |_| s());
        let s = submit.clone();
        k.connect_entry_activated(move |_| s());
        p.connect_entry_activated(move |_| submit());
        self.page(&[&g], &button);
        if key {
            k.grab_focus();
        } else {
            p.grab_focus();
        }
    }

    fn store(self: &Rc<Self>, hint: &str, error: Option<&str>) {
        let g = adw::PreferencesGroup::builder()
            .title("Where is the vault?")
            .description("The folder or address the vault's other devices use, or a copy of the vault folder.")
            .build();
        let form = self.store_rows(&g, "Vault folder or address", hint);
        let button = suggested("Continue");
        let w = Rc::downgrade(self);
        button.connect_clicked(move |_| {
            let Some(r) = w.upgrade() else { return };
            let (at, user, secret) = form.values();
            r.advance(move |p, app| p.reach(app, &flows::store_from_form(&at, &user, &secret)?));
        });
        self.page(&[&g], &button);
        if let Some(e) = error {
            self.fail(e);
        }
    }

    fn store_rows(&self, g: &adw::PreferencesGroup, title: &str, value: &str) -> StoreRows {
        let r = StoreRows {
            place: adw::EntryRow::builder().title(title).text(value).build(),
            user: adw::EntryRow::builder().title("User name").build(),
            secret: adw::PasswordEntryRow::builder().title("Password").build(),
        };
        if let Some(ui) = self.ui.upgrade() {
            launcher::folder_button(&ui, &r.place, "Vault folder");
        }
        g.add(&r.place);
        g.add(&r.user);
        g.add(&r.secret);
        r.update();
        let (user, secret) = (r.user.downgrade(), r.secret.downgrade());
        r.place.connect_changed(move |place| {
            if let (Some(user), Some(secret)) = (user.upgrade(), secret.upgrade()) {
                StoreRows { place: place.clone(), user, secret }.update();
            }
        });
        r
    }

    fn found(self: &Rc<Self>, name: &str, items: usize, last_change: &str, problem: Option<&str>) {
        let g = adw::PreferencesGroup::builder().title("Vault found").build();
        g.add(&widgets::row(name, &format!("{} · {}", flows::entries(items), widgets::dates().in_text(last_change))));
        let note = match problem {
            Some(p) => p.to_string(),
            None => "If you know of newer changes, the store holds an old copy. Do not continue then.".into(),
        };
        let l = widgets::label(&note, &[if problem.is_some() { "warning" } else { "dim-label" }]);
        l.set_margin_top(6);
        g.add(&l);

        let what = adw::PreferencesGroup::new();
        let choice = adw::ComboRow::builder().title("What to do").model(&gtk::StringList::new(&["Add this device", "Copy to a new vault"])).build();
        let device = adw::EntryRow::builder().title("This device's name").text(&self.device).build();
        what.add(&choice);
        what.add(&device);
        let join = adw::PreferencesGroup::builder().description("The vault's master password as it is now.").build();
        let current = adw::PasswordEntryRow::builder().title("Current master password").text(self.password.borrow().as_str()).build();
        join.add(&current);
        let copy = adw::PreferencesGroup::builder()
            .description("For when the current master password is lost. The entries go into a new vault with a new master password; the old vault stays as it is.")
            .build();
        let form = Rc::new(self.store_rows(&copy, "New vault folder or address (empty)", ""));
        let new_name = adw::EntryRow::builder().title("Vault name").text(name).build();
        let master = adw::PasswordEntryRow::builder().title("Master password (new)").build();
        let master2 = adw::PasswordEntryRow::builder().title("Repeat master password").build();
        copy.add(&new_name);
        copy.add(&master);
        copy.add(&master2);
        let button = suggested("");
        let show = {
            let (join, copy, button) = (join.downgrade(), copy.downgrade(), button.downgrade());
            move |c: &adw::ComboRow| {
                let (Some(join), Some(copy), Some(button)) = (join.upgrade(), copy.upgrade(), button.upgrade()) else { return };
                let copying = c.selected() == 1;
                join.set_visible(!copying);
                copy.set_visible(copying);
                button.set_label(if copying { "Copy into a new vault" } else { "Add this device" });
            }
        };
        choice.set_selected(problem.is_some().into());
        show(&choice);
        choice.connect_selected_notify(show);
        let submit = {
            let w = Rc::downgrade(self);
            let (choice, device, current, new_name, master, master2) =
                (choice.downgrade(), device.downgrade(), current.downgrade(), new_name.downgrade(), master.downgrade(), master2.downgrade());
            move || {
                let (Some(r), Some(choice), Some(device), Some(current), Some(new_name), Some(master), Some(master2)) =
                    (w.upgrade(), choice.upgrade(), device.upgrade(), current.upgrade(), new_name.upgrade(), master.upgrade(), master2.upgrade())
                else {
                    return;
                };
                let device = device.text().trim().to_string();
                if choice.selected() == 0 {
                    let pw = Zeroizing::new(current.text().to_string());
                    return r.finish(move |p, app, unlock| p.join(app, &device, pw.as_bytes(), unlock));
                }
                if master.text() != master2.text() {
                    return r.fail("The master passwords differ.");
                }
                let (pw, name) = (Zeroizing::new(master.text().to_string()), new_name.text().trim().to_string());
                let (at, user, secret) = form.values();
                r.finish(move |p, app, unlock| p.copy(app, &flows::store_from_form(&at, &user, &secret)?, &name, &device, pw.as_bytes(), unlock));
            }
        };
        let s = submit.clone();
        button.connect_clicked(move |_| s());
        let s = submit.clone();
        current.connect_entry_activated(move |_| s());
        master2.connect_entry_activated(move |_| submit());
        self.page(&[&g, &what, &join, &copy], &button);
    }

    fn finish(self: &Rc<Self>, job: impl FnOnce(&mut flows::PaperRestore, &mut App, &[u8]) -> Result<(Session, String), Error> + Send + 'static) {
        let Some(ui) = self.ui.upgrade() else { return };
        self.busy(true);
        let r = self.clone();
        Ui::spawn(async move {
            let res = ui
                .call(move |c: &mut Core| {
                    let msg = c.paper_finish(job)?;
                    debug_assert!(c.session.as_ref().is_some_and(|s| s.status() == Status::Active));
                    Ok::<_, String>((c.view(), msg))
                })
                .await;
            r.busy(false);
            match res {
                Some(Ok((view, msg))) => {
                    ui.set_view(view);
                    ui.sync();
                    // A toast is one line.
                    match msg.split_once(". ") {
                        Some((what, more)) => widgets::message(&ui, what, more),
                        None => ui.toast(&msg),
                    }
                }
                Some(Err(e)) => r.fail(&e),
                None => {}
            }
        });
    }
}

struct StoreRows {
    place: adw::EntryRow,
    user: adw::EntryRow,
    secret: adw::PasswordEntryRow,
}

impl StoreRows {
    fn update(&self) {
        let login = flows::store_login_labels(self.place.text().trim());
        self.user.set_visible(login.is_some());
        self.secret.set_visible(login.is_some());
        if let Some((u, p)) = login {
            self.user.set_title(u);
            self.secret.set_title(p);
        }
    }

    fn values(&self) -> (String, String, Zeroizing<String>) {
        let place = self.place.text().trim().to_string();
        (place, self.user.text().trim().to_string(), Zeroizing::new(self.secret.text().to_string()))
    }
}
