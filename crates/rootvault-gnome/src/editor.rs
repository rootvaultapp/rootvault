//! The item form: create an item of a type, or edit one.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use adw::prelude::*;
use gtk::glib;
use rootvault_core::flows::{DraftValue, ItemDraft};
use rootvault_core::generator as gen_core;
use rootvault_core::model::{FieldKind, eq_fold};
use rootvault_core::wifi::Network;
use rootvault_core::{ssh, strength};
use rootvault_desktop::qr::{wifi_in_file, wifi_in_picture, wifi_reader};
use zeroize::Zeroizing;

use crate::generator::{self, Insert, Kind};
use crate::launcher::sentence;
use crate::ui::Ui;
use crate::{manage, qr, vault, widgets};

const KINDS: [(FieldKind, &str); 8] = [
    (FieldKind::Text, "Text"),
    (FieldKind::Secret, "Secret"),
    (FieldKind::Url, "Web address"),
    (FieldKind::Email, "Email"),
    (FieldKind::Totp, "One-time code"),
    (FieldKind::Multiline, "Multi-line text"),
    (FieldKind::Bool, "Yes / No"),
    (FieldKind::Date, "Date"),
];

enum Input {
    Entry(adw::EntryRow),
    /// A date, typed in the format of the region.
    Date(adw::EntryRow),
    Text(gtk::TextView),
    Bool(adw::SwitchRow),
    /// A secret of several lines (a private key): a text area hidden until shown.
    Hidden(gtk::TextView),
}

struct FieldRow {
    /// Field key, or the label of a custom field added in this form.
    name: String,
    label: String,
    kind: FieldKind,
    new_custom: bool,
    /// The field has a value in the item: removing it has to be saved.
    existed: bool,
    initial: Zeroizing<String>,
    widget: gtk::Widget,
    input: Input,
    removed: Cell<bool>,
}

impl FieldRow {
    fn get(&self) -> Zeroizing<String> {
        self.input.get()
    }

    fn set(&self, v: &str) {
        match &self.input {
            Input::Entry(e) => e.set_text(v),
            Input::Date(e) => e.set_text(&widgets::dates().show(v)),
            Input::Text(t) | Input::Hidden(t) => t.buffer().set_text(v),
            Input::Bool(s) => s.set_active(v == "yes"),
        }
    }

    fn is_url(&self) -> bool {
        self.name == "url" || self.kind == FieldKind::Url
    }
}

impl Input {
    fn get(&self) -> Zeroizing<String> {
        Zeroizing::new(match self {
            Input::Entry(e) => e.text().to_string(),
            // What is no date is kept as text.
            Input::Date(e) => widgets::parse_date(&e.text()).unwrap_or_else(|| e.text().to_string()),
            Input::Text(t) | Input::Hidden(t) => {
                let b = t.buffer();
                b.text(&b.start_iter(), &b.end_iter(), false).to_string()
            }
            Input::Bool(s) => if s.is_active() { "yes" } else { "no" }.to_string(),
        })
    }

}

fn hidden_note(v: &str) -> String {
    match v.trim_end().lines().count() {
        0 => "Empty. Show it to type, or paste.".into(),
        1 => "Hidden".into(),
        n => format!("Hidden ({n} lines)"),
    }
}

/// A row with a caption line (label, then `buttons`) above `body`, for text areas.
fn area_row(label: &str, buttons: &[&gtk::Widget], body: &impl IsA<gtk::Widget>) -> adw::PreferencesRow {
    let cap = widgets::label(label, &["caption", "dim-label"]);
    cap.set_hexpand(true);
    let top = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    top.append(&cap);
    for b in buttons {
        top.append(*b);
    }
    let b = gtk::Box::new(gtk::Orientation::Vertical, 2);
    b.set_margin_top(8);
    b.set_margin_bottom(8);
    b.set_margin_start(12);
    b.set_margin_end(12);
    b.append(&top);
    b.append(body);
    // Not focusable itself, so Tab lands in the text right away.
    adw::PreferencesRow::builder().child(&b).activatable(false).focusable(false).build()
}

fn text_area(v: &str) -> (gtk::TextView, gtk::ScrolledWindow) {
    let text = gtk::TextView::builder().wrap_mode(gtk::WrapMode::WordChar).top_margin(6).bottom_margin(6).left_margin(2).right_margin(2).build();
    text.buffer().set_text(v);
    let scroll = gtk::ScrolledWindow::builder().child(&text).min_content_height(96).max_content_height(260).propagate_natural_height(true).build();
    (text, scroll)
}

struct TagRow {
    name: RefCell<String>,
    color: RefCell<String>,
    /// Created in this form: it only exists in `new_tags` until the item is saved.
    new: bool,
    check: gtk::CheckButton,
    chip: gtk::Label,
}

struct Editor {
    ui: Weak<Ui>,
    dialog: glib::WeakRef<adw::Dialog>,
    item: Option<String>,
    template: String,
    title: adw::EntryRow,
    initial_title: String,
    initial_tags: Vec<(String, String)>,
    fields: adw::PreferencesGroup,
    rows: RefCell<Vec<Rc<FieldRow>>>,
    tags: adw::PreferencesGroup,
    tag_rows: RefCell<Vec<Rc<TagRow>>>,
    new_tags: RefCell<Vec<(String, String)>>,
    error: adw::Banner,
    save: gtk::Button,
    busy: Cell<bool>,
}

/// Open the form for a new item of `template`, or for the item `item`.
pub fn show(ui: &Rc<Ui>, item: Option<String>, template: &str) {
    let Some(view) = ui.view() else { return };
    let Some(st) = view.state.as_ref() else { return };
    if view.read_only {
        ui.toast("The vault is read-only.");
        return;
    }
    let existing = item.as_ref().and_then(|id| st.items.get(id));
    if item.is_some() && existing.is_none() {
        return;
    }
    let template = existing.map(|i| i.template.clone()).unwrap_or_else(|| template.to_string());
    let info = st.template(&template);
    let type_name = st.template_name(&template);

    let page = adw::PreferencesPage::new();
    let head = adw::PreferencesGroup::new();
    // The title falls back to the web address's host only for types that have one.
    let has_url = info.as_ref().is_some_and(|t| t.fields.iter().any(|f| f.key == "url" || f.kind == FieldKind::Url))
        || existing.is_some_and(|i| i.live_fields().into_iter().any(|(k, f)| k == "url" || f.kind == FieldKind::Url));
    let title = adw::EntryRow::builder().title(if has_url { "Title (empty: taken from the web address)" } else { "Title" }).build();
    if let Some(i) = existing {
        title.set_text(&i.title.val);
    }
    head.add(&title);
    page.add(&head);
    let fields = adw::PreferencesGroup::new();
    page.add(&fields);
    let more = adw::PreferencesGroup::builder().title("Add a field").build();
    let new_field = adw::EntryRow::builder().title("Field name").show_apply_button(true).build();
    let new_kind = gtk::DropDown::from_strings(&KINDS.map(|k| k.1));
    new_kind.set_valign(gtk::Align::Center);
    new_field.add_suffix(&new_kind);
    more.add(&new_field);
    page.add(&more);
    let tags = adw::PreferencesGroup::builder().title("Tags").build();
    page.add(&tags);
    let new_tag = adw::EntryRow::builder().title("New tag").show_apply_button(true).build();
    let new_color = widgets::ColorPicker::new(st.next_tag_color());
    let new_color_row = widgets::row("Color of the new tag", "");
    new_color_row.add_suffix(&new_color.widget);

    let dialog = adw::Dialog::builder()
        .title(if existing.is_some() { format!("Edit {type_name}") } else { format!("New {type_name}") })
        .content_width(560)
        .content_height(720)
        .build();
    let header = adw::HeaderBar::builder().show_end_title_buttons(false).show_start_title_buttons(false).build();
    let cancel = gtk::Button::builder().label("Cancel").build();
    let save = gtk::Button::builder().label("Save").build();
    save.add_css_class("suggested-action");
    header.pack_start(&cancel);
    header.pack_end(&save);
    let error = adw::Banner::builder().use_markup(false).revealed(false).build();
    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&header);
    tv.add_top_bar(&error);
    tv.set_content(Some(&page));
    dialog.set_child(Some(&tv));

    let ed = Rc::new(Editor {
        ui: Rc::downgrade(ui),
        dialog: dialog.downgrade(),
        item: item.clone(),
        template: template.clone(),
        initial_title: title.text().to_string(),
        initial_tags: existing.into_iter().flat_map(|i| &i.tags.val)
            .filter_map(|id| st.tag_name(id).map(|name| (name.to_string(), id.clone())))
            .collect(),
        title,
        fields,
        rows: RefCell::new(Vec::new()),
        tags,
        tag_rows: RefCell::new(Vec::new()),
        new_tags: RefCell::new(Vec::new()),
        error,
        save,
        busy: Cell::new(false),
    });

    // Fields of the type first, then the item's own (custom) fields.
    let mut seen: Vec<String> = Vec::new();
    if let Some(t) = &info {
        for f in &t.fields {
            let cur = existing.and_then(|i| i.field(&f.key));
            let kind = cur.map(|c| c.kind).unwrap_or(f.kind);
            ed.add_row(&f.key, &f.label, kind, cur.map(|c| c.value.as_str()), false, false);
            seen.push(f.key.clone());
        }
    }
    if let Some(i) = existing {
        for (key, f) in i.live_fields() {
            if !seen.iter().any(|k| k == key) {
                ed.add_row(key, &f.label, f.kind, Some(&f.value), false, true);
            }
        }
    }
    if template == "ssh_key" {
        let b = adw::ButtonRow::builder().title("Generate a new key pair (Ed25519)").start_icon_name("view-refresh-symbolic").build();
        let w = Rc::downgrade(&ed);
        b.connect_activated(move |_| {
            if let Some(ed) = w.upgrade() {
                ed.generate_ssh();
            }
        });
        head.add(&b);
    }
    if template == rootvault_core::wifi::TEMPLATE {
        let rows: [(&str, &str, WifiFrom); 3] = [
            ("Scan a Wi-Fi QR code with the camera…", "camera-photo-symbolic", WifiFrom::Camera),
            ("Read a Wi-Fi QR code from a picture…", "image-x-generic-symbolic", WifiFrom::File),
            ("Read a Wi-Fi QR code from a copied screenshot", "edit-paste-symbolic", WifiFrom::Clipboard),
        ];
        for (title, icon, from) in rows {
            let b = adw::ButtonRow::builder().title(title).start_icon_name(icon).build();
            let w = Rc::downgrade(&ed);
            b.connect_activated(move |_| {
                if let Some(ed) = w.upgrade() {
                    ed.read_wifi(from);
                }
            });
            head.add(&b);
        }
    }
    for (id, t) in st.live_tags() {
        let on = existing.is_some_and(|i| i.tags.val.iter().any(|x| x == id));
        ed.add_tag_row(&t.name, &t.color, on, false);
    }
    ed.tags.add(&new_tag);
    ed.tags.add(&new_color_row);

    {
        let w = Rc::downgrade(&ed);
        new_field.connect_apply(move |e| {
            let Some(ed) = w.upgrade() else { return };
            let label = e.text().trim().to_string();
            let kind = KINDS[(new_kind.selected() as usize).min(KINDS.len() - 1)].0;
            if label.is_empty() {
                return;
            }
            if ed.rows.borrow().iter().any(|r| !r.removed.get() && (eq_fold(&r.label, &label) || r.name == label)) {
                ed.fail(&format!("This item already has a field named “{label}”."));
                return;
            }
            let row = ed.add_row(&label, &label, kind, None, true, true);
            e.set_text("");
            ed.touch();
            row.widget.grab_focus();
        });
    }
    {
        let w = Rc::downgrade(&ed);
        new_tag.connect_apply(move |e| {
            let Some(ed) = w.upgrade() else { return };
            let name = e.text().trim().to_string();
            if name.is_empty() {
                return;
            }
            if let Some(t) = ed.tag_rows.borrow().iter().find(|t| eq_fold(&t.name.borrow(), &name)) {
                t.check.set_active(true);
                e.set_text("");
                return;
            }
            let color = new_color.selected().unwrap_or("gray");
            ed.new_tags.borrow_mut().push((name.clone(), color.to_string()));
            ed.add_tag_row(&name, color, true, true);
            e.set_text("");
            ed.touch();
        });
    }
    {
        let w = Rc::downgrade(&ed);
        ed.title.connect_changed(move |_| {
            if let Some(ed) = w.upgrade() {
                ed.touch();
            }
        });
        let w = Rc::downgrade(&ed);
        ed.title.connect_entry_activated(move |_| {
            if let Some(ed) = w.upgrade() {
                ed.submit();
            }
        });
        let w = Rc::downgrade(&ed);
        ed.save.connect_clicked(move |_| {
            if let Some(ed) = w.upgrade() {
                ed.submit();
            }
        });
        let d = dialog.downgrade();
        cancel.connect_clicked(move |_| {
            if let Some(d) = d.upgrade() {
                d.close();
            }
        });
    }
    // Ctrl+S and Ctrl+Enter save.
    let sc = gtk::ShortcutController::new();
    sc.set_scope(gtk::ShortcutScope::Managed);
    for accel in ["<Control>s", "<Control>Return"] {
        let w = Rc::downgrade(&ed);
        let action = gtk::CallbackAction::new(move |_, _| {
            if let Some(ed) = w.upgrade() {
                ed.submit();
            }
            glib::Propagation::Stop
        });
        sc.add_shortcut(gtk::Shortcut::new(gtk::ShortcutTrigger::parse_string(accel), Some(action)));
    }
    dialog.add_controller(sc);
    // Unsaved changes: ask before closing.
    {
        let w = Rc::downgrade(ui);
        dialog.connect_close_attempt(move |d| {
            let (Some(ui), d) = (w.upgrade(), d.clone()) else { return };
            Ui::spawn(async move {
                if widgets::confirm(&ui, "Discard the changes?", "The item was not saved.", "Discard", true).await {
                    d.force_close();
                }
            });
        });
    }
    {
        // Typed values don't stay in the widgets of a closed form.
        let w = Rc::downgrade(&ed);
        dialog.connect_closed(move |_| {
            if let Some(ed) = w.upgrade() {
                for r in ed.rows.borrow().iter() {
                    if !matches!(r.input, Input::Bool(_)) {
                        r.set("");
                    }
                }
            }
        });
    }
    widgets::keep_alive(&dialog, ed.clone());
    ui.present(&dialog);
    if existing.is_none() {
        ed.title.grab_focus();
    }
}

/// Where the QR code of a Wi-Fi network comes from.
#[derive(Clone, Copy)]
enum WifiFrom {
    Camera,
    File,
    Clipboard,
}

/// Reading a large picture takes a moment; the window stays responsive.
async fn in_background(f: impl FnOnce() -> Result<Network, String> + Send + 'static) -> Result<Network, String> {
    gtk::gio::spawn_blocking(f).await.unwrap_or_else(|_| Err("Cannot read this picture.".into()))
}

/// A calendar for a date field, and a note while its text is no date.
fn date_entry(e: &adw::EntryRow) {
    let note = gtk::Label::builder().label("Not a date").tooltip_text("Saved as text. Watchtower cannot tell when it expires.").build();
    note.add_css_class("caption");
    note.add_css_class("warning");
    let odd = |e: &adw::EntryRow| widgets::dates().is_odd(&e.text());
    note.set_visible(odd(e));
    e.add_suffix(&note);
    let n = note.downgrade();
    e.connect_changed(move |e| {
        if let Some(n) = n.upgrade() {
            n.set_visible(odd(e));
        }
    });
    // "4.12.26" becomes "04.12.2026" once the user goes on.
    let focus = gtk::EventControllerFocus::new();
    let w = e.downgrade();
    focus.connect_leave(move |_| {
        let Some(e) = w.upgrade() else { return };
        if let Some(date) = widgets::parse_date(&e.text()) {
            let full = widgets::dates().show(&date);
            if full != e.text() {
                e.set_text(&full);
            }
        }
    });
    // On the text itself: the calendar button is inside the row too.
    if let Some(text) = e.delegate() {
        text.upcast_ref::<gtk::Widget>().add_controller(focus);
    }

    let calendar = gtk::Calendar::new();
    let pop = gtk::Popover::builder().child(&calendar).build();
    let button = gtk::MenuButton::builder().icon_name("x-office-calendar-symbolic").tooltip_text("Pick a date").valign(gtk::Align::Center).popover(&pop).build();
    button.add_css_class("flat");
    // Showing the date of the field selects its day as well; that is no choice of the user.
    let opening = Rc::new(Cell::new(false));
    let (w, c, o) = (e.downgrade(), calendar.downgrade(), opening.clone());
    pop.connect_show(move |_| {
        let (Some(e), Some(c)) = (w.upgrade(), c.upgrade()) else { return };
        let typed = widgets::parse_date(&e.text()).and_then(|d| rootvault_desktop::dates::stored(&d));
        let day = match typed {
            Some((y, m, d)) => glib::DateTime::from_local(y as i32, m as i32, d as i32, 12, 0, 0.0),
            None => glib::DateTime::now_local(),
        };
        if let Ok(day) = day {
            o.set(true);
            c.set_date(Some(&day));
            o.set(false);
        }
    });
    let (w, p) = (e.downgrade(), pop.downgrade());
    let pick = Rc::new(move |c: &gtk::Calendar| {
        let (Some(e), Some(p)) = (w.upgrade(), p.upgrade()) else { return };
        if let Ok(day) = c.date().format("%Y-%m-%d") {
            e.set_text(&widgets::dates().show(&day));
        }
        p.popdown();
    });
    let choose = pick.clone();
    calendar.connect_day_selected(move |c| {
        if !opening.get() {
            choose(c);
        }
    });
    // GTK says nothing when the day that is marked already is clicked, such as today.
    let click = gtk::GestureClick::new();
    click.set_propagation_phase(gtk::PropagationPhase::Capture);
    let c = calendar.downgrade();
    click.connect_pressed(move |_, _, x, y| {
        let Some(c) = c.upgrade() else { return };
        let day = c.pick(x, y, gtk::PickFlags::DEFAULT).and_downcast::<gtk::Label>();
        if day.is_some_and(|l| l.has_css_class("day-number") && !l.has_css_class("other-month") && l.text() == c.date().day_of_month().to_string()) {
            pick(&c);
        }
    });
    calendar.add_controller(click);
    e.add_suffix(&button);
}

fn strength_note(label: &gtk::Label, value: &str) {
    for c in ["error", "warning", "success"] {
        label.remove_css_class(c);
    }
    if value.is_empty() || value.len() > 256 {
        label.set_label("");
        return;
    }
    let e = strength::estimate(value, None, &[]);
    label.set_label(strength::score_label(e.score));
    label.set_tooltip_text(Some(&match &e.warning {
        Some(w) => format!("About {:.0} bits. {w}", e.bits),
        None => format!("About {:.0} bits", e.bits),
    }));
    label.add_css_class(match e.score {
        0 | 1 => "error",
        2 => "warning",
        _ => "success",
    });
}

impl Editor {
    fn touch(&self) {
        self.error.set_revealed(false);
        if let Some(d) = self.dialog.upgrade() {
            d.set_can_close(false);
        }
    }

    fn fail(&self, msg: &str) {
        self.error.set_title(msg);
        self.error.set_revealed(true);
    }

    fn row(&self, name: &str) -> Option<Rc<FieldRow>> {
        self.rows.borrow().iter().find(|r| r.name == name && !r.removed.get()).cloned()
    }

    fn insert_into(entry: &adw::EntryRow) -> Insert {
        let e = entry.downgrade();
        Rc::new(move |v: String| {
            if let Some(e) = e.upgrade() {
                e.set_text(&v);
            }
        })
    }

    fn add_row(self: &Rc<Self>, name: &str, label: &str, kind: FieldKind, value: Option<&str>, new_custom: bool, removable: bool) -> Rc<FieldRow> {
        let v = value.unwrap_or("");
        // Secrets of several lines (private keys) get a hidden text area.
        let hidden = kind == FieldKind::Secret && (name == "private_key" || v.contains('\n'));
        let remove = removable.then(|| widgets::icon_button("list-remove-symbolic", "Remove this field"));
        let (widget, input): (gtk::Widget, Input) = if hidden {
            let (text, scroll) = text_area(v);
            text.add_css_class("secret-value");
            let note = widgets::label(&hidden_note(v), &["dim-label"]);
            note.set_xalign(0.0);
            let stack = gtk::Stack::new();
            stack.add_named(&note, Some("hidden"));
            stack.add_named(&scroll, Some("shown"));
            stack.set_visible_child_name("hidden");
            let show = gtk::ToggleButton::builder().icon_name("view-reveal-symbolic").tooltip_text("Show").valign(gtk::Align::Center).build();
            show.add_css_class("flat");
            let paste = widgets::icon_button("edit-paste-symbolic", "Replace with the clipboard's text");
            let mut buttons: Vec<&gtk::Widget> = vec![show.upcast_ref(), paste.upcast_ref()];
            if let Some(r) = &remove {
                buttons.push(r.upcast_ref());
            }
            let row = area_row(label, &buttons, &stack);
            let (st, t) = (stack.downgrade(), text.downgrade());
            show.connect_toggled(move |b| {
                let (Some(st), Some(t)) = (st.upgrade(), t.upgrade()) else { return };
                st.set_visible_child_name(if b.is_active() { "shown" } else { "hidden" });
                b.set_icon_name(if b.is_active() { "view-conceal-symbolic" } else { "view-reveal-symbolic" });
                b.set_tooltip_text(Some(if b.is_active() { "Hide" } else { "Show" }));
                if b.is_active() {
                    t.grab_focus();
                }
            });
            let t = text.downgrade();
            paste.connect_clicked(move |b| {
                let (Some(t), clip) = (t.upgrade(), b.clipboard()) else { return };
                Ui::spawn(async move {
                    if let Ok(Some(v)) = clip.read_text_future().await {
                        t.buffer().set_text(&v);
                    }
                });
            });
            let (w, n) = (Rc::downgrade(self), note.downgrade());
            text.buffer().connect_changed(move |b| {
                if let Some(n) = n.upgrade() {
                    n.set_label(&hidden_note(&b.text(&b.start_iter(), &b.end_iter(), false)));
                }
                if let Some(ed) = w.upgrade() {
                    ed.touch();
                }
            });
            (row.upcast(), Input::Hidden(text))
        } else {
            match kind {
                FieldKind::Multiline => {
                    let (text, scroll) = text_area(v);
                    let buttons: Vec<&gtk::Widget> = remove.iter().map(|r| r.upcast_ref()).collect();
                    let row = area_row(label, &buttons, &scroll);
                    let w = Rc::downgrade(self);
                    text.buffer().connect_changed(move |_| {
                        if let Some(ed) = w.upgrade() {
                            ed.touch();
                        }
                    });
                    (row.upcast(), Input::Text(text))
                }
                FieldKind::Bool => {
                    let s = adw::SwitchRow::builder().title(label).use_markup(false).active(v == "yes").build();
                    let w = Rc::downgrade(self);
                    s.connect_active_notify(move |_| {
                        if let Some(ed) = w.upgrade() {
                            ed.touch();
                        }
                    });
                    (s.clone().upcast(), Input::Bool(s))
                }
                _ => {
                    let title = match kind {
                        FieldKind::Totp => format!("{label} (setup key or otpauth:// address)"),
                        FieldKind::Date => format!("{label} ({})", widgets::dates().hint()),
                        _ => label.to_string(),
                    };
                    let e: adw::EntryRow = if kind.is_sensitive() {
                        adw::PasswordEntryRow::builder().title(&title).use_markup(false).build().upcast()
                    } else {
                        adw::EntryRow::builder().title(&title).use_markup(false).build()
                    };
                    e.set_text(&if kind == FieldKind::Date { widgets::dates().show(v) } else { v.to_string() });
                    if kind == FieldKind::Secret {
                        let note = gtk::Label::new(None);
                        note.add_css_class("caption");
                        strength_note(&note, v);
                        e.add_suffix(&note);
                        let n = note.downgrade();
                        e.connect_changed(move |e| {
                            if let Some(n) = n.upgrade() {
                                strength_note(&n, e.text().as_str());
                            }
                        });
                        let b = widgets::icon_button("view-refresh-symbolic", "Generate");
                        let (w, entry) = (self.ui.clone(), e.downgrade());
                        b.connect_clicked(move |_| {
                            if let (Some(ui), Some(e)) = (w.upgrade(), entry.upgrade()) {
                                generator::show(&ui, Some(Editor::insert_into(&e)));
                            }
                        });
                        e.add_suffix(&b);
                    } else if name == "username" {
                        e.add_suffix(&self.username_menu(&e));
                    } else if kind == FieldKind::Email {
                        e.add_suffix(&self.email_menu(&e));
                    } else if kind == FieldKind::Date {
                        date_entry(&e);
                    }
                    let w = Rc::downgrade(self);
                    e.connect_changed(move |_| {
                        if let Some(ed) = w.upgrade() {
                            ed.touch();
                        }
                    });
                    (e.clone().upcast(), if kind == FieldKind::Date { Input::Date(e) } else { Input::Entry(e) })
                }
            }
        };
        if let Some(r) = &remove {
            match &input {
                Input::Entry(e) | Input::Date(e) => e.add_suffix(r),
                Input::Bool(s) => s.add_suffix(r),
                Input::Text(_) | Input::Hidden(_) => {}
            }
        }
        let row = Rc::new(FieldRow {
            name: name.to_string(),
            label: label.to_string(),
            kind,
            new_custom,
            existed: value.is_some(),
            initial: input.get(),
            widget,
            input,
            removed: Cell::new(false),
        });
        if let Some(r) = remove {
            let (w, fr) = (Rc::downgrade(self), Rc::downgrade(&row));
            r.connect_clicked(move |_| {
                if let (Some(ed), Some(fr)) = (w.upgrade(), fr.upgrade()) {
                    fr.removed.set(true);
                    fr.widget.set_visible(false);
                    ed.touch();
                }
            });
        }
        self.fields.add(&row.widget);
        self.rows.borrow_mut().push(row.clone());
        row
    }

    /// A menu button with choices for a field; `fill` builds the choices when it opens.
    fn choice_menu(&self, tooltip: &str, fill: impl Fn(&Rc<Ui>, &gtk::Box, &gtk::Popover) + 'static) -> gtk::MenuButton {
        let pop = gtk::Popover::new();
        let b = gtk::MenuButton::builder().icon_name("view-more-symbolic").tooltip_text(tooltip).valign(gtk::Align::Center).popover(&pop).build();
        b.add_css_class("flat");
        let ui = self.ui.clone();
        pop.connect_show(move |pop| {
            let Some(ui) = ui.upgrade() else { return };
            let list = gtk::Box::new(gtk::Orientation::Vertical, 2);
            fill(&ui, &list, pop);
            pop.set_child(Some(&list));
        });
        b
    }

    fn choice(list: &gtk::Box, pop: &gtk::Popover, text: &str, act: impl Fn() + 'static) {
        let l = gtk::Label::builder().label(text).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::Middle).max_width_chars(40).build();
        let b = gtk::Button::builder().child(&l).build();
        b.add_css_class("flat");
        let pop = pop.downgrade();
        b.connect_clicked(move |_| {
            if let Some(p) = pop.upgrade() {
                p.popdown();
            }
            act();
        });
        list.append(&b);
    }

    fn username_menu(&self, entry: &adw::EntryRow) -> gtk::MenuButton {
        let entry = entry.downgrade();
        self.choice_menu("Usernames you use often, or generate one", move |ui, list, pop| {
            let Some(e) = entry.upgrade() else { return };
            let frequent = ui.view().and_then(|v| v.state.as_ref().map(|s| s.frequent_values("username", 8))).unwrap_or_default();
            for v in frequent {
                let e = e.downgrade();
                Editor::choice(list, pop, &v.clone(), move || {
                    if let Some(e) = e.upgrade() {
                        e.set_text(&v);
                    }
                });
            }
            let (ui, e) = (Rc::downgrade(ui), e.downgrade());
            Editor::choice(list, pop, "Generate a username…", move || {
                if let (Some(ui), Some(e)) = (ui.upgrade(), e.upgrade()) {
                    generator::show_kind(&ui, Kind::Username, Some(Editor::insert_into(&e)), None);
                }
            });
        })
    }

    fn email_menu(self: &Rc<Self>, entry: &adw::EntryRow) -> gtk::MenuButton {
        let (entry, ed) = (entry.downgrade(), Rc::downgrade(self));
        self.choice_menu("Your addresses, or generate one for this site", move |ui, list, pop| {
            let (Some(e), Some(ed)) = (entry.upgrade(), ed.upgrade()) else { return };
            let prefs = ui.view().and_then(|v| v.state.as_ref().map(|s| s.prefs.val.clone())).unwrap_or_default();
            let site = ed.rows.borrow().iter().find(|r| r.is_url() && !r.removed.get()).and_then(|r| gen_core::site_label(&r.get()));
            let set = |text: String| {
                let e = e.downgrade();
                move || {
                    if let Some(e) = e.upgrade() {
                        e.set_text(&text);
                    }
                }
            };
            for m in &prefs.emails {
                Editor::choice(list, pop, m, set(m.clone()));
                if let Some(plus) = site.as_ref().and_then(|s| gen_core::plus_address(m, s).ok()) {
                    Editor::choice(list, pop, &plus, set(plus.clone()));
                }
            }
            if !prefs.catch_all.trim().is_empty() {
                let (e2, domain) = (e.downgrade(), prefs.catch_all.clone());
                Editor::choice(list, pop, &format!("Random address @{}", prefs.catch_all.trim()), move || {
                    if let (Some(e), Ok(g)) = (e2.upgrade(), gen_core::catch_all(&domain)) {
                        e.set_text(&g.value);
                    }
                });
            }
            let (ui, e) = (Rc::downgrade(ui), e.downgrade());
            Editor::choice(list, pop, "More (set up your addresses)…", move || {
                if let (Some(ui), Some(e)) = (ui.upgrade(), e.upgrade()) {
                    generator::show_kind(&ui, Kind::Email, Some(Editor::insert_into(&e)), site.clone());
                }
            });
        })
    }

    fn add_tag_row(self: &Rc<Self>, name: &str, color: &str, on: bool, new: bool) {
        let check = gtk::CheckButton::builder().active(on).valign(gtk::Align::Center).build();
        let row = adw::ActionRow::builder().activatable_widget(&check).build();
        row.add_prefix(&check);
        let chip = widgets::tag_chip(name, color);
        chip.set_halign(gtk::Align::Start);
        chip.set_valign(gtk::Align::Center);
        row.add_prefix(&chip);
        let tag = Rc::new(TagRow { name: RefCell::new(name.to_string()), color: RefCell::new(color.to_string()), new, check: check.clone(), chip });
        let edit = widgets::icon_button("document-edit-symbolic", "Rename or recolor this tag");
        let (w, t) = (Rc::downgrade(self), Rc::downgrade(&tag));
        edit.connect_clicked(move |_| {
            if let (Some(ed), Some(t)) = (w.upgrade(), t.upgrade()) {
                ed.edit_tag(&t);
            }
        });
        row.add_suffix(&edit);
        if let Some(d) = self.dialog.upgrade() {
            let d = d.downgrade();
            check.connect_toggled(move |_| {
                if let Some(d) = d.upgrade() {
                    d.set_can_close(false);
                }
            });
        }
        // Above the "New tag" rows.
        let at = self.tag_rows.borrow().len();
        self.tags.add(&row);
        if let Some(list) = row.parent().and_downcast::<gtk::ListBox>() {
            list.remove(&row);
            list.insert(&row, at as i32);
        }
        self.tag_rows.borrow_mut().push(tag);
    }

    /// Rename or recolor a tag. A tag of the vault changes right away (as in the tag
    /// manager); one created in this form changes with the form.
    fn edit_tag(self: &Rc<Self>, t: &Rc<TagRow>) {
        let Some(ui) = self.ui.upgrade() else { return };
        let (old, old_color) = (t.name.borrow().clone(), t.color.borrow().clone());
        let (w, tw) = (Rc::downgrade(self), Rc::downgrade(t));
        let (shown_name, shown_color) = (old.clone(), old_color.clone());
        manage::tag_dialog(&ui, &shown_name, &shown_color, move |name, color| {
            let (Some(ed), Some(t)) = (w.upgrade(), tw.upgrade()) else { return };
            let Some(ui) = ed.ui.upgrade() else { return };
            if !eq_fold(&name, &old) && ed.tag_rows.borrow().iter().any(|o| !Rc::ptr_eq(o, &t) && eq_fold(&o.name.borrow(), &name)) {
                return ui.toast(&format!("The tag “{name}” exists."));
            }
            let apply = {
                let t = t.clone();
                move |name: &str, color: &str| {
                    t.chip.set_label(name);
                    t.chip.remove_css_class(&widgets::tag_class(&t.color.borrow()));
                    t.chip.add_css_class(&widgets::tag_class(color));
                    t.name.replace(name.to_string());
                    t.color.replace(color.to_string());
                }
            };
            if t.new {
                if let Some(n) = ed.new_tags.borrow_mut().iter_mut().find(|n| n.0 == old) {
                    *n = (name.clone(), color.clone());
                }
                apply(&name, &color);
                return;
            }
            let (old, old_color, ui2) = (old.clone(), old_color.clone(), ui.clone());
            Ui::spawn(async move {
                let (n, c) = (name.clone(), color.clone());
                let new_name = (n != old).then_some(n);
                let new_color = (c != old_color).then_some(c);
                match vault::try_edit(&ui2, move |st, clk| st.update_tag(clk, &old, new_name.as_deref(), new_color.as_deref())).await {
                    Some(Ok(())) => apply(&name, &color),
                    Some(Err(e)) => ui2.toast(&e),
                    None => {}
                }
            });
        });
    }

    fn generate_ssh(self: &Rc<Self>) {
        let Some(ui) = self.ui.upgrade() else { return };
        let ed = self.clone();
        Ui::spawn(async move {
            let has = ["private_key", "public_key", "fingerprint"].iter().any(|k| ed.row(k).is_some_and(|r| !r.get().trim().is_empty()));
            if has && !widgets::confirm(&ui, "Replace the key?", "The private key, public key and fingerprint in this form are replaced. The old key stays in the item's history after saving.", "Replace", true).await {
                return;
            }
            let title = ed.title.text().trim().to_string();
            let passphrase = ed.row("passphrase").map(|r| r.get()).unwrap_or_default();
            // Encrypting with the passphrase takes a moment.
            let made = gtk::gio::spawn_blocking(move || ssh::generate_ed25519(if title.is_empty() { "rootvault" } else { &title }, &passphrase)).await;
            let key = match made {
                Ok(Ok(k)) => k,
                Ok(Err(e)) => return ed.fail(&e.to_string()),
                Err(_) => return ed.fail("Cannot make a key."),
            };
            for (name, v) in [("private_key", key.private_key.as_str()), ("public_key", key.public_key.as_str()), ("fingerprint", key.fingerprint.as_str())] {
                if let Some(r) = ed.row(name) {
                    r.set(v);
                }
            }
            ed.touch();
            let public = key.public_key.clone();
            let _ = vault::session_call(&ui, move |s| s.record_generated("ssh", &public)).await;
        });
    }

    /// Fill the form of a Wi-Fi network from a QR code.
    fn read_wifi(self: &Rc<Self>, from: WifiFrom) {
        let Some(ui) = self.ui.upgrade() else { return };
        let ed = self.clone();
        Ui::spawn(async move {
            let found = match from {
                WifiFrom::Camera => {
                    let intro = "Hold a Wi-Fi QR code in front of this computer's camera. Android shows it under Settings → Internet → (network) → Share; some routers have it on a sticker.";
                    let Some(n) = qr::scan_with(&ui, "Scan a Wi-Fi QR code", intro, wifi_reader).await else { return };
                    Ok(n)
                }
                WifiFrom::File => {
                    let fd = gtk::FileDialog::builder().title("Open a picture with a Wi-Fi QR code").modal(true).build();
                    let filter = gtk::FileFilter::new();
                    filter.set_name(Some("Pictures"));
                    for suffix in ["png", "jpg", "jpeg", "webp"] {
                        filter.add_suffix(suffix);
                    }
                    let filters = gtk::gio::ListStore::new::<gtk::FileFilter>();
                    filters.append(&filter);
                    fd.set_filters(Some(&filters));
                    let Ok(f) = fd.open_future(Some(&ui.window)).await else { return };
                    let Some(path) = f.path() else { return };
                    in_background(move || wifi_in_file(&path)).await
                }
                // GTK converts whatever picture format was copied.
                WifiFrom::Clipboard => match ui.window.clipboard().read_texture_future().await {
                    Ok(Some(t)) => {
                        let png = t.save_to_png_bytes();
                        in_background(move || wifi_in_picture(&png)).await
                    }
                    _ => Err("There is no picture on the clipboard. Copy a screenshot first.".into()),
                },
            };
            let net = match found {
                Ok(n) => n,
                Err(e) => return ed.fail(&sentence(&e)),
            };
            for (name, v) in [("ssid", net.ssid.as_str()), ("password", net.password.as_str()), ("security", net.security.label()), ("hidden", if net.hidden { "yes" } else { "no" })] {
                if let Some(r) = ed.row(name) {
                    r.set(v);
                }
            }
            if ed.title.text().trim().is_empty() {
                ed.title.set_text(&net.name);
            }
            ed.touch();
        });
    }

    fn draft(&self) -> ItemDraft {
        let mut values = Vec::new();
        let mut removed = Vec::new();
        for r in self.rows.borrow().iter() {
            if r.removed.get() {
                if r.existed {
                    removed.push(r.name.clone());
                }
                continue;
            }
            let value = r.get();
            if *value == *r.initial && !(r.new_custom && r.kind == FieldKind::Bool) {
                continue;
            }
            values.push(DraftValue { name: r.name.clone(), value, kind: r.new_custom.then_some(r.kind), url: r.is_url() });
        }
        ItemDraft {
            item: self.item.clone(),
            template: self.template.clone(),
            title: self.title.text().to_string(),
            values,
            removed,
            tags: self.tag_rows.borrow().iter().filter(|t| t.check.is_active()).map(|t| t.name.borrow().clone()).collect(),
            new_tags: self.new_tags.borrow().clone(),
        }
    }

    fn submit(self: &Rc<Self>) {
        let Some(ui) = self.ui.upgrade() else { return };
        if self.busy.replace(true) {
            return;
        }
        self.save.set_sensitive(false);
        self.error.set_revealed(false);
        let draft = self.draft();
        let ed = self.clone();
        let initial_title = ed.initial_title.clone();
        let initial_tags = ed.initial_tags.clone();
        Ui::spawn(async move {
            // A key and a passphrase that do not fit together: ask first.
            let secrets = ui.view().and_then(|v| draft.changed_ssh_secrets(v.state.as_ref()?));
            if let Some(secrets) = secrets
                && let Ok(Some(p)) = gtk::gio::spawn_blocking(move || secrets.problem()).await
                && !widgets::confirm(&ui, p.title(), p.message(), "Save anyway", false).await
            {
                ed.busy.set(false);
                ed.save.set_sensitive(true);
                return;
            }
            let r = vault::try_edit(&ui, move |st, clk| st.save_draft_changes(clk, &draft, &initial_title, &initial_tags, &[])).await;
            ed.busy.set(false);
            ed.save.set_sensitive(true);
            match r {
                Some(Ok(id)) => {
                    if let Some(d) = ed.dialog.upgrade() {
                        d.force_close();
                    }
                    if let Some(p) = ui.vault.borrow().clone() {
                        p.select(&id);
                    }
                    ui.toast("Saved.");
                }
                Some(Err(e)) => ed.fail(&e),
                None => {}
            }
        });
    }
}
