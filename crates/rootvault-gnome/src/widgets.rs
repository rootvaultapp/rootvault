//! Small shared widgets: styles, tag chips, the pairing code grid, rows that never
//! interpret user data as markup, and the confirm and secret-entry dialogs.

use std::future::Future;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gdk, glib};
use rootvault_core::model::TAG_COLORS;
use rootvault_core::pairing::Code;
use rootvault_desktop::dates::{self, DateStyle};
use zeroize::Zeroizing;

use crate::ui::Ui;

/// Hex values for the named tag colors of `model::TAG_COLORS`, and whether the chip
/// needs dark text on them.
fn palette(name: &str) -> (&'static str, bool) {
    match name {
        "red" => ("#e01b24", false),
        "orange" => ("#e66100", false),
        "yellow" => ("#f6d32d", true),
        "green" => ("#2ec27e", true),
        "teal" => ("#2190a4", false),
        "blue" => ("#3584e4", false),
        "purple" => ("#9141ac", false),
        "pink" => ("#dc8add", true),
        _ => ("#77767b", false),
    }
}

/// App-wide styles. Tag chips with `#rrggbb` colors get their rule when first used.
pub fn load_css() {
    let mut css = String::from(
        ".tag-chip { border-radius: 999px; padding: 1px 8px; font-size: smaller; font-weight: bold; }\n\
         .code-emoji { font-size: 30px; }\n\
         .code-letters { font-family: monospace; font-size: larger; font-weight: bold; letter-spacing: 2px; }\n\
         .secret-value { font-family: monospace; }\n\
         .generated-value { font-family: monospace; font-size: 1.4em; }\n\
         levelbar.strength-weak block.filled { background-color: @error_color; }\n\
         levelbar.strength-fair block.filled { background-color: @warning_color; }\n\
         levelbar.strength-strong block.filled { background-color: @success_color; }\n\
         button.color-swatch { min-width: 0; min-height: 0; padding: 3px; border-radius: 999px; }\n\
         .swatch-dot { min-width: 20px; min-height: 20px; border-radius: 999px; }\n\
         .tag-dot { min-width: 9px; min-height: 9px; border-radius: 999px; }\n\
         button.filter-chip { min-height: 0; padding: 2px 10px; border-radius: 999px; font-size: smaller; }\n\
         button.filter-chip:checked { background-color: @accent_bg_color; color: @accent_fg_color; }\n\
         button.filter-chip:checked .tag-dot { box-shadow: 0 0 0 1px @accent_fg_color; }\n\
         button.filter-mode { min-height: 0; padding: 0 6px; font-size: smaller; }\n\
         button.filter-on { color: @accent_color; }\n",
    );
    for name in TAG_COLORS {
        let (hex, dark) = palette(name);
        css.push_str(&chip_rule(&format!("tag-{name}"), hex, dark));
    }
    add_css(&css);
}

fn chip_rule(class: &str, hex: &str, dark_text: bool) -> String {
    let fg = if dark_text { "rgba(0,0,0,0.8)" } else { "white" };
    format!(".{class} {{ background-color: {hex}; color: {fg}; }}\n")
}

fn add_css(css: &str) {
    let Some(display) = gdk::Display::default() else { return };
    let provider = gtk::CssProvider::new();
    provider.load_from_string(css);
    gtk::style_context_add_provider_for_display(&display, &provider, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);
}

thread_local! {
    static HEX_CLASSES: std::cell::RefCell<std::collections::BTreeSet<String>> = const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

/// CSS class for a tag color: a palette name or a validated `#rrggbb`.
pub fn tag_class(color: &str) -> String {
    if TAG_COLORS.contains(&color) {
        return format!("tag-{color}");
    }
    let valid = color.len() == 7 && color.starts_with('#') && color[1..].chars().all(|c| c.is_ascii_hexdigit());
    if !valid {
        return "tag-gray".into();
    }
    let hex = color[1..].to_ascii_lowercase();
    let class = format!("tag-hex-{hex}");
    HEX_CLASSES.with(|set| {
        if set.borrow_mut().insert(class.clone()) {
            // Dark text on light colors (relative luminance).
            let v = u32::from_str_radix(&hex, 16).unwrap_or(0);
            let (r, g, b) = (((v >> 16) & 0xff) as f64, ((v >> 8) & 0xff) as f64, (v & 0xff) as f64);
            let light = 0.2126 * r + 0.7152 * g + 0.0722 * b > 160.0;
            add_css(&chip_rule(&class, &format!("#{hex}"), light));
        }
    });
    class
}

/// A colored tag label.
pub fn tag_chip(name: &str, color: &str) -> gtk::Label {
    let l = gtk::Label::builder().label(name).valign(gtk::Align::Center).build();
    l.add_css_class("tag-chip");
    l.add_css_class(&tag_class(color));
    l
}

/// Colored round buttons for the tag palette; one is picked at a time.
pub struct ColorPicker {
    pub widget: gtk::Box,
    buttons: Vec<(&'static str, gtk::ToggleButton)>,
}

impl ColorPicker {
    pub fn new(selected: &str) -> Rc<Self> {
        let widget = gtk::Box::new(gtk::Orientation::Horizontal, 2);
        widget.set_valign(gtk::Align::Center);
        let mut buttons: Vec<(&'static str, gtk::ToggleButton)> = Vec::new();
        for name in TAG_COLORS {
            let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
            dot.add_css_class("swatch-dot");
            dot.add_css_class(&tag_class(name));
            dot.set_halign(gtk::Align::Center);
            dot.set_valign(gtk::Align::Center);
            let check = gtk::Image::from_icon_name("object-select-symbolic");
            check.set_pixel_size(12);
            check.set_margin_start(4);
            check.set_margin_end(4);
            check.set_valign(gtk::Align::Center);
            dot.append(&check);
            let b = gtk::ToggleButton::builder().child(&dot).tooltip_text(*name).valign(gtk::Align::Center).build();
            b.add_css_class("flat");
            b.add_css_class("color-swatch");
            b.update_property(&[gtk::accessible::Property::Label(name)]);
            if let Some((_, first)) = buttons.first() {
                b.set_group(Some(first));
            }
            check.set_visible(false);
            let c = check.downgrade();
            b.connect_toggled(move |b| {
                if let Some(c) = c.upgrade() {
                    c.set_visible(b.is_active());
                }
            });
            widget.append(&b);
            buttons.push((name, b));
        }
        let p = Rc::new(ColorPicker { widget, buttons });
        p.set(selected);
        p
    }

    /// Pick a palette color; any other value (a `#rrggbb` color) picks none.
    pub fn set(&self, color: &str) {
        for (name, b) in &self.buttons {
            if *name == color {
                b.set_active(true);
            }
        }
        if !TAG_COLORS.contains(&color) {
            for (_, b) in &self.buttons {
                b.set_active(false);
            }
        }
    }

    pub fn selected(&self) -> Option<&'static str> {
        self.buttons.iter().find(|(_, b)| b.is_active()).map(|(n, _)| *n)
    }

    pub fn connect_changed(&self, f: impl Fn(&'static str) + Clone + 'static) {
        for (name, b) in &self.buttons {
            let (name, f) = (*name, f.clone());
            b.connect_toggled(move |b| {
                if b.is_active() {
                    f(name);
                }
            });
        }
    }
}

/// A row of tag chips (wrapping is left to the caller's container).
pub fn tag_chips(tags: &[(String, String)]) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Horizontal, 4);
    b.set_valign(gtk::Align::Center);
    for (name, color) in tags {
        b.append(&tag_chip(name, color));
    }
    b
}

/// The pairing code: a 3×3 emoji grid and the 15 letters under it.
pub fn code_widget(code: &Code) -> gtk::Box {
    let outer = gtk::Box::new(gtk::Orientation::Vertical, 8);
    outer.set_halign(gtk::Align::Center);
    let grid = gtk::Grid::builder().row_spacing(6).column_spacing(18).halign(gtk::Align::Center).build();
    for (i, e) in code.emojis.iter().enumerate() {
        let l = gtk::Label::new(Some(e));
        l.add_css_class("code-emoji");
        grid.attach(&l, (i % 3) as i32, (i / 3) as i32, 1, 1);
    }
    outer.append(&grid);
    let letters = gtk::Label::builder().label(&code.letters).halign(gtk::Align::Center).build();
    letters.add_css_class("code-letters");
    outer.append(&letters);
    outer
}

/// An action row whose title and subtitle are plain text (rows treat both as markup by
/// default, which breaks on `&` or `<` in user data).
pub fn row(title: &str, subtitle: &str) -> adw::ActionRow {
    adw::ActionRow::builder().title(title).subtitle(subtitle).use_markup(false).build()
}

/// A flat icon button with a tooltip.
pub fn icon_button(icon: &str, tooltip: &str) -> gtk::Button {
    let b = gtk::Button::builder().icon_name(icon).tooltip_text(tooltip).valign(gtk::Align::Center).build();
    b.add_css_class("flat");
    b
}

/// Ask a yes/no question. Returns true for `accept`.
pub async fn confirm(ui: &Rc<Ui>, heading: &str, body: &str, accept: &str, destructive: bool) -> bool {
    let d = adw::AlertDialog::new(Some(heading), Some(body));
    d.add_response("cancel", "Cancel");
    d.add_response("ok", accept);
    d.set_response_appearance("ok", if destructive { adw::ResponseAppearance::Destructive } else { adw::ResponseAppearance::Suggested });
    d.set_default_response(Some(if destructive { "cancel" } else { "ok" }));
    d.set_close_response("cancel");
    ui.present(&d);
    // `present` registered it so a lock closes it; wait for the answer.
    let (tx, rx) = async_channel::bounded::<bool>(1);
    d.connect_response(None, move |_, r| {
        let _ = tx.try_send(r == "ok");
    });
    rx.recv().await.unwrap_or(false)
}

/// Show a message with a single OK button.
pub fn message(ui: &Rc<Ui>, heading: &str, body: &str) {
    let d = adw::AlertDialog::new(Some(heading), Some(body));
    d.add_response("ok", "OK");
    d.set_default_response(Some("ok"));
    ui.present(&d);
}

/// A dialog that asks for one or more secrets and runs `run` with them. While `run`
/// works, the dialog shows a spinner; an `Err` message is shown in the dialog, which
/// stays open for another try; `Ok` closes it. `intro` is plain text.
pub fn secret_dialog<F, Fut>(ui: &Rc<Ui>, title: &str, intro: &str, labels: &[&str], confirm_label: &str, destructive: bool, run: F)
where
    F: Fn(Vec<Zeroizing<String>>) -> Fut + 'static,
    Fut: Future<Output = Result<(), String>> + 'static,
{
    let dialog = adw::Dialog::builder().title(title).content_width(440).build();
    let view = adw::ToolbarView::new();
    view.add_top_bar(&adw::HeaderBar::new());
    let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
    body.set_margin_top(12);
    body.set_margin_bottom(18);
    body.set_margin_start(18);
    body.set_margin_end(18);
    if !intro.is_empty() {
        let l = gtk::Label::builder().label(intro).wrap(true).xalign(0.0).build();
        body.append(&l);
    }
    let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
    list.add_css_class("boxed-list");
    let entries: Vec<adw::PasswordEntryRow> = labels.iter().map(|l| adw::PasswordEntryRow::builder().title(*l).build()).collect();
    for e in &entries {
        list.append(e);
    }
    body.append(&list);
    let error = gtk::Label::builder().wrap(true).xalign(0.0).visible(false).build();
    error.add_css_class("error");
    body.append(&error);
    let spinner = adw::Spinner::builder().visible(false).build();
    let button = gtk::Button::builder().label(confirm_label).halign(gtk::Align::End).build();
    button.add_css_class(if destructive { "destructive-action" } else { "suggested-action" });
    let actions = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    actions.set_halign(gtk::Align::End);
    actions.append(&spinner);
    actions.append(&button);
    body.append(&actions);
    // Long intros (Travel Mode's checklist) scroll instead of pushing the entries off a
    // small window.
    let scroll = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).propagate_natural_height(true).child(&body).build();
    view.set_content(Some(&scroll));
    dialog.set_child(Some(&view));

    let run = Rc::new(run);
    let submit = {
        let (dialog, entries, error, spinner, button) = (dialog.clone(), entries.clone(), error.clone(), spinner.clone(), button.clone());
        Rc::new(move || {
            if !button.is_sensitive() {
                return;
            }
            let values: Vec<Zeroizing<String>> = entries.iter().map(|e| Zeroizing::new(e.text().to_string())).collect();
            button.set_sensitive(false);
            spinner.set_visible(true);
            error.set_visible(false);
            let (dialog, entries, error, spinner, button, run) = (dialog.clone(), entries.clone(), error.clone(), spinner.clone(), button.clone(), run.clone());
            glib::spawn_future_local(async move {
                let res = run(values).await;
                spinner.set_visible(false);
                button.set_sensitive(true);
                match res {
                    Ok(()) => {
                        for e in &entries {
                            e.set_text("");
                        }
                        dialog.force_close();
                    }
                    Err(msg) => {
                        error.set_label(&msg);
                        error.set_visible(true);
                        if let Some(first) = entries.first() {
                            first.grab_focus();
                        }
                    }
                }
            });
        })
    };
    // `submit` holds the dialog's widgets, and their handlers call it: the slot is
    // emptied when the dialog closes, which breaks that reference cycle.
    let submit: Rc<dyn Fn()> = submit;
    let slot = Rc::new(std::cell::RefCell::new(Some(submit)));
    let fire = {
        let slot = slot.clone();
        move || {
            let f = slot.borrow().clone();
            if let Some(f) = f {
                f();
            }
        }
    };
    {
        let fire = fire.clone();
        button.connect_clicked(move |_| fire());
    }
    // Enter moves to the next entry, and submits on the last one.
    for (i, e) in entries.iter().enumerate() {
        let next = entries.get(i + 1).cloned();
        let fire = fire.clone();
        e.connect_entry_activated(move |_| match &next {
            Some(n) => {
                n.grab_focus();
            }
            None => fire(),
        });
    }
    // Typed secrets don't outlive the dialog in its entries.
    {
        let entries = entries.clone();
        dialog.connect_closed(move |_| {
            for e in &entries {
                e.set_text("");
            }
            slot.borrow_mut().take();
        });
    }
    ui.present(&dialog);
    if let Some(first) = entries.first() {
        first.grab_focus();
    }
}

/// How the user's region writes dates (`LC_TIME`).
pub fn dates() -> Rc<DateStyle> {
    thread_local! {
        static STYLE: Rc<DateStyle> = {
            let (y, m, d, hour, minute) = dates::SAMPLE;
            let at = glib::DateTime::from_local(y, m, d, hour, minute, 0.0).ok();
            let text = |f: &str| at.as_ref().and_then(|t| t.format(f).ok()).map(|s| s.to_string()).unwrap_or_default();
            Rc::new(DateStyle::from_samples(&text("%x"), &text("%X")))
        };
    }
    STYLE.with(Rc::clone)
}

/// The stored form (`YYYY-MM-DD`) of a date the user typed.
pub fn parse_date(text: &str) -> Option<String> {
    dates().parse(text, dates::this_year())
}

/// A time stamp (milliseconds since the epoch) in local time.
pub fn fmt_time(ms: u64) -> String {
    glib::DateTime::from_unix_local((ms / 1000) as i64)
        .and_then(|t| Ok(dates().moment(&t.format("%Y-%m-%d")?, t.hour() as u32, t.minute() as u32)))
        .unwrap_or_default()
}

/// Keep `state` alive while `dialog` is open. The dialog's widgets reach the state only
/// through weak references (a strong one in a signal handler of a widget the state
/// holds would be a reference cycle), so something has to own it.
pub fn keep_alive<T: 'static>(dialog: &impl IsA<adw::Dialog>, state: Rc<T>) {
    let keep = std::cell::RefCell::new(Some(state));
    dialog.connect_closed(move |_| {
        keep.borrow_mut().take();
    });
}

/// A dialog with a header bar over `content`.
pub fn dialog(title: &str, width: i32, height: i32, content: &impl IsA<gtk::Widget>) -> (adw::Dialog, adw::HeaderBar) {
    let d = adw::Dialog::builder().title(title).content_width(width).content_height(height).build();
    let header = adw::HeaderBar::new();
    let view = adw::ToolbarView::new();
    view.add_top_bar(&header);
    view.set_content(Some(content));
    d.set_child(Some(&view));
    (d, header)
}

/// A wrapped, left-aligned label with CSS classes.
pub fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::builder().label(text).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).xalign(0.0).build();
    for c in classes {
        l.add_css_class(c);
    }
    l
}
