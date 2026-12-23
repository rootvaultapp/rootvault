//! Preferences: locking, clipboard, the tray icon, the browser extension and the open
//! vault's Wi-Fi sync.

use std::rc::Rc;

use adw::prelude::*;

use crate::ui::Ui;

// Both timeouts take any value of their type, u32 (the largest that `glib::timeout_add_seconds`
// takes for the clipboard; minutes are turned into seconds as u64, so they cannot overflow).
// 0 means never; the risk shows under the row while 0 is set.

fn idle_note(minutes: u32) -> &'static str {
    if minutes == 0 {
        "Never locks on its own: while Rootvault runs unlocked, anyone at this computer can open the vault"
    } else {
        "Typing, clicking or scrolling in Rootvault counts as input · 0 = never"
    }
}

fn clip_note(secs: u32) -> &'static str {
    if secs == 0 {
        "Copied secrets stay in the clipboard until Rootvault locks or something else is copied; other apps can read them there"
    } else {
        "Only if the clipboard still holds the copied value · 0 = never"
    }
}

pub fn show(ui: &Rc<Ui>) {
    let s = ui.settings.borrow().clone();
    let dialog = adw::PreferencesDialog::new();
    dialog.set_title("Preferences");
    let page = adw::PreferencesPage::new();

    let locking = adw::PreferencesGroup::builder()
        .title("Locking")
        .description("Rootvault always locks when the computer goes to sleep and when its window is closed.")
        .build();
    let idle = adw::SpinRow::with_range(0.0, f64::from(u32::MAX), 1.0);
    idle.set_title("Lock after no input for (minutes)");
    idle.set_value(f64::from(s.idle_lock_minutes));
    idle.set_subtitle(idle_note(s.idle_lock_minutes));
    let screen = adw::SwitchRow::builder().title("Lock when the screen locks").active(s.lock_on_screen_lock).build();
    locking.add(&idle);
    locking.add(&screen);
    page.add(&locking);

    let clip = adw::PreferencesGroup::builder().title("Clipboard").build();
    let secs = adw::SpinRow::with_range(0.0, f64::from(u32::MAX), 1.0);
    secs.set_title("Clear copied secrets after (seconds)");
    secs.set_value(f64::from(s.clipboard_seconds));
    secs.set_subtitle(clip_note(s.clipboard_seconds));
    clip.add(&secs);
    page.add(&clip);

    let tray = adw::PreferencesGroup::builder().title("System tray").build();
    let tray_row = adw::SwitchRow::builder()
        .title("Show an icon in the system tray")
        .subtitle(if on_gnome() {
            "Closing the window then keeps Rootvault running in the tray, locked. GNOME shows tray icons only with the AppIndicator extension"
        } else {
            "Closing the window then keeps Rootvault running in the tray, locked"
        })
        .active(s.tray)
        .build();
    tray.add(&tray_row);
    page.add(&tray);

    let ext = adw::PreferencesGroup::builder()
        .title("Browser extension")
        .description("Lets the Rootvault extension in your browsers fill and save logins of the open vault. Browsers must be allowed once; they get a login only when you pick it there.")
        .build();
    let ext_row = adw::SwitchRow::builder()
        .title("Browser extension")
        .subtitle("Sets up Firefox, Zen and other Firefox-based browsers, and Chromium, Brave and the other Chromium-based browsers found for this user")
        .active(s.browser_extension)
        .build();
    ext.add(&ext_row);
    fill_paired(ui, &ext);
    page.add(&ext);
    page.add(&custom_dirs_group(ui));
    dialog.add(&page);
    // Per vault: only while one is open.
    if let Some(wifi) = crate::wifi::prefs_group(ui) {
        page.set_title("General");
        page.set_icon_name(Some("preferences-system-symbolic"));
        let wifi_page = adw::PreferencesPage::builder().title("Wi-Fi").icon_name("network-wireless-symbolic").build();
        wifi_page.add(&wifi);
        dialog.add(&wifi_page);
    }

    let save = {
        let (ui, idle, screen, secs, tray_row, ext_row) = (ui.clone(), idle.clone(), screen.clone(), secs.clone(), tray_row.clone(), ext_row.clone());
        move || {
            let mut s = ui.settings.borrow().clone();
            s.idle_lock_minutes = idle.value().round() as u32;
            idle.set_subtitle(idle_note(s.idle_lock_minutes));
            s.lock_on_screen_lock = screen.is_active();
            s.clipboard_seconds = secs.value().round() as u32;
            secs.set_subtitle(clip_note(s.clipboard_seconds));
            s.tray = tray_row.is_active();
            s.browser_extension = ext_row.is_active();
            if s != *ui.settings.borrow() {
                ui.save_settings(s);
            }
        }
    };
    let save = Rc::new(save);
    {
        let save = save.clone();
        idle.connect_value_notify(move |_| save());
    }
    {
        let save = save.clone();
        screen.connect_active_notify(move |_| save());
    }
    {
        let save = save.clone();
        secs.connect_value_notify(move |_| save());
    }
    {
        let save = save.clone();
        tray_row.connect_active_notify(move |_| save());
    }
    ext_row.connect_active_notify(move |_| save());
    ui.present(&dialog);
}

/// Chromium forks keep host manifests in a folder of their own: the user names it here.
fn custom_dirs_group(ui: &Rc<Ui>) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::builder()
        .title("Other Chromium-based browsers")
        .description("A Chromium-based browser that is not set up by itself looks for the connector in a folder of its own, usually NativeMessagingHosts in its profile folder (for example ~/.config/my-browser/NativeMessagingHosts). Add that folder here.")
        .build();
    let entry = adw::EntryRow::builder().title("Add a NativeMessagingHosts folder").show_apply_button(true).build();
    group.add(&entry);
    let add_row = {
        let (ui, group) = (ui.clone(), group.clone());
        move |label: &str, dir: std::path::PathBuf| {
            let row = adw::ActionRow::builder().title(label).use_markup(false).build();
            let remove = gtk::Button::builder().icon_name("user-trash-symbolic").tooltip_text("Remove this folder").valign(gtk::Align::Center).css_classes(["flat"]).build();
            remove.update_property(&[gtk::accessible::Property::Label(&format!("Remove {label}"))]);
            let (ui2, g, r) = (ui.clone(), group.clone(), row.clone());
            remove.connect_clicked(move |_| match crate::browser::remove_custom_dir(&ui2.home, &dir) {
                Ok(()) => g.remove(&r),
                Err(e) => ui2.toast(&e),
            });
            row.add_suffix(&remove);
            group.add(&row);
        }
    };
    for (label, dir) in crate::browser::custom_dirs(&ui.home) {
        add_row(&label, dir);
    }
    let ui = ui.clone();
    entry.connect_apply(move |entry| {
        let active = ui.browser.borrow().is_some();
        let before = crate::browser::custom_dirs(&ui.home);
        match crate::browser::add_custom_dir(&ui.home, &entry.text(), active) {
            Ok(text) => {
                for (label, dir) in crate::browser::custom_dirs(&ui.home) {
                    if !before.iter().any(|(_, d)| *d == dir) {
                        add_row(&label, dir);
                    }
                }
                entry.set_text("");
                ui.toast(&text);
            }
            Err(e) => ui.toast(&e),
        }
    });
    group
}

/// One row per paired browser, with a button that removes it.
fn fill_paired(ui: &Rc<Ui>, group: &adw::PreferencesGroup) {
    for b in crate::browser::paired(ui) {
        let row = adw::ActionRow::builder().title(&b.name).title_selectable(false).use_markup(false).build();
        row.set_subtitle(&paired_since(b.added));
        let remove = gtk::Button::builder().icon_name("user-trash-symbolic").tooltip_text("Remove this browser").valign(gtk::Align::Center).css_classes(["flat"]).build();
        remove.update_property(&[gtk::accessible::Property::Label(&format!("Remove {}", b.name))]);
        let (ui2, g, r, id) = (ui.clone(), group.clone(), row.clone(), b.id.clone());
        remove.connect_clicked(move |_| match crate::browser::forget(&ui2, &id) {
            Ok(()) => g.remove(&r),
            Err(e) => ui2.toast(&format!("Could not remove the browser: {e}")),
        });
        row.add_suffix(&remove);
        group.add(&row);
    }
}

fn paired_since(unix: u64) -> String {
    let date = gtk::glib::DateTime::from_unix_local(unix as i64).ok().and_then(|d| d.format("%x").ok());
    match date {
        Some(d) => format!("Allowed on {d}"),
        None => "Allowed".into(),
    }
}

/// GNOME Shell has no tray of its own (it needs the AppIndicator extension).
fn on_gnome() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|d| d.split(':').any(|d| d.eq_ignore_ascii_case("GNOME")))
}
