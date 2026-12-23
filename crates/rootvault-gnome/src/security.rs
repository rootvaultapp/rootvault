//! Security settings (unlock secret, TPM, master password), security alerts and
//! resolving a forked membership history.

use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;
use rootvault_core::flows::{self, SecurityAction};
use rootvault_core::tpm::{self, Access};
use rootvault_core::vault::{AlertKind, ForkChoice, UnlockLink};
use zeroize::Zeroizing;

use crate::backend::View;
use crate::manage::Panel;
use crate::ui::Ui;
use crate::{launcher, vault, widgets};

pub fn show(ui: &Rc<Ui>) {
    Panel::open(ui, "Security", build);
}

fn action_row(p: &Rc<Panel>, title: &str, subtitle: &str, action: SecurityAction) -> adw::ActionRow {
    let row = widgets::row(title, subtitle);
    row.set_activatable(true);
    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    let w = Rc::downgrade(p);
    row.connect_activated(move |_| {
        if let Some(p) = w.upgrade() {
            run(&p, action);
        }
    });
    row
}

fn build(p: &Rc<Panel>, ui: &Rc<Ui>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    let Some(view) = ui.view() else { return page };
    let linked_here = matches!(&view.unlock_link, Some(UnlockLink::Vault { local_id, .. }) if *local_id == view.local_id);

    let g = adw::PreferencesGroup::builder()
        .title("Unlocking this device")
        .description("With the master password there is one secret to remember. A separate passphrase keeps the master password off this device's daily use: someone who learns it here can read the vault, but cannot approve new devices.")
        .build();
    let how = match &view.unlock_link {
        Some(UnlockLink::Vault { .. }) if linked_here => "The master password of this vault".to_string(),
        Some(UnlockLink::Vault { .. }) => "The master password of another vault on this device".to_string(),
        Some(UnlockLink::Pending) => "Will be the master password of the next vault you create or join".to_string(),
        Some(UnlockLink::Separate) => "A separate passphrase".to_string(),
        None => "Unknown".to_string(),
    };
    g.add(&widgets::row("Rootvault unlocks with", &how));
    if view.unlock_outdated {
        let row = action_row(p, "Use the new master password", "The master password changed on another device; this device still unlocks with the old one.", SecurityAction::LinkMaster);
        row.add_css_class("warning");
        g.add(&row);
    } else if !linked_here && !view.read_only {
        g.add(&action_row(p, "Unlock with this vault's master password…", "", SecurityAction::LinkMaster));
    }
    g.add(&action_row(p, if matches!(view.unlock_link, Some(UnlockLink::Separate)) { "Change the unlock passphrase…" } else { "Use a separate passphrase…" }, "", SecurityAction::NewUnlock));
    page.add(&g);

    let g = adw::PreferencesGroup::builder()
        .title("TPM")
        .description("Bound to this device's TPM, the keystore file is useless on another machine and the TPM blocks repeated wrong guesses. If the TPM is cleared or the mainboard replaced, this device has to be paired again.")
        .build();
    let access = if ui.use_tpm { tpm::probe() } else { Access::Absent };
    if view.tpm_bound {
        g.add(&widgets::row("The keystore is bound to the TPM", ""));
        g.add(&action_row(p, "Release it from the TPM…", "", SecurityAction::SetTpm(false)));
    } else {
        match &access {
            Access::Ready => {
                g.add(&widgets::row("The keystore is not bound to the TPM", ""));
                g.add(&action_row(p, "Bind it to the TPM…", "", SecurityAction::SetTpm(true)));
            }
            Access::NoPermission { group, listed: true, .. } => g.add(&widgets::row("Log out and back in", &format!("You are in the group “{group}” now, but this session started before that."))),
            Access::NoPermission { .. } => {
                let row = widgets::row("This user may not use the TPM yet", "Allow it by joining the group that owns the TPM device.");
                if let Some(cmd) = access.group_command() {
                    row.set_activatable(true);
                    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
                    let w = Rc::downgrade(ui);
                    row.connect_activated(move |_| {
                        let (Some(ui), cmd) = (w.upgrade(), cmd.clone()) else { return };
                        Ui::spawn(async move { launcher::group_offer(&ui, cmd).await });
                    });
                }
                g.add(&row);
            }
            Access::NotBuilt => g.add(&widgets::row("This build has no TPM support", "")),
            Access::Absent => g.add(&widgets::row("No TPM found", "The keystore is protected by Argon2id over the unlock secret.")),
            Access::Error(e) => g.add(&widgets::row("The TPM cannot be used", e)),
        }
    }
    page.add(&g);

    let g = adw::PreferencesGroup::builder().title("Vault").build();
    if !view.read_only {
        g.add(&action_row(p, "Change the master password…", "Changes it for every device of this vault.", SecurityAction::ChangeMaster));
    }
    let n = view.alerts.len();
    let alerts = widgets::row("Security alerts", &if n == 0 { "None".to_string() } else { format!("{n} to review") });
    alerts.set_activatable(true);
    alerts.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    let w = Rc::downgrade(ui);
    alerts.connect_activated(move |_| {
        if let Some(ui) = w.upgrade() {
            show_alerts(&ui);
        }
    });
    g.add(&alerts);
    page.add(&g);

    if !view.read_only {
        let g = adw::PreferencesGroup::builder()
            .title("Travel Mode")
            .description("Before a trip, take this vault off the device; someone who makes you unlock it then finds only the vaults you keep here. Back home you reconnect with the master password, without pairing.")
            .build();
        let row = widgets::row("Take this vault off this device…", "Also changes the unlock secret.");
        row.set_activatable(true);
        row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
        let w = Rc::downgrade(p);
        row.connect_activated(move |_| {
            if let Some(p) = w.upgrade() {
                crate::links::travel(&p);
            }
        });
        g.add(&row);
        page.add(&g);
    }
    page
}

/// Ask for the current secret, then (for a new secret) for the new one twice.
fn run(p: &Rc<Panel>, action: SecurityAction) {
    let Some(ui) = p.ui.upgrade() else { return };
    let (unlock_label, _) = launcher::unlock_label(&ui);
    let (title, intro) = match action {
        SecurityAction::SetTpm(true) => ("Bind to the TPM", "The unlock secret stays the same."),
        SecurityAction::SetTpm(false) => ("Release from the TPM", "The keystore is then protected by the unlock secret alone."),
        SecurityAction::NewUnlock => ("Separate unlock passphrase", "First enter what unlocks Rootvault now."),
        SecurityAction::LinkMaster => ("Unlock with the master password", "Rootvault on this device then unlocks with this vault's master password."),
        SecurityAction::ChangeMaster => ("Change the master password", "First enter the current master password."),
    };
    let label = if action.asks_master() { "Master password" } else { unlock_label };
    let (p2, ui2) = (p.clone(), ui.clone());
    widgets::secret_dialog(&ui, title, intro, &[label], if action.takes_new() { "Continue" } else { "Apply" }, false, move |mut v| {
        let (p, ui, current) = (p2.clone(), ui2.clone(), v.remove(0));
        async move {
            if !action.takes_new() {
                return apply(&p, &ui, action, current, Zeroizing::new(String::new()), Zeroizing::new(String::new())).await;
            }
            let cur = current.clone();
            let ok = ui
                .call(move |c| match (c.app.as_ref(), c.session.as_ref()) {
                    (Some(a), Some(s)) => flows::check_current(a, s, action, cur.as_bytes()).map_err(|e| e.to_string()),
                    _ => Err("Rootvault is locked.".to_string()),
                })
                .await;
            match ok {
                Some(Ok(())) => {
                    // Open the second step once this dialog has closed.
                    glib::idle_add_local_once(move || ask_new(&p, &ui, action, current));
                    Ok(())
                }
                Some(Err(e)) => Err(e),
                None => Ok(()),
            }
        }
    });
}

fn ask_new(p: &Rc<Panel>, ui: &Rc<Ui>, action: SecurityAction, current: Zeroizing<String>) {
    let (title, a, b, intro) = match action {
        SecurityAction::ChangeMaster => (
            "New master password",
            "New master password",
            "Repeat the new master password",
            "Every device of this vault needs the new master password from now on. It cannot be recovered.",
        ),
        _ => ("New unlock passphrase", "New unlock passphrase", "Repeat the passphrase", "It unlocks Rootvault on this device only."),
    };
    let (p2, ui2) = (p.clone(), ui.clone());
    widgets::secret_dialog(ui, title, intro, &[a, b], "Change", false, move |mut v| {
        let (p, ui, current) = (p2.clone(), ui2.clone(), current.clone());
        let (new, repeat) = (v.remove(0), v.remove(0));
        async move { apply(&p, &ui, action, current, new, repeat).await }
    });
}

async fn apply(p: &Rc<Panel>, ui: &Rc<Ui>, action: SecurityAction, current: Zeroizing<String>, new: Zeroizing<String>, repeat: Zeroizing<String>) -> Result<(), String> {
    let r = ui
        .call(move |c| -> Result<(String, Option<View>), String> {
            let (Some(app), Some(s)) = (c.app.as_mut(), c.session.as_mut()) else { return Err("Rootvault is locked.".into()) };
            let msg = flows::security(app, s, action, current.as_bytes(), new.as_bytes(), repeat.as_bytes()).map_err(|e| e.to_string())?;
            let linked_here = matches!(app.unlock_link(), Ok(UnlockLink::Vault { ref local_id, .. }) if local_id == s.local_id());
            // Keep the unlock secret the worker remembers in step with the keystore.
            match action {
                SecurityAction::NewUnlock => c.unlock = Some(new),
                SecurityAction::LinkMaster => c.unlock = Some(current),
                SecurityAction::ChangeMaster if linked_here => c.unlock = Some(new),
                _ => {}
            }
            Ok((msg, c.view()))
        })
        .await;
    match r {
        Some(Ok((msg, view))) => {
            ui.set_view(view);
            p.refresh();
            ui.toast(&msg);
            Ok(())
        }
        Some(Err(e)) => Err(e),
        None => Ok(()),
    }
}

// ---- alerts

pub fn show_alerts(ui: &Rc<Ui>) {
    Panel::open(ui, "Security alerts", build_alerts);
}

fn build_alerts(p: &Rc<Panel>, ui: &Rc<Ui>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    let Some(view) = ui.view() else { return page };
    let g = adw::PreferencesGroup::new();
    if view.alerts.is_empty() {
        g.add(&widgets::row("No security alerts", "Rootvault checks the vault folder on every sync."));
    }
    for a in &view.alerts {
        let kind = match a.kind {
            AlertKind::Rollback => "Data disappeared from the vault folder",
            AlertKind::Fork => "The membership history forked",
            AlertKind::Tamper => "A file failed verification",
            AlertKind::Revoked => "This device was removed",
        };
        let row = widgets::row(kind, &format!("{}\n{}", a.message, widgets::fmt_time(a.time)));
        row.set_subtitle_lines(0);
        let b = gtk::Button::builder().label(if a.kind == AlertKind::Fork { "Resolve…" } else { "Dismiss" }).valign(gtk::Align::Center).build();
        let (w, id, kind) = (Rc::downgrade(p), a.id, a.kind);
        b.connect_clicked(move |_| {
            let Some(p) = w.upgrade() else { return };
            let Some(ui) = p.ui.upgrade() else { return };
            if kind == AlertKind::Fork {
                if let Some(d) = p.dialog.upgrade() {
                    d.close();
                }
                return show_fork(&ui);
            }
            Ui::spawn(async move {
                let body = if kind == AlertKind::Rollback {
                    "Dismiss it only if you know why files are missing (for example a restored backup of the folder). This device then uploads again what it still has."
                } else {
                    "The alert is removed from the list."
                };
                if !widgets::confirm(&ui, "Dismiss this alert?", body, "Dismiss", kind == AlertKind::Rollback).await {
                    return;
                }
                if let Some(Err(e)) = vault::session_call(&ui, move |s| s.dismiss_alert(id)).await {
                    ui.toast(&e);
                }
                p.refresh();
            });
        });
        row.add_suffix(&b);
        g.add(&row);
    }
    page.add(&g);
    page
}

// ---- fork

/// Resolve a fork: keep one branch, merge both, or declare the change as not yours.
pub fn show_fork(ui: &Rc<Ui>) {
    let ui = ui.clone();
    Ui::spawn(async move {
        let r = ui.call(|c| c.session.as_ref().map(|s| s.fork_branches().map_err(|e| e.to_string()))).await;
        let (height, branches) = match r {
            Some(Some(Ok(Some(x)))) => x,
            Some(Some(Ok(None))) => return ui.toast("There is no fork to resolve."),
            Some(Some(Err(e))) => return ui.toast(&format!("Cannot read the fork: {e}")),
            _ => return,
        };
        let page = adw::PreferencesPage::new();
        let g = adw::PreferencesGroup::builder()
            .title("Two versions of the device list")
            .description(format!(
                "At block {height}, two devices changed the devices or the master password at the same time, each without seeing the other. Choose which version continues. The vault stays read-only until then."
            ))
            .build();
        let (dialog, _) = widgets::dialog("Resolve the fork", 540, 600, &page);
        let add = |g: &adw::PreferencesGroup, title: &str, subtitle: &str, choice: ForkChoice| {
            let row = widgets::row(title, subtitle);
            row.set_subtitle_lines(0);
            row.set_activatable(true);
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            let (w, d) = (Rc::downgrade(&ui), dialog.downgrade());
            row.connect_activated(move |_| {
                if let Some(ui) = w.upgrade() {
                    resolve(&ui, choice, d.clone());
                }
            });
            g.add(&row);
        };
        for (i, b) in branches.iter().enumerate() {
            let mut sub = format!("{} · devices: {}", widgets::fmt_time(b.time), b.members.join(", "));
            if b.blocks > 1 {
                sub.push_str(&format!(" · {} changes", b.blocks));
            }
            if !b.member {
                sub.push_str("\nThis device is not part of this version.");
            }
            add(&g, &format!("Keep the version made by {}", b.author), &sub, ForkChoice::Keep(i));
        }
        page.add(&g);
        let g = adw::PreferencesGroup::new();
        add(&g, "Merge both versions", "Devices added in either version stay; a device revoked in either version is revoked.", ForkChoice::Merge);
        add(&g, "I did not make one of these changes", "Go back to the devices from before the fork and set a new master password. Use this if someone else may know the master password.", ForkChoice::Compromised);
        page.add(&g);
        ui.present(&dialog);
    });
}

fn resolve(ui: &Rc<Ui>, choice: ForkChoice, dialog: glib::WeakRef<adw::Dialog>) {
    let compromised = choice == ForkChoice::Compromised;
    let labels: &[&str] = if compromised { &["Master password", "New master password", "Repeat the new master password"] } else { &["Master password"] };
    let ui2 = ui.clone();
    widgets::secret_dialog(ui, "Resolve the fork", "This writes a new block that every device follows.", labels, "Resolve", compromised, move |mut v| {
        let (ui, dialog) = (ui2.clone(), dialog.clone());
        let pw = v.remove(0);
        let new = compromised.then(|| (v.remove(0), v.remove(0)));
        async move {
            if let Some((a, b)) = &new {
                if a.is_empty() {
                    return Err("Enter a new master password.".to_string());
                }
                if a != b {
                    return Err("The two new entries differ.".to_string());
                }
            }
            let new = new.map(|(a, _)| a);
            let r = ui
                .call(move |c| -> Result<Option<View>, String> {
                    let (Some(app), Some(s)) = (c.app.as_mut(), c.session.as_mut()) else { return Err("Rootvault is locked.".into()) };
                    s.resolve_fork(choice, pw.as_bytes(), new.as_ref().map(|n| n.as_bytes())).map_err(|e| e.to_string())?;
                    if let Some(n) = new
                        && app.master_password_changed(s, n.as_bytes()).unwrap_or(false)
                    {
                        c.unlock = Some(n);
                    }
                    Ok(c.view())
                })
                .await;
            match r {
                Some(Ok(view)) => {
                    ui.set_view(view);
                    if let Some(d) = dialog.upgrade() {
                        d.close();
                    }
                    ui.toast("Fork resolved.");
                    Ok(())
                }
                Some(Err(e)) => Err(e),
                None => Ok(()),
            }
        }
    });
}
