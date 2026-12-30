//! Sub-vault links and Travel Mode (design.md §6).

use std::rc::Rc;

use adw::prelude::*;
use rootvault_core::Error;
use rootvault_core::vault::Status;

use crate::manage::Panel;
use crate::ui::Ui;
use crate::{launcher, widgets};

pub fn show(ui: &Rc<Ui>) {
    Panel::open(ui, "Sub-vaults", build);
}

fn build(p: &Rc<Panel>, ui: &Rc<Ui>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    let Some(view) = ui.view() else { return page };
    let Some(st) = view.state.as_ref() else { return page };
    let held: Vec<&str> = view.vaults.iter().filter(|v| v.status == Status::Active).map(|v| v.vault.as_str()).collect();

    let g = adw::PreferencesGroup::builder()
        .title("Linked sub-vaults")
        .description(format!(
            "Every device of “{}” can add itself to these vaults without pairing. A sub-vault holds nothing about this vault; its device list shows the link as one more device.",
            view.name
        ))
        .build();
    let links = st.live_links();
    if links.is_empty() {
        g.add(&widgets::row("No links yet", "Link another vault of this device below."));
    }
    for (id, l) in links {
        let here = held.contains(&l.vault.as_str());
        let row = widgets::row(&l.name, &format!("{}\n{}", l.store, if here { "On this device" } else { "Not on this device" }));
        row.set_subtitle_lines(0);
        if !here && !view.read_only {
            let b = gtk::Button::builder().label("Add this device").valign(gtk::Align::Center).build();
            let (w, id, name, device) = (Rc::downgrade(p), id.to_string(), l.name.clone(), view.device_name.clone());
            b.connect_clicked(move |_| {
                let Some(p) = w.upgrade() else { return };
                open_link(&p, id.clone(), name.clone(), device.clone());
            });
            row.add_suffix(&b);
        }
        if !view.read_only {
            let del = widgets::icon_button("user-trash-symbolic", "Remove this link");
            let (w, id, name) = (Rc::downgrade(p), id.to_string(), l.name.clone());
            del.connect_clicked(move |_| {
                let Some(p) = w.upgrade() else { return };
                let Some(ui) = p.ui.upgrade() else { return };
                let (id, name) = (id.clone(), name.clone());
                Ui::spawn(async move {
                    let body = "The link's device stays a member of the sub-vault until you remove it there (Devices).";
                    if widgets::confirm(&ui, &format!("Remove the link to “{name}”?"), body, "Remove", true).await {
                        let r = ui.call(move |c| c.session.as_mut().map(|s| s.remove_link(&id).map_err(|e| e.to_string())).map(|r| (r, c.view()))).await;
                        if let Some(Some((r, view))) = r {
                            ui.set_view(view);
                            match r {
                                Ok(()) => ui.toast("Link removed."),
                                Err(e) => ui.toast(&e),
                            }
                        }
                        p.refresh();
                    }
                });
            });
            row.add_suffix(&del);
        }
        g.add(&row);
    }
    page.add(&g);

    if !view.read_only {
        let linked: Vec<&str> = st.live_links().into_iter().map(|(_, l)| l.vault.as_str()).collect();
        let others: Vec<_> = view
            .vaults
            .iter()
            .filter(|v| v.status == Status::Active && v.local_id != view.local_id && !linked.contains(&v.vault.as_str()))
            .collect();
        let g = adw::PreferencesGroup::builder()
            .title("Link another vault")
            .description("Needs that vault's master password once; it adds a device named “Linked access” to it.")
            .build();
        if others.is_empty() {
            g.add(&widgets::row("No other vault on this device", "Create or join the sub-vault first (Switch vault → Add)."));
        }
        for v in others {
            let row = widgets::row(&format!("Link “{}”…", v.name), "");
            row.set_activatable(true);
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            let (w, local_id, name) = (Rc::downgrade(p), v.local_id.clone(), v.name.clone());
            row.connect_activated(move |_| {
                if let Some(p) = w.upgrade() {
                    add_link(&p, local_id.clone(), name.clone());
                }
            });
            g.add(&row);
        }
        page.add(&g);
    }
    page
}

fn add_link(p: &Rc<Panel>, local_id: String, name: String) {
    let Some(ui) = p.ui.upgrade() else { return };
    let (p2, ui2) = (p.clone(), ui.clone());
    let intro = format!("Enter the master password of “{name}”. This device signs one block in that vault.");
    widgets::secret_dialog(&ui, "Link a sub-vault", &intro, &["Master password"], "Link", false, move |mut v| {
        let (p, ui, local_id, pw) = (p2.clone(), ui2.clone(), local_id.clone(), v.remove(0));
        async move {
            let r = ui
                .call(move |c| -> Result<_, String> {
                    let (Some(app), Some(s)) = (c.app.as_ref(), c.session.as_mut()) else { return Err("Rootvault is locked.".into()) };
                    let mut sub = app.open_vault(&local_id).map_err(|e| e.to_string())?;
                    let _ = sub.sync();
                    s.create_link(&mut sub, pw.as_bytes(), "Linked access").map_err(|e| match e {
                        Error::WrongPassword => "Wrong master password.".to_string(),
                        e => e.to_string(),
                    })?;
                    Ok((sub.name().to_string(), c.view()))
                })
                .await;
            match r {
                Some(Ok((sub, view))) => {
                    ui.set_view(view);
                    p.refresh();
                    ui.toast(&format!("Linked “{sub}”."));
                    Ok(())
                }
                Some(Err(e)) => Err(e),
                None => Ok(()),
            }
        }
    });
}

fn open_link(p: &Rc<Panel>, id: String, name: String, device: String) {
    let Some(ui) = p.ui.upgrade() else { return };
    let p = p.clone();
    Ui::spawn(async move {
        let body = format!("This device joins “{name}” as “{device}” through the link; no pairing code is needed.");
        if !widgets::confirm(&ui, &format!("Add this device to “{name}”?"), &body, "Add", false).await {
            return;
        }
        let r = ui
            .call(move |c| -> Result<_, String> {
                let (Some(app), Some(s)) = (c.app.as_mut(), c.session.as_ref()) else { return Err("Rootvault is locked.".into()) };
                let sub = app.open_link(s, &id, &device).map_err(|e| e.to_string())?;
                Ok((sub.name().to_string(), c.view()))
            })
            .await;
        match r {
            Some(Ok((sub, view))) => {
                ui.set_view(view);
                p.refresh();
                ui.toast(&format!("This device is now a member of “{sub}”; open it with Switch vault."));
            }
            Some(Err(e)) => widgets::message(&ui, "Could not add this device", &e),
            None => {}
        }
    });
}

/// Travel Mode for the open vault: master password, then a new unlock secret.
pub fn travel(p: &Rc<Panel>) {
    let Some(ui) = p.ui.upgrade() else { return };
    let Some(view) = ui.view() else { return };
    let mut intro = format!(
        "Travel Mode takes “{}” off this device until you return. Its data, settings and store location are erased here; a hidden sign-in that only its master password opens stays. Other vaults stay. To come back: Add a vault → Return from Travel Mode.\n\nSome ideas for before the trip, all optional:",
        view.name
    );
    for l in rootvault_core::travel::CHECKLIST {
        intro.push_str("\n• ");
        intro.push_str(l);
    }
    intro.push_str("\n\nThe unlock secret changes now. One you have never used for Rootvault protects best, because older copies of its data still open with the old one.");
    let (p2, ui2, local_id) = (p.clone(), ui.clone(), view.local_id.clone());
    widgets::secret_dialog(
        &ui,
        "Travel Mode",
        &intro,
        &["Master password", "New unlock secret", "Repeat the new unlock secret"],
        "Take it off this device",
        true,
        move |mut v| {
            let (p, ui, local_id) = (p2.clone(), ui2.clone(), local_id.clone());
            let (master, new, repeat) = (v.remove(0), v.remove(0), v.remove(0));
            async move {
                if new.is_empty() {
                    return Err("Choose a new unlock secret.".into());
                }
                if new != repeat {
                    return Err("The new unlock secrets differ.".into());
                }
                let r = ui
                    .call(move |c| -> Result<(), String> {
                        let app = c.app.as_mut().ok_or("Rootvault is locked.")?;
                        app.enter_travel(&local_id, master.as_bytes(), new.as_bytes()).map_err(|e| match e {
                            Error::WrongPassword => "Wrong master password.".to_string(),
                            e => e.to_string(),
                        })?;
                        c.session = None;
                        c.unlock = Some(new);
                        Ok(())
                    })
                    .await;
                match r {
                    Some(Ok(())) => {
                        if let Some(d) = p.dialog.upgrade() {
                            d.close();
                        }
                        launcher::show_picker(&ui);
                        ui.toast("Travel Mode: the vault is off this device, and the unlock secret has changed.");
                        Ok(())
                    }
                    Some(Err(e)) => Err(e),
                    None => Ok(()),
                }
            }
        },
    );
}
