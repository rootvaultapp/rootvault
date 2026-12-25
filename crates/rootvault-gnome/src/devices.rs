//! Devices of the vault: members, pairing requests, file-based onboarding and the
//! membership history.

use std::rc::Rc;

use adw::prelude::*;
use rootvault_core::Session;
use rootvault_core::crypto::Hash;
use rootvault_core::pairing::Code;
use zeroize::Zeroizing;

use crate::manage::Panel;
use crate::ui::Ui;
use crate::{qr, vault, widgets};

pub fn show(ui: &Rc<Ui>) {
    Panel::open(ui, "Devices", build);
}

fn build(p: &Rc<Panel>, ui: &Rc<Ui>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    let Some(view) = ui.view() else { return page };
    let ro = view.read_only;
    let name_of = |id: &Hash| view.members.iter().find(|m| m.id == *id).map(|m| m.name.clone()).unwrap_or_else(|| format!("device {}", id.short()));

    if let Some(e) = &view.requests_error {
        let g = adw::PreferencesGroup::builder().title("Waiting for approval").build();
        g.add(&widgets::label(e, &["error"]));
        page.add(&g);
    } else if view.requests.is_empty() && !ro {
        let g = adw::PreferencesGroup::builder()
            .title("Waiting for approval")
            .description(format!(
                "No device is waiting. Requests are read from {}; a new device has to join through this same folder or address, not through a copy of it.",
                rootvault_core::flows::display_location(&view.store)
            ))
            .build();
        page.add(&g);
    }
    if !view.requests.is_empty() {
        let g = adw::PreferencesGroup::builder()
            .title("Waiting for approval")
            .description("Approve a device only if it shows exactly the same code. A different code means someone else made the request.")
            .build();
        for r in &view.requests {
            let b = gtk::Box::new(gtk::Orientation::Vertical, 10);
            b.set_margin_top(12);
            b.set_margin_bottom(12);
            b.set_margin_start(12);
            b.set_margin_end(12);
            let title = widgets::label(&r.name, &["heading"]);
            title.set_xalign(0.5);
            b.append(&title);
            b.append(&widgets::code_widget(&r.code));
            if !r.current {
                b.append(&widgets::label("This request was made before the vault last changed. Start the join again on that device.", &["warning"]));
            }
            let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            buttons.set_halign(gtk::Align::Center);
            let reject = gtk::Button::builder().label("Reject").build();
            let approve = gtk::Button::builder().label("Approve…").sensitive(r.current && !ro).build();
            approve.add_css_class("suggested-action");
            buttons.append(&reject);
            buttons.append(&approve);
            b.append(&buttons);
            let (w, id, name) = (Rc::downgrade(p), r.id, r.name.clone());
            approve.connect_clicked(move |_| {
                let Some(p) = w.upgrade() else { return };
                let Some(ui) = p.ui.upgrade() else { return };
                let (p2, ui2) = (p.clone(), ui.clone());
                widgets::secret_dialog(
                    &ui,
                    &format!("Approve “{name}”"),
                    "The device gets access to everything in this vault. Enter the master password to approve it.",
                    &["Master password"],
                    "Approve",
                    false,
                    move |mut v| {
                        let (p, ui, pw) = (p2.clone(), ui2.clone(), v.remove(0));
                        async move {
                            match vault::session_call(&ui, move |s| s.approve_request(&id, pw.as_bytes()).map(|_| ())).await {
                                Some(Ok(())) => {
                                    p.refresh();
                                    ui.toast("Device approved.");
                                    Ok(())
                                }
                                Some(Err(e)) => Err(e),
                                None => Ok(()),
                            }
                        }
                    },
                );
            });
            let (w, id, name) = (Rc::downgrade(p), r.id, r.name.clone());
            reject.connect_clicked(move |_| {
                let Some(p) = w.upgrade() else { return };
                let Some(ui) = p.ui.upgrade() else { return };
                let name = name.clone();
                Ui::spawn(async move {
                    if !widgets::confirm(&ui, &format!("Reject “{name}”?"), "The request is deleted. The device can ask again.", "Reject", true).await {
                        return;
                    }
                    if let Some(Err(e)) = vault::session_call(&ui, move |s| s.reject_request(&id)).await {
                        ui.toast(&e);
                    }
                    p.refresh();
                });
            });
            g.add(&adw::PreferencesRow::builder().child(&b).activatable(false).build());
        }
        page.add(&g);
    }

    let g = adw::PreferencesGroup::builder().title("Devices of this vault").build();
    for m in &view.members {
        let me = m.id == view.device;
        let title = if me { format!("{} (this device)", m.name) } else { m.name.clone() };
        let mut about = format!("Added {} by {}", widgets::fmt_time(m.added), name_of(&m.by));
        let paper = view.papers.iter().find(|p| p.device == m.id);
        if let Some(p) = paper {
            about = format!("Paper backup from {} by {}, {}", widgets::fmt_time(m.added), p.by, p.info.summary());
            for h in &p.hints {
                about.push('\n');
                about.push_str(h);
            }
        }
        let row = widgets::row(&title, &about);
        if let Some(p) = paper {
            row.add_prefix(&gtk::Image::from_icon_name(if p.hints.is_empty() { "printer-symbolic" } else { "dialog-warning-symbolic" }));
        }
        if !me && !ro {
            let b = gtk::Button::builder().label("Revoke…").valign(gtk::Align::Center).build();
            b.add_css_class("flat");
            b.add_css_class("destructive-action");
            let (w, id, name, on_paper) = (Rc::downgrade(p), m.id, m.name.clone(), paper.is_some());
            b.connect_clicked(move |_| {
                let Some(p) = w.upgrade() else { return };
                let Some(ui) = p.ui.upgrade() else { return };
                let (p2, ui2) = (p.clone(), ui.clone());
                widgets::secret_dialog(
                    &ui,
                    &format!("Revoke “{name}”"),
                    if on_paper {
                        "The sheet no longer opens the vault. Someone who already used it may still hold a copy of the entries: change the passwords if it was stolen."
                    } else {
                        "The device loses access to everything saved from now on. It may still hold a copy of what it has seen: change the passwords it knew if it was lost or stolen."
                    },
                    &["Master password"],
                    "Revoke",
                    true,
                    move |mut v| {
                        let (p, ui, pw) = (p2.clone(), ui2.clone(), v.remove(0));
                        async move {
                            match vault::session_call(&ui, move |s| s.revoke(&id, pw.as_bytes()).map(|_| ())).await {
                                Some(Ok(())) => {
                                    p.refresh();
                                    ui.toast("Device revoked.");
                                    Ok(())
                                }
                                Some(Err(e)) => Err(e),
                                None => Ok(()),
                            }
                        }
                    },
                );
            });
            row.add_suffix(&b);
        }
        g.add(&row);
    }
    page.add(&g);

    if !ro {
        let g = adw::PreferencesGroup::builder()
            .title("Paper backup")
            .description("If you lose all devices of this vault, only a paper backup gets you back in: a printed sheet that can add a new device.")
            .build();
        let b = adw::ButtonRow::builder().title("Make a paper backup…").start_icon_name("printer-symbolic").build();
        let w = Rc::downgrade(p);
        b.connect_activated(move |_| {
            let Some(p) = w.upgrade() else { return };
            let Some(ui) = p.ui.upgrade() else { return };
            let w = Rc::downgrade(&p);
            crate::paper::create(&ui, move || {
                if let Some(p) = w.upgrade() {
                    p.refresh();
                }
            });
        });
        g.add(&b);
        page.add(&g);

        let g = adw::PreferencesGroup::builder()
            .title("Add a device with QR codes or a file")
            .description("For a device that does not use the vault folder yet. On it choose “Join with QR codes or a file”: scan the code it shows with this computer's camera, or bring its request file here and take the sign-in file back.")
            .build();
        let scan = adw::ButtonRow::builder().title("Scan a new device's QR code…").start_icon_name("camera-photo-symbolic").build();
        let w = Rc::downgrade(p);
        scan.connect_activated(move |_| {
            let Some(p) = w.upgrade() else { return };
            let Some(ui) = p.ui.upgrade() else { return };
            Ui::spawn(async move { approve_qr(&p, &ui).await });
        });
        g.add(&scan);
        let b = adw::ButtonRow::builder().title("Approve a request file…").start_icon_name("document-open-symbolic").build();
        let w = Rc::downgrade(p);
        b.connect_activated(move |_| {
            let Some(p) = w.upgrade() else { return };
            let Some(ui) = p.ui.upgrade() else { return };
            Ui::spawn(async move { approve_file(&p, &ui).await });
        });
        g.add(&b);
        page.add(&g);
    }

    let g = adw::PreferencesGroup::builder().title("History").description("Every change of the devices and the master password, newest first.").build();
    for (height, hash, meta) in view.chain.iter().rev() {
        let row = match meta {
            Some(m) => widgets::row(&format!("{} {}", m.member_name(&m.author), m.kind.describe()), &format!("{} · block {height} · {}", widgets::fmt_time(m.time), hash.short())),
            None => widgets::row("(a change this device cannot read)", &format!("block {height} · {}", hash.short())),
        };
        g.add(&row);
    }
    page.add(&g);
    page
}

/// Ask whether a code matches what another device shows.
async fn compare(ui: &Rc<Ui>, heading: &str, body: &str, code: &Code, yes: &str) -> bool {
    let d = adw::AlertDialog::new(Some(heading), Some(body));
    d.set_extra_child(Some(&widgets::code_widget(code)));
    d.add_response("no", "No");
    d.add_response("yes", yes);
    d.set_response_appearance("yes", adw::ResponseAppearance::Suggested);
    d.set_close_response("no");
    ui.present(&d);
    let (tx, rx) = async_channel::bounded::<bool>(1);
    d.connect_response(None, move |_, r| {
        let _ = tx.try_send(r == "yes");
    });
    rx.recv().await.unwrap_or(false)
}

/// The master password for approving `name`; the approval itself runs in `approve` (on
/// the worker), and its result comes back once the dialog closed on success.
async fn approve_with_master<T: Send + 'static>(
    ui: &Rc<Ui>,
    name: &str,
    approve: impl Fn(&mut Session, &[u8]) -> rootvault_core::Result<T> + Send + Sync + 'static,
) -> Option<T> {
    let (tx, rx) = async_channel::bounded::<T>(1);
    let ui2 = ui.clone();
    let approve = std::sync::Arc::new(approve);
    widgets::secret_dialog(ui, &format!("Approve “{name}”"), "The device gets access to everything in this vault.", &["Master password"], "Approve", false, move |mut v: Vec<Zeroizing<String>>| {
        let (ui, pw, approve, tx) = (ui2.clone(), v.remove(0), approve.clone(), tx.clone());
        async move {
            match vault::session_call(&ui, move |s| approve(s, pw.as_bytes())).await {
                Some(Ok(out)) => {
                    let _ = tx.try_send(out);
                    Ok(())
                }
                Some(Err(e)) => Err(e),
                None => Ok(()),
            }
        }
    });
    rx.recv().await.ok()
}

/// QR onboarding on the member device: scan the new device's request, approve it, show
/// the answer for the new device to scan. The camera is the trusted channel, so there is
/// no code to compare.
async fn approve_qr(p: &Rc<Panel>, ui: &Rc<Ui>) {
    let intro = "On the new device choose “Join with QR codes or a file”. Hold its screen in front of this computer's camera until every part is read.";
    let Some(bytes) = qr::scan(ui, "Scan the new device's code", intro).await else { return };
    let r = ui.call(move |_| Session::inspect_request_file(&bytes).map(|(req, _)| (bytes, req.name)).map_err(|e| e.to_string())).await;
    let (bytes, name) = match r {
        Some(Ok(x)) => x,
        Some(Err(e)) => return widgets::message(ui, "Cannot use this code", &e),
        None => return,
    };
    let Some(answer) = approve_with_master(ui, &name, move |s, pw| s.approve_request_qr(&bytes, pw)).await else { return };
    p.refresh();
    let frames = rootvault_core::pairing::qr_frames(&answer);
    let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
    body.set_margin_top(12);
    body.set_margin_bottom(18);
    body.set_margin_start(18);
    body.set_margin_end(18);
    body.append(&widgets::label(&format!("“{name}” is a member now. On it, choose “Scan the answer” and hold it in front of this code until it has read every part."), &[]));
    body.append(&qr::animated(&frames));
    body.append(&widgets::label(
        "The code holds the login of the vault's storage: show it only to the new device. Without it the device cannot finish; if you close this too early, revoke the device and start again.",
        &["dim-label"],
    ));
    let done = gtk::Button::builder().label("Done").halign(gtk::Align::Center).build();
    done.add_css_class("pill");
    body.append(&done);
    let scroll = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).propagate_natural_height(true).child(&body).build();
    let (d, _) = widgets::dialog("Answer for the new device", 480, 600, &scroll);
    let w = d.downgrade();
    done.connect_clicked(move |_| {
        if let Some(d) = w.upgrade() {
            d.close();
        }
    });
    ui.present(&d);
}

/// File-based onboarding on the member device: request file in, sign-in file out.
async fn approve_file(p: &Rc<Panel>, ui: &Rc<Ui>) {
    let d = gtk::FileDialog::builder().title("Open the request file").modal(true).build();
    let Ok(file) = d.open_future(Some(&ui.window)).await else { return };
    let Some(path) = file.path() else { return };
    let r = ui
        .call(move |_| -> Result<(Vec<u8>, String, Code), String> {
            let bytes = std::fs::read(&path).map_err(|e| format!("Cannot read the file: {e}"))?;
            let (req, code) = Session::inspect_request_file(&bytes).map_err(|e| e.to_string())?;
            Ok((bytes, req.name, code))
        })
        .await;
    let (bytes, name, code) = match r {
        Some(Ok(x)) => x,
        Some(Err(e)) => return widgets::message(ui, "Cannot use the request file", &e),
        None => return,
    };
    if !compare(ui, &format!("Approve “{name}”?"), "Does the new device show exactly this code? If not, the file did not come from it.", &code, "Yes, continue").await {
        return;
    }
    // The master password, then the block is written and the sign-in file comes back.
    let Some((signin, second)) = approve_with_master(ui, &name, move |s, pw| s.approve_request_file(&bytes, pw)).await else { return };
    p.refresh();
    // The device is a member now; without the sign-in file it cannot finish.
    loop {
        let d = gtk::FileDialog::builder().title("Save the sign-in file").initial_name("rootvault-signin.txt").modal(true).build();
        match d.save_future(Some(&ui.window)).await {
            Ok(f) => {
                let Some(path) = f.path() else { continue };
                match std::fs::write(&path, &signin) {
                    Ok(()) => break,
                    Err(e) => widgets::message(ui, "Cannot write the file", &e.to_string()),
                }
            }
            Err(_) => {
                let body = "The device was added to the vault, but it cannot finish without this file. If you give up, revoke the device and start again.";
                if widgets::confirm(ui, "Give up the sign-in file?", body, "Give up", true).await {
                    return;
                }
            }
        }
    }
    let d = adw::AlertDialog::new(Some("Take the sign-in file to the new device"), Some("After opening the file, the new device shows a second code. It must be exactly this one:"));
    d.set_extra_child(Some(&widgets::code_widget(&second)));
    d.add_response("ok", "Done");
    ui.present(&d);
}
