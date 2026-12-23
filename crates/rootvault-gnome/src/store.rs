//! "Vault store" dialog: where the vault lives; move it to another store or log in to
//! the current one again (design.md §10).

use std::rc::Rc;

use adw::prelude::*;
use rootvault_core::flows;
use rootvault_core::store::StoreSpec;
use zeroize::Zeroizing;

use crate::ui::Ui;
use crate::{launcher, vault};

pub fn show(ui: &Rc<Ui>) {
    let Some(view) = ui.view() else { return };
    let d = adw::AlertDialog::new(
        Some("Vault store"),
        Some(&format!(
            "The vault is stored at {}.\n\nEnter another folder or address to move it there: an empty one is set up, and what the current store holds is copied. Do this on every device. Or keep the address and enter a new password to log in again.",
            view.store
        )),
    );
    let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).build();
    list.add_css_class("boxed-list");
    let place = adw::EntryRow::builder().title("Folder or address").text(&view.store).build();
    launcher::folder_button(ui, &place, "Vault folder");
    let user = adw::EntryRow::builder().title("User name").text(&view.store_user).build();
    let pass = adw::PasswordEntryRow::builder().title("Password").build();
    list.append(&place);
    list.append(&user);
    list.append(&pass);
    let update = {
        let (place, user, pass) = (place.clone(), user.clone(), pass.clone());
        move || {
            let login = flows::store_login_labels(place.text().trim());
            user.set_visible(login.is_some());
            pass.set_visible(login.is_some());
            if let Some((u, p)) = login {
                user.set_title(u);
                pass.set_title(p);
            }
        }
    };
    update();
    place.connect_changed(move |_| update());
    let hint = gtk::Label::builder()
        .label("Addresses: https://… (WebDAV, e.g. Nextcloud with an app password), s3://bucket/…, sftp://host/path")
        .wrap(true)
        .xalign(0.0)
        .css_classes(["dim-label", "caption"])
        .margin_top(6)
        .build();
    let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
    b.append(&list);
    b.append(&hint);
    d.set_extra_child(Some(&b));
    d.add_response("cancel", "Cancel");
    d.add_response("ok", "Apply");
    d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    d.set_default_response(Some("ok"));
    d.set_close_response("cancel");
    let ui2 = ui.clone();
    let current = view.store.clone();
    d.connect_response(None, move |_, r| {
        if r != "ok" {
            return;
        }
        let (place, user, secret) = (place.text().trim().to_string(), user.text().trim().to_string(), Zeroizing::new(pass.text().to_string()));
        // Same place and no new password: nothing to do.
        if StoreSpec::parse(&place, None).is_ok_and(|p| p.locator == current) && secret.is_empty() {
            return;
        }
        let spec = match flows::store_from_form(&place, &user, &secret) {
            Ok(s) => s,
            Err(e) => {
                ui2.toast(&e.to_string());
                return;
            }
        };
        let ui = ui2.clone();
        let same = spec.locator == current;
        ui.toast(if same { "Checking the login…" } else { "Moving the vault…" });
        Ui::spawn(async move {
            let loc = spec.locator.clone();
            match vault::session_call(&ui, move |s| s.relocate(&spec)).await {
                Some(Ok(r)) => ui.toast(&if same {
                    "Login updated.".to_string()
                } else if r.old_reachable {
                    format!("Moved to {loc} ({} files copied). Move the other devices too.", r.copied)
                } else {
                    format!("Now using {loc}. The old store was not reachable, so this device's copy was written.")
                }),
                Some(Err(e)) => ui.toast(&e),
                None => {}
            }
        });
    });
    ui.present(&d);
}
