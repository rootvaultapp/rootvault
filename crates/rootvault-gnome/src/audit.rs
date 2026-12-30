//! Watchtower: the vault health audit (design.md §12).

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use rootvault_core::audit::{self, Check, Finding};

use crate::manage::Panel;
use crate::ui::Ui;
use crate::widgets;

thread_local! {
    /// Result of the last online breach check: (local vault id, findings).
    static BREACHED: RefCell<Option<(String, Vec<Finding>)>> = const { RefCell::new(None) };
}

pub fn show(ui: &Rc<Ui>) {
    Panel::open(ui, "Watchtower", build);
}

fn build(p: &Rc<Panel>, ui: &Rc<Ui>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    let Some(view) = ui.view() else { return page };
    let Some(st) = view.state.as_ref() else { return page };
    let mut a = st.audit(rootvault_core::hlc::now_millis());
    let online = BREACHED.with_borrow(|b| b.as_ref().filter(|(v, _)| *v == view.local_id).map(|(_, f)| f.clone()));
    if let Some(found) = &online {
        let live: Vec<Finding> = found.iter().filter(|f| st.items.get(&f.item).is_some_and(|i| !i.is_trashed() && st.checks_passwords(&i.template))).cloned().collect();
        a.findings.splice(0..0, live);
    }

    let g = adw::PreferencesGroup::builder()
        .title("Summary")
        .description(format!(
            "{} item(s) and {} password(s) checked on this device. {}",
            a.items,
            a.passwords,
            if a.findings.is_empty() { "Nothing to report." } else { "Select a finding to open the item." }
        ))
        .build();
    let check = widgets::row(
        "Check for data breaches",
        if online.is_some() {
            "Checked in this session (Have I Been Pwned)."
        } else {
            "Online, with Have I Been Pwned: only the first 5 characters of each password's SHA-1 hash leave this device."
        },
    );
    check.set_subtitle_lines(0);
    let b = gtk::Button::builder().label(if online.is_some() { "Check again" } else { "Check…" }).valign(gtk::Align::Center).build();
    let (w, local_id, n) = (Rc::downgrade(p), view.local_id.clone(), a.passwords);
    b.connect_clicked(move |b| {
        let Some(p) = w.upgrade() else { return };
        breach_check(&p, b, local_id.clone(), n);
    });
    check.add_suffix(&b);
    g.add(&check);
    page.add(&g);

    for c in Check::ALL {
        let list = a.of(c);
        if list.is_empty() {
            continue;
        }
        let g = adw::PreferencesGroup::builder().title(format!("{} ({})", c.title(), list.len())).description(c.advice()).build();
        for f in list {
            // The core writes dates as they are stored.
            let detail = if matches!(c, Check::Expired | Check::Expiring) { widgets::dates().in_text(&f.detail) } else { f.detail.clone() };
            let row = widgets::row(&f.title, &detail);
            row.set_subtitle_lines(0);
            row.set_activatable(true);
            row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
            let (w, id) = (Rc::downgrade(p), f.item.clone());
            row.connect_activated(move |_| {
                let Some(p) = w.upgrade() else { return };
                let Some(ui) = p.ui.upgrade() else { return };
                if let Some(d) = p.dialog.upgrade() {
                    d.close();
                }
                if let Some(v) = ui.vault.borrow().as_ref() {
                    v.select(&id);
                }
            });
            g.add(&row);
        }
        page.add(&g);
    }
    page
}

fn breach_check(p: &Rc<Panel>, button: &gtk::Button, local_id: String, passwords: usize) {
    let Some(ui) = p.ui.upgrade() else { return };
    let (p, button) = (p.clone(), button.clone());
    Ui::spawn(async move {
        let body = format!(
            "Rootvault asks Have I Been Pwned about {passwords} password(s). It sends only the first 5 characters of each password's SHA-1 hash and compares the answers on this device."
        );
        if !widgets::confirm(&ui, "Check for data breaches?", &body, "Check", false).await {
            return;
        }
        button.set_sensitive(false);
        button.set_label("Checking…");
        let r = ui
            .call(move |c| -> Result<Vec<Finding>, String> {
                let st = c.session.as_ref().and_then(|s| s.state()).ok_or("No vault is open.")?;
                audit::breaches(st, &mut |url| audit::fetch_range(url)).map_err(|e| e.to_string())
            })
            .await;
        match r {
            Some(Ok(found)) => {
                let n = found.len();
                BREACHED.with_borrow_mut(|b| *b = Some((local_id, found)));
                p.refresh();
                ui.toast(&if n == 0 { "No password was found in known breaches.".to_string() } else { format!("{n} password(s) found in known breaches.") });
            }
            Some(Err(e)) => {
                button.set_sensitive(true);
                button.set_label("Check…");
                widgets::message(&ui, "The breach check failed", &e);
            }
            None => {}
        }
    });
}
