//! Where a login is offered for autofill (design.md §14 rules, §15 page rules): a row in
//! the item view and the dialog that changes the rule.

use std::rc::Rc;

use adw::prelude::*;
use rootvault_core::autofill::{RuleChoice, describe};
use rootvault_core::model::Item;

use crate::ui::Ui;
use crate::vault::edit;

/// The autofill row of a login (an item with a website or a rule); `None` for others.
pub fn row(ui: &Rc<Ui>, id: &str, item: &Item, read_only: bool) -> Option<adw::ActionRow> {
    let has_site = item.field("url").is_some_and(|f| !f.value.trim().is_empty());
    if !has_site && item.page_rule().is_none() && item.autofill.is_none() {
        return None;
    }
    let row = adw::ActionRow::builder().title("Autofill").subtitle(describe(item)).use_markup(false).subtitle_selectable(true).build();
    row.add_css_class("property");
    if !read_only {
        let b = gtk::Button::builder().label("Change…").valign(gtk::Align::Center).build();
        b.add_css_class("flat");
        let (ui, id, item) = (ui.clone(), id.to_string(), item.clone());
        b.connect_clicked(move |_| dialog(&ui, &id, &item));
        row.add_suffix(&b);
    }
    Some(row)
}

fn dialog(ui: &Rc<Ui>, id: &str, item: &Item) {
    let d = adw::AlertDialog::builder()
        .heading("Where to offer this login")
        .body("Browsers and apps offer a login only on pages that fit this rule. You still pick it each time.")
        .body_use_markup(false)
        .close_response("cancel")
        .default_response("save")
        .build();
    d.add_responses(&[("cancel", "Cancel"), ("save", "Save")]);
    d.set_response_appearance("save", adw::ResponseAppearance::Suggested);

    let labels: Vec<&str> = RuleChoice::ALL.iter().map(|c| c.label()).collect();
    let list = gtk::StringList::new(&labels);
    let choice = adw::ComboRow::builder().title("Offer on").model(&list).selected(RuleChoice::of(item).index() as u32).build();
    let pattern = adw::EntryRow::builder().title("Address or pattern").use_markup(false).build();
    pattern.set_text(item.page_rule().map(|p| p.pattern.as_str()).unwrap_or(""));
    let note = gtk::Label::builder().wrap(true).xalign(0.0).margin_top(6).build();
    note.add_css_class("dim-label");
    note.add_css_class("caption");
    let group = adw::PreferencesGroup::new();
    group.add(&choice);
    group.add(&pattern);
    let child = gtk::Box::new(gtk::Orientation::Vertical, 0);
    child.append(&group);
    child.append(&note);
    d.set_extra_child(Some(&child));

    let url = item.field("url").map(|f| f.value.clone()).unwrap_or_default();
    let refresh = {
        let (d, choice, pattern, note) = (d.clone(), choice.clone(), pattern.clone(), note.clone());
        move || {
            let c = RuleChoice::from_index(choice.selected() as usize);
            let text = pattern.text();
            pattern.set_visible(c.takes_pattern());
            let checked = c.check(&text, &url);
            note.set_text(&match &checked {
                Ok(()) => c.note(&text, &url),
                Err(rootvault_core::Error::Invalid(m)) => m.clone(),
                Err(e) => e.to_string(),
            });
            d.set_response_enabled("save", checked.is_ok());
        }
    };
    refresh();
    let r = Rc::new(refresh);
    {
        let r = r.clone();
        choice.connect_selected_notify(move |_| r());
    }
    pattern.connect_changed(move |_| r());

    let (ui2, id) = (ui.clone(), id.to_string());
    d.connect_response(Some("save"), move |_, _| {
        let c = RuleChoice::from_index(choice.selected() as usize);
        let text = pattern.text().to_string();
        let (ui, id) = (ui2.clone(), id.clone());
        Ui::spawn(async move {
            edit(&ui, move |st, clk| st.set_rule_choice(clk, &id, c, &text)).await;
        });
    });
    ui.present(&d);
}
