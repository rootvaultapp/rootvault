//! Managing tags and item types.

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use adw::prelude::*;
use gtk::glib;
use rootvault_core::model::{FieldKind, TAG_COLORS, is_valid_color};
use rootvault_core::templates;

use crate::ui::Ui;
use crate::{vault, widgets};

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

/// A dialog whose content is rebuilt from the current vault copy after every change.
pub struct Panel {
    pub ui: Weak<Ui>,
    pub dialog: glib::WeakRef<adw::Dialog>,
    holder: adw::Bin,
    build: fn(&Rc<Panel>, &Rc<Ui>) -> adw::PreferencesPage,
}

impl Panel {
    pub fn open(ui: &Rc<Ui>, title: &str, build: fn(&Rc<Panel>, &Rc<Ui>) -> adw::PreferencesPage) {
        let holder = adw::Bin::new();
        let (dialog, _) = widgets::dialog(title, 520, 640, &holder);
        let p = Rc::new(Panel { ui: Rc::downgrade(ui), dialog: dialog.downgrade(), holder, build });
        p.refresh();
        widgets::keep_alive(&dialog, p);
        ui.present(&dialog);
    }

    pub fn refresh(self: &Rc<Self>) {
        if let Some(ui) = self.ui.upgrade() {
            self.holder.set_child(Some(&(self.build)(self, &ui)));
        }
    }

    /// Run an edit, then rebuild the content.
    fn edit(self: &Rc<Self>, f: impl FnOnce(&mut rootvault_core::model::VaultState, &mut rootvault_core::hlc::Clock) -> rootvault_core::Result<()> + Send + 'static) {
        let Some(ui) = self.ui.upgrade() else { return };
        let p = self.clone();
        Ui::spawn(async move {
            vault::edit(&ui, f).await;
            p.refresh();
        });
    }
}

// ---- tags

pub fn show_tags(ui: &Rc<Ui>) {
    Panel::open(ui, "Tags", build_tags);
}

fn build_tags(p: &Rc<Panel>, ui: &Rc<Ui>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    let Some(view) = ui.view() else { return page };
    let Some(st) = view.state.as_ref() else { return page };
    let ro = view.read_only;
    let group = adw::PreferencesGroup::builder().description("Click a tag to show its items.").build();
    let counts = st.tag_counts();
    let tags = st.live_tags();
    if tags.is_empty() {
        group.set_description(Some("No tags yet. Add one below, or in an item's form."));
    }
    for (id, t) in tags {
        let n = counts.get(id).copied().unwrap_or(0);
        let row = widgets::row("", &format!("{n} item{}", if n == 1 { "" } else { "s" }));
        let chip = widgets::tag_chip(&t.name, &t.color);
        chip.set_valign(gtk::Align::Center);
        row.add_prefix(&chip);
        row.set_activatable(true);
        let (w, d, tag) = (p.ui.clone(), p.dialog.clone(), id.to_string());
        row.connect_activated(move |_| {
            if let Some(page) = w.upgrade().and_then(|ui| ui.vault.borrow().clone()) {
                page.filter_tag(&tag);
            }
            if let Some(d) = d.upgrade() {
                d.close();
            }
        });
        if !ro {
            let edit = widgets::icon_button("document-edit-symbolic", "Rename or recolor");
            let (w, name, color) = (Rc::downgrade(p), t.name.clone(), t.color.clone());
            edit.connect_clicked(move |_| {
                if let Some(p) = w.upgrade() {
                    edit_tag(&p, &name, &color);
                }
            });
            row.add_suffix(&edit);
            let del = widgets::icon_button("user-trash-symbolic", "Delete this tag");
            let (w, name) = (Rc::downgrade(p), t.name.clone());
            del.connect_clicked(move |_| {
                let Some(p) = w.upgrade() else { return };
                let Some(ui) = p.ui.upgrade() else { return };
                let name = name.clone();
                Ui::spawn(async move {
                    if widgets::confirm(&ui, &format!("Delete the tag “{name}”?"), "The items keep their other tags; none is deleted.", "Delete", true).await {
                        p.edit(move |st, clk| st.remove_tag(clk, &name));
                    }
                });
            });
            row.add_suffix(&del);
        }
        group.add(&row);
    }
    page.add(&group);
    if !ro {
        let add = adw::PreferencesGroup::builder().title("New tag").build();
        let name = adw::EntryRow::builder().title("Name").show_apply_button(true).build();
        let color = widgets::ColorPicker::new(st.next_tag_color());
        let color_row = widgets::row("Color", "");
        color_row.add_suffix(&color.widget);
        let w = Rc::downgrade(p);
        name.connect_apply(move |e| {
            let Some(p) = w.upgrade() else { return };
            let n = e.text().trim().to_string();
            if n.is_empty() {
                return;
            }
            let c = color.selected().unwrap_or("gray");
            p.edit(move |st, clk| st.add_tag(clk, &n, c).map(|_| ()));
        });
        add.add(&name);
        add.add(&color_row);
        page.add(&add);
    }
    page
}

fn edit_tag(p: &Rc<Panel>, name: &str, color: &str) {
    let Some(ui) = p.ui.upgrade() else { return };
    let (w, old) = (Rc::downgrade(p), name.to_string());
    tag_dialog(&ui, name, color, move |new, color| {
        if let Some(p) = w.upgrade() {
            let old = old.clone();
            p.edit(move |st, clk| st.update_tag(clk, &old, Some(&new), Some(&color)));
        }
    });
}

/// The rename/recolor dialog for a tag. `save` gets the new name and color once both
/// are valid; the dialog then closes.
pub fn tag_dialog(ui: &Rc<Ui>, name: &str, color: &str, save: impl Fn(String, String) + 'static) {
    let page = adw::PreferencesPage::new();
    let g = adw::PreferencesGroup::new();
    let entry = adw::EntryRow::builder().title("Name").text(name).build();
    let picker = widgets::ColorPicker::new(color);
    let color_row = widgets::row("Color", "");
    color_row.add_suffix(&picker.widget);
    let hex = adw::EntryRow::builder().title("Or a custom color (#rrggbb)").build();
    if !TAG_COLORS.contains(&color) {
        hex.set_text(color);
    }
    {
        // A palette color replaces a typed one, and typing one unpicks the palette.
        let h = hex.downgrade();
        picker.connect_changed(move |_| {
            if let Some(h) = h.upgrade() {
                h.set_text("");
            }
        });
        let pk = Rc::downgrade(&picker);
        hex.connect_changed(move |h| {
            if let Some(pk) = pk.upgrade()
                && !h.text().trim().is_empty()
            {
                pk.set("");
            }
        });
    }
    g.add(&entry);
    g.add(&color_row);
    g.add(&hex);
    page.add(&g);
    let (dialog, header) = widgets::dialog("Edit tag", 460, 320, &page);
    header.set_show_end_title_buttons(false);
    let save_b = gtk::Button::builder().label("Save").build();
    save_b.add_css_class("suggested-action");
    header.pack_end(&save_b);
    let (w, d) = (Rc::downgrade(ui), dialog.downgrade());
    let submit = move || {
        let (Some(ui), Some(d)) = (w.upgrade(), d.upgrade()) else { return };
        let new = entry.text().trim().to_string();
        let typed = hex.text().trim().to_lowercase();
        let color = if typed.is_empty() { picker.selected().unwrap_or("gray").to_string() } else { typed };
        if new.is_empty() {
            return ui.toast("Enter a name.");
        }
        if !is_valid_color(&color) {
            return ui.toast("Enter the color as #rrggbb, for example #3584e4.");
        }
        save(new, color);
        d.close();
    };
    save_b.connect_clicked(move |_| submit());
    ui.present(&dialog);
}

// ---- item types

pub fn show_types(ui: &Rc<Ui>) {
    Panel::open(ui, "Item types", build_types);
}

fn build_types(p: &Rc<Panel>, ui: &Rc<Ui>) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    let Some(view) = ui.view() else { return page };
    let Some(st) = view.state.as_ref() else { return page };
    let ro = view.read_only;
    let own = adw::PreferencesGroup::builder()
        .title("Your item types")
        .description("Types with the fields you choose. They sync with the vault and can be shared as JSON files (names, labels and kinds only, no items).")
        .build();
    let builtin = adw::PreferencesGroup::builder().title("Built-in").build();
    let own_ids: Vec<String> = st.all_templates().into_iter().filter(|t| !t.builtin).map(|t| t.id).collect();
    for t in st.all_templates() {
        let fields = t.fields.iter().map(|f| f.label.as_str()).collect::<Vec<_>>().join(", ");
        let row = widgets::row(&t.name, &fields);
        row.set_subtitle_lines(2);
        if t.builtin {
            builtin.add(&row);
            continue;
        }
        let copy = widgets::icon_button("edit-copy-symbolic", "Copy as JSON to share");
        let (w, id) = (Rc::downgrade(p), t.id.clone());
        copy.connect_clicked(move |b| {
            let Some(ui) = w.upgrade().and_then(|p| p.ui.upgrade()) else { return };
            match share_json(&ui, &[id.clone()]) {
                Ok(json) => {
                    b.clipboard().set_text(&json);
                    ui.toast("Item type copied as JSON");
                }
                Err(e) => ui.toast(&e),
            }
        });
        row.add_suffix(&copy);
        let export = widgets::icon_button("document-save-as-symbolic", "Export as a JSON file to share");
        let (w, id, name) = (Rc::downgrade(p), t.id.clone(), t.name.clone());
        export.connect_clicked(move |_| {
            if let Some(p) = w.upgrade() {
                export_types(&p, vec![id.clone()], templates::share_file_name(&name));
            }
        });
        row.add_suffix(&export);
        if !ro {
            let edit = widgets::icon_button("document-edit-symbolic", "Edit");
            let (w, id) = (Rc::downgrade(p), t.id.clone());
            edit.connect_clicked(move |_| {
                if let Some(p) = w.upgrade() {
                    p.edit_type(Some(id.clone()));
                }
            });
            row.add_suffix(&edit);
            let del = widgets::icon_button("user-trash-symbolic", "Delete this item type");
            let (w, id, name) = (Rc::downgrade(p), t.id.clone(), t.name.clone());
            del.connect_clicked(move |_| {
                let Some(p) = w.upgrade() else { return };
                let Some(ui) = p.ui.upgrade() else { return };
                let (id, name) = (id.clone(), name.clone());
                Ui::spawn(async move {
                    if widgets::confirm(&ui, &format!("Delete the item type “{name}”?"), "Items of this type keep their fields.", "Delete", true).await {
                        p.edit(move |st, clk| st.remove_template(clk, &id));
                    }
                });
            });
            row.add_suffix(&del);
        }
        own.add(&row);
    }
    if !ro {
        let new = adw::ButtonRow::builder().title("New item type").start_icon_name("list-add-symbolic").build();
        let w = Rc::downgrade(p);
        new.connect_activated(move |_| {
            if let Some(p) = w.upgrade() {
                p.edit_type(None);
            }
        });
        own.add(&new);
        let import = adw::ButtonRow::builder().title("Import item types…").start_icon_name("document-open-symbolic").build();
        let w = Rc::downgrade(p);
        import.connect_activated(move |_| {
            if let Some(p) = w.upgrade() {
                import_types(&p);
            }
        });
        own.add(&import);
    }
    if own_ids.len() > 1 {
        let all = adw::ButtonRow::builder().title("Export all your item types…").start_icon_name("document-save-as-symbolic").build();
        let w = Rc::downgrade(p);
        all.connect_activated(move |_| {
            if let Some(p) = w.upgrade() {
                export_types(&p, own_ids.clone(), "item-types.rootvault-type.json".into());
            }
        });
        own.add(&all);
    }
    page.add(&own);
    page.add(&builtin);
    page
}

/// The item-type file for the given ids, from the current vault copy.
fn share_json(ui: &Rc<Ui>, ids: &[String]) -> Result<String, String> {
    let view = ui.view().ok_or("No vault is open.")?;
    let st = view.state.as_ref().ok_or("No vault is open.")?;
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    st.share_types(&ids).map(|f| f.to_json()).map_err(|e| e.to_string())
}

fn export_types(p: &Rc<Panel>, ids: Vec<String>, initial: String) {
    let Some(ui) = p.ui.upgrade() else { return };
    Ui::spawn(async move {
        let json = match share_json(&ui, &ids) {
            Ok(j) => j,
            Err(e) => return ui.toast(&e),
        };
        let fd = gtk::FileDialog::builder().title("Export item types to").initial_name(initial).modal(true).build();
        let Ok(f) = fd.save_future(Some(&ui.window)).await else { return };
        let Some(path) = f.path() else { return };
        // The file dialog asked before replacing a file.
        match std::fs::write(&path, json) {
            Ok(()) => ui.toast(&format!("{} item type(s) written to {}", ids.len(), path.display())),
            Err(e) => widgets::message(&ui, "Cannot write the file", &e.to_string()),
        }
    });
}

fn import_types(p: &Rc<Panel>) {
    let Some(ui) = p.ui.upgrade() else { return };
    let p = p.clone();
    Ui::spawn(async move {
        let fd = gtk::FileDialog::builder().title("Import item types").modal(true).build();
        let filter = gtk::FileFilter::new();
        filter.set_name(Some("JSON files"));
        filter.add_suffix("json");
        let all = gtk::FileFilter::new();
        all.set_name(Some("All files"));
        all.add_pattern("*");
        let filters = gtk::gio::ListStore::new::<gtk::FileFilter>();
        filters.append(&filter);
        filters.append(&all);
        fd.set_filters(Some(&filters));
        let Ok(f) = fd.open_future(Some(&ui.window)).await else { return };
        let Some(path) = f.path() else { return };
        let shared = match std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| templates::parse_shared(&b).map_err(|e| e.to_string())) {
            Ok(s) => s,
            Err(e) => return widgets::message(&ui, "Cannot import the file", &e),
        };
        if let Some(r) = vault::edit(&ui, move |st, clk| st.import_types(clk, &shared)).await {
            widgets::message(&ui, "Item types imported", &r.summary());
        }
        p.refresh();
    });
}

struct TypeField {
    key: Option<String>,
    row: adw::EntryRow,
    kind: gtk::DropDown,
}

struct TypeEditor {
    group: adw::PreferencesGroup,
    fields: RefCell<Vec<Rc<TypeField>>>,
}

impl TypeEditor {
    fn add(self: &Rc<Self>, key: Option<String>, label: &str, kind: FieldKind) -> Rc<TypeField> {
        let row = adw::EntryRow::builder().title("Field name").text(label).build();
        let dd = gtk::DropDown::from_strings(&KINDS.map(|k| k.1));
        dd.set_valign(gtk::Align::Center);
        dd.set_selected(KINDS.iter().position(|k| k.0 == kind).unwrap_or(0) as u32);
        row.add_suffix(&dd);
        let f = Rc::new(TypeField { key, row: row.clone(), kind: dd });
        for (icon, tip, step) in [("go-up-symbolic", "Move up", -1i32), ("go-down-symbolic", "Move down", 1), ("list-remove-symbolic", "Remove", 0)] {
            let b = widgets::icon_button(icon, tip);
            let (w, wf) = (Rc::downgrade(self), Rc::downgrade(&f));
            b.connect_clicked(move |_| {
                let (Some(ed), Some(f)) = (w.upgrade(), wf.upgrade()) else { return };
                ed.shift(&f, step);
            });
            row.add_suffix(&b);
        }
        self.group.add(&row);
        self.fields.borrow_mut().push(f.clone());
        f
    }

    /// Move a field up (-1) or down (1), or remove it (0), and show the new order.
    fn shift(&self, f: &Rc<TypeField>, step: i32) {
        let mut v = self.fields.borrow_mut();
        let Some(i) = v.iter().position(|x| Rc::ptr_eq(x, f)) else { return };
        for x in v.iter() {
            self.group.remove(&x.row);
        }
        if step == 0 {
            v.remove(i);
        } else {
            let j = i as i32 + step;
            if j >= 0 && (j as usize) < v.len() {
                v.swap(i, j as usize);
            }
        }
        for x in v.iter() {
            self.group.add(&x.row);
        }
    }
}

impl Panel {
    /// The form for an item type; the list shows the change afterwards.
    fn edit_type(self: &Rc<Self>, id: Option<String>) {
        let Some(ui) = self.ui.upgrade() else { return };
        let p = Rc::downgrade(self);
        edit_type(&ui, id, move |_, _| {
            if let Some(p) = p.upgrade() {
                p.refresh();
            }
        });
    }
}

/// Make an item type from the menu for new items, then an item of it.
pub fn new_type(ui: &Rc<Ui>) {
    edit_type(ui, None, |ui, id| crate::editor::show(ui, None, id));
}

/// `saved` gets the id of the type.
fn edit_type(ui: &Rc<Ui>, id: Option<String>, saved: impl Fn(&Rc<Ui>, &str) + 'static) {
    let existing = id.as_ref().and_then(|id| ui.view().and_then(|v| v.state.as_ref().and_then(|s| s.template(id))));
    let page = adw::PreferencesPage::new();
    let head = adw::PreferencesGroup::new();
    let name = adw::EntryRow::builder().title("Name of the item type").text(existing.as_ref().map(|t| t.name.as_str()).unwrap_or("")).build();
    head.add(&name);
    page.add(&head);
    let group = adw::PreferencesGroup::builder().title("Fields").description("Removing a field here does not delete its values in existing items.").build();
    page.add(&group);
    let ed = Rc::new(TypeEditor { group, fields: RefCell::new(Vec::new()) });
    match &existing {
        Some(t) => {
            for f in &t.fields {
                ed.add(Some(f.key.clone()), &f.label, f.kind);
            }
        }
        None => {
            ed.add(None, "", FieldKind::Text);
        }
    }
    let more = adw::PreferencesGroup::new();
    let add = adw::ButtonRow::builder().title("Add a field").start_icon_name("list-add-symbolic").build();
    {
        let w = Rc::downgrade(&ed);
        add.connect_activated(move |_| {
            if let Some(ed) = w.upgrade() {
                ed.add(None, "", FieldKind::Text).row.grab_focus();
            }
        });
    }
    more.add(&add);
    page.add(&more);
    let watch = adw::PreferencesGroup::new();
    let check = adw::SwitchRow::builder()
        .title("Check passwords")
        .subtitle("Watchtower reports weak, reused, old and breached passwords of this type. Switch it off for PINs and codes of physical devices.")
        .active(existing.as_ref().is_none_or(|t| t.check_passwords))
        .build();
    check.set_subtitle_lines(0);
    watch.add(&check);
    page.add(&watch);
    let (dialog, header) = widgets::dialog(if existing.is_some() { "Edit item type" } else { "New item type" }, 520, 600, &page);
    header.set_show_end_title_buttons(false);
    let save = gtk::Button::builder().label("Save").build();
    save.add_css_class("suggested-action");
    header.pack_end(&save);
    let (wu, we, d, saved) = (Rc::downgrade(ui), Rc::downgrade(&ed), dialog.downgrade(), Rc::new(saved));
    save.connect_clicked(move |_| {
        let (Some(ui), Some(ed), Some(d)) = (wu.upgrade(), we.upgrade(), d.upgrade()) else { return };
        let n = name.text().trim().to_string();
        let fields: Vec<(Option<String>, String, FieldKind)> = ed
            .fields
            .borrow()
            .iter()
            .map(|f| (f.key.clone(), f.row.text().trim().to_string(), KINDS[(f.kind.selected() as usize).min(KINDS.len() - 1)].0))
            .filter(|(_, label, _)| !label.is_empty())
            .collect();
        if n.is_empty() {
            return ui.toast("Enter a name for the item type.");
        }
        if fields.is_empty() {
            return ui.toast("Add at least one field.");
        }
        let (id, on, saved) = (id.clone(), check.is_active(), saved.clone());
        Ui::spawn(async move {
            let r = vault::try_edit(&ui, move |st, clk| {
                let id = match &id {
                    Some(id) => st.update_template(clk, id, &n, &fields).map(|()| id.clone())?,
                    None => st.add_template(clk, &n, &fields)?,
                };
                st.set_type_check(clk, &id, on)?;
                Ok(id)
            })
            .await;
            match r {
                Some(Ok(id)) => {
                    d.close();
                    saved(&ui, &id);
                }
                Some(Err(e)) => ui.toast(&e),
                None => {}
            }
        });
    });
    widgets::keep_alive(&dialog, ed);
    ui.present(&dialog);
}
