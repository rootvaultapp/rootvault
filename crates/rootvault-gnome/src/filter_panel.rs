//! The fold-out filter panel under the search box: which item states (active, archive,
//! trash), item types and tags the list shows. Every choice is a toggle chip; an empty
//! choice in a group does not restrict. While the panel is folded in, a line under the
//! search box names the filters that differ from the default.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use gtk::gio;
use gtk::prelude::*;
use rootvault_core::model::VaultState;
use rootvault_core::ops::ItemFilter;

use crate::widgets;

/// A chip: an id, its name (for the summary line) and color (tags) next to its button.
struct Chip {
    id: String,
    name: String,
    color: String,
    button: gtk::ToggleButton,
}

pub struct FilterPanel {
    /// The toggle next to the search box.
    pub button: gtk::ToggleButton,
    /// The summary line and the panel, below the search box.
    pub widget: gtk::Box,
    revealer: gtk::Revealer,
    summary: gtk::Box,
    summary_label: gtk::Label,
    states: [gtk::ToggleButton; 3],
    type_section: gtk::Box,
    type_box: gtk::FlowBox,
    types: RefCell<Vec<Chip>>,
    tag_section: gtk::Box,
    tag_box: gtk::FlowBox,
    tags: RefCell<Vec<Chip>>,
    tag_all: gtk::ToggleButton,
    tag_any: gtk::ToggleButton,
    reset: gtk::Button,
    filter: RefCell<ItemFilter>,
    /// Set while the widgets are synced from `filter`, so their signals don't echo.
    updating: Cell<bool>,
    changed: RefCell<Option<Box<dyn Fn()>>>,
}

fn section(title: &str) -> (gtk::Box, gtk::Box) {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 4);
    let head = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let l = gtk::Label::builder().label(title).xalign(0.0).hexpand(true).build();
    l.add_css_class("caption-heading");
    l.add_css_class("dim-label");
    head.append(&l);
    b.append(&head);
    (b, head)
}

fn chip_box() -> gtk::FlowBox {
    gtk::FlowBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .homogeneous(false)
        .max_children_per_line(30)
        .row_spacing(4)
        .column_spacing(4)
        .build()
}

fn chip(label: &str, color: Option<&str>) -> gtk::ToggleButton {
    let b = gtk::ToggleButton::new();
    b.add_css_class("filter-chip");
    let inner = gtk::Box::new(gtk::Orientation::Horizontal, 5);
    if let Some(c) = color {
        let dot = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        dot.add_css_class("tag-dot");
        dot.add_css_class(&widgets::tag_class(c));
        dot.set_valign(gtk::Align::Center);
        inner.append(&dot);
    }
    inner.append(&gtk::Label::builder().label(label).ellipsize(gtk::pango::EllipsizeMode::End).max_width_chars(24).build());
    b.set_child(Some(&inner));
    b
}

impl FilterPanel {
    pub fn new() -> Rc<FilterPanel> {
        let icon = gio::ThemedIcon::from_names(&["view-filter-symbolic", "funnel-symbolic", "filter-symbolic", "pan-down-symbolic"]);
        let button = gtk::ToggleButton::builder().child(&gtk::Image::from_gicon(&icon)).tooltip_text("Filters (Ctrl+Shift+F)").build();

        let summary_label = gtk::Label::builder().xalign(0.0).hexpand(true).ellipsize(gtk::pango::EllipsizeMode::End).build();
        summary_label.add_css_class("caption");
        let summary_open = gtk::Button::builder().child(&summary_label).hexpand(true).tooltip_text("Show the filters").build();
        summary_open.add_css_class("flat");
        let summary_clear = widgets::icon_button("edit-clear-symbolic", "Clear the filters");
        summary_clear.add_css_class("flat");
        let summary = gtk::Box::new(gtk::Orientation::Horizontal, 2);
        summary.append(&summary_open);
        summary.append(&summary_clear);
        summary.set_visible(false);

        let panel = gtk::Box::new(gtk::Orientation::Vertical, 10);
        panel.set_margin_top(4);
        panel.set_margin_bottom(6);
        panel.set_margin_start(4);
        panel.set_margin_end(4);

        let (state_section, _) = section("Show");
        let states = [chip("Active", None), chip("Archive", None), chip("Trash", None)];
        states[0].set_tooltip_text(Some("Items neither archived nor in the trash"));
        let state_box = chip_box();
        for s in &states {
            state_box.append(s);
        }
        state_section.append(&state_box);
        panel.append(&state_section);

        let (type_section, _) = section("Type");
        let type_box = chip_box();
        type_section.append(&type_box);
        panel.append(&type_section);

        let (tag_section, tag_head) = section("Tags");
        let tag_all = gtk::ToggleButton::builder().label("all").tooltip_text("Items with all of the picked tags").build();
        let tag_any = gtk::ToggleButton::builder().label("any").tooltip_text("Items with any of the picked tags").group(&tag_all).build();
        let mode = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        mode.add_css_class("linked");
        for b in [&tag_all, &tag_any] {
            b.add_css_class("filter-mode");
            mode.append(b);
        }
        tag_head.append(&mode);
        let tag_box = chip_box();
        tag_section.append(&tag_box);
        panel.append(&tag_section);

        let reset = gtk::Button::builder().label("Reset filters").halign(gtk::Align::End).build();
        reset.add_css_class("flat");
        panel.append(&reset);

        let revealer = gtk::Revealer::builder().transition_type(gtk::RevealerTransitionType::SlideDown).child(&panel).build();
        button.bind_property("active", &revealer, "reveal-child").sync_create().build();

        let widget = gtk::Box::new(gtk::Orientation::Vertical, 0);
        widget.set_margin_start(6);
        widget.set_margin_end(6);
        widget.append(&summary);
        widget.append(&revealer);

        let p = Rc::new(FilterPanel {
            button,
            widget,
            revealer,
            summary,
            summary_label,
            states,
            type_section,
            type_box,
            types: RefCell::new(Vec::new()),
            tag_section,
            tag_box,
            tags: RefCell::new(Vec::new()),
            tag_all,
            tag_any,
            reset,
            filter: RefCell::new(ItemFilter::default()),
            updating: Cell::new(false),
            changed: RefCell::new(None),
        });

        for (i, s) in p.states.iter().enumerate() {
            let w = Rc::downgrade(&p);
            s.connect_toggled(move |b| {
                let Some(p) = w.upgrade() else { return };
                p.edit(|f| match i {
                    0 => f.active = b.is_active(),
                    1 => f.archived = b.is_active(),
                    _ => f.trash = b.is_active(),
                });
            });
        }
        let w = Rc::downgrade(&p);
        p.tag_all.connect_toggled(move |b| {
            if let Some(p) = w.upgrade() {
                p.edit(|f| f.all_tags = b.is_active());
            }
        });
        let w = Rc::downgrade(&p);
        p.reset.connect_clicked(move |_| {
            if let Some(p) = w.upgrade() {
                p.set_filter(ItemFilter::default());
            }
        });
        let w = Rc::downgrade(&p);
        summary_clear.connect_clicked(move |_| {
            if let Some(p) = w.upgrade() {
                p.set_filter(ItemFilter::default());
            }
        });
        let w = Rc::downgrade(&p);
        summary_open.connect_clicked(move |_| {
            if let Some(p) = w.upgrade() {
                p.button.set_active(true);
            }
        });
        let w = Rc::downgrade(&p);
        p.revealer.connect_reveal_child_notify(move |_| {
            if let Some(p) = w.upgrade() {
                p.refresh_summary();
            }
        });
        p.sync_widgets();
        p
    }

    /// Call `f` whenever the filter changes.
    pub fn connect_changed(&self, f: impl Fn() + 'static) {
        self.changed.replace(Some(Box::new(f)));
    }

    pub fn filter(&self) -> ItemFilter {
        self.filter.borrow().clone()
    }

    /// Replace the filter, e.g. to show one tag from the tag manager.
    pub fn set_filter(&self, f: ItemFilter) {
        self.filter.replace(f);
        self.sync_widgets();
        self.notify();
    }

    /// Fold the panel out or in.
    pub fn toggle(&self) {
        self.button.set_active(!self.button.is_active());
    }

    /// Rebuild the type and tag chips for the vault: the types its items use and its
    /// tags. Picked types and tags that are gone drop out of the filter.
    pub fn update(self: &Rc<Self>, st: Option<&VaultState>) {
        let types = st.map(VaultState::used_types).unwrap_or_default();
        let tags: Vec<(String, String, String)> =
            st.map(|st| st.live_tags().into_iter().map(|(id, t)| (id.to_string(), t.name.clone(), t.color.clone())).collect()).unwrap_or_default();
        let same_types = self.types.borrow().iter().map(|c| (c.id.as_str(), c.name.as_str())).eq(types.iter().map(|(i, n)| (i.as_str(), n.as_str())));
        let same_tags = self.tags.borrow().iter().map(|c| (c.id.as_str(), c.name.as_str(), c.color.as_str())).eq(tags.iter().map(|(i, n, c)| (i.as_str(), n.as_str(), c.as_str())));
        if same_types && same_tags {
            return;
        }
        while let Some(c) = self.type_box.first_child() {
            self.type_box.remove(&c);
        }
        while let Some(c) = self.tag_box.first_child() {
            self.tag_box.remove(&c);
        }
        let mut chips = Vec::new();
        for (id, name) in types {
            let button = chip(&name, None);
            self.type_box.append(&button);
            let w = Rc::downgrade(self);
            let tid = id.clone();
            button.connect_toggled(move |b| {
                if let Some(p) = w.upgrade() {
                    p.edit(|f| {
                        if b.is_active() {
                            f.types.insert(tid.clone());
                        } else {
                            f.types.remove(&tid);
                        }
                    });
                }
            });
            chips.push(Chip { id, name, color: String::new(), button });
        }
        self.types.replace(chips);
        let mut chips = Vec::new();
        for (id, name, color) in tags {
            let button = chip(&name, Some(&color));
            self.tag_box.append(&button);
            let w = Rc::downgrade(self);
            let tid = id.clone();
            button.connect_toggled(move |b| {
                if let Some(p) = w.upgrade() {
                    p.edit(|f| {
                        if b.is_active() {
                            f.tags.insert(tid.clone());
                        } else {
                            f.tags.remove(&tid);
                        }
                    });
                }
            });
            chips.push(Chip { id, name, color, button });
        }
        self.tags.replace(chips);
        let before = self.filter();
        {
            let mut f = self.filter.borrow_mut();
            let types = self.types.borrow();
            let tags = self.tags.borrow();
            f.types.retain(|t| types.iter().any(|c| c.id == *t));
            f.tags.retain(|t| tags.iter().any(|c| c.id == *t));
        }
        self.sync_widgets();
        if self.filter() != before {
            self.notify();
        }
    }

    fn edit(&self, f: impl FnOnce(&mut ItemFilter)) {
        if self.updating.get() {
            return;
        }
        f(&mut self.filter.borrow_mut());
        self.refresh_summary();
        self.notify();
    }

    fn notify(&self) {
        if let Some(f) = self.changed.borrow().as_ref() {
            f();
        }
    }

    /// Set every chip from `filter`.
    fn sync_widgets(&self) {
        self.updating.set(true);
        let f = self.filter();
        for (b, on) in self.states.iter().zip([f.active, f.archived, f.trash]) {
            b.set_active(on);
        }
        for c in self.types.borrow().iter() {
            c.button.set_active(f.types.contains(&c.id));
        }
        for c in self.tags.borrow().iter() {
            c.button.set_active(f.tags.contains(&c.id));
        }
        if f.all_tags {
            self.tag_all.set_active(true);
        } else {
            self.tag_any.set_active(true);
        }
        self.type_section.set_visible(!self.types.borrow().is_empty());
        self.tag_section.set_visible(!self.tags.borrow().is_empty());
        self.updating.set(false);
        self.refresh_summary();
    }

    /// The summary line (only while the panel is folded in), the reset button and the
    /// highlight of the toggle.
    fn refresh_summary(&self) {
        let f = self.filter();
        let default = f.is_default();
        self.reset.set_sensitive(!default);
        if default {
            self.button.remove_css_class("filter-on");
        } else {
            self.button.add_css_class("filter-on");
        }
        let mut parts = Vec::new();
        if f.any_state() {
            parts.push("Every state".to_string());
        } else if !(f.active && !f.archived && !f.trash) {
            let names: Vec<&str> = [(f.active, "Active"), (f.archived, "Archive"), (f.trash, "Trash")].into_iter().filter(|(on, _)| *on).map(|(_, n)| n).collect();
            parts.push(names.join(", "));
        }
        let types: Vec<String> = self.types.borrow().iter().filter(|c| f.types.contains(&c.id)).map(|c| c.name.clone()).collect();
        if !types.is_empty() {
            parts.push(types.join(", "));
        }
        let tags: Vec<String> = self.tags.borrow().iter().filter(|c| f.tags.contains(&c.id)).map(|c| format!("#{}", c.name)).collect();
        if !tags.is_empty() {
            let join = if f.all_tags { " " } else { " or " };
            parts.push(tags.join(join));
        }
        self.summary_label.set_label(&parts.join(" · "));
        self.summary.set_visible(!default && !self.revealer.reveals_child());
    }
}
