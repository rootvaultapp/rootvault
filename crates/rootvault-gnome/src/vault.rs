//! The open vault: item list with search and filters, item detail, item actions and the
//! status banner.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};
use std::time::Duration;

use adw::prelude::*;
use gtk::{gio, glib};
use rootvault_core::hlc::{Clock, Hlc};
use rootvault_core::model::{FieldKind, Item, VaultState};
use rootvault_core::ops::ItemFilter;
use rootvault_core::totp::Totp;
use rootvault_core::vault::{AlertKind, Status};

use crate::backend::View;
use crate::filter_panel::FilterPanel;
use crate::ui::Ui;
use crate::{audit, devices, editor, generator, launcher, links, manage, security, store, transfer, widgets};

/// Run an edit of the open vault on the worker and show the new state. `None` if
/// Rootvault locked meanwhile; an `Err` is the message for the user.
pub async fn try_edit<R: Send + 'static>(
    ui: &Rc<Ui>,
    f: impl FnOnce(&mut VaultState, &mut Clock) -> rootvault_core::Result<R> + Send + 'static,
) -> Option<Result<R, String>> {
    let r = ui
        .call(move |c| -> Result<(R, Option<View>), String> {
            let s = c.session.as_mut().ok_or_else(|| "no vault is open".to_string())?;
            let r = s.edit(f).map_err(|e| e.to_string())?;
            Ok((r, c.view()))
        })
        .await?;
    Some(r.map(|(r, view)| {
        ui.set_view(view);
        r
    }))
}

/// Like [`try_edit`], with the error shown as a toast.
pub async fn edit<R: Send + 'static>(
    ui: &Rc<Ui>,
    f: impl FnOnce(&mut VaultState, &mut Clock) -> rootvault_core::Result<R> + Send + 'static,
) -> Option<R> {
    match try_edit(ui, f).await? {
        Ok(r) => Some(r),
        Err(e) => {
            ui.toast(&e);
            None
        }
    }
}

/// Run a job on the open session (not an item edit) and show the new state.
pub async fn session_call<R: Send + 'static>(
    ui: &Rc<Ui>,
    f: impl FnOnce(&mut rootvault_core::Session) -> rootvault_core::Result<R> + Send + 'static,
) -> Option<Result<R, String>> {
    let r = ui
        .call(move |c| -> Result<(R, Option<View>), String> {
            let s = c.session.as_mut().ok_or_else(|| "no vault is open".to_string())?;
            let r = f(s).map_err(|e| e.to_string())?;
            Ok((r, c.view()))
        })
        .await?;
    Some(r.map(|(r, view)| {
        ui.set_view(view);
        r
    }))
}

/// What the banner button does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BannerAction {
    None,
    Alerts,
    Fork,
    Security,
    Devices,
}

pub struct VaultPage {
    ui: Weak<Ui>,
    local_id: String,
    root: adw::BreakpointBin,
    banner: adw::Banner,
    banner_action: Cell<BannerAction>,
    sync_banner: adw::Banner,
    title: adw::WindowTitle,
    spinner: adw::Spinner,
    split: adw::NavigationSplitView,
    search: gtk::SearchEntry,
    filters: Rc<FilterPanel>,
    list: gtk::ListBox,
    rows: RefCell<Vec<String>>,
    detail: adw::NavigationPage,
    detail_scroll: gtk::ScrolledWindow,
    edit_button: gtk::Button,
    item_menu: gtk::MenuButton,
    new_menu: gio::Menu,
    view: RefCell<Rc<View>>,
    selected: RefCell<Option<String>>,
    updating: Cell<bool>,
}

fn main_menu() -> gio::Menu {
    let m = gio::Menu::new();
    let tools = gio::Menu::new();
    tools.append(Some("Password generator"), Some("vault.generator"));
    tools.append(Some("Tags"), Some("vault.tags"));
    tools.append(Some("Item types"), Some("vault.types"));
    tools.append(Some("Import…"), Some("vault.import"));
    tools.append(Some("Export…"), Some("vault.export"));
    m.append_section(None, &tools);
    let vault = gio::Menu::new();
    vault.append(Some("Watchtower"), Some("vault.audit"));
    vault.append(Some("Devices"), Some("vault.devices"));
    vault.append(Some("Security"), Some("vault.security"));
    vault.append(Some("Vault store"), Some("vault.store"));
    vault.append(Some("Sub-vaults"), Some("vault.links"));
    vault.append(Some("Alerts"), Some("vault.alerts"));
    vault.append(Some("Switch vault"), Some("vault.switch"));
    m.append_section(None, &vault);
    let app = gio::Menu::new();
    app.append(Some("Preferences"), Some("app.preferences"));
    app.append(Some("Lock"), Some("app.lock"));
    app.append(Some("About Rootvault"), Some("app.about"));
    app.append(Some("Quit"), Some("app.quit"));
    m.append_section(None, &app);
    m
}

fn item_menu(archived: bool, trashed: bool) -> gio::Menu {
    let m = gio::Menu::new();
    if trashed {
        m.append(Some("Restore"), Some("vault.restore"));
    } else {
        m.append(Some(if archived { "Move out of the archive" } else { "Archive" }), Some("vault.archive"));
        m.append(Some("Move to the trash"), Some("vault.trash"));
    }
    m.append(Some("History"), Some("vault.history"));
    m
}

fn is_yes(v: &str) -> bool {
    matches!(v, "yes" | "true" | "1" | "on")
}

/// `example.org/x` → `https://example.org/x`; other schemes than http(s) are not opened.
fn web_url(v: &str) -> Option<String> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let lower = v.to_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Some(v.to_string())
    } else if !v.contains("://") && !v.contains(' ') {
        Some(format!("https://{v}"))
    } else {
        None
    }
}

const MASK: &str = "••••••••••";

impl VaultPage {
    pub fn new(ui: &Rc<Ui>, view: &View) -> Rc<VaultPage> {
        // Sidebar.
        let title = adw::WindowTitle::new(&view.name, &view.device_name);
        let sidebar_header = adw::HeaderBar::new();
        sidebar_header.set_title_widget(Some(&title));
        let new_menu = gio::Menu::new();
        let add = gtk::MenuButton::builder().icon_name("list-add-symbolic").menu_model(&new_menu).tooltip_text("New item (Ctrl+N: login)").build();
        sidebar_header.pack_start(&add);
        let menu = gtk::MenuButton::builder().icon_name("open-menu-symbolic").menu_model(&main_menu()).tooltip_text("Main menu").primary(true).build();
        sidebar_header.pack_end(&menu);
        let spinner = adw::Spinner::builder().visible(false).build();
        sidebar_header.pack_end(&spinner);

        let search = gtk::SearchEntry::builder().placeholder_text("Search").hexpand(true).build();
        let filters = FilterPanel::new();
        let bar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        bar.set_margin_start(6);
        bar.set_margin_end(6);
        bar.append(&search);
        bar.append(&filters.button);
        let search_area = gtk::Box::new(gtk::Orientation::Vertical, 4);
        search_area.set_margin_bottom(6);
        search_area.append(&bar);
        search_area.append(&filters.widget);
        let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::Single).build();
        list.add_css_class("navigation-sidebar");
        let sidebar_view = adw::ToolbarView::new();
        sidebar_view.add_top_bar(&sidebar_header);
        sidebar_view.add_top_bar(&search_area);
        sidebar_view.set_content(Some(&gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&list).vexpand(true).build()));
        let sidebar = adw::NavigationPage::builder().title("Items").child(&sidebar_view).build();

        // Content.
        let edit_button = widgets::icon_button("document-edit-symbolic", "Edit (Ctrl+E)");
        edit_button.set_action_name(Some("vault.edit"));
        let item_menu = gtk::MenuButton::builder().icon_name("view-more-symbolic").tooltip_text("Item actions").build();
        let content_header = adw::HeaderBar::new();
        content_header.pack_end(&item_menu);
        content_header.pack_end(&edit_button);
        let detail_scroll = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).build();
        let content_view = adw::ToolbarView::new();
        content_view.add_top_bar(&content_header);
        content_view.set_content(Some(&detail_scroll));
        let detail = adw::NavigationPage::builder().title("Item").child(&content_view).build();

        let split = adw::NavigationSplitView::builder().sidebar(&sidebar).content(&detail).min_sidebar_width(260.0).max_sidebar_width(380.0).build();
        let banner = adw::Banner::builder().use_markup(false).revealed(false).build();
        let sync_banner = adw::Banner::builder().use_markup(false).revealed(false).build();
        let outer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        // Below the view: above it, the banners would push the title bars down.
        split.set_vexpand(true);
        outer.append(&split);
        outer.append(&banner);
        outer.append(&sync_banner);
        let root = adw::BreakpointBin::builder().width_request(360).height_request(300).child(&outer).build();
        let bp = adw::Breakpoint::new(adw::BreakpointCondition::parse("max-width: 600sp").expect("valid condition"));
        bp.add_setter(&split, "collapsed", Some(&true.to_value()));
        root.add_breakpoint(bp);
        search.set_key_capture_widget(Some(&root));

        let page = Rc::new(VaultPage {
            ui: Rc::downgrade(ui),
            local_id: view.local_id.clone(),
            root,
            banner,
            banner_action: Cell::new(BannerAction::None),
            sync_banner,
            title,
            spinner,
            split,
            search,
            filters,
            list,
            rows: RefCell::new(Vec::new()),
            detail,
            detail_scroll,
            edit_button,
            item_menu,
            new_menu,
            view: RefCell::new(Rc::new(view.clone())),
            selected: RefCell::new(None),
            updating: Cell::new(false),
        });
        page.connect();
        page.install_actions();
        page
    }

    pub fn widget(&self) -> &adw::BreakpointBin {
        &self.root
    }

    pub fn local_id(&self) -> String {
        self.local_id.clone()
    }

    pub fn set_busy(&self, busy: bool) {
        self.spinner.set_visible(busy);
    }

    pub fn set_sync_error(&self, err: Option<&str>) {
        match err {
            Some(e) => {
                self.sync_banner.set_title(&format!("Cannot sync: {e}"));
                self.sync_banner.set_revealed(true);
            }
            None => self.sync_banner.set_revealed(false),
        }
    }

    /// The worker reported a new copy of the vault.
    pub fn update(&self, view: &View) {
        self.view.replace(Rc::new(view.clone()));
        let subtitle = match &view.pending_upload {
            Some(message) => format!("{} · {message}", view.device_name),
            None => view.device_name.clone(),
        };
        self.title.set_title(&view.name);
        self.title.set_subtitle(&subtitle);
        self.update_banner(view);
        self.update_new_menu(view);
        self.filters.update(view.state.as_ref());
        self.fill_list();
        self.render_detail();
    }

    fn ui(&self) -> Option<Rc<Ui>> {
        self.ui.upgrade()
    }

    fn connect(self: &Rc<Self>) {
        let w = Rc::downgrade(self);
        self.search.connect_search_changed(move |_| {
            if let Some(p) = w.upgrade() {
                p.fill_list();
            }
        });
        let w = Rc::downgrade(self);
        self.filters.connect_changed(move || {
            if let Some(p) = w.upgrade() {
                p.fill_list();
            }
        });
        let w = Rc::downgrade(self);
        self.list.connect_row_selected(move |_, row| {
            let Some(p) = w.upgrade() else { return };
            if p.updating.get() {
                return;
            }
            let id = row.and_then(|r| p.rows.borrow().get(r.index() as usize).cloned());
            if id.is_some() {
                p.selected.replace(id);
                p.render_detail();
                p.split.set_show_content(true);
            }
        });
        let w = Rc::downgrade(self);
        self.banner.connect_button_clicked(move |_| {
            let (Some(p), Some(ui)) = (w.upgrade(), w.upgrade().and_then(|p| p.ui())) else { return };
            match p.banner_action.get() {
                BannerAction::None => {}
                BannerAction::Alerts => security::show_alerts(&ui),
                BannerAction::Fork => security::show_fork(&ui),
                BannerAction::Security => security::show(&ui),
                BannerAction::Devices => devices::show(&ui),
            }
        });
    }

    fn install_actions(self: &Rc<Self>) {
        let group = gio::SimpleActionGroup::new();
        let add = |name: &str, f: fn(&Rc<VaultPage>, &Rc<Ui>)| {
            let a = gio::SimpleAction::new(name, None);
            let w = Rc::downgrade(self);
            a.connect_activate(move |_, _| {
                let Some(p) = w.upgrade() else { return };
                let Some(ui) = p.ui() else { return };
                // Shortcuts are global to the window: not while a dialog is open.
                if ui.window.visible_dialog().is_some() {
                    return;
                }
                f(&p, &ui);
            });
            group.add_action(&a);
        };
        add("new-login", |_, ui| editor::show(ui, None, "login"));
        add("edit", |p, ui| {
            if let Some(id) = p.selected_live() {
                editor::show(ui, Some(id), "");
            }
        });
        add("archive", |p, ui| {
            let Some((id, archived)) = p.with_item(|id, i| (id.to_string(), i.archived.val)) else { return };
            let ui = ui.clone();
            Ui::spawn(async move {
                if edit(&ui, move |st, clk| st.set_archived(clk, &id, !archived)).await.is_some() {
                    ui.toast(if archived { "Moved out of the archive." } else { "Archived." });
                }
            });
        });
        add("trash", |p, ui| {
            let Some(id) = p.selected_live() else { return };
            let ui = ui.clone();
            Ui::spawn(async move {
                if edit(&ui, move |st, clk| st.delete_item(clk, &id)).await.is_some() {
                    ui.toast(&format!(
                        "Moved to the trash. Restore it from the trash (filter Trash) within {} days.",
                        rootvault_core::gc::TRASH_DAYS
                    ));
                }
            });
        });
        add("restore", |p, ui| {
            let Some(id) = p.selected.borrow().clone() else { return };
            let ui = ui.clone();
            Ui::spawn(async move {
                if edit(&ui, move |st, clk| st.restore_item(clk, &id)).await.is_some() {
                    ui.toast("Restored.");
                }
            });
        });
        add("history", |p, ui| p.show_history(ui));
        add("copy-username", |p, ui| p.copy_field(ui, &["username", "email"], false, "Username"));
        add("copy-password", |p, ui| p.copy_field(ui, &["password"], true, "Password"));
        add("copy-totp", |p, ui| {
            let code = p.with_item(|_, i| i.live_fields().into_iter().find(|(_, f)| f.kind == FieldKind::Totp).and_then(|(_, f)| Totp::parse(&f.value).ok()));
            match code.flatten() {
                Some(t) => ui.copy(&t.now().0, true, "One-time code"),
                None => ui.toast("This item has no one-time code."),
            }
        });
        add("open-url", |p, ui| {
            let url = p.with_item(|_, i| i.live_fields().into_iter().find(|(_, f)| f.kind == FieldKind::Url).and_then(|(_, f)| web_url(&f.value)));
            match url.flatten() {
                Some(u) => open_uri(ui, &u),
                None => ui.toast("This item has no web address."),
            }
        });
        add("search", |p, _| {
            p.split.set_show_content(false);
            p.search.grab_focus();
        });
        add("filters", |p, _| {
            p.split.set_show_content(false);
            p.filters.toggle();
        });
        add("generator", |_, ui| generator::show(ui, None));
        add("tags", |_, ui| manage::show_tags(ui));
        add("types", |_, ui| manage::show_types(ui));
        add("new-type", |_, ui| manage::new_type(ui));
        add("devices", |_, ui| devices::show(ui));
        add("security", |_, ui| security::show(ui));
        add("store", |_, ui| store::show(ui));
        add("links", |_, ui| links::show(ui));
        add("audit", |_, ui| audit::show(ui));
        add("import", |_, ui| transfer::show_import(ui));
        add("export", |_, ui| transfer::show_export(ui));
        add("alerts", |_, ui| security::show_alerts(ui));
        add("switch", |_, ui| launcher::show_picker(ui));

        let new = gio::SimpleAction::new("new", Some(glib::VariantTy::STRING));
        let w = Rc::downgrade(self);
        new.connect_activate(move |_, arg| {
            let (Some(p), Some(t)) = (w.upgrade(), arg.and_then(|a| a.get::<String>())) else { return };
            if let Some(ui) = p.ui() {
                editor::show(&ui, None, &t);
            }
        });
        group.add_action(&new);
        self.root.insert_action_group("vault", Some(&group));

        let sc = gtk::ShortcutController::new();
        sc.set_scope(gtk::ShortcutScope::Global);
        for (accel, action) in [
            ("<Control>n", "vault.new-login"),
            ("<Control>e", "vault.edit"),
            ("<Control>b", "vault.copy-username"),
            ("<Control><Shift>c", "vault.copy-password"),
            ("<Control>t", "vault.copy-totp"),
            ("<Control>u", "vault.open-url"),
            ("<Control>f", "vault.search"),
            ("<Control><Shift>f", "vault.filters"),
            ("<Control>g", "vault.generator"),
        ] {
            sc.add_shortcut(gtk::Shortcut::new(gtk::ShortcutTrigger::parse_string(accel), Some(gtk::NamedAction::new(action))));
        }
        self.root.add_controller(sc);
    }

    /// Call `f` with the selected item, if it still exists.
    fn with_item<T>(&self, f: impl FnOnce(&str, &Item) -> T) -> Option<T> {
        let id = self.selected.borrow().clone()?;
        let view = self.view.borrow().clone();
        let item = view.state.as_ref()?.items.get(&id)?;
        Some(f(&id, item))
    }

    /// The selected item unless it is in the trash.
    fn selected_live(&self) -> Option<String> {
        self.with_item(|id, i| (!i.is_trashed()).then(|| id.to_string())).flatten()
    }

    fn copy_field(&self, ui: &Rc<Ui>, keys: &[&str], secret: bool, what: &str) {
        let v = self.with_item(|_, i| keys.iter().filter_map(|k| i.field(k)).find(|f| !f.value.is_empty()).map(|f| (f.value.clone(), secret || f.kind.is_sensitive())));
        match v.flatten() {
            Some((v, sensitive)) => ui.copy(&v, sensitive, what),
            None => ui.toast(&format!("This item has no {}.", what.to_lowercase())),
        }
    }

    fn update_banner(&self, view: &View) {
        let n = view.alerts.len();
        let fork = view.alerts.iter().any(|a| a.kind == AlertKind::Fork);
        let (text, button, action) = if view.status == Status::Revoked {
            ("This device was removed from the vault. Its copy is read-only.".to_string(), "", BannerAction::None)
        } else if fork {
            ("The vault's history forked: two devices changed the membership at the same time. It is read-only until resolved.".to_string(), "Resolve", BannerAction::Fork)
        } else if n > 0 {
            let ro = if view.read_only { " The vault is read-only until you review them." } else { "" };
            (format!("{n} security alert{}.{ro}", if n == 1 { "" } else { "s" }), "Review", BannerAction::Alerts)
        } else if view.unlock_outdated {
            ("The master password changed on another device. This device still unlocks with the old one.".to_string(), "Update", BannerAction::Security)
        } else if !view.requests.is_empty() {
            let r = view.requests.len();
            (format!("{r} device{} waiting for approval.", if r == 1 { " is" } else { "s are" }), "Review", BannerAction::Devices)
        } else {
            (String::new(), "", BannerAction::None)
        };
        self.banner_action.set(action);
        self.banner.set_title(&text);
        self.banner.set_button_label(if button.is_empty() { None } else { Some(button) });
        self.banner.set_revealed(!text.is_empty());
    }

    fn update_new_menu(&self, view: &View) {
        self.new_menu.remove_all();
        let Some(st) = view.state.as_ref() else { return };
        let types = gio::Menu::new();
        for t in st.all_templates() {
            let item = gio::MenuItem::new(Some(&t.name), None);
            item.set_action_and_target_value(Some("vault.new"), Some(&t.id.to_variant()));
            types.append_item(&item);
        }
        self.new_menu.append_section(None, &types);
        let own = gio::Menu::new();
        own.append(Some("New item type…"), Some("vault.new-type"));
        self.new_menu.append_section(None, &own);
    }

    /// Select an item (after saving it in the editor).
    pub fn select(&self, id: &str) {
        self.selected.replace(Some(id.to_string()));
        self.fill_list();
        self.render_detail();
        self.split.set_show_content(true);
    }

    /// Select the n-th row of the list (debug script).
    #[cfg(debug_assertions)]
    pub fn select_index(&self, n: usize) {
        let id = self.rows.borrow().get(n).cloned();
        if let Some(id) = id {
            self.select(&id);
        }
    }

    /// Show the items of one tag (from the tag manager).
    pub fn filter_tag(&self, tag_id: &str) {
        let mut f = ItemFilter::default();
        f.tags.insert(tag_id.to_string());
        self.filters.set_filter(f);
        self.split.set_show_content(false);
    }

    fn fill_list(&self) {
        let view = self.view.borrow().clone();
        self.updating.set(true);
        self.list.remove_all();
        let mut ids = Vec::new();
        let query = self.search.text();
        let filter = self.filters.filter();
        if let Some(st) = view.state.as_ref() {
            for (id, item) in st.filter_items(&query, &filter) {
                self.list.append(&list_row(st, item));
                ids.push(id.to_string());
            }
        }
        if ids.is_empty() {
            // `remove_all` took the placeholder along.
            let searching = !query.trim().is_empty() || !filter.is_default();
            let empty = adw::StatusPage::builder()
                .title(if searching { "Nothing found" } else { "No items" })
                .description(if searching { "No item matches the search and the filters." } else { "Add one with the + button." })
                .build();
            empty.add_css_class("compact");
            if let Some(st) = view.state.as_ref() {
                self.offer_other_states(st, &query, &filter, &empty);
            }
            self.list.set_placeholder(Some(&empty));
        }
        let sel = self.selected.borrow().clone();
        if let Some(pos) = sel.and_then(|s| ids.iter().position(|i| *i == s))
            && let Some(row) = self.list.row_at_index(pos as i32)
        {
            self.list.select_row(Some(&row));
        }
        self.rows.replace(ids);
        self.updating.set(false);
    }

    /// When nothing is shown but items in states the filter leaves out match, say where
    /// they are and offer to show them.
    fn offer_other_states(&self, st: &VaultState, query: &str, filter: &ItemFilter, page: &adw::StatusPage) {
        if filter.any_state() {
            return;
        }
        let count = |active, archived, trash| {
            let f = ItemFilter { active, archived, trash, ..filter.clone() };
            st.filter_items(query, &f).len()
        };
        let found = [
            if filter.active { 0 } else { count(true, false, false) },
            if filter.archived { 0 } else { count(false, true, false) },
            if filter.trash { 0 } else { count(false, false, true) },
        ];
        let total: usize = found.iter().sum();
        if total == 0 {
            return;
        }
        let places: Vec<&str> = ["active", "in the archive", "in the trash"].into_iter().zip(found).filter(|(_, n)| *n > 0).map(|(p, _)| p).collect();
        let (one, many) = ("1 matching item is", format!("{total} matching items are"));
        page.set_description(Some(&format!("{} {}.", if total == 1 { one } else { many.as_str() }, places.join(" or "))));
        let show = gtk::Button::builder().label(if total == 1 { "Show it" } else { "Show them" }).halign(gtk::Align::Center).build();
        show.add_css_class("pill");
        let panel = Rc::downgrade(&self.filters);
        show.connect_clicked(move |_| {
            let Some(panel) = panel.upgrade() else { return };
            let mut f = panel.filter();
            f.active |= found[0] > 0;
            f.archived |= found[1] > 0;
            f.trash |= found[2] > 0;
            panel.set_filter(f);
        });
        page.set_child(Some(&show));
    }

    fn render_detail(&self) {
        let Some(ui) = self.ui() else { return };
        let view = self.view.borrow().clone();
        let found = view.state.as_ref().and_then(|st| {
            let id = self.selected.borrow().clone()?;
            st.items.get(&id).map(|i| (st, id, i))
        });
        let Some((st, id, item)) = found else {
            self.detail.set_title("Item");
            self.edit_button.set_visible(false);
            self.item_menu.set_visible(false);
            let s = adw::StatusPage::builder().icon_name("dialog-password-symbolic").title("No item selected").build();
            self.detail_scroll.set_child(Some(&s));
            return;
        };
        self.detail.set_title(&item.title.val);
        let trashed = item.is_trashed();
        self.edit_button.set_visible(!trashed && !view.read_only);
        self.item_menu.set_visible(!view.read_only);
        self.item_menu.set_menu_model(Some(&item_menu(item.archived.val, trashed)));

        let body = gtk::Box::new(gtk::Orientation::Vertical, 18);
        let head = gtk::Box::new(gtk::Orientation::Vertical, 6);
        let t = gtk::Label::builder().label(&item.title.val).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).xalign(0.0).build();
        t.add_css_class("title-1");
        head.append(&t);
        let mut sub = st.template_name(&item.template);
        if item.archived.val {
            sub.push_str(" · archived");
        }
        if let Some(d) = rootvault_core::gc::trash_days_left(item, rootvault_core::hlc::now_millis()) {
            sub.push_str(&format!(" · in the trash, deleted for good {}", rootvault_core::gc::trash_days_text(d)));
        }
        let s = gtk::Label::builder().label(&sub).xalign(0.0).build();
        s.add_css_class("dim-label");
        head.append(&s);
        let tags: Vec<(String, String)> =
            item.tags.val.iter().filter_map(|t| st.tags.get(t).and_then(|r| r.val.as_ref()).map(|d| (d.name.clone(), d.color.clone()))).collect();
        if !tags.is_empty() {
            head.append(&widgets::tag_chips(&tags));
        }
        body.append(&head);

        if item.has_open_conflict() {
            let b = adw::Banner::builder()
                .title("This item was changed on two devices at the same time. The newer value was kept; the other one is in the history.")
                .use_markup(false)
                .button_label("OK")
                .revealed(true)
                .build();
            let (ui, id) = (ui.clone(), id.clone());
            b.connect_button_clicked(move |_| {
                let (ui, id) = (ui.clone(), id.clone());
                Ui::spawn(async move {
                    edit(&ui, move |st, _| st.ack_conflict(&id)).await;
                });
            });
            body.append(&b);
        }

        let group = adw::PreferencesGroup::new();
        let mut totps: Vec<(glib::WeakRef<adw::ActionRow>, Totp)> = Vec::new();
        for (key, f) in item.live_fields() {
            if f.value.is_empty() {
                continue;
            }
            let row = widgets::row(&f.label, "");
            row.add_css_class("property");
            row.set_subtitle_selectable(!f.kind.is_sensitive());
            match f.kind {
                FieldKind::Secret => {
                    row.set_subtitle(MASK);
                    let reveal = gtk::ToggleButton::builder().icon_name("view-reveal-symbolic").tooltip_text("Show").valign(gtk::Align::Center).build();
                    reveal.add_css_class("flat");
                    let (r, v) = (row.clone(), f.value.clone());
                    reveal.connect_toggled(move |b| {
                        r.set_subtitle(if b.is_active() { &v } else { MASK });
                        r.set_subtitle_selectable(b.is_active());
                        b.set_icon_name(if b.is_active() { "view-conceal-symbolic" } else { "view-reveal-symbolic" });
                    });
                    row.add_suffix(&reveal);
                    row.add_suffix(&copy_button(&ui, &f.value, true, &f.label));
                    row.add_suffix(&reference_button(&ui, st, &id, key));
                }
                FieldKind::Totp => match Totp::parse(&f.value) {
                    Ok(totp) => {
                        let (code, left) = totp.now();
                        row.set_subtitle(&format!("{} · {left} s", group_digits(&code)));
                        let b = widgets::icon_button("edit-copy-symbolic", "Copy the code (Ctrl+T)");
                        let (ui2, v) = (ui.clone(), f.value.clone());
                        b.connect_clicked(move |_| {
                            if let Ok(t) = Totp::parse(&v) {
                                ui2.copy(&t.now().0, true, "One-time code");
                            }
                        });
                        row.add_suffix(&b);
                        totps.push((row.downgrade(), totp));
                    }
                    Err(e) => row.set_subtitle(&format!("invalid one-time code setup: {e}")),
                },
                FieldKind::Url => {
                    row.set_subtitle(&f.value);
                    if let Some(u) = web_url(&f.value) {
                        let b = widgets::icon_button("adw-external-link-symbolic", "Open (Ctrl+U)");
                        let ui2 = ui.clone();
                        b.connect_clicked(move |_| open_uri(&ui2, &u));
                        row.add_suffix(&b);
                    }
                    row.add_suffix(&copy_button(&ui, &f.value, false, &f.label));
                }
                FieldKind::Bool => row.set_subtitle(if is_yes(&f.value) { "Yes" } else { "No" }),
                FieldKind::Multiline => {
                    row.set_subtitle(&f.value);
                    row.set_subtitle_lines(0);
                    row.add_suffix(&copy_button(&ui, &f.value, false, &f.label));
                }
                FieldKind::Text | FieldKind::Email | FieldKind::Date => {
                    let value = shown_value(f);
                    row.set_subtitle(&value);
                    row.add_suffix(&copy_button(&ui, &value, false, &f.label));
                }
            }
            group.add(&row);
        }
        body.append(&group);
        if let Some(r) = crate::autofill_rule::row(&ui, &id, item, view.read_only || trashed) {
            let g = adw::PreferencesGroup::new();
            g.add(&r);
            body.append(&g);
        }
        let foot = gtk::Label::builder()
            .label(format!("Created {} · id {}", widgets::fmt_time(item.created.millis()), id.get(..8).unwrap_or(&id)))
            .xalign(0.0)
            .build();
        foot.add_css_class("dim-label");
        foot.add_css_class("caption");
        body.append(&foot);
        let clamp = adw::Clamp::builder().maximum_size(720).child(&body).build();
        clamp.set_margin_top(18);
        clamp.set_margin_bottom(18);
        clamp.set_margin_start(12);
        clamp.set_margin_end(12);
        self.detail_scroll.set_child(Some(&clamp));
        if !totps.is_empty() {
            tick_totps(totps);
        }
    }

    fn show_history(&self, ui: &Rc<Ui>) {
        let d = adw::Dialog::builder().title("History").content_width(520).content_height(560).build();
        let read_only = self.view.borrow().read_only;
        let Some(page) = self.with_item(|id, item| history_page(ui, &d, id, item, read_only)) else { return };
        let tv = adw::ToolbarView::new();
        tv.add_top_bar(&adw::HeaderBar::new());
        tv.set_content(Some(&page));
        d.set_child(Some(&tv));
        ui.present(&d);
    }
}

/// A value that is not secret as the user reads it: dates in the format of the region.
fn shown_value(f: &rootvault_core::model::Field) -> String {
    if f.kind == FieldKind::Date { widgets::dates().show(&f.value) } else { f.value.clone() }
}

fn group_digits(code: &str) -> String {
    let mid = code.len() / 2;
    format!("{} {}", &code[..mid], &code[mid..])
}

/// Update the shown one-time codes every second while their rows exist.
fn tick_totps(totps: Vec<(glib::WeakRef<adw::ActionRow>, Totp)>) {
    glib::timeout_add_local(Duration::from_secs(1), move || {
        let mut any = false;
        for (row, t) in &totps {
            if let Some(row) = row.upgrade()
                && row.parent().is_some()
            {
                any = true;
                let (code, left) = t.now();
                row.set_subtitle(&format!("{} · {left} s", group_digits(&code)));
            }
        }
        if any { glib::ControlFlow::Continue } else { glib::ControlFlow::Break }
    });
}

/// Copy the field's `rv://` reference, for `rootvault run` and `rootvault inject`.
fn reference_button(ui: &Rc<Ui>, st: &VaultState, id: &str, key: &str) -> gtk::Button {
    let b = widgets::icon_button("insert-link-symbolic", "Copy the secret reference (rv://…) for rootvault run and inject");
    let (ui, r) = (ui.clone(), st.reference(id, key).map(|r| r.to_string()));
    b.connect_clicked(move |_| match &r {
        Ok(r) => ui.copy(r, false, "Secret reference"),
        Err(e) => ui.toast(&e.to_string()),
    });
    b
}

fn copy_button(ui: &Rc<Ui>, value: &str, secret: bool, what: &str) -> gtk::Button {
    let b = widgets::icon_button("edit-copy-symbolic", &format!("Copy {}", what.to_lowercase()));
    let (ui, v, w) = (ui.clone(), value.to_string(), what.to_string());
    b.connect_clicked(move |_| ui.copy(&v, secret, &w));
    b
}

pub fn open_uri(ui: &Rc<Ui>, uri: &str) {
    gtk::UriLauncher::new(uri).launch(Some(&ui.window), gio::Cancellable::NONE, |r| {
        if let Err(e) = r {
            eprintln!("cannot open the address: {e}");
        }
    });
}

fn list_row(st: &VaultState, item: &Item) -> gtk::ListBoxRow {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 2);
    b.set_margin_top(4);
    b.set_margin_bottom(4);
    let title = if item.title.val.is_empty() { "(untitled)" } else { item.title.val.as_str() };
    let t = gtk::Label::builder().label(title).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).build();
    t.add_css_class("heading");
    b.append(&t);
    let sub = item.public_login_name().map(str::to_owned)
        .unwrap_or_else(|| st.template_name(&item.template));
    let s = gtk::Label::builder().label(&sub).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).build();
    s.add_css_class("dim-label");
    s.add_css_class("caption");
    b.append(&s);
    let tags: Vec<(String, String)> =
        item.tags.val.iter().filter_map(|t| st.tags.get(t).and_then(|r| r.val.as_ref()).map(|d| (d.name.clone(), d.color.clone()))).collect();
    if !tags.is_empty() {
        b.append(&widgets::tag_chips(&tags));
    }
    gtk::ListBoxRow::builder().child(&b).build()
}

/// Every earlier value of the item's title and fields, newest first.
fn history_page(ui: &Rc<Ui>, dialog: &adw::Dialog, id: &str, item: &Item, read_only: bool) -> adw::PreferencesPage {
    let page = adw::PreferencesPage::new();
    // Any edit takes an item out of the trash, so a version is put back only on items
    // that are not in the trash.
    let trashed = item.is_trashed();
    let can_restore = !trashed && !read_only;
    if trashed {
        page.set_description("Restore the item from the trash to put an earlier value back.");
    }
    let restore = |row: &adw::ActionRow, key: Option<&str>, hlc: Hlc, what: &str| {
        if can_restore {
            row.add_suffix(&restore_button(ui, dialog, id, key, hlc, what));
        }
    };
    let title = adw::PreferencesGroup::builder().title("Title").build();
    title.add(&widgets::row(&item.title.val, &format!("current · {}", widgets::fmt_time(item.title.hlc.millis()))));
    for h in &item.title.hist {
        let r = widgets::row(&h.val, &hist_note(h.hlc.millis(), h.c));
        restore(&r, None, h.hlc, "Title");
        title.add(&r);
    }
    page.add(&title);
    for (key, reg) in &item.fields {
        if reg.hist.is_empty() {
            continue;
        }
        let label = reg.val.as_ref().map(|f| f.label.clone()).or_else(|| reg.hist.iter().find_map(|h| h.val.as_ref().map(|f| f.label.clone()))).unwrap_or_else(|| key.clone());
        let g = adw::PreferencesGroup::builder().title(&label).build();
        // Newest first: the current value, then the history (stored newest first).
        let entries = std::iter::once((reg.val.as_ref(), reg.hlc, false, true)).chain(reg.hist.iter().map(|h| (h.val.as_ref(), h.hlc, h.c, false)));
        for (val, hlc, lost, current) in entries {
            let ms = hlc.millis();
            let note = if current { format!("current · {}", widgets::fmt_time(ms)) } else { hist_note(ms, lost) };
            let row = match val {
                None => widgets::row("(removed)", &note),
                Some(f) if f.kind.is_sensitive() => {
                    let r = widgets::row(MASK, &note);
                    r.add_suffix(&copy_button(ui, &f.value, true, &f.label));
                    r
                }
                Some(f) => {
                    let value = shown_value(f);
                    let r = widgets::row(&value, &note);
                    if !value.is_empty() {
                        r.add_suffix(&copy_button(ui, &value, false, &f.label));
                    }
                    r
                }
            };
            if !current {
                restore(&row, Some(key), hlc, &label);
            }
            g.add(&row);
        }
        page.add(&g);
    }
    page
}

/// "Restore": make this version current again (the current one goes into the history).
fn restore_button(ui: &Rc<Ui>, dialog: &adw::Dialog, id: &str, key: Option<&str>, hlc: Hlc, what: &str) -> gtk::Button {
    let b = gtk::Button::builder().label("Restore").valign(gtk::Align::Center).tooltip_text("Make this the current value again").build();
    b.add_css_class("flat");
    let (ui, dialog) = (ui.clone(), dialog.downgrade());
    let (id, key, what) = (id.to_string(), key.map(str::to_string), what.to_string());
    b.connect_clicked(move |_| {
        let (ui, dialog, id, key, what) = (ui.clone(), dialog.clone(), id.clone(), key.clone(), what.clone());
        Ui::spawn(async move {
            if edit(&ui, move |st, clk| st.put_back(clk, &id, key.as_deref(), hlc)).await.is_some() {
                ui.toast(&format!("{what}: earlier value restored."));
                if let Some(d) = dialog.upgrade() {
                    d.close();
                }
            }
        });
    });
    b
}

fn hist_note(ms: u64, lost: bool) -> String {
    let t = widgets::fmt_time(ms);
    if lost { format!("{t} · lost a concurrent edit") } else { t }
}
