//! The generator dialog: passwords, passphrases, usernames and email addresses, with
//! presets and the history of generated values.

use std::cell::{Cell, RefCell};
use std::rc::{Rc, Weak};

use adw::prelude::*;
use gtk::glib;
use rootvault_core::crypto::KdfProfile;
use rootvault_core::generator::{self, CharSet, GenSpec, Generated, PassphraseOptions, PasswordOptions, SetRule, UsernameOptions, UsernameStyle};
use rootvault_core::model::Prefs;
use rootvault_core::strength;
use zeroize::Zeroizing;

use crate::ui::Ui;
use crate::vault;
use crate::widgets;

/// Called with the value the user chose to use.
pub type Insert = Rc<dyn Fn(String)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Password,
    Passphrase,
    Username,
    Email,
}

impl Kind {
    fn from_index(i: u32) -> Kind {
        [Kind::Password, Kind::Passphrase, Kind::Username, Kind::Email][(i as usize).min(3)]
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Password => "password",
            Kind::Passphrase => "passphrase",
            Kind::Username => "username",
            Kind::Email => "email",
        }
    }

    fn is_secret(self) -> bool {
        matches!(self, Kind::Password | Kind::Passphrase)
    }
}

/// One password character set: off, on (at least one) or an exact count.
struct SetRow {
    set: CharSet,
    mode: gtk::DropDown,
    count: gtk::SpinButton,
}

impl SetRow {
    fn new(set: CharSet, title: &str, group: &adw::PreferencesGroup) -> SetRow {
        let row = adw::ActionRow::builder().title(title).build();
        let mode = gtk::DropDown::from_strings(&["Off", "On", "Exactly"]);
        mode.set_valign(gtk::Align::Center);
        mode.set_tooltip_text(Some("On: anywhere in the password, at least once. Exactly: a fixed number, for a site with such a rule."));
        let count = gtk::SpinButton::with_range(0.0, generator::MAX_LENGTH as f64, 1.0);
        count.set_valign(gtk::Align::Center);
        count.set_tooltip_text(Some("How many"));
        row.add_suffix(&mode);
        row.add_suffix(&count);
        group.add(&row);
        let r = SetRow { set, mode, count };
        r.show(SetRule::On);
        r
    }

    fn rule(&self) -> SetRule {
        match self.mode.selected() {
            0 => SetRule::Off,
            1 => SetRule::On,
            _ => SetRule::Exactly(self.count.value() as usize),
        }
    }

    fn show(&self, rule: SetRule) {
        let (sel, n) = match rule {
            SetRule::Off => (0, 1),
            SetRule::On => (1, 1),
            SetRule::Exactly(n) => (2, n),
        };
        self.count.set_value(n as f64);
        self.mode.set_selected(sel);
        self.count.set_visible(sel == 2);
    }
}

struct Gen {
    ui: Weak<Ui>,
    dialog: glib::WeakRef<adw::Dialog>,
    insert: Option<Insert>,
    /// The value shown; the user may have typed over it.
    value: RefCell<Zeroizing<String>>,
    /// What the generator made and its entropy, so an edit is rated from it.
    origin: RefCell<Zeroizing<String>>,
    bits: Cell<f64>,
    /// The value is being set by the generator, not typed.
    setting: Cell<bool>,
    recorded: Cell<bool>,
    loading: Cell<bool>,
    out: gtk::Entry,
    problem: gtk::Label,
    level: gtk::LevelBar,
    rating: gtk::Label,
    table: gtk::Grid,
    kind: adw::ComboRow,
    pw_group: adw::PreferencesGroup,
    pw_len: adw::SpinRow,
    pw_sets: Vec<SetRow>,
    pw_ambig: adw::SwitchRow,
    pp_group: adw::PreferencesGroup,
    pp_words: adw::SpinRow,
    pp_sep: adw::EntryRow,
    pp_cap: adw::SwitchRow,
    pp_num: adw::SwitchRow,
    pp_short: adw::SwitchRow,
    un_group: adw::PreferencesGroup,
    un_style: adw::ComboRow,
    un_len: adw::SpinRow,
    un_digits: adw::SpinRow,
    un_cap: adw::SwitchRow,
    em_group: adw::PreferencesGroup,
    em_mode: adw::ComboRow,
    em_base: adw::ComboRow,
    em_site: adw::EntryRow,
    em_settings: adw::PreferencesGroup,
    em_emails: adw::EntryRow,
    em_catch: adw::EntryRow,
    presets: adw::PreferencesGroup,
    preset_rows: RefCell<Vec<adw::ActionRow>>,
    preset_name: adw::EntryRow,
}

fn switch(title: &str, on: bool) -> adw::SwitchRow {
    adw::SwitchRow::builder().title(title).active(on).build()
}

fn spin(title: &str, min: f64, max: f64, value: f64) -> adw::SpinRow {
    let s = adw::SpinRow::with_range(min, max, 1.0);
    s.set_title(title);
    s.set_value(value);
    s
}

fn combo(title: &str, options: &[&str]) -> adw::ComboRow {
    adw::ComboRow::builder().title(title).model(&gtk::StringList::new(options)).build()
}

/// The generator. With `insert`, a "Use" button hands the value to the caller.
pub fn show(ui: &Rc<Ui>, insert: Option<Insert>) {
    show_kind(ui, Kind::Password, insert, None);
}

/// The generator opened for one kind of value. `site` pre-fills the plus-address tag.
pub fn show_kind(ui: &Rc<Ui>, kind: Kind, insert: Option<Insert>, site: Option<String>) {
    let page = adw::PreferencesPage::new();

    let top = adw::PreferencesGroup::new();
    // Editable: the user can type their own value to rate it and keep it in the history.
    let out = gtk::Entry::builder().xalign(0.5).hexpand(true).tooltip_text("Type to change the value; the strength follows").build();
    out.add_css_class("generated-value");
    let problem = gtk::Label::builder().wrap(true).xalign(0.5).justify(gtk::Justification::Center).visible(false).build();
    problem.add_css_class("error");
    let regenerate = gtk::Button::builder().icon_name("view-refresh-symbolic").tooltip_text("Generate another").build();
    let copy = gtk::Button::builder().label("Copy").build();
    let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    buttons.set_halign(gtk::Align::Center);
    buttons.append(&regenerate);
    buttons.append(&copy);
    let use_button = insert.is_some().then(|| {
        let b = gtk::Button::builder().label("Use").build();
        b.add_css_class("suggested-action");
        buttons.append(&b);
        b
    });
    let level = gtk::LevelBar::builder().min_value(0.0).max_value(4.0).mode(gtk::LevelBarMode::Discrete).build();
    let rating = widgets::label("", &["caption"]);
    rating.set_xalign(0.5);
    rating.set_justify(gtk::Justification::Center);
    let table = gtk::Grid::builder().column_spacing(12).row_spacing(2).build();
    let b = gtk::Box::new(gtk::Orientation::Vertical, 10);
    b.append(&out);
    b.append(&problem);
    b.append(&buttons);
    b.append(&level);
    b.append(&rating);
    b.append(&table);
    top.add(&b);
    page.add(&top);

    let kind_group = adw::PreferencesGroup::new();
    let kind_row = combo("Generate", &["Password", "Passphrase", "Username", "Email address"]);
    kind_group.add(&kind_row);
    page.add(&kind_group);

    let d = PasswordOptions::default();
    let pw_group = adw::PreferencesGroup::builder()
        .title("Password")
        .description("On: the set is in the mix and at least once in every password. Exactly: a fixed number, for a site that asks for, say, exactly one special character.")
        .build();
    let pw_sets: Vec<SetRow> = [
        (CharSet::Lower, "Lowercase letters (a–z)"),
        (CharSet::Upper, "Uppercase letters (A–Z)"),
        (CharSet::Digits, "Digits (0–9)"),
        (CharSet::Symbols, "Symbols"),
    ]
    .into_iter()
    .map(|(set, title)| SetRow::new(set, title, &pw_group))
    .collect();
    for r in &pw_sets {
        r.show(d.rule(r.set));
    }
    let pw_ambig = switch("Avoid look-alike characters (l, 1, O, 0 …)", d.avoid_ambiguous);
    pw_group.add(&pw_ambig);
    let pw_len = spin("Length", 1.0, 128.0, d.length as f64);
    pw_group.add(&pw_len);
    page.add(&pw_group);

    let d = PassphraseOptions::default();
    let pp_group = adw::PreferencesGroup::builder().title("Passphrase").build();
    let pp_words = spin("Words", 1.0, 16.0, d.words as f64);
    let pp_sep = adw::EntryRow::builder().title("Separator").text(&d.separator).build();
    let pp_cap = switch("Capitalize the words", d.capitalize);
    let pp_num = switch("Add a number", d.number);
    let pp_short = switch("Short words", d.short_words);
    pp_group.add(&pp_words);
    pp_group.add(&pp_sep);
    for r in [&pp_cap, &pp_num, &pp_short] {
        pp_group.add(r);
    }
    page.add(&pp_group);

    let d = UsernameOptions::default();
    let un_group = adw::PreferencesGroup::builder().title("Username").build();
    let un_style = combo("Style", &["Memorable (two words)", "Random letters and digits"]);
    let un_len = spin("Length", 1.0, 32.0, d.length as f64);
    let un_digits = spin("Digits at the end", 0.0, generator::MAX_LENGTH as f64, d.digits as f64);
    let un_cap = switch("Capitalize", d.capitalize);
    un_group.add(&un_style);
    un_group.add(&un_len);
    un_group.add(&un_digits);
    un_group.add(&un_cap);
    page.add(&un_group);

    let em_group = adw::PreferencesGroup::builder().title("Email address").build();
    let em_mode = combo("Kind", &["Plus address (name+site@…)", "Random address at your catch-all domain"]);
    let em_base = combo("Your address", &[]);
    let em_site = adw::EntryRow::builder().title("Site name").text(site.as_deref().unwrap_or("")).build();
    em_group.add(&em_mode);
    em_group.add(&em_base);
    em_group.add(&em_site);
    page.add(&em_group);
    let em_settings = adw::PreferencesGroup::builder().title("Your addresses").description("Saved in the vault, so every device offers them.").build();
    let em_emails = adw::EntryRow::builder().title("Email addresses (separate with commas)").show_apply_button(true).build();
    let em_catch = adw::EntryRow::builder().title("Catch-all domain (e.g. example.com)").show_apply_button(true).build();
    em_settings.add(&em_emails);
    em_settings.add(&em_catch);
    page.add(&em_settings);

    let presets = adw::PreferencesGroup::builder().title("Presets").description("The starred preset is the default: the generator opens with it on every device.").build();
    let preset_name = adw::EntryRow::builder().title("Save these settings as…").show_apply_button(true).build();
    presets.add(&preset_name);
    page.add(&presets);

    let (dialog, header) = widgets::dialog("Generator", 520, 760, &page);
    let history = widgets::icon_button("document-open-recent-symbolic", "Generated values (history)");
    header.pack_start(&history);

    let g = Rc::new(Gen {
        ui: Rc::downgrade(ui),
        dialog: dialog.downgrade(),
        insert,
        value: RefCell::new(Zeroizing::new(String::new())),
        origin: RefCell::new(Zeroizing::new(String::new())),
        bits: Cell::new(0.0),
        setting: Cell::new(false),
        recorded: Cell::new(false),
        loading: Cell::new(true),
        out,
        problem,
        level,
        rating,
        table,
        kind: kind_row,
        pw_group,
        pw_len,
        pw_sets,
        pw_ambig,
        pp_group,
        pp_words,
        pp_sep,
        pp_cap,
        pp_num,
        pp_short,
        un_group,
        un_style,
        un_len,
        un_digits,
        un_cap,
        em_group,
        em_mode,
        em_base,
        em_site,
        em_settings,
        em_emails,
        em_catch,
        presets,
        preset_rows: RefCell::new(Vec::new()),
        preset_name,
    });

    macro_rules! weak {
        ($f:expr) => {{
            let w = Rc::downgrade(&g);
            move |_| {
                if let Some(g) = w.upgrade() {
                    let f: fn(&Rc<Gen>) = $f;
                    f(&g);
                }
            }
        }};
    }
    for s in [&g.pw_ambig, &g.pp_cap, &g.pp_num, &g.pp_short, &g.un_cap] {
        s.connect_active_notify(weak!(|g| g.generate()));
    }
    for s in [&g.pw_len, &g.pp_words, &g.un_len, &g.un_digits] {
        s.connect_value_notify(weak!(|g| g.generate()));
    }
    for r in &g.pw_sets {
        r.mode.connect_selected_notify(weak!(|g| {
            for r in &g.pw_sets {
                r.count.set_visible(r.mode.selected() == 2);
            }
            g.generate();
        }));
        r.count.connect_value_changed(weak!(|g| g.generate()));
    }
    g.out.connect_changed(weak!(|g| g.typed()));
    for c in [&g.un_style, &g.em_mode, &g.em_base] {
        c.connect_selected_notify(weak!(|g| g.changed()));
    }
    g.kind.connect_selected_notify(weak!(|g| g.changed()));
    g.pp_sep.connect_changed(weak!(|g| g.generate()));
    g.em_site.connect_changed(weak!(|g| g.generate()));
    regenerate.connect_clicked(weak!(|g| g.generate()));
    copy.connect_clicked(weak!(|g| {
        let Some(ui) = g.ui.upgrade() else { return };
        let v = g.value.borrow().clone();
        if v.is_empty() {
            return;
        }
        ui.copy(&v, g.kind().is_secret(), "Generated value");
        g.record(&ui);
    }));
    g.out.connect_activate(weak!(|g| g.activate()));
    if let Some(b) = use_button {
        b.connect_clicked(weak!(|g| {
            let Some(ui) = g.ui.upgrade() else { return };
            let v = g.value.borrow().clone();
            if v.is_empty() {
                return;
            }
            g.record(&ui);
            if let Some(insert) = &g.insert {
                insert(v.to_string());
            }
            if let Some(d) = g.dialog.upgrade() {
                d.close();
            }
        }));
    }
    g.preset_name.connect_apply(weak!(|g| g.save_preset()));
    g.em_emails.connect_apply(weak!(|g| g.save_prefs()));
    g.em_catch.connect_apply(weak!(|g| g.save_prefs()));
    {
        let ui = Rc::downgrade(ui);
        history.connect_clicked(move |_| {
            if let Some(ui) = ui.upgrade() {
                show_history(&ui);
            }
        });
    }

    g.kind.set_selected([Kind::Password, Kind::Passphrase, Kind::Username, Kind::Email].iter().position(|k| *k == kind).unwrap_or(0) as u32);
    g.load_prefs();
    g.fill_presets();
    // Passwords start with the default preset, if the vault has one.
    let default = ui.view().and_then(|v| v.state.as_ref().and_then(|st| st.default_preset()).map(|p| p.spec.clone()));
    if let (Kind::Password, Some(spec)) = (kind, default) {
        g.load_spec(&spec);
    }
    g.loading.set(false);
    g.changed();
    widgets::keep_alive(&dialog, g);
    ui.present(&dialog);
}

impl Gen {
    fn kind(&self) -> Kind {
        Kind::from_index(self.kind.selected())
    }

    fn password_options(&self) -> PasswordOptions {
        let mut o = PasswordOptions { length: self.pw_len.value() as usize, min_each: 1, avoid_ambiguous: self.pw_ambig.is_active(), ..Default::default() };
        for r in &self.pw_sets {
            o.set_rule(r.set, r.rule());
        }
        o
    }

    fn passphrase_options(&self) -> PassphraseOptions {
        PassphraseOptions {
            words: self.pp_words.value() as usize,
            separator: self.pp_sep.text().to_string(),
            capitalize: self.pp_cap.is_active(),
            number: self.pp_num.is_active(),
            short_words: self.pp_short.is_active(),
        }
    }

    fn username_options(&self) -> UsernameOptions {
        UsernameOptions {
            capitalize: self.un_cap.is_active(),
            length: self.un_len.value() as usize,
            digits: self.un_digits.value() as usize,
            style: if self.un_style.selected() == 0 { UsernameStyle::Memorable } else { UsernameStyle::Random },
        }
    }

    fn prefs(&self) -> Prefs {
        self.ui.upgrade().and_then(|ui| ui.view()).and_then(|v| v.state.as_ref().map(|s| s.prefs.val.clone())).unwrap_or_default()
    }

    fn email(&self) -> rootvault_core::Result<Generated> {
        let prefs = self.prefs();
        if self.em_mode.selected() == 0 {
            let base = prefs
                .emails
                .get(self.em_base.selected() as usize)
                .ok_or_else(|| rootvault_core::Error::invalid("add one of your email addresses below first"))?;
            let v = generator::plus_address(base, self.em_site.text().as_str())?;
            Ok(Generated { value: Zeroizing::new(v), entropy_bits: 0.0 })
        } else if prefs.catch_all.trim().is_empty() {
            Err(rootvault_core::Error::invalid("enter your catch-all domain below first"))
        } else {
            generator::catch_all(&prefs.catch_all)
        }
    }

    /// The kind or a choice that shows other rows changed.
    fn changed(&self) {
        let k = self.kind();
        self.pw_group.set_visible(k == Kind::Password);
        self.pp_group.set_visible(k == Kind::Passphrase);
        self.un_group.set_visible(k == Kind::Username);
        self.em_group.set_visible(k == Kind::Email);
        self.em_settings.set_visible(k == Kind::Email);
        self.presets.set_visible(k.is_secret());
        let memorable = self.un_style.selected() == 0;
        self.un_len.set_visible(!memorable);
        self.un_digits.set_visible(memorable);
        self.un_cap.set_visible(memorable);
        let plus = self.em_mode.selected() == 0;
        self.em_base.set_visible(plus);
        self.em_site.set_visible(plus);
        for w in [self.level.upcast_ref::<gtk::Widget>(), self.rating.upcast_ref(), self.table.upcast_ref()] {
            w.set_visible(k.is_secret());
        }
        self.generate();
    }

    fn generate(&self) {
        if self.loading.get() {
            return;
        }
        let r = match self.kind() {
            Kind::Password => generator::password(&self.password_options()),
            Kind::Passphrase => generator::passphrase(&self.passphrase_options()),
            Kind::Username => generator::username(&self.username_options()),
            Kind::Email => self.email(),
        };
        self.recorded.set(false);
        let (value, bits) = match r {
            Ok(g) => {
                self.problem.set_visible(false);
                (g.value, g.entropy_bits)
            }
            Err(e) => {
                self.problem.set_label(&e.to_string());
                self.problem.set_visible(true);
                (Zeroizing::new(String::new()), 0.0)
            }
        };
        self.setting.set(true);
        self.out.set_text(&value);
        self.out.set_position(-1);
        self.setting.set(false);
        self.origin.replace(value.clone());
        self.bits.set(bits);
        self.value.replace(value);
        self.rate();
    }

    /// The user typed in the value field.
    fn typed(&self) {
        if self.setting.get() {
            return;
        }
        self.value.replace(Zeroizing::new(self.out.text().to_string()));
        self.recorded.set(false);
        self.problem.set_visible(false);
        self.rate();
    }

    /// Enter in the value field: use the value, or copy it when there is nothing to use it for.
    fn activate(self: &Rc<Self>) {
        let Some(ui) = self.ui.upgrade() else { return };
        let v = self.value.borrow().clone();
        if v.is_empty() {
            return;
        }
        self.record(&ui);
        match &self.insert {
            Some(insert) => {
                insert(v.to_string());
                if let Some(d) = self.dialog.upgrade() {
                    d.close();
                }
            }
            None => ui.copy(&v, self.kind().is_secret(), "Generated value"),
        }
    }

    /// The strength of the shown value: the generator's entropy while it is unchanged,
    /// an estimate from that entropy and the edit once the user types.
    fn rate(&self) {
        let value = self.value.borrow();
        if value.is_empty() {
            self.level.set_value(0.0);
            self.rating.set_label("");
            self.fill_table(None);
            return;
        }
        let origin = self.origin.borrow();
        let generated = (!origin.is_empty() && self.bits.get() > 0.0).then(|| (origin.as_str(), self.bits.get()));
        let e = strength::estimate(&value, generated, &[]);
        self.level.set_value(f64::from(e.score.max(1)));
        // Typed values can be weak: red, yellow or green like a traffic light.
        let class = match e.score {
            0 | 1 => "strength-weak",
            2 => "strength-fair",
            _ => "strength-strong",
        };
        for c in ["strength-weak", "strength-fair", "strength-strong"] {
            if c == class { self.level.add_css_class(c) } else { self.level.remove_css_class(c) }
        }
        let mut text = format!("{} · {:.0} bits", strength::score_label(e.score), e.bits);
        if let Some(w) = e.warning {
            text.push_str(&format!("\n{w}"));
        }
        self.rating.set_label(&text);
        self.fill_table(Some(e.bits));
    }

    /// The average cracking times of a value with `bits` of entropy.
    fn fill_table(&self, bits: Option<f64>) {
        while let Some(c) = self.table.first_child() {
            self.table.remove(&c);
        }
        let Some(bits) = bits else { return };
        let t = strength::crack_table(bits, KdfProfile::standard().unlock);
        let cell = |text: &str, col: i32, row: i32| {
            let l = widgets::label(text, &["caption", "dim-label"]);
            l.set_hexpand(col > 0);
            l.set_yalign(0.0);
            self.table.attach(&l, col, row, 1, 1);
        };
        cell("Average time to crack", 0, 0);
        cell(strength::CONSUMER.name, 1, 0);
        cell(strength::DATACENTER.name, 2, 0);
        for (i, (hash, secs)) in t.rows.iter().enumerate() {
            let row = i as i32 + 1;
            cell(hash, 0, row);
            cell(&strength::human_duration(secs[0]), 1, row);
            cell(&strength::human_duration(secs[1]), 2, row);
        }
    }

    /// Remember the shown value in the vault's generator history (once).
    fn record(&self, ui: &Rc<Ui>) {
        if self.recorded.replace(true) {
            return;
        }
        let (kind, value) = (self.kind().name(), self.value.borrow().clone());
        let ui = ui.clone();
        Ui::spawn(async move {
            if let Some(Err(e)) = vault::session_call(&ui, move |s| s.record_generated(kind, &value)).await {
                ui.toast(&format!("Could not save the value in the history: {e}"));
            }
        });
    }

    fn load_prefs(&self) {
        let p = self.prefs();
        self.em_emails.set_text(&p.emails.join(", "));
        self.em_catch.set_text(&p.catch_all);
        let sel = self.em_base.selected();
        self.em_base.set_model(Some(&gtk::StringList::new(&p.emails.iter().map(String::as_str).collect::<Vec<_>>())));
        if (sel as usize) < p.emails.len() {
            self.em_base.set_selected(sel);
        }
    }

    fn save_prefs(self: &Rc<Self>) {
        let Some(ui) = self.ui.upgrade() else { return };
        let prefs = Prefs {
            catch_all: self.em_catch.text().trim().trim_start_matches('@').to_string(),
            emails: self.em_emails.text().split(',').map(|e| e.trim().to_string()).filter(|e| !e.is_empty()).collect(),
        };
        let g = self.clone();
        Ui::spawn(async move {
            if vault::edit(&ui, move |st, clk| st.set_prefs(clk, prefs)).await.is_some() {
                g.loading.set(true);
                g.load_prefs();
                g.loading.set(false);
                g.generate();
            }
        });
    }

    fn fill_presets(self: &Rc<Self>) {
        for r in self.preset_rows.take() {
            self.presets.remove(&r);
        }
        let Some(view) = self.ui.upgrade().and_then(|ui| ui.view()) else { return };
        let Some(st) = view.state.as_ref() else { return };
        let mut rows = Vec::new();
        for (_, p) in st.live_presets() {
            let row = widgets::row(&p.name, &p.spec.describe());
            let star = widgets::icon_button(
                if p.default { "starred-symbolic" } else { "non-starred-symbolic" },
                if p.default { "The generator starts with this preset (click: no default)" } else { "Start the generator with this preset" },
            );
            let (w, name, unset) = (Rc::downgrade(self), p.name.clone(), p.default);
            star.connect_clicked(move |_| {
                let Some(g) = w.upgrade() else { return };
                let Some(ui) = g.ui.upgrade() else { return };
                let name = (!unset).then(|| name.clone());
                Ui::spawn(async move {
                    if vault::edit(&ui, move |st, clk| st.set_default_preset(clk, name.as_deref())).await.is_some() {
                        g.fill_presets();
                    }
                });
            });
            row.add_suffix(&star);
            row.set_activatable(true);
            let (w, spec) = (Rc::downgrade(self), p.spec.clone());
            row.connect_activated(move |_| {
                if let Some(g) = w.upgrade() {
                    g.load_spec(&spec);
                }
            });
            let del = widgets::icon_button("user-trash-symbolic", "Delete this preset");
            let (w, name) = (Rc::downgrade(self), p.name.clone());
            del.connect_clicked(move |_| {
                let Some(g) = w.upgrade() else { return };
                let Some(ui) = g.ui.upgrade() else { return };
                let name = name.clone();
                Ui::spawn(async move {
                    if vault::edit(&ui, move |st, clk| st.remove_preset(clk, &name)).await.is_some() {
                        g.fill_presets();
                    }
                });
            });
            row.add_suffix(&del);
            self.presets.add(&row);
            rows.push(row);
        }
        self.preset_rows.replace(rows);
    }

    fn load_spec(&self, spec: &GenSpec) {
        self.loading.set(true);
        match spec {
            GenSpec::Password(o) => {
                self.kind.set_selected(0);
                self.pw_len.set_value(o.length as f64);
                for r in &self.pw_sets {
                    r.show(o.rule(r.set));
                }
                self.pw_ambig.set_active(o.avoid_ambiguous);
            }
            GenSpec::Passphrase(o) => {
                self.kind.set_selected(1);
                self.pp_words.set_value(o.words as f64);
                self.pp_sep.set_text(&o.separator);
                self.pp_cap.set_active(o.capitalize);
                self.pp_num.set_active(o.number);
                self.pp_short.set_active(o.short_words);
            }
        }
        self.loading.set(false);
        self.changed();
    }

    fn save_preset(self: &Rc<Self>) {
        let Some(ui) = self.ui.upgrade() else { return };
        let name = self.preset_name.text().to_string();
        let spec = match self.kind() {
            Kind::Password => GenSpec::Password(self.password_options()),
            Kind::Passphrase => GenSpec::Passphrase(self.passphrase_options()),
            _ => return,
        };
        let g = self.clone();
        Ui::spawn(async move {
            if vault::edit(&ui, move |st, clk| st.save_preset(clk, &name, spec)).await.is_some() {
                g.preset_name.set_text("");
                g.fill_presets();
            }
        });
    }
}

/// The values generated lately on any device of the vault.
pub fn show_history(ui: &Rc<Ui>) {
    let Some(view) = ui.view() else { return };
    let page = adw::PreferencesPage::new();
    let group = adw::PreferencesGroup::builder()
        .description("Values you copied or used from the generator, newest first. They are kept so a password that was generated but not saved is not lost.")
        .build();
    if view.gen_history.is_empty() {
        group.add(&widgets::row("Nothing generated yet", ""));
    }
    for e in &view.gen_history {
        let secret = matches!(e.kind.as_str(), "password" | "passphrase");
        let note = format!("{} · {}", e.kind, widgets::fmt_time(e.hlc.millis()));
        let row = widgets::row(if secret { "••••••••••" } else { e.value.as_str() }, &note);
        row.set_title_lines(1);
        if secret {
            let reveal = gtk::ToggleButton::builder().icon_name("view-reveal-symbolic").tooltip_text("Show").valign(gtk::Align::Center).build();
            reveal.add_css_class("flat");
            let (r, v) = (row.downgrade(), Zeroizing::new(e.value.clone()));
            reveal.connect_toggled(move |b| {
                if let Some(r) = r.upgrade() {
                    r.set_title(if b.is_active() { v.as_str() } else { "••••••••••" });
                }
            });
            row.add_suffix(&reveal);
        }
        let copy = widgets::icon_button("edit-copy-symbolic", "Copy");
        let (w, v) = (Rc::downgrade(ui), Zeroizing::new(e.value.clone()));
        copy.connect_clicked(move |_| {
            if let Some(ui) = w.upgrade() {
                ui.copy(&v, secret, "Value");
            }
        });
        row.add_suffix(&copy);
        group.add(&row);
    }
    page.add(&group);
    let (dialog, header) = widgets::dialog("Generated values", 520, 600, &page);
    if !view.gen_history.is_empty() && !view.read_only {
        let clear = gtk::Button::builder().label("Clear").build();
        clear.add_css_class("destructive-action");
        let (w, d) = (Rc::downgrade(ui), dialog.downgrade());
        clear.connect_clicked(move |_| {
            let (Some(ui), Some(d)) = (w.upgrade(), d.upgrade()) else { return };
            Ui::spawn(async move {
                if !widgets::confirm(&ui, "Clear the generator history?", "The list is cleared on every device of this vault.", "Clear", true).await {
                    return;
                }
                match vault::session_call(&ui, |s| s.clear_generator_history()).await {
                    Some(Ok(())) => {
                        d.close();
                        ui.toast("Generator history cleared.");
                    }
                    Some(Err(e)) => ui.toast(&e),
                    None => {}
                }
            });
        });
        header.pack_start(&clear);
    }
    ui.present(&dialog);
}
