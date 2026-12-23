//! Generator popup (README "Password & Username Generator"): passwords, passphrases,
//! usernames and email aliases, presets, the cracking-time meter and the synced history.

use rootvault_core::model::eq_fold;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    style::{Color, Style, Stylize},
    text::{Line, Span, Text},
};
use rootvault_core::crypto::KdfProfile;
use rootvault_core::generator::{self, CharSet, GenSpec, PassphraseOptions, PasswordOptions, SetRule, UsernameOptions, UsernameStyle};
use rootvault_core::model::Prefs;
use rootvault_core::strength;
use zeroize::Zeroizing;

use super::Tui;
use crate::ui::{Dialog, DialogEvent, Input, Row, fmt_time, popup_fit};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GenMode {
    Password,
    Passphrase,
    Username,
    Email,
}

const MODES: [(GenMode, &str); 4] = [(GenMode::Password, "password"), (GenMode::Passphrase, "passphrase"), (GenMode::Username, "username"), (GenMode::Email, "email")];
const SEPARATORS: [(&str, &str); 6] = [("-", "-"), (" ", "space"), (".", "."), ("_", "_"), ("/", "/"), ("", "none")];
/// Password character sets: the rule row, the row with the exact count, the label.
const SETS: [(CharSet, &str, &str, &str); 4] = [
    (CharSet::Lower, "lower", "lower_n", "Lowercase a–z"),
    (CharSet::Upper, "upper", "upper_n", "Uppercase A–Z"),
    (CharSet::Digits, "digits", "digits_n", "Digits 0–9"),
    (CharSet::Symbols, "symbols", "symbols_n", "Symbols !#$%…"),
];

impl GenMode {
    fn name(self) -> &'static str {
        MODES.iter().find(|(m, _)| *m == self).map_or("password", |(_, n)| n)
    }
}

pub(super) enum GenSub {
    SavePreset(Box<Dialog>),
    Prefs(Box<Dialog>),
    History { sel: usize, reveal: bool, confirm_clear: bool },
    DeletePreset(String),
}

pub(super) struct GenView {
    pub mode: GenMode,
    pw: PasswordOptions,
    pp: PassphraseOptions,
    un: UsernameOptions,
    /// Email mode: plus address (true) or catch-all address.
    plus: bool,
    email: String,
    site: String,
    domain: String,
    pub d: Box<Dialog>,
    /// The value shown; the user may have edited it in the Value row.
    pub value: Zeroizing<String>,
    /// What the generator made and its entropy, for the strength of an edited value.
    origin: Zeroizing<String>,
    pub bits: f64,
    pub error: Option<String>,
    /// Opened from a form field: Enter inserts the value there.
    pub insert: bool,
    pub sub: Option<GenSub>,
}

pub(super) enum GenResult {
    Open,
    Close,
    /// Use the value: insert it into the form or copy it. `origin` is the generator's
    /// output it came from and its entropy, for the strength note. `kind` names it for
    /// the history; `None` means it came from the history and is not recorded again.
    Use { value: Zeroizing<String>, origin: Option<(Zeroizing<String>, f64)>, kind: Option<&'static str> },
}

impl GenView {
    fn spec(&self) -> Option<GenSpec> {
        match self.mode {
            GenMode::Password => Some(GenSpec::Password(self.pw.clone())),
            GenMode::Passphrase => Some(GenSpec::Passphrase(self.pp.clone())),
            _ => None,
        }
    }

    /// The editable value and the option rows for the current mode.
    fn rows(&self, presets: &[(String, GenSpec)]) -> Vec<Row> {
        let mode = MODES.iter().position(|(m, _)| *m == self.mode).unwrap_or(0);
        let names: Vec<&str> = MODES.iter().map(|(_, n)| *n).collect();
        let mut value = Row::secret("value", "Value");
        value.input = Input::Secret(self.value.clone());
        let mut rows = vec![value, Row::choice("mode", "Type", &names, mode)];
        let preset_row = |presets: &[(String, GenSpec)], current: Option<GenSpec>| {
            let mine: Vec<&(String, GenSpec)> = presets.iter().filter(|(_, s)| std::mem::discriminant(s) == std::mem::discriminant(current.as_ref().unwrap())).collect();
            let mut opts = vec!["(none)"];
            opts.extend(mine.iter().map(|(n, _)| n.as_str()));
            let sel = mine.iter().position(|(_, s)| Some(s) == current.as_ref()).map_or(0, |i| i + 1);
            Row::choice("preset", "Preset", &opts, sel)
        };
        match self.mode {
            GenMode::Password => {
                let o = &self.pw;
                rows.push(Row::number("length", "Length", o.length, 1, 128));
                for (set, id, n_id, label) in SETS {
                    let (sel, n) = match o.rule(set) {
                        SetRule::Off => (0, 1),
                        SetRule::On => (1, 1),
                        SetRule::Exactly(n) => (2, n),
                    };
                    rows.push(Row::choice(id, label, &["off", "on", "exactly"], sel));
                    let mut count = Row::number(n_id, "  how many", n, 0, generator::MAX_LENGTH);
                    count.hidden = sel != 2;
                    rows.push(count);
                }
                rows.extend([
                    Row::number("min", "At least of each", o.min_each, 0, 10),
                    Row::check("ambiguous", "Avoid look-alikes (Il1O0)", o.avoid_ambiguous),
                    preset_row(presets, self.spec()),
                ]);
            }
            GenMode::Passphrase => {
                let o = &self.pp;
                let seps: Vec<&str> = SEPARATORS.iter().map(|(_, n)| *n).collect();
                let sep = SEPARATORS.iter().position(|(s, _)| *s == o.separator).unwrap_or(0);
                rows.extend([
                    Row::number("words", "Words", o.words, 1, 20),
                    Row::choice("sep", "Separator", &seps, sep),
                    Row::check("cap", "Capitalize", o.capitalize),
                    Row::check("num", "Add a number", o.number),
                    Row::check("short", "Short words", o.short_words),
                    preset_row(presets, self.spec()),
                ]);
            }
            GenMode::Username => {
                let o = &self.un;
                let mut len = Row::number("ulen", "Length", o.length, 1, 32);
                len.hidden = o.style == UsernameStyle::Memorable;
                let mut digits = Row::number("udigits", "Digits at the end", o.digits, 0, generator::MAX_LENGTH);
                digits.hidden = o.style == UsernameStyle::Random;
                rows.extend([
                    Row::choice("style", "Style", &["memorable", "random"], usize::from(o.style == UsernameStyle::Random)),
                    len,
                    Row::check("ucap", "Capitalize", o.capitalize),
                    digits,
                ]);
            }
            GenMode::Email => {
                let mut domain = Row::text("domain", "Catch-all domain", &self.domain);
                domain.hidden = self.plus;
                let mut email = Row::text("email", "Your email", &self.email);
                email.hidden = !self.plus;
                let mut site = Row::text("site", "Site", &self.site);
                site.hidden = !self.plus;
                rows.extend([Row::choice("etype", "Kind", &["plus address", "catch-all"], usize::from(!self.plus)), email, site, domain]);
            }
        }
        rows
    }

    /// Read the option rows back into the option structs.
    fn read(&mut self) {
        let d = &self.d;
        match self.mode {
            GenMode::Password => {
                let mut o = PasswordOptions { length: d.number("length"), min_each: d.number("min"), avoid_ambiguous: d.check("ambiguous"), ..Default::default() };
                for (set, id, n_id, _) in SETS {
                    let rule = match d.choice(id) {
                        0 => SetRule::Off,
                        1 => SetRule::On,
                        _ => SetRule::Exactly(d.number(n_id)),
                    };
                    o.set_rule(set, rule);
                }
                self.pw = o;
            }
            GenMode::Passphrase => {
                self.pp = PassphraseOptions {
                    words: d.number("words"),
                    separator: SEPARATORS[d.choice("sep")].0.to_string(),
                    capitalize: d.check("cap"),
                    number: d.check("num"),
                    short_words: d.check("short"),
                }
            }
            GenMode::Username => {
                self.un = UsernameOptions {
                    capitalize: d.check("ucap"),
                    length: d.number("ulen"),
                    digits: d.number("udigits"),
                    style: if d.choice("style") == 1 { UsernameStyle::Random } else { UsernameStyle::Memorable },
                }
            }
            GenMode::Email => {
                self.plus = d.choice("etype") == 0;
                self.email = d.text("email");
                self.site = d.text("site");
                self.domain = d.text("domain");
            }
        }
    }

    fn rebuild(&mut self, presets: &[(String, GenSpec)]) {
        let sel = self.d.sel;
        self.d.rows = self.rows(presets);
        self.d.sel = sel.min(self.d.rows.len() - 1);
        if self.d.rows[self.d.sel].hidden {
            // The Type row: the Value row would take letters as typing.
            self.d.sel = 1;
        }
    }

    /// After an option change: update the Preset row and which rows are hidden,
    /// but keep what is being typed (a number below its minimum, say).
    fn refresh_rows(&mut self, presets: &[(String, GenSpec)]) {
        let fresh = self.rows(presets);
        for r in &mut self.d.rows {
            if let Some(n) = fresh.iter().find(|n| n.id == r.id) {
                r.hidden = n.hidden;
                if r.id == "preset" {
                    r.input = n.input.clone();
                }
            }
        }
    }

    fn regen(&mut self) {
        self.error = None;
        let res = match self.mode {
            GenMode::Password => generator::password(&self.pw),
            GenMode::Passphrase => generator::passphrase(&self.pp),
            GenMode::Username => generator::username(&self.un),
            GenMode::Email if self.plus => generator::plus_address(&self.email, &self.site).map(|v| generator::Generated { value: Zeroizing::new(v), entropy_bits: 0.0 }),
            GenMode::Email => generator::catch_all(&self.domain),
        };
        match res {
            Ok(g) => {
                self.value = g.value;
                self.bits = g.entropy_bits;
            }
            Err(e) => {
                self.value = Zeroizing::new(String::new());
                self.bits = 0.0;
                self.error = Some(e.to_string());
            }
        }
        self.origin = self.value.clone();
        self.set_value_row();
    }

    /// Show the current value in the Value row, cursor at the end.
    fn set_value_row(&mut self) {
        if let Some(r) = self.d.rows.iter_mut().find(|r| r.id == "value") {
            r.input = Input::Secret(self.value.clone());
            r.cur = Default::default();
        }
    }

    /// The generator's output and entropy, when the value came from it (not for email
    /// addresses, which have none).
    fn origin(&self) -> Option<(Zeroizing<String>, f64)> {
        (self.bits > 0.0 && !self.origin.is_empty()).then(|| (self.origin.clone(), self.bits))
    }

    fn selected_is_text(&self) -> bool {
        matches!(self.d.rows.get(self.d.sel).map(|r| &r.input), Some(Input::Text(_) | Input::Secret(_)))
    }

    fn preset_name(&self) -> Option<String> {
        let row = self.d.rows.iter().find(|r| r.id == "preset")?;
        match &row.input {
            Input::Choice { opts, sel } if *sel > 0 => Some(opts[*sel].clone()),
            _ => None,
        }
    }
}

impl Tui {
    fn presets(&self) -> Vec<(String, GenSpec)> {
        self.st().map(|st| st.live_presets().into_iter().map(|(_, p)| (p.name.clone(), p.spec.clone())).collect()).unwrap_or_default()
    }

    fn prefs(&self) -> Prefs {
        self.st().map(|st| st.prefs.val.clone()).unwrap_or_default()
    }

    /// Open the generator. `url` (the item's website) prefills the site of plus addresses.
    pub(super) fn open_generator(&self, mode: GenMode, insert: bool, url: &str) -> Box<GenView> {
        let prefs = self.prefs();
        let known = self.known_emails();
        let mut g = GenView {
            mode,
            pw: PasswordOptions::default(),
            pp: PassphraseOptions::default(),
            un: UsernameOptions::default(),
            plus: !known.is_empty() || prefs.catch_all.is_empty(),
            email: known.first().cloned().unwrap_or_default(),
            site: generator::site_label(url).unwrap_or_default(),
            domain: prefs.catch_all.clone(),
            d: Box::new(Dialog::new("Generator", Vec::new()).width(80)),
            value: Zeroizing::new(String::new()),
            origin: Zeroizing::new(String::new()),
            bits: 0.0,
            error: None,
            insert,
            sub: None,
        };
        // Passwords start with the default preset, if the vault has one.
        if mode == GenMode::Password {
            match self.st().and_then(|st| st.default_preset()).map(|p| p.spec.clone()) {
                Some(GenSpec::Password(o)) => g.pw = o,
                Some(GenSpec::Passphrase(o)) => {
                    g.mode = GenMode::Passphrase;
                    g.pp = o;
                }
                None => {}
            }
        }
        g.d.show = true;
        g.rebuild(&self.presets());
        // Start on the Type row, so letters are commands, not typing into the value.
        g.d.sel = 1;
        g.regen();
        Box::new(g)
    }

    fn default_preset_name(&self) -> Option<String> {
        self.st().and_then(|st| st.default_preset()).map(|p| p.name.clone())
    }

    /// The user's email addresses: preferences first, then those used in items.
    fn known_emails(&self) -> Vec<String> {
        let mut v = self.prefs().emails;
        for e in self.st().map(|st| st.frequent_values("email", 5)).unwrap_or_default() {
            if !v.iter().any(|x| eq_fold(x, &e)) && e.contains('@') && !e.contains('+') {
                v.push(e);
            }
        }
        v
    }

    pub(super) fn key_gen(&mut self, k: KeyEvent, g: &mut GenView) -> GenResult {
        if let Some(sub) = g.sub.take() {
            return self.key_gen_sub(k, g, sub);
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let cmd = match k.code {
            KeyCode::Char(c) if ctrl || !g.selected_is_text() => Some(c.to_ascii_lowercase()),
            _ => None,
        };
        match (k.code, cmd) {
            (KeyCode::Esc, _) => return GenResult::Close,
            (KeyCode::Enter, _) if !g.value.is_empty() => {
                return GenResult::Use { value: g.value.clone(), origin: g.origin(), kind: Some(g.mode.name()) };
            }
            (KeyCode::Enter, _) => {}
            (_, Some('r')) => g.regen(),
            (_, Some('c')) if !g.value.is_empty() => {
                let v = g.value.clone();
                self.copy(&v, "generated value");
                self.remember(g.mode.name(), &v);
            }
            (_, Some('s')) => match g.spec() {
                Some(_) => {
                    let name = g.preset_name().unwrap_or_default();
                    let mut d = Dialog::new("Save preset", vec![Row::text("name", "Name", &name)]).width(60);
                    d.intro = vec![Line::from("A preset stores the current options and syncs to all devices."), Line::from("Saving under an existing name replaces that preset.")];
                    d.footer = "Enter save · Esc cancel".into();
                    g.sub = Some(GenSub::SavePreset(Box::new(d)));
                }
                None => g.error = Some("presets store password and passphrase options".into()),
            },
            (_, Some('d')) => match g.preset_name() {
                Some(n) => g.sub = Some(GenSub::DeletePreset(n)),
                None => g.error = Some("choose a preset in the Preset row first".into()),
            },
            (_, Some('f')) => match g.preset_name() {
                Some(n) => {
                    // The default preset again: no default any more.
                    let unset = self.default_preset_name().is_some_and(|d| eq_fold(&d, &n));
                    match self.s.edit(|st, c| st.set_default_preset(c, (!unset).then_some(n.as_str()))) {
                        Ok(()) => {
                            self.status = if unset { "no default preset".into() } else { format!("the generator starts with the preset {n:?} now") };
                            self.mark_local();
                        }
                        Err(e) => g.error = Some(e.to_string()),
                    }
                }
                None => g.error = Some("choose a preset in the Preset row first".into()),
            },
            (_, Some('h')) => g.sub = Some(GenSub::History { sel: 0, reveal: false, confirm_clear: false }),
            (_, Some('o')) => {
                let p = self.prefs();
                let mut d = Dialog::new(
                    "Generator settings",
                    vec![Row::text("emails", "Your email addresses", &p.emails.join(", ")), Row::text("catch_all", "Catch-all domain", &p.catch_all)],
                )
                .width(80);
                d.intro = vec![
                    Line::from("Plus addresses add the site to your address: alice+github@example.com."),
                    Line::from("A catch-all domain accepts mail to any address, e.g. a domain you own."),
                    Line::from("These settings sync to all devices. Separate addresses with commas."),
                ];
                d.footer = "Tab/↑↓ move · Enter next/save · Esc cancel".into();
                g.sub = Some(GenSub::Prefs(Box::new(d)));
            }
            _ if g.d.rows.get(g.d.sel).is_some_and(|r| r.id == "value") => {
                // Typing into the value: rate what was typed, the options stay.
                if g.d.handle(k) == DialogEvent::Changed
                    && let Some(Input::Secret(v)) = g.d.rows.get(g.d.sel).map(|r| &r.input)
                {
                    g.value = v.clone();
                    g.error = None;
                }
            }
            _ => {
                let before = g.d.choice("mode");
                let before_preset = g.d.rows.iter().find(|r| r.id == "preset").map(|_| g.d.choice("preset"));
                if g.d.handle(k) == DialogEvent::Changed {
                    let presets = self.presets();
                    let mode = MODES[g.d.choice("mode")].0;
                    let preset = g.d.rows.iter().find(|r| r.id == "preset").map(|_| g.d.choice("preset"));
                    if g.d.choice("mode") != before {
                        g.mode = mode;
                    } else if preset != before_preset && preset.unwrap_or(0) > 0 {
                        let name = g.preset_name().unwrap_or_default();
                        match presets.iter().find(|(n, _)| *n == name).map(|(_, s)| s.clone()) {
                            Some(GenSpec::Password(o)) => g.pw = o,
                            Some(GenSpec::Passphrase(o)) => g.pp = o,
                            None => {}
                        }
                    } else {
                        g.read();
                        g.refresh_rows(&presets);
                        g.regen();
                        return GenResult::Open;
                    }
                    g.rebuild(&presets);
                    if preset == Some(0) && preset != before_preset
                        && let Some(Input::Choice { sel, .. }) = g.d.rows.iter_mut().find(|r| r.id == "preset").map(|r| &mut r.input)
                    {
                        // "(none)" stays chosen even when the options equal a preset.
                        *sel = 0;
                    }
                    g.regen();
                }
            }
        }
        GenResult::Open
    }

    fn key_gen_sub(&mut self, k: KeyEvent, g: &mut GenView, sub: GenSub) -> GenResult {
        match sub {
            GenSub::SavePreset(mut d) => match d.handle(k) {
                DialogEvent::Cancel => {}
                DialogEvent::Submit => {
                    let name = d.text("name");
                    let spec = g.spec().expect("presets exist for passwords and passphrases");
                    match self.s.edit(|st, c| st.save_preset(c, &name, spec)) {
                        Ok(_) => {
                            self.status = format!("preset {name:?} saved");
                            self.mark_local();
                            g.rebuild(&self.presets());
                        }
                        Err(e) => {
                            d.error = Some(e.to_string());
                            g.sub = Some(GenSub::SavePreset(d));
                        }
                    }
                }
                _ => g.sub = Some(GenSub::SavePreset(d)),
            },
            GenSub::Prefs(mut d) => match d.handle(k) {
                DialogEvent::Cancel => {}
                DialogEvent::Submit => {
                    let emails: Vec<String> = d.text("emails").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                    let prefs = Prefs { catch_all: d.text("catch_all").trim_start_matches('@').to_string(), emails };
                    match self.s.edit(|st, c| st.set_prefs(c, prefs.clone())) {
                        Ok(_) => {
                            self.status = "generator settings saved".into();
                            self.mark_local();
                            if g.email.is_empty() {
                                g.email = prefs.emails.first().cloned().unwrap_or_default();
                            }
                            if g.domain.is_empty() {
                                g.domain = prefs.catch_all.clone();
                            }
                            g.rebuild(&self.presets());
                            g.regen();
                        }
                        Err(e) => {
                            d.error = Some(e.to_string());
                            g.sub = Some(GenSub::Prefs(d));
                        }
                    }
                }
                _ => g.sub = Some(GenSub::Prefs(d)),
            },
            GenSub::DeletePreset(name) => {
                if matches!(k.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                    match self.s.edit(|st, c| st.remove_preset(c, &name)) {
                        Ok(()) => {
                            self.status = format!("preset {name:?} deleted");
                            self.mark_local();
                            g.rebuild(&self.presets());
                        }
                        Err(e) => g.error = Some(e.to_string()),
                    }
                }
            }
            GenSub::History { mut sel, mut reveal, confirm_clear } => {
                let n = self.s.generator_history().len();
                if confirm_clear {
                    if matches!(k.code, KeyCode::Char('y') | KeyCode::Char('Y')) {
                        match self.s.clear_generator_history() {
                            Ok(()) => self.status = "generator history cleared on all devices".into(),
                            Err(e) => self.status = format!("error: {e}"),
                        }
                    }
                    g.sub = Some(GenSub::History { sel: 0, reveal, confirm_clear: false });
                    return GenResult::Open;
                }
                match k.code {
                    KeyCode::Esc | KeyCode::Char('h') | KeyCode::Char('q') => return GenResult::Open,
                    KeyCode::Up | KeyCode::Char('k') => sel = sel.saturating_sub(1),
                    KeyCode::Down | KeyCode::Char('j') => sel = (sel + 1).min(n.saturating_sub(1)),
                    KeyCode::Char('v') => reveal = !reveal,
                    KeyCode::Char('x') if n > 0 => {
                        g.sub = Some(GenSub::History { sel, reveal, confirm_clear: true });
                        return GenResult::Open;
                    }
                    KeyCode::Char('c') => {
                        if let Some(e) = self.s.generator_history().get(sel) {
                            let v = Zeroizing::new(e.value.clone());
                            self.copy(&v, "value from the history");
                        }
                    }
                    KeyCode::Enter => {
                        if let Some(e) = self.s.generator_history().get(sel) {
                            return GenResult::Use { value: Zeroizing::new(e.value.clone()), origin: None, kind: None };
                        }
                    }
                    _ => {}
                }
                g.sub = Some(GenSub::History { sel, reveal, confirm_clear: false });
            }
        }
        GenResult::Open
    }

    pub(super) fn draw_gen(&self, frame: &mut Frame, g: &GenView) {
        // Opened from a form: as wide as the form, so no form edge shows beside it.
        let width = if g.insert { super::form::WIDTH } else { 80 };
        let mut body = g.d.lines(crate::ui::inner_width(frame, width));
        body.pop(); // the dialog footer; the generator has its own
        // The Value row first, then what tells about the value, then the options.
        let mut lines: Vec<Line<'static>> = Vec::new();
        if !body.is_empty() {
            lines.push(body.remove(0));
        }
        if let Some(e) = g.error.as_ref().filter(|_| g.value.is_empty()) {
            lines.push(Line::from(e.clone().red()));
        }
        lines.push(Line::from(""));
        match g.mode {
            GenMode::Password | GenMode::Passphrase if !g.value.is_empty() => {
                let origin = g.origin();
                lines.extend(meter(&g.value, origin.as_ref().map(|(o, b)| (o.as_str(), *b))));
            }
            GenMode::Username => {
                let used = self.st().map(|st| st.frequent_values("username", 5)).unwrap_or_default();
                if !used.is_empty() {
                    lines.push(Line::from(format!("Used before: {}", used.join(", ")).dim()));
                    lines.push(Line::from(""));
                }
            }
            GenMode::Email => {
                let known = self.known_emails();
                let text = if known.is_empty() { "No email addresses set: press o to add yours.".into() } else { format!("Your addresses: {} (o: settings)", known.join(", ")) };
                lines.push(Line::from(text.dim()));
                lines.push(Line::from(""));
            }
            _ => {}
        }
        lines.extend(body);
        if matches!(g.mode, GenMode::Password | GenMode::Passphrase) {
            let text = match self.default_preset_name() {
                Some(n) => format!("Default preset: {n} (the generator starts with it)"),
                None => "No default preset: choose one in the Preset row and press f.".into(),
            };
            lines.push(Line::from(text.dim()));
        }
        if let Some(e) = g.error.as_ref().filter(|_| !g.value.is_empty()) {
            lines.push(Line::from(e.clone().red()));
        }
        let use_key = if g.insert { "Enter insert" } else { "Enter copy & close" };
        lines.push(Line::from(format!("{use_key} · r new · c copy · s save preset · d delete preset · f default preset · h history · o settings · Esc close").dim()));
        lines.push(Line::from("Tab/↑↓ option · ←→/Space change · type in the Value row to rate your own · on text rows use Ctrl+letter".dim()));
        popup_fit(frame, "Generator", Text::from(lines), width);
        match &g.sub {
            Some(GenSub::SavePreset(d)) | Some(GenSub::Prefs(d)) => d.draw(frame),
            Some(GenSub::DeletePreset(n)) => {
                popup_fit(frame, "Delete preset", Text::from(vec![Line::from(format!("Delete the preset {n:?} on all devices?")), Line::from(""), Line::from("y = yes, any other key = no".dim())]), 50)
            }
            Some(GenSub::History { sel, reveal, confirm_clear }) => self.draw_gen_history(frame, *sel, *reveal, *confirm_clear),
            None => {}
        }
    }

    fn draw_gen_history(&self, frame: &mut Frame, sel: usize, reveal: bool, confirm_clear: bool) {
        let h = self.s.generator_history();
        let mut lines = Vec::new();
        if h.is_empty() {
            lines.push(Line::from("Nothing generated yet."));
        }
        // Only the entries that fit (borders, blank line and two footer lines aside), in a
        // window that keeps the selection visible.
        let fit = usize::from(frame.area().height.saturating_sub(5)).max(1);
        let first = sel.saturating_sub(fit - 1).min(h.len().saturating_sub(fit));
        for (i, e) in h.iter().enumerate().skip(first).take(fit) {
            let mark = if i == sel { "> " } else { "  " };
            let v = if reveal { e.value.clone() } else { "••••••••".into() };
            let style = if i == sel { Style::default().bold() } else { Style::default() };
            lines.push(Line::from(vec![Span::raw(mark), Span::raw(format!("{}  ", fmt_time(e.hlc.wall))).dim(), Span::styled(format!("{:<11}", e.kind), Style::default().fg(Color::Cyan)), Span::styled(v, style)]));
        }
        lines.push(Line::from(""));
        if confirm_clear {
            lines.push(Line::from("Clear the history on all devices? y = yes, any other key = no".yellow()));
        } else {
            lines.push(Line::from("Synced and encrypted in the vault · newest first · up to 50 values".dim()));
            lines.push(Line::from("Enter use · c copy · v reveal · x clear · Esc back".dim()));
        }
        popup_fit(frame, "Generator history", Text::from(lines), 80);
    }
}

/// Strength bar, bits and the cracking-time table (README "Realistic Cracking-Time Meter").
/// `origin`: the generator's output and entropy; an edited value is rated from it.
fn meter(value: &str, origin: Option<(&str, f64)>) -> Vec<Line<'static>> {
    let e = strength::estimate(value, origin, &[]);
    let color = match e.score {
        0 | 1 => Color::Red,
        2 => Color::Yellow,
        _ => Color::Green,
    };
    let filled = usize::from(e.score) * 5 + 5;
    let mut lines = vec![Line::from(vec![
        Span::styled("█".repeat(filled), Style::default().fg(color)),
        Span::raw("░".repeat(25 - filled)).dim(),
        Span::raw(format!("  {} · {:.0} bits", strength::score_label(e.score), e.bits)),
    ])];
    if let Some(w) = e.warning {
        lines.push(Line::from(w.yellow()));
    }
    lines.push(Line::from(""));
    let table = strength::crack_table(e.bits, KdfProfile::standard().unlock).lines();
    for (i, l) in table.into_iter().enumerate() {
        lines.push(if i == 0 { Line::from(l.dim()) } else { Line::from(l) });
    }
    lines.push(Line::from(""));
    lines
}
