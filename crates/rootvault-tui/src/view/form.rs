//! Item form (new / edit): title, template fields, custom fields with a kind, tags.

use rootvault_core::flows::{DraftValue, ItemDraft};
use rootvault_core::model::eq_fold;
use rootvault_core::ops::title_from_url;
use std::cell::Cell;
use std::collections::BTreeSet;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    style::{Color, Style, Stylize},
    text::{Line, Span},
};
use rootvault_core::model::FieldKind;
use rootvault_core::{ssh, strength};
use zeroize::Zeroizing;

use super::generate::{GenMode, GenResult, GenView};
use super::tags::{self, PickerResult, TagPicker};
use super::{Mode, Tui};
use crate::edit::{self, Cursor, Edit};
use crate::ui::{Dialog, DialogEvent, Row};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    Title,
    Field,
    Tags,
    AddField,
}

pub(super) struct FormRow {
    pub role: Role,
    /// Field key; `None` for the title and for custom fields added in this form.
    pub key: Option<String>,
    pub label: String,
    pub kind: FieldKind,
    pub value: Zeroizing<String>,
    initial: Zeroizing<String>,
    initial_kind: FieldKind,
    /// Not a field of the item type: its kind can change and it can be removed.
    pub custom: bool,
    /// The generator's output this value came from and its entropy, for the strength
    /// line. Kept while the value is edited, so one changed character moves the rating
    /// by about one character's worth instead of switching to a different estimate.
    pub generated: Option<(Zeroizing<String>, f64)>,
}

impl FormRow {
    fn new(role: Role, key: Option<String>, label: String, kind: FieldKind, value: String, custom: bool) -> Self {
        FormRow { role, key, label, kind, initial: Zeroizing::new(value.clone()), initial_kind: kind, value: Zeroizing::new(value), custom, generated: None }
    }

    fn is_key(&self, key: &str) -> bool {
        self.key.as_deref() == Some(key)
    }
}

pub(super) enum Sub {
    AddField(Box<Dialog>),
    Tags(TagPicker),
    /// The generator, inserting into the selected row.
    Gen(Box<GenView>),
}

pub(super) struct Form {
    pub item: Option<String>,
    pub template: String,
    pub type_name: String,
    pub rows: Vec<FormRow>,
    /// Keys of custom fields removed with Ctrl+D.
    pub removed: Vec<String>,
    /// Tag names of the item.
    pub tags: Vec<String>,
    initial_tags: Vec<(String, String)>,
    /// Tags created in the picker (name, color); they are added to the vault on save.
    pub new_tags: Vec<(String, String)>,
    pub sel: usize,
    /// Cursor in the selected row's value; it goes to the end when the selection moves.
    pub cur: Cursor,
    /// Text columns of the notes editor and its first shown row, from the last draw.
    pub wrap: Cell<usize>,
    pub top: Cell<usize>,
    /// The title as last filled in from the URL; while the title is unchanged since,
    /// it follows the URL.
    pub auto_title: Option<String>,
    pub show: bool,
    pub error: Option<String>,
    /// Ctrl+G on an SSH key item that has a key: the next Ctrl+G replaces it.
    pub confirm_replace: bool,
    /// Saving found a private key and a passphrase that do not fit together: saving again
    /// keeps them.
    pub confirm_save: bool,
    pub sub: Option<Sub>,
}

impl Form {
    fn row(&mut self, key: &str) -> Option<&mut FormRow> {
        self.rows.iter_mut().find(|r| r.is_key(key))
    }

    pub fn value(&self, key: &str) -> &str {
        self.rows.iter().find(|r| r.is_key(key)).map(|r| r.value.as_str()).unwrap_or("")
    }

    fn title(&self) -> &str {
        self.rows[0].value.trim()
    }

    /// The row holding the item's web address: the `url` field, else the first URL field.
    fn url_row(&self) -> Option<usize> {
        let fields = || self.rows.iter().enumerate().filter(|(_, r)| r.role == Role::Field);
        fields().find(|(_, r)| r.is_key("url")).or_else(|| fields().find(|(_, r)| r.kind == FieldKind::Url)).map(|(i, _)| i)
    }

    /// After the URL changed: an empty title, or one filled from the URL before and not
    /// changed since, becomes the URL's host.
    fn follow_url(&mut self) {
        let title = self.rows[0].value.trim().to_string();
        if !(title.is_empty() || self.auto_title.as_deref() == Some(title.as_str())) {
            return;
        }
        let new = self.url_row().and_then(|i| title_from_url(&self.rows[i].value)).unwrap_or_default();
        self.rows[0].value = Zeroizing::new(new.clone());
        self.auto_title = (!new.is_empty()).then_some(new);
    }

    /// Whether the selected row is edited as a multi-line text.
    fn multiline(&self) -> bool {
        let r = &self.rows[self.sel];
        r.role == Role::Field && r.kind == FieldKind::Multiline
    }
}

/// Kinds a custom field cycles through with Ctrl+T, with their names.
pub(super) const KINDS: &[(FieldKind, &str)] = &[
    (FieldKind::Text, "text"),
    (FieldKind::Secret, "hidden"),
    (FieldKind::Multiline, "multiline"),
    (FieldKind::Url, "URL"),
    (FieldKind::Email, "email"),
    (FieldKind::Date, "date"),
    (FieldKind::Bool, "yes/no"),
    (FieldKind::Totp, "one-time code"),
];

pub(super) fn kind_name(k: FieldKind) -> &'static str {
    KINDS.iter().find(|(x, _)| *x == k).map_or("text", |(_, n)| n)
}

fn add_field_dialog() -> Dialog {
    let names: Vec<&str> = KINDS.iter().map(|(_, n)| *n).collect();
    let mut d = Dialog::new("Add field", vec![Row::text("label", "Label", ""), Row::choice("kind", "Kind", &names, 0)])
        .intro(vec![Line::from("Hidden fields are masked like passwords and never shown in lists.")])
        .width(WIDTH);
    d.footer = "Tab/↑↓ move · ←→ change kind · Enter add · Esc cancel".into();
    d
}

impl Tui {
    pub(super) fn new_form(&self, item: Option<String>, template: &str) -> Form {
        let st = self.st();
        let info = st.and_then(|s| s.template(template));
        let existing = item.as_ref().and_then(|id| st.and_then(|s| s.items.get(id)));
        let title = existing.map(|i| i.title.val.clone()).unwrap_or_default();
        let mut rows = vec![FormRow::new(Role::Title, None, "Title".into(), FieldKind::Text, title, false)];
        let mut seen = BTreeSet::new();
        for tf in info.as_ref().map(|t| t.fields.as_slice()).unwrap_or_default() {
            seen.insert(tf.key.clone());
            let cur = existing.and_then(|i| i.field(&tf.key));
            let label = cur.map_or_else(|| tf.label.clone(), |f| f.label.clone());
            let value = cur.map(|f| f.value.clone()).unwrap_or_default();
            rows.push(FormRow::new(Role::Field, Some(tf.key.clone()), label, cur.map_or(tf.kind, |f| f.kind), value, false));
        }
        if let Some(i) = existing {
            for (k, f) in i.live_fields() {
                if !seen.contains(k) {
                    rows.push(FormRow::new(Role::Field, Some(k.into()), f.label.clone(), f.kind, f.value.clone(), true));
                }
            }
        }
        let initial_tags: Vec<_> = existing.into_iter().flat_map(|i| &i.tags.val)
            .filter_map(|id| st.and_then(|s| s.tag_name(id)).map(|name| (name.to_string(), id.clone())))
            .collect();
        let tags = initial_tags.iter().map(|(name, _)| name.clone()).collect();
        rows.push(FormRow::new(Role::Tags, None, "Tags".into(), FieldKind::Text, String::new(), false));
        rows.push(FormRow::new(Role::AddField, None, "+ Add field".into(), FieldKind::Text, String::new(), false));
        Form {
            item,
            template: template.into(),
            type_name: st.map(|s| s.template_name(template)).unwrap_or_default(),
            rows,
            removed: Vec::new(),
            tags,
            initial_tags,
            new_tags: Vec::new(),
            sel: 0,
            cur: Cursor::default(),
            wrap: Cell::new(40),
            top: Cell::new(0),
            auto_title: None,
            show: false,
            error: None,
            confirm_replace: false,
            confirm_save: false,
            sub: None,
        }
    }

    pub(super) fn key_form(&mut self, k: KeyEvent, mut f: Box<Form>) -> Mode {
        if let Some(sub) = f.sub.take() {
            return self.key_form_sub(k, f, sub);
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let replace = std::mem::take(&mut f.confirm_replace);
        let anyway = std::mem::take(&mut f.confirm_save);
        f.error = None;
        let n = f.rows.len();
        let sel = f.sel;
        let (role, kind) = (f.rows[sel].role, f.rows[sel].kind);
        let typing = matches!(role, Role::Title | Role::Field);
        let multi = f.multiline();
        match k.code {
            KeyCode::Esc => return Mode::Normal,
            // In a note ↑↓ move between its lines and leave it at the first/last one.
            KeyCode::Up | KeyCode::Down if multi && !ctrl && edit::vertical(&f.rows[sel].value, &mut f.cur, f.wrap.get(), k.code == KeyCode::Up) => {}
            KeyCode::Down | KeyCode::Tab => f.sel = (sel + 1) % n,
            KeyCode::Up | KeyCode::BackTab => f.sel = (sel + n - 1) % n,
            KeyCode::Char('r') if ctrl => f.show = !f.show,
            KeyCode::Char('s') if ctrl => return self.save_form(f, anyway),
            KeyCode::Char('g') if ctrl => self.form_generate(&mut f, replace),
            KeyCode::Char('t') if ctrl => cycle_kind(&mut f),
            KeyCode::Char('d') if ctrl => remove_field(&mut f),
            KeyCode::Enter if role == Role::AddField => f.sub = Some(Sub::AddField(Box::new(add_field_dialog()))),
            KeyCode::Enter | KeyCode::Char(' ') if role == Role::Tags => f.sub = Some(Sub::Tags(TagPicker::new(String::new()))),
            KeyCode::Char(c) if role == Role::Tags && !ctrl => f.sub = Some(Sub::Tags(TagPicker::new(c.to_string()))),
            KeyCode::Backspace if role == Role::Tags => {
                f.tags.pop();
            }
            KeyCode::Enter if multi => edit::newline(&mut f.rows[sel].value, &f.cur),
            KeyCode::Enter => return self.save_form(f, anyway),
            KeyCode::Char(c) if role == Role::Field && kind == FieldKind::Bool && !ctrl => {
                let v = &mut f.rows[sel].value;
                let on = match c {
                    ' ' => v.as_str() != "yes",
                    'y' | 'Y' => true,
                    'n' | 'N' => false,
                    _ => return Mode::Form(f),
                };
                *v = Zeroizing::new(if on { "yes" } else { "no" }.into());
            }
            _ if typing && kind != FieldKind::Bool => {
                let mut cur = f.cur;
                if edit::edit(&mut f.rows[sel].value, &mut cur, &k) == Edit::Changed {
                    if role == Role::Title {
                        f.auto_title = None;
                    } else if f.url_row() == Some(sel) {
                        f.follow_url();
                    }
                }
                f.cur = cur;
            }
            _ => {}
        }
        if f.sel != sel {
            f.cur = Cursor::default();
            f.top.set(0);
        }
        Mode::Form(f)
    }

    fn key_form_sub(&mut self, k: KeyEvent, mut f: Box<Form>, sub: Sub) -> Mode {
        match sub {
            Sub::AddField(mut d) => match d.handle(k) {
                DialogEvent::Cancel => {}
                DialogEvent::Submit => {
                    let label = d.text("label");
                    let taken = f.rows.iter().any(|r| r.role == Role::Field && eq_fold(&r.label, &label));
                    if label.is_empty() || taken {
                        d.error = Some(if taken { "a field with this label exists".into() } else { "enter a label".into() });
                        f.sub = Some(Sub::AddField(d));
                    } else {
                        let kind = KINDS[d.choice("kind")].0;
                        let at = f.rows.iter().position(|r| r.role == Role::Tags).unwrap_or(f.rows.len());
                        f.rows.insert(at, FormRow::new(Role::Field, None, label, kind, String::new(), true));
                        f.sel = at;
                        f.cur = Cursor::default();
                    }
                }
                _ => f.sub = Some(Sub::AddField(d)),
            },
            Sub::Gen(mut g) => match self.key_gen(k, &mut g) {
                GenResult::Open => f.sub = Some(Sub::Gen(g)),
                GenResult::Close => {}
                GenResult::Use { value, origin, kind } => {
                    if let Some(kind) = kind {
                        self.remember(kind, &value);
                    }
                    let row = &mut f.rows[f.sel];
                    row.generated = origin;
                    row.value = value;
                    f.cur = Cursor::default();
                }
            },
            Sub::Tags(mut p) => {
                let (mut chosen, mut created) = (std::mem::take(&mut f.tags), std::mem::take(&mut f.new_tags));
                let res = self.key_tag_picker(k, &mut p, &mut chosen, &mut created);
                (f.tags, f.new_tags) = (chosen, created);
                if let PickerResult::Open = res {
                    f.sub = Some(Sub::Tags(p));
                }
            }
        }
        Mode::Form(f)
    }

    /// Ctrl+G: a value that fits the selected field.
    fn form_generate(&mut self, f: &mut Form, replace: bool) {
        let r = &f.rows[f.sel];
        if r.role != Role::Field {
            f.error = Some("select a field to generate a value for it".into());
            return;
        }
        if f.template == "ssh_key" && (r.is_key("private_key") || r.is_key("public_key") || r.is_key("fingerprint")) {
            return self.form_ssh_key(f, replace);
        }
        let mode = if r.is_key("username") {
            GenMode::Username
        } else if r.kind == FieldKind::Email || r.is_key("email") {
            GenMode::Email
        } else if r.kind == FieldKind::Secret {
            GenMode::Password
        } else {
            f.error = Some("Ctrl+G fills hidden fields, usernames, emails and SSH keys".into());
            return;
        };
        f.sub = Some(Sub::Gen(self.open_generator(mode, true, f.value("url"))));
    }

    fn form_ssh_key(&mut self, f: &mut Form, replace: bool) {
        if !f.value("private_key").trim().is_empty() && !replace {
            f.confirm_replace = true;
            f.error = Some("this item already holds a key: press Ctrl+G again to replace it".into());
            return;
        }
        match ssh::generate_ed25519(f.title(), f.value("passphrase")) {
            Ok(k) => {
                for (key, v) in [("private_key", k.private_key.as_str()), ("public_key", k.public_key.as_str()), ("fingerprint", k.fingerprint.as_str())] {
                    if let Some(r) = f.row(key) {
                        r.value = Zeroizing::new(v.to_string());
                    }
                }
                self.remember("ssh", &k.public_key);
                let locked = if f.value("passphrase").is_empty() { "" } else { ", encrypted with the passphrase" };
                self.status = format!("new Ed25519 key {}{locked}", k.fingerprint);
            }
            Err(e) => f.error = Some(e.to_string()),
        }
    }

    /// Add a generated value to the synced generator history.
    pub(super) fn remember(&mut self, kind: &str, value: &str) {
        if let Err(e) = self.s.record_generated(kind, value) {
            self.status = format!("generator history not updated: {e}");
        }
    }

    /// `anyway`: a second save after the question about an SSH key and its passphrase.
    fn save_form(&mut self, mut f: Box<Form>, anyway: bool) -> Mode {
        let url_row = f.url_row();
        let kind_changes: Vec<_> = f.rows.iter()
            .filter(|row| row.role == Role::Field && row.value == row.initial && row.kind != row.initial_kind)
            .filter_map(|row| row.key.clone().map(|key| (key, row.kind)))
            .collect();
        let draft = ItemDraft {
            item: f.item.clone(),
            template: f.template.clone(),
            title: f.rows[0].value.to_string(),
            values: f.rows.iter().enumerate()
                .filter(|(_, row)| row.role == Role::Field && row.value != row.initial)
                .map(|(i, row)| DraftValue {
                    name: row.key.clone().unwrap_or_else(|| row.label.clone()),
                    value: row.value.clone(),
                    kind: (row.custom && (row.key.is_none() || row.kind != row.initial_kind)).then_some(row.kind),
                    url: url_row == Some(i),
                })
                .collect(),
            removed: f.removed.clone(),
            tags: f.tags.clone(),
            new_tags: f.new_tags.clone(),
        };
        if !anyway
            && let Some(p) = self.s.state().and_then(|st| draft.changed_ssh_secrets(st)).and_then(|k| k.problem())
        {
            f.confirm_save = true;
            f.error = Some(format!("{} Save again to keep it like this.", p.message()));
            return Mode::Form(f);
        }
        let res = self.s.edit(|st, c| st.save_draft_changes(c, &draft, &f.rows[0].initial, &f.initial_tags, &kind_changes));
        match res {
            Ok(id) => {
                self.status = "saved".into();
                self.mark_local();
                self.refresh();
                if let Some(i) = self.ids.iter().position(|x| *x == id) {
                    self.list.select(Some(i));
                }
                Mode::Normal
            }
            Err(e) => {
                f.error = Some(e.to_string());
                Mode::Form(f)
            }
        }
    }
}

fn cycle_kind(f: &mut Form) {
    let r = &mut f.rows[f.sel];
    if r.role != Role::Field || !r.custom {
        f.error = Some("fields of the item type keep their kind; add a field (last row) for another kind".into());
        return;
    }
    let i = KINDS.iter().position(|(k, _)| *k == r.kind).unwrap_or(0);
    r.kind = KINDS[(i + 1) % KINDS.len()].0;
    if r.kind == FieldKind::Bool && !matches!(r.value.as_str(), "yes" | "no") {
        r.value = Zeroizing::new(if r.value.trim().is_empty() { "no" } else { "yes" }.into());
    }
}

fn remove_field(f: &mut Form) {
    let r = &f.rows[f.sel];
    if r.role != Role::Field || !r.custom {
        f.error = Some("only custom fields can be removed; empty a field of the item type instead".into());
        return;
    }
    if let Some(k) = r.key.clone() {
        f.removed.push(k);
    }
    f.rows.remove(f.sel);
    f.sel = f.sel.min(f.rows.len() - 1);
}

fn strength_lines(f: &Form) -> Vec<Line<'static>> {
    let r = &f.rows[f.sel];
    if r.role != Role::Field || r.kind != FieldKind::Secret || r.value.is_empty() || f.template == "ssh_key" && r.is_key("private_key") {
        return Vec::new();
    }
    let inputs = [f.title(), f.value("username"), f.value("email")];
    let e = strength::estimate(&r.value, r.generated.as_ref().map(|(v, b)| (v.as_str(), *b)), &inputs);
    let secs = strength::crack_seconds(e.bits, strength::CONSUMER.sha256_per_s);
    let color = match e.score {
        0 | 1 => Color::Red,
        2 => Color::Yellow,
        _ => Color::Green,
    };
    let mut lines = vec![Line::from(vec![
        Span::raw("Strength: "),
        Span::styled(strength::score_label(e.score), Style::default().fg(color).bold()),
        Span::raw(format!(" · {:.0} bits · one GPU cracks it as a fast hash (SHA-256) in: {}", e.bits, strength::human_duration(secs))),
    ])];
    if let Some(w) = e.warning {
        lines.push(Line::from(w.yellow()));
    }
    lines
}

/// Width of the form popup in percent of the screen.
pub(super) const WIDTH: u16 = 85;

pub(super) fn draw(t: &Tui, frame: &mut Frame, f: &Form) {
    let all_tags = tags::all_tags(t.st(), &f.new_tags);
    let inner = usize::from(frame.area().width) * usize::from(WIDTH) / 100;
    let avail = inner.saturating_sub(2 + 29 + 1).max(8);
    // The notes editor: up to 15 rows, as the screen allows, at least 3.
    let editor_rows = usize::from(frame.area().height).saturating_sub(18).clamp(3, 15);
    let wrap = avail.saturating_sub(1).max(4);
    f.wrap.set(wrap);
    let indent = " ".repeat(28);
    let mut rows: Vec<Line<'static>> = Vec::new();
    let mut sel_line = 0;
    for (i, r) in f.rows.iter().enumerate() {
        let selected = i == f.sel;
        let style = if selected { Style::default().fg(Color::Cyan).bold() } else { Style::default().fg(Color::Cyan) };
        let mark = if selected { ">" } else { " " };
        if r.role == Role::AddField {
            rows.push(Line::from(Span::styled(format!("{mark} + Add field"), if selected { Style::default().fg(Color::Green).bold() } else { Style::default().fg(Color::Green) })));
            if selected {
                sel_line = rows.len() - 1;
            }
            continue;
        }
        let label = if r.custom { format!("{} · {}", r.label, kind_name(r.kind)) } else { r.label.clone() };
        let head = Span::styled(format!("{mark} {label:<26}"), style);
        if r.role == Role::Tags {
            let mut spans = vec![head];
            if f.tags.is_empty() {
                spans.push(Span::raw(if selected { "Enter: choose tags" } else { "" }).dim());
            }
            spans.extend(tags::chips(&f.tags, &all_tags));
            rows.push(Line::from(spans));
        } else if r.role == Role::Field && r.kind == FieldKind::Multiline {
            // A note: wrapped lines under each other; the selected one is an editor.
            let mut top = f.top.get();
            let mut body = if selected {
                edit::area(&r.value, f.cur, true, wrap, Some(editor_rows), &mut top)
            } else {
                let mut t = 0;
                edit::area(&r.value, f.cur, false, wrap, None, &mut t)
            };
            f.top.set(if selected { top } else { f.top.get() });
            let total = edit::wrap(&r.value, wrap).len();
            if selected {
                // At least 5 rows (or all the screen allows), so it reads as an editor.
                while body.len() < editor_rows.min(total.max(5)) {
                    body.push(Line::from(""));
                }
                if total > editor_rows {
                    let below = total.saturating_sub(top + editor_rows);
                    body.push(Line::from(format!("({}/{} lines{})", top + 1, total, if below > 0 { format!(", {below} more below") } else { String::new() })).dim());
                }
            } else if body.len() > 3 {
                body.truncate(3);
                body.push(Line::from(format!("… {} more lines", total - 3)).dim());
            }
            for (j, mut l) in body.into_iter().enumerate() {
                l.spans.insert(0, if j == 0 { head.clone() } else { Span::raw(indent.clone()) });
                rows.push(l);
            }
        } else {
            let mut spans = vec![head];
            match r.kind {
                FieldKind::Bool if r.role == Role::Field => spans.push(Span::raw(if r.value.as_str() == "yes" { "[x] yes" } else { "[ ] no" })),
                k => spans.extend(edit::line(&r.value, f.cur, r.role == Role::Field && k.is_sensitive() && !f.show, selected, avail)),
            }
            rows.push(Line::from(spans));
        }
        if selected {
            sel_line = rows.len() - 1;
        }
    }
    let mut lines = vec![Line::from("")];
    lines.extend(strength_lines(f));
    if let Some(e) = &f.error {
        lines.push(Line::from(e.clone().red()));
    }
    lines.push(Line::from("Tab/↑↓ move · ←→ Home End cursor · Enter save (new line in notes) · Ctrl+S save · Esc cancel".dim()));
    lines.push(Line::from("Ctrl+G generate · Ctrl+R show secrets · Ctrl+T change kind · Ctrl+D remove field · Space yes/no".dim()));
    if frame.area().height >= 30 {
        // The least needed hint goes first on short terminals, so more rows fit.
        lines.push(Line::from("Empty a field to remove it. On the Tags row: Enter or typing opens the tag list, Backspace removes the last tag.".dim()));
    }
    let title = format!("{} {}", if f.item.is_some() { "Edit" } else { "New" }, f.type_name);
    // On short terminals only the rows around the selection show; the key help stays.
    crate::ui::popup_window(frame, &title, Vec::new(), rows, sel_line, lines, WIDTH);
    match &f.sub {
        Some(Sub::AddField(d)) => d.draw(frame),
        Some(Sub::Tags(p)) => tags::draw_picker(frame, p, &f.tags, &all_tags),
        Some(Sub::Gen(g)) => t.draw_gen(frame, g),
        None => {}
    }
}
