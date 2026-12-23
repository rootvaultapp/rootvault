//! Tags: the picker in the item form (autocomplete + "new tag" dialog) and the tag
//! manager (`T`: create, rename, recolor, delete, filter the list by a tag).

use rootvault_core::model::eq_fold;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    style::{Color, Style, Stylize},
    text::{Line, Span, Text},
};
use rootvault_core::model::{TAG_COLORS, VaultState};

use super::{Mode, Tui};
use crate::edit::{self, Cursor, Edit};
use crate::ui::{Dialog, DialogEvent, Row, color, popup_fit, tag_span};

pub(super) struct TagInfo {
    pub id: Option<String>,
    pub name: String,
    pub color: String,
    pub count: usize,
}

/// All live tags with their item counts, plus tags created in the open form.
pub(super) fn all_tags(st: Option<&VaultState>, extra: &[(String, String)]) -> Vec<TagInfo> {
    let Some(st) = st else { return Vec::new() };
    let counts = st.tag_counts();
    let mut v: Vec<TagInfo> = st
        .live_tags()
        .into_iter()
        .map(|(id, t)| TagInfo { id: Some(id.to_string()), name: t.name.clone(), color: t.color.clone(), count: counts.get(id).copied().unwrap_or(0) })
        .collect();
    v.extend(extra.iter().map(|(n, c)| TagInfo { id: None, name: n.clone(), color: c.clone(), count: 0 }));
    v.sort_by_key(|t| t.name.to_lowercase());
    v
}

/// Color chips for tag names (unknown names in gray).
pub(super) fn chips(names: &[String], tags: &[TagInfo]) -> Vec<Span<'static>> {
    let mut out = Vec::new();
    for n in names {
        let c = tags.iter().find(|t| eq_fold(&t.name, n)).map_or("gray", |t| t.color.as_str());
        out.push(tag_span(n, c));
        out.push(Span::raw(" "));
    }
    out
}

fn check_name(name: &str, tags: &[TagInfo], except: Option<&str>) -> Result<(), String> {
    if name.is_empty() || name.contains(',') || name.chars().count() > 40 {
        return Err("tag names have 1 to 40 characters and no commas".into());
    }
    if tags.iter().any(|t| eq_fold(&t.name, name) && except.is_none_or(|e| !eq_fold(e, &t.name))) {
        return Err(format!("the tag {name:?} exists"));
    }
    Ok(())
}

pub(super) fn tag_dialog(title: &str, name: &str, color_name: &str) -> Box<Dialog> {
    let mut d = Dialog::new(title, vec![Row::text("name", "Name", name), Row::color("color", "Color", color_name)]).width(70);
    d.footer = "Tab/↑↓ move · ←→ color · Enter next/save · Esc cancel".into();
    Box::new(d)
}

/// The tag picker of the item form.
pub(super) struct TagPicker {
    pub filter: String,
    pub cur: Cursor,
    pub sel: usize,
    pub new_tag: Option<Box<Dialog>>,
    /// The dialog edits this tag (old name and color, and whether the vault has it
    /// already) instead of creating one.
    pub editing: Option<(String, String, bool)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Entry {
    Tag(usize),
    Create,
}

impl TagPicker {
    pub fn new(filter: String) -> Self {
        TagPicker { filter, cur: Cursor::default(), sel: 0, new_tag: None, editing: None }
    }

    fn entries(&self, tags: &[TagInfo]) -> Vec<Entry> {
        let q = self.filter.trim().to_lowercase();
        let mut v: Vec<Entry> = (0..tags.len()).filter(|i| tags[*i].name.to_lowercase().contains(&q)).map(Entry::Tag).collect();
        if !q.is_empty() && !tags.iter().any(|t| t.name.to_lowercase() == q) {
            v.push(Entry::Create);
        }
        v
    }
}

/// What a key did to the picker.
pub(super) enum PickerResult {
    Open,
    Close,
}

impl Tui {
    /// Keys for the tag picker; `chosen` and `created` belong to the form.
    pub(super) fn key_tag_picker(&mut self, k: KeyEvent, p: &mut TagPicker, chosen: &mut Vec<String>, created: &mut Vec<(String, String)>) -> PickerResult {
        let tags = all_tags(self.st(), created);
        if let Some(mut d) = p.new_tag.take() {
            match d.handle(k) {
                DialogEvent::Cancel => p.editing = None,
                DialogEvent::Submit if p.editing.is_some() => {
                    let (old, old_color, in_vault) = p.editing.clone().unwrap_or_default();
                    let (name, picked) = (d.text("name"), d.color("color"));
                    // A #rrggbb color outside the palette stays unless another one is picked.
                    let color = if picked == palette_pick(&old_color) { old_color.clone() } else { picked.to_string() };
                    let res = check_name(&name, &tags, Some(&old)).and_then(|()| {
                        if in_vault {
                            let new_name = (name != old).then_some(name.as_str());
                            let new_color = (color != old_color).then_some(color.as_str());
                            self.s.edit(|st, c| st.update_tag(c, &old, new_name, new_color)).map_err(|e| e.to_string())?;
                            self.mark_local();
                            self.refresh();
                        } else if let Some(t) = created.iter_mut().find(|t| t.0 == old) {
                            *t = (name.clone(), color.clone());
                        }
                        Ok(())
                    });
                    match res {
                        Ok(()) => {
                            for c in chosen.iter_mut().filter(|c| eq_fold(c, &old)) {
                                *c = name.clone();
                            }
                            p.editing = None;
                        }
                        Err(e) => {
                            d.error = Some(e);
                            p.new_tag = Some(d);
                        }
                    }
                }
                DialogEvent::Submit => {
                    let name = d.text("name");
                    match check_name(&name, &tags, None) {
                        Ok(()) => {
                            created.push((name.clone(), d.color("color").to_string()));
                            chosen.push(name);
                            p.filter.clear();
                            p.sel = 0;
                        }
                        Err(e) => {
                            d.error = Some(e);
                            p.new_tag = Some(d);
                        }
                    }
                }
                _ => p.new_tag = Some(d),
            }
            return PickerResult::Open;
        }
        let entries = p.entries(&tags);
        match k.code {
            KeyCode::Esc | KeyCode::Tab => return PickerResult::Close,
            KeyCode::Up => p.sel = p.sel.saturating_sub(1),
            KeyCode::Down => p.sel = (p.sel + 1).min(entries.len().saturating_sub(1)),
            KeyCode::Char('e') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                if let Some(Entry::Tag(i)) = entries.get(p.sel) {
                    let t = &tags[*i];
                    let mut d = tag_dialog("Edit tag", &t.name, palette_pick(&t.color));
                    d.width = super::form::WIDTH;
                    p.editing = Some((t.name.clone(), t.color.clone(), t.id.is_some()));
                    p.new_tag = Some(d);
                }
            }
            KeyCode::Enter => match entries.get(p.sel) {
                Some(Entry::Tag(i)) => {
                    let name = &tags[*i].name;
                    match chosen.iter().position(|c| eq_fold(c, name)) {
                        Some(at) => {
                            chosen.remove(at);
                        }
                        None => chosen.push(name.clone()),
                    }
                    if !p.filter.is_empty() {
                        p.filter.clear();
                        p.sel = *i;
                    }
                }
                Some(Entry::Create) => {
                    let next = self.st().map_or("gray", |s| s.next_tag_color());
                    let mut d = tag_dialog("New tag", p.filter.trim(), next);
                    d.width = super::form::WIDTH;
                    p.new_tag = Some(d);
                }
                None => {}
            },
            _ => {
                if edit::edit(&mut p.filter, &mut p.cur, &k) == Edit::Changed {
                    p.sel = 0;
                }
            }
        }
        PickerResult::Open
    }

    pub(super) fn key_tag_manager(&mut self, k: KeyEvent, mut m: TagManager) -> Mode {
        let tags = all_tags(self.st(), &[]);
        if let Some((mut d, old)) = m.dialog.take() {
            match d.handle(k) {
                DialogEvent::Cancel => {}
                DialogEvent::Submit => {
                    let name = d.text("name");
                    let picked = d.color("color");
                    let res = check_name(&name, &tags, old.as_ref().map(|o| o.0.as_str())).and_then(|()| {
                        let r = match &old {
                            // A #rrggbb color outside the palette stays unless another one is picked.
                            Some((old_name, old_color)) => {
                                let new_color = (picked != palette_pick(old_color)).then_some(picked);
                                let new_name = (name != *old_name).then_some(name.as_str());
                                self.s.edit(|st, c| st.update_tag(c, old_name, new_name, new_color))
                            }
                            None => self.s.edit(|st, c| st.add_tag(c, &name, picked).map(|_| ())),
                        };
                        r.map_err(|e| e.to_string())
                    });
                    match res {
                        Ok(()) => {
                            self.status = format!("tag {name:?} saved");
                            self.mark_local();
                            self.refresh();
                        }
                        Err(e) => {
                            d.error = Some(e);
                            m.dialog = Some((d, old));
                        }
                    }
                }
                _ => m.dialog = Some((d, old)),
            }
            return Mode::Tags(m);
        }
        if m.confirm {
            m.confirm = false;
            if let (KeyCode::Char('y') | KeyCode::Char('Y'), Some(t)) = (k.code, tags.get(m.sel)) {
                let name = t.name.clone();
                match self.s.edit(|st, c| st.remove_tag(c, &name)) {
                    Ok(()) => {
                        self.status = format!("tag {name:?} deleted");
                        self.mark_local();
                        self.refresh();
                    }
                    Err(e) => self.status = format!("error: {e}"),
                }
                m.sel = m.sel.min(tags.len().saturating_sub(2));
            }
            return Mode::Tags(m);
        }
        match k.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('T') => return Mode::Normal,
            KeyCode::Up | KeyCode::Char('k') => m.sel = m.sel.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => m.sel = (m.sel + 1).min(tags.len().saturating_sub(1)),
            KeyCode::Char('n') => {
                let next = self.st().map_or("gray", |s| s.next_tag_color());
                m.dialog = Some((tag_dialog("New tag", "", next), None));
            }
            KeyCode::Char('e') => {
                if let Some(t) = tags.get(m.sel) {
                    m.dialog = Some((tag_dialog("Edit tag", &t.name, palette_pick(&t.color)), Some((t.name.clone(), t.color.clone()))));
                }
            }
            KeyCode::Char('d') if !tags.is_empty() => m.confirm = true,
            KeyCode::Enter => {
                if let Some(t) = tags.get(m.sel) {
                    self.tag_filter = t.id.clone();
                    self.list.select(Some(0));
                    self.refresh();
                    return Mode::Normal;
                }
            }
            _ => {}
        }
        Mode::Tags(m)
    }

    pub(super) fn draw_tag_manager(&self, frame: &mut Frame, m: &TagManager) {
        let tags = all_tags(self.st(), &[]);
        let mut lines = Vec::new();
        if tags.is_empty() {
            lines.push(Line::from("No tags yet. Press n to create one."));
        }
        for (i, t) in tags.iter().enumerate() {
            let mark = if i == m.sel { "> " } else { "  " };
            let items = if t.count == 1 { "1 item".to_string() } else { format!("{} items", t.count) };
            lines.push(Line::from(vec![Span::raw(mark), tag_span(&t.name, &t.color), Span::raw(format!("  {items}")).dim()]));
        }
        lines.push(Line::from(""));
        if m.confirm {
            let name = tags.get(m.sel).map_or("", |t| t.name.as_str());
            lines.push(Line::from(format!("Delete the tag {name:?}? Items keep everything else. y = yes, any other key = no").yellow()));
        } else {
            lines.push(Line::from("Enter show its items · n new · e rename/recolor · d delete · Esc close".dim()));
        }
        // Opened from a form: as wide as the form, so no form text shows beside it.
    popup_fit(frame, "Tags", Text::from(lines), super::form::WIDTH);
        if let Some((d, _)) = &m.dialog {
            d.draw(frame);
        }
    }
}

/// The palette color shown for a tag color (`#rrggbb` shows as gray).
fn palette_pick(c: &str) -> &'static str {
    TAG_COLORS.iter().copied().find(|p| *p == c).unwrap_or("gray")
}

/// The new/edit dialog and, when editing, the tag's old name and color.
type TagDialog = (Box<Dialog>, Option<(String, String)>);

pub(super) struct TagManager {
    pub sel: usize,
    pub dialog: Option<TagDialog>,
    pub confirm: bool,
}

impl TagManager {
    pub fn new() -> Self {
        TagManager { sel: 0, dialog: None, confirm: false }
    }
}

pub(super) fn draw_picker(frame: &mut Frame, p: &TagPicker, chosen: &[String], tags: &[TagInfo]) {
    let mut lines = vec![Line::from(vec![Span::styled("Filter  ", Style::default().fg(Color::Cyan)), ])];
    lines[0].spans.extend(edit::line(&p.filter, p.cur, false, true, crate::ui::inner_width(frame, super::form::WIDTH).saturating_sub(8)));
    let mut sel_line = vec![Span::styled("Chosen  ", Style::default().fg(Color::Cyan))];
    if chosen.is_empty() {
        sel_line.push(Span::raw("none").dim());
    }
    sel_line.extend(chips(chosen, tags));
    lines.push(Line::from(sel_line));
    lines.push(Line::from(""));
    let entries = p.entries(tags);
    if entries.is_empty() {
        lines.push(Line::from("No tags yet: type a name to create one.".dim()));
    }
    for (i, e) in entries.iter().enumerate() {
        let mark = if i == p.sel { "> " } else { "  " };
        match e {
            Entry::Tag(t) => {
                let t = &tags[*t];
                let on = chosen.iter().any(|c| eq_fold(c, &t.name));
                lines.push(Line::from(vec![
                    Span::raw(format!("{mark}{} ", if on { "[x]" } else { "[ ]" })),
                    Span::styled("● ", Style::default().fg(color(&t.color))),
                    Span::raw(t.name.clone()),
                    Span::raw(if t.count > 0 { format!("  {}", t.count) } else { String::new() }).dim(),
                ]));
            }
            Entry::Create => lines.push(Line::from(Span::raw(format!("{mark}+ New tag {:?}…", p.filter.trim())).green())),
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from("type to filter · ↑↓ select · Enter add/remove (or create) · Ctrl+E rename/recolor · Esc done".dim()));
    // Opened from a form: as wide as the form, so no form text shows beside it.
    popup_fit(frame, "Tags", Text::from(lines), super::form::WIDTH);
    if let Some(d) = &p.new_tag {
        d.draw(frame);
    }
}
