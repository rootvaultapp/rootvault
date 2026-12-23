//! Item types: the picker for new items (built-in and custom types) and the editor for
//! custom types (name and fields with a kind), synced in the vault. Types are shared as
//! plain JSON files (`x` export, `c` copy, `i` import).

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    style::{Color, Style, Stylize},
    text::{Line, Span, Text},
};
use rootvault_core::model::FieldKind;
use rootvault_core::templates::{self, TemplateInfo};

use super::form::{KINDS, kind_name};
use super::{Mode, Tui};
use crate::edit::{self, Cursor};
use crate::ui::{expand, popup_fit};

pub(super) struct TypePicker {
    pub sel: usize,
    pub editor: Option<TypeEditor>,
    pub confirm_delete: bool,
    /// The file name asked for an export or import.
    pub file: Option<FilePrompt>,
}

impl TypePicker {
    pub fn new() -> Self {
        TypePicker { sel: 0, editor: None, confirm_delete: false, file: None }
    }
}

pub(super) struct FilePrompt {
    /// The type to export (id, name); `None` imports.
    export: Option<(String, String)>,
    path: String,
    cur: Cursor,
    error: Option<String>,
}

pub(super) struct EditorField {
    /// Key of a field that exists already; new fields get one from the label.
    key: Option<String>,
    pub label: String,
    pub kind: FieldKind,
}

pub(super) struct TypeEditor {
    /// The custom type being edited; `None` for a new one.
    id: Option<String>,
    pub name: String,
    pub fields: Vec<EditorField>,
    /// Whether Watchtower rates the passwords of these items.
    pub check_passwords: bool,
    /// 0 = name, 1..=n = fields, n+1 = "+ Add field", n+2 = the password check.
    pub sel: usize,
    /// Cursor in the selected row's text; it goes to the end when the selection moves.
    pub cur: Cursor,
    pub error: Option<String>,
}

impl TypeEditor {
    fn new(t: Option<&TemplateInfo>) -> Self {
        let fields = match t {
            Some(t) => t.fields.iter().map(|f| EditorField { key: Some(f.key.clone()), label: f.label.clone(), kind: f.kind }).collect(),
            None => vec![EditorField { key: None, label: String::new(), kind: FieldKind::Text }],
        };
        TypeEditor {
            id: t.map(|t| t.id.clone()),
            name: t.map(|t| t.name.clone()).unwrap_or_default(),
            fields,
            check_passwords: t.is_none_or(|t| t.check_passwords),
            sel: 0,
            cur: Cursor::default(),
            error: None,
        }
    }

    fn add_row(&self) -> usize {
        self.fields.len() + 1
    }

    fn check_row(&self) -> usize {
        self.add_row() + 1
    }

    fn add_field(&mut self) {
        self.fields.push(EditorField { key: None, label: String::new(), kind: FieldKind::Text });
        self.sel = self.fields.len();
    }
}

impl Tui {
    fn types(&self) -> Vec<TemplateInfo> {
        self.st().map(|st| st.all_templates()).unwrap_or_default()
    }

    pub(super) fn key_types(&mut self, k: KeyEvent, mut p: TypePicker) -> Mode {
        if let Some(mut e) = p.editor.take() {
            if let Some(saved) = self.key_type_editor(k, &mut e) {
                if let Some(id) = saved {
                    p.sel = self.types().iter().position(|t| t.id == id).unwrap_or(p.sel);
                }
            } else {
                p.editor = Some(e);
            }
            return Mode::Types(p);
        }
        if let Some(mut f) = p.file.take() {
            match k.code {
                KeyCode::Esc => {}
                KeyCode::Enter => match self.run_file_prompt(&f) {
                    Ok(()) => {}
                    Err(e) => {
                        f.error = Some(e);
                        p.file = Some(f);
                    }
                },
                _ => {
                    f.error = None;
                    edit::edit(&mut f.path, &mut f.cur, &k);
                    p.file = Some(f);
                }
            }
            return Mode::Types(p);
        }
        let types = self.types();
        let new_row = types.len();
        if p.confirm_delete {
            p.confirm_delete = false;
            if let (KeyCode::Char('y') | KeyCode::Char('Y'), Some(t)) = (k.code, types.get(p.sel)) {
                let (id, name) = (t.id.clone(), t.name.clone());
                match self.s.edit(|st, c| st.remove_template(c, &id)) {
                    Ok(()) => {
                        self.status = format!("item type {name:?} deleted; its items keep their fields");
                        self.mark_local();
                        p.sel = p.sel.min(types.len().saturating_sub(1));
                    }
                    Err(e) => self.status = format!("error: {e}"),
                }
            }
            return Mode::Types(p);
        }
        match k.code {
            KeyCode::Esc | KeyCode::Char('q') => return Mode::Normal,
            KeyCode::Up | KeyCode::Char('k') => p.sel = p.sel.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => p.sel = (p.sel + 1).min(new_row),
            KeyCode::Enter if p.sel == new_row => p.editor = Some(TypeEditor::new(None)),
            KeyCode::Enter => return Mode::Form(Box::new(self.new_form(None, &types[p.sel].id))),
            KeyCode::Char('e') | KeyCode::Char('d') if types.get(p.sel).is_some_and(|t| t.builtin) => {
                self.status = "built-in item types cannot be changed; create a new type instead".into();
            }
            KeyCode::Char('e') if p.sel < new_row => p.editor = Some(TypeEditor::new(types.get(p.sel))),
            KeyCode::Char('d') if p.sel < new_row => p.confirm_delete = true,
            KeyCode::Char('x') if p.sel < new_row => {
                let t = &types[p.sel];
                let path = format!("~/{}", templates::share_file_name(&t.name));
                p.file = Some(FilePrompt { export: Some((t.id.clone(), t.name.clone())), path, cur: Cursor::default(), error: None });
            }
            KeyCode::Char('c') if p.sel < new_row => {
                let t = &types[p.sel];
                match self.st().map(|st| st.share_types(&[&t.id])) {
                    Some(Ok(f)) => self.copy(&f.to_json(), &format!("item type {:?}", t.name)),
                    Some(Err(e)) => self.status = format!("error: {e}"),
                    None => {}
                }
            }
            KeyCode::Char('i') => p.file = Some(FilePrompt { export: None, path: "~/".into(), cur: Cursor::default(), error: None }),
            _ => {}
        }
        Mode::Types(p)
    }

    /// Keys for the editor. Returns `Some(saved id)` when it closes (`Some(None)`: cancelled).
    fn key_type_editor(&mut self, k: KeyEvent, e: &mut TypeEditor) -> Option<Option<String>> {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let shift = k.modifiers.contains(KeyModifiers::SHIFT);
        let (add, check) = (e.add_row(), e.check_row());
        e.error = None;
        let before = e.sel;
        match k.code {
            KeyCode::Esc => return Some(None),
            KeyCode::Char('s') if ctrl => return self.save_type(e).map(Some),
            KeyCode::Char('n') if ctrl => e.add_field(),
            KeyCode::Char('d') if ctrl => {
                if (1..add).contains(&e.sel) {
                    e.fields.remove(e.sel - 1);
                    e.sel = e.sel.min(e.fields.len()).max(1).min(e.add_row());
                }
            }
            KeyCode::Up if shift && e.sel > 1 && e.sel < add => {
                e.fields.swap(e.sel - 1, e.sel - 2);
                e.sel -= 1;
            }
            KeyCode::Down if shift && e.sel >= 1 && e.sel + 1 < add => {
                e.fields.swap(e.sel - 1, e.sel);
                e.sel += 1;
            }
            KeyCode::Up | KeyCode::BackTab => e.sel = e.sel.saturating_sub(1),
            KeyCode::Down | KeyCode::Tab => e.sel = (e.sel + 1).min(check),
            KeyCode::Enter if e.sel == add => e.add_field(),
            KeyCode::Enter | KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right if e.sel == check => e.check_passwords = !e.check_passwords,
            KeyCode::Enter => e.sel = (e.sel + 1).min(add),
            // The kind: Ctrl+T or Shift+←→, so plain ←→ move the cursor in the label.
            KeyCode::Char('t') if ctrl && (1..add).contains(&e.sel) => cycle(&mut e.fields[e.sel - 1].kind, 1),
            KeyCode::Left | KeyCode::Right if shift && (1..add).contains(&e.sel) => {
                cycle(&mut e.fields[e.sel - 1].kind, if k.code == KeyCode::Right { 1 } else { KINDS.len() - 1 });
            }
            _ if e.sel == 0 => {
                edit::edit(&mut e.name, &mut e.cur, &k);
            }
            _ if e.sel < add => {
                edit::edit(&mut e.fields[e.sel - 1].label, &mut e.cur, &k);
            }
            _ => {}
        }
        if e.sel != before {
            e.cur = Cursor::default();
        }
        None
    }

    /// Export or import with the entered file; the error to show in the prompt.
    fn run_file_prompt(&mut self, f: &FilePrompt) -> Result<(), String> {
        let file = f.path.trim();
        if file.is_empty() || file.ends_with('/') {
            return Err("Enter a file name.".into());
        }
        let path = expand(file);
        match &f.export {
            Some((id, name)) => {
                let json = self.st().ok_or("no vault is open")?.share_types(&[id]).map_err(|e| e.to_string())?.to_json();
                let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e| match e.kind() {
                    std::io::ErrorKind::AlreadyExists => format!("{} exists; choose another name.", path.display()),
                    _ => format!("Cannot write {}: {e}", path.display()),
                })?;
                std::io::Write::write_all(&mut out, json.as_bytes()).map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
                self.status = format!("item type {name:?} written to {}", path.display());
            }
            None => {
                let bytes = std::fs::read(&path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
                let shared = templates::parse_shared(&bytes).map_err(|e| e.to_string())?;
                let r = self.s.edit(|st, c| st.import_types(c, &shared)).map_err(|e| e.to_string())?;
                self.status = r.summary();
                self.mark_local();
            }
        }
        Ok(())
    }

    fn save_type(&mut self, e: &mut TypeEditor) -> Option<String> {
        let fields: Vec<(Option<String>, String, FieldKind)> =
            e.fields.iter().filter(|f| !f.label.trim().is_empty()).map(|f| (f.key.clone(), f.label.clone(), f.kind)).collect();
        let (id, name, check) = (e.id.clone(), e.name.clone(), e.check_passwords);
        let res = self.s.edit(|st, c| {
            let id = match &id {
                Some(id) => st.update_template(c, id, &name, &fields).map(|()| id.clone())?,
                None => st.add_template(c, &name, &fields)?,
            };
            st.set_type_check(c, &id, check)?;
            Ok(id)
        });
        match res {
            Ok(id) => {
                self.status = format!("item type {:?} saved", name.trim());
                self.mark_local();
                Some(id)
            }
            Err(err) => {
                e.error = Some(err.to_string());
                None
            }
        }
    }

    pub(super) fn draw_types(&self, frame: &mut Frame, p: &TypePicker) {
        let types = self.types();
        let mut lines = Vec::new();
        for (i, t) in types.iter().enumerate() {
            let mark = if i == p.sel { "> " } else { "  " };
            let name = if i == p.sel { Span::raw(t.name.clone()).bold() } else { Span::raw(t.name.clone()) };
            let mut spans = vec![Span::raw(mark), name];
            if !t.builtin {
                spans.push(Span::raw("  custom").dim());
            }
            lines.push(Line::from(spans));
        }
        let mark = if p.sel == types.len() { "> " } else { "  " };
        lines.push(Line::from(Span::raw(format!("{mark}+ New item type…")).green()));
        lines.push(Line::from(""));
        if p.confirm_delete {
            let name = types.get(p.sel).map_or("", |t| t.name.as_str());
            lines.push(Line::from(format!("Delete the item type {name:?}? Its items keep their fields. y = yes").yellow()));
        } else {
            lines.push(Line::from("Enter create an item · e edit · d delete (custom types)".dim()));
            lines.push(Line::from("x export · c copy as JSON · i import · Esc close".dim()));
        }
        popup_fit(frame, "New item", Text::from(lines), 50);
        if let Some(f) = &p.file {
            draw_file_prompt(frame, f);
        }
        if let Some(e) = &p.editor {
            draw_editor(frame, e);
        }
    }
}

fn draw_file_prompt(frame: &mut Frame, f: &FilePrompt) {
    let inner = crate::ui::inner_width(frame, 70);
    let mut lines = match &f.export {
        Some((_, name)) => vec![
            Line::from(format!("Write {name:?} as a JSON file to share.")),
            Line::from("It holds the name, field labels and kinds; no items or values.".dim()),
        ],
        None => vec![
            Line::from("Add the item types of a shared JSON file to this vault."),
            Line::from("Types you have already are skipped; a taken name gets a number.".dim()),
        ],
    };
    lines.push(Line::from(""));
    let mut row = vec![Span::styled("File  ", Style::default().fg(Color::Cyan).bold())];
    row.extend(edit::line(&f.path, f.cur, false, true, inner.saturating_sub(6)));
    lines.push(Line::from(row));
    lines.push(Line::from(""));
    if let Some(e) = &f.error {
        lines.push(Line::from(e.clone().red()));
    }
    lines.push(Line::from("Enter ok · Esc cancel".dim()));
    popup_fit(frame, if f.export.is_some() { "Export item type" } else { "Import item types" }, Text::from(lines), 70);
}

fn cycle(kind: &mut FieldKind, step: usize) {
    let i = KINDS.iter().position(|(k, _)| k == kind).unwrap_or(0);
    *kind = KINDS[(i + step) % KINDS.len()].0;
}

fn draw_editor(frame: &mut Frame, e: &TypeEditor) {
    let cyan = |sel: bool| if sel { Style::default().fg(Color::Cyan).bold() } else { Style::default().fg(Color::Cyan) };
    let inner = crate::ui::inner_width(frame, 80);
    let mut name = vec![Span::styled(format!("{} {:<12}", if e.sel == 0 { ">" } else { " " }, "Name"), cyan(e.sel == 0))];
    name.extend(edit::line(&e.name, e.cur, false, e.sel == 0, inner.saturating_sub(14)));
    let mut lines = vec![Line::from(name)];
    lines.push(Line::from(""));
    lines.push(Line::from(Span::raw("  Fields").bold()));
    for (i, f) in e.fields.iter().enumerate() {
        let sel = e.sel == i + 1;
        let mut spans = vec![Span::styled(format!("{} {:<12}", if sel { ">" } else { " " }, format!("Field {}", i + 1)), cyan(sel))];
        let label = edit::line(&f.label, e.cur, false, sel, 30);
        let used: usize = label.iter().map(|s| s.width()).sum();
        spans.extend(label);
        spans.push(Span::raw(" ".repeat(31usize.saturating_sub(used))));
        spans.push(Span::raw(format!("◂ {} ▸", kind_name(f.kind))).dim());
        lines.push(Line::from(spans));
    }
    let sel = e.sel == e.add_row();
    lines.push(Line::from(Span::raw(format!("{} + Add field", if sel { ">" } else { " " })).green()));
    lines.push(Line::from(""));
    let sel = e.sel == e.check_row();
    lines.push(Line::from(vec![
        Span::styled(format!("{} Check passwords  ", if sel { ">" } else { " " }), cyan(sel)),
        Span::raw(if e.check_passwords { "◂ yes ▸" } else { "◂ no ▸" }),
    ]));
    lines.push(Line::from("  Watchtower reports weak, reused, old and breached passwords. Choose no for PINs and codes of physical devices.".dim()));
    lines.push(Line::from(""));
    if let Some(err) = &e.error {
        lines.push(Line::from(err.clone().red()));
    }
    lines.push(Line::from("type a label · Ctrl+T or Shift+←→ kind · Shift+↑↓ move field · Ctrl+N add · Ctrl+D remove · Ctrl+S save · Esc cancel".dim()));
    lines.push(Line::from("Fields with an empty label are left out. Every item can still get extra fields of its own.".dim()));
    let title = if e.id.is_some() { "Edit item type" } else { "New item type" };
    popup_fit(frame, title, Text::from(lines), 80);
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use rootvault_core::crypto::KdfProfile;
    use rootvault_core::model::FieldKind;
    use rootvault_core::{App, Home};

    use super::super::{Mode, Tui};

    fn press(t: &mut Tui, code: KeyCode) {
        t.key(KeyEvent::new(code, KeyModifiers::NONE));
        t.run_pending();
    }

    fn typ(t: &mut Tui, s: &str) {
        for c in s.chars() {
            press(t, KeyCode::Char(c));
        }
    }

    /// Clear the prompt's file name and type a new one.
    fn file(t: &mut Tui, path: &std::path::Path) {
        for _ in 0..200 {
            press(t, KeyCode::Backspace);
        }
        typ(t, path.to_str().unwrap());
        press(t, KeyCode::Enter);
    }

    #[test]
    fn export_and_import_a_type() {
        let dir = tempfile::tempdir().unwrap();
        let mut inst = App::setup(&Home::new(dir.path().join("home")), b"u", KdfProfile::insecure_test()).unwrap();
        let s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        let mut t = Tui::new(inst, s, Duration::from_secs(30));
        t.clipboard = None;
        let fields = vec![(None, "Network".to_string(), FieldKind::Text), (None, "Password".to_string(), FieldKind::Secret)];
        t.s.edit(|st, c| st.add_template(c, "Wi-Fi", &fields)).unwrap();

        // x on the custom type (after the built-ins) writes the file.
        press(&mut t, KeyCode::Char('n'));
        for _ in 0..rootvault_core::templates::TEMPLATES.len() {
            press(&mut t, KeyCode::Down);
        }
        press(&mut t, KeyCode::Char('x'));
        assert!(matches!(&t.mode, Mode::Types(p) if p.file.as_ref().is_some_and(|f| f.path == "~/Wi-Fi.rootvault-type.json")));
        let path = dir.path().join("wifi.json");
        file(&mut t, &path);
        assert!(t.status.contains("written"), "{}", t.status);
        let json = std::fs::read_to_string(&path).unwrap();
        assert!(json.contains("\"name\": \"Wi-Fi\""), "{json}");

        // Exporting to the same file again is refused and the prompt stays open.
        press(&mut t, KeyCode::Char('x'));
        file(&mut t, &path);
        assert!(matches!(&t.mode, Mode::Types(p) if p.file.as_ref().is_some_and(|f| f.error.as_deref().is_some_and(|e| e.contains("exists")))));
        press(&mut t, KeyCode::Esc);

        // i imports: the vault has the type already, a changed copy gets a new name.
        std::fs::write(&path, json.replace("\"secret\"", "\"text\"")).unwrap();
        press(&mut t, KeyCode::Char('i'));
        file(&mut t, &path);
        assert!(t.status.contains("“Wi-Fi (2)”"), "{}", t.status);
        assert!(t.st().unwrap().resolve_template("Wi-Fi (2)").is_ok());
        assert!(matches!(&t.mode, Mode::Types(p) if p.file.is_none()));
    }
}
