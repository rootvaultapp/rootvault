//! Shared widgets: popups, colors, and a small form dialog.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::Constraint,
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span, Text},
    widgets::{Block, Clear, Paragraph, Wrap},
};
use std::path::PathBuf;

use crate::edit::{self, Cursor, Edit};
use rootvault_core::model::TAG_COLORS;
use rootvault_core::pairing::Code;
use zeroize::Zeroizing;

/// `~/x` → `$HOME/x` (on Windows also `~\x`, in the user's profile folder).
pub fn expand(p: &str) -> PathBuf {
    let rest = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\").filter(|_| cfg!(windows)));
    match (rest, std::env::home_dir()) {
        (Some(rest), Some(h)) => h.join(rest),
        _ => PathBuf::from(p),
    }
}

/// A verification code as emoji grid plus letters, indented for a popup.
pub fn code_lines(code: &Code) -> Vec<Line<'static>> {
    let mut lines: Vec<Line> = code.grid().iter().map(|r| Line::from(format!("      {r}"))).collect();
    lines.push(Line::from(format!("      {}", code.letters).bold()));
    lines
}

/// Centered popup; `h` up to 10 is a line count, above that a percentage.
/// Smallest terminal the layout works in.
pub const MIN_SIZE: (u16, u16) = (50, 12);

pub fn is_too_small(width: u16, height: u16) -> bool {
    width < MIN_SIZE.0 || height < MIN_SIZE.1
}

/// What a key does while the terminal is too small: nothing, except Ctrl+C quits.
/// `None` means the terminal is big enough and the key is handled normally.
pub fn small_terminal_key(terminal: &ratatui::DefaultTerminal, k: &KeyEvent) -> Option<bool> {
    let size = terminal.size().ok()?;
    is_too_small(size.width, size.height)
        .then(|| k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL))
}

/// Below [`MIN_SIZE`], draw only a hint instead of a broken layout. Returns true then.
/// Keys are ignored meanwhile (see [`small_terminal_key`]), so nothing happens unseen.
pub fn too_small(frame: &mut Frame) -> bool {
    let area = frame.area();
    if !is_too_small(area.width, area.height) {
        return false;
    }
    let text = format!(
        "Terminal too small ({}x{}). Rootvault needs at least {}x{}. Enlarge the window, or press Ctrl+C to quit.",
        area.width, area.height, MIN_SIZE.0, MIN_SIZE.1
    );
    frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), area);
    true
}

pub fn popup(frame: &mut Frame, title: &str, text: Text, w: u16, h: u16) {
    let area = frame.area().centered(Constraint::Percentage(w), if h <= 10 { Constraint::Length(h) } else { Constraint::Percentage(h) });
    frame.render_widget(Clear, area);
    frame.render_widget(Paragraph::new(text).block(Block::bordered().title(format!(" {title} "))).wrap(Wrap { trim: false }), area);
}

/// Centered popup `w` percent wide and as tall as its (wrapped) text, up to the screen.
pub fn popup_fit(frame: &mut Frame, title: &str, text: Text, w: u16) {
    let full = frame.area();
    let width = (u32::from(full.width) * u32::from(w.min(100)) / 100) as u16;
    let para = Paragraph::new(text).block(Block::bordered().title(format!(" {title} "))).wrap(Wrap { trim: false });
    // Word wrapping can need more rows than width / line length; count the real rows.
    let rows = para.line_count(width.saturating_sub(2).max(1));
    let height = u16::try_from(rows).unwrap_or(u16::MAX).min(full.height);
    let area = full.centered(Constraint::Length(width), Constraint::Length(height));
    frame.render_widget(Clear, area);
    frame.render_widget(para, area);
}

/// Like [`popup_fit`] for a list: when everything doesn't fit the screen, only a window of
/// `rows` around `sel` is shown, with a marker where rows are hidden. `head` and `tail`
/// (e.g. the key help) always show.
pub fn popup_window(frame: &mut Frame, title: &str, head: Vec<Line<'static>>, rows: Vec<Line<'static>>, sel: usize, tail: Vec<Line<'static>>, w: u16) {
    let full = frame.area();
    let width = (u32::from(full.width) * u32::from(w.min(100)) / 100) as u16;
    let inner = width.saturating_sub(2).max(1);
    let count = |l: &[Line<'static>]| Paragraph::new(Text::from(l.to_vec())).wrap(Wrap { trim: false }).line_count(inner);
    let fixed = count(&head) + count(&tail) + 2;
    let mut lines = head;
    if fixed + count(&rows) <= usize::from(full.height) || rows.is_empty() {
        lines.extend(rows);
    } else {
        // Two rows go to the "more" markers.
        let room = usize::from(full.height).saturating_sub(fixed + 2).max(1);
        let first = sel.saturating_sub(room - 1).min(rows.len().saturating_sub(room));
        let hidden_after = rows.len().saturating_sub(first + room);
        lines.push(Line::from(if first > 0 { format!("  ↑ {first} more") } else { String::new() }).dim());
        lines.extend(rows.into_iter().skip(first).take(room));
        lines.push(Line::from(if hidden_after > 0 { format!("  ↓ {hidden_after} more") } else { String::new() }).dim());
    }
    lines.extend(tail);
    popup_fit(frame, title, Text::from(lines), w);
}

/// Columns inside the border of a popup `w` percent wide.
pub fn inner_width(frame: &Frame, w: u16) -> usize {
    (usize::from(frame.area().width) * usize::from(w.min(100)) / 100).saturating_sub(2)
}

/// Terminal color for a tag color name or `#rrggbb`.
pub fn color(name: &str) -> Color {
    if let Some(hex) = name.strip_prefix('#')
        && hex.len() == 6
        && let Ok(v) = u32::from_str_radix(hex, 16)
    {
        return Color::Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8);
    }
    match name {
        "red" => Color::Red,
        "orange" => Color::Rgb(255, 150, 40),
        "yellow" => Color::Yellow,
        "green" => Color::Green,
        "teal" => Color::Cyan,
        "blue" => Color::Blue,
        "purple" => Color::Magenta,
        "pink" => Color::Rgb(255, 120, 190),
        _ => Color::Gray,
    }
}

/// A tag as a colored chip.
pub fn tag_span(name: &str, color_name: &str) -> Span<'static> {
    Span::styled(format!(" {name} "), Style::default().fg(Color::Black).bg(color(color_name)))
}

pub fn fmt_time(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}", rem / 3600, rem % 3600 / 60)
}

/// First 8 characters of an id (ids from other devices are not trusted to be long).
pub fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

#[derive(Clone)]
pub enum Input {
    Text(String),
    Secret(Zeroizing<String>),
    Choice { opts: Vec<String>, sel: usize },
    Check(bool),
    /// Whole number: ←→ step by one, digits type a new value.
    Number { val: usize, min: usize, max: usize },
    /// Index into `TAG_COLORS`.
        Color(usize),
}

pub struct Row {
    pub id: &'static str,
    pub label: String,
    pub input: Input,
    pub hidden: bool,
    /// Cursor of text and secret rows.
    pub cur: Cursor,
}

impl Row {
    pub fn text(id: &'static str, label: &str, value: &str) -> Self {
        Row { id, label: label.into(), input: Input::Text(value.into()), hidden: false, cur: Cursor::default() }
    }
    pub fn secret(id: &'static str, label: &str) -> Self {
        Row { id, label: label.into(), input: Input::Secret(Zeroizing::new(String::new())), hidden: false, cur: Cursor::default() }
    }
    pub fn choice(id: &'static str, label: &str, opts: &[&str], sel: usize) -> Self {
        Row { id, label: label.into(), input: Input::Choice { opts: opts.iter().map(|s| s.to_string()).collect(), sel }, hidden: false, cur: Cursor::default() }
    }
    pub fn check(id: &'static str, label: &str, on: bool) -> Self {
        Row { id, label: label.into(), input: Input::Check(on), hidden: false, cur: Cursor::default() }
    }
        pub fn number(id: &'static str, label: &str, val: usize, min: usize, max: usize) -> Self {
        Row { id, label: label.into(), input: Input::Number { val, min, max }, hidden: false, cur: Cursor::default() }
    }

    pub fn color(id: &'static str, label: &str, name: &str) -> Self {
        let sel = TAG_COLORS.iter().position(|c| *c == name).unwrap_or(0);
        Row { id, label: label.into(), input: Input::Color(sel), hidden: false, cur: Cursor::default() }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum DialogEvent {
    None,
    Changed,
    Submit,
    Cancel,
}

/// A popup with labelled input rows. The owner reacts to `Changed` (e.g. hides rows)
/// and validates on `Submit`.
pub struct Dialog {
    pub title: String,
    pub intro: Vec<Line<'static>>,
    pub rows: Vec<Row>,
    pub sel: usize,
    pub error: Option<String>,
    pub footer: String,
    pub show: bool,
    pub width: u16,
}

impl Dialog {
    pub fn new(title: &str, rows: Vec<Row>) -> Self {
        Dialog {
            title: title.into(),
            intro: Vec::new(),
            rows,
            sel: 0,
            error: None,
            footer: "Tab/↑↓ move · ←→/Space change · Enter next/confirm · Ctrl+R show secrets · Esc cancel".into(),
            show: false,
            width: 70,
        }
    }

    pub fn intro(mut self, lines: Vec<Line<'static>>) -> Self {
        self.intro = lines;
        self
    }

    /// Width in percent of the screen; the height follows the content.
    pub fn width(mut self, width: u16) -> Self {
        self.width = width;
        self
    }

    fn visible(&self) -> Vec<usize> {
        (0..self.rows.len()).filter(|i| !self.rows[*i].hidden).collect()
    }

    fn fix_sel(&mut self) {
        let vis = self.visible();
        if !vis.contains(&self.sel) {
            self.sel = vis.iter().copied().find(|i| *i > self.sel).or(vis.last().copied()).unwrap_or(0);
        }
    }

    pub fn set_hidden(&mut self, id: &str, hidden: bool) {
        if let Some(r) = self.rows.iter_mut().find(|r| r.id == id) {
            r.hidden = hidden;
        }
        self.fix_sel();
    }

    pub fn set_label(&mut self, id: &str, label: &str) {
        if let Some(r) = self.rows.iter_mut().find(|r| r.id == id) {
            r.label = label.into();
        }
    }

    /// Replace a text row's value (cursor at the end).
    pub fn set_text(&mut self, id: &str, value: &str) {
        if let Some(r) = self.rows.iter_mut().find(|r| r.id == id)
            && let Input::Text(s) = &mut r.input
        {
            *s = value.to_string();
            r.cur = Cursor::default();
        }
    }

    fn row(&self, id: &str) -> Option<&Row> {
        self.rows.iter().find(|r| r.id == id)
    }

    pub fn text(&self, id: &str) -> String {
        match self.row(id).map(|r| &r.input) {
            Some(Input::Text(s)) => s.trim().to_string(),
            _ => String::new(),
        }
    }

    pub fn secret(&self, id: &str) -> Zeroizing<String> {
        match self.row(id).map(|r| &r.input) {
            Some(Input::Secret(s)) => s.clone(),
            _ => Zeroizing::new(String::new()),
        }
    }

    pub fn choice(&self, id: &str) -> usize {
        match self.row(id).map(|r| &r.input) {
            Some(Input::Choice { sel, .. }) => *sel,
            _ => 0,
        }
    }

    /// A number row's value, clamped to its range.
    pub fn number(&self, id: &str) -> usize {
        match self.row(id).map(|r| &r.input) {
            Some(Input::Number { val, min, max }) => (*val).clamp(*min, *max),
            _ => 0,
        }
    }

    pub fn check(&self, id: &str) -> bool {
        matches!(self.row(id).map(|r| &r.input), Some(Input::Check(true)))
    }

        pub fn color(&self, id: &str) -> &'static str {
        match self.row(id).map(|r| &r.input) {
            Some(Input::Color(i)) => TAG_COLORS[*i],
            _ => TAG_COLORS[0],
        }
    }

    pub fn handle(&mut self, k: KeyEvent) -> DialogEvent {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let vis = self.visible();
        let pos = vis.iter().position(|i| *i == self.sel).unwrap_or(0);
        self.error = None;
        match k.code {
            KeyCode::Esc => return DialogEvent::Cancel,
            KeyCode::Char('s') if ctrl => return DialogEvent::Submit,
            KeyCode::Char('r') if ctrl => self.show = !self.show,
            KeyCode::Tab | KeyCode::Down => self.sel = vis[(pos + 1) % vis.len()],
            KeyCode::BackTab | KeyCode::Up => self.sel = vis[(pos + vis.len() - 1) % vis.len()],
            KeyCode::Enter => {
                if pos + 1 >= vis.len() {
                    return DialogEvent::Submit;
                }
                self.sel = vis[pos + 1];
            }
            code => {
                let Some(row) = self.rows.get_mut(self.sel) else { return DialogEvent::None };
                let changed = match (&mut row.input, code) {
                    (Input::Text(s), _) => edit::edit(s, &mut row.cur, &k) == Edit::Changed,
                    (Input::Secret(s), _) => edit::edit(s, &mut row.cur, &k) == Edit::Changed,
                    (Input::Choice { opts, sel }, KeyCode::Right | KeyCode::Char(' ')) => {
                        *sel = (*sel + 1) % opts.len();
                        true
                    }
                    (Input::Choice { opts, sel }, KeyCode::Left) => {
                        *sel = (*sel + opts.len() - 1) % opts.len();
                        true
                    }
                    (Input::Number { val, min, max }, KeyCode::Right | KeyCode::Char('+')) => {
                        *val = (*val).clamp(*min, *max).saturating_add(1).min(*max);
                        true
                    }
                    (Input::Number { val, min, max }, KeyCode::Left | KeyCode::Char('-')) => {
                        *val = (*val).clamp(*min, *max).saturating_sub(1).max(*min);
                        true
                    }
                    (Input::Number { val, max, .. }, KeyCode::Char(c)) if c.is_ascii_digit() && !ctrl => {
                        let d = c.to_digit(10).unwrap_or(0) as usize;
                        let next = val.saturating_mul(10).saturating_add(d);
                        *val = if next <= *max { next } else { d };
                        true
                    }
                    (Input::Number { val, .. }, KeyCode::Backspace) => {
                        *val /= 10;
                        true
                    }
                    (Input::Check(b), KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right) => {
                        *b = !*b;
                        true
                    }
                    (Input::Color(i), KeyCode::Right | KeyCode::Char(' ')) => {
                        *i = (*i + 1) % TAG_COLORS.len();
                        true
                    }
                    (Input::Color(i), KeyCode::Left) => {
                        *i = (*i + TAG_COLORS.len() - 1) % TAG_COLORS.len();
                        true
                    }
                    _ => false,
                };
                if changed {
                    return DialogEvent::Changed;
                }
            }
        }
        DialogEvent::None
    }

    /// The dialog's text for a popup whose inside is `inner` columns wide.
    pub fn lines(&self, inner: usize) -> Vec<Line<'static>> {
        let mut lines = self.intro.clone();
        if !lines.is_empty() {
            lines.push(Line::from(""));
        }
        let width = self.rows.iter().filter(|r| !r.hidden).map(|r| r.label.chars().count()).max().unwrap_or(0).min(28);
        for (i, r) in self.rows.iter().enumerate().filter(|(_, r)| !r.hidden) {
            let selected = i == self.sel;
            let style = if selected { Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD) } else { Style::default().fg(Color::Cyan) };
            let mut spans = vec![Span::styled(format!("{} {:<width$}  ", if selected { ">" } else { " " }, r.label), style)];
            let cursor = if selected { "▏" } else { "" };
            let avail = inner.saturating_sub(width + 4);
            match &r.input {
                Input::Text(s) => spans.extend(edit::line(s, r.cur, false, selected, avail)),
                Input::Secret(s) => spans.extend(edit::line(s, r.cur, !self.show, selected, avail)),
                Input::Choice { opts, sel } => {
                    for (j, o) in opts.iter().enumerate() {
                        if j == *sel {
                            spans.push(Span::raw(format!("[{o}]")).bold());
                        } else {
                            spans.push(Span::raw(format!(" {o} ")).dim());
                        }
                    }
                }
                Input::Check(b) => spans.push(Span::raw(if *b { "[x]" } else { "[ ]" })),
                Input::Number { val, min, max } => {
                    let hint = if val < min || val > max { format!("  ({min}–{max})") } else { String::new() };
                    spans.push(Span::raw(format!("◂ {val} ▸{cursor}")));
                    spans.push(Span::raw(hint).yellow());
                }
                Input::Color(sel) => {
                    for (j, c) in TAG_COLORS.iter().enumerate() {
                        let dot = Span::styled(if j == *sel { "[●]" } else { " ● " }, Style::default().fg(color(c)));
                        spans.push(dot);
                    }
                    spans.push(Span::raw(format!("  {}", TAG_COLORS[*sel])).dim());
                }
            }
            lines.push(Line::from(spans));
        }
        lines.push(Line::from(""));
        if let Some(e) = &self.error {
            lines.push(Line::from(e.clone().red()));
        }
        lines.push(Line::from(self.footer.clone().dim()));
        lines
    }

    pub fn draw(&self, frame: &mut Frame) {
        popup_fit(frame, &self.title, Text::from(self.lines(inner_width(frame, self.width))), self.width);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(d: &mut Dialog, code: KeyCode) -> DialogEvent {
        d.handle(KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn popup_window_keeps_selection_and_footer_visible() {
        use ratatui::{Terminal, backend::TestBackend};
        let draw = |h: u16, sel: usize| {
            let mut term = Terminal::new(TestBackend::new(60, h)).unwrap();
            term.draw(|f| {
                let rows = (0..30).map(|i| Line::from(format!("row {i:02}"))).collect();
                popup_window(f, "T", Vec::new(), rows, sel, vec![Line::from("FOOTER")], 80);
            })
            .unwrap();
            let buf = term.backend().buffer().clone();
            (0..buf.area.height).map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n").collect::<String>()
        };
        let small = draw(12, 25);
        assert!(small.contains("row 25") && small.contains("FOOTER"), "{small}");
        assert!(small.contains("more") && !small.contains("row 00"), "{small}");
        let top = draw(12, 0);
        assert!(top.contains("row 00") && top.contains("FOOTER") && top.contains("↓"), "{top}");
        let big = draw(40, 25);
        assert!(big.contains("row 00") && big.contains("row 29") && !big.contains("more"), "{big}");
    }

    #[test]
    fn dialog_moves_over_visible_rows_and_submits() {
        let mut d = Dialog::new(
            "T",
            vec![
                Row::choice("mode", "Mode", &["a", "b"], 0),
                Row::text("name", "Name", ""),
                Row::secret("pw", "Password"),
                Row::color("color", "Color", "red"),
            ],
        );
        d.set_hidden("pw", true);
        assert_eq!(key(&mut d, KeyCode::Right), DialogEvent::Changed);
        assert_eq!(d.choice("mode"), 1);
        key(&mut d, KeyCode::Enter);
        for c in "Bob".chars() {
            key(&mut d, KeyCode::Char(c));
        }
        assert_eq!(d.text("name"), "Bob");
        key(&mut d, KeyCode::Tab);
        assert_eq!(d.rows[d.sel].id, "color", "hidden rows are skipped");
        key(&mut d, KeyCode::Right);
        assert_eq!(d.color("color"), "orange");
        assert_eq!(key(&mut d, KeyCode::Enter), DialogEvent::Submit);
        assert_eq!(key(&mut d, KeyCode::Esc), DialogEvent::Cancel);
        assert!(color("#ff0000") == Color::Rgb(255, 0, 0));
    }
}
