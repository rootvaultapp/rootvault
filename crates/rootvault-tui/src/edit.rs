//! Text editing with a movable cursor, shared by all input boxes, and a wrapping
//! multi-line editor for notes.
//!
//! The cursor is stored as the number of characters *after* it, so a value that is
//! replaced from outside (generator, paste, reset) keeps the cursor at its end without
//! the owner having to update it.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    style::{Modifier, Style},
    text::{Line, Span},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    back: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edit {
    /// Not an editing key; the caller may use it.
    Ignored,
    /// The cursor moved; the text is the same.
    Moved,
    /// The text changed.
    Changed,
}

impl Cursor {
    /// Character index of the cursor in `s`.
    pub fn pos(self, s: &str) -> usize {
        s.chars().count().saturating_sub(self.back)
    }

    fn set(&mut self, s: &str, pos: usize) {
        self.back = s.chars().count().saturating_sub(pos);
    }

}

fn byte(s: &str, pos: usize) -> usize {
    s.char_indices().nth(pos).map_or(s.len(), |(b, _)| b)
}

/// Start of the word before `pos` (skipping spaces first), as with Ctrl+Left.
fn word_left(chars: &[char], mut pos: usize) -> usize {
    while pos > 0 && !chars[pos - 1].is_alphanumeric() {
        pos -= 1;
    }
    while pos > 0 && chars[pos - 1].is_alphanumeric() {
        pos -= 1;
    }
    pos
}

/// End of the word after `pos`, as with Ctrl+Right.
fn word_right(chars: &[char], mut pos: usize) -> usize {
    while pos < chars.len() && !chars[pos].is_alphanumeric() {
        pos += 1;
    }
    while pos < chars.len() && chars[pos].is_alphanumeric() {
        pos += 1;
    }
    pos
}

/// Start and end (character indices) of the line `pos` is on.
fn line_bounds(chars: &[char], pos: usize) -> (usize, usize) {
    let start = chars[..pos].iter().rposition(|c| *c == '\n').map_or(0, |i| i + 1);
    let end = chars[pos..].iter().position(|c| *c == '\n').map_or(chars.len(), |i| pos + i);
    (start, end)
}

/// Apply an editing key to `s`. Handles typing, Backspace/Delete, ←→, Home/End,
/// Ctrl/Alt+←→ (word), Ctrl+A/E (line start/end), Ctrl+W or Alt+Backspace (word
/// before), Ctrl+U/K (to line start/end). Enter, Tab and ↑↓ are left to the caller;
/// `multiline` only makes Home/End and Ctrl+U/K work on the current line.
pub fn edit(s: &mut String, cur: &mut Cursor, k: &KeyEvent) -> Edit {
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    let alt = k.modifiers.contains(KeyModifiers::ALT);
    let chars: Vec<char> = s.chars().collect();
    // A value made shorter from outside: the cursor goes to its start.
    cur.back = cur.back.min(chars.len());
    let pos = cur.pos(s);
    let (ls, le) = line_bounds(&chars, pos);
    let delete = |s: &mut String, cur: &mut Cursor, a: usize, b: usize| {
        if a == b {
            return Edit::Ignored;
        }
        let (ba, bb) = (byte(s, a), byte(s, b));
        s.replace_range(ba..bb, "");
        cur.set(s, a);
        Edit::Changed
    };
    let moved = |cur: &mut Cursor, to: usize| {
        if to == pos {
            return Edit::Moved;
        }
        cur.back = chars.len() - to;
        Edit::Moved
    };
    match k.code {
        KeyCode::Char('a') if ctrl => moved(cur, ls),
        KeyCode::Char('e') if ctrl => moved(cur, le),
        KeyCode::Char('u') if ctrl => delete(s, cur, ls, pos),
        KeyCode::Char('k') if ctrl => delete(s, cur, pos, le),
        KeyCode::Char('w') if ctrl => delete(s, cur, word_left(&chars, pos), pos),
        KeyCode::Char('b') if alt => moved(cur, word_left(&chars, pos)),
        KeyCode::Char('f') if alt => moved(cur, word_right(&chars, pos)),
        KeyCode::Char(c) if !ctrl && !alt => {
            let b = byte(s, pos);
            s.insert(b, c);
            Edit::Changed
        }
        KeyCode::Backspace if ctrl || alt => delete(s, cur, word_left(&chars, pos), pos),
        KeyCode::Backspace => delete(s, cur, pos.saturating_sub(1), pos),
        KeyCode::Delete if ctrl || alt => delete(s, cur, pos, word_right(&chars, pos)),
        KeyCode::Delete => delete(s, cur, pos, (pos + 1).min(chars.len())),
        KeyCode::Left if ctrl || alt => moved(cur, word_left(&chars, pos)),
        KeyCode::Right if ctrl || alt => moved(cur, word_right(&chars, pos)),
        KeyCode::Left => moved(cur, pos.saturating_sub(1)),
        KeyCode::Right => moved(cur, (pos + 1).min(chars.len())),
        KeyCode::Home if ctrl => moved(cur, 0),
        KeyCode::End if ctrl => moved(cur, chars.len()),
        KeyCode::Home => moved(cur, ls),
        KeyCode::End => moved(cur, le),
        _ => Edit::Ignored,
    }
}

/// Insert a line break at the cursor.
pub fn newline(s: &mut String, cur: &Cursor) {
    let b = byte(s, cur.pos(s));
    s.insert(b, '\n');
}

fn cursor_style() -> Style {
    Style::default().add_modifier(Modifier::REVERSED)
}

/// One line of an input box, at most `width` columns, scrolled so the cursor shows.
/// `mask` shows every character as `•`; without `focus` there is no cursor and a long
/// value shows its start. Line breaks show as `⏎`.
pub fn line(s: &str, cur: Cursor, mask: bool, focus: bool, width: usize) -> Vec<Span<'static>> {
    let chars: Vec<char> = s.chars().map(|c| if mask { '•' } else if c == '\n' { '⏎' } else { c }).collect();
    let width = width.max(4);
    let n = chars.len();
    if !focus {
        let text: String = if n > width { chars[..width - 1].iter().collect::<String>() + "…" } else { chars.iter().collect() };
        return vec![Span::raw(text)];
    }
    let pos = cur.pos(s).min(n);
    // The cursor takes a column of its own at the end.
    let (start, end) = if n < width {
        (0, n)
    } else {
        // Keep the cursor inside, with room for the "…" markers.
        let room = width - 2;
        let start = pos.saturating_sub(room - 1).min((n + 1).saturating_sub(room));
        (start, (start + room).min(n))
    };
    let mut out = Vec::new();
    if start > 0 {
        out.push(Span::raw("…"));
    }
    out.push(Span::raw(chars[start..pos].iter().collect::<String>()));
    let at = chars.get(pos).filter(|_| pos < end).map_or(" ".to_string(), |c| c.to_string());
    out.push(Span::styled(at, cursor_style()));
    if pos < end {
        out.push(Span::raw(chars[pos + 1..end].iter().collect::<String>()));
    }
    if end < n {
        out.push(Span::raw("…"));
    }
    out
}

/// Visual rows of a text wrapped at `width` columns: `(start, end)` character ranges.
/// Lines break at the last space that fits, else inside the word. Every line break
/// starts a row; an empty text has one empty row.
pub fn wrap(s: &str, width: usize) -> Vec<(usize, usize)> {
    let chars: Vec<char> = s.chars().collect();
    let width = width.max(1);
    let mut rows = Vec::new();
    let mut ls = 0;
    loop {
        let le = chars[ls..].iter().position(|c| *c == '\n').map_or(chars.len(), |i| ls + i);
        let mut start = ls;
        while le - start > width {
            let end = chars[start..start + width].iter().rposition(|c| *c == ' ').filter(|i| *i > 0).map_or(start + width, |i| start + i + 1);
            rows.push((start, end));
            start = end;
        }
        rows.push((start, le));
        if le >= chars.len() {
            break;
        }
        ls = le + 1;
    }
    rows
}

/// The visual row and column of character index `pos`.
fn row_of(rows: &[(usize, usize)], pos: usize) -> (usize, usize) {
    // A position at the end of a wrapped row shows at the start of the continuation.
    let r = rows.iter().rposition(|(a, _)| *a <= pos).unwrap_or(0);
    (r, pos - rows[r].0)
}

/// ↑/↓ in a wrapped text: move one visual row, keeping the column. Returns `false` when
/// there is no row in that direction (the caller can then leave the editor).
pub fn vertical(s: &str, cur: &mut Cursor, width: usize, up: bool) -> bool {
    let rows = wrap(s, width);
    let pos = cur.pos(s);
    let (r, col) = row_of(&rows, pos);
    let target = if up { r.checked_sub(1) } else { Some(r + 1).filter(|t| *t < rows.len()) };
    let Some(t) = target else { return false };
    let (a, b) = rows[t];
    // A wrapped row ends with its break space; don't land after it.
    let last = if b > a && t + 1 < rows.len() && rows[t + 1].0 == b { b - 1 } else { b };
    cur.set(s, (a + col).min(last));
    true
}

/// The rows of a multi-line editor, `width` columns wide, with the cursor when `focus`.
/// `top` is the first row to show; it is adjusted so the cursor stays within `height`
/// rows. Returns all rows when `height` is `None`.
pub fn area(s: &str, cur: Cursor, focus: bool, width: usize, height: Option<usize>, top: &mut usize) -> Vec<Line<'static>> {
    let chars: Vec<char> = s.chars().collect();
    let rows = wrap(s, width);
    let pos = cur.pos(s).min(chars.len());
    let (crow, _) = row_of(&rows, pos);
    let h = height.unwrap_or(rows.len()).max(1);
    if focus {
        if crow < *top {
            *top = crow;
        } else if crow >= *top + h {
            *top = crow + 1 - h;
        }
    }
    *top = (*top).min(rows.len().saturating_sub(h));
    rows.iter()
        .enumerate()
        .skip(*top)
        .take(h)
        .map(|(i, &(a, b))| {
            let text = |x: usize, y: usize| chars[x..y].iter().collect::<String>();
            if !focus || i != crow {
                return Line::from(text(a, b));
            }
            let c = pos;
            let at = if c < b { chars[c].to_string() } else { " ".into() };
            let after = if c < b { text(c + 1, b) } else { String::new() };
            Line::from(vec![Span::raw(text(a, c)), Span::styled(at, cursor_style()), Span::raw(after)])
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn run(s: &mut String, c: &mut Cursor, keys: &[KeyEvent]) {
        for k in keys {
            edit(s, c, k);
        }
    }

    #[test]
    fn cursor_moves_and_edits_in_the_middle() {
        let (mut s, mut c) = (String::from("hllo wörld"), Cursor::default());
        run(&mut s, &mut c, &[key(KeyCode::Home), key(KeyCode::Right), key(KeyCode::Char('e'))]);
        assert_eq!(s, "hello wörld");
        run(&mut s, &mut c, &[key(KeyCode::End), key(KeyCode::Left), key(KeyCode::Backspace), key(KeyCode::Delete)]);
        assert_eq!(s, "hello wör");
        let ctrl = |ch| KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL);
        run(&mut s, &mut c, &[ctrl('w')]);
        assert_eq!(s, "hello ");
        run(&mut s, &mut c, &[KeyEvent::new(KeyCode::Left, KeyModifiers::CONTROL), ctrl('k')]);
        assert_eq!(s, "");
        // Replacing the value from outside keeps the cursor at the end.
        s = "abc".into();
        assert_eq!(c.pos(&s), 3);
    }

    #[test]
    fn multiline_lines_and_wrapping() {
        let mut s = String::from("first line\nsecond");
        let mut c = Cursor::default();
        assert!(edit(&mut s, &mut c, &key(KeyCode::Home)) == Edit::Moved);
        assert_eq!(c.pos(&s), 11, "Home goes to the start of the current line");
        assert!(vertical(&s, &mut c, 40, true));
        assert_eq!(c.pos(&s), 0);
        assert!(!vertical(&s, &mut c, 40, true), "no row above the first");
        assert_eq!(wrap("aaa bbb ccc", 6), vec![(0, 4), (4, 8), (8, 11)]);
        assert_eq!(wrap("", 5), vec![(0, 0)]);
        assert_eq!(wrap("a\n\nb", 5), vec![(0, 1), (2, 2), (3, 4)]);
        assert_eq!(wrap("abcdefgh", 3), vec![(0, 3), (3, 6), (6, 8)]);
        // Down from column 2 of the first wrapped row lands in column 2 of the next.
        let s = "aaa bbb ccc".to_string();
        let mut c2 = Cursor::default();
        c2.set(&s, 2);
        assert!(vertical(&s, &mut c2, 6, false));
        assert_eq!(c2.pos(&s), 6);
        let mut top = 0;
        let lines = area(&s, c2, true, 6, Some(1), &mut top);
        assert_eq!((lines.len(), top), (1, 1));
    }

    #[test]
    fn long_single_line_keeps_cursor_visible() {
        let s = "abcdefghijklmnopqrstuvwxyz";
        let mut c = Cursor::default();
        c.set(s, 3);
        let text: String = line(s, c, false, true, 10).iter().map(|sp| sp.content.to_string()).collect();
        assert!(text.contains('d') && text.chars().count() <= 10, "{text}");
        c = Cursor::default();
        let text: String = line(s, c, false, true, 10).iter().map(|sp| sp.content.to_string()).collect();
        assert!(text.starts_with('…') && text.contains('z') && text.chars().count() <= 10, "{text}");
    }
}
