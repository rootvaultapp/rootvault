//! Keyboard layouts for walks like "qwertz", "asdf" or "1qay2wsx".

use std::collections::HashMap;
use std::sync::LazyLock;

/// Where a character sits: the key's position and whether Shift is held.
#[derive(Clone, Copy)]
pub struct Key {
    x: f64,
    y: i32,
    pub shifted: bool,
}

pub struct Layout {
    keys: HashMap<char, Key>,
    /// Number of keys: where a walk can start.
    pub starts: f64,
    /// Average number of neighbours per key.
    pub degree: f64,
}

impl Layout {
    pub fn key(&self, c: char) -> Option<Key> {
        self.keys.get(&c).copied()
    }

    /// Direction from `a` to the neighbouring key `b` (in half-key steps), or `None`
    /// when `b` is not next to `a`.
    pub fn step(a: Key, b: Key) -> Option<(i32, i32)> {
        let (dx, dy) = (b.x - a.x, b.y - a.y);
        let next = match dy.abs() {
            0 => (dx.abs() - 1.0).abs() < 1e-9,
            1 => dx.abs() <= 1.0 + 1e-9,
            _ => false,
        };
        next.then(|| ((dx * 2.0).round() as i32, dy))
    }

    /// Rows as (unshifted, shifted) characters, each row starting at `offset` key widths.
    fn new(rows: &[(&str, &str, f64)]) -> Layout {
        let mut keys = HashMap::new();
        let mut spots = Vec::new();
        for (y, (plain, shift, offset)) in rows.iter().enumerate() {
            let shift: Vec<char> = shift.chars().collect();
            for (i, c) in plain.chars().enumerate() {
                if c == ' ' {
                    continue;
                }
                let (x, y) = (offset + i as f64, y as i32);
                spots.push((x, y));
                keys.entry(c).or_insert(Key { x, y, shifted: false });
                if let Some(&s) = shift.get(i).filter(|s| **s != c && **s != ' ') {
                    keys.entry(s).or_insert(Key { x, y, shifted: true });
                }
            }
        }
        let neighbours: usize = spots
            .iter()
            .map(|&(x, y)| spots.iter().filter(|&&(x2, y2)| Self::step(Key { x, y, shifted: false }, Key { x: x2, y: y2, shifted: false }).is_some()).count())
            .sum();
        Layout { keys, starts: spots.len() as f64, degree: neighbours as f64 / spots.len() as f64 }
    }
}

/// US QWERTY, German QWERTZ and the numeric keypad.
pub static LAYOUTS: LazyLock<[Layout; 3]> = LazyLock::new(|| {
    [
        Layout::new(&[
            ("`1234567890-=", "~!@#$%^&*()_+", 0.0),
            ("qwertyuiop[]\\", "QWERTYUIOP{}|", 1.5),
            ("asdfghjkl;'", "ASDFGHJKL:\"", 1.75),
            ("zxcvbnm,./", "ZXCVBNM<>?", 2.25),
        ]),
        Layout::new(&[
            ("^1234567890ß´", "°!\"§$%&/()=?`", 0.0),
            ("qwertzuiopü+", "QWERTZUIOPÜ*", 1.5),
            ("asdfghjklöä#", "ASDFGHJKLÖÄ'", 1.75),
            ("<yxcvbnm,.-", ">YXCVBNM;:_", 1.25),
        ]),
        Layout::new(&[(" /*-", "", 0.0), ("789+", "", 0.0), ("456", "", 0.0), ("123", "", 0.0), ("0 .", "", 0.0)]),
    ]
});
