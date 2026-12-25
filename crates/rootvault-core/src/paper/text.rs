//! The characters on a paper backup: base32 for the QR code, lines with a check character
//! for typing, and the one-time key (format.md §12.1).

use zeroize::Zeroizing;

use crate::crypto;
use crate::error::{Error, Result};

/// Crockford's base32: no I, L, O and U, which are easily misread.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Bytes and characters per typed line: 24 characters of data and one to check them.
pub const LINE_BYTES: usize = 15;
pub const LINE_CHARS: usize = 25;
/// The one-time key: 19 random characters (95 bits) and one to check them.
pub const KEY_CHARS: usize = 20;

fn digit(c: char) -> Option<u8> {
    let c = match c.to_ascii_uppercase() {
        'O' => '0',
        'I' | 'L' => '1',
        'U' => 'V',
        c => c,
    };
    ALPHABET.iter().position(|a| char::from(*a) == c).map(|p| p as u8)
}

fn letter(d: u8) -> char {
    char::from(ALPHABET[usize::from(d & 31)])
}

/// The characters that count: separators people type or a scan adds are dropped.
fn digits(text: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(text.len()));
    for c in text.chars().filter(|c| !c.is_whitespace() && !matches!(c, '-' | '–' | '—' | '.' | '_' | '·')) {
        out.push(digit(c).ok_or_else(|| Error::invalid(format!("{c:?} never appears in a backup code")))?);
    }
    Ok(out)
}

fn to_digits(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() * 8 / 5 + 1));
    let (mut acc, mut bits) = (0u16, 0);
    for b in bytes {
        acc = acc << 8 | u16::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push((acc >> bits) as u8 & 31);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push((acc << (5 - bits)) as u8 & 31);
    }
    out
}

fn from_digits(digits: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(digits.len() * 5 / 8);
    let (mut acc, mut bits) = (0u16, 0);
    for d in digits {
        acc = acc << 5 | u16::from(*d);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    // One value has one encoding: no spare character, no spare bits set.
    if bits >= 5 || acc != 0 {
        return Err(Error::Format("damaged backup code".into()));
    }
    Ok(out)
}

pub fn b32(bytes: &[u8]) -> String {
    to_digits(bytes).iter().map(|d| letter(*d)).collect()
}

pub fn unb32(text: &str) -> Result<Vec<u8>> {
    from_digits(&digits(text)?)
}

/// Multiply by x in GF(32) = GF(2)[x] / (x^5 + x^2 + 1).
fn times_x(d: u8) -> u8 {
    ((d << 1) ^ ((d >> 4) * 0x25)) & 31
}

/// Finds every single wrong character, every swap of two characters and, through
/// `start`, two lines in the wrong order.
fn check(digits: &[u8], start: u8) -> u8 {
    times_x(digits.iter().fold(start & 31, |acc, d| times_x(acc) ^ d))
}

/// `block` (a multiple of [`LINE_BYTES`]) as lines of five groups of five characters.
pub fn lines(block: &[u8]) -> Vec<String> {
    debug_assert!(block.len().is_multiple_of(LINE_BYTES));
    block
        .chunks(LINE_BYTES)
        .enumerate()
        .map(|(n, part)| {
            let mut d = to_digits(part);
            let c = check(&d, n as u8 + 1);
            d.push(c);
            d.chunks(5).map(|g| g.iter().map(|x| letter(*x)).collect::<String>()).collect::<Vec<_>>().join(" ")
        })
        .collect()
}

/// Typed text cut into code lines, each still with its check character. Text without
/// line breaks is cut by length.
pub fn split_lines(text: &str) -> Result<Vec<Zeroizing<Vec<u8>>>> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let d = digits(raw)?;
        if d.is_empty() {
            continue;
        }
        if !d.len().is_multiple_of(LINE_CHARS) {
            return Err(Error::invalid(format!("line {} has {} characters; each line of the code has {LINE_CHARS}", out.len() + 1, d.len() % LINE_CHARS)));
        }
        out.extend(d.chunks(LINE_CHARS).map(|l| Zeroizing::new(l.to_vec())));
    }
    Ok(out)
}

/// How many characters the last line is short of a full one, and the text before it; `None`
/// when it is full or there is none.
pub fn open_line(text: &str) -> Result<Option<(&str, usize)>> {
    let last = text.trim_end().rfind('\n').map_or(0, |i| i + 1);
    let n = digits(&text[last..])?.len() % LINE_CHARS;
    Ok((n > 0).then_some((&text[..last], n)))
}

/// The bytes of one line, the `n`th (from 0) of its block; `None` when the check
/// character does not fit.
pub fn line_bytes(line: &[u8], n: usize) -> Option<Vec<u8>> {
    let (last, d) = line.split_last()?;
    if line.len() != LINE_CHARS || check(d, n as u8 + 1) != *last {
        return None;
    }
    from_digits(d).ok()
}

/// A new one-time key, `XXXX-XXXX-XXXX-XXXX-XXXX`.
pub fn new_key() -> Zeroizing<String> {
    // 256 is a multiple of 32: every character is equally likely.
    let random = Zeroizing::new(crypto::random::<{ KEY_CHARS - 1 }>());
    let mut d = Zeroizing::new(random.iter().map(|b| b & 31).collect::<Vec<u8>>());
    let c = check(&d, 0);
    d.push(c);
    let mut out = Zeroizing::new(String::with_capacity(KEY_CHARS + 4));
    for (i, x) in d.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(letter(*x));
    }
    out
}

/// A typed one-time key in the form that goes into the key derivation: capital letters
/// without separators.
pub fn normalize_key(typed: &str) -> Result<Zeroizing<String>> {
    let d = digits(typed)?;
    if d.len() != KEY_CHARS {
        return Err(Error::invalid(format!("the key has {KEY_CHARS} characters, these are {}", d.len())));
    }
    if check(&d[..KEY_CHARS - 1], 0) != d[KEY_CHARS - 1] {
        return Err(Error::invalid("there is a mistake in the key; compare it character by character"));
    }
    Ok(Zeroizing::new(d.iter().map(|x| letter(*x)).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32() {
        for n in 0..40 {
            let b: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(unb32(&b32(&b)).unwrap(), b);
        }
        assert_eq!(b32(b"\xff\x00"), "ZW00");
        assert_eq!(unb32("zwoo").unwrap(), b"\xff\x00");
        assert!(unb32("ZW01").is_err(), "spare bits");
        assert!(unb32("ZW0").is_err(), "spare character");
        assert!(unb32("ZW0!").is_err());
    }

    #[test]
    fn lines_find_mistakes() {
        let block: Vec<u8> = (0..90).map(|i| (i * 91 + 5) as u8).collect();
        let l = lines(&block);
        assert_eq!(l.len(), 6);
        assert_eq!(l[0].len(), 29);
        let typed = split_lines(&l.join("\n").to_lowercase()).unwrap();
        assert_eq!(typed.len(), 6);
        let back: Vec<u8> = typed.iter().enumerate().flat_map(|(n, t)| line_bytes(t, n).unwrap()).collect();
        assert_eq!(back, block);
        assert_eq!(split_lines(&l.concat()).unwrap(), typed, "without line breaks");
        // Every single wrong character, every swap of two, and swapped lines.
        for i in 0..LINE_CHARS {
            for wrong in 0..32 {
                let mut t = typed[2].to_vec();
                if t[i] != wrong {
                    t[i] = wrong;
                    assert!(line_bytes(&t, 2).is_none());
                }
            }
            for j in 0..i {
                let mut t = typed[2].to_vec();
                if t[i] != t[j] {
                    t.swap(i, j);
                    assert!(line_bytes(&t, 2).is_none(), "{i} {j}");
                }
            }
        }
        assert!((0..9).filter(|n| *n != 2).all(|n| line_bytes(&typed[2], n).is_none()));
        assert!(split_lines("ABCDE").unwrap_err().to_string().contains("line 1 has 5"));
    }

    #[test]
    fn one_time_key() {
        let k = new_key();
        assert_eq!(k.len(), 24);
        let n = normalize_key(&k).unwrap();
        assert_eq!(*n, k.replace('-', ""));
        assert_eq!(normalize_key(&k.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l")).unwrap(), n);
        assert!(normalize_key(&k[..23]).unwrap_err().to_string().contains("20 characters"));
        let other = if k.starts_with('A') { "B" } else { "A" };
        assert!(normalize_key(&format!("{other}{}", &k[1..])).unwrap_err().to_string().contains("mistake"));
        assert_ne!(*new_key(), *k);
    }
}
