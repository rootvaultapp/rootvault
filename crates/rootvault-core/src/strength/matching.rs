//! The estimator for typed passwords: the cheapest description of the password as a
//! row of pieces, each a known pattern (word, keyboard walk, date, ...) or random
//! characters. A random character costs what its character class costs, weighted by
//! how often that class occurs in the password. So the estimate grows by a few bits
//! per typed character, with no caps or thresholds, and a random string scores close
//! to a generator's entropy.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use super::dict::{BOUNDARY, DICT, LETTERS, List};
use super::keyboard::{LAYOUTS, Layout};

/// Patterns are searched in this many characters (the generator's maximum length);
/// the rest counts as random.
const MAX_ANALYZED: usize = 1024;
/// A pattern inside a longer password costs at least 50 guesses: the attacker also has
/// to find where it sits. Keeps short chance hits in random strings from counting.
const MIN_PIECE_BITS: f64 = 5.643_856_189_774_724;
/// Shortest dictionary word inside a longer password.
const MIN_WORD: usize = 3;
const MIN_REVERSED: usize = 4;
const MIN_WORDLIKE: usize = 6;
const MAX_WORDLIKE: usize = 24;
const MIN_WALK: usize = 4;
const MAX_REPEAT_BASE: usize = 32;
const MAX_LEET_VARIANTS: usize = 16;
/// Letters a piece needs before an arbitrary mix of upper and lower case counts:
/// attackers' rules try a few case patterns, and with shorter pieces random strings
/// would be full of chance words in odd case.
const MIN_MIXED_CASE: usize = 5;
/// log2(365): the day of a date.
const DAY_BITS: f64 = 8.511_752_390_224_779;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Common,
    Word,
    Name,
    /// The item's title, username or email.
    Personal,
    /// Pronounceable but in no list.
    WordLike,
    Sequence,
    Repeat,
    Keyboard,
    Date,
}

#[derive(Clone, Copy, Debug)]
struct Piece {
    i: usize,
    j: usize,
    bits: f64,
    kind: Kind,
    leet: bool,
}

pub struct Analysis {
    pub bits: f64,
    /// The pattern that saved the most bits over random characters: its kind, whether
    /// it used l33t substitutions, and whether it is the whole password.
    weakest: Option<(Kind, bool, bool)>,
}

impl Analysis {
    pub fn warning(&self) -> Option<&'static str> {
        let (kind, leet, whole) = self.weakest?;
        if leet && matches!(kind, Kind::Common | Kind::Word | Kind::Name | Kind::WordLike) {
            return Some("Substitutions like @ for a or 0 for o don't make a word much harder to guess.");
        }
        Some(match kind {
            Kind::Common if whole => "This is a commonly used password.",
            Kind::Common => "Contains a commonly used password.",
            Kind::Word if whole => "A single word is easy to guess.",
            Kind::Word => "Dictionary words are easy to guess.",
            Kind::Name => "Names and surnames are easy to guess.",
            Kind::Personal => "Contains the title, username or email of this item.",
            Kind::WordLike => "Pronounceable made-up words are much easier to guess than random characters.",
            Kind::Sequence => "Sequences like abc or 6543 are easy to guess.",
            Kind::Repeat => "Repeats like aaa or abcabc are easy to guess.",
            Kind::Keyboard => "Keyboard patterns like qwertz or asdf are easy to guess.",
            Kind::Date => "Dates and years are easy to guess.",
        })
    }
}

pub fn analyze(password: &str, user_inputs: &[&str]) -> Analysis {
    let t = Text::new(password, user_inputs);
    let mut pieces = Vec::new();
    t.words(&mut pieces);
    t.wordlike(&mut pieces);
    t.sequences(&mut pieces);
    t.walks(&mut pieces);
    t.dates(&mut pieces, this_year());
    let mut by_start: Vec<Vec<Piece>> = vec![Vec::new(); t.m];
    for p in pieces {
        by_start[p.i].push(p);
    }
    for p in t.repeats(&by_start) {
        by_start[p.i].push(p);
    }
    let (bits, chosen) = t.cheapest(0, t.m, t.m == t.n, &by_start);
    let rest: f64 = t.brute[t.m..].iter().sum();
    let weakest = chosen
        .iter()
        .map(|p| (p, t.brute[p.i..p.j].iter().sum::<f64>() - p.bits))
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(p, _)| (p.kind, p.leet, p.i == 0 && p.j == t.n));
    Analysis { bits: bits + rest, weakest }
}

struct Text {
    chars: Vec<char>,
    lower: Vec<char>,
    /// All characters.
    n: usize,
    /// Characters searched for patterns.
    m: usize,
    /// Bits of each character as a random one.
    brute: Vec<f64>,
    /// Words from the title, username and email, ranked by order.
    personal: HashMap<String, f64>,
}

/// Character class and its size. Other scripts are a rough 100.
fn class(c: char) -> (usize, f64) {
    if c.is_ascii_lowercase() {
        (0, 26.0)
    } else if c.is_ascii_uppercase() {
        (1, 26.0)
    } else if c.is_ascii_digit() {
        (2, 10.0)
    } else if c.is_ascii() {
        (3, 33.0)
    } else {
        (4, 100.0)
    }
}

impl Text {
    fn new(password: &str, user_inputs: &[&str]) -> Text {
        let chars: Vec<char> = password.chars().collect();
        let lower = chars.iter().map(|c| c.to_lowercase().next().unwrap_or(*c)).collect();
        let n = chars.len();
        // A random character costs log2(class size) plus log2(n / chars of its class):
        // the attacker has to guess which class sits where. For a random string this
        // sums to about n·log2(all classes), and one more class adds a few bits, not a
        // jump to a bigger alphabet for every character.
        let mut count = [0usize; 5];
        for &c in &chars {
            count[class(c).0] += 1;
        }
        // While the password uses one symbol only, its repeats cost a bit: that is a
        // separator between words ("correct-horse-battery").
        let mut symbols: Vec<char> = Vec::new();
        let brute = chars
            .iter()
            .map(|&c| {
                let (k, size) = class(c);
                let fresh = size.log2() + (n as f64 / count[k] as f64).log2();
                if k == 3 {
                    let separator = symbols == [c];
                    if !symbols.contains(&c) {
                        symbols.push(c);
                    }
                    if separator {
                        return fresh.min(1.0);
                    }
                }
                fresh
            })
            .collect();
        let mut personal = HashMap::new();
        for input in user_inputs {
            let lower = input.to_lowercase();
            for token in std::iter::once(lower.as_str()).chain(lower.split(|c: char| !c.is_alphanumeric())) {
                if token.chars().count() >= MIN_WORD && !personal.contains_key(token) {
                    let rank = personal.len() + 1;
                    personal.insert(token.to_string(), (rank as f64).log2());
                }
            }
        }
        Text { chars, lower, n, m: n.min(MAX_ANALYZED), brute, personal }
    }

    fn lookup(&self, word: &str) -> Option<(f64, Kind)> {
        let personal = self.personal.get(word).map(|&b| (b, Kind::Personal));
        let listed = DICT.get(word).map(|(b, list)| {
            (b, match list {
                List::Passwords => Kind::Common,
                List::Words => Kind::Word,
                List::Names => Kind::Name,
            })
        });
        match (personal, listed) {
            (Some(p), Some(l)) => Some(if p.0 <= l.0 { p } else { l }),
            (p, l) => p.or(l),
        }
    }

    /// Short words only count as the whole password.
    fn long_enough(&self, i: usize, j: usize, min: usize) -> bool {
        j - i >= min || (i == 0 && j == self.n)
    }

    /// Bits for the upper/lower case pattern of the letters in `i..j`: cheap for the
    /// patterns people use, combinatorial for other mixes of longer pieces, `None` for
    /// other mixes of short pieces.
    fn case_bits(&self, i: usize, j: usize) -> Option<f64> {
        let up: Vec<bool> = self.chars[i..j].iter().filter(|c| c.is_alphabetic()).map(|c| c.is_uppercase()).collect();
        let (n, upper) = (up.len(), up.iter().filter(|u| **u).count());
        let rest = |from: usize, to: usize, v: bool| up[from..to].iter().all(|u| *u == v);
        let alternating = up.windows(2).all(|w| w[0] != w[1]);
        Some(if upper == 0 {
            0.0
        } else if up[0] && rest(1, n, false) {
            1.0 // Capitalized
        } else if upper == n {
            1.5 // UPPER
        } else if alternating || up[n - 1] && rest(0, n - 1, false) || !up[0] && rest(1, n, true) {
            3.0 // aLtErNaTiNg, lasT, iNVERTED
        } else if n >= MIN_MIXED_CASE {
            3.0 + (1..=upper.min(n - upper)).map(|k| binom(n, k)).sum::<f64>().log2()
        } else {
            return None;
        })
    }

    /// Bits for which letters in `i..j` were swapped for look-alikes; `decoded` holds
    /// the letters read.
    fn leet_bits(&self, i: usize, decoded: &[char]) -> f64 {
        let mut bits = 0.0;
        let mut done: Vec<char> = Vec::new();
        for (k, &letter) in decoded.iter().enumerate() {
            if self.chars[i + k].is_alphabetic() || done.contains(&letter) {
                continue;
            }
            done.push(letter);
            let at = |subbed: bool| decoded.iter().enumerate().filter(|&(p, &d)| d == letter && self.chars[i + p].is_alphabetic() != subbed).count();
            let (subbed, plain) = (at(true), at(false));
            bits += if plain == 0 { 1.0 } else { (1..=subbed.min(plain)).map(|k| binom(subbed + plain, k)).sum::<f64>().log2() };
        }
        bits
    }

    /// Look-alikes stand in for some letters of a word, not most: at least three real
    /// letters and at most one look-alike per two of them ("p@ssw0rd", "h4ck3r").
    fn plausible_leet(&self, i: usize, j: usize) -> bool {
        let letters = self.chars[i..j].iter().filter(|c| c.is_alphabetic()).count();
        letters >= 3 && 2 * (j - i - letters) <= letters
    }

    fn words(&self, out: &mut Vec<Piece>) {
        let max = DICT.max_len;
        for i in 0..self.m {
            let end = (i + max).min(self.m);
            let mut word = String::new();
            for j in i + 1..=end {
                word.push(self.lower[j - 1]);
                if !self.long_enough(i, j, MIN_WORD) {
                    continue;
                }
                let Some(case) = self.case_bits(i, j) else { continue };
                if let Some((bits, kind)) = self.lookup(&word) {
                    out.push(Piece { i, j, bits: bits + case, kind, leet: false });
                }
                if j - i >= MIN_REVERSED {
                    let rev: String = word.chars().rev().collect();
                    if rev != word
                        && let Some((bits, kind)) = self.lookup(&rev)
                    {
                        out.push(Piece { i, j, bits: bits + 1.0 + case, kind, leet: false });
                    }
                }
            }
            // The same with look-alikes read as letters: "p@ssw0rd".
            let mut variants: Vec<Vec<char>> = vec![Vec::new()];
            let mut subbed = false;
            for j in i + 1..=end {
                let c = self.chars[j - 1];
                if c.is_alphabetic() {
                    variants.iter_mut().for_each(|v| v.push(self.lower[j - 1]));
                } else {
                    let opts = leet(c);
                    if opts.is_empty() || variants.len() * opts.len() > MAX_LEET_VARIANTS {
                        break;
                    }
                    subbed = true;
                    variants = variants.iter().flat_map(|v| opts.iter().map(move |&o| [v.as_slice(), &[o]].concat())).collect();
                }
                if !subbed || !self.long_enough(i, j, MIN_WORD) || !self.plausible_leet(i, j) {
                    continue;
                }
                let Some(case) = self.case_bits(i, j) else { continue };
                for v in &variants {
                    if let Some((bits, kind)) = self.lookup(&v.iter().collect::<String>()) {
                        out.push(Piece { i, j, bits: bits + case + self.leet_bits(i, v), kind, leet: true });
                    }
                }
            }
        }
    }

    /// Pronounceable pieces, priced by the letter model.
    fn wordlike(&self, out: &mut Vec<Piece>) {
        let model = &*LETTERS;
        for i in 0..self.m {
            let (mut a, mut b) = (BOUNDARY, BOUNDARY);
            let mut bits = 0.0;
            let mut decoded = Vec::new();
            let mut subbed = false;
            for j in i + 1..=(i + MAX_WORDLIKE).min(self.m) {
                let letter = match self.lower[j - 1] {
                    c if c.is_ascii_lowercase() => c,
                    _ => match leet(self.chars[j - 1]).first() {
                        Some(&c) => {
                            subbed = true;
                            c
                        }
                        None => break,
                    },
                };
                let x = usize::from(letter as u8 - b'a');
                bits += model.step(a, b, x);
                (a, b) = (b, x);
                decoded.push(letter);
                if j - i >= MIN_WORDLIKE
                    && (!subbed || self.plausible_leet(i, j))
                    && let Some(case) = self.case_bits(i, j)
                {
                    let leet_bits = if subbed { self.leet_bits(i, &decoded) } else { 0.0 };
                    let total = bits + model.step(a, b, BOUNDARY) + case + leet_bits;
                    out.push(Piece { i, j, bits: total, kind: Kind::WordLike, leet: subbed });
                }
            }
        }
    }

    /// Runs with a constant step: "abcd", "13579", "zyx".
    fn sequences(&self, out: &mut Vec<Piece>) {
        let class = |c: char| class(c).0;
        for i in 0..self.m.saturating_sub(2) {
            let (c0, c1) = (self.chars[i], self.chars[i + 1]);
            let k = class(c0);
            let d = c1 as i64 - c0 as i64;
            if k > 2 || class(c1) != k || d == 0 || d.abs() > 5 {
                continue;
            }
            let start = if "aAzZ019".contains(c0) {
                2.0
            } else if k == 2 {
                10f64.log2()
            } else {
                26f64.log2()
            };
            let extra = f64::from(u8::from(d < 0)) + f64::from(u8::from(d.abs() > 1));
            let mut j = i + 2;
            while j < self.m && class(self.chars[j]) == k && self.chars[j] as i64 - self.chars[j - 1] as i64 == d {
                j += 1;
                out.push(Piece { i, j, bits: start + ((j - i) as f64).log2() + extra, kind: Kind::Sequence, leet: false });
            }
        }
    }

    /// Repeated blocks: "aaaa", "abcabc", "pass1pass1". The block is priced on its own.
    fn repeats(&self, by_start: &[Vec<Piece>]) -> Vec<Piece> {
        let mut out = Vec::new();
        for i in 0..self.m {
            // Block lengths found here; their multiples are the same repeat.
            let mut periods: Vec<usize> = Vec::new();
            for len in 1..=MAX_REPEAT_BASE.min((self.m - i) / 2) {
                let block = &self.chars[i..i + len];
                if periods.iter().any(|p| len % p == 0) || block != &self.chars[i + len..i + 2 * len] {
                    continue;
                }
                periods.push(len);
                let base = if len == 1 { self.brute[i] } else { self.cheapest(i, i + len, true, by_start).0 };
                let mut reps = 2;
                loop {
                    let j = i + len * reps;
                    if j - i >= 3 {
                        out.push(Piece { i, j, bits: base + (reps as f64).log2(), kind: Kind::Repeat, leet: false });
                    }
                    if j + len > self.m || &self.chars[j..j + len] != block {
                        break;
                    }
                    reps += 1;
                }
            }
        }
        out
    }

    /// Walks over neighbouring keys, priced as in zxcvbn: start key, length, turns and
    /// how the Shift key was used.
    fn walks(&self, out: &mut Vec<Piece>) {
        for layout in LAYOUTS.iter() {
            let mut costs = WalkCosts::new(layout);
            for i in 0..self.m {
                let Some(mut prev) = layout.key(self.chars[i]) else { continue };
                let first_shifted = prev.shifted;
                let (mut shifted, mut turns, mut dir) = (usize::from(first_shifted), 0, None);
                for j in i + 1..self.m {
                    let Some(key) = layout.key(self.chars[j]) else { break };
                    let Some(d) = Layout::step(prev, key) else { break };
                    if dir != Some(d) {
                        turns += 1;
                        dir = Some(d);
                    }
                    shifted += usize::from(key.shifted);
                    prev = key;
                    let len = j + 1 - i;
                    // Beyond this point a mixed Shift pattern can never become eligible again.
                    if shifted != 0 && shifted != len && !(shifted == 1 && first_shifted) {
                        break;
                    }
                    if len >= MIN_WALK {
                        let shift_bits = if shifted == 0 { 0.0 } else if shifted == len { 1.0 } else { (len as f64).log2() };
                        out.push(Piece { i, j: j + 1, bits: costs.bits(len, turns) + shift_bits, kind: Kind::Keyboard, leet: false });
                    }
                }
            }
        }
    }

    /// Years (1900 to 2099) and dates like "12.05.1990", "1990-05-12" or "120590".
    fn dates(&self, out: &mut Vec<Piece>, now: i64) {
        let digits = |a: usize, b: usize| self.chars[a..b].iter().all(char::is_ascii_digit);
        let num = |a: usize, b: usize| self.chars[a..b].iter().fold(0i64, |acc, c| acc * 10 + i64::from(c.to_digit(10).unwrap_or(0)));
        let span = |y: i64| ((y - now).abs().max(20) as f64).log2();
        let mut push = |i, j, bits| out.push(Piece { i, j, bits, kind: Kind::Date, leet: false });
        for i in 0..self.m.saturating_sub(3) {
            let y = num(i, i + 4);
            if digits(i, i + 4) && (1900..=2099).contains(&y) {
                push(i, i + 4, span(y));
            }
        }
        // Without separators, 6 to 8 digits: where the parts split, by length (as
        // zxcvbn). Shorter digit runs are mostly not dates.
        const SPLITS: [&[(usize, usize)]; 3] = [&[(1, 2), (2, 4), (4, 5)], &[(1, 3), (2, 3), (4, 5), (4, 6)], &[(2, 4), (4, 6)]];
        for i in 0..self.m {
            for len in 6..=8 {
                let j = i + len;
                if j > self.m || !digits(i, j) {
                    break;
                }
                let year = SPLITS[len - 6].iter().find_map(|&(k, l)| dmy((num(i, i + k), k), (num(i + k, i + l), l - k), (num(i + l, j), len - l)));
                if let Some(y) = year {
                    push(i, j, DAY_BITS + span(y));
                }
            }
        }
        // With the same separator twice: 1-4 digits, 1-2 digits, 1-4 digits.
        for i in 0..self.m {
            for a in 1..=4 {
                let s1 = i + a;
                if s1 >= self.m || !digits(i, s1) {
                    break;
                }
                let sep = self.chars[s1];
                if !" -/\\_.".contains(sep) {
                    continue;
                }
                for b in 1..=2 {
                    let s2 = s1 + 1 + b;
                    if s2 >= self.m || !digits(s1 + 1, s2) {
                        break;
                    }
                    if self.chars[s2] != sep {
                        continue;
                    }
                    for c in 1..=4 {
                        let j = s2 + 1 + c;
                        if j > self.m || !digits(s2 + 1, j) {
                            break;
                        }
                        if let Some(y) = dmy((num(i, s1), a), (num(s1 + 1, s2), b), (num(s2 + 1, j), c)) {
                            push(i, j, DAY_BITS + span(y) + 2.0);
                        }
                    }
                }
            }
        }
    }

    /// Cheapest description of `a..b`: random characters and pieces from `by_start`.
    /// `whole`: `a..b` is everything there is, so a piece covering it needs no minimum.
    ///
    /// A piece that follows random characters also costs its position, log2 of the
    /// length: "x7Fz" + "feel" + "Q2" is only cheaper for an attacker who knows where
    /// the word sits. A piece at the start, right after another piece, or after up to
    /// two digits or symbols behind one ("correct-horse", "horse7-battery") is where
    /// people put words anyway.
    fn cheapest(&self, a: usize, b: usize, whole: bool, by_start: &[Vec<Piece>]) -> (f64, Vec<Piece>) {
        // States after a position: at the start or right after a piece; one or two
        // digits or symbols behind a piece; inside random characters.
        const ANCHORED: usize = 0;
        const GAP1: usize = 1;
        const GAP2: usize = 2;
        const LOOSE: usize = 3;
        let len = b - a;
        let position = (self.n.max(2) as f64).log2();
        let mut best = vec![[f64::INFINITY; 4]; len + 1];
        // Where each state was reached from: offset, state, piece (None = one character).
        let mut back: Vec<[(usize, usize, Option<Piece>); 4]> = vec![[(0, 0, None); 4]; len + 1];
        best[0][ANCHORED] = 0.0;
        for s in 0..len {
            for st in [ANCHORED, GAP1, GAP2, LOOSE] {
                let here = best[s][st];
                if !here.is_finite() {
                    continue;
                }
                let gap = matches!(class(self.chars[a + s]).0, 2 | 3);
                let next = match st {
                    ANCHORED if gap => GAP1,
                    GAP1 if gap => GAP2,
                    _ => LOOSE,
                };
                if here + self.brute[a + s] < best[s + 1][next] {
                    best[s + 1][next] = here + self.brute[a + s];
                    back[s + 1][next] = (s, st, None);
                }
                for p in by_start[a + s].iter().filter(|p| p.j <= b) {
                    let mut bits = if whole && p.i == a && p.j == b { p.bits } else { p.bits.max(MIN_PIECE_BITS) };
                    if st == LOOSE {
                        bits += position;
                    }
                    let e = p.j - a;
                    if here + bits < best[e][ANCHORED] {
                        best[e][ANCHORED] = here + bits;
                        back[e][ANCHORED] = (s, st, Some(*p));
                    }
                }
            }
        }
        let mut st = (0..4).min_by(|&x, &y| best[len][x].total_cmp(&best[len][y])).unwrap_or(ANCHORED);
        let total = best[len][st];
        let mut chosen = Vec::new();
        let mut e = len;
        while e > 0 {
            let (from, from_st, piece) = back[e][st];
            chosen.extend(piece);
            (e, st) = (from, from_st);
        }
        (total, chosen)
    }
}

/// Letters a look-alike character can stand for.
fn leet(c: char) -> &'static [char] {
    match c {
        '4' | '@' => &['a'],
        '8' => &['b'],
        '(' | '{' | '[' | '<' => &['c'],
        '3' => &['e'],
        '6' | '9' => &['g'],
        '1' | '|' => &['i', 'l'],
        '!' => &['i'],
        '0' => &['o'],
        '$' | '5' => &['s'],
        '7' | '+' => &['t'],
        '%' => &['x'],
        '2' => &['z'],
        _ => &[],
    }
}

fn binom(n: usize, k: usize) -> f64 {
    if k > n { 0.0 } else { (0..k).fold(1.0, |acc, i| acc * (n - i) as f64 / (i + 1) as f64) }
}

/// Log2 of the partial sums of weighted binomial coefficients. Summing the old
/// walk formula across lengths first gives starts * (sum(C(len, t) * degree^t)
/// for t = 0..=turns, less degree^t for each t. The omitted terms correspond
/// to walks too short to have t turns, plus the t = 0 term).
struct WalkCosts {
    rows: Vec<Vec<f64>>,
    start_bits: f64,
    degree_bits: f64,
    excluded_bits: Vec<f64>,
}

impl WalkCosts {
    fn new(layout: &Layout) -> Self {
        Self {
            rows: Vec::new(),
            start_bits: layout.starts.log2(),
            degree_bits: layout.degree.log2(),
            excluded_bits: Vec::new(),
        }
    }

    fn bits(&mut self, len: usize, turns: usize) -> f64 {
        if turns == 1 {
            return self.start_bits + self.degree_bits + ((len - 1) as f64).log2();
        }
        // Pascal's identity, in log space to keep long walks finite.
        if self.rows.is_empty() {
            self.rows.push(vec![0.0]);
            self.excluded_bits.push(0.0);
        }
        while self.rows.len() <= len {
            let prev = self.rows.last().unwrap();
            let mut row = Vec::with_capacity(prev.len() + 1);
            row.push(0.0);
            for (k, &lower) in prev.iter().enumerate() {
                let a = prev.get(k + 1).copied().unwrap_or(lower);
                let b = lower + self.degree_bits;
                row.push(log_add(a, b));
            }
            self.rows.push(row);
        }
        while self.excluded_bits.len() <= turns {
            let exponent = self.excluded_bits.len() as f64 * self.degree_bits;
            self.excluded_bits.push(log_add(*self.excluded_bits.last().unwrap(), exponent));
        }
        let sum = self.rows[len][turns];
        self.start_bits + sum + (1.0 - (self.excluded_bits[turns] - sum).exp2()).log2()
    }
}

fn log_add(a: f64, b: f64) -> f64 {
    a.max(b) + (1.0 + (-(a - b).abs()).exp2()).log2()
}

/// The year, if the three numbers (value, digit count) read as day, month and year in
/// some order with the year first or last.
fn dmy(p: (i64, usize), q: (i64, usize), r: (i64, usize)) -> Option<i64> {
    let valid = |d: i64, m: i64| (1..=31).contains(&d) && (1..=12).contains(&m);
    [(r, p, q), (p, q, r)].into_iter().find_map(|(year, x, z)| {
        let y = match year.1 {
            4 if (1000..=2099).contains(&year.0) => year.0,
            2 if year.0 > 50 => 1900 + year.0,
            2 => 2000 + year.0,
            _ => return None,
        };
        (x.1 <= 2 && z.1 <= 2 && (valid(x.0, z.0) || valid(z.0, x.0))).then_some(y)
    })
}

fn this_year() -> i64 {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    1970 + (secs / 31_556_952) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_cost_matches_the_original_sum() {
        for layout in LAYOUTS.iter() {
            let mut costs = WalkCosts::new(layout);
            for len in MIN_WALK..=40 {
                for turns in 1..len {
                    let guesses: f64 = (2..=len)
                        .flat_map(|i| (1..=turns.min(i - 1)).map(move |t| (i, t)))
                        .map(|(i, t)| binom(i - 1, t - 1) * layout.starts * layout.degree.powi(t as i32))
                        .sum();
                    assert!((costs.bits(len, turns) - guesses.log2()).abs() < 1e-10);
                }
            }
            assert!(costs.bits(MAX_ANALYZED, MAX_ANALYZED - 1).is_finite());
        }
    }
}
