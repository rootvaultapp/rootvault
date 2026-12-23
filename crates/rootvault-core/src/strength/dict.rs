//! Ranked word lists and the letter model behind dictionary and word-like matches.

use std::collections::HashMap;
use std::sync::LazyLock;

/// Which kind of list a word came from; it picks the warning shown for the match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    /// Leaked passwords, most common first.
    Passwords,
    /// English words (Wikipedia, TV and film subtitles, the EFF dice lists).
    Words,
    /// First names and surnames.
    Names,
}

/// Lists ranked by frequency: a word of rank `r` costs `log2(r)` bits. The frequency
/// lists come from zxcvbn (see `data/README.md`).
const RANKED: [(&str, List); 6] = [
    (include_str!("../../data/strength/passwords.txt"), List::Passwords),
    (include_str!("../../data/strength/english.txt"), List::Words),
    (include_str!("../../data/strength/tv_film.txt"), List::Words),
    (include_str!("../../data/strength/female_names.txt"), List::Names),
    (include_str!("../../data/strength/male_names.txt"), List::Names),
    (include_str!("../../data/strength/surnames.txt"), List::Names),
];

/// Lists without an order, where every word is equally likely: the passphrase
/// generator's dice lists. A word costs `log2(list size)` bits, so a typed or edited
/// passphrase scores close to the generator's entropy.
const UNIFORM: [&str; 2] = [include_str!("../../data/eff_large_words.txt"), include_str!("../../data/eff_short_words.txt")];

pub struct Dict {
    words: HashMap<&'static str, (f64, List)>,
    /// Length of the longest word in characters.
    pub max_len: usize,
}

impl Dict {
    /// Bits and list of the cheapest entry for a lowercase word.
    pub fn get(&self, word: &str) -> Option<(f64, List)> {
        self.words.get(word).copied()
    }
}

pub static DICT: LazyLock<Dict> = LazyLock::new(|| {
    let mut words: HashMap<&'static str, (f64, List)> = HashMap::with_capacity(100_000);
    let mut add = |w: &'static str, bits: f64, list: List| {
        let e = words.entry(w).or_insert((bits, list));
        if bits < e.0 {
            *e = (bits, list);
        }
    };
    for (text, list) in RANKED {
        for (i, w) in text.lines().filter(|w| !w.is_empty()).enumerate() {
            add(w, ((i + 1) as f64).log2(), list);
        }
    }
    for text in UNIFORM {
        let n = text.lines().filter(|w| !w.is_empty()).count();
        for w in text.lines().filter(|w| !w.is_empty()) {
            add(w, (n as f64).log2(), List::Words);
        }
    }
    let max_len = words.keys().map(|w| w.chars().count()).max().unwrap_or(0);
    Dict { words, max_len }
});

/// Letter trigram model of English words and names, for made-up but pronounceable
/// pieces ("troubador", "rootvault") that are in no list. Attackers generate such
/// candidates with Markov models too, so they cost far fewer bits than random letters.
pub struct Letters {
    /// `cost[(a * 27 + b) * 27 + c]` = bits for letter `c` after `a b`; index 26 is
    /// the word boundary.
    cost: Vec<f64>,
}

pub const BOUNDARY: usize = 26;

impl Letters {
    /// Bits for `c` after the two previous symbols `a b`.
    pub fn step(&self, a: usize, b: usize, c: usize) -> f64 {
        self.cost[(a * 27 + b) * 27 + c]
    }
}

pub static LETTERS: LazyLock<Letters> = LazyLock::new(|| {
    let mut tri = vec![0u32; 27 * 27 * 27];
    let mut bi = vec![0u32; 27 * 27];
    let mut uni = [0u32; 27];
    for (text, list) in RANKED {
        if list == List::Passwords {
            continue;
        }
        for w in text.lines() {
            if w.is_empty() || !w.bytes().all(|b| b.is_ascii_lowercase()) {
                continue;
            }
            let mut ctx = [BOUNDARY, BOUNDARY];
            for c in w.bytes().map(|b| usize::from(b - b'a')).chain([BOUNDARY]) {
                tri[(ctx[0] * 27 + ctx[1]) * 27 + c] += 1;
                bi[ctx[1] * 27 + c] += 1;
                uni[c] += 1;
                ctx = [ctx[1], c];
            }
        }
    }
    // Interpolated estimate; the uniform share keeps unseen trigrams finite.
    const L3: f64 = 0.6;
    const L2: f64 = 0.25;
    const L1: f64 = 0.1;
    const L0: f64 = 0.05;
    let uni_total: u32 = uni.iter().sum();
    let mut cost = vec![0.0; 27 * 27 * 27];
    for a in 0..27 {
        for b in 0..27 {
            let tri_total: u32 = (0..27).map(|c| tri[(a * 27 + b) * 27 + c]).sum();
            let bi_total: u32 = (0..27).map(|c| bi[b * 27 + c]).sum();
            for c in 0..27 {
                let ratio = |n: u32, d: u32| if d == 0 { 0.0 } else { f64::from(n) / f64::from(d) };
                let p = L3 * ratio(tri[(a * 27 + b) * 27 + c], tri_total)
                    + L2 * ratio(bi[b * 27 + c], bi_total)
                    + L1 * ratio(uni[c], uni_total)
                    + L0 / 27.0;
                cost[(a * 27 + b) * 27 + c] = -p.log2();
            }
        }
    }
    Letters { cost }
});
