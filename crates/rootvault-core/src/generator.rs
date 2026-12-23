//! Password, passphrase, username and email generator (README "Credential Generator").

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&*+-.:;=?@^_~";
const AMBIGUOUS: &str = "Il1O0o";

static EFF_LARGE: &str = include_str!("../data/eff_large_words.txt");
static EFF_SHORT: &str = include_str!("../data/eff_short_words.txt");
static ADJECTIVES: &str = include_str!("../data/adjectives.txt");
static NOUNS: &str = include_str!("../data/nouns.txt");

/// Uniform random integer in `0..n` (rejection sampling).
pub fn uniform(n: u32) -> u32 {
    assert!(n > 0);
    let zone = u32::MAX - (u32::MAX % n);
    loop {
        let v = u32::from_le_bytes(crate::crypto::random::<4>());
        if v < zone {
            return v % n;
        }
    }
}

/// Longest password and longest run of username digits. Only a guard against a value
/// that would hang the device or exhaust its memory (a mistyped CLI argument); no site
/// takes passwords anywhere near this long.
pub const MAX_LENGTH: usize = 1024;

/// One of the password character sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CharSet {
    Lower,
    Upper,
    Digits,
    Symbols,
}

impl CharSet {
    pub const ALL: [CharSet; 4] = [CharSet::Lower, CharSet::Upper, CharSet::Digits, CharSet::Symbols];

    fn chars(self) -> &'static str {
        match self {
            CharSet::Lower => LOWER,
            CharSet::Upper => UPPER,
            CharSet::Digits => DIGITS,
            CharSet::Symbols => SYMBOLS,
        }
    }

    /// Short name for descriptions: "a-z", "A-Z", "0-9", "symbols".
    pub fn short(self) -> &'static str {
        match self {
            CharSet::Lower => "a-z",
            CharSet::Upper => "A-Z",
            CharSet::Digits => "0-9",
            CharSet::Symbols => "symbols",
        }
    }
}

/// How a character set takes part in a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetRule {
    Off,
    /// In the pool, at least `min_each` times.
    On,
    /// Exactly this many times (for a site that wants "exactly one special character").
    Exactly(usize),
}

/// Character sets that appear an exact number of times instead of at least `min_each`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactCounts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lower: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upper: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digits: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbols: Option<usize>,
}

impl ExactCounts {
    pub fn is_none(&self) -> bool {
        *self == ExactCounts::default()
    }

    fn slot(&mut self, set: CharSet) -> &mut Option<usize> {
        match set {
            CharSet::Lower => &mut self.lower,
            CharSet::Upper => &mut self.upper,
            CharSet::Digits => &mut self.digits,
            CharSet::Symbols => &mut self.symbols,
        }
    }

    pub fn get(&self, set: CharSet) -> Option<usize> {
        match set {
            CharSet::Lower => self.lower,
            CharSet::Upper => self.upper,
            CharSet::Digits => self.digits,
            CharSet::Symbols => self.symbols,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordOptions {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Minimum number of characters from each enabled set that has no exact count.
    pub min_each: usize,
    pub avoid_ambiguous: bool,
    /// Enabled sets that appear exactly this many times. Left out of the stored preset
    /// when unused, so presets without exact counts keep their old form.
    #[serde(default, skip_serializing_if = "ExactCounts::is_none")]
    pub exact: ExactCounts,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        PasswordOptions {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
            min_each: 1,
            avoid_ambiguous: false,
            exact: ExactCounts::default(),
        }
    }
}

impl PasswordOptions {
    fn enabled(&mut self, set: CharSet) -> &mut bool {
        match set {
            CharSet::Lower => &mut self.lower,
            CharSet::Upper => &mut self.upper,
            CharSet::Digits => &mut self.digits,
            CharSet::Symbols => &mut self.symbols,
        }
    }

    pub fn rule(&self, set: CharSet) -> SetRule {
        let on = match set {
            CharSet::Lower => self.lower,
            CharSet::Upper => self.upper,
            CharSet::Digits => self.digits,
            CharSet::Symbols => self.symbols,
        };
        match (on, self.exact.get(set)) {
            (false, _) => SetRule::Off,
            (true, None) => SetRule::On,
            (true, Some(n)) => SetRule::Exactly(n),
        }
    }

    pub fn set_rule(&mut self, set: CharSet, rule: SetRule) {
        *self.enabled(set) = rule != SetRule::Off;
        *self.exact.slot(set) = match rule {
            SetRule::Exactly(n) => Some(n),
            _ => None,
        };
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub number: bool,
    pub short_words: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        PassphraseOptions {
            words: 6,
            separator: "-".into(),
            capitalize: false,
            number: false,
            short_words: false,
        }
    }
}

pub struct Generated {
    pub value: Zeroizing<String>,
    /// Entropy of the generator in bits.
    pub entropy_bits: f64,
}

/// One enabled set: its characters and how often it may appear.
struct Part {
    chars: Vec<char>,
    min: usize,
    max: usize,
}

/// The sets of a password and how often each appears; errors name what cannot work.
fn parts(o: &PasswordOptions) -> Result<Vec<Part>> {
    if o.length == 0 || o.length > MAX_LENGTH {
        return Err(Error::invalid(format!("length must be between 1 and {MAX_LENGTH}")));
    }
    let rules: Vec<(CharSet, SetRule)> = CharSet::ALL.into_iter().map(|s| (s, o.rule(s))).filter(|(_, r)| *r != SetRule::Off).collect();
    if rules.is_empty() {
        return Err(Error::invalid("enable at least one character set"));
    }
    let exact: usize = rules.iter().map(|(_, r)| if let SetRule::Exactly(n) = r { *n } else { 0 }).fold(0, usize::saturating_add);
    let free = rules.iter().filter(|(_, r)| *r == SetRule::On).count();
    if exact > o.length {
        return Err(Error::invalid(format!("the exact counts add up to {exact} characters, more than the length of {}", o.length)));
    }
    if free == 0 && exact != o.length {
        return Err(Error::invalid(format!("every set has an exact count, so the length must be {exact}")));
    }
    // A password too short for every minimum gets as many of each set as fit (none
    // for fewer characters than sets), so any length from 1 works.
    let rest = o.length - exact;
    let min_each = if free == 0 { 0 } else { o.min_each.min(rest / free) };
    let parts: Vec<Part> = rules
        .into_iter()
        .map(|(set, rule)| {
            let chars: Vec<char> = set.chars().chars().filter(|c| !(o.avoid_ambiguous && AMBIGUOUS.contains(*c))).collect();
            let (min, max) = match rule {
                SetRule::Exactly(n) => (n, n),
                _ => (min_each, o.length),
            };
            Part { chars, min, max }
        })
        .collect();
    Ok(parts)
}

/// `ln(a + b)` from `ln a` and `ln b`.
fn ln_add(a: f64, b: f64) -> f64 {
    if a == f64::NEG_INFINITY {
        return b;
    }
    if b == f64::NEG_INFINITY {
        return a;
    }
    let m = a.max(b);
    m + ((a - m).exp() + (b - m).exp()).ln()
}

/// Counts of passwords by how many characters each set gets, in log space (the numbers
/// overflow f64 otherwise). A password with `c_i` characters of set `i` can be written in
/// `length! · Π n_i^c_i / c_i!` ways; `tail[i][t]` is ln of `Σ Π_(j ≥ i) n_j^c_j / c_j!`
/// over the counts of sets `i..` that add up to `t`.
struct Counts {
    ln_fact: Vec<f64>,
    tail: Vec<Vec<f64>>,
}

impl Counts {
    fn new(parts: &[Part], length: usize) -> Counts {
        let ln_fact: Vec<f64> = std::iter::once(0.0)
            .chain((1..=length).scan(0.0, |acc, i| {
                *acc += (i as f64).ln();
                Some(*acc)
            }))
            .collect();
        let mut tail = vec![vec![f64::NEG_INFINITY; length + 1]; parts.len() + 1];
        tail[parts.len()][0] = 0.0;
        for (i, p) in parts.iter().enumerate().rev() {
            let ln_n = (p.chars.len() as f64).ln();
            for t in 0..=length {
                let mut acc = f64::NEG_INFINITY;
                for c in p.min..=p.max.min(t) {
                    let rest = tail[i + 1][t - c];
                    if rest.is_finite() {
                        acc = ln_add(acc, rest + c as f64 * ln_n - ln_fact[c]);
                    }
                }
                tail[i][t] = acc;
            }
        }
        Counts { ln_fact, tail }
    }

    /// log2 of the number of passwords.
    fn bits(&self, length: usize) -> f64 {
        (self.ln_fact[length] + self.tail[0][length]) / std::f64::consts::LN_2
    }

    /// How many characters each set gets, drawn with the weight of the passwords that
    /// have these counts. Choosing the characters and their order uniformly afterwards
    /// then gives every valid password the same chance: the same result as drawing from
    /// the whole pool and drawing again until the password fits the rules, without the
    /// endless redraws that strict rules would need.
    fn draw(&self, parts: &[Part], length: usize) -> Vec<usize> {
        let mut t = length;
        let mut counts = Vec::with_capacity(parts.len());
        for (i, p) in parts.iter().enumerate() {
            let ln_n = (p.chars.len() as f64).ln();
            let weight = |c: usize| (self.tail[i + 1][t - c] + c as f64 * ln_n - self.ln_fact[c] - self.tail[i][t]).exp();
            let options: Vec<usize> = (p.min..=p.max.min(t)).filter(|c| self.tail[i + 1][t - c].is_finite()).collect();
            let mut x = unit();
            let mut pick = *options.last().expect("parts() only lets valid rules through");
            for &c in &options {
                x -= weight(c);
                if x < 0.0 {
                    pick = c;
                    break;
                }
            }
            counts.push(pick);
            t -= pick;
        }
        counts
    }
}

/// Uniform random number in `[0, 1)` with 53 random bits.
fn unit() -> f64 {
    (u64::from_le_bytes(crate::crypto::random::<8>()) >> 11) as f64 / (1u64 << 53) as f64
}

pub fn password(o: &PasswordOptions) -> Result<Generated> {
    let parts = parts(o)?;
    let counts = Counts::new(&parts, o.length);
    let mut chars: Vec<char> = Vec::with_capacity(o.length);
    for (p, n) in parts.iter().zip(counts.draw(&parts, o.length)) {
        for _ in 0..n {
            chars.push(p.chars[uniform(p.chars.len() as u32) as usize]);
        }
    }
    // Fisher-Yates shuffle: every order of the drawn characters is equally likely.
    for i in (1..chars.len()).rev() {
        let j = uniform(i as u32 + 1) as usize;
        chars.swap(i, j);
    }
    let value = Zeroizing::new(chars.iter().collect::<String>());
    chars.fill('\0');
    Ok(Generated { value, entropy_bits: counts.bits(o.length) })
}

/// log2 of the number of passwords of `length` over disjoint sets of these sizes that
/// contain at least `min_each` characters of every set.
#[cfg(test)]
fn password_bits(sizes: &[usize], length: usize, min_each: usize) -> f64 {
    let parts: Vec<Part> = sizes.iter().map(|&n| Part { chars: vec!['x'; n], min: min_each, max: length }).collect();
    Counts::new(&parts, length).bits(length)
}

pub fn passphrase(o: &PassphraseOptions) -> Result<Generated> {
    if o.words == 0 || o.words > 64 {
        return Err(Error::invalid("word count must be between 1 and 64"));
    }
    // The EFF lists contain a few hyphenated words (drop-down, felt-tip, t-shirt, yo-yo).
    // They are left out, so a separator always splits the passphrase into exactly its
    // words; the entropy below counts the words actually used.
    let list: Vec<&str> = if o.short_words { EFF_SHORT } else { EFF_LARGE }.lines().filter(|w| !w.contains('-')).collect();
    let mut words: Vec<String> = (0..o.words)
        .map(|_| {
            let w = list[uniform(list.len() as u32) as usize];
            if o.capitalize {
                let mut c = w.chars();
                c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
            } else {
                w.to_string()
            }
        })
        .collect();
    let mut bits = o.words as f64 * (list.len() as f64).log2();
    if o.number {
        let idx = uniform(words.len() as u32) as usize;
        words[idx].push_str(&uniform(10).to_string());
        bits += 10f64.log2() + (words.len() as f64).log2();
    }
    let value = Zeroizing::new(words.join(&o.separator));
    Ok(Generated { value, entropy_bits: bits })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UsernameStyle {
    /// Adjective + noun + number, e.g. `swiftotter417`.
    Memorable,
    /// Random lowercase letters and digits.
    Random,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsernameOptions {
    pub capitalize: bool,
    /// Length for `Random`.
    pub length: usize,
    /// Random digits appended for `Memorable` (0: none). Leading zeros count, so `3`
    /// always gives three digits.
    pub digits: usize,
    pub style: UsernameStyle,
}

impl Default for UsernameOptions {
    fn default() -> Self {
        UsernameOptions { capitalize: false, length: 12, digits: 3, style: UsernameStyle::Memorable }
    }
}

fn pick<'a>(list: &[&'a str]) -> &'a str {
    list[uniform(list.len() as u32) as usize]
}

fn capitalized(w: &str) -> String {
    let mut c = w.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}

pub fn username(o: &UsernameOptions) -> Result<Generated> {
    match o.style {
        UsernameStyle::Memorable => {
            let adj: Vec<&str> = ADJECTIVES.lines().collect();
            let noun: Vec<&str> = NOUNS.lines().collect();
            let (a, n) = (pick(&adj), pick(&noun));
            let mut v = if o.capitalize { capitalized(a) + &capitalized(n) } else { format!("{a}{n}") };
            if o.digits > MAX_LENGTH {
                return Err(Error::invalid(format!("a username takes at most {MAX_LENGTH} digits")));
            }
            v.extend((0..o.digits).map(|_| DIGITS.as_bytes()[uniform(10) as usize] as char));
            let bits = (adj.len() as f64).log2() + (noun.len() as f64).log2() + o.digits as f64 * 10f64.log2();
            Ok(Generated { value: Zeroizing::new(v), entropy_bits: bits })
        }
        UsernameStyle::Random => {
            if !(1..=64).contains(&o.length) {
                return Err(Error::invalid("username length must be between 1 and 64"));
            }
            let set: Vec<char> = LOWER.chars().chain(DIGITS.chars()).collect();
            // Start with a letter: many sites reject a leading digit.
            let mut v: String = (0..o.length).map(|_| set[uniform(set.len() as u32) as usize]).collect();
            let first = LOWER.as_bytes()[uniform(26) as usize] as char;
            v.replace_range(..1, &first.to_string());
            if o.capitalize {
                v = capitalized(&v);
            }
            let bits = 26f64.log2() + (o.length - 1) as f64 * (set.len() as f64).log2();
            Ok(Generated { value: Zeroizing::new(v), entropy_bits: bits })
        }
    }
}

/// Plus-addressed email for a site: `alice@example.com` + `github` → `alice+github@example.com`.
pub fn plus_address(email: &str, site: &str) -> Result<String> {
    let (local, domain) = email
        .trim()
        .rsplit_once('@')
        .filter(|(l, d)| !l.is_empty() && d.contains('.'))
        .ok_or_else(|| Error::invalid("enter an email address like name@example.com"))?;
    let tag: String = site.to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    if tag.is_empty() {
        return Err(Error::invalid("enter the site name for the plus address"));
    }
    let base = local.split_once('+').map(|(b, _)| b).unwrap_or(local);
    Ok(format!("{base}+{tag}@{domain}"))
}

/// Random address at a catch-all domain: two short words and three digits.
pub fn catch_all(domain: &str) -> Result<Generated> {
    let domain = domain.trim().trim_start_matches('@');
    if !domain.contains('.') || domain.contains(char::is_whitespace) || domain.contains('@') {
        return Err(Error::invalid("enter your catch-all domain, e.g. example.com"));
    }
    let list: Vec<&str> = EFF_SHORT.lines().filter(|w| w.chars().all(|c| c.is_ascii_lowercase())).collect();
    let v = format!("{}{}{:03}@{domain}", pick(&list), pick(&list), uniform(1000));
    let bits = 2.0 * (list.len() as f64).log2() + 1000f64.log2();
    Ok(Generated { value: Zeroizing::new(v), entropy_bits: bits })
}

/// Common two-level public suffixes; enough to name items after their site.
const TWO_LEVEL: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp",
    "or.jp", "co.kr", "com.br", "com.cn", "com.mx", "com.tr", "co.in", "co.za", "com.sg", "com.hk", "com.tw",
    "co.il", "com.ar", "gv.at", "co.at",
];

/// Label of the registrable domain: `login.myexample.co.uk` → `myexample`.
pub fn site_label(url: &str) -> Option<String> {
    let s = url.trim();
    let s = s.split_once("://").map(|(_, r)| r).unwrap_or(s);
    let host = s.split(['/', '?', '#']).next()?.rsplit('@').next()?.split(':').next()?.to_lowercase();
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 || labels.iter().all(|l| l.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let n = labels.len();
    let suffix2 = format!("{}.{}", labels[n - 2], labels[n - 1]);
    let idx = if TWO_LEVEL.contains(&suffix2.as_str()) { n.checked_sub(3)? } else { n - 2 };
    Some(labels[idx].to_string())
}

/// Generator settings that a preset stores.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GenSpec {
    Password(PasswordOptions),
    Passphrase(PassphraseOptions),
}

impl GenSpec {
    pub fn generate(&self) -> Result<Generated> {
        match self {
            GenSpec::Password(o) => password(o),
            GenSpec::Passphrase(o) => passphrase(o),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            GenSpec::Password(o) => {
                let sets: Vec<String> = CharSet::ALL
                    .into_iter()
                    .filter_map(|s| match o.rule(s) {
                        SetRule::Off => None,
                        SetRule::On => Some(s.short().to_string()),
                        SetRule::Exactly(n) => Some(format!("{n}×{}", s.short())),
                    })
                    .collect();
                format!("password, {} chars, {}", o.length, sets.join(" "))
            }
            GenSpec::Passphrase(o) => format!("passphrase, {} words, separator {:?}", o.words, o.separator),
        }
    }
}

/// User-defined generator preset (synced in the vault).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preset {
    pub name: String,
    pub spec: GenSpec,
    /// The generator starts with this preset. Left out of the stored preset when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_respects_options() {
        let o = PasswordOptions { length: 32, symbols: false, min_each: 3, ..Default::default() };
        for _ in 0..50 {
            let p = password(&o).unwrap();
            assert_eq!(p.value.chars().count(), 32);
            assert!(p.value.chars().all(|c| c.is_ascii_alphanumeric()));
            assert!(p.value.chars().filter(|c| c.is_ascii_digit()).count() >= 3);
            assert!(p.value.chars().filter(|c| c.is_ascii_uppercase()).count() >= 3);
        }
        // Too short for one of each set: the minimums shrink to what fits.
        for length in 1..=7 {
            let p = password(&PasswordOptions { length, min_each: 2, ..Default::default() }).unwrap();
            assert_eq!(p.value.chars().count(), length);
            assert!(p.entropy_bits.is_finite() && p.entropy_bits > 0.0);
        }
    }

    #[test]
    fn exact_counts() {
        let mut o = PasswordOptions::default();
        o.set_rule(CharSet::Symbols, SetRule::Exactly(1));
        assert_eq!(o.rule(CharSet::Symbols), SetRule::Exactly(1));
        for _ in 0..200 {
            let p = password(&o).unwrap();
            assert_eq!(p.value.chars().count(), 20);
            assert_eq!(p.value.chars().filter(|c| SYMBOLS.contains(*c)).count(), 1, "{}", p.value.as_str());
            for set in [LOWER, UPPER, DIGITS] {
                assert!(p.value.chars().any(|c| set.contains(c)), "{}", p.value.as_str());
            }
        }
        // Count by hand: 20 positions for the symbol, the other 19 over 62 characters with at
        // least one of each of the three sets (inclusion–exclusion).
        let rest = 62f64.powi(19) - 36f64.powi(19) * 2.0 - 52f64.powi(19) + 26f64.powi(19) * 2.0 + 10f64.powi(19) - 0.0;
        let exact = (20.0 * 17.0 * rest).log2();
        assert!((password(&o).unwrap().entropy_bits - exact).abs() < 1e-6);

        // Every set exact: the length must match.
        let mut all = PasswordOptions { length: 4, ..Default::default() };
        for s in CharSet::ALL {
            all.set_rule(s, SetRule::Exactly(1));
        }
        let p = password(&all).unwrap();
        assert!((p.entropy_bits - (26.0f64 * 26.0 * 10.0 * 17.0 * 24.0).log2()).abs() < 1e-9);
        all.length = 5;
        assert!(password(&all).is_err());
        o.set_rule(CharSet::Digits, SetRule::Exactly(30));
        assert!(password(&o).is_err(), "exact counts longer than the password");
        // Exactly none: the set stays out.
        o.set_rule(CharSet::Digits, SetRule::Exactly(0));
        assert!(password(&o).unwrap().value.chars().all(|c| !c.is_ascii_digit()));
        o.set_rule(CharSet::Digits, SetRule::Off);
        assert_eq!((o.digits, o.exact.digits), (false, None));
    }

    #[test]
    fn every_valid_password_is_equally_likely() {
        // Length 3 over a-z and 0-9, one of each at least: 3·26·10² passwords with one
        // letter, 3·26²·10 with two. Drawing from the whole pool until a password fits
        // gives two letters with probability 20280 / 28080; so must the generator.
        let o = PasswordOptions { length: 3, upper: false, symbols: false, ..Default::default() };
        let n = 4000;
        let two = (0..n).filter(|_| password(&o).unwrap().value.chars().filter(char::is_ascii_lowercase).count() == 2).count();
        let p = two as f64 / n as f64;
        assert!((p - 20280.0 / 28080.0).abs() < 0.04, "{p}");
    }

    #[test]
    fn stored_options_keep_their_old_form() {
        let json = serde_json::to_string(&PasswordOptions::default()).unwrap();
        assert!(!json.contains("exact"), "{json}");
        let old = r#"{"length":12,"lower":true,"upper":true,"digits":true,"symbols":false,"min_each":1,"avoid_ambiguous":false}"#;
        let o: PasswordOptions = serde_json::from_str(old).unwrap();
        assert!(o.exact.is_none());
        let preset = Preset { name: "x".into(), spec: GenSpec::Password(o), default: false };
        let json = serde_json::to_string(&preset).unwrap();
        assert!(!json.contains("default"), "{json}");
        let back: Preset = serde_json::from_str(&json).unwrap();
        assert_eq!(back, preset);
    }

    #[test]
    fn entropy_accounts_for_minimums() {
        // Reviewer's example: 4 characters, one from each of 26/26/10/17 → 26·26·10·17·4!.
        let exact = (26.0f64 * 26.0 * 10.0 * 17.0 * 24.0).log2();
        assert!((password_bits(&[26, 26, 10, 17], 4, 1) - exact).abs() < 1e-9);
        // No minimums: length × log2(alphabet).
        assert!((password_bits(&[26, 26, 10, 17], 20, 0) - 20.0 * 79f64.log2()).abs() < 1e-9);
        // Long passwords barely change, and the maximum length doesn't overflow.
        let long = password_bits(&[26, 26, 10, 17], 1024, 1);
        assert!(long.is_finite() && (1024.0 * 79f64.log2() - long) < 0.01, "{long}");
        let p = password(&PasswordOptions { length: 4, min_each: 1, ..Default::default() }).unwrap();
        assert!(p.entropy_bits < 4.0 * 79f64.log2() - 1.0);
    }

    #[test]
    fn option_boundaries() {
        let pw = |length, f: fn(&mut PasswordOptions)| {
            let mut o = PasswordOptions { length, min_each: 0, ..Default::default() };
            f(&mut o);
            password(&o)
        };
        assert!(pw(0, |_| {}).is_err());
        assert_eq!(pw(1, |_| {}).unwrap().value.chars().count(), 1);
        assert_eq!(pw(1024, |_| {}).unwrap().value.chars().count(), 1024);
        assert!(pw(1025, |_| {}).is_err());
        let none_on = |o: &mut PasswordOptions| {
            (o.lower, o.upper, o.digits, o.symbols) = (false, false, false, false);
        };
        assert!(pw(20, none_on).is_err());
        assert_eq!(pw(20, |o| o.min_each = usize::MAX).unwrap().value.chars().count(), 20, "huge minimum must not overflow");
        let pp = |words| passphrase(&PassphraseOptions { words, ..Default::default() });
        assert!(pp(0).is_err());
        assert_eq!(pp(1).unwrap().value.split('-').count(), 1);
        assert_eq!(pp(64).unwrap().value.split('-').count(), 64);
        assert!(pp(65).is_err());
    }

    #[test]
    fn no_minimum_beyond_one() {
        // A PIN, a one-word label, a one-letter name: what the value is for is the
        // user's business.
        let p = password(&PasswordOptions { length: 1, min_each: 0, ..Default::default() }).unwrap();
        assert_eq!(p.value.chars().count(), 1);
        assert_eq!(passphrase(&PassphraseOptions { words: 1, ..Default::default() }).unwrap().value.split('-').count(), 1);
        let u = username(&UsernameOptions { style: UsernameStyle::Random, length: 1, ..Default::default() }).unwrap();
        assert!(u.value.len() == 1 && (u.entropy_bits - 26f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn passphrase_entropy() {
        let p = passphrase(&PassphraseOptions::default()).unwrap();
        assert!(p.value.split('-').count() >= 6);
        assert!((p.entropy_bits - 6.0 * 7772f64.log2()).abs() < 1e-9);
        let s = passphrase(&PassphraseOptions { short_words: true, capitalize: true, ..Default::default() }).unwrap();
        assert!(s.value.chars().next().unwrap().is_uppercase());
        assert_eq!(EFF_LARGE.lines().count(), 7776);
        assert_eq!(EFF_SHORT.lines().count(), 1296);
    }

    #[test]
    fn passphrase_words_never_contain_the_separator() {
        // The count below checks the filter itself; the loop draws ~4000 words per list,
        // where a hyphenated word used to turn up within the first few passphrases.
        for short_words in [false, true] {
            let o = PassphraseOptions { words: 64, short_words, ..Default::default() };
            for _ in 0..64 {
                assert_eq!(passphrase(&o).unwrap().value.split('-').count(), 64);
            }
        }
        let used = |l: &str| l.lines().filter(|w| !w.contains('-')).count();
        assert_eq!((used(EFF_LARGE), used(EFF_SHORT)), (7772, 1295));
    }

    #[test]
    fn usernames_and_emails() {
        let m = username(&UsernameOptions::default()).unwrap();
        assert!(m.value.chars().rev().take(3).all(|c| c.is_ascii_digit()) && m.entropy_bits > 20.0);
        let bare = username(&UsernameOptions { digits: 0, ..Default::default() }).unwrap();
        assert!(bare.value.chars().all(|c| c.is_ascii_lowercase()));
        let six = username(&UsernameOptions { digits: 6, ..Default::default() }).unwrap();
        let tail = six.value.chars().rev().take_while(char::is_ascii_digit).count();
        assert!(tail >= 6, "{}", six.value.as_str());
        assert!((six.entropy_bits - bare.entropy_bits - 6.0 * 10f64.log2()).abs() < 1e-9);
        assert!(username(&UsernameOptions { digits: MAX_LENGTH + 1, ..Default::default() }).is_err());
        let r = username(&UsernameOptions { style: UsernameStyle::Random, length: 10, ..Default::default() }).unwrap();
        assert_eq!(r.value.len(), 10);
        assert!(r.value.chars().next().unwrap().is_ascii_lowercase());
        assert_eq!(plus_address("alice+old@example.com", "GitHub").unwrap(), "alice+github@example.com");
        assert!(plus_address("alice", "x").is_err());
        let c = catch_all("@example.org").unwrap();
        assert!(c.value.ends_with("@example.org") && c.value[..c.value.len() - 12].ends_with(|c: char| c.is_ascii_digit()));
        assert_eq!(site_label("https://login.myexample.co.uk/path").as_deref(), Some("myexample"));
        assert_eq!(site_label("app.service.com").as_deref(), Some("service"));
        assert_eq!(site_label("user@github.com:22").as_deref(), Some("github"));
        assert_eq!(site_label("localhost"), None);
        assert_eq!(site_label("10.0.0.1"), None);
    }

    #[test]
    fn uniform_in_range() {
        for n in [1, 2, 7, 200] {
            for _ in 0..100 {
                assert!(uniform(n) < n);
            }
        }
    }
}
