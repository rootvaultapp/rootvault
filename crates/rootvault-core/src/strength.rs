//! Password strength and cracking-time estimates (README "Realistic Cracking-Time Meter").
//!
//! A value straight from the generator is rated by the generator's exact entropy. A
//! typed value is rated by our own pattern estimator ([`matching`]): the cheapest
//! description of the password as known patterns (common passwords, words, names,
//! pronounceable made-up words, keyboard walks, sequences, repeats, dates) and random
//! characters priced by their character class. It has no caps or thresholds, so the
//! figure changes smoothly as you type. An edited generated value keeps its anchor to
//! the generator's entropy, so the first edit moves the figure only by what it changes.
//! Cracking times are averages (half the search space) for an offline attacker who
//! holds a hash of the password.

mod dict;
mod keyboard;
mod matching;

use crate::crypto::KdfCost;

/// Hardware classes for the cracking-time table. The numbers are rough public
/// benchmark values; the table shows orders of magnitude, not exact times.
#[derive(Clone, Copy, Debug)]
pub struct Attacker {
    pub name: &'static str,
    /// SHA-256 guesses per second.
    pub sha256_per_s: f64,
    /// Memory bandwidth in bytes per second (Argon2id is bandwidth-bound).
    pub bandwidth: f64,
}

/// One high-end consumer GPU (RTX 4090 class: ~22 GH/s SHA-256, ~1 TB/s).
pub const CONSUMER: Attacker = Attacker { name: "consumer GPU", sha256_per_s: 2.2e10, bandwidth: 1.0e12 };

/// A large cluster: 10,000 datacenter GPUs (H100 class: ~25 GH/s SHA-256, ~3.35 TB/s each).
pub const DATACENTER: Attacker = Attacker { name: "datacenter (10,000 GPUs)", sha256_per_s: 2.5e14, bandwidth: 3.35e16 };

/// Argon2id guesses per second: every pass reads two 1 KiB blocks and writes one for
/// each block of memory, so one guess moves about `3 · m · t` bytes.
pub fn argon2id_per_s(cost: KdfCost, a: &Attacker) -> f64 {
    let traffic = 3.0 * f64::from(cost.m) * 1024.0 * f64::from(cost.t.max(1));
    a.bandwidth / traffic
}

#[derive(Clone, Debug)]
pub struct Estimate {
    /// log2 of the number of guesses an attacker needs.
    pub bits: f64,
    /// 0 (very weak) to 4 (very strong), from the offline cracking time of a fast hash
    /// (see [`rating`]).
    pub score: u8,
    /// The pattern that weakens a typed value most, e.g. "This is a commonly used
    /// password."; only for values rated fair or below.
    pub warning: Option<String>,
}

/// Strength of `password`. `generated` is the generator's output this value came from
/// and the generator's entropy in bits: for the unchanged output that entropy is the
/// exact figure. After an edit the estimator rates the value, shifted by how far it
/// misjudged the original output, scaled by how much of that output is left, so one
/// changed character moves the figure by about one character's worth.
pub fn estimate(password: &str, generated: Option<(&str, f64)>, user_inputs: &[&str]) -> Estimate {
    if password.is_empty() {
        return Estimate { bits: 0.0, score: 0, warning: None };
    }
    let (bits, analysis) = match generated {
        Some((origin, bits)) if origin == password => return Estimate { bits, score: rating(bits), warning: None },
        Some((origin, origin_bits)) => {
            let a = matching::analyze(password, user_inputs);
            let offset = origin_bits - matching::analyze(origin, user_inputs).bits;
            ((a.bits + offset * retained(password, origin)).max(0.0), a)
        }
        None => {
            let a = matching::analyze(password, user_inputs);
            (a.bits, a)
        }
    };
    let score = rating(bits);
    Estimate { bits, score, warning: analysis.warning().filter(|_| score <= 2).map(str::to_string) }
}

/// Share of `origin` still in `value`: the unchanged start and end.
fn retained(value: &str, origin: &str) -> f64 {
    let (v, o): (Vec<char>, Vec<char>) = (value.chars().collect(), origin.chars().collect());
    let prefix = v.iter().zip(&o).take_while(|(a, b)| a == b).count();
    let room = v.len().min(o.len()) - prefix;
    let suffix = v.iter().rev().zip(o.iter().rev()).take(room).take_while(|(a, b)| a == b).count();
    (prefix + suffix) as f64 / o.len().max(1) as f64
}

/// Average seconds to find a password of `bits` at `per_s` guesses per second.
pub fn crack_seconds(bits: f64, per_s: f64) -> f64 {
    (bits - 1.0).max(0.0).exp2() / per_s
}

const HOUR: f64 = 3600.0;
const YEAR: f64 = 31_557_600.0;

/// Rating by the average time to crack a fast hash (SHA-256) of the password:
/// very weak = one GPU needs less than an hour (below ~47 bits), weak = less than a
/// year (~60 bits), fair = a 10,000-GPU datacenter needs less than a year (~74 bits),
/// strong = less than a million years (~94 bits), very strong = longer.
pub fn rating(bits: f64) -> u8 {
    let gpu = crack_seconds(bits, CONSUMER.sha256_per_s);
    let dc = crack_seconds(bits, DATACENTER.sha256_per_s);
    if gpu < HOUR {
        0
    } else if gpu < YEAR {
        1
    } else if dc < YEAR {
        2
    } else if dc < 1e6 * YEAR {
        3
    } else {
        4
    }
}

/// Average seconds a 10,000-GPU datacenter needs to guess a master password (or a
/// device passphrase) of `bits` through Argon2id at `kdf`: the attack on a stolen copy
/// of the vault files or the keystore.
pub fn master_crack_seconds(bits: f64, kdf: KdfCost) -> f64 {
    crack_seconds(bits, argon2id_per_s(kdf, &DATACENTER))
}

/// A master password a datacenter guesses within a year through Argon2id at `kdf`
/// (below ~50 bits at the standard unlock cost). Apps show a warning once when such a
/// password is chosen and let the user keep it (AGENTS.md §4: warn, don't forbid).
pub fn weak_master(bits: f64, kdf: KdfCost) -> bool {
    master_crack_seconds(bits, kdf) < YEAR
}

/// Cracking times for the four combinations of hash and hardware.
pub struct CrackTable {
    /// `(hash name, [consumer, datacenter])` in seconds.
    pub rows: Vec<(String, [f64; 2])>,
}

impl CrackTable {
    /// The table as aligned text: a header line, then one line per hash. Columns are
    /// as wide as their longest cell, so long durations never run into each other.
    pub fn lines(&self) -> Vec<String> {
        let header = ["Average time to crack".to_string(), CONSUMER.name.into(), DATACENTER.name.into()];
        let cells: Vec<[String; 3]> =
            std::iter::once(header).chain(self.rows.iter().map(|(hash, t)| [hash.clone(), human_duration(t[0]), human_duration(t[1])])).collect();
        let width = |i: usize| cells.iter().map(|c| c[i].chars().count()).max().unwrap_or(0) + 3;
        let (w0, w1) = (width(0), width(1));
        cells.iter().map(|[a, b, c]| format!("{a:<w0$}{b:<w1$}{c}")).collect()
    }
}

pub fn crack_table(bits: f64, kdf: KdfCost) -> CrackTable {
    let argon = format!("Argon2id ({} MiB, t={})", kdf.m / 1024, kdf.t);
    CrackTable {
        rows: vec![
            ("SHA-256".into(), [CONSUMER, DATACENTER].map(|a| crack_seconds(bits, a.sha256_per_s))),
            (argon, [CONSUMER, DATACENTER].map(|a| crack_seconds(bits, argon2id_per_s(kdf, &a)))),
        ],
    }
}

/// "instant", "3 minutes", "5 days", "2 million years", "longer than the universe exists".
pub fn human_duration(secs: f64) -> String {
    const MIN: f64 = 60.0;
    const DAY: f64 = 86_400.0;
    let unit = |v: f64, name: &str| {
        let n = v.round().max(1.0);
        format!("{n:.0} {name}{}", if n == 1.0 { "" } else { "s" })
    };
    if secs < 1.0 {
        "instant".into()
    } else if secs < MIN {
        unit(secs, "second")
    } else if secs < HOUR {
        unit(secs / MIN, "minute")
    } else if secs < DAY {
        unit(secs / HOUR, "hour")
    } else if secs < YEAR {
        unit(secs / DAY, "day")
    } else if secs < 1e3 * YEAR {
        unit(secs / YEAR, "year")
    } else if secs < 1.4e10 * YEAR {
        let y = secs / YEAR;
        let (v, name) = if y < 1e6 { (y / 1e3, "thousand") } else if y < 1e9 { (y / 1e6, "million") } else { (y / 1e9, "billion") };
        format!("{v:.0} {name} years")
    } else {
        "longer than the universe exists".into()
    }
}

pub fn score_label(score: u8) -> &'static str {
    ["very weak", "weak", "fair", "strong", "very strong"][usize::from(score.min(4))]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::{self, PassphraseOptions, PasswordOptions};

    fn typed(p: &str) -> Estimate {
        estimate(p, None, &[])
    }

    fn random_password(length: usize, symbols: bool, avoid_ambiguous: bool) -> generator::Generated {
        generator::password(&PasswordOptions { length, symbols, avoid_ambiguous, min_each: 0, ..Default::default() }).unwrap()
    }

    #[test]
    fn weak_master_passwords() {
        let kdf = crate::crypto::KdfProfile::standard().unlock;
        for p in ["1", "1234", "password123", "Sommer2024!"] {
            assert!(weak_master(typed(p).bits, kdf), "{p} should count as weak");
        }
        for p in ["correct horse battery staple", "vQ7#mZ2!pL9@xR4&"] {
            assert!(!weak_master(typed(p).bits, kdf), "{p} should not count as weak");
        }
    }

    #[test]
    fn common_patterns_are_weak() {
        for p in [
            "password", "password1", "Password1!", "P@ssw0rd", "Tr0ub4dor&3", "123456", "qwertz", "1qay2wsx", "yxcvbnm", "asdfghjkl",
            "abcdefgh", "987654321", "aaaaaaaaaa", "abcabcabc", "pass1pass1", "12.05.1990", "19900512", "Summer2024!", "drowssap",
            "iloveyou!", "correcthorsebatterystaple",
        ] {
            let e = typed(p);
            assert!(e.score <= 1 && e.warning.is_some(), "{p}: {e:?}");
        }
        assert!(typed("password").bits < 2.0);
        assert!(typed("P@ssw0rd").warning.unwrap().contains("Substitutions"));
        assert!(typed("qwertzuiop").warning.unwrap().contains("Keyboard"));
        assert!(typed("12.05.1990").warning.unwrap().contains("Dates"));
        let personal = estimate("Wassertester", None, &["Mail", "wassertester@example.com"]);
        assert!(personal.bits < 10.0 && personal.warning.as_deref().unwrap_or_default().contains("title, username or email"), "{personal:?}");
        assert_eq!(typed("").bits, 0.0);
        // The label follows the cracking time: 37 bits fall to one GPU in seconds.
        assert_eq!(rating(37.0), 0);
        assert_eq!((rating(50.0), rating(70.0), rating(77.5), rating(131.0)), (1, 2, 3, 4));
    }

    #[test]
    fn generated_values_are_rated_by_the_generator_entropy() {
        let g = estimate("Xk9#mQ2$vL7!pR4@wZ8&", Some(("Xk9#mQ2$vL7!pR4@wZ8&", 131.0)), &[]);
        assert!((g.bits - 131.0).abs() < 1e-9 && g.score == 4 && g.warning.is_none());
        let p = "correct-horse-battery-staple";
        assert!((estimate(p, Some((p, 51.7)), &[]).bits - 51.7).abs() < 1e-9);
        // Regression: 18 random characters showed "weak · 60 bits", 19 jumped to 110.
        let per_char = 56f64.log2();
        let rated = |v: &str| estimate(v, Some((v, v.len() as f64 * per_char)), &[]);
        let (a, b) = (rated("UhLVTuRnc6BmEmTg6N"), rated("UhLVTuRnc6BmEmTg6NX"));
        assert!(a.score == 4 && (b.bits - a.bits - per_char).abs() < 1e-9, "{a:?} {b:?}");
    }

    #[test]
    fn random_strings_score_close_to_their_entropy() {
        // The estimator knows nothing of the generator, yet lands near its entropy.
        for symbols in [false, true] {
            let mut d: Vec<f64> = (0..200)
                .map(|_| {
                    let g = random_password(18, symbols, false);
                    typed(&g.value).bits - g.entropy_bits
                })
                .collect();
            d.sort_by(f64::total_cmp);
            assert!(d[100].abs() < 3.0, "median {} (symbols: {symbols})", d[100]);
        }
    }

    #[test]
    fn typing_random_characters_never_jumps() {
        for v in ["UhLVTuRnc6BmEmTg6N", "pCJmPjzH7G68VmeZaJ", "Xk9#mQ2$vL7!pR4@wZ8&", "YSFw3QgcagNNdvcXk2", "DEhMG73wsC2yBMZMnq"] {
            let chars: Vec<char> = v.chars().collect();
            let mut prev = 0.0;
            for k in 1..=chars.len() {
                let bits = typed(&chars[..k].iter().collect::<String>()).bits;
                assert!(bits > prev - 3.0 && bits < prev + 12.0, "{v} at {k}: {prev:.1} -> {bits:.1}");
                prev = bits;
            }
        }
    }

    #[test]
    fn edits_of_generated_values_move_the_figure_by_the_edit() {
        let (origin, bits) = ("pCJmPjzH7G68VmeZaJ", 18.0 * 56f64.log2());
        let edited = |v: &str| estimate(v, Some((origin, bits)), &[]).bits;
        let replaced = edited("pCJmPjzH7x68VmeZaJ");
        assert!((replaced - bits).abs() < 4.0, "{replaced} vs {bits}");
        let appended = edited("pCJmPjzH7G68VmeZaJQ");
        assert!(appended > bits + 3.0 && appended < bits + 10.0, "{appended} vs {bits}");
        let removed = edited("pCJmPjzH7G68VmeZa");
        assert!(removed < bits - 3.0 && removed > bits - 10.0, "{removed} vs {bits}");
        // Nothing left of the generated value: the estimator alone.
        assert!((edited("password1") - typed("password1").bits).abs() < 1.0);
        assert!((retained("abcXef", "abcdef") - 5.0 / 6.0).abs() < 1e-9);
    }

    #[test]
    fn long_input_is_rated() {
        let v = random_password(1024, true, false);
        let t = std::time::Instant::now();
        assert!(typed(&v.value).bits > 5000.0);
        assert!(typed(&"a".repeat(1024)).score == 0 && typed(&"abc".repeat(300)).score == 0);
        assert!(typed(&"correct-horse-battery-staple-".repeat(30)).bits < 1000.0);
        // Rated on every key press: fast even unoptimised.
        assert!(t.elapsed().as_millis() < 2000, "{:?}", t.elapsed());
    }

    #[test]
    fn table_columns_never_touch() {
        let t = crack_table(200.0, crate::crypto::KdfProfile::standard().unlock);
        let lines = t.lines();
        assert_eq!(lines.len(), 3);
        let universe = human_duration(1e30);
        assert!(lines[1].contains(&format!("{universe}   {universe}")), "{lines:?}");
    }

    #[test]
    fn argon_is_much_slower_than_sha() {
        let kdf = crate::crypto::KdfProfile::standard().unlock;
        let t = crack_table(40.0, kdf);
        assert!(t.rows[1].1[0] > t.rows[0].1[0] * 1e6);
        assert!(t.rows[0].1[1] < t.rows[0].1[0]);
        assert_eq!(human_duration(0.5), "instant");
        assert_eq!(human_duration(120.0), "2 minutes");
        assert_eq!(human_duration(3.0 * 31_557_600.0 * 1e6), "3 million years");
        assert_eq!(human_duration(1e30), "longer than the universe exists");
    }

    /// How far the estimator lands from the generator's entropy, for tuning:
    /// `cargo test -p rootvault-core --release calibration -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn calibration() {
        let report = |name: String, mut d: Vec<f64>| {
            d.sort_by(f64::total_cmp);
            let pct = |q: f64| d[((d.len() - 1) as f64 * q) as usize];
            println!("{name:36} estimate - entropy: p5 {:6.1}  median {:6.1}  p95 {:6.1}", pct(0.05), pct(0.5), pct(0.95));
        };
        for symbols in [false, true] {
            for len in [4, 8, 12, 18, 24, 32, 64] {
                let d = (0..300).map(|_| random_password(len, symbols, false)).map(|g| typed(&g.value).bits - g.entropy_bits).collect();
                report(format!("password, {len} chars, symbols {symbols}"), d);
            }
        }
        for words in [3, 4, 6, 8] {
            for capitalize in [false, true] {
                let o = PassphraseOptions { words, capitalize, number: capitalize, ..Default::default() };
                let d = (0..200).map(|_| generator::passphrase(&o).unwrap()).map(|g| typed(&g.value).bits - g.entropy_bits).collect();
                report(format!("passphrase, {words} words, capitalized {capitalize}"), d);
            }
        }
    }
}
