//! Dates the way the user writes them. Date fields are stored as `YYYY-MM-DD` in every app
//! (the Watchtower reads that); the desktop apps show and take them in the order and with
//! the separators of the system's region, always with a year of four digits.
//!
//! The toolkit knows the region, so it formats one known moment ([`SAMPLE`]) with its short
//! format, and the pattern is read from that.

/// The moment to format for [`DateStyle::from_samples`]: 22 November 1999, 21:05. No two
/// parts of it look the same.
pub const SAMPLE: (i32, i32, i32, i32, i32) = (1999, 11, 22, 21, 5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Part {
    Year,
    Month,
    Day,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DateStyle {
    /// Each part with the text before it.
    parts: [(String, Part); 3],
    end: String,
    twelve_hours: bool,
}

impl Default for DateStyle {
    /// `YYYY-MM-DD` and 24 hours.
    fn default() -> Self {
        let dash = |p| ("-".to_string(), p);
        DateStyle { parts: [(String::new(), Part::Year), dash(Part::Month), dash(Part::Day)], end: String::new(), twelve_hours: false }
    }
}

impl DateStyle {
    /// Read the style from [`SAMPLE`]'s date and time in the system's short formats. A format
    /// with another calendar, other digits or a month name falls back to `YYYY-MM-DD`.
    pub fn from_samples(date: &str, time: &str) -> DateStyle {
        let twelve_hours = !time.contains("21") && time.contains('9');
        let iso = DateStyle { twelve_hours, ..Default::default() };
        let year = if date.contains("1999") { "1999" } else { "99" };
        let mut found = [(year, Part::Year), ("11", Part::Month), ("22", Part::Day)]
            .into_iter()
            .filter_map(|(digits, p)| date.find(digits).map(|at| (at, digits.len(), p)))
            .collect::<Vec<_>>();
        found.sort_by_key(|f| f.0);
        let [a, b, c] = found[..] else { return iso };
        let before = [&date[..a.0], &date[a.0 + a.1..b.0], &date[b.0 + b.1..c.0]];
        let end = &date[c.0 + c.1..];
        // Digits left over, a month name, or parts that touch: not a format to type in.
        let odd = |s: &str| s.chars().any(|ch| ch.is_numeric() || ch.is_ascii_alphabetic());
        if before.iter().any(|s| odd(s)) || odd(end) || before[1].is_empty() || before[2].is_empty() {
            return iso;
        }
        // Direction marks of right-to-left formats would only get in the way.
        let clean = |s: &str| s.chars().filter(|ch| !matches!(ch, '\u{200e}' | '\u{200f}' | '\u{61c}')).collect::<String>();
        DateStyle { parts: [(clean(before[0]), a.2), (clean(before[1]), b.2), (clean(before[2]), c.2)], end: clean(end), twelve_hours }
    }

    fn fill(&self, year: &str, month: &str, day: &str) -> String {
        let mut out = String::new();
        for (before, part) in &self.parts {
            out.push_str(before);
            out.push_str(match part {
                Part::Year => year,
                Part::Month => month,
                Part::Day => day,
            });
        }
        out + &self.end
    }

    /// What to type, such as `DD.MM.YYYY`.
    pub fn hint(&self) -> String {
        self.fill("YYYY", "MM", "DD")
    }

    /// A stored value as the user reads it. What is not a full date stays as it is.
    pub fn show(&self, value: &str) -> String {
        match stored(value) {
            Some((y, m, d)) => self.fill(&format!("{y:04}"), &format!("{m:02}"), &format!("{d:02}")),
            None => value.to_string(),
        }
    }

    /// The stored form of a typed date: in this style, or as `YYYY-MM-DD`. A year of two
    /// digits is the one from 79 years ago to 20 years ahead of `this_year`. `None` when it
    /// is no date.
    pub fn parse(&self, text: &str, this_year: u32) -> Option<String> {
        let text = text.trim();
        let digits: Vec<&str> = text.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).collect();
        let [a, b, c] = digits[..] else { return None };
        let own: String = self.parts.iter().map(|(s, _)| s.as_str()).chain([self.end.as_str()]).collect();
        if text.chars().any(|ch| !ch.is_ascii_digit() && !matches!(ch, '.' | '/' | '-' | ' ') && !own.contains(ch)) {
            return None;
        }
        let order = if a.len() == 4 { [Part::Year, Part::Month, Part::Day] } else { [self.parts[0].1, self.parts[1].1, self.parts[2].1] };
        let (mut y, mut m, mut d) = (None, None, None);
        for (part, s) in order.into_iter().zip([a, b, c]) {
            match part {
                Part::Year if s.len() == 4 => y = s.parse::<u32>().ok(),
                Part::Year if s.len() == 2 => {
                    let latest = this_year + 20;
                    let year = latest - latest % 100 + s.parse::<u32>().ok()?;
                    y = Some(if year > latest { year - 100 } else { year });
                }
                Part::Month if s.len() <= 2 => m = s.parse::<u32>().ok(),
                Part::Day if s.len() <= 2 => d = s.parse::<u32>().ok(),
                _ => return None,
            }
        }
        let (y, m, d) = (y?, m?, d?);
        valid(y, m, d).then(|| format!("{y:04}-{m:02}-{d:02}"))
    }

    /// Text in a date field that is no date: worth a note, but it may be saved. A month such
    /// as `2027-05` is fine, the Watchtower understands it as well.
    pub fn is_odd(&self, text: &str) -> bool {
        !text.trim().is_empty() && self.parse(text, this_year()).is_none() && rootvault_core::audit::expiry_day(text).is_none()
    }

    /// A text of the core with its date as the user reads it. Only the first one: a name of the
    /// user may follow, such as "Paper backup 2026-12-30".
    pub fn in_text(&self, text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while !rest.is_empty() {
            let date = rest.get(..10).filter(|s| stored(s).is_some());
            let alone = !out.ends_with(|c: char| c.is_ascii_digit()) && !rest.get(10..).is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()));
            match date {
                Some(d) if alone => {
                    out.push_str(&self.show(d));
                    return out + &rest[10..];
                }
                _ => {
                    let c = rest.chars().next().expect("not empty");
                    out.push(c);
                    rest = &rest[c.len_utf8()..];
                }
            }
        }
        out
    }

    /// A local date (`YYYY-MM-DD`) and time of day, for time stamps.
    pub fn moment(&self, date: &str, hour: u32, minute: u32) -> String {
        let time = if self.twelve_hours {
            format!("{}:{minute:02} {}", (hour + 11) % 12 + 1, if hour < 12 { "AM" } else { "PM" })
        } else {
            format!("{hour:02}:{minute:02}")
        };
        format!("{} {time}", self.show(date))
    }
}

/// The current year (UTC), for [`DateStyle::parse`].
pub fn this_year() -> u32 {
    // Average Gregorian years; a day off around New Year does not matter here.
    1970 + (rootvault_core::hlc::now_millis() / 31_556_952_000) as u32
}

/// The parts of a full stored date.
pub fn stored(value: &str) -> Option<(u32, u32, u32)> {
    let b = value.as_bytes();
    if b.len() != 10 || b.iter().enumerate().any(|(i, c)| if matches!(i, 4 | 7) { *c != b'-' } else { !c.is_ascii_digit() }) {
        return None;
    }
    let (y, m, d) = (value[..4].parse().ok()?, value[5..7].parse().ok()?, value[8..].parse().ok()?);
    valid(y, m, d).then_some((y, m, d))
}

fn valid(y: u32, m: u32, d: u32) -> bool {
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        2 => 28 + u32::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return false,
    };
    (1..=9999).contains(&y) && (1..=days).contains(&d)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATE: &str = "2026-12-04";

    #[test]
    fn reads_the_format_of_the_region() {
        for (sample, hint, shown) in [
            ("22.11.1999", "DD.MM.YYYY", "04.12.2026"),
            ("22.11.99", "DD.MM.YYYY", "04.12.2026"),
            ("22/11/99", "DD/MM/YYYY", "04/12/2026"),
            ("11/22/1999", "MM/DD/YYYY", "12/04/2026"),
            ("11/22/99", "MM/DD/YYYY", "12/04/2026"),
            ("22. 11. 1999", "DD. MM. YYYY", "04. 12. 2026"),
            ("1999. 11. 22.", "YYYY. MM. DD.", "2026. 12. 04."),
            ("1999年11月22日", "YYYY年MM月DD日", "2026年12月04日"),
            ("99-11-22", "YYYY-MM-DD", "2026-12-04"),
            ("\u{200f}22/\u{200f}11/\u{200f}1999", "DD/MM/YYYY", "04/12/2026"),
        ] {
            let s = DateStyle::from_samples(sample, "21:05");
            assert_eq!((s.hint().as_str(), s.show(DATE).as_str()), (hint, shown), "{sample}");
            assert_eq!(s.parse(shown, 2026).as_deref(), Some(DATE), "{sample}");
            assert_eq!(s.parse(DATE, 2026).as_deref(), Some(DATE), "{sample}");
        }
        // Another calendar, other digits, a month name, nothing at all.
        for sample in ["22/11/2542", "٢٢/١١/١٩٩٩", "22 Nov 1999", "22-Nov-99", "19991122", ""] {
            assert_eq!(DateStyle::from_samples(sample, ""), DateStyle::default(), "{sample}");
        }
    }

    #[test]
    fn takes_what_people_type() {
        let de = DateStyle::from_samples("22.11.1999", "21:05");
        for (typed, stored) in [
            (" 4.12.2026 ", Some("2026-12-04")),
            ("4.12.26", Some("2026-12-04")),
            ("4.12.46", Some("2046-12-04")),
            ("4.12.47", Some("1947-12-04")),
            ("4/12/2026", Some("2026-12-04")),
            ("29.02.2028", Some("2028-02-29")),
            ("29.02.2026", None),
            ("12.2026", None),
            ("4.13.2026", None),
            ("4.12.202", None),
            ("2026-12", None),
            ("4. Dezember 2026", None),
            ("1.2.3.4", None),
            ("", None),
        ] {
            assert_eq!(de.parse(typed, 2026).as_deref(), stored, "{typed}");
        }
        assert_eq!(DateStyle::from_samples("11/22/99", "9:05 PM").parse("12/4/26", 2026).as_deref(), Some(DATE));
        // Close to the turn of a century.
        assert_eq!(de.parse("1.1.05", 2090).as_deref(), Some("2105-01-01"));
        assert_eq!(de.parse("1.1.95", 2090).as_deref(), Some("2095-01-01"));
    }

    #[test]
    fn leaves_other_values_alone() {
        let de = DateStyle::from_samples("22.11.1999", "21:05");
        for v in ["2027-05", "12/28", "soon", "2026-02-30", "2026-12-04T10:00", "0000-01-01", "", "ä026-12-0"] {
            assert_eq!(de.show(v), v);
        }
        for (text, odd) in [("", false), ("4.12.26", false), ("2027-05", false), ("12/28", false), ("soon", true), ("31.02.2027", true)] {
            assert_eq!(de.is_odd(text), odd, "{text}");
        }
        assert_eq!(de.in_text("Expires 2026-12-04 (in 3 days)."), "Expires 04.12.2026 (in 3 days).");
        assert_eq!(de.in_text("Last change 2026-12-04 by \"Paper 2026-12-01\""), "Last change 04.12.2026 by \"Paper 2026-12-01\"");
        assert_eq!(de.in_text("“ü” 12026-12-04, 2026-12-041, 2026-13-04"), "“ü” 12026-12-04, 2026-12-041, 2026-13-04");
    }

    #[test]
    fn time_of_day() {
        let us = DateStyle::from_samples("11/22/99", "9:05 PM");
        let at = |h| us.moment(DATE, h, 7);
        assert_eq!([at(0), at(9), at(12), at(21)], ["12/04/2026 12:07 AM", "12/04/2026 9:07 AM", "12/04/2026 12:07 PM", "12/04/2026 9:07 PM"]);
        assert_eq!(DateStyle::default().moment(DATE, 21, 7), "2026-12-04 21:07");
    }
}
