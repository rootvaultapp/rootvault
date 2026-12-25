//! Watchtower: local health checks of a vault (design.md §12).
//!
//! Everything here runs offline, except [`breaches`], which the user starts explicitly: it
//! sends the first 5 hex characters of each password's SHA-1 to the Have I Been Pwned
//! range API (k-anonymity) and compares the returned suffixes locally.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::{FieldKind, Item, VaultState};
use crate::ops::title_from_url;
use crate::strength;

const DAY_MS: u64 = 86_400_000;
/// A password unchanged for this long is reported as old.
pub const OLD_DAYS: u64 = 365;
/// Expiry dates closer than this are reported.
pub const EXPIRING_DAYS: i64 = 30;
/// Range API of Have I Been Pwned (Pwned Passwords).
pub const HIBP_RANGE: &str = "https://api.pwnedpasswords.com/range/";

/// Domains that support one-time codes (2fa.directory, MIT; see the file header).
const TOTP_DOMAINS: &str = include_str!("../data/totp-domains.txt");

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Check {
    /// Found in a data breach (online check only).
    Breached,
    Reused,
    Weak,
    Expired,
    Expiring,
    /// The site offers one-time codes, but the item has none.
    NoTotp,
    Old,
}

impl Check {
    pub const ALL: [Check; 7] = [Check::Breached, Check::Reused, Check::Weak, Check::Expired, Check::Expiring, Check::NoTotp, Check::Old];

    pub fn title(self) -> &'static str {
        match self {
            Check::Breached => "Found in data breaches",
            Check::Reused => "Reused passwords",
            Check::Weak => "Weak passwords",
            Check::Expired => "Expired",
            Check::Expiring => "Expiring soon",
            Check::NoTotp => "One-time codes available",
            Check::Old => "Old passwords",
        }
    }

    pub fn advice(self) -> &'static str {
        match self {
            Check::Breached => "Attackers try these passwords first. Change them, and anywhere else you used them.",
            Check::Reused => "One leak opens every account that shares the password. Give each account its own.",
            Check::Weak => "These can be guessed quickly. Replace them with generated passwords.",
            Check::Expired => "Renew or replace these, or archive the item.",
            Check::Expiring => "These expire within 30 days.",
            Check::NoTotp => "These sites offer two-factor sign-in with one-time codes (2fa.directory). Turn it on and store the code here.",
            Check::Old => "Unchanged for more than a year. Change the important ones.",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub check: Check,
    pub item: String,
    pub title: String,
    /// Field key, if the finding is about one field.
    pub field: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Audit {
    pub findings: Vec<Finding>,
    /// Items looked at (not in the trash, not archived).
    pub items: usize,
    /// Password fields looked at.
    pub passwords: usize,
}

impl Audit {
    pub fn count(&self, check: Check) -> usize {
        self.findings.iter().filter(|f| f.check == check).count()
    }

    /// Findings of one check, ordered by item title.
    pub fn of(&self, check: Check) -> Vec<&Finding> {
        self.findings.iter().filter(|f| f.check == check).collect()
    }
}

/// A password-like field: the login password, or a secret labelled as a password or
/// passphrase. PINs, card numbers and keys are not rated, and neither is anything in an
/// item type whose password check is off ([`VaultState::checks_passwords`]).
fn is_password(key: &str, kind: FieldKind, label: &str) -> bool {
    if kind != FieldKind::Secret {
        return false;
    }
    let l = label.to_lowercase();
    key == "password" || l.contains("password") || l.contains("passphrase") || l.contains("passwort") || l.contains("kennwort")
}

/// The passwords of the active items: (item id, field key, value).
fn passwords(st: &VaultState) -> Vec<(&str, &str, &str)> {
    active(st)
        .filter(|(_, i)| st.checks_passwords(&i.template))
        .flat_map(|(id, i)| {
            i.live_fields()
                .into_iter()
                .filter(|(k, f)| is_password(k, f.kind, &f.label) && !f.value.is_empty())
                .map(move |(k, f)| (id, k, f.value.as_str()))
        })
        .collect()
}

fn active(st: &VaultState) -> impl Iterator<Item = (&str, &Item)> {
    st.items.iter().filter(|(_, i)| !i.is_trashed() && !i.archived.val).map(|(id, i)| (id.as_str(), i))
}

fn totp_domains() -> &'static BTreeSet<&'static str> {
    static SET: OnceLock<BTreeSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| TOTP_DOMAINS.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect())
}

/// The registrable part of a host, roughly: the last two labels, or three for
/// country-code second levels like `co.uk` or `com.au`.
fn base_domain(host: &str) -> &str {
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n < 2 {
        return host;
    }
    let keep = if n >= 3 && labels[n - 1].len() == 2 && labels[n - 2].len() <= 3 { 3 } else { 2 };
    let skip: usize = labels[..n - keep].iter().map(|l| l.len() + 1).sum();
    &host[skip..]
}

/// Listed domains by their registrable part (2fa.directory lists e.g. `drive.google.com`
/// and `chat.google.com`, but a login is often stored for `accounts.google.com`).
fn totp_bases() -> &'static BTreeMap<&'static str, &'static str> {
    static MAP: OnceLock<BTreeMap<&'static str, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| {
        let mut m = BTreeMap::new();
        for d in totp_domains() {
            m.entry(base_domain(d)).or_insert(*d);
        }
        m
    })
}

/// The listed domain a host belongs to (`login.github.com` → `github.com`), else one
/// listed under the same registrable domain (`accounts.google.com` → `chat.google.com`).
pub fn totp_domain(host: &str) -> Option<&'static str> {
    let set = totp_domains();
    let mut h = host;
    loop {
        if let Some(d) = set.get(h) {
            return Some(d);
        }
        match h.split_once('.') {
            Some((_, rest)) if rest.contains('.') => h = rest,
            _ => break,
        }
    }
    totp_bases().get(base_domain(host)).copied()
}

/// Days since 1970-01-01 of a civil date.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date (year, month, day) of a day since 1970-01-01.
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m as u32, (doy - (153 * mp + 2) / 5 + 1) as u32)
}

/// The date of a time (Unix ms), `YYYY-MM-DD` (UTC).
pub(crate) fn date(ms: u64) -> String {
    let (y, m, d) = civil_from_days((ms / 86_400_000) as i64);
    format!("{y:04}-{m:02}-{d:02}")
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The last valid day of an expiry value: `YYYY-MM-DD`, `YYYY-MM`, `MM/YY` or `MM/YYYY`
/// (a card is valid through the end of its month). Days since 1970-01-01.
pub fn expiry_day(v: &str) -> Option<i64> {
    let v = v.trim();
    let num = |s: &str| s.trim().parse::<i64>().ok();
    let (y, m, d) = if let Some((mm, yy)) = v.split_once('/') {
        let (m, y) = (num(mm)?, num(yy)?);
        let y = match yy.trim().len() {
            2 => 2000 + y,
            4 => y,
            _ => return None,
        };
        (y, m, None)
    } else {
        let p: Vec<&str> = v.split('-').collect();
        match p.as_slice() {
            [y, m] if y.len() == 4 => (num(y)?, num(m)?, None),
            [y, m, d] if y.len() == 4 => (num(y)?, num(m)?, Some(num(d)?)),
            _ => return None,
        }
    };
    if !(1..=12).contains(&m) || !(1970..=9999).contains(&y) {
        return None;
    }
    let m = m as u32;
    let last = days_in_month(y, m);
    let d = match d {
        Some(d) if (1..=i64::from(last)).contains(&d) => d as u32,
        Some(_) => return None,
        None => last,
    };
    Some(days_from_civil(y, m, d))
}

/// Whether a field holds an expiry date.
fn is_expiry(key: &str, kind: FieldKind, label: &str) -> bool {
    let l = label.to_lowercase();
    matches!(key, "expires" | "expiry") || (matches!(kind, FieldKind::Date | FieldKind::Text) && (l.contains("expir") || l.contains("valid until") || l.contains("gültig bis") || l.contains("ablauf")))
}

fn plural(n: u64, one: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") }
}

impl VaultState {
    /// Run the offline checks at `now_ms`.
    pub fn audit(&self, now_ms: u64) -> Audit {
        let mut out = Audit { items: active(self).count(), ..Default::default() };
        let title = |id: &str| self.items.get(id).map(|i| i.title.val.clone()).unwrap_or_default();
        let pw = passwords(self);
        out.passwords = pw.len();

        // Reused: the same value in more than one item.
        let mut by_value: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (id, _, v) in &pw {
            by_value.entry(v).or_default().insert(id);
        }
        for (id, key, v) in &pw {
            let others: Vec<String> = by_value[v].iter().filter(|o| *o != id).map(|o| title(o)).collect();
            if !others.is_empty() {
                let mut names: Vec<String> = others.iter().map(|t| format!("“{t}”")).collect();
                names.sort();
                let shown = if names.len() > 3 { format!("{} and {} more", names[..3].join(", "), names.len() - 3) } else { names.join(", ") };
                out.findings.push(Finding { check: Check::Reused, item: id.to_string(), title: title(id), field: Some(key.to_string()), detail: format!("Also used in {shown}.") });
            }
        }

        // Weak and old.
        for (id, key, v) in &pw {
            let item = &self.items[*id];
            let inputs: Vec<&str> = ["username", "email"].iter().filter_map(|k| item.field(k).map(|f| f.value.as_str())).chain([item.title.val.as_str()]).collect();
            let e = strength::estimate(v, None, &inputs);
            if e.score <= 1 {
                let mut detail = format!("Rated {}.", strength::score_label(e.score));
                if let Some(w) = e.warning {
                    detail.push(' ');
                    detail.push_str(&w);
                }
                out.findings.push(Finding { check: Check::Weak, item: id.to_string(), title: title(id), field: Some(key.to_string()), detail });
            }
            let changed = item.fields.get(*key).map(|r| r.hlc.wall).unwrap_or(0);
            let days = now_ms.saturating_sub(changed) / DAY_MS;
            if changed > 0 && days > OLD_DAYS {
                let detail = format!("Unchanged for {}.", if days >= 730 { plural(days / 365, "year") } else { plural(days, "day") });
                out.findings.push(Finding { check: Check::Old, item: id.to_string(), title: title(id), field: Some(key.to_string()), detail });
            }
        }

        // Expiry and one-time codes.
        let today = (now_ms / DAY_MS) as i64;
        for (id, item) in active(self) {
            let fields = item.live_fields();
            for (key, f) in &fields {
                if !is_expiry(key, f.kind, &f.label) {
                    continue;
                }
                let Some(day) = expiry_day(&f.value) else { continue };
                let left = day - today;
                let (check, detail) = if left < 0 {
                    (Check::Expired, format!("{} {} ({} ago).", f.label, f.value.trim(), plural((-left) as u64, "day")))
                } else if left <= EXPIRING_DAYS {
                    (Check::Expiring, format!("{} {} (in {}).", f.label, f.value.trim(), plural(left as u64, "day")))
                } else {
                    continue;
                };
                out.findings.push(Finding { check, item: id.to_string(), title: item.title.val.clone(), field: Some(key.to_string()), detail });
            }
            let has_totp = fields.iter().any(|(_, f)| f.kind == FieldKind::Totp && crate::totp::Totp::parse(&f.value).is_ok());
            let has_password = self.checks_passwords(&item.template) && fields.iter().any(|(k, f)| is_password(k, f.kind, &f.label) && !f.value.is_empty());
            if has_totp || !has_password {
                continue;
            }
            let site = fields.iter().filter(|(_, f)| f.kind == FieldKind::Url).find_map(|(_, f)| title_from_url(&f.value).and_then(|h| totp_domain(&h)));
            if let Some(d) = site {
                out.findings.push(Finding { check: Check::NoTotp, item: id.to_string(), title: item.title.val.clone(), field: None, detail: format!("{d} offers one-time codes.") });
            }
        }

        out.findings.sort_by(|a, b| a.check.cmp(&b.check).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())).then_with(|| a.item.cmp(&b.item)));
        out
    }
}

/// SHA-1 of a password as upper-case hex.
fn sha1_hex(v: &str) -> Zeroizing<String> {
    let d = Sha1::digest(v.as_bytes());
    Zeroizing::new(d.iter().map(|b| format!("{b:02X}")).collect())
}

/// Count of a suffix in a range response (`SUFFIX:COUNT` lines; padding lines have 0).
fn range_count(body: &str, suffix: &str) -> u64 {
    body.lines().filter_map(|l| l.trim().split_once(':')).find(|(s, _)| s.eq_ignore_ascii_case(suffix)).and_then(|(_, n)| n.trim().parse().ok()).unwrap_or(0)
}

/// The online breach check: one range request per distinct 5-character hash prefix,
/// with padding. `fetch` gets the URL and returns the response body; [`fetch_range`] is
/// the real one. Returns findings for the breached passwords.
pub fn breaches(st: &VaultState, fetch: &mut dyn FnMut(&str) -> Result<String>) -> Result<Vec<Finding>> {
    let pw = passwords(st);
    let hashes: Vec<Zeroizing<String>> = pw.iter().map(|(_, _, v)| sha1_hex(v)).collect();
    let prefixes: BTreeSet<&str> = hashes.iter().map(|h| &h[..5]).collect();
    let mut bodies = BTreeMap::new();
    for p in prefixes {
        bodies.insert(p.to_string(), fetch(&format!("{HIBP_RANGE}{p}"))?);
    }
    let mut out = Vec::new();
    for ((id, key, _), h) in pw.iter().zip(&hashes) {
        let n = range_count(&bodies[&h[..5]], &h[5..]);
        if n > 0 {
            let title = st.items[*id].title.val.clone();
            let detail = format!("Seen {n} time{} in known breaches.", if n == 1 { "" } else { "s" });
            out.push(Finding { check: Check::Breached, item: id.to_string(), title, field: Some(key.to_string()), detail });
        }
    }
    out.sort_by_key(|f| f.title.to_lowercase());
    Ok(out)
}

/// GET one range from the Have I Been Pwned API (with response padding).
pub fn fetch_range(url: &str) -> Result<String> {
    let http = crate::store::http::Http::new();
    let r = http.send("GET", url, &[("Add-Padding", "true"), ("User-Agent", "rootvault")], None)?;
    if r.status != 200 {
        return Err(r.fail("breach check"));
    }
    String::from_utf8(r.body).map_err(|_| Error::Format("breach check: the answer is not text".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hlc::Clock;
    use crate::model::Field;

    fn field(kind: FieldKind, label: &str, value: &str) -> Field {
        Field { kind, label: label.into(), order: 0, value: value.into() }
    }

    #[test]
    fn dates_and_domains() {
        for d in (-800_000..800_000).step_by(37) {
            let (y, m, day) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, day), d);
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(expiry_day("2026-11-15"), Some(days_from_civil(2026, 11, 15)));
        assert_eq!(expiry_day("02/28"), Some(days_from_civil(2028, 2, 29)));
        assert_eq!(expiry_day("12/2027"), Some(days_from_civil(2027, 12, 31)));
        assert_eq!(expiry_day("13/27"), None);
        assert_eq!(expiry_day("soon"), None);
        assert_eq!(base_domain("accounts.google.com"), "google.com");
        assert_eq!(base_domain("www.amazon.co.uk"), "amazon.co.uk");
        assert!(totp_domain("accounts.google.com").is_some_and(|d| d.ends_with(".google.com")));
        assert_eq!(totp_domain("github.com"), Some("github.com"));
        assert_eq!(totp_domain("login.github.com"), Some("github.com"));
        assert_eq!(totp_domain("example.invalid"), None);
        assert_eq!(range_count("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\nABCDE:12\n", "abcde"), 12);
    }

    /// Passwords of a type with the check off are left alone by every password check, but
    /// expiry dates still count.
    #[test]
    fn types_without_password_check() {
        let now = 1_800_000_000_000u64; // 2027-01-15
        let mut c = Clock::new([1; 8], crate::hlc::Hlc::ZERO);
        let mut st = VaultState::empty("a", crate::hlc::Hlc::ZERO);
        let fields = [(None, "Password".into(), FieldKind::Secret), (None, "Website".into(), FieldKind::Url), (None, "Expires".into(), FieldKind::Date)];
        let router = st.add_template(&mut c, "Router", &fields).unwrap();
        let home = st.add_item(&mut c, &router, "Home router").unwrap();
        for (k, v) in [("password", "1234"), ("website", "https://github.com"), ("expires", "2026-12-01")] {
            st.set_value(&mut c, &home, k, v, None).unwrap();
        }
        let login = st.add_item(&mut c, "login", "Forum").unwrap();
        st.set_value(&mut c, &login, "password", "1234", None).unwrap();
        let a = st.audit(now);
        assert_eq!((a.passwords, a.count(Check::Weak), a.count(Check::Reused), a.count(Check::NoTotp), a.count(Check::Expired)), (2, 2, 2, 1, 1));

        st.set_type_check(&mut c, &router, false).unwrap();
        let device = st.add_item(&mut c, "device", "Alarm system").unwrap();
        st.set_value(&mut c, &device, "pin", "1234", None).unwrap();
        st.set_value(&mut c, &device, "Admin password", "1234", Some(FieldKind::Secret)).unwrap();
        let a = st.audit(now);
        assert_eq!((a.items, a.passwords, a.count(Check::Weak), a.count(Check::Reused), a.count(Check::NoTotp), a.count(Check::Expired)), (3, 1, 1, 0, 0, 1));
        let found = breaches(&st, &mut |_| Ok(format!("{}:9\n", &sha1_hex("1234")[5..]))).unwrap();
        assert_eq!(found.iter().map(|f| &f.item).collect::<Vec<_>>(), [&login]);
    }

    #[test]
    fn audit_finds_reused_weak_old_expiring_and_missing_totp() {
        let now = 1_800_000_000_000u64; // 2027-01-15
        let mut c = Clock::new([1; 8], crate::hlc::Hlc::ZERO);
        let mut st = VaultState::empty("a", crate::hlc::Hlc::ZERO);
        let add = |st: &mut VaultState, c: &mut Clock, kind: &str, title: &str, fields: &[(&str, Field)]| {
            let id = st.add_item(c, kind, title).unwrap();
            for (k, f) in fields {
                let h = c.tick();
                st.items.get_mut(&id).unwrap().set_field(k, f.clone(), h);
            }
            id
        };
        let strong = "Vq7#kd9!Pz2@xLm4&Wt8";
        let gh = add(&mut st, &mut c, "login", "GitHub", &[("password", field(FieldKind::Secret, "Password", strong)), ("url", field(FieldKind::Url, "Website", "https://github.com/login"))]);
        let mail = add(&mut st, &mut c, "login", "Mail", &[("password", field(FieldKind::Secret, "Password", strong))]);
        let weak = add(&mut st, &mut c, "login", "Forum", &[("password", field(FieldKind::Secret, "Password", "password1"))]);
        let card = add(&mut st, &mut c, "card", "Visa", &[("expiry", field(FieldKind::Text, "Expiry (MM/YY)", "01/27")), ("pin", field(FieldKind::Secret, "PIN", "1234"))]);
        let key = add(&mut st, &mut c, "api_key", "Old key", &[("expires", field(FieldKind::Date, "Expires", "2026-12-01"))]);
        let trashed = add(&mut st, &mut c, "login", "Gone", &[("password", field(FieldKind::Secret, "Password", strong))]);
        st.delete_item(&mut c, &trashed).unwrap();

        // The clock in tests starts near the real time; age the GitHub password.
        st.items.get_mut(&gh).unwrap().fields.get_mut("password").unwrap().hlc.wall = now - 400 * DAY_MS;
        let a = st.audit(now);
        let ids = |ch: Check| a.of(ch).into_iter().map(|f| f.item.clone()).collect::<Vec<_>>();
        let mut reused = ids(Check::Reused);
        reused.sort();
        let mut want = vec![gh.clone(), mail.clone()];
        want.sort();
        assert_eq!(reused, want, "trashed items do not count");
        assert_eq!(ids(Check::Weak), vec![weak], "the PIN is not rated");
        assert_eq!(ids(Check::Old), vec![gh.clone()]);
        assert_eq!(ids(Check::Expiring), vec![card]);
        assert_eq!(ids(Check::Expired), vec![key]);
        assert_eq!(ids(Check::NoTotp), vec![gh.clone()]);
        assert_eq!(a.passwords, 3);

        let item = st.items.get_mut(&gh).unwrap();
        item.set_field("totp", field(FieldKind::Totp, "OTP", "invalid!"), c.tick());
        assert_eq!(st.audit(now).of(Check::NoTotp).len(), 1);
        st.items.get_mut(&gh).unwrap().set_field("totp", field(FieldKind::Totp, "OTP", "JBSWY3DPEHPK3PXP"), c.tick());
        assert!(st.audit(now).of(Check::NoTotp).is_empty());

        // Breach check with a fake range API: only the weak one is known.
        let weak_hash = sha1_hex("password1");
        let mut asked = Vec::new();
        let found = breaches(&st, &mut |url| {
            asked.push(url.to_string());
            Ok(if url.ends_with(&weak_hash[..5]) { format!("{}:42\n", &weak_hash[5..]) } else { "00000000000000000000000000000000000:0\n".into() })
        })
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].title, "Forum");
        assert!(found[0].detail.contains("42 times"));
        assert_eq!(asked.len(), 2, "one request per distinct prefix");
        assert!(asked.iter().all(|u| u.len() == HIBP_RANGE.len() + 5));
    }
}
