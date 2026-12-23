//! Which items fit a login form, and per-item autofill rules (design.md §14 Autofill,
//! README "Smart Autofill & URI Matching").

use crate::error::{Error, Result};
use crate::hlc::Clock;
use crate::model::{AutofillRule, Item, PageMatch, PageRule, UriMatch, VaultState};

/// Why an item fits a form. Ordered from the strongest reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fit {
    /// The user linked the app to the item.
    App,
    /// The item's website matches the page under the item's rule.
    Website,
    /// The item's site name appears in the app's package name: only a guess, because an
    /// app cannot prove which website it belongs to.
    Guess,
}

/// The host of a URL or host name, lowercased, without user info and port.
pub fn host(url: &str) -> Option<String> {
    if let Ok(ip) = url.trim().parse::<std::net::Ipv6Addr>() {
        return Some(ip.to_string());
    }
    let url = parse_address(url)?;
    match url.host()? {
        url::Host::Ipv6(ip) => Some(ip.to_string()),
        host => {
            let host = host.to_string();
            let host = host.trim_end_matches('.');
            (!host.is_empty()).then(|| host.to_lowercase())
        }
    }
}

/// The registrable domain of a host or URL: `login.example.co.uk` → `example.co.uk`.
pub fn registrable(url: &str) -> Option<String> {
    let host = host(url)?;
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let label = crate::generator::site_label(&host)?;
    let parts: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    // The site label followed by a one- or two-level public suffix.
    (2..=3).filter_map(|k| parts.len().checked_sub(k).map(|i| parts[i..].join("."))).find(|d| {
        d.split('.').next() == Some(label.as_str()) && crate::generator::site_label(d).as_deref() == Some(label.as_str())
    })
}

/// A valid Android package name: two or more dot-separated identifiers.
pub fn is_package_name(p: &str) -> bool {
    let parts: Vec<&str> = p.split('.').collect();
    parts.len() >= 2
        && p.len() <= 255
        && parts.iter().all(|s| {
            s.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// Whether `item` fits a form on the page `web_domain` (browsers report it) or, without
/// one, in the app `package`. `None`: do not offer it. For a reader that knows only the
/// page's domain (Android); [`fit_page`] takes the full address.
pub fn fit(item: &Item, web_domain: Option<&str>, package: &str) -> Option<Fit> {
    let rule = item.autofill_rule();
    if rule.matching == UriMatch::Never || item.is_trashed() {
        return None;
    }
    let url = item.field("url").map(|f| f.value.as_str()).unwrap_or("");
    match web_domain {
        Some(domain) => {
            // Exact and prefix rules name a host; a regex cannot be checked on a domain.
            if let Some(p) = item.page_rule().filter(|p| p.matching != PageMatch::Regex) {
                let pattern = if p.pattern.trim().is_empty() { url } else { &p.pattern };
                return (host(pattern).is_some() && host(pattern) == host(domain)).then_some(Fit::Website);
            }
            if url.trim().is_empty() {
                return None;
            }
            domain_rule_fits(rule.matching, url, domain).then_some(Fit::Website)
        }
        None if rule.apps.iter().any(|a| a == package) => Some(Fit::App),
        None => {
            let parts: Vec<String> = package.to_lowercase().split('.').map(str::to_string).collect();
            crate::generator::site_label(url).filter(|l| l.len() >= 3 && parts.contains(l)).map(|_| Fit::Guess)
        }
    }
}

fn domain_rule_fits(matching: UriMatch, url: &str, page: &str) -> bool {
    match matching {
        UriMatch::Domain => match (registrable(url), registrable(page)) {
            (Some(a), Some(b)) => a == b,
            // An IP address, `localhost` or an intranet name has no registrable domain:
            // the whole host must be the same (a router at 192.168.1.1, a NAS).
            (None, None) => host(url).is_some_and(|h| Some(h) == host(page)),
            _ => false,
        },
        UriMatch::Host => host(url).is_some_and(|h| Some(h) == host(page)),
        UriMatch::Never => false,
    }
}

/// A web address in the form page rules compare: scheme and host lowercased, default
/// port and fragment dropped, an empty path as `/`. A bare host gets `https://`.
pub fn normalize_url(url: &str) -> Option<String> {
    let mut u = parse_address(url)?;
    u.set_fragment(None);
    Some(u.into())
}

fn parse_address(address: &str) -> Option<url::Url> {
    let address = address.trim();
    let parsed = url::Url::parse(address);
    if let Ok(url) = &parsed {
        if url.has_host() {
            return parsed.ok();
        }
    }
    let authority = address.split(['/', '?', '#']).next()?;
    if authority.ends_with(':') && address[authority.len()..].starts_with("//") {
        return None;
    }
    let url = url::Url::parse(&format!("https://{address}")).ok()?;
    // A scheme without an authority (such as mailto:) is not a bare host.
    if url.password().is_some() && parsed.is_ok_and(|u| u.cannot_be_a_base()) {
        return None;
    }
    Some(url)
}

/// The compiled size of a page rule's regular expression is limited: the pattern comes
/// from other devices of the vault (untrusted input), and the `regex` crate refuses a
/// pattern that would compile larger instead of using the memory.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Check a page rule's pattern before it is saved; the error explains what is wrong.
pub fn check_page_rule(rule: &PageRule) -> Result<()> {
    match rule.matching {
        PageMatch::Regex => compile(&rule.pattern).map(|_| ()),
        PageMatch::Exact | PageMatch::Prefix if rule.pattern.trim().is_empty() => Ok(()),
        PageMatch::Exact | PageMatch::Prefix => {
            normalize_url(&rule.pattern).map(|_| ()).ok_or_else(|| Error::invalid(format!("{:?} is not a web address", rule.pattern)))
        }
    }
}

fn compile(pattern: &str) -> Result<regex::Regex> {
    if pattern.is_empty() {
        return Err(Error::invalid("a regular expression rule needs a pattern"));
    }
    let build = |p: &str| regex::RegexBuilder::new(p).size_limit(REGEX_SIZE_LIMIT).build().map_err(|e| Error::invalid(format!("not a valid regular expression: {e}")));
    // Checked as written first, so an error points into the user's own pattern.
    build(pattern)?;
    build(&format!("^(?:{pattern})$"))
}

/// Whether a page rule fits the page address `page` (already [`normalize_url`]d).
fn page_rule_fits(rule: &PageRule, item_url: &str, page: &str) -> bool {
    let pattern = if rule.pattern.trim().is_empty() { item_url } else { rule.pattern.as_str() };
    match rule.matching {
        PageMatch::Exact => normalize_url(pattern).is_some_and(|p| p == page),
        // The normalized pattern ends its host with `/`, so it cannot match a longer host.
        PageMatch::Prefix => normalize_url(pattern).is_some_and(|p| page.starts_with(&p)),
        PageMatch::Regex => compile(pattern).is_ok_and(|r| r.is_match(page)),
    }
}

/// Whether `item` fits the page with the full address `page_url` (the browser extension,
/// design.md §15). `None`: do not offer it.
pub fn fit_page(item: &Item, page_url: &str) -> Option<Fit> {
    let rule = item.autofill_rule();
    if rule.matching == UriMatch::Never || item.is_trashed() {
        return None;
    }
    let page = normalize_url(page_url)?;
    let url = item.field("url").map(|f| f.value.as_str()).unwrap_or("");
    let fits = match item.page_rule() {
        Some(p) => page_rule_fits(p, url, &page),
        None => !url.trim().is_empty() && domain_rule_fits(rule.matching, url, &page),
    };
    fits.then_some(Fit::Website)
}

/// One line on where an item is offered for autofill, for the apps.
pub fn describe(item: &Item) -> String {
    let rule = item.autofill_rule();
    let url = item.field("url").map(|f| f.value.as_str()).unwrap_or("");
    if rule.matching == UriMatch::Never {
        return "Never offered".into();
    }
    if let Some(p) = item.page_rule() {
        let pattern = if p.pattern.trim().is_empty() { url } else { p.pattern.as_str() };
        return match p.matching {
            PageMatch::Exact => format!("Offered only on {pattern}"),
            PageMatch::Prefix => format!("Offered on addresses starting with {pattern}"),
            PageMatch::Regex => format!("Offered on addresses that match {pattern}"),
        };
    }
    match (rule.matching, registrable(url), host(url)) {
        (UriMatch::Domain, Some(d), _) => format!("Offered on {d} and its subdomains"),
        (_, _, Some(h)) => format!("Offered only on {h}"),
        _ => "Offered nowhere until the login has a website".into(),
    }
}

/// The rules the apps offer to pick for a login, in the order they list them (the desktop
/// app's "Autofill" dialog, the TUI's `o`, `rootvault autofill --match`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleChoice {
    Domain,
    Host,
    Exact,
    Prefix,
    Regex,
    Never,
}

impl RuleChoice {
    pub const ALL: [RuleChoice; 6] = [Self::Domain, Self::Host, Self::Exact, Self::Prefix, Self::Regex, Self::Never];

    pub fn label(self) -> &'static str {
        match self {
            Self::Domain => "Same site (default)",
            Self::Host => "Same host name",
            Self::Exact => "This exact address",
            Self::Prefix => "Addresses starting with",
            Self::Regex => "Regular expression",
            Self::Never => "Never",
        }
    }

    /// The short name (command line, TUI).
    pub fn name(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Host => "host",
            Self::Exact => "exact",
            Self::Prefix => "prefix",
            Self::Regex => "regex",
            Self::Never => "never",
        }
    }

    pub fn parse(s: &str) -> Option<RuleChoice> {
        Self::ALL.into_iter().find(|c| c.name() == s)
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|c| *c == self).unwrap_or(0)
    }

    pub fn from_index(i: usize) -> RuleChoice {
        Self::ALL.get(i).copied().unwrap_or(Self::Domain)
    }

    /// The item's current rule.
    pub fn of(item: &Item) -> RuleChoice {
        if item.autofill_rule().matching == UriMatch::Never {
            return Self::Never;
        }
        match item.page_rule().map(|p| p.matching) {
            Some(PageMatch::Exact) => Self::Exact,
            Some(PageMatch::Prefix) => Self::Prefix,
            Some(PageMatch::Regex) => Self::Regex,
            None if item.autofill_rule().matching == UriMatch::Host => Self::Host,
            None => Self::Domain,
        }
    }

    fn page_match(self) -> Option<PageMatch> {
        match self {
            Self::Exact => Some(PageMatch::Exact),
            Self::Prefix => Some(PageMatch::Prefix),
            Self::Regex => Some(PageMatch::Regex),
            _ => None,
        }
    }

    /// Whether the rule takes an address or pattern.
    pub fn takes_pattern(self) -> bool {
        self.page_match().is_some()
    }

    /// Why the rule with this pattern cannot be saved, for a login whose website is `url`.
    pub fn check(self, pattern: &str, url: &str) -> Result<()> {
        let Some(matching) = self.page_match() else { return Ok(()) };
        if matching != PageMatch::Regex && pattern.trim().is_empty() && url.trim().is_empty() {
            return Err(Error::invalid("enter an address: this login has no website"));
        }
        check_page_rule(&PageRule { matching, pattern: pattern.to_string() })
    }

    /// A short explanation of the rule for the dialogs.
    pub fn note(self, pattern: &str, url: &str) -> String {
        match self {
            Self::Domain => "The same site, its subdomains included: a login for login.example.com is offered on www.example.com.".into(),
            Self::Host => "Only the same host name: login.example.com, not www.example.com.".into(),
            Self::Exact | Self::Prefix if pattern.trim().is_empty() => format!("Empty: the login's website ({url})."),
            Self::Exact => "Scheme, host, port, path and query must be the same.".into(),
            Self::Prefix => "A pattern without a path covers the whole host.".into(),
            Self::Regex => {
                "The whole address must match, for example https://(www\\.)?example\\.com/login.* — a loose pattern can offer the login on other sites.".into()
            }
            Self::Never => "Never offered for autofill, not even in linked apps.".into(),
        }
    }
}

impl VaultState {
    /// Set an item's rule as picked in an app. Older builds fall back to `autofill.match`
    /// (design.md §15), so a page rule keeps it; only `never` goes, since it would hide the
    /// page rule. Linked apps stay.
    pub fn set_rule_choice(&mut self, clock: &mut Clock, id: &str, choice: RuleChoice, pattern: &str) -> Result<bool> {
        let item = self.items.get(id).ok_or_else(|| Error::NotFound(format!("item {id}")))?;
        let url = item.field("url").map(|f| f.value.clone()).unwrap_or_default();
        choice.check(pattern, &url)?;
        let mut rule = item.autofill_rule();
        rule.matching = match choice {
            RuleChoice::Domain => UriMatch::Domain,
            RuleChoice::Host => UriMatch::Host,
            RuleChoice::Never => UriMatch::Never,
            _ if rule.matching == UriMatch::Never => UriMatch::Domain,
            _ => rule.matching,
        };
        let page = choice.page_match().map(|matching| PageRule { matching, pattern: pattern.to_string() });
        let a = self.set_autofill(clock, id, rule)?;
        let b = self.set_page_rule(clock, id, page)?;
        Ok(a || b)
    }

    /// Set an item's autofill rule. App names must be Android package names.
    pub fn set_autofill(&mut self, clock: &mut Clock, id: &str, rule: AutofillRule) -> Result<bool> {
        if let Some(bad) = rule.apps.iter().find(|a| !is_package_name(a)) {
            return Err(Error::invalid(format!("{bad:?} is not an app package name")));
        }
        let item = self.items.get_mut(id).filter(|i| !i.is_trashed()).ok_or_else(|| Error::NotFound(format!("item {id}")))?;
        Ok(item.set_autofill(rule, clock.tick()))
    }

    /// Set or clear an item's rule on the page's full address.
    pub fn set_page_rule(&mut self, clock: &mut Clock, id: &str, rule: Option<PageRule>) -> Result<bool> {
        if let Some(r) = &rule {
            check_page_rule(r)?;
        }
        let item = self.items.get_mut(id).filter(|i| !i.is_trashed()).ok_or_else(|| Error::NotFound(format!("item {id}")))?;
        Ok(item.set_page_rule(rule, clock.tick()))
    }

    /// Link an app to an item, so the item is offered first in that app.
    pub fn link_app(&mut self, clock: &mut Clock, id: &str, package: &str) -> Result<bool> {
        let mut rule = self.items.get(id).map(Item::autofill_rule).ok_or_else(|| Error::NotFound(format!("item {id}")))?;
        if rule.apps.iter().any(|a| a == package) {
            return Ok(false);
        }
        rule.apps.push(package.to_string());
        self.set_autofill(clock, id, rule)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hlc::Hlc;
    use crate::model::{Field, FieldKind};

    fn login(url: &str) -> Item {
        let mut i = Item::new("login", "x", Hlc::ZERO);
        i.set_field("url", Field { kind: FieldKind::Url, label: "Website".into(), order: 0, value: url.into() }, Hlc::ZERO);
        i
    }

    #[test]
    fn domains_and_hosts() {
        assert_eq!(registrable("https://login.example.co.uk/x").as_deref(), Some("example.co.uk"));
        assert_eq!(registrable("accounts.google.com").as_deref(), Some("google.com"));
        assert_eq!(registrable("https://github.com").as_deref(), Some("github.com"));
        assert_eq!(registrable("https://evil-github.com.attacker.net").as_deref(), Some("attacker.net"));
        assert_eq!(registrable("https://attacker.attacker.net").as_deref(), Some("attacker.net"));
        assert_eq!(registrable("example.example.co.uk").as_deref(), Some("example.co.uk"));
        assert_eq!(registrable("192.168.1.1"), None);
        assert_eq!(host("https://User@Mail.Example.com:8443/a").as_deref(), Some("mail.example.com"));
        assert!(is_package_name("com.example.app_2"));
        assert!(!is_package_name("example") && !is_package_name("com..x") && !is_package_name("com.1x"));
    }

    #[test]
    fn rules_decide_the_fit() {
        let mut clock = Clock::new([1; 8], Hlc::ZERO);
        let mut i = login("https://mail.example.com");
        assert_eq!(fit(&i, Some("www.example.com"), "org.mozilla.firefox"), Some(Fit::Website));
        assert_eq!(fit(&i, Some("example.org"), "org.mozilla.firefox"), None);
        assert_eq!(fit(&i, None, "com.example.mail"), Some(Fit::Guess));
        assert_eq!(fit(&i, None, "com.other.mail"), None);

        i.set_autofill(AutofillRule { apps: vec!["com.other.mail".into()], matching: UriMatch::Host }, clock.tick());
        assert_eq!(fit(&i, None, "com.other.mail"), Some(Fit::App));
        assert_eq!(fit(&i, Some("www.example.com"), "org.mozilla.firefox"), None, "host rule");
        assert_eq!(fit(&i, Some("MAIL.example.com"), "org.mozilla.firefox"), Some(Fit::Website));

        i.set_autofill(AutofillRule { apps: vec!["com.other.mail".into()], matching: UriMatch::Never }, clock.tick());
        assert_eq!(fit(&i, None, "com.other.mail"), None, "never");
    }

    fn rule(matching: PageMatch, pattern: &str) -> Option<PageRule> {
        Some(PageRule { matching, pattern: pattern.into() })
    }

    #[test]
    fn normalized_addresses() {
        assert_eq!(normalize_url("HTTPS://Example.COM:443").as_deref(), Some("https://example.com/"));
        assert_eq!(normalize_url("example.com/a?b=1#top").as_deref(), Some("https://example.com/a?b=1"));
        assert_eq!(normalize_url("http://example.com:8080/x").as_deref(), Some("http://example.com:8080/x"));
        assert_eq!(normalize_url(""), None);
        assert_eq!(normalize_url("mailto:a@example.com"), None);
    }

    #[test]
    fn port_and_ipv6_addresses() {
        assert_eq!(normalize_url("nas:8443/login").as_deref(), Some("https://nas:8443/login"));
        assert_eq!(normalize_url("[2001:0DB8::1]:8443").as_deref(), Some("https://[2001:db8::1]:8443/"));
        assert_eq!(registrable("login.example.co.uk:8443").as_deref(), Some("example.co.uk"));
        let item = login("https://[2001:db8::1]:8443/");
        assert_eq!(fit_page(&item, "https://[2001:0db8:0:0::1]/sign-in"), Some(Fit::Website));
        assert_eq!(fit(&item, Some("2001:db8::1"), ""), Some(Fit::Website));
        assert_eq!(fit_page(&item, "https://[2001:db8::2]/"), None);
    }

    #[test]
    fn full_addresses_follow_domain_and_host_rules() {
        let mut clock = Clock::new([1; 8], Hlc::ZERO);
        let mut i = login("https://mail.example.com/login");
        assert_eq!(fit_page(&i, "https://www.example.com/x"), Some(Fit::Website));
        assert_eq!(fit_page(&i, "https://example.com.evil.net/"), None);
        assert_eq!(fit_page(&i, "not an address"), None);
        i.set_autofill(AutofillRule { apps: vec![], matching: UriMatch::Host }, clock.tick());
        assert_eq!(fit_page(&i, "https://www.example.com/x"), None);
        assert_eq!(fit_page(&i, "https://MAIL.example.com/other"), Some(Fit::Website));
        assert_eq!(fit_page(&login(""), "https://example.com/"), None, "no website, no rule");
        // Hosts without a registrable domain are compared whole.
        assert_eq!(fit_page(&login("http://192.168.1.1"), "http://192.168.1.1:8080/admin"), Some(Fit::Website));
        assert_eq!(fit_page(&login("http://192.168.1.1"), "http://192.168.1.2/"), None);
        assert_eq!(fit_page(&login("http://nas"), "https://nas/login"), Some(Fit::Website));
        assert_eq!(fit_page(&login("http://localhost:3000"), "http://localhost:8080/"), Some(Fit::Website));
        assert_eq!(fit_page(&login("http://192.168.1.1"), "https://example.com/"), None);
        assert_eq!(fit(&login("http://192.168.1.1"), Some("192.168.1.1"), "org.mozilla.firefox"), Some(Fit::Website), "Android too");
    }

    #[test]
    fn page_rules() {
        let mut clock = Clock::new([1; 8], Hlc::ZERO);
        let mut i = login("https://example.com");
        i.set_page_rule(rule(PageMatch::Prefix, ""), clock.tick());
        assert_eq!(fit_page(&i, "https://example.com/login"), Some(Fit::Website));
        assert_eq!(fit_page(&i, "https://example.com.evil.net/login"), None, "prefix ends the host");
        assert_eq!(fit_page(&i, "https://www.example.com/"), None);
        assert_eq!(fit_page(&i, "http://example.com/"), None, "scheme counts");

        i.set_page_rule(rule(PageMatch::Exact, "https://example.com/login?x=1"), clock.tick());
        assert_eq!(fit_page(&i, "https://EXAMPLE.com:443/login?x=1#frag"), Some(Fit::Website));
        assert_eq!(fit_page(&i, "https://example.com/login"), None);

        i.set_page_rule(rule(PageMatch::Regex, r"https://(www\.)?example\.com/(login|signin)"), clock.tick());
        assert_eq!(fit_page(&i, "https://www.example.com/signin"), Some(Fit::Website));
        assert_eq!(fit_page(&i, "https://evil.net/?https://example.com/login"), None, "whole address");
        assert_eq!(fit_page(&i, "https://example.com/login/more"), None);

        // Domain-only readers: exact and prefix compare hosts, a regex falls back.
        assert_eq!(fit(&i, Some("example.com"), "org.mozilla.firefox"), Some(Fit::Website), "regex: domain rule");
        i.set_page_rule(rule(PageMatch::Prefix, "https://login.example.com/"), clock.tick());
        assert_eq!(fit(&i, Some("example.com"), "org.mozilla.firefox"), None);
        assert_eq!(fit(&i, Some("login.example.com"), "org.mozilla.firefox"), Some(Fit::Website));

        // Never wins over a page rule.
        i.set_autofill(AutofillRule { apps: vec![], matching: UriMatch::Never }, clock.tick());
        assert_eq!(fit_page(&i, "https://login.example.com/"), None);
        assert_eq!(describe(&i), "Never offered");
        i.set_page_rule(None, clock.tick());
        assert!(i.page_rule().is_none());
        i.set_autofill(AutofillRule::default(), clock.tick());
        assert_eq!(describe(&i), "Offered on example.com and its subdomains");
        assert_eq!(describe(&login("http://192.168.1.1")), "Offered only on 192.168.1.1");
    }

    #[test]
    fn page_rules_are_checked_and_merged() {
        let mut clock = Clock::new([1; 8], Hlc::ZERO);
        let mut st = VaultState::empty("a", Hlc::ZERO);
        let id = "i".repeat(32);
        st.items.insert(id.clone(), login("https://example.com"));
        assert!(st.set_page_rule(&mut clock, &id, rule(PageMatch::Regex, "(")).is_err());
        assert!(st.set_page_rule(&mut clock, &id, rule(PageMatch::Regex, "")).is_err());
        assert!(st.set_page_rule(&mut clock, &id, rule(PageMatch::Exact, "mailto:x@y")).is_err());
        // Too large once compiled: refused, not built.
        assert!(st.set_page_rule(&mut clock, &id, rule(PageMatch::Regex, &"a{1000}".repeat(100))).is_err());
        assert!(st.set_page_rule(&mut clock, &id, rule(PageMatch::Prefix, "")).unwrap());
        let json = serde_json::to_value(&st.items[&id]).unwrap();
        assert_eq!(json["page_rule"]["val"], serde_json::json!({"some": {"match": "prefix", "pattern": ""}}));

        let base = st.items[&id].clone();
        let mut a = base.clone();
        a.set_page_rule(rule(PageMatch::Exact, ""), Hlc { wall: 5, counter: 0, node: [2; 8] });
        let mut b = base.clone();
        b.set_page_rule(None, Hlc { wall: 6, counter: 0, node: [3; 8] });
        let m = Item::merge(&a, &b);
        assert!(m.page_rule().is_none() && m.has_open_conflict());
        assert_eq!(Item::merge(&b, &a), m);
    }

    #[test]
    fn rule_choices() {
        let mut clock = Clock::new([1; 8], Hlc::ZERO);
        let mut st = VaultState::empty("a", Hlc::ZERO);
        let id = "i".repeat(32);
        st.items.insert(id.clone(), login("https://example.com"));
        st.link_app(&mut clock, &id, "com.a.app").unwrap();
        for c in RuleChoice::ALL {
            assert_eq!(RuleChoice::from_index(c.index()), c);
        }
        assert!(st.set_rule_choice(&mut clock, &id, RuleChoice::Host, "").unwrap());
        assert_eq!(RuleChoice::of(&st.items[&id]), RuleChoice::Host);
        // A page rule keeps the host rule for older builds.
        st.set_rule_choice(&mut clock, &id, RuleChoice::Prefix, "https://example.com/a").unwrap();
        assert_eq!(RuleChoice::of(&st.items[&id]), RuleChoice::Prefix);
        assert_eq!(st.items[&id].autofill_rule().matching, UriMatch::Host);
        // Never goes when a page rule is picked; it would hide it.
        st.set_rule_choice(&mut clock, &id, RuleChoice::Never, "").unwrap();
        assert!(st.items[&id].page_rule().is_none());
        st.set_rule_choice(&mut clock, &id, RuleChoice::Exact, "").unwrap();
        assert_eq!(st.items[&id].autofill_rule().matching, UriMatch::Domain);
        assert_eq!(st.items[&id].autofill_rule().apps, ["com.a.app"]);
        assert!(st.set_rule_choice(&mut clock, &id, RuleChoice::Regex, "(").is_err());
        assert_eq!(RuleChoice::of(&st.items[&id]), RuleChoice::Exact, "a refused rule changes nothing");
        // Without a website an exact or prefix rule needs an address.
        assert!(RuleChoice::Prefix.check("", "").is_err());
        assert!(RuleChoice::Prefix.check("https://a.example/", "").is_ok());
        assert!(RuleChoice::Domain.check("", "").is_ok());
    }

    #[test]
    fn linking_an_app_is_kept_sorted_and_checked() {
        let mut clock = Clock::new([1; 8], Hlc::ZERO);
        let mut st = VaultState::empty("a", Hlc::ZERO);
        st.items.insert("i".repeat(32), login("https://example.com"));
        let id = "i".repeat(32);
        assert!(st.link_app(&mut clock, &id, "com.b.app").unwrap());
        assert!(st.link_app(&mut clock, &id, "com.a.app").unwrap());
        assert!(!st.link_app(&mut clock, &id, "com.a.app").unwrap());
        assert_eq!(st.items[&id].autofill_rule().apps, ["com.a.app", "com.b.app"]);
        assert!(st.link_app(&mut clock, &id, "not a package").is_err());
    }
}
