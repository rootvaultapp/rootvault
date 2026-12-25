//! Vault content model and deterministic merge (format.md §7.1–7.3).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::generator::Preset;
use crate::hlc::Hlc;

/// Number of superseded values kept per register.
pub const HISTORY_LIMIT: usize = 32;

/// Highest vault state version (`v`) this build reads and writes. A state's `v` is the
/// lowest version a reader needs to change it correctly (format.md §7.4): a state with a
/// higher `v` is shown read-only and nothing is written to it.
pub const STATE_VERSION: u32 = 1;

/// Keys of the vault state or of an item that this build does not know, kept unchanged
/// (format.md §7.4).
pub type Extra = BTreeMap<String, serde_json::Value>;

/// Optional value without JSON `null`: `{"some": v}` or `"none"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Opt<T> {
    Some(T),
    None,
}

impl<T> Opt<T> {
    pub fn as_ref(&self) -> Option<&T> {
        match self {
            Opt::Some(v) => Some(v),
            Opt::None => None,
        }
    }

    pub fn is_some(&self) -> bool {
        matches!(self, Opt::Some(_))
    }
}

impl<T> From<Option<T>> for Opt<T> {
    fn from(o: Option<T>) -> Self {
        match o {
            Some(v) => Opt::Some(v),
            None => Opt::None,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistEntry<T> {
    /// The value lost a concurrent edit.
    #[serde(default, skip_serializing_if = "is_false")]
    pub c: bool,
    pub hlc: Hlc,
    pub val: T,
}

/// Last-writer-wins register with history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reg<T> {
    #[serde(default = "Vec::new", skip_serializing_if = "Vec::is_empty")]
    pub hist: Vec<HistEntry<T>>,
    pub hlc: Hlc,
    pub val: T,
}

impl<T: Clone + PartialEq> Reg<T> {
    pub fn new(val: T, hlc: Hlc) -> Self {
        Reg { hist: Vec::new(), hlc, val }
    }

    /// Local edit. No-op if the value is unchanged.
    pub fn set(&mut self, val: T, hlc: Hlc) -> bool {
        if self.val == val {
            return false;
        }
        let old = std::mem::replace(&mut self.val, val);
        self.hist.push(HistEntry { c: false, hlc: self.hlc, val: old });
        self.hlc = hlc;
        // Writer clocks are unique during normal edits. Keep the existing local edit
        // behavior while trimming history without serializing values.
        self.hist.sort_by_key(|h| (std::cmp::Reverse(h.hlc), std::cmp::Reverse(h.c)));
        self.hist.dedup_by_key(|h| h.hlc);
        self.hist.truncate(HISTORY_LIMIT);
        true
    }
}

impl<T: Clone + PartialEq + Serialize> Reg<T> {
    fn knows(&self, hlc: Hlc) -> bool {
        self.hlc == hlc || self.hist.iter().any(|h| h.hlc == hlc)
    }

    /// Merge two versions. Returns the merged register and, if the edits were
    /// concurrent, the hlc of the winning value.
    pub fn merge(a: &Self, b: &Self) -> (Self, Option<Hlc>) {
        let mut hist: Vec<HistEntry<T>> = a.hist.iter().chain(&b.hist).cloned().collect();
        let (winner, conflict) = if a.hlc == b.hlc {
            let winner = if compare_tied_values(&a.val, &b.val).is_lt() { b } else { a };
            (winner, None)
        } else {
            let (newer, older) = if a.hlc > b.hlc { (a, b) } else { (b, a) };
            match (newer.knows(older.hlc), older.knows(newer.hlc)) {
                // Both knowing the other can only occur with inconsistent histories.
                (true, _) => (newer, None),
                (false, true) => (older, None),
                (false, false) => {
                    hist.push(HistEntry { c: true, hlc: older.hlc, val: older.val.clone() });
                    (newer, Some(newer.hlc))
                }
            }
        };
        hist.retain(|h| h.hlc != winner.hlc);
        normalize_hist(&mut hist);
        (Reg { hist, hlc: winner.hlc, val: winner.val.clone() }, conflict)
    }
}

/// Writers normally use a unique HLC for each edit. If two versions nevertheless
/// assign different values to it, compare their wire representations.
fn compare_tied_values<T: PartialEq + Serialize>(a: &T, b: &T) -> std::cmp::Ordering {
    if a == b {
        return std::cmp::Ordering::Equal;
    }
    let encode = |v: &T| zeroize::Zeroizing::new(
        serde_json::to_vec(v).expect("vault register values serialize to JSON"),
    );
    encode(a).cmp(&encode(b))
}

/// Dedupe by hlc (OR-ing conflict marks), newest first, truncated.
fn normalize_hist<T: PartialEq + Serialize>(hist: &mut Vec<HistEntry<T>>) {
    hist.sort_by(|x, y| y.hlc.cmp(&x.hlc).then_with(|| compare_tied_values(&y.val, &x.val)));
    hist.dedup_by(|later, earlier| {
        if later.hlc == earlier.hlc {
            earlier.c |= later.c;
            true
        } else {
            false
        }
    });
    hist.truncate(HISTORY_LIMIT);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    Text,
    Secret,
    Url,
    Email,
    Totp,
    Multiline,
    Bool,
    Date,
}

impl FieldKind {
    pub fn is_sensitive(self) -> bool {
        matches!(self, FieldKind::Secret | FieldKind::Totp)
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "text" => FieldKind::Text,
            "secret" => FieldKind::Secret,
            "url" => FieldKind::Url,
            "email" => FieldKind::Email,
            "totp" => FieldKind::Totp,
            "multiline" => FieldKind::Multiline,
            "bool" => FieldKind::Bool,
            "date" => FieldKind::Date,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FieldKind::Text => "text",
            FieldKind::Secret => "secret",
            FieldKind::Url => "url",
            FieldKind::Email => "email",
            FieldKind::Totp => "totp",
            FieldKind::Multiline => "multiline",
            FieldKind::Bool => "bool",
            FieldKind::Date => "date",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub kind: FieldKind,
    pub label: String,
    pub order: u32,
    pub value: String,
}

impl Drop for Field {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl std::fmt::Debug for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Field")
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("order", &self.order)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trash {
    /// Current hlcs of all item registers at the time of deletion.
    pub seen: Vec<Hlc>,
}

/// How an item's website is compared with the site of a login form (README "Smart
/// Autofill & URI Matching").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UriMatch {
    /// The same registrable domain (`login.example.co.uk` matches `example.co.uk`).
    #[default]
    Domain,
    /// The same host name.
    Host,
    /// Never offered for autofill.
    Never,
}

impl UriMatch {
    pub fn as_str(self) -> &'static str {
        match self {
            UriMatch::Domain => "domain",
            UriMatch::Host => "host",
            UriMatch::Never => "never",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "domain" => UriMatch::Domain,
            "host" => UriMatch::Host,
            "never" => UriMatch::Never,
            _ => return None,
        })
    }
}

/// Autofill settings of an item.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutofillRule {
    /// Android package names of the apps this login belongs to, sorted and unique.
    pub apps: Vec<String>,
    #[serde(rename = "match")]
    pub matching: UriMatch,
}

/// How a page rule compares the page's full address (design.md §15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PageMatch {
    /// The same address, without the fragment.
    Exact,
    /// The address starts with the pattern.
    Prefix,
    /// The pattern matches the whole address.
    Regex,
}

impl PageMatch {
    pub fn as_str(self) -> &'static str {
        match self {
            PageMatch::Exact => "exact",
            PageMatch::Prefix => "prefix",
            PageMatch::Regex => "regex",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "exact" => PageMatch::Exact,
            "prefix" => PageMatch::Prefix,
            "regex" => PageMatch::Regex,
            _ => return None,
        })
    }
}

/// A rule on the page's full address (format.md §7.1 `page_rule`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRule {
    #[serde(rename = "match")]
    pub matching: PageMatch,
    /// Empty for `exact` and `prefix`: the item's website.
    pub pattern: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub archived: Reg<bool>,
    /// Omitted until the user or the autofill service sets a rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autofill: Option<Reg<AutofillRule>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<Hlc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_ack: Option<Hlc>,
    pub created: Hlc,
    pub fields: BTreeMap<String, Reg<Opt<Field>>>,
    /// Omitted until the user sets a rule on the page's full address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_rule: Option<Reg<Opt<PageRule>>>,
    pub tags: Reg<Vec<String>>,
    pub template: String,
    pub title: Reg<String>,
    pub trash: Reg<Opt<Trash>>,
    /// Keys written by a newer build (format.md §7.4).
    #[serde(flatten)]
    pub extra: Extra,
}

impl Item {
    pub fn new(template: &str, title: &str, hlc: Hlc) -> Self {
        Item {
            archived: Reg::new(false, hlc),
            autofill: None,
            conflict: None,
            conflict_ack: None,
            created: hlc,
            fields: BTreeMap::new(),
            page_rule: None,
            tags: Reg::new(Vec::new(), hlc),
            template: template.to_string(),
            title: Reg::new(title.to_string(), hlc),
            trash: Reg::new(Opt::None, hlc),
            extra: Extra::new(),
        }
    }

    /// Current hlcs of all content registers (everything except `trash`), including
    /// registers under keys this build does not know.
    fn content_hlcs(&self) -> BTreeSet<Hlc> {
        let mut s: BTreeSet<Hlc> = [self.archived.hlc, self.tags.hlc, self.title.hlc].into();
        s.extend(self.fields.values().map(|f| f.hlc));
        s.extend(self.autofill.as_ref().map(|r| r.hlc));
        s.extend(self.page_rule.as_ref().map(|r| r.hlc));
        s.extend(self.extra.values().filter_map(as_reg).map(|r| r.hlc));
        s
    }

    /// The item's autofill rule (the default when none was set).
    pub fn autofill_rule(&self) -> AutofillRule {
        self.autofill.as_ref().map(|r| r.val.clone()).unwrap_or_default()
    }

    /// Change the autofill rule. No-op if it is unchanged.
    pub fn set_autofill(&mut self, mut rule: AutofillRule, hlc: Hlc) -> bool {
        rule.apps.sort();
        rule.apps.dedup();
        match &mut self.autofill {
            Some(r) => r.set(rule, hlc),
            None if rule == AutofillRule::default() => false,
            None => {
                self.autofill = Some(Reg::new(rule, hlc));
                true
            }
        }
    }

    /// The item's rule on the page's full address, if one is set.
    pub fn page_rule(&self) -> Option<&PageRule> {
        self.page_rule.as_ref().and_then(|r| r.val.as_ref())
    }

    /// Set or clear the page rule. No-op if it is unchanged.
    pub fn set_page_rule(&mut self, rule: Option<PageRule>, hlc: Hlc) -> bool {
        match &mut self.page_rule {
            Some(r) => r.set(rule.into(), hlc),
            None if rule.is_none() => false,
            None => {
                self.page_rule = Some(Reg::new(rule.into(), hlc));
                true
            }
        }
    }

    pub fn is_trashed(&self) -> bool {
        match &self.trash.val {
            Opt::Some(t) => self.content_hlcs().iter().all(|h| t.seen.contains(h)),
            Opt::None => false,
        }
    }

    pub fn delete(&mut self, hlc: Hlc) {
        let seen: Vec<Hlc> = self.content_hlcs().into_iter().collect();
        self.trash.set(Opt::Some(Trash { seen }), hlc);
    }

    pub fn restore(&mut self, hlc: Hlc) {
        self.trash.set(Opt::None, hlc);
    }

    pub fn has_open_conflict(&self) -> bool {
        match (self.conflict, self.conflict_ack) {
            (Some(c), Some(a)) => c > a,
            (Some(_), None) => true,
            _ => false,
        }
    }

    pub fn field(&self, key: &str) -> Option<&Field> {
        self.fields.get(key).and_then(|r| r.val.as_ref())
    }

    /// A username or email suitable for display without revealing sensitive fields.
    pub fn public_login_name(&self) -> Option<&str> {
        ["username", "email"].into_iter().filter_map(|key| self.field(key))
            .find(|field| !field.kind.is_sensitive() && !field.value.is_empty())
            .map(|field| field.value.as_str())
    }

    /// Live fields ordered for display.
    pub fn live_fields(&self) -> Vec<(&str, &Field)> {
        let mut v: Vec<(&str, &Field)> = self
            .fields
            .iter()
            .filter_map(|(k, r)| r.val.as_ref().map(|f| (k.as_str(), f)))
            .collect();
        v.sort_by(|a, b| a.1.order.cmp(&b.1.order).then(a.0.cmp(b.0)));
        v
    }

    /// Set a field value, keeping kind/label/order if the field exists.
    pub fn set_field(&mut self, key: &str, field: Field, hlc: Hlc) -> bool {
        match self.fields.get_mut(key) {
            Some(r) => r.set(Opt::Some(field), hlc),
            None => {
                self.fields.insert(key.to_string(), Reg::new(Opt::Some(field), hlc));
                true
            }
        }
    }

    pub fn remove_field(&mut self, key: &str, hlc: Hlc) -> bool {
        match self.fields.get_mut(key) {
            Some(r) => r.set(Opt::None, hlc),
            None => false,
        }
    }

    pub fn merge(a: &Item, b: &Item) -> Item {
        let mut conflicts: Vec<Hlc> = Vec::new();
        let mut m = |x: Option<Hlc>| conflicts.extend(x);

        let (archived, c) = Reg::merge(&a.archived, &b.archived);
        m(c);
        let (tags, c) = Reg::merge(&a.tags, &b.tags);
        m(c);
        let (title, c) = Reg::merge(&a.title, &b.title);
        m(c);
        let (trash, c) = Reg::merge(&a.trash, &b.trash);
        m(c);
        let autofill = match (&a.autofill, &b.autofill) {
            (Some(x), Some(y)) => {
                let (r, c) = Reg::merge(x, y);
                m(c);
                Some(r)
            }
            (x, y) => x.clone().or_else(|| y.clone()),
        };
        let page_rule = match (&a.page_rule, &b.page_rule) {
            (Some(x), Some(y)) => {
                let (r, c) = Reg::merge(x, y);
                m(c);
                Some(r)
            }
            (x, y) => x.clone().or_else(|| y.clone()),
        };
        let extra = merge_extra(&a.extra, &b.extra, &mut m);
        let mut fields = BTreeMap::new();
        for key in a.fields.keys().chain(b.fields.keys()) {
            if fields.contains_key(key) {
                continue;
            }
            let r = match (a.fields.get(key), b.fields.get(key)) {
                (Some(x), Some(y)) => {
                    let (r, c) = Reg::merge(x, y);
                    m(c);
                    r
                }
                (Some(x), None) | (None, Some(x)) => x.clone(),
                (None, None) => unreachable!(),
            };
            fields.insert(key.clone(), r);
        }
        // Identity fields are fixed at creation; pick deterministically if they differ.
        let (created, template) = std::cmp::min(
            (a.created, a.template.clone()),
            (b.created, b.template.clone()),
        );
        let mut item = Item {
            archived,
            autofill,
            conflict: a.conflict.max(b.conflict),
            conflict_ack: a.conflict_ack.max(b.conflict_ack),
            created,
            fields,
            page_rule,
            tags,
            template,
            title,
            trash,
            extra,
        };
        // An edit the deleting device had not seen restores the item.
        if item.trash.val.is_some() && !item.is_trashed() && (a.is_trashed() || b.is_trashed()) {
            conflicts.push(item.trash.hlc);
        }
        if let Some(c) = conflicts.into_iter().max() {
            item.conflict = item.conflict.max(Some(c));
        }
        item
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TagDef {
    pub color: String,
    pub name: String,
}

/// Named tag colors offered by the apps (a tag may also use `#rrggbb`).
pub const TAG_COLORS: &[&str] = &["gray", "red", "orange", "yellow", "green", "teal", "blue", "purple", "pink"];

/// Case-insensitive comparison of user-facing names (titles, labels, tags, templates),
/// with Unicode lowercasing ("Über" equals "über").
pub fn eq_fold(a: &str, b: &str) -> bool {
    a.chars().flat_map(char::to_lowercase).eq(b.chars().flat_map(char::to_lowercase))
}

pub fn is_valid_color(c: &str) -> bool {
    TAG_COLORS.contains(&c)
        || (c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|x| x.is_ascii_hexdigit()))
}

/// One field of a user-defined item template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateFieldDef {
    pub key: String,
    pub kind: FieldKind,
    pub label: String,
}

/// User-defined item template ("item type"), synced with the vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateDef {
    pub fields: Vec<TemplateFieldDef>,
    pub name: String,
}

/// Synced generator preferences (README "Smart Field Dropdowns").
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prefs {
    /// Domain with a catch-all mailbox for random addresses (empty: unset).
    pub catch_all: String,
    /// The user's primary email addresses.
    pub emails: Vec<String>,
}

/// One generated value in the synced generator history (README "Generator History").
/// The hlc identifies the entry; it is unique per device and orders the history.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenEntry {
    pub hlc: Hlc,
    /// "password", "passphrase", "username", "email" or "ssh".
    pub kind: String,
    pub value: String,
}

impl Drop for GenEntry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl std::fmt::Debug for GenEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenEntry").field("hlc", &self.hlc).field("kind", &self.kind).finish_non_exhaustive()
    }
}

/// Entries kept in the generator history.
pub const GEN_HISTORY_LIMIT: usize = 50;

/// Union of two histories: newest first, deduplicated by hlc, without entries at or
/// below the clear marker, at most [`GEN_HISTORY_LIMIT`] entries.
fn merge_history(a: &[GenEntry], b: &[GenEntry], cleared: Hlc) -> Vec<GenEntry> {
    let mut out: Vec<GenEntry> = a.iter().chain(b).filter(|e| e.hlc > cleared).cloned().collect();
    out.sort_by(|x, y| y.hlc.cmp(&x.hlc).then_with(|| (&y.kind, &y.value).cmp(&(&x.kind, &x.value))));
    out.dedup_by(|later, earlier| later.hlc == earlier.hlc);
    out.truncate(GEN_HISTORY_LIMIT);
    out
}

fn hlc_zero() -> Hlc {
    Hlc::ZERO
}

fn empty_prefs() -> Reg<Prefs> {
    Reg::new(Prefs::default(), Hlc::ZERO)
}

/// Link from a main vault to a sub-vault (design.md §6 Implementation): everything a
/// device of the main vault needs to add itself to the sub-vault.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultLink {
    /// The block that added the link device: verification of the sub-vault's chain
    /// starts here.
    pub anchor: crate::crypto::Hash,
    pub anchor_height: u64,
    /// Key file of the link device (a member of the sub-vault).
    #[serde(with = "crate::encoding::b64_bytes")]
    pub device_key: Vec<u8>,
    /// Device secret of the link device.
    #[serde(with = "crate::encoding::b64_bytes")]
    pub device_secret: Vec<u8>,
    /// Name of the sub-vault.
    pub name: String,
    /// Master password of the sub-vault.
    pub password: String,
    /// Store locator of the sub-vault (format.md §8).
    pub store: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_auth: Option<crate::store::StoreAuth>,
    /// Vault id of the sub-vault.
    pub vault: String,
}

impl Drop for VaultLink {
    fn drop(&mut self) {
        self.device_secret.zeroize();
        self.password.zeroize();
    }
}

impl std::fmt::Debug for VaultLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultLink").field("name", &self.name).field("vault", &self.vault).field("store", &self.store).finish_non_exhaustive()
    }
}

/// What the vault remembers about a paper backup (design.md §16), by the id of its device.
/// Only for display: whether the backup works is decided by the membership chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaperInfo {
    pub key: crate::paper::KeyPlace,
    /// Restoring asks for the master password from the day it was made.
    pub protected: bool,
    /// Salt of the master password at that time (hex); the vault's salt changes with it.
    pub salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split: Option<crate::paper::Split>,
    /// Digest of the store address and login on the sheet.
    pub store: crate::crypto::Hash,
}

impl PaperInfo {
    /// What restoring takes, for the device lists.
    pub fn summary(&self) -> String {
        let mut needs = vec![match self.split {
            Some(s) => format!("{} of {} sheets", s.need, s.of),
            None => "the sheet".into(),
        }];
        match self.key {
            crate::paper::KeyPlace::Sheet => needs.push("the key written on it".into()),
            crate::paper::KeyPlace::Separate => needs.push("the key page".into()),
            crate::paper::KeyPlace::None => {}
        }
        if self.protected {
            needs.push("the master password from that day".into());
        }
        format!("needs {}", needs.join(" + "))
    }
}

/// Decrypted content of a snapshot.
///
/// Fields added after the first vaults were created default to empty, so states
/// written by earlier builds still load (they are rewritten in the new shape). Keys
/// written by newer builds are kept in `extra` (format.md §7.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultState {
    pub author: String,
    /// Generator history, newest first (synced so every device sees it).
    #[serde(default)]
    pub history: Vec<GenEntry>,
    /// "Clear history" marker: entries at or below this hlc are gone on every device.
    #[serde(default = "hlc_zero")]
    pub history_cleared: Hlc,
    pub hlc: Hlc,
    pub items: BTreeMap<String, Item>,
    /// Links to sub-vaults (design.md §6); sub-vaults hold nothing about this vault.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub links: BTreeMap<String, Reg<Opt<VaultLink>>>,
    /// Paper backups by device id. Entries of removed devices stay and mean nothing.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub papers: BTreeMap<String, Reg<Opt<PaperInfo>>>,
    #[serde(default = "empty_prefs")]
    pub prefs: Reg<Prefs>,
    #[serde(default)]
    pub presets: BTreeMap<String, Reg<Opt<Preset>>>,
    /// Items purged from the trash: item id → the trash hlc that was purged. Merging a
    /// copy that still holds the trashed item drops it again (design.md §4 Garbage
    /// collection).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub purged: BTreeMap<String, Hlc>,
    /// Snapshots whose content this state includes: per writing device the highest
    /// snapshot hlc, sorted. Lets garbage collection and the rollback check tell a
    /// merged snapshot from a hidden one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seen: Vec<Hlc>,
    pub tags: BTreeMap<String, Reg<Opt<TagDef>>>,
    #[serde(default)]
    pub templates: BTreeMap<String, Reg<Opt<TemplateDef>>>,
    /// Whether the health audit rates the passwords of a custom item type, by template id.
    /// A type without an entry is rated. A key of its own rather than one in
    /// [`TemplateDef`], so older builds keep it (format.md §7.4).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub type_checks: BTreeMap<String, Reg<bool>>,
    /// The lowest state version a reader needs to change this state (format.md §7.4).
    pub v: u32,
    /// Keys written by a newer build (format.md §7.4).
    #[serde(flatten)]
    pub extra: Extra,
}

/// A value under an unknown key that has the shape of a register.
fn as_reg(v: &serde_json::Value) -> Option<Reg<serde_json::Value>> {
    if !v.as_object().is_some_and(|o| o.contains_key("hlc") && o.contains_key("val")) {
        return None;
    }
    serde_json::from_value(v.clone()).ok()
}

/// Merge two values of a key this build does not know (format.md §7.4): registers as
/// registers, other objects key by key, anything else by keeping the larger canonical
/// encoding. Concurrent register edits are reported through `conflict`.
fn merge_unknown(a: &serde_json::Value, b: &serde_json::Value, conflict: &mut impl FnMut(Option<Hlc>)) -> serde_json::Value {
    use serde_json::Value;
    if a == b {
        return a.clone();
    }
    if let (Some(x), Some(y)) = (as_reg(a), as_reg(b)) {
        let (r, c) = Reg::merge(&x, &y);
        conflict(c);
        if let Ok(v) = serde_json::to_value(r) {
            return v;
        }
    }
    if let (Value::Object(x), Value::Object(y)) = (a, b)
        && as_reg(a).is_none()
        && as_reg(b).is_none()
    {
        let mut out = x.clone();
        for (k, v) in y {
            let merged = match x.get(k) {
                Some(w) => merge_unknown(w, v, conflict),
                None => v.clone(),
            };
            out.insert(k.clone(), merged);
        }
        return Value::Object(out);
    }
    let enc = |v: &Value| serde_json::to_vec(v).unwrap_or_default();
    if enc(a) >= enc(b) { a.clone() } else { b.clone() }
}

/// Union of the unknown keys of two versions.
fn merge_extra(a: &Extra, b: &Extra, conflict: &mut impl FnMut(Option<Hlc>)) -> Extra {
    let mut out = a.clone();
    for (k, v) in b {
        let merged = match a.get(k) {
            Some(w) => merge_unknown(w, v, conflict),
            None => v.clone(),
        };
        out.insert(k.clone(), merged);
    }
    out
}

/// Decode a decrypted vault state (format.md §7.4). Keys this build does not know are
/// kept. A state that needs a newer reader and does not fit this build's types gives
/// [`Error::NeedsUpdate`](crate::Error::NeedsUpdate).
pub fn decode_state(value: serde_json::Value) -> crate::Result<VaultState> {
    crate::encoding::check_value(&value)?;
    let v = value.get("v").and_then(serde_json::Value::as_u64).unwrap_or(0);
    if v == 0 || v > u64::from(u32::MAX) {
        return Err(crate::Error::Format("vault state without a valid version".into()));
    }
    match serde_json::from_value::<VaultState>(value) {
        Ok(st) => Ok(st),
        Err(_) if v > u64::from(STATE_VERSION) => Err(crate::Error::NeedsUpdate(v as u32)),
        Err(e) => Err(crate::Error::Format(e.to_string())),
    }
}

/// Drop items whose trash event was purged. An item restored or trashed again later (a
/// newer trash hlc) stays. So does a copy from before the item was trashed that was edited
/// after the purged trash event; one without such an edit is an old copy from a device
/// that was offline since before the item was trashed, and goes too.
fn drop_purged(items: &mut BTreeMap<String, Item>, purged: &BTreeMap<String, Hlc>) {
    items.retain(|id, i| {
        let Some(p) = purged.get(id) else { return true };
        let gone = i.trash.hlc <= *p && (i.is_trashed() || i.content_hlcs().into_iter().all(|h| h <= *p));
        !gone
    });
}

/// Raise the entry of `hlc`'s node to `hlc` (one entry per node, sorted by node).
fn note_seen(seen: &mut Vec<Hlc>, hlc: Hlc) {
    match seen.iter_mut().find(|h| h.node == hlc.node) {
        Some(h) => *h = (*h).max(hlc),
        None => seen.push(hlc),
    }
    seen.sort_by_key(|h| h.node);
}

pub fn covers(seen: &[Hlc], hlc: Hlc) -> bool {
    seen.iter().any(|h| h.node == hlc.node && *h >= hlc)
}

/// Merge two maps of registers key by key.
fn merge_regs<T: Clone + PartialEq + Serialize>(a: &BTreeMap<String, Reg<T>>, b: &BTreeMap<String, Reg<T>>) -> BTreeMap<String, Reg<T>> {
    let mut out = a.clone();
    for (id, r) in b {
        let merged = match out.get(id) {
            Some(x) => Reg::merge(x, r).0,
            None => r.clone(),
        };
        out.insert(id.clone(), merged);
    }
    out
}

impl VaultState {
    /// Add a generated value to the history (skips a repeat of the newest entry).
    pub fn record_generated(&mut self, kind: &str, value: &str, hlc: Hlc) {
        if value.is_empty() || self.history.first().is_some_and(|e| e.value == value) {
            return;
        }
        let entry = GenEntry { hlc, kind: kind.to_string(), value: value.to_string() };
        self.history = merge_history(std::slice::from_ref(&entry), &self.history, self.history_cleared);
    }

    /// Clear the history on every device.
    pub fn clear_history(&mut self, hlc: Hlc) {
        self.history.clear();
        self.history_cleared = self.history_cleared.max(hlc);
    }

    pub fn empty(author: &str, hlc: Hlc) -> Self {
        VaultState {
            author: author.to_string(),
            history: Vec::new(),
            history_cleared: Hlc::ZERO,
            hlc,
            items: BTreeMap::new(),
            links: BTreeMap::new(),
            papers: BTreeMap::new(),
            prefs: empty_prefs(),
            presets: BTreeMap::new(),
            purged: BTreeMap::new(),
            seen: Vec::new(),
            tags: BTreeMap::new(),
            templates: BTreeMap::new(),
            type_checks: BTreeMap::new(),
            v: STATE_VERSION,
            extra: Extra::new(),
        }
    }

    pub fn merge(a: &VaultState, b: &VaultState) -> VaultState {
        let mut items = a.items.clone();
        for (id, item) in &b.items {
            let merged = match items.get(id) {
                Some(x) => Item::merge(x, item),
                None => item.clone(),
            };
            items.insert(id.clone(), merged);
        }
        let (hlc, author) = (a.hlc, &a.author).max((b.hlc, &b.author));
        let history_cleared = a.history_cleared.max(b.history_cleared);
        let mut purged = a.purged.clone();
        for (id, h) in &b.purged {
            let e = purged.entry(id.clone()).or_insert(*h);
            *e = (*e).max(*h);
        }
        drop_purged(&mut items, &purged);
        let mut seen = BTreeMap::<_, Hlc>::new();
        for &h in a.seen.iter().chain(&b.seen) {
            let entry = seen.entry(h.node).or_insert(h);
            *entry = (*entry).max(h);
        }
        VaultState {
            author: author.clone(),
            history: merge_history(&a.history, &b.history, history_cleared),
            history_cleared,
            hlc,
            items,
            links: merge_regs(&a.links, &b.links),
            papers: merge_regs(&a.papers, &b.papers),
            prefs: Reg::merge(&a.prefs, &b.prefs).0,
            presets: merge_regs(&a.presets, &b.presets),
            purged,
            seen: seen.into_values().collect(),
            tags: merge_regs(&a.tags, &b.tags),
            templates: merge_regs(&a.templates, &b.templates),
            type_checks: merge_regs(&a.type_checks, &b.type_checks),
            v: a.v.max(b.v),
            extra: merge_extra(&a.extra, &b.extra, &mut |_| {}),
        }
    }

    pub fn merge_all<'a>(states: impl IntoIterator<Item = &'a VaultState>) -> Option<VaultState> {
        let mut it = states.into_iter();
        let first = it.next()?.clone();
        Some(it.fold(first, |acc, s| VaultState::merge(&acc, s)))
    }

    /// Largest hlc anywhere in the state (to advance the local clock).
    pub fn max_hlc(&self) -> Hlc {
        let mut m = self.hlc;
        for item in self.items.values() {
            for h in item.content_hlcs() {
                m = m.max(h);
            }
            m = m.max(item.trash.hlc);
        }
        m = m.max(self.prefs.hlc).max(self.history_cleared);
        for h in self.purged.values().chain(self.seen.iter()) {
            m = m.max(*h);
        }
        for h in self.history.iter().map(|e| e.hlc) {
            m = m.max(h);
        }
        for h in self.tags.values().map(|r| r.hlc).chain(self.presets.values().map(|r| r.hlc)).chain(self.templates.values().map(|r| r.hlc)).chain(self.links.values().map(|r| r.hlc)).chain(self.type_checks.values().map(|r| r.hlc)).chain(self.papers.values().map(|r| r.hlc)) {
            m = m.max(h);
        }
        m
    }

    /// Record that this state includes the snapshot written at `hlc`.
    pub fn note_seen(&mut self, hlc: Hlc) {
        note_seen(&mut self.seen, hlc);
    }

    /// Whether this state includes the content of the snapshot written at `hlc` (by the
    /// device whose node is in the hlc).
    pub fn covers(&self, hlc: Hlc) -> bool {
        covers(&self.seen, hlc)
    }

    /// Forget a clear-history marker and purge tombstones later than `limit_ms` (now plus
    /// the largest accepted clock skew). Applied to every state received from another
    /// device: a member with a far-future clock, or a hostile one, must not disable the
    /// generator history or skip the trash period for good (format.md §10).
    pub fn drop_future_markers(&mut self, limit_ms: u64) {
        if self.history_cleared.millis() > limit_ms {
            self.history_cleared = Hlc::ZERO;
        }
        self.purged.retain(|_, h| h.millis() <= limit_ms);
    }

    /// Items in the trash since before `cutoff_ms`, with their trash hlc.
    pub fn purgeable(&self, cutoff_ms: u64) -> Vec<(String, Hlc)> {
        self.items
            .iter()
            .filter(|(_, i)| i.is_trashed() && i.trash.hlc.millis() < cutoff_ms)
            .map(|(id, i)| (id.clone(), i.trash.hlc))
            .collect()
    }

    /// Delete trashed items for good, keeping a tombstone so that merging an older copy
    /// does not bring them back. Returns the number of items purged.
    pub fn purge(&mut self, items: &[(String, Hlc)]) -> usize {
        let mut n = 0;
        for (id, h) in items {
            let e = self.purged.entry(id.clone()).or_insert(*h);
            *e = (*e).max(*h);
            n += usize::from(self.items.get(id).is_some_and(|i| i.is_trashed() && i.trash.hlc <= *h));
        }
        drop_purged(&mut self.items, &self.purged);
        n
    }

    pub fn tag_name(&self, id: &str) -> Option<&str> {
        self.tags.get(id).and_then(|r| r.val.as_ref()).map(|t| t.name.as_str())
    }

    /// Sub-vault links that are not deleted, by name.
    pub fn live_links(&self) -> Vec<(&str, &VaultLink)> {
        let mut v: Vec<(&str, &VaultLink)> = self.links.iter().filter_map(|(id, r)| r.val.as_ref().map(|l| (id.as_str(), l))).collect();
        v.sort_by(|a, b| a.1.name.to_lowercase().cmp(&b.1.name.to_lowercase()).then(a.0.cmp(b.0)));
        v
    }

    /// A link by id prefix or (case-insensitive) sub-vault name.
    pub fn resolve_link(&self, query: &str) -> crate::Result<String> {
        let q = query.trim();
        let hits: Vec<&str> = self
            .live_links()
            .into_iter()
            .filter(|(id, l)| (!q.is_empty() && id.starts_with(q)) || eq_fold(&l.name, q))
            .map(|(id, _)| id)
            .collect();
        match hits.as_slice() {
            [one] => Ok(one.to_string()),
            [] => Err(crate::Error::NotFound(format!("no sub-vault link matches {q:?}"))),
            _ => Err(crate::Error::invalid("several sub-vault links match; use the id")),
        }
    }

    pub fn add_link(&mut self, clock: &mut crate::hlc::Clock, link: VaultLink) -> String {
        let id = crate::encoding::hex(&crate::crypto::random::<16>());
        self.links.insert(id.clone(), Reg::new(Opt::Some(link), clock.tick()));
        id
    }

    pub fn remove_link(&mut self, clock: &mut crate::hlc::Clock, id: &str) -> crate::Result<()> {
        let r = self.links.get_mut(id).ok_or_else(|| crate::Error::NotFound(format!("link {id}")))?;
        r.set(Opt::None, clock.tick());
        Ok(())
    }

    pub fn tag_by_name(&self, name: &str) -> Option<&str> {
        self.tags.iter().find_map(|(id, r)| match r.val.as_ref() {
            Some(t) if eq_fold(&t.name, name) => Some(id.as_str()),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(wall: u64, node: u8) -> Hlc {
        Hlc { wall, counter: 0, node: [node; 8] }
    }

    fn field(v: &str) -> Field {
        Field { kind: FieldKind::Secret, label: "Password".into(), order: 0, value: v.into() }
    }

    #[test]
    fn sequential_edit_no_conflict() {
        let mut a = Reg::new("v0".to_string(), h(1, 1));
        let base = a.clone();
        a.set("v1".into(), h(2, 1));
        a.set("v2".into(), h(3, 1));
        let (m, c) = Reg::merge(&a, &base);
        assert_eq!(m.val, "v2");
        assert!(c.is_none());
        let (m2, c2) = Reg::merge(&base, &a);
        assert_eq!(m, m2);
        assert!(c2.is_none());
    }

    #[test]
    fn concurrent_edit_newer_wins_loser_in_history() {
        let base = Reg::new("v0".to_string(), h(1, 1));
        let mut a = base.clone();
        a.set("a".into(), h(5, 1));
        let mut b = base.clone();
        b.set("b".into(), h(4, 2));
        let (m, c) = Reg::merge(&a, &b);
        assert_eq!(m.val, "a");
        assert_eq!(c, Some(h(5, 1)));
        assert!(m.hist.iter().any(|e| e.val == "b" && e.c));
        assert!(m.hist.iter().any(|e| e.val == "v0" && !e.c));
        assert_eq!(Reg::merge(&b, &a).0, m, "merge is commutative");
    }

    #[test]
    fn complete_states_commute_even_with_timestamp_collisions() {
        let stamp = h(9, 1);
        let old = h(8, 1);
        let mut a = VaultState::empty("a", stamp);
        let mut b = VaultState::empty("b", stamp);
        for (state, value, conflict) in [(&mut a, "a", true), (&mut b, "b", false)] {
            state.prefs.val.catch_all = value.into();
            state.record_generated("password", value, stamp);
            let mut item = Item::new("login", value, stamp);
            item.title.hist.push(HistEntry { c: conflict, hlc: old, val: value.into() });
            state.extra.insert("future".into(), serde_json::to_value(&item.title).unwrap());
            state.items.insert("id".into(), item);
        }
        a.seen = vec![h(9, 2), old, stamp];
        b.seen = vec![h(10, 2), old];
        let merged = VaultState::merge(&a, &b);
        assert_eq!(merged, VaultState::merge(&b, &a));
        assert_eq!(crate::encoding::to_canonical(&merged).unwrap(),
            crate::encoding::to_canonical(&VaultState::merge(&b, &a)).unwrap());
        assert_eq!(merged.author, "b");
        assert_eq!(merged.history[0].value, "b");
        assert_eq!(merged.prefs.val.catch_all, "b");
        assert_eq!(merged.seen, vec![stamp, h(10, 2)]);
        let title = &merged.items["id"].title;
        assert_eq!(title.val, "b");
        assert_eq!(title.hist, vec![HistEntry { c: true, hlc: old, val: "b".into() }]);
        assert!(!merged.items["id"].has_open_conflict());
    }

    #[test]
    fn mutually_referenced_register_heads_commute() {
        let mut a = Reg::new("a", h(8, 1));
        let mut b = Reg::new("b", h(9, 1));
        a.hist.push(HistEntry { c: false, hlc: b.hlc, val: b.val });
        b.hist.push(HistEntry { c: false, hlc: a.hlc, val: a.val });
        let (merged, conflict) = Reg::merge(&a, &b);
        assert_eq!((merged.clone(), conflict), Reg::merge(&b, &a));
        assert_eq!(merged.val, "b");
        assert_eq!(conflict, None);
    }

    #[test]
    fn merge_is_associative_and_idempotent() {
        let base = Reg::new(0u32, h(1, 0));
        let mut x = base.clone();
        x.set(1, h(2, 1));
        let mut y = base.clone();
        y.set(2, h(3, 2));
        let mut z = base.clone();
        z.set(3, h(4, 3));
        let l = Reg::merge(&Reg::merge(&x, &y).0, &z).0;
        let r = Reg::merge(&x, &Reg::merge(&y, &z).0).0;
        assert_eq!(l, r);
        assert_eq!(Reg::merge(&l, &l).0, l);
    }

    fn title_snapshot(parent: &VaultState, title: &str, edit: Hlc, id: &str) -> VaultState {
        let mut state = parent.clone();
        assert!(state.items.get_mut(id).unwrap().title.set(title.into(), edit));
        state.author = crate::encoding::hex(&edit.node.repeat(2));
        state.hlc = Hlc { counter: edit.counter + 1, ..edit };
        state.note_seen(state.hlc);
        state
    }

    const THREE_WAY_ORDERS: [[usize; 3]; 6] =
        [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

    #[test]
    fn three_way_title_history_depends_on_when_a_concurrent_loser_is_seen() {
        let id = "11".repeat(16);
        let mut base = VaultState::empty("01010101010101010101010101010101", h(2, 1));
        base.items.insert(id.clone(), Item::new("note", "base", h(1, 1)));
        base.note_seen(base.hlc);
        let a = title_snapshot(&base, "a", h(3, 1), &id);
        let b = title_snapshot(&base, "b", h(4, 2), &id);
        let c = title_snapshot(&a, "c", h(5, 1), &id);

        // A -> C, with B concurrent to both. Merging A and B records A as a
        // loser. If C absorbs A first, B later competes with C alone. The v1
        // history ORs existing marks, and carries no per-edit causal context
        // with which to replay earlier comparisons in a folded state.
        let expected = VaultState::merge(&VaultState::merge(&a, &c), &b);
        assert_eq!(expected.items[&id].conflict, Some(h(5, 1)));
        assert!(expected.items[&id].has_open_conflict());
        let title = &expected.items[&id].title;
        assert_eq!(title.val, "c");
        assert_eq!(
            title.hist.iter().map(|e| (e.val.as_str(), e.c)).collect::<Vec<_>>(),
            [("b", true), ("a", false), ("base", false)],
        );
        let mut a_conflicted = expected.clone();
        a_conflicted.items.get_mut(&id).unwrap().title.hist[1].c = true;
        let states = [&a, &b, &c];
        for [i, j, k] in THREE_WAY_ORDERS {
            let [x, y, z] = [states[i], states[j], states[k]];
            let left = if k == 2 { &a_conflicted } else { &expected };
            let right = if i == 2 { &a_conflicted } else { &expected };
            assert_eq!(&VaultState::merge_all([x, y, z]).unwrap(), left);
            assert_eq!(&VaultState::merge(x, &VaultState::merge(y, z)), right);
        }
    }

    #[test]
    fn three_way_title_history_converges_for_a_chain_and_for_independent_edits() {
        let id = "11".repeat(16);
        let mut base = VaultState::empty("01010101010101010101010101010101", h(2, 1));
        base.items.insert(id.clone(), Item::new("note", "base", h(1, 1)));
        base.note_seen(base.hlc);
        let a = title_snapshot(&base, "a", h(3, 1), &id);
        for sequential in [true, false] {
            let b = title_snapshot(if sequential { &a } else { &base }, "b", h(4, 2), &id);
            let c = title_snapshot(if sequential { &b } else { &base }, "c", h(5, 3), &id);
            let states = [&a, &b, &c];
            let expected = VaultState::merge_all(states).unwrap();
            let item = &expected.items[&id];
            assert_eq!(item.has_open_conflict(), !sequential);
            assert_eq!(item.title.val, "c");
            assert_eq!(
                item.title.hist.iter().map(|e| (e.val.as_str(), e.c)).collect::<Vec<_>>(),
                [("b", !sequential), ("a", !sequential), ("base", false)],
            );
            for [i, j, k] in THREE_WAY_ORDERS {
                let [x, y, z] = [states[i], states[j], states[k]];
                assert_eq!(VaultState::merge_all([x, y, z]).unwrap(), expected);
                assert_eq!(VaultState::merge(x, &VaultState::merge(y, z)), expected);
            }
            assert_eq!(VaultState::merge(&expected, &expected), expected);
        }
    }

    #[test]
    fn bounded_register_history_can_forget_a_sequential_predecessor() {
        let base = Reg::new("base".to_owned(), h(1, 1));
        let mut a = base.clone();
        a.set("a".into(), h(2, 1));
        let mut sequential = a.clone();
        let mut concurrent = base;
        for index in 0..=HISTORY_LIMIT {
            let value = format!("b{index}");
            let edit = h(3 + index as u64, 2);
            sequential.set(value.clone(), edit);
            concurrent.set(value, edit);
        }
        assert_eq!(sequential.hist.len(), HISTORY_LIMIT);
        assert_eq!(sequential, concurrent);
        assert!(!sequential.knows(a.hlc));

        // The register merge receives identical inputs. Absence from the
        // bounded log is insufficient to classify A as a concurrent edit.
        // Today the conservative warning survives even though the loser is
        // too old to retain in the merged history.
        let (merged, conflict) = Reg::merge(&a, &sequential);
        assert_eq!(conflict, Some(sequential.hlc));
        assert_eq!(merged, sequential);
        assert_eq!((merged, conflict), Reg::merge(&concurrent, &a));
    }

    /// format.md §7.4: keys of a newer build survive decoding, encoding and merging.
    #[test]
    fn unknown_keys_are_kept_and_merged() {
        use serde_json::json;
        let id = "a".repeat(32);
        let mut st = VaultState::empty("dev", h(1, 1));
        st.items.insert(id.clone(), Item::new("login", "Example", h(1, 1)));
        let mut v = serde_json::to_value(&st).unwrap();
        v["future"] = json!({"x": {"hlc": h(2, 1), "val": "one"}});
        v["items"][&id]["pins"] = json!({"hlc": h(2, 1), "val": [1, 2]});
        let a = decode_state(v.clone()).unwrap();
        assert_eq!(serde_json::to_value(&a).unwrap(), v, "nothing is dropped");
        assert_eq!(crate::encoding::from_canonical::<VaultState>(&crate::encoding::to_canonical(&a).unwrap()).unwrap(), a);

        // A newer device edits the unknown item register; another adds a map entry.
        let mut vb = v.clone();
        vb["items"][&id]["pins"] = json!({"hist": [{"hlc": h(2, 1), "val": [1, 2]}], "hlc": h(3, 2), "val": [3]});
        vb["future"]["y"] = json!({"hlc": h(3, 2), "val": "two"});
        let b = decode_state(vb).unwrap();
        let m = VaultState::merge(&a, &b);
        assert_eq!(VaultState::merge(&b, &a), m, "commutative");
        assert_eq!(m.items[&id].extra["pins"]["val"], json!([3]), "the later register value wins");
        assert!(!m.items[&id].has_open_conflict(), "a sequential edit is no conflict");
        assert_eq!(m.extra["future"].as_object().unwrap().len(), 2, "maps of registers are unioned");

        // Concurrent edits of an unknown register: newer wins, the item is marked.
        let mut vc = v.clone();
        vc["items"][&id]["pins"] = json!({"hist": [{"hlc": h(2, 1), "val": [1, 2]}], "hlc": h(4, 3), "val": [4]});
        let c = decode_state(vc).unwrap();
        let m2 = VaultState::merge(&m, &c);
        assert_eq!(m2.items[&id].extra["pins"]["val"], json!([4]));
        assert!(m2.items[&id].has_open_conflict());
        assert_eq!(VaultState::merge(&c, &m), m2);
    }

    /// An edit of an unknown item register that the deleting device had not seen restores
    /// the item, as it would on a device that knows the key.
    #[test]
    fn unknown_item_registers_count_for_the_trash() {
        let mut base = Item::new("login", "Example", h(1, 1));
        base.extra.insert("pins".into(), serde_json::json!({"hlc": h(1, 1), "val": 0}));
        let mut deleted = base.clone();
        deleted.delete(h(5, 1));
        assert!(deleted.is_trashed());
        let mut edited = base.clone();
        edited.extra.insert("pins".into(), serde_json::json!({"hist": [{"hlc": h(1, 1), "val": 0}], "hlc": h(6, 2), "val": 1}));
        assert!(!Item::merge(&deleted, &edited).is_trashed());
    }

    #[test]
    fn state_versions() {
        use serde_json::json;
        let st = VaultState::empty("dev", h(1, 1));
        let mut v = serde_json::to_value(&st).unwrap();
        v["v"] = json!(2);
        v["new_thing"] = json!({"hlc": h(2, 1), "val": true});
        assert_eq!(decode_state(v.clone()).unwrap().v, 2, "a newer state that fits is read");
        v["tags"] = json!(["changed shape"]);
        assert!(matches!(decode_state(v.clone()), Err(crate::Error::NeedsUpdate(2))));
        v["v"] = json!(1);
        assert!(matches!(decode_state(v.clone()), Err(crate::Error::Format(_))), "a broken v1 state is an error");
        let mut n = serde_json::to_value(&st).unwrap();
        n["x"] = serde_json::Value::Null;
        assert!(decode_state(n).is_err(), "null stays forbidden");
        let mut w = serde_json::to_value(&st).unwrap();
        w.as_object_mut().unwrap().remove("v");
        assert!(decode_state(w).is_err());
        // Merging keeps the higher version.
        let mut newer = st.clone();
        newer.v = 3;
        assert_eq!(VaultState::merge(&st, &newer).v, 3);
    }

    #[test]
    fn autofill_rule_is_a_register() {
        let base = Item::new("login", "Example", h(1, 1));
        assert!(!base.clone().set_autofill(AutofillRule::default(), h(2, 1)), "the default is not stored");
        let mut a = base.clone();
        a.set_autofill(AutofillRule { apps: vec!["com.b".into(), "com.a".into(), "com.a".into()], matching: UriMatch::Domain }, h(2, 1));
        assert_eq!(a.autofill_rule().apps, ["com.a", "com.b"]);
        let mut b = base.clone();
        b.set_autofill(AutofillRule { apps: vec![], matching: UriMatch::Never }, h(3, 2));
        let m = Item::merge(&a, &b);
        assert_eq!(m.autofill_rule().matching, UriMatch::Never);
        assert!(m.has_open_conflict());
        assert_eq!(Item::merge(&b, &a), m);
        let json = serde_json::to_value(&a).unwrap();
        assert_eq!(json["autofill"]["val"], serde_json::json!({"apps": ["com.a", "com.b"], "match": "domain"}));
        assert!(serde_json::to_value(&base).unwrap().get("autofill").is_none());
    }

    #[test]
    fn concurrent_field_edit_marks_item() {
        let mut base = Item::new("login", "Example", h(1, 1));
        base.set_field("password", field("p0"), h(2, 1));
        let mut a = base.clone();
        a.set_field("password", field("pa"), h(10, 1));
        let mut b = base.clone();
        b.set_field("password", field("pb"), h(11, 2));
        b.title.set("Renamed".into(), h(12, 2));
        let m = Item::merge(&a, &b);
        assert_eq!(m.field("password").unwrap().value, "pb");
        assert_eq!(m.title.val, "Renamed");
        assert!(m.has_open_conflict());
        assert_eq!(Item::merge(&b, &a), m);
    }

    #[test]
    fn disjoint_field_edits_merge_without_conflict() {
        let mut base = Item::new("login", "Example", h(1, 1));
        base.set_field("username", field("u0"), h(2, 1));
        base.set_field("password", field("p0"), h(2, 1));
        base.set_field("notes", field("n0"), h(2, 1));
        let mut a = base.clone();
        a.set_field("username", field("ua"), h(10, 1));
        assert!(a.remove_field("notes", h(11, 1)));
        assert!(!a.remove_field("missing", h(11, 1)));
        let mut b = base.clone();
        b.set_field("password", field("pb"), h(12, 2));
        let m = Item::merge(&a, &b);
        assert_eq!(m.field("username").unwrap().value, "ua");
        assert_eq!(m.field("password").unwrap().value, "pb");
        assert!(m.field("notes").is_none(), "removal survives the merge");
        assert_eq!(m.live_fields().len(), 2);
        assert!(!m.has_open_conflict());
        assert_eq!(Item::merge(&b, &a), m);
        assert_eq!(Item::merge(&m, &m), m);
    }

    #[test]
    fn removed_field_can_come_back() {
        let mut item = Item::new("login", "Example", h(1, 1));
        item.set_field("pin", field("1234"), h(2, 1));
        assert!(item.remove_field("pin", h(3, 1)));
        assert!(item.field("pin").is_none());
        item.set_field("pin", field("5678"), h(4, 1));
        assert_eq!(item.field("pin").unwrap().value, "5678");
        // An older copy that still has the first value loses against both changes.
        let mut old = Item::new("login", "Example", h(1, 1));
        old.set_field("pin", field("1234"), h(2, 1));
        assert_eq!(Item::merge(&old, &item).field("pin").unwrap().value, "5678");
    }

    #[test]
    fn edit_beats_concurrent_delete() {
        let mut base = Item::new("login", "Example", h(1, 1));
        base.set_field("password", field("p0"), h(2, 1));
        let mut deleted = base.clone();
        deleted.delete(h(10, 1));
        assert!(deleted.is_trashed());
        let mut edited = base.clone();
        edited.set_field("password", field("p1"), h(9, 2));
        let m = Item::merge(&deleted, &edited);
        assert!(!m.is_trashed(), "concurrent edit restores the item");
        assert!(m.has_open_conflict());
        // A delete that saw the edit sticks.
        let mut later = m.clone();
        later.delete(h(20, 1));
        assert!(Item::merge(&later, &m).is_trashed());
    }

    #[test]
    fn state_merge_unions_items() {
        let mut a = VaultState::empty("a", h(1, 1));
        a.items.insert("i1".into(), Item::new("note", "One", h(2, 1)));
        let mut b = VaultState::empty("b", h(1, 2));
        b.items.insert("i2".into(), Item::new("note", "Two", h(3, 2)));
        let m = VaultState::merge(&a, &b);
        assert_eq!(m.items.len(), 2);
        assert_eq!(VaultState::merge(&b, &a).items, m.items);
    }

    #[test]
    fn history_merges_clears_and_caps() {
        let base = VaultState::empty("a", h(1, 1));
        let mut a = base.clone();
        a.record_generated("password", "pw-a", h(10, 1));
        a.record_generated("password", "pw-a", h(11, 1));
        let mut b = base.clone();
        b.record_generated("username", "user-b", h(12, 2));
        let m = VaultState::merge(&a, &b);
        assert_eq!(m.history.iter().map(|e| e.value.as_str()).collect::<Vec<_>>(), ["user-b", "pw-a"]);
        assert_eq!(VaultState::merge(&b, &a), m);
        assert_eq!(m.max_hlc(), h(12, 2));

        // A clear on one device removes what it saw everywhere, but keeps newer entries.
        let mut cleared = m.clone();
        cleared.clear_history(h(13, 1));
        let mut later = m.clone();
        later.record_generated("email", "x@example.org", h(14, 2));
        let m2 = VaultState::merge(&later, &cleared);
        assert_eq!(m2.history.iter().map(|e| e.value.as_str()).collect::<Vec<_>>(), ["x@example.org"]);
        assert_eq!(VaultState::merge(&cleared, &later), m2);

        // Two devices with 40 entries each keep the newest 50 after the merge.
        let (mut c, mut d) = (base.clone(), base);
        for i in 0..40 {
            c.record_generated("password", &format!("c{i}"), h(100 + 2 * i, 1));
            d.record_generated("password", &format!("d{i}"), h(101 + 2 * i, 2));
        }
        let m3 = VaultState::merge(&c, &d);
        assert_eq!(m3.history.len(), GEN_HISTORY_LIMIT);
        assert_eq!(m3.history[0].value, "d39");
        assert_eq!(m3.history[49].value, "c15");
    }

    #[test]
    fn states_from_earlier_builds_load() {
        // A state without the fields added later (history, prefs, presets, templates).
        let old = br#"{"author":"a","hlc":"000000000001-0000-0101010101010101","items":{},"tags":{},"v":1}"#;
        let st: VaultState = crate::encoding::from_padded(old).unwrap();
        assert!(st.history.is_empty() && st.presets.is_empty() && st.templates.is_empty());
        assert_eq!(st.history_cleared, Hlc::ZERO);
        let again: VaultState = crate::encoding::from_padded(&crate::encoding::to_canonical(&st).unwrap()).unwrap();
        assert_eq!(again, st);
    }

    #[test]
    fn purge_tombstone_keeps_items_gone_but_a_restore_wins() {
        let mut base = VaultState::empty("a", h(1, 1));
        let mut gone = Item::new("note", "Gone", h(2, 1));
        gone.delete(h(3, 1));
        let mut back = Item::new("note", "Back", h(2, 1));
        back.delete(h(3, 1));
        base.items.insert("1".repeat(32), gone);
        base.items.insert("2".repeat(32), back);

        // Device B still has both in the trash and restores one.
        let mut b = base.clone();
        b.items.get_mut(&"2".repeat(32)).unwrap().restore(h(5, 2));
        // Device A purges both.
        let mut a = base.clone();
        assert_eq!(a.purge(&a.purgeable(10)), 2);
        assert!(a.items.is_empty() && a.purged.len() == 2);

        for m in [VaultState::merge(&a, &b), VaultState::merge(&b, &a), VaultState::merge(&a, &base)] {
            assert!(!m.items.contains_key(&"1".repeat(32)), "a purged item never returns");
            assert_eq!(m.items.contains_key(&"2".repeat(32)), m != VaultState::merge(&a, &base));
        }
        // Trashed again later: the old tombstone does not purge the new trash event.
        let mut m = VaultState::merge(&a, &b);
        m.items.get_mut(&"2".repeat(32)).unwrap().delete(h(7, 2));
        assert!(VaultState::merge(&m, &a).items.contains_key(&"2".repeat(32)));
        assert_eq!(m.purgeable(7).len(), 0);
        assert_eq!(m.purgeable(8).len(), 1);
    }

    #[test]
    fn seen_keeps_the_highest_hlc_per_writer() {
        let mut a = VaultState::empty("a", h(1, 1));
        a.note_seen(h(4, 1));
        a.note_seen(h(2, 1));
        a.note_seen(h(3, 2));
        let mut b = VaultState::empty("b", h(1, 2));
        b.note_seen(h(6, 2));
        b.note_seen(h(1, 3));
        let m = VaultState::merge(&a, &b);
        assert_eq!(m.seen, vec![h(4, 1), h(6, 2), h(1, 3)]);
        assert!(m.covers(h(4, 1)) && m.covers(h(5, 2)) && !m.covers(h(5, 1)) && !m.covers(h(1, 4)));
        assert_eq!(m, VaultState::merge(&b, &a));
    }

    #[test]
    fn serde_shape() {
        let item = Item::new("note", "T", h(1, 1));
        let bytes = crate::encoding::to_canonical(&item).unwrap();
        let back: Item = crate::encoding::from_canonical(&bytes).unwrap();
        assert_eq!(back, item);
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.contains("\"trash\":{\"hlc\":"), "{s}");
        assert!(s.contains("\"val\":\"none\""), "{s}");
    }
}
