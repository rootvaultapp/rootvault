//! High-level item and tag operations on a `VaultState`.

use std::collections::BTreeSet;

use crate::model::eq_fold;
use crate::error::{Error, Result};
use crate::hlc::Clock;
use crate::generator::{GenSpec, Preset};
use crate::model::{Field, FieldKind, Item, Opt, Prefs, Reg, TagDef, TemplateDef, TemplateFieldDef, VaultState, TAG_COLORS, is_valid_color};
use crate::templates::{self, CUSTOM_ORDER_BASE, TemplateInfo};

fn new_id() -> String {
    crate::encoding::hex(&crate::crypto::random::<16>())
}

fn slug(label: &str) -> String {
    let s: String = label
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect();
    format!("c_{}", s.trim_matches('_'))
}

/// A title for an item from its URL: the host name without `www.` and without the ending of
/// its domain, the rest joined with hyphens, e.g. `https://www.github.com/login` → `github`
/// and `https://mail.example.co.uk` → `mail-example`. An IP address or a name like
/// `localhost` stays as it is. `None` when there is no host.
pub fn title_from_url(url: &str) -> Option<String> {
    let host = crate::autofill::host(url)?;
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let name = crate::autofill::registrable(host).and_then(|domain| {
        let (_, ending) = domain.split_once('.')?;
        host.strip_suffix(ending)?.strip_suffix('.').map(|name| name.replace('.', "-"))
    });
    Some(name.unwrap_or_else(|| host.to_owned()))
}

/// Split a search query into its `type:`/`t:` filters and the remaining phrase.
pub fn split_query(query: &str) -> (Vec<String>, String) {
    let mut types = Vec::new();
    let mut rest: Vec<&str> = Vec::new();
    let mut s = query.trim();
    while !s.is_empty() {
        let lower = s.get(..5).map(str::to_ascii_lowercase);
        let skip = if lower.as_deref() == Some("type:") {
            Some(5)
        } else if s.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("t:")) {
            Some(2)
        } else {
            None
        };
        // Only at the start of a word.
        if let Some(n) = skip {
            let v = &s[n..];
            let (val, after) = if let Some(q) = v.strip_prefix('"') {
                q.split_once('"').unwrap_or((q, ""))
            } else {
                v.split_once(char::is_whitespace).unwrap_or((v, ""))
            };
            if !val.trim().is_empty() {
                types.push(val.trim().to_string());
            }
            s = after.trim_start();
            continue;
        }
        let (word, after) = s.split_once(char::is_whitespace).unwrap_or((s, ""));
        rest.push(word);
        s = after.trim_start();
    }
    (types, rest.join(" "))
}

/// What a list of items shows beside the search words: item states, types and tags.
/// An empty choice of states, of types or of tags does not restrict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemFilter {
    /// Items neither archived nor in the trash.
    pub active: bool,
    pub archived: bool,
    pub trash: bool,
    /// Template ids; an item of any of them matches.
    pub types: BTreeSet<String>,
    /// Tag ids.
    pub tags: BTreeSet<String>,
    /// An item needs every tag in `tags`, else any one of them.
    pub all_tags: bool,
}

impl Default for ItemFilter {
    /// Active items of any type and tag.
    fn default() -> Self {
        ItemFilter { active: true, archived: false, trash: false, types: BTreeSet::new(), tags: BTreeSet::new(), all_tags: true }
    }
}

impl ItemFilter {
    pub fn is_default(&self) -> bool {
        *self == ItemFilter::default()
    }

    /// Whether no state is picked, which shows items in every state.
    pub fn any_state(&self) -> bool {
        !(self.active || self.archived || self.trash)
    }

    /// Whether the item passes the state, type and tag choice.
    pub fn keeps(&self, i: &Item) -> bool {
        let state = self.any_state()
            || if i.is_trashed() {
                self.trash
            } else if i.archived.val {
                self.archived
            } else {
                self.active
            };
        let ty = self.types.is_empty() || self.types.contains(&i.template);
        let tags = self.tags.is_empty()
            || if self.all_tags { self.tags.iter().all(|t| i.tags.val.contains(t)) } else { self.tags.iter().any(|t| i.tags.val.contains(t)) };
        state && ty && tags
    }
}

impl VaultState {
    pub fn add_item(&mut self, clock: &mut Clock, template: &str, title: &str) -> Result<String> {
        if self.template(template).is_none() {
            return Err(Error::invalid(format!("unknown template {template:?}")));
        }
        if title.trim().is_empty() {
            return Err(Error::invalid("title must not be empty"));
        }
        let id = new_id();
        self.items.insert(id.clone(), Item::new(template, title.trim(), clock.tick()));
        Ok(id)
    }

    pub fn item(&self, id: &str) -> Result<&Item> {
        self.items.get(id).ok_or_else(|| Error::NotFound(format!("item {id}")))
    }

    fn item_mut(&mut self, id: &str) -> Result<&mut Item> {
        self.items.get_mut(id).ok_or_else(|| Error::NotFound(format!("item {id}")))
    }

    /// Find an item by id prefix (at least 4 characters) or by title.
    /// Trashed items are only found by id or with `include_trash`.
    pub fn resolve_item(&self, query: &str, include_trash: bool) -> Result<String> {
        let q = query.trim();
        if q.is_empty() {
            return Err(Error::invalid("name the item (title or id)"));
        }
        if q.len() >= 4 {
            let lower = q.to_ascii_lowercase();
            let by_id: Vec<&String> = self.items.keys().filter(|id| id.starts_with(&lower)).collect();
            if let [one] = by_id.as_slice() {
                return Ok((*one).clone());
            }
        }
        // Live items first; the trash (with `include_trash`) only when no live item matches,
        // so a trashed namesake doesn't make a live item ambiguous.
        for trash in [false, true] {
            if trash && !include_trash {
                break;
            }
            let exact: Vec<&String> = self
                .items
                .iter()
                .filter(|(_, i)| i.is_trashed() == trash && eq_fold(&i.title.val, q))
                .map(|(id, _)| id)
                .collect();
            match exact.as_slice() {
                [one] => return Ok((*one).clone()),
                [] => {}
                _ => return Err(Error::invalid(format!("several items are titled {q:?}; use the id"))),
            }
            let hits = self.search(q, trash);
            match hits.as_slice() {
                [(id, _)] => return Ok(id.to_string()),
                [] => {}
                _ => return Err(Error::invalid(format!("{} items match {q:?}; be more specific", hits.len()))),
            }
        }
        Err(Error::NotFound(format!("no item matches {q:?}")))
    }

    /// Case-insensitive search over title, tags, username, email and URL, with optional
    /// `type:` filters (see `item_matches`). Archived items
    /// are excluded unless only archived items match. `trash` searches the trash instead
    /// of the live items.
    pub fn search(&self, query: &str, include_trash: bool) -> Vec<(&str, &Item)> {
        let q = query.trim().to_lowercase();
        let has_phrase = !split_query(&q).1.is_empty();
        let mut hits: Vec<(&str, &Item)> = self
            .items
            .iter()
            .filter(|(_, i)| include_trash == i.is_trashed())
            .filter(|(id, i)| self.item_matches(id, i, &q))
            .map(|(id, i)| (id.as_str(), i))
            .collect();
        let active: Vec<(&str, &Item)> = hits.iter().filter(|(_, i)| !i.archived.val).copied().collect();
        let only_archived_match = active.is_empty() && !hits.is_empty() && has_phrase;
        if !include_trash && !only_archived_match {
            hits = active;
        }
        hits.sort_by(|a, b| a.1.title.val.to_lowercase().cmp(&b.1.title.val.to_lowercase()).then(a.0.cmp(b.0)));
        hits
    }

    /// Items that match the search words (see `item_matches`; `type:` words work too)
    /// and `filter`, sorted by title. Unlike `search`, archived items only show when the
    /// filter asks for them.
    pub fn filter_items(&self, query: &str, filter: &ItemFilter) -> Vec<(&str, &Item)> {
        let q = query.trim().to_lowercase();
        let mut hits: Vec<(&str, &Item)> = self
            .items
            .iter()
            .filter(|(id, i)| filter.keeps(i) && self.item_matches(id, i, &q))
            .map(|(id, i)| (id.as_str(), i))
            .collect();
        hits.sort_by(|a, b| a.1.title.val.to_lowercase().cmp(&b.1.title.val.to_lowercase()).then(a.0.cmp(b.0)));
        hits
    }

    /// The item types (template id, name) that items in the vault use, the trash
    /// included, sorted by name.
    pub fn used_types(&self) -> Vec<(String, String)> {
        let ids: BTreeSet<&str> = self.items.values().map(|i| i.template.as_str()).collect();
        let mut v: Vec<(String, String)> = ids.into_iter().map(|id| (id.to_string(), self.template_name(id))).collect();
        v.sort_by(|a, b| a.1.to_lowercase().cmp(&b.1.to_lowercase()).then(a.0.cmp(&b.0)));
        v
    }

    /// Whether an item matches a search query (case-insensitive substring of id prefix,
    /// title, tag names, username, email or URL). An empty query matches everything.
    /// `type:NAME` (or `t:NAME`) words keep only items of a type whose name or id starts
    /// with NAME (quote names with spaces: `type:"credit card"`); several of them match
    /// any of the types. The rest of the query is searched as one phrase.
    pub fn item_matches(&self, id: &str, i: &Item, query: &str) -> bool {
        let (types, rest) = split_query(query);
        if !types.is_empty() && !types.iter().any(|t| self.type_matches(&i.template, t)) {
            return false;
        }
        let q = rest.to_lowercase();
        if q.is_empty() {
            return true;
        }
        if id.starts_with(&q) || i.title.val.to_lowercase().contains(&q) {
            return true;
        }
        if i.tags.val.iter().filter_map(|t| self.tag_name(t)).any(|n| n.to_lowercase().contains(&q)) {
            return true;
        }
        ["username", "email", "url"].iter().any(|k| i.field(k).is_some_and(|f| !f.kind.is_sensitive() && f.value.to_lowercase().contains(&q)))
    }

    /// Whether a template (by id) is named by a `type:` filter: a prefix of its name or
    /// id, ignoring case; `_` and `-` count as spaces.
    fn type_matches(&self, template: &str, filter: &str) -> bool {
        let norm = |s: &str| s.to_lowercase().replace(['_', '-'], " ");
        let f = norm(filter);
        norm(&self.template_name(template)).starts_with(&f) || norm(template).starts_with(&f)
    }

    /// Resolve a field name (key or label) for an item.
    pub fn field_key(&self, id: &str, name: &str) -> Result<String> {
        let item = self.item(id)?;
        if item.fields.contains_key(name) {
            return Ok(name.to_string());
        }
        if let Some((k, _)) = item.live_fields().into_iter().find(|(_, f)| eq_fold(&f.label, name)) {
            return Ok(k.to_string());
        }
        let t = self.template(&item.template);
        if let Some(tf) = t.as_ref().and_then(|t| t.fields.iter().find(|f| f.key == name || eq_fold(&f.label, name))) {
            return Ok(tf.key.clone());
        }
        // A new custom field. Different labels can map to the same slug ("Foo Bar" and
        // "foo-bar"), so a slug held by another field gets a suffix; a removed field of the
        // same label keeps its key, so its history continues.
        let base = slug(name);
        if base == "c_" {
            return Err(Error::invalid("a field name needs at least one letter or digit"));
        }
        let label_of = |r: &Reg<Opt<Field>>| {
            r.val.as_ref().or_else(|| r.hist.iter().find_map(|h| h.val.as_ref())).map(|f| f.label.clone())
        };
        let mut key = base.clone();
        let mut n = 2;
        while let Some(r) = item.fields.get(&key) {
            if label_of(r).is_some_and(|l| eq_fold(&l, name.trim())) {
                break;
            }
            key = format!("{base}_{n}");
            n += 1;
        }
        Ok(key)
    }

    /// Set a field value. New fields take kind and label from the template, or are
    /// custom fields (default kind `text`).
    pub fn set_value(&mut self, clock: &mut Clock, id: &str, name: &str, value: &str, kind: Option<FieldKind>) -> Result<bool> {
        let key = self.field_key(id, name)?;
        let item = self.item(id)?;
        let field = match item.field(&key) {
            Some(f) => Field { kind: kind.unwrap_or(f.kind), label: f.label.clone(), order: f.order, value: value.to_string() },
            None => {
                let t = self.template(&item.template);
                match t.as_ref().and_then(|t| t.field(&key)) {
                    Some((i, tf)) => Field { kind: kind.unwrap_or(tf.kind), label: tf.label.clone(), order: i as u32, value: value.to_string() },
                    // A removed custom field that comes back keeps its kind, label and place.
                    None => match item.fields.get(&key).and_then(|r| r.hist.iter().find_map(|h| h.val.as_ref())) {
                        Some(old) => Field { kind: kind.unwrap_or(old.kind), label: old.label.clone(), order: old.order, value: value.to_string() },
                        None => {
                            let order = CUSTOM_ORDER_BASE + item.live_fields().iter().filter(|(_, f)| f.order >= CUSTOM_ORDER_BASE).count() as u32;
                            Field { kind: kind.unwrap_or(FieldKind::Text), label: name.trim().to_string(), order, value: value.to_string() }
                        }
                    },
                }
            }
        };
        if field.kind == FieldKind::Totp && !value.is_empty() && !item.field(&key).is_some_and(|old| old.kind == FieldKind::Totp && old.value == value) {
            crate::totp::Totp::parse_new(value)?;
        }
        let hlc = clock.tick();
        Ok(self.item_mut(id)?.set_field(&key, field, hlc))
    }

    pub fn remove_value(&mut self, clock: &mut Clock, id: &str, name: &str) -> Result<bool> {
        let key = self.field_key(id, name)?;
        let hlc = clock.tick();
        Ok(self.item_mut(id)?.remove_field(&key, hlc))
    }

    pub fn set_title(&mut self, clock: &mut Clock, id: &str, title: &str) -> Result<bool> {
        if title.trim().is_empty() {
            return Err(Error::invalid("title must not be empty"));
        }
        let hlc = clock.tick();
        Ok(self.item_mut(id)?.title.set(title.trim().to_string(), hlc))
    }

    pub fn set_archived(&mut self, clock: &mut Clock, id: &str, archived: bool) -> Result<bool> {
        let hlc = clock.tick();
        Ok(self.item_mut(id)?.archived.set(archived, hlc))
    }

    pub fn delete_item(&mut self, clock: &mut Clock, id: &str) -> Result<()> {
        let hlc = clock.tick();
        self.item_mut(id)?.delete(hlc);
        Ok(())
    }

    pub fn restore_item(&mut self, clock: &mut Clock, id: &str) -> Result<()> {
        let hlc = clock.tick();
        self.item_mut(id)?.restore(hlc);
        Ok(())
    }

    /// Delete an item that is in the trash for good, before its time there is over. As with
    /// the automatic purge a tombstone stays, so an older copy on another device does not
    /// bring the item back, but a restore or an edit made there meanwhile does.
    pub fn purge_item(&mut self, id: &str) -> Result<()> {
        let item = self.item(id)?;
        if !item.is_trashed() {
            return Err(Error::invalid("only an item in the trash can be deleted for good"));
        }
        let trashed = item.trash.hlc;
        self.purge(&[(id.to_string(), trashed)]);
        Ok(())
    }

    /// Make an earlier version from an item's history current again: the title when
    /// `key` is `None`, else that field (a version without the field removes it again).
    /// The value that was current goes into the history, like any edit.
    pub fn put_back(&mut self, clock: &mut Clock, id: &str, key: Option<&str>, version: crate::hlc::Hlc) -> Result<bool> {
        let gone = || Error::NotFound("this version is no longer in the item's history".into());
        let item = self.item(id)?;
        match key {
            None => {
                let old = item.title.hist.iter().find(|h| h.hlc == version).ok_or_else(gone)?.val.clone();
                self.set_title(clock, id, &old)
            }
            Some(key) => {
                let reg = item.fields.get(key).ok_or_else(gone)?;
                let old = reg.hist.iter().find(|h| h.hlc == version).ok_or_else(gone)?.val.clone();
                let hlc = clock.tick();
                let item = self.item_mut(id)?;
                Ok(match old {
                    Opt::Some(f) => item.set_field(key, f, hlc),
                    Opt::None => item.remove_field(key, hlc),
                })
            }
        }
    }

    pub fn ack_conflict(&mut self, id: &str) -> Result<()> {
        let item = self.item_mut(id)?;
        item.conflict_ack = item.conflict;
        Ok(())
    }

    // ---- tags

    pub fn add_tag(&mut self, clock: &mut Clock, name: &str, color: &str) -> Result<String> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::invalid("tag name must not be empty"));
        }
        if self.tag_by_name(name).is_some() {
            return Err(Error::Exists(format!("tag {name:?}")));
        }
        check_tag_name(name)?;
        if !is_valid_color(color) {
            return Err(Error::invalid(format!("unknown color {color:?}; use one of {} or #rrggbb", TAG_COLORS.join(", "))));
        }
        let id = new_id();
        let def = TagDef { color: color.to_string(), name: name.to_string() };
        self.tags.insert(id.clone(), Reg::new(Opt::Some(def), clock.tick()));
        Ok(id)
    }

    pub fn update_tag(&mut self, clock: &mut Clock, name: &str, new_name: Option<&str>, color: Option<&str>) -> Result<()> {
        let id = self.tag_by_name(name).ok_or_else(|| Error::NotFound(format!("tag {name:?}")))?.to_string();
        let mut def = self.tags[&id].val.as_ref().cloned().unwrap();
        if let Some(n) = new_name {
            let n = n.trim();
            if n.is_empty() || n.contains(',') || n.chars().count() > 40 {
                return Err(Error::invalid("tag names have 1 to 40 characters and no commas"));
            }
            if self.tag_by_name(n).is_some_and(|other| other != id) {
                return Err(Error::Exists(format!("tag {n:?}")));
            }
            def.name = n.to_string();
        }
        if let Some(c) = color {
            if !is_valid_color(c) {
                return Err(Error::invalid(format!("unknown color {c:?}; use one of {} or #rrggbb", TAG_COLORS.join(", "))));
            }
            def.color = c.to_string();
        }
        let reg = self.tags.get_mut(&id).unwrap();
        reg.set(Opt::Some(def), clock.tick());
        Ok(())
    }

    pub fn remove_tag(&mut self, clock: &mut Clock, name: &str) -> Result<()> {
        let id = self.tag_by_name(name).ok_or_else(|| Error::NotFound(format!("tag {name:?}")))?.to_string();
        let hlc = clock.tick();
        self.tags.get_mut(&id).unwrap().set(Opt::None, hlc);
        Ok(())
    }

    /// Color for a new tag: the palette color used least so far (gray last).
    pub fn next_tag_color(&self) -> &'static str {
        let used: Vec<&str> = self.live_tags().iter().map(|(_, t)| t.color.as_str()).collect();
        TAG_COLORS[1..]
            .iter()
            .copied()
            .min_by_key(|c| used.iter().filter(|u| *u == c).count())
            .unwrap_or("gray")
    }

    /// Number of live items per tag id.
    pub fn tag_counts(&self) -> std::collections::BTreeMap<&str, usize> {
        let mut m = std::collections::BTreeMap::new();
        for i in self.items.values().filter(|i| !i.is_trashed()) {
            for t in &i.tags.val {
                *m.entry(t.as_str()).or_insert(0) += 1;
            }
        }
        m
    }

    /// Set an item's tags by name, creating missing tags (next palette color).
    pub fn set_item_tags(&mut self, clock: &mut Clock, id: &str, names: &[String]) -> Result<bool> {
        self.item(id)?;
        // Check every name first, so a bad one doesn't leave earlier new tags behind.
        for n in names {
            check_tag_name(n.trim())?;
        }
        let mut ids = Vec::new();
        for n in names.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
            let tid = match self.tag_by_name(n) {
                Some(t) => t.to_string(),
                None => {
                    let color = self.next_tag_color();
                    self.add_tag(clock, n, color)?
                }
            };
            ids.push(tid);
        }
        ids.sort();
        ids.dedup();
        let hlc = clock.tick();
        Ok(self.item_mut(id)?.tags.set(ids, hlc))
    }

    pub fn archived_items(&self) -> Vec<(&str, &Item)> {
        let mut v: Vec<(&str, &Item)> = self
            .items
            .iter()
            .filter(|(_, i)| i.archived.val && !i.is_trashed())
            .map(|(id, i)| (id.as_str(), i))
            .collect();
        v.sort_by_key(|a| a.1.title.val.to_lowercase());
        v
    }

    pub fn live_tags(&self) -> Vec<(&str, &TagDef)> {
        let mut v: Vec<(&str, &TagDef)> =
            self.tags.iter().filter_map(|(id, r)| r.val.as_ref().map(|t| (id.as_str(), t))).collect();
        v.sort_by_key(|a| a.1.name.to_lowercase());
        v
    }

    // ---- templates (item types)

    /// Built-in or user-defined template by id.
    pub fn template(&self, id: &str) -> Option<TemplateInfo> {
        if let Some(t) = templates::get(id) {
            return Some(t.into());
        }
        self.templates.get(id).and_then(|r| r.val.as_ref()).map(|d| TemplateInfo::custom(id, d, self.checks_passwords(id)))
    }

    /// Built-in templates first, then user-defined ones by name.
    pub fn all_templates(&self) -> Vec<TemplateInfo> {
        let mut custom: Vec<TemplateInfo> =
            self.templates.iter().filter_map(|(id, r)| r.val.as_ref().map(|d| TemplateInfo::custom(id, d, self.checks_passwords(id)))).collect();
        custom.sort_by_key(|t| t.name.to_lowercase());
        templates::TEMPLATES.iter().map(TemplateInfo::from).chain(custom).collect()
    }

    /// Whether the health audit rates the passwords of items of this type. Types this
    /// build does not know are rated.
    pub fn checks_passwords(&self, template: &str) -> bool {
        match templates::get(template) {
            Some(t) => t.check_passwords,
            None => self.type_checks.get(template).is_none_or(|r| r.val),
        }
    }

    /// Set whether the health audit rates the passwords of a user-defined type.
    pub fn set_type_check(&mut self, clock: &mut Clock, id: &str, on: bool) -> Result<()> {
        if templates::get(id).is_some() {
            return Err(Error::invalid("built-in item types cannot be changed"));
        }
        if self.template(id).is_none() {
            return Err(Error::NotFound(format!("item type {id}")));
        }
        if self.checks_passwords(id) == on {
            return Ok(());
        }
        let hlc = clock.tick();
        match self.type_checks.get_mut(id) {
            Some(r) => {
                r.set(on, hlc);
            }
            None => {
                self.type_checks.insert(id.to_string(), Reg::new(on, hlc));
            }
        }
        Ok(())
    }

    /// Find a template by id or (case-insensitive) name.
    pub fn resolve_template(&self, query: &str) -> Result<TemplateInfo> {
        let q = query.trim();
        if let Some(t) = self.template(q) {
            return Ok(t);
        }
        let hits: Vec<TemplateInfo> = self.all_templates().into_iter().filter(|t| eq_fold(&t.name, q)).collect();
        match <[TemplateInfo; 1]>::try_from(hits) {
            Ok([t]) => Ok(t),
            Err(v) if v.is_empty() => Err(Error::NotFound(format!("no item type named {q:?}"))),
            Err(_) => Err(Error::invalid(format!("several item types are named {q:?}; use the id"))),
        }
    }

    /// Validate a template definition. `fields` holds `(existing key, label, kind)`;
    /// new fields get a key derived from the label.
    fn template_def(&self, own_id: Option<&str>, name: &str, fields: &[(Option<String>, String, FieldKind)]) -> Result<TemplateDef> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err(Error::invalid("item type names have 1 to 64 characters"));
        }
        if self.all_templates().iter().any(|t| eq_fold(&t.name, name) && Some(t.id.as_str()) != own_id) {
            return Err(Error::Exists(format!("item type {name:?}")));
        }
        if fields.is_empty() || fields.len() > 50 {
            return Err(Error::invalid("an item type has 1 to 50 fields"));
        }
        let mut out: Vec<TemplateFieldDef> = Vec::new();
        for (key, label, kind) in fields {
            let label = label.trim();
            if label.is_empty() || label.chars().count() > 64 {
                return Err(Error::invalid("field labels have 1 to 64 characters"));
            }
            if out.iter().any(|f| eq_fold(&f.label, label)) {
                return Err(Error::invalid(format!("the field {label:?} appears twice")));
            }
            let key = match key {
                Some(k) if k.is_empty() || out.iter().any(|f| f.key == *k) => {
                    return Err(Error::invalid(format!("the field key {k:?} is empty or appears twice")));
                }
                Some(k) => k.clone(),
                None => {
                    let base = slug(label).trim_start_matches("c_").to_string();
                    let base = if base.is_empty() { "field".to_string() } else { base };
                    let mut k = base.clone();
                    let mut n = 2;
                    while out.iter().any(|f| f.key == k) || fields.iter().any(|(e, ..)| e.as_deref() == Some(k.as_str())) {
                        k = format!("{base}_{n}");
                        n += 1;
                    }
                    k
                }
            };
            out.push(TemplateFieldDef { key, kind: *kind, label: label.to_string() });
        }
        Ok(TemplateDef { fields: out, name: name.to_string() })
    }

    pub fn add_template(&mut self, clock: &mut Clock, name: &str, fields: &[(Option<String>, String, FieldKind)]) -> Result<String> {
        let def = self.template_def(None, name, fields)?;
        let id = format!("t_{}", new_id());
        self.templates.insert(id.clone(), Reg::new(Opt::Some(def), clock.tick()));
        Ok(id)
    }

    pub fn update_template(&mut self, clock: &mut Clock, id: &str, name: &str, fields: &[(Option<String>, String, FieldKind)]) -> Result<()> {
        if templates::get(id).is_some() {
            return Err(Error::invalid("built-in item types cannot be changed"));
        }
        if self.template(id).is_none() {
            return Err(Error::NotFound(format!("item type {id}")));
        }
        let def = self.template_def(Some(id), name, fields)?;
        let hlc = clock.tick();
        self.templates.get_mut(id).unwrap().set(Opt::Some(def), hlc);
        Ok(())
    }

    /// Remove a user-defined template. Items of this type keep their fields.
    pub fn remove_template(&mut self, clock: &mut Clock, id: &str) -> Result<()> {
        if templates::get(id).is_some() {
            return Err(Error::invalid("built-in item types cannot be removed"));
        }
        if self.template(id).is_none() {
            return Err(Error::NotFound(format!("item type {id}")));
        }
        let hlc = clock.tick();
        self.templates.get_mut(id).unwrap().set(Opt::None, hlc);
        Ok(())
    }

    /// Display name of an item's template (also for removed user-defined ones).
    pub fn template_name(&self, id: &str) -> String {
        if let Some(t) = self.template(id) {
            return t.name;
        }
        self.templates
            .get(id)
            .and_then(|r| r.hist.iter().find_map(|h| h.val.as_ref().map(|d| d.name.clone())))
            .unwrap_or_else(|| id.to_string())
    }

    // ---- generator presets and preferences

    pub fn live_presets(&self) -> Vec<(&str, &Preset)> {
        let mut v: Vec<(&str, &Preset)> =
            self.presets.iter().filter_map(|(id, r)| r.val.as_ref().map(|p| (id.as_str(), p))).collect();
        v.sort_by_key(|a| a.1.name.to_lowercase());
        v
    }

    /// Add a preset, or replace the one with the same name.
    pub fn save_preset(&mut self, clock: &mut Clock, name: &str, spec: GenSpec) -> Result<String> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err(Error::invalid("preset names have 1 to 64 characters"));
        }
        spec.generate()?;
        let existing = self.live_presets().into_iter().find(|(_, p)| eq_fold(&p.name, name)).map(|(id, p)| (id.to_string(), p.default));
        // Replacing the default preset keeps it the default.
        let preset = Preset { name: name.to_string(), spec, default: existing.as_ref().is_some_and(|(_, d)| *d) };
        let hlc = clock.tick();
        match existing.map(|(id, _)| id) {
            Some(id) => {
                self.presets.get_mut(&id).unwrap().set(Opt::Some(preset), hlc);
                Ok(id)
            }
            None => {
                let id = new_id();
                self.presets.insert(id.clone(), Reg::new(Opt::Some(preset), hlc));
                Ok(id)
            }
        }
    }

    pub fn remove_preset(&mut self, clock: &mut Clock, name: &str) -> Result<()> {
        let id = self
            .live_presets()
            .into_iter()
            .find(|(_, p)| eq_fold(&p.name, name.trim()))
            .map(|(id, _)| id.to_string())
            .ok_or_else(|| Error::NotFound(format!("preset {name:?}")))?;
        let hlc = clock.tick();
        self.presets.get_mut(&id).unwrap().set(Opt::None, hlc);
        Ok(())
    }

    /// The preset the generator starts with. Two devices that each picked a default at
    /// the same time both mark one; the later choice wins.
    pub fn default_preset(&self) -> Option<&Preset> {
        self.presets.values().filter(|r| r.val.as_ref().is_some_and(|p| p.default)).max_by_key(|r| r.hlc).and_then(|r| r.val.as_ref())
    }

    /// Make the named preset the default (`None`: no default any more).
    pub fn set_default_preset(&mut self, clock: &mut Clock, name: Option<&str>) -> Result<()> {
        let target = match name {
            Some(n) => Some(
                self.live_presets()
                    .into_iter()
                    .find(|(_, p)| eq_fold(&p.name, n.trim()))
                    .map(|(id, _)| id.to_string())
                    .ok_or_else(|| Error::NotFound(format!("preset {n:?}")))?,
            ),
            None => None,
        };
        let ids: Vec<String> = self.presets.keys().cloned().collect();
        for id in ids {
            let reg = self.presets.get_mut(&id).unwrap();
            let Some(p) = reg.val.as_ref() else { continue };
            let want = target.as_deref() == Some(id.as_str());
            if p.default != want {
                let p = Preset { default: want, ..p.clone() };
                reg.set(Opt::Some(p), clock.tick());
            }
        }
        Ok(())
    }

    pub fn set_prefs(&mut self, clock: &mut Clock, prefs: Prefs) -> Result<bool> {
        for e in &prefs.emails {
            if !e.contains('@') || e.contains(char::is_whitespace) {
                return Err(Error::invalid(format!("{e:?} is not an email address")));
            }
        }
        if !prefs.catch_all.trim().is_empty() {
            crate::generator::catch_all(&prefs.catch_all)?;
        }
        let hlc = clock.tick();
        Ok(self.prefs.set(prefs, hlc))
    }

    /// Most used values of a field across live items (e.g. usernames), most frequent first.
    pub fn frequent_values(&self, key: &str, n: usize) -> Vec<String> {
        let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for i in self.items.values().filter(|i| !i.is_trashed()) {
            if let Some(f) = i.field(key).filter(|f| !f.value.trim().is_empty()) {
                *counts.entry(f.value.trim()).or_insert(0) += 1;
            }
        }
        let mut v: Vec<(&str, usize)> = counts.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        v.into_iter().take(n).map(|(s, _)| s.to_string()).collect()
    }
}


fn check_tag_name(name: &str) -> Result<()> {
    if name.contains(',') || name.chars().count() > 40 {
        return Err(Error::invalid("tag names have at most 40 characters and no commas"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::{GenSpec, PasswordOptions};
    use crate::hlc::{Clock, Hlc};

    fn setup() -> (VaultState, Clock) {
        (VaultState::empty("a", Hlc::ZERO), Clock::new([1; 8], Hlc::ZERO))
    }

    #[test]
    fn purge_item_deletes_one_trashed_item_for_good() {
        let (mut st, mut c) = setup();
        let gone = st.add_item(&mut c, "note", "Gone").unwrap();
        let stays = st.add_item(&mut c, "note", "Stays").unwrap();
        assert!(st.purge_item(&gone).is_err(), "only from the trash");
        st.delete_item(&mut c, &gone).unwrap();
        st.delete_item(&mut c, &stays).unwrap();
        let (other, mut c2) = (st.clone(), Clock::new([2; 8], c.last));
        st.purge_item(&gone).unwrap();
        assert!(st.item(&gone).is_err() && st.item(&stays).is_ok());
        assert!(st.purge_item(&gone).is_err(), "it is gone");

        // Another device that still has it in the trash loses it with the next sync ...
        assert!(!VaultState::merge(&other, &st).items.contains_key(&gone));
        // ... unless somebody restored it there.
        let mut restored = other;
        restored.restore_item(&mut c2, &gone).unwrap();
        assert!(!VaultState::merge(&st, &restored).item(&gone).unwrap().is_trashed());
    }

    #[test]
    fn custom_templates() {
        let (mut st, mut c) = setup();
        let fields = vec![
            (None, "Server".to_string(), FieldKind::Url),
            (None, "Root password".to_string(), FieldKind::Secret),
            (None, "Server!".to_string(), FieldKind::Text),
        ];
        let id = st.add_template(&mut c, "Server", &fields).unwrap();
        let t = st.resolve_template("server").unwrap();
        assert_eq!(t.id, id);
        assert_eq!(t.fields.iter().map(|f| f.key.as_str()).collect::<Vec<_>>(), ["server", "root_password", "server_2"]);
        assert!(st.add_template(&mut c, "LOGIN", &fields).is_err(), "names are unique, also against built-ins");
        assert!(st.update_template(&mut c, "login", "X", &fields).is_err());
        let key = |k: &str| vec![(Some(k.to_string()), "A".to_string(), FieldKind::Text), (Some("b".to_string()), "B".to_string(), FieldKind::Text)];
        assert!(st.add_template(&mut c, "Empty key", &key("")).is_err(), "empty explicit key");
        assert!(st.add_template(&mut c, "Dup key", &key("b")).is_err(), "duplicate explicit key");

        let item = st.add_item(&mut c, &id, "db1").unwrap();
        st.set_value(&mut c, &item, "Root password", "s3cret", None).unwrap();
        let f = st.item(&item).unwrap().field("root_password").unwrap();
        assert_eq!((f.kind, f.order), (FieldKind::Secret, 1));

        // Renaming a field keeps its key; removing the type keeps the item readable.
        let mut edited: Vec<(Option<String>, String, FieldKind)> =
            t.fields.iter().map(|f| (Some(f.key.clone()), f.label.clone(), f.kind)).collect();
        edited[1].1 = "Admin password".into();
        st.update_template(&mut c, &id, "Server", &edited).unwrap();
        assert_eq!(st.template(&id).unwrap().fields[1].key, "root_password");
        st.remove_template(&mut c, &id).unwrap();
        assert!(st.template(&id).is_none());
        assert_eq!(st.template_name(&id), "Server");
        assert!(st.item(&item).unwrap().field("root_password").is_some());

        // The password check of a type: on by default, only stored once switched off.
        let phone = st.add_template(&mut c, "Phone", &[(None, "Password".into(), FieldKind::Secret)]).unwrap();
        st.set_type_check(&mut c, &phone, true).unwrap();
        assert!(st.type_checks.is_empty() && st.template(&phone).unwrap().check_passwords);
        st.set_type_check(&mut c, &phone, false).unwrap();
        assert!(!st.template(&phone).unwrap().check_passwords);
        assert_eq!(st.max_hlc(), c.last);
        assert!(st.set_type_check(&mut c, "login", false).is_err(), "built-in types are fixed");
        assert!(st.set_type_check(&mut c, "t_gone", false).is_err());
        assert_eq!(serde_json::to_value(&st).unwrap()["type_checks"][&phone]["val"], false);
        st.remove_template(&mut c, &phone).unwrap();
        assert!(!st.checks_passwords(&phone), "items of a removed type stay unrated");

        // Concurrent template edits merge like any register.
        let (mut other, _) = setup();
        let mut c2 = Clock::new([2; 8], Hlc::ZERO);
        other.add_template(&mut c2, "Wifi", &[(None, "SSID".into(), FieldKind::Text)]).unwrap();
        let merged = VaultState::merge(&st, &other);
        assert_eq!(merged.all_templates().iter().filter(|t| !t.builtin).count(), 1);
        assert!(!merged.checks_passwords(&phone) && !VaultState::merge(&other, &st).checks_passwords(&phone));
    }

    #[test]
    fn put_back_an_earlier_version() {
        let (mut st, mut c) = setup();
        let id = st.add_item(&mut c, "login", "Old title").unwrap();
        st.set_value(&mut c, &id, "password", "first", None).unwrap();
        st.set_value(&mut c, &id, "password", "second", None).unwrap();
        st.set_value(&mut c, &id, "Recovery PIN", "1234", Some(FieldKind::Secret)).unwrap();
        let pin_key = st.field_key(&id, "Recovery PIN").unwrap();
        st.remove_value(&mut c, &id, "Recovery PIN").unwrap();
        st.set_title(&mut c, &id, "New title").unwrap();

        let item = st.item(&id).unwrap();
        let first = item.fields["password"].hist.iter().find(|h| h.val.as_ref().is_some_and(|f| f.value == "first")).unwrap().hlc;
        let title = item.title.hist[0].hlc;
        let pin = item.fields[&pin_key].hist[0].hlc;
        assert!(st.put_back(&mut c, &id, Some("password"), first).unwrap());
        assert!(st.put_back(&mut c, &id, None, title).unwrap());
        assert!(st.put_back(&mut c, &id, Some(&pin_key), pin).unwrap());
        let item = st.item(&id).unwrap();
        assert_eq!(item.field("password").unwrap().value, "first");
        assert!(item.fields["password"].hist.iter().any(|h| h.val.as_ref().is_some_and(|f| f.value == "second")), "the replaced value stays in the history");
        assert_eq!(item.title.val, "Old title");
        let pin_field = item.field(&pin_key).unwrap();
        assert_eq!((pin_field.value.as_str(), pin_field.kind, pin_field.label.as_str()), ("1234", FieldKind::Secret, "Recovery PIN"));

        // A version without the field removes it again; an unknown version is an error.
        let removed = item.fields[&pin_key].hist.iter().find(|h| h.val.as_ref().is_none()).unwrap().hlc;
        assert!(st.put_back(&mut c, &id, Some(&pin_key), removed).unwrap());
        assert!(st.item(&id).unwrap().field(&pin_key).is_none());
        assert!(st.put_back(&mut c, &id, Some("password"), Hlc::ZERO).is_err());
        assert!(st.put_back(&mut c, &id, Some("nope"), first).is_err());
    }

    #[test]
    fn custom_field_keys_do_not_collide() {
        let (mut st, mut c) = setup();
        let id = st.add_item(&mut c, "login", "x").unwrap();
        st.set_value(&mut c, &id, "Foo Bar", "1", None).unwrap();
        st.set_value(&mut c, &id, "foo-bar", "2", None).unwrap();
        let item = st.item(&id).unwrap();
        assert_eq!(item.field("c_foo_bar").unwrap().value, "1");
        assert_eq!(item.field("c_foo_bar_2").unwrap().value, "2");
        assert!(st.set_value(&mut c, &id, "!@#", "v", None).is_err(), "no letter or digit");

        // A removed field that comes back keeps its key.
        st.remove_value(&mut c, &id, "Foo Bar").unwrap();
        assert_eq!(st.field_key(&id, "foo bar").unwrap(), "c_foo_bar");
    }

    #[test]
    fn search_and_resolve() {
        let (mut st, mut c) = setup();
        let gh = st.add_item(&mut c, "login", "My GitHub Account").unwrap();
        let old = st.add_item(&mut c, "login", "Old GitHub").unwrap();
        st.delete_item(&mut c, &old).unwrap();
        // Partial titles resolve live items also when the trash is included.
        assert_eq!(st.resolve_item("github acc", true).unwrap(), gh);
        assert_eq!(st.resolve_item("old git", true).unwrap(), old);
        assert!(st.resolve_item("old git", false).is_err());
        assert_eq!(st.resolve_item("github", true).unwrap(), gh, "a live match wins over the trash");
        let gh2 = st.add_item(&mut c, "login", "Work GitHub").unwrap();
        assert!(st.resolve_item("github", true).is_err(), "two live matches");
        st.delete_item(&mut c, &gh2).unwrap();

        // Several archived matches are all shown when nothing live matches.
        for t in ["Archived 1", "Archived 2"] {
            let id = st.add_item(&mut c, "login", t).unwrap();
            st.set_archived(&mut c, &id, true).unwrap();
        }
        assert_eq!(st.search("archived", false).len(), 2);
        assert!(st.search("", false).iter().all(|(_, i)| !i.archived.val));

        let before = st.live_tags().len();
        assert!(st.set_item_tags(&mut c, "missing", &["New".into()]).is_err());
        assert_eq!(st.live_tags().len(), before, "no tag is created for a missing item");
        assert!(st.set_item_tags(&mut c, &gh, &["Fine".into(), "Not,fine".into()]).is_err());
        assert_eq!(st.live_tags().len(), before, "a bad name doesn't leave earlier new tags behind");

        // An empty query names nothing, even when only one item is live.
        assert!(st.resolve_item("", false).is_err());
        assert!(st.resolve_item("   ", true).is_err());
        // Id prefixes ignore case.
        assert_eq!(st.resolve_item(&gh[..8].to_uppercase(), false).unwrap(), gh);
        // A trashed namesake doesn't make the live item ambiguous.
        let site = st.add_item(&mut c, "login", "Site").unwrap();
        let old_site = st.add_item(&mut c, "login", "Site").unwrap();
        st.delete_item(&mut c, &old_site).unwrap();
        assert_eq!(st.resolve_item("site", true).unwrap(), site);
    }

    #[test]
    fn titles_from_urls() {
        assert_eq!(title_from_url("https://www.GitHub.com/login?x=1").as_deref(), Some("github"));
        assert_eq!(title_from_url("https://the-internet.herokuapp.com/login").as_deref(), Some("the-internet-herokuapp"));
        assert_eq!(title_from_url("https://mail.example.co.uk/").as_deref(), Some("mail-example"));
        assert_eq!(title_from_url("http://localhost:3000").as_deref(), Some("localhost"));
        assert_eq!(title_from_url("http://nas.local").as_deref(), Some("nas"));
        assert_eq!(title_from_url("mail.example.org").as_deref(), Some("mail-example"));
        assert_eq!(title_from_url("ftp://user:pw@host.example:21/x").as_deref(), Some("host"));
        assert_eq!(title_from_url("http://[::1]:8080/").as_deref(), Some("::1"));
        assert_eq!(title_from_url("http://192.168.1.1:8443").as_deref(), Some("192.168.1.1"));
        assert_eq!(title_from_url("[2001:0DB8::1]:8443").as_deref(), Some("2001:db8::1"));
        assert_eq!(title_from_url("www.Example.com:8443").as_deref(), Some("example"));
        assert_eq!(title_from_url("  "), None);
        assert_eq!(title_from_url("https://"), None);
        assert_eq!(title_from_url("not a url"), None);
    }

    #[test]
    fn search_by_type() {
        let (mut st, mut c) = setup();
        let gh = st.add_item(&mut c, "login", "GitHub").unwrap();
        let note = st.add_item(&mut c, "note", "GitHub recovery codes").unwrap();
        let card = st.add_item(&mut c, "card", "Visa").unwrap();
        let ids = |q: &str| st.search(q, false).iter().map(|(id, _)| id.to_string()).collect::<Vec<_>>();
        assert_eq!(ids("type:login"), vec![gh.clone()]);
        assert_eq!(ids("t:Login github"), vec![gh.clone()]);
        assert_eq!(ids("github type:note"), vec![note.clone()]);
        assert_eq!(ids("type:log type:note").len(), 2, "several types match any of them");
        assert_eq!(ids("type:\"credit card\""), vec![card.clone()]);
        assert_eq!(ids("type:credit_card"), vec![card.clone()]);
        assert_eq!(ids("type:cred"), vec![card]);
        assert!(ids("type:nothing").is_empty());
        assert_eq!(ids("github").len(), 2, "without a filter the phrase still searches everything");
        assert_eq!(split_query("my  type:x site"), (vec!["x".to_string()], "my site".to_string()));
        assert_eq!(split_query("notype:x"), (vec![], "notype:x".to_string()), "only at a word start");
    }

    #[test]
    fn filter_by_state_type_and_tags() {
        let (mut st, mut c) = setup();
        let gh = st.add_item(&mut c, "login", "GitHub").unwrap();
        let note = st.add_item(&mut c, "note", "GitHub codes").unwrap();
        let old = st.add_item(&mut c, "login", "Old GitHub").unwrap();
        st.set_archived(&mut c, &old, true).unwrap();
        let gone = st.add_item(&mut c, "card", "Visa").unwrap();
        st.delete_item(&mut c, &gone).unwrap();
        st.set_item_tags(&mut c, &gh, &["Work".into(), "Dev".into()]).unwrap();
        st.set_item_tags(&mut c, &note, &["Work".into()]).unwrap();
        let tag = |name: &str| st.live_tags().into_iter().find(|(_, t)| t.name == name).unwrap().0.to_string();
        let (work, dev) = (tag("Work"), tag("Dev"));
        let ids = |q: &str, f: &ItemFilter| st.filter_items(q, f).iter().map(|(id, _)| id.to_string()).collect::<Vec<_>>();

        let mut f = ItemFilter::default();
        assert_eq!(ids("", &f), vec![gh.clone(), note.clone()], "active only, sorted by title");
        assert_eq!(ids("old", &f), Vec::<String>::new(), "archived items only when asked for");
        f.archived = true;
        assert_eq!(ids("old", &f), vec![old.clone()]);
        f.active = false;
        f.archived = false;
        f.trash = true;
        assert_eq!(ids("", &f), vec![gone.clone()]);
        f.trash = false;
        assert!(f.any_state());
        assert_eq!(ids("", &f).len(), 4, "no state picked shows every state");

        let mut f = ItemFilter::default();
        f.types.insert("note".into());
        assert_eq!(ids("github", &f), vec![note.clone()]);
        f.types.insert("login".into());
        assert_eq!(ids("github", &f).len(), 2, "several types match any of them");

        let mut f = ItemFilter::default();
        f.tags = [work.clone(), dev.clone()].into();
        assert_eq!(ids("", &f), vec![gh.clone()], "all tags");
        f.all_tags = false;
        assert_eq!(ids("", &f), vec![gh.clone(), note.clone()], "any tag");
        assert!(!f.is_default());
        assert!(ItemFilter::default().is_default());

        let types: Vec<String> = st.used_types().into_iter().map(|(id, _)| id).collect();
        assert_eq!(types.len(), 3, "login, note and the trashed card: {types:?}");
    }

    #[test]
    fn unicode_names_ignore_case() {
        let (mut st, mut c) = setup();
        let at = st.add_item(&mut c, "login", "Österreich").unwrap();
        st.add_item(&mut c, "login", "Österreich Reise").unwrap();
        assert_eq!(st.resolve_item("österreich", false).unwrap(), at, "exact title wins");
        st.set_value(&mut c, &at, "Äpfel", "10", None).unwrap();
        st.set_value(&mut c, &at, "äpfel", "20", None).unwrap();
        let item = st.item(&at).unwrap();
        assert_eq!(item.live_fields().iter().filter(|(_, f)| f.label == "Äpfel").count(), 1);
        assert_eq!(item.live_fields().iter().find(|(_, f)| f.label == "Äpfel").unwrap().1.value, "20");
        st.add_tag(&mut c, "Über", "red").unwrap();
        assert!(st.add_tag(&mut c, "über", "red").is_err());
        let fields = vec![(None, "A".to_string(), FieldKind::Text)];
        st.add_template(&mut c, "Ölfirma", &fields).unwrap();
        assert!(st.add_template(&mut c, "ÖLFIRMA", &fields).is_err());
    }

    #[test]
    fn removed_custom_field_keeps_its_kind() {
        let (mut st, mut c) = setup();
        let id = st.add_item(&mut c, "login", "Test").unwrap();
        st.set_value(&mut c, &id, "API Token", "abc", Some(FieldKind::Secret)).unwrap();
        st.remove_value(&mut c, &id, "API Token").unwrap();
        st.set_value(&mut c, &id, "api token", "def", None).unwrap();
        let item = st.item(&id).unwrap();
        let (_, f) = item.live_fields().into_iter().find(|(_, f)| f.value == "def").unwrap();
        assert_eq!((f.kind, f.label.as_str()), (FieldKind::Secret, "API Token"));
    }

    #[test]
    fn tags_presets_prefs() {
        let (mut st, mut c) = setup();
        assert!(st.add_tag(&mut c, "Work", "chartreuse").is_err());
        st.add_tag(&mut c, "Work", "#00aa55").unwrap();
        let item = st.add_item(&mut c, "login", "GitHub").unwrap();
        st.set_item_tags(&mut c, &item, &["Work".into(), "Dev".into()]).unwrap();
        let dev = st.live_tags().into_iter().find(|(_, t)| t.name == "Dev").unwrap().1.clone();
        assert_ne!(dev.color, "gray", "new tags get a palette color");
        assert!(st.update_tag(&mut c, "Dev", Some("work"), None).is_err(), "rename onto an existing name");
        assert_eq!(st.tag_counts().values().sum::<usize>(), 2);

        let spec = GenSpec::Password(PasswordOptions { length: 12, symbols: false, ..Default::default() });
        let p1 = st.save_preset(&mut c, "Bank", spec.clone()).unwrap();
        assert_eq!(st.save_preset(&mut c, "bank", spec).unwrap(), p1, "same name replaces");
        assert!(st.save_preset(&mut c, "Bad", GenSpec::Password(PasswordOptions { length: 0, ..Default::default() })).is_err());
        let p2 = st.save_preset(&mut c, "Short", GenSpec::Password(PasswordOptions { length: 8, ..Default::default() })).unwrap();
        assert!(st.default_preset().is_none());
        st.set_default_preset(&mut c, Some("bank")).unwrap();
        assert_eq!(st.default_preset().map(|p| p.name.as_str()), Some("bank"));
        let spec = GenSpec::Password(PasswordOptions { length: 14, ..Default::default() });
        st.save_preset(&mut c, "Bank", spec.clone()).unwrap();
        assert_eq!(st.default_preset().map(|p| &p.spec), Some(&spec), "replacing keeps the default");
        st.set_default_preset(&mut c, Some("Short")).unwrap();
        assert_eq!(st.default_preset().map(|p| p.name.as_str()), Some("Short"));
        assert_eq!(st.live_presets().iter().filter(|(_, p)| p.default).count(), 1);
        assert!(st.set_default_preset(&mut c, Some("nope")).is_err());
        st.set_default_preset(&mut c, None).unwrap();
        assert!(st.default_preset().is_none());
        st.set_default_preset(&mut c, Some("Short")).unwrap();
        st.remove_preset(&mut c, "short").unwrap();
        assert!(st.default_preset().is_none(), "a deleted preset is no default");
        let _ = p2;
        st.remove_preset(&mut c, "BANK").unwrap();
        let bad = Prefs { catch_all: "not a domain".into(), emails: Vec::new() };
        assert!(st.set_prefs(&mut c, bad).is_err());
        assert!(st.set_prefs(&mut c, Prefs { catch_all: "example.org".into(), emails: Vec::new() }).is_ok());
        assert!(st.live_presets().is_empty());

        assert!(st.set_prefs(&mut c, Prefs { catch_all: String::new(), emails: vec!["nope".into()] }).is_err());
        st.set_prefs(&mut c, Prefs { catch_all: "example.org".into(), emails: vec!["a@example.org".into()] }).unwrap();
        st.set_value(&mut c, &item, "username", "alice", None).unwrap();
        let i2 = st.add_item(&mut c, "login", "GitLab").unwrap();
        st.set_value(&mut c, &i2, "username", "alice", None).unwrap();
        assert_eq!(st.frequent_values("username", 3), ["alice"]);
    }
}
