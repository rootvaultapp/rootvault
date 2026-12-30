//! The open vault as QML sees it, built on the Qt thread from the copy of the vault view
//! the controller keeps (like the GNOME app's `Ui::view`). Nothing here holds a secret
//! field value: QML asks for one value at a time (`reveal`) and copying happens in Rust.

use std::collections::BTreeSet;

use rootvault_core::model::{FieldKind, Item, VaultState};
use rootvault_core::ops::ItemFilter;
use rootvault_core::totp::Totp;
use rootvault_core::vault::{AlertKind, Status};
use rootvault_desktop::View;
use serde_json::{Value, json};

fn tags_json(st: &VaultState, item: &Item) -> Value {
    Value::Array(
        item.tags
            .val
            .iter()
            .filter_map(|t| st.tags.get(t).and_then(|r| r.val.as_ref()).map(|d| json!({ "name": d.name, "color": d.color })))
            .collect(),
    )
}

/// The header of the vault page: name, banner, the item types for "new", the tags.
pub fn header(v: &View) -> Value {
    let n = v.alerts.len();
    let fork = v.alerts.iter().any(|a| a.kind == AlertKind::Fork);
    let (text, button, action) = if v.status == Status::Revoked {
        ("This device was removed from the vault. Its copy is read-only.".to_string(), "", "")
    } else if fork {
        ("The vault's history forked: two devices changed the membership at the same time. It is read-only until resolved.".to_string(), "Resolve", "fork")
    } else if n > 0 {
        let ro = if v.read_only { " The vault is read-only until you review them." } else { "" };
        (format!("{n} security alert{}.{ro}", if n == 1 { "" } else { "s" }), "Review", "alerts")
    } else if v.unlock_outdated {
        ("The master password changed on another device. This device still unlocks with the old one.".to_string(), "Update", "security")
    } else if !v.requests.is_empty() {
        let r = v.requests.len();
        (format!("{r} device{} waiting for approval.", if r == 1 { " is" } else { "s are" }), "Review", "devices")
    } else {
        (String::new(), "", "")
    };
    let st = v.state.as_ref();
    let templates: Vec<Value> = st.map(|s| s.all_templates().into_iter().map(|t| json!({ "id": t.id, "name": t.name })).collect()).unwrap_or_default();
    let tags: Vec<Value> = st
        .map(|s| s.tags.iter().filter_map(|(id, r)| r.val.as_ref().map(|d| json!({ "id": id, "name": d.name, "color": d.color }))).collect())
        .unwrap_or_default();
    json!({
        "localId": v.local_id,
        "name": v.name,
        "store": v.store,
        "storeUser": v.store_user,
        "deviceName": v.device_name,
        "status": match v.status {
            Status::Active => "active",
            Status::Joining => "joining",
            Status::Revoked => "revoked",
        },
        "readOnly": v.read_only,
        "pendingUpload": v.pending_upload,
        "banner": { "text": text, "button": button, "action": action },
        "templates": templates,
        "tags": tags,
    })
}

/// The filter QML sends: `{active, archived, trash, types: [], tags: [], allTags}`.
pub fn filter_from(a: &Value) -> ItemFilter {
    let set = |k: &str| -> BTreeSet<String> {
        a.get(k).and_then(Value::as_array).map(|v| v.iter().filter_map(|s| s.as_str().map(str::to_owned)).collect()).unwrap_or_default()
    };
    let d = ItemFilter::default();
    let flag = |k: &str, def: bool| a.get(k).and_then(Value::as_bool).unwrap_or(def);
    ItemFilter {
        active: flag("active", d.active),
        archived: flag("archived", d.archived),
        trash: flag("trash", d.trash),
        types: set("types"),
        tags: set("tags"),
        all_tags: flag("allTags", d.all_tags),
    }
}

/// The list rows for a search and filter, and for an empty list where matching items in
/// other states are (`other`: counts of active, archived and trashed matches).
pub fn items(v: &View, query: &str, filter: &ItemFilter) -> Value {
    let Some(st) = v.state.as_ref() else { return json!({ "rows": [], "other": [0, 0, 0] }) };
    let rows: Vec<Value> = st
        .filter_items(query, filter)
        .into_iter()
        .map(|(id, item)| {
            let sub = item.public_login_name().map(str::to_owned).unwrap_or_else(|| st.template_name(&item.template));
            json!({
                "id": id,
                "title": if item.title.val.is_empty() { "(untitled)" } else { item.title.val.as_str() },
                "sub": sub,
                "tags": tags_json(st, item),
            })
        })
        .collect();
    let mut other = [0usize; 3];
    if rows.is_empty() && !filter.any_state() {
        let count = |active, archived, trash| st.filter_items(query, &ItemFilter { active, archived, trash, ..filter.clone() }).len();
        other = [
            if filter.active { 0 } else { count(true, false, false) },
            if filter.archived { 0 } else { count(false, true, false) },
            if filter.trash { 0 } else { count(false, false, true) },
        ];
    }
    json!({ "rows": rows, "other": other })
}

pub fn is_yes(v: &str) -> bool {
    matches!(v, "yes" | "true" | "1" | "on")
}

/// `example.org/x` → `https://example.org/x`; other schemes than http(s) are not opened.
pub fn web_url(v: &str) -> Option<String> {
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let lower = v.to_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") {
        Some(v.to_string())
    } else if !v.contains("://") && !v.contains(' ') {
        Some(format!("https://{v}"))
    } else {
        None
    }
}

fn group_digits(code: &str) -> String {
    let mid = code.len() / 2;
    format!("{} {}", &code[..mid], &code[mid..])
}

/// The current one-time code of a TOTP field as "123 456 · 17 s".
pub fn totp_text(v: &View, id: &str, key: &str) -> String {
    let Some(f) = field(v, id, key) else { return String::new() };
    match Totp::parse(&f.value) {
        Ok(t) => {
            let (code, left) = t.now();
            format!("{} · {left} s", group_digits(&code))
        }
        Err(e) => format!("invalid one-time code setup: {e}"),
    }
}

pub fn item<'a>(v: &'a View, id: &str) -> Option<&'a Item> {
    v.state.as_ref()?.items.get(id)
}

pub fn field<'a>(v: &'a View, id: &str, key: &str) -> Option<&'a rootvault_core::model::Field> {
    item(v, id)?.live_fields().into_iter().find(|(k, _)| *k == key).map(|(_, f)| f)
}

/// Everything the detail pane shows, with secret and TOTP values left out.
pub fn detail(v: &View, id: &str) -> Value {
    let Some(st) = v.state.as_ref() else { return Value::Null };
    let Some(item) = st.items.get(id) else { return Value::Null };
    let mut sub = st.template_name(&item.template);
    if item.archived.val {
        sub.push_str(" · archived");
    }
    if let Some(d) = rootvault_core::gc::trash_days_left(item, rootvault_core::hlc::now_millis()) {
        sub.push_str(&format!(" · in the trash, deleted for good {}", rootvault_core::gc::trash_days_text(d)));
    }
    let fields: Vec<Value> = item
        .live_fields()
        .into_iter()
        .filter(|(_, f)| !f.value.is_empty())
        .map(|(key, f)| {
            let kind = match f.kind {
                FieldKind::Secret => "secret",
                FieldKind::Totp => "totp",
                FieldKind::Url => "url",
                FieldKind::Bool => "bool",
                FieldKind::Multiline => "multiline",
                FieldKind::Email => "email",
                FieldKind::Date => "date",
                FieldKind::Text => "text",
            };
            let value = match f.kind {
                FieldKind::Secret | FieldKind::Totp => String::new(),
                FieldKind::Bool => (if is_yes(&f.value) { "Yes" } else { "No" }).to_string(),
                _ => f.value.clone(),
            };
            json!({
                "key": key,
                "label": f.label,
                "kind": kind,
                "value": value,
                "open": if f.kind == FieldKind::Url { web_url(&f.value) } else { None },
                "copy": f.kind != FieldKind::Bool,
            })
        })
        .collect();
    // The autofill row: logins (a website or a rule) only, as in the GNOME app.
    let has_site = item.field("url").is_some_and(|f| !f.value.trim().is_empty());
    let autofill = (has_site || item.page_rule().is_some() || item.autofill.is_some()).then(|| {
        json!({
            "text": rootvault_core::autofill::describe(item),
            "choice": rootvault_core::autofill::RuleChoice::of(item).index(),
            "pattern": item.page_rule().map(|p| p.pattern.as_str()).unwrap_or(""),
        })
    });
    json!({
        "id": id,
        "title": item.title.val,
        "sub": sub,
        "autofill": autofill,
        "tags": tags_json(st, item),
        "conflict": item.has_open_conflict(),
        "archived": item.archived.val,
        "trashed": item.is_trashed(),
        "fields": fields,
        "created": item.created.millis(),
        "shortId": id.get(..8).unwrap_or(id),
        "readOnly": v.read_only,
    })
}

/// The value to copy for a field, and whether it is secret.
pub fn copy_value(v: &View, id: &str, key: &str) -> Option<(String, bool)> {
    let f = field(v, id, key)?;
    match f.kind {
        FieldKind::Totp => Totp::parse(&f.value).ok().map(|t| (t.now().0, true)),
        k => Some((f.value.clone(), k.is_sensitive())),
    }
}

/// The first non-empty of `keys` (copy username / password shortcuts).
pub fn first_value(v: &View, id: &str, keys: &[&str], secret: bool) -> Option<(String, bool)> {
    let i = item(v, id)?;
    keys.iter().filter_map(|k| i.field(k)).find(|f| !f.value.is_empty()).map(|f| (f.value.clone(), secret || f.kind.is_sensitive()))
}

pub fn first_of_kind(v: &View, id: &str, kind: FieldKind) -> Option<String> {
    item(v, id)?.live_fields().into_iter().find(|(_, f)| f.kind == kind).map(|(_, f)| f.value.clone())
}

/// Every earlier value of the item's title and fields, newest first; sensitive values
/// are masked (QML copies them by index through `history_value`). `{groups, canRestore,
/// trashed}`; each earlier entry carries its `version` for the `putBack` operation.
pub fn history(v: &View, id: &str) -> Value {
    let Some(item) = item(v, id) else { return Value::Null };
    let mut groups = Vec::new();
    let mut title = vec![json!({ "value": item.title.val, "ms": item.title.hlc.millis(), "current": true, "lost": false, "secret": false })];
    title.extend(item.title.hist.iter().map(|h| json!({ "value": h.val, "ms": h.hlc.millis(), "current": false, "lost": h.c, "secret": false, "version": h.hlc.to_string() })));
    groups.push(json!({ "label": "Title", "key": "", "entries": title }));
    for (key, reg) in &item.fields {
        if reg.hist.is_empty() {
            continue;
        }
        let label = reg.val.as_ref().map(|f| f.label.clone()).or_else(|| reg.hist.iter().find_map(|h| h.val.as_ref().map(|f| f.label.clone()))).unwrap_or_else(|| key.clone());
        // The current value, then the history (stored newest first).
        let entries: Vec<Value> = std::iter::once((reg.val.as_ref(), reg.hlc, false, true))
            .chain(reg.hist.iter().map(|h| (h.val.as_ref(), h.hlc, h.c, false)))
            .map(|(val, hlc, lost, current)| {
                let ms = hlc.millis();
                let mut e = match val {
                    None => json!({ "value": "(removed)", "ms": ms, "current": current, "lost": lost, "secret": false, "removed": true }),
                    Some(f) if f.kind.is_sensitive() => json!({ "value": "", "ms": ms, "current": current, "lost": lost, "secret": true }),
                    Some(f) => json!({ "value": f.value, "ms": ms, "current": current, "lost": lost, "secret": false, "date": f.kind == FieldKind::Date }),
                };
                if !current {
                    e["version"] = json!(hlc.to_string());
                }
                e
            })
            .collect();
        groups.push(json!({ "label": label, "key": key, "entries": entries }));
    }
    // Any edit takes an item out of the trash, so versions are put back only on items
    // that are not in the trash.
    let trashed = item.is_trashed();
    json!({ "groups": groups, "trashed": trashed, "canRestore": !trashed && !v.read_only })
}

/// A field value from the history: `index` 0 is the current one, then newest first.
pub fn history_value(v: &View, id: &str, key: &str, index: usize) -> Option<(String, bool)> {
    let reg = item(v, id)?.fields.get(key)?;
    let f = if index == 0 { reg.val.as_ref() } else { reg.hist.get(index - 1)?.val.as_ref() }?;
    Some((f.value.clone(), f.kind.is_sensitive()))
}
