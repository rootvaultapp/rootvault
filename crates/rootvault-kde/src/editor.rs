//! The item form on the Qt thread: what the form starts with (from the controller's copy
//! of the vault) and the helpers its fields use. Saving runs on the worker (`saveDraft`).

use rootvault_core::generator as gen_core;
use rootvault_core::model::FieldKind;
use rootvault_core::strength;
use rootvault_desktop::View;
use serde_json::{Value, json};

/// The kinds a custom field can have, in the order the form offers them.
pub const KINDS: [(FieldKind, &str, &str); 8] = [
    (FieldKind::Text, "text", "Text"),
    (FieldKind::Secret, "secret", "Secret"),
    (FieldKind::Url, "url", "Web address"),
    (FieldKind::Email, "email", "Email"),
    (FieldKind::Totp, "totp", "One-time code"),
    (FieldKind::Multiline, "multiline", "Multi-line text"),
    (FieldKind::Bool, "bool", "Yes / No"),
    (FieldKind::Date, "date", "Date"),
];

pub fn kind_name(k: FieldKind) -> &'static str {
    KINDS.iter().find(|(x, _, _)| *x == k).map(|(_, n, _)| *n).unwrap_or("text")
}

pub fn kind_from(name: &str) -> Option<FieldKind> {
    KINDS.iter().find(|(_, n, _)| *n == name).map(|(k, _, _)| *k)
}

/// The form for a new item of `template` (`id` empty) or for item `id`. Holds the
/// current values, secrets included: the form edits them.
pub fn form(v: &View, id: &str, template: &str) -> Value {
    let Some(st) = v.state.as_ref() else { return Value::Null };
    let existing = (!id.is_empty()).then(|| st.items.get(id)).flatten();
    if !id.is_empty() && existing.is_none() {
        return Value::Null;
    }
    let template = existing.map(|i| i.template.clone()).unwrap_or_else(|| template.to_string());
    let info = st.template(&template);
    let has_url = info.as_ref().is_some_and(|t| t.fields.iter().any(|f| f.key == "url" || f.kind == FieldKind::Url))
        || existing.is_some_and(|i| i.live_fields().into_iter().any(|(k, f)| k == "url" || f.kind == FieldKind::Url));
    let row = |name: &str, label: &str, kind: FieldKind, value: Option<&str>, removable: bool| {
        let v = value.unwrap_or("");
        json!({
            "name": name,
            "label": label,
            "kind": kind_name(kind),
            "value": v,
            "existed": value.is_some(),
            "removable": removable,
            "newCustom": false,
            // Secrets of several lines (private keys) get a hidden text area.
            "hidden": kind == FieldKind::Secret && (name == "private_key" || v.contains('\n')),
            "isUrl": name == "url" || kind == FieldKind::Url,
        })
    };
    // Fields of the type first, then the item's own (custom) fields.
    let mut fields = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    if let Some(t) = &info {
        for f in &t.fields {
            let cur = existing.and_then(|i| i.field(&f.key));
            let kind = cur.map(|c| c.kind).unwrap_or(f.kind);
            fields.push(row(&f.key, &f.label, kind, cur.map(|c| c.value.as_str()), false));
            seen.push(f.key.clone());
        }
    }
    if let Some(i) = existing {
        for (key, f) in i.live_fields() {
            if !seen.iter().any(|k| k == key) {
                fields.push(row(key, &f.label, f.kind, Some(&f.value), true));
            }
        }
    }
    let tags: Vec<Value> = st
        .live_tags()
        .into_iter()
        .map(|(tid, t)| json!({ "name": t.name, "color": t.color, "on": existing.is_some_and(|i| i.tags.val.iter().any(|x| x == tid)), "isNew": false }))
        .collect();
    let initial_tags: Vec<Value> =
        existing.into_iter().flat_map(|i| &i.tags.val).filter_map(|tid| st.tag_name(tid).map(|name| json!([name, tid]))).collect();
    let type_name = st.template_name(&template);
    json!({
        "id": id,
        "template": template,
        "isNew": existing.is_none(),
        "heading": if existing.is_some() { format!("Edit {type_name}") } else { format!("New {type_name}") },
        "hasUrl": has_url,
        "title": existing.map(|i| i.title.val.clone()).unwrap_or_default(),
        "fields": fields,
        "tags": tags,
        "initialTags": initial_tags,
        "nextTagColor": st.next_tag_color(),
        "kinds": KINDS.iter().map(|(_, n, l)| json!({ "kind": n, "label": l })).collect::<Vec<_>>(),
        "ssh": template == "ssh_key",
    })
}

/// The strength note next to a secret field.
pub fn strength_json(value: &str) -> Value {
    if value.is_empty() || value.len() > 256 {
        return json!({ "label": "", "level": 0, "tooltip": "" });
    }
    let e = strength::estimate(value, None, &[]);
    json!({
        "label": strength::score_label(e.score),
        // 0: weak, 1: fair, 2: strong
        "level": match e.score { 0 | 1 => 0, 2 => 1, _ => 2 },
        "tooltip": match &e.warning {
            Some(w) => format!("About {:.0} bits. {w}", e.bits),
            None => format!("About {:.0} bits", e.bits),
        },
    })
}

/// Choices for a username field: values used often in this vault.
pub fn usernames(v: &View) -> Value {
    json!(v.state.as_ref().map(|s| s.frequent_values("username", 8)).unwrap_or_default())
}

/// Choices for an email field: the user's addresses, their plus addresses for the site
/// of `url`, and whether a catch-all domain is set.
pub fn emails(v: &View, url: &str) -> Value {
    let prefs = v.state.as_ref().map(|s| s.prefs.val.clone()).unwrap_or_default();
    let site = gen_core::site_label(url);
    let mut list = Vec::new();
    for m in &prefs.emails {
        list.push(m.clone());
        if let Some(plus) = site.as_ref().and_then(|s| gen_core::plus_address(m, s).ok()) {
            list.push(plus);
        }
    }
    let catch_all = prefs.catch_all.trim().to_string();
    json!({ "list": list, "catchAll": catch_all, "site": site })
}
