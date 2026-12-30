//! Read-only questions QML asks on the Qt thread: `Controller.query(name, json)` answers
//! from the copy of the open vault the controller keeps, without a worker job. Changes go
//! through `request` (see `ops`).

use rootvault_core::autofill::RuleChoice;
use rootvault_core::crypto::KdfProfile;
use rootvault_core::generator::{self, Generated, PassphraseOptions, PasswordOptions, UsernameOptions};
use rootvault_core::strength;
use rootvault_desktop::View;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::ops::{n, s};

pub fn run(v: Option<&View>, name: &str, a: &Value) -> Value {
    match name {
        "generate" => generate(v, a),
        "rate" => rate(a),
        "generator" => generator_state(v),
        "genHistory" => gen_history(v),
        "genHistoryValue" => gen_history_value(v, a),
        "tags" => tags(v),
        "types" => types(v),
        "exportTypes" => export_types(v, a),
        "audit" => audit(v),
        "date" => date(a),
        "devices" => v.map(crate::ops::devices).unwrap_or(Value::Null),
        "alerts" => v.map(crate::ops::alerts).unwrap_or(Value::Null),
        "links" => v.map(crate::ops::links).unwrap_or(Value::Null),
        "cameras" => json!(crate::qr::camera_names()),
        "paperRisk" => crate::ops::paper::risk(a),
        "paperCheckKey" => crate::ops::paper::check_key(a),
        "paperReminder" => crate::ops::paper::reminder(a),
        "paperTyping" => crate::ops::paper::typing(a),
        "ruleChoices" => rule_choices(),
        "ruleCheck" => rule_check(v, a),
        _ => json!({ "error": format!("unknown query “{name}”") }),
    }
}

/// `{sample: {date, time}, what, value}`: a date in the format of the region that the sample
/// shows (see `rootvault_desktop::dates`).
fn date(a: &Value) -> Value {
    let sample = |k: &str| a.get("sample").and_then(|x| x.get(k)).and_then(Value::as_str).unwrap_or("");
    let style = rootvault_desktop::dates::DateStyle::from_samples(sample("date"), sample("time"));
    let value = s(a, "value");
    json!(match s(a, "what") {
        "hint" => style.hint(),
        "show" => style.show(value),
        "text" => style.in_text(value),
        "odd" => if style.is_odd(value) { "yes" } else { "" }.to_string(),
        "parse" => style.parse(value, rootvault_desktop::dates::this_year()).unwrap_or_default(),
        // "2026-12-04 21:07"
        "moment" => match value.split_once(' ').map(|(day, time)| (day, time.split_once(':'))) {
            Some((day, Some((h, m)))) => style.moment(day, h.parse().unwrap_or(0), m.parse().unwrap_or(0)),
            _ => value.to_string(),
        },
        _ => String::new(),
    })
}

/// The choices of the autofill rule dialog: `[{label, pattern}]`, in index order.
fn rule_choices() -> Value {
    RuleChoice::ALL.iter().map(|c| json!({ "label": c.label(), "pattern": c.takes_pattern() })).collect()
}

/// Whether `{id, choice, pattern}` is a usable rule for the item: `{ok, note}`, where the
/// note says what the rule does or what is wrong with it.
fn rule_check(v: Option<&View>, a: &Value) -> Value {
    let url = v
        .and_then(|v| v.state.as_ref())
        .and_then(|st| st.items.get(s(a, "id")))
        .and_then(|i| i.field("url"))
        .map(|f| f.value.clone())
        .unwrap_or_default();
    let c = RuleChoice::from_index(n(a, "choice").max(0) as usize);
    let pattern = s(a, "pattern");
    match c.check(pattern, &url) {
        Ok(()) => json!({ "ok": true, "note": c.note(pattern, &url) }),
        Err(rootvault_core::Error::Invalid(m)) => json!({ "ok": false, "note": crate::ops::sentence(&m) }),
        Err(e) => json!({ "ok": false, "note": crate::ops::sentence(&e.to_string()) }),
    }
}

fn opts<T: serde::de::DeserializeOwned + Default>(a: &Value, key: &str) -> T {
    a.get(key).and_then(|o| serde_json::from_value(o.clone()).ok()).unwrap_or_default()
}

/// A generated value: `{kind, password: PasswordOptions, passphrase, username,
/// email: {mode: 0 plus | 1 catch-all, base, site}}` → `{value, bits}` or `{error}`.
fn generate(v: Option<&View>, a: &Value) -> Value {
    let r = match s(a, "kind") {
        "passphrase" => generator::passphrase(&opts::<PassphraseOptions>(a, "passphrase")),
        "username" => generator::username(&opts::<UsernameOptions>(a, "username")),
        "email" => email(v, a.get("email").unwrap_or(&Value::Null)),
        _ => generator::password(&opts::<PasswordOptions>(a, "password")),
    };
    match r {
        Ok(g) => json!({ "value": g.value.as_str(), "bits": g.entropy_bits }),
        // "Add one of your addresses first.", not "Invalid input: add one …".
        Err(rootvault_core::Error::Invalid(m)) => json!({ "error": crate::ops::sentence(&m) }),
        Err(e) => json!({ "error": crate::ops::sentence(&e.to_string()) }),
    }
}

fn email(v: Option<&View>, a: &Value) -> rootvault_core::Result<Generated> {
    let prefs = v.and_then(|v| v.state.as_ref()).map(|s| s.prefs.val.clone()).unwrap_or_default();
    if n(a, "mode") == 0 {
        let base = prefs.emails.get(n(a, "base").max(0) as usize).ok_or_else(|| rootvault_core::Error::invalid("add one of your email addresses below first"))?;
        let v = generator::plus_address(base, s(a, "site"))?;
        Ok(Generated { value: Zeroizing::new(v), entropy_bits: 0.0 })
    } else if prefs.catch_all.trim().is_empty() {
        Err(rootvault_core::Error::invalid("enter your catch-all domain below first"))
    } else {
        generator::catch_all(&prefs.catch_all)
    }
}

/// The strength of `value`: the generator's entropy while it equals `origin`, an
/// estimate from that entropy and the edit once the user typed.
fn rate(a: &Value) -> Value {
    let value = Zeroizing::new(s(a, "value").to_string());
    if value.is_empty() {
        return json!({ "score": 0, "text": "", "rows": [] });
    }
    let origin = Zeroizing::new(s(a, "origin").to_string());
    let bits = a.get("bits").and_then(Value::as_f64).unwrap_or(0.0);
    let generated = (!origin.is_empty() && bits > 0.0).then(|| (origin.as_str(), bits));
    let e = strength::estimate(&value, generated, &[]);
    let mut text = format!("{} · {:.0} bits", strength::score_label(e.score), e.bits);
    if let Some(w) = e.warning {
        text.push_str(&format!("\n{w}"));
    }
    let t = strength::crack_table(e.bits, KdfProfile::standard().unlock);
    // Row by row, three cells each, for a three-column grid.
    let rows: Vec<String> = t.rows.iter().flat_map(|(hash, secs)| [hash.clone(), strength::human_duration(secs[0]), strength::human_duration(secs[1])]).collect();
    json!({
        "score": e.score,
        "text": text,
        "header": ["Average time to crack", strength::CONSUMER.name, strength::DATACENTER.name],
        "rows": rows,
    })
}

/// What the generator page shows from the vault: addresses, presets, the default.
fn generator_state(v: Option<&View>) -> Value {
    let Some(st) = v.and_then(|v| v.state.as_ref()) else { return json!({ "emails": [], "catchAll": "", "presets": [], "readOnly": true }) };
    let p = &st.prefs.val;
    let presets: Vec<Value> = st
        .live_presets()
        .into_iter()
        .map(|(_, p)| json!({ "name": p.name, "describe": p.spec.describe(), "default": p.default, "spec": p.spec }))
        .collect();
    json!({
        "emails": p.emails,
        "catchAll": p.catch_all,
        "presets": presets,
        "defaultSpec": st.default_preset().map(|p| &p.spec),
        "defaults": {
            "password": PasswordOptions::default(),
            "passphrase": PassphraseOptions::default(),
            "username": UsernameOptions::default(),
        },
        "maxLength": generator::MAX_LENGTH,
        "readOnly": v.is_some_and(|v| v.read_only),
    })
}

fn is_secret_kind(kind: &str) -> bool {
    matches!(kind, "password" | "passphrase")
}

/// The values generated lately, newest first; secret ones masked.
fn gen_history(v: Option<&View>) -> Value {
    let Some(v) = v else { return json!([]) };
    Value::Array(
        v.gen_history
            .iter()
            .map(|e| {
                let secret = is_secret_kind(&e.kind);
                json!({ "kind": e.kind, "secret": secret, "value": if secret { "" } else { e.value.as_str() }, "ms": e.hlc.millis() })
            })
            .collect(),
    )
}

/// One history value, shown or copied on request: `{index}` → `{value, secret}`.
fn gen_history_value(v: Option<&View>, a: &Value) -> Value {
    let e = v.and_then(|v| v.gen_history.get(n(a, "index").max(0) as usize));
    match e {
        Some(e) => json!({ "value": e.value, "secret": is_secret_kind(&e.kind) }),
        None => Value::Null,
    }
}

/// The last online breach check: (local vault id, findings). Set by the `breachCheck`
/// operation, forgotten on lock.
pub static BREACHED: std::sync::Mutex<Option<(String, Vec<rootvault_core::audit::Finding>)>> = std::sync::Mutex::new(None);

pub fn forget() {
    if let Ok(mut b) = BREACHED.lock() {
        *b = None;
    }
    crate::ops::forget_pending();
}

/// Watchtower: the findings grouped by check, breached passwords first.
fn audit(v: Option<&View>) -> Value {
    use rootvault_core::audit::Check;
    let Some((v, st)) = v.and_then(|v| v.state.as_ref().map(|s| (v, s))) else { return json!({ "groups": [] }) };
    let mut a = st.audit(rootvault_core::hlc::now_millis());
    let online = BREACHED.lock().ok().and_then(|b| b.as_ref().filter(|(id, _)| *id == v.local_id).map(|(_, f)| f.clone()));
    if let Some(found) = &online {
        let live: Vec<_> = found.iter().filter(|f| st.items.get(&f.item).is_some_and(|i| !i.is_trashed() && st.checks_passwords(&i.template))).cloned().collect();
        a.findings.splice(0..0, live);
    }
    let groups: Vec<Value> = Check::ALL
        .into_iter()
        .filter_map(|c| {
            let list = a.of(c);
            (!list.is_empty()).then(|| {
                json!({
                    "title": format!("{} ({})", c.title(), list.len()),
                    "advice": c.advice(),
                    "findings": list.iter().map(|f| json!({ "item": f.item, "title": f.title, "detail": f.detail, "dated": matches!(c, Check::Expired | Check::Expiring) })).collect::<Vec<_>>(),
                })
            })
        })
        .collect();
    json!({ "items": a.items, "passwords": a.passwords, "checked": online.is_some(), "empty": a.findings.is_empty(), "groups": groups })
}

fn read_only(v: Option<&View>) -> bool {
    v.is_none_or(|v| v.read_only)
}

/// A local path from what a file dialog gives QML (`file:///…`, percent-encoded).
pub fn local_path(s: &str) -> std::path::PathBuf {
    let Some(rest) = s.strip_prefix("file://") else { return s.into() };
    let bytes = rest.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(out).into()
}

/// The tags with their item counts.
fn tags(v: Option<&View>) -> Value {
    let Some(st) = v.and_then(|v| v.state.as_ref()) else { return json!({ "tags": [], "readOnly": true, "nextColor": "gray" }) };
    let counts = st.tag_counts();
    let tags: Vec<Value> = st
        .live_tags()
        .into_iter()
        .map(|(id, t)| json!({ "id": id, "name": t.name, "color": t.color, "count": counts.get(id).copied().unwrap_or(0) }))
        .collect();
    json!({ "tags": tags, "readOnly": read_only(v), "nextColor": st.next_tag_color() })
}

/// The item types, own ones first, with their fields.
fn types(v: Option<&View>) -> Value {
    let Some(st) = v.and_then(|v| v.state.as_ref()) else { return json!({ "types": [], "readOnly": true }) };
    let mut all = st.all_templates();
    all.sort_by_key(|t| t.builtin);
    let types: Vec<Value> = all
        .into_iter()
        .map(|t| {
            json!({
                "id": t.id,
                "name": t.name,
                "builtin": t.builtin,
                "checkPasswords": t.check_passwords,
                "fileName": rootvault_core::templates::share_file_name(&t.name),
                "fields": t.fields.iter().map(|f| json!({ "key": f.key, "label": f.label, "kind": crate::editor::kind_name(f.kind) })).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({ "types": types, "readOnly": read_only(v) })
}

/// The shareable item-type file for `{ids}`: written to `{path}` when given, else
/// answered as `{json}` (copy to the clipboard).
fn export_types(v: Option<&View>, a: &Value) -> Value {
    let Some(st) = v.and_then(|v| v.state.as_ref()) else { return json!({ "error": "No vault is open." }) };
    let ids: Vec<&str> = a.get("ids").and_then(Value::as_array).map(|v| v.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    let file = match st.share_types(&ids) {
        Ok(f) => f.to_json(),
        Err(e) => return json!({ "error": crate::ops::sentence(&e.to_string()) }),
    };
    let path = s(a, "path");
    if path.is_empty() {
        return json!({ "json": file });
    }
    let path = local_path(path);
    match std::fs::write(&path, file) {
        Ok(()) => json!({ "message": format!("{} item type{} written to {}", ids.len(), if ids.len() == 1 { "" } else { "s" }, path.display()) }),
        Err(e) => json!({ "error": format!("Cannot write the file: {e}") }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_each_kind_from_json_options() {
        let pw = generate(None, &json!({ "kind": "password", "password": { "length": 12, "lower": true, "upper": false, "digits": false, "symbols": false, "min_each": 1, "avoid_ambiguous": false } }));
        let value = pw["value"].as_str().unwrap();
        assert_eq!(value.len(), 12);
        assert!(value.chars().all(|c| c.is_ascii_lowercase()));
        assert!(generate(None, &json!({ "kind": "passphrase" }))["value"].as_str().unwrap().contains('-'));
        assert!(!generate(None, &json!({ "kind": "username" }))["value"].as_str().unwrap().is_empty());
        assert!(generate(None, &json!({ "kind": "email", "email": { "mode": 0 } }))["error"].as_str().unwrap().starts_with("Add one"));
    }

    #[test]
    fn file_urls_become_paths() {
        assert_eq!(local_path("file:///home/a%20b/x.json"), std::path::PathBuf::from("/home/a b/x.json"));
        assert_eq!(local_path("/plain/path"), std::path::PathBuf::from("/plain/path"));
        assert_eq!(local_path("file:///x%2"), std::path::PathBuf::from("/x%2"));
    }

    #[test]
    fn rates_with_a_crack_table() {
        let r = rate(&json!({ "value": "correct horse battery staple", "origin": "", "bits": 0 }));
        assert!(r["text"].as_str().unwrap().contains("bits"));
        assert!(!r["rows"].as_array().unwrap().is_empty());
        assert_eq!(rate(&json!({ "value": "" }))["text"], "");
    }
}
