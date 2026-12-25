//! Operations on the open vault: item edits and sync.

use rootvault_core::flows::{DraftValue, ItemDraft};
use rootvault_core::hlc::Clock;
use rootvault_core::model::VaultState;
use rootvault_desktop::Core;
use serde_json::{Value, json};

use super::{OpResult, Reply, b, s};

/// Run an edit of the open vault; the answer carries the new view.
pub fn edit<R: serde::Serialize>(c: &mut Core, f: impl FnOnce(&mut VaultState, &mut Clock) -> rootvault_core::Result<R>) -> OpResult {
    let s = c.session.as_mut().ok_or("no vault is open")?;
    let r = s.edit(f).map_err(|e| e.to_string())?;
    Ok(Reply::data(serde_json::to_value(r).unwrap_or(Value::Null)).view())
}

/// Run a job on the open session (not an item edit); the answer carries the new view.
pub fn session<R: serde::Serialize>(c: &mut Core, f: impl FnOnce(&mut rootvault_core::Session) -> rootvault_core::Result<R>) -> OpResult {
    let s = c.session.as_mut().ok_or("no vault is open")?;
    let r = f(s).map_err(|e| e.to_string())?;
    Ok(Reply::data(serde_json::to_value(r).unwrap_or(Value::Null)).view())
}

pub fn archive(c: &mut Core, a: &Value) -> OpResult {
    let (id, archived) = (s(a, "id").to_string(), b(a, "archived"));
    edit(c, move |st, clk| st.set_archived(clk, &id, archived))
}

/// Where a login is offered for autofill: `{id, choice (RuleChoice index), pattern}`.
pub fn set_rule(c: &mut Core, a: &Value) -> OpResult {
    let (id, pattern) = (s(a, "id").to_string(), s(a, "pattern").to_string());
    let choice = rootvault_core::autofill::RuleChoice::from_index(super::n(a, "choice").max(0) as usize);
    edit(c, move |st, clk| st.set_rule_choice(clk, &id, choice, &pattern))
}

pub fn trash(c: &mut Core, a: &Value) -> OpResult {
    let id = s(a, "id").to_string();
    edit(c, move |st, clk| st.delete_item(clk, &id))?;
    Ok(Reply::data(json!(format!(
        "Moved to the trash. Restore it from the trash (filter Trash) within {} days.",
        rootvault_core::gc::TRASH_DAYS
    )))
    .view())
}

pub fn restore(c: &mut Core, a: &Value) -> OpResult {
    let id = s(a, "id").to_string();
    edit(c, move |st, clk| st.restore_item(clk, &id))
}

/// Make an earlier version current again: `{id, key ("" = the title), version}`.
pub fn put_back(c: &mut Core, a: &Value) -> OpResult {
    let (id, key) = (s(a, "id").to_string(), s(a, "key").to_string());
    let version = rootvault_core::hlc::Hlc::parse(s(a, "version")).map_err(|e| e.to_string())?;
    edit(c, move |st, clk| st.put_back(clk, &id, (!key.is_empty()).then_some(key.as_str()), version))
}

pub fn ack_conflict(c: &mut Core, a: &Value) -> OpResult {
    let id = s(a, "id").to_string();
    edit(c, move |st, _| st.ack_conflict(&id))
}

pub struct SyncOutcome {
    pub messages: Vec<String>,
    pub alerts: Vec<String>,
    pub error: Option<String>,
}

pub fn sync(c: &mut Core) -> SyncOutcome {
    let mut out = SyncOutcome { messages: vec![], alerts: vec![], error: None };
    let Some(s) = c.session.as_mut() else { return out };
    match s.sync() {
        Ok(r) => {
            if let Ok(n) = s.take_notices() {
                out.messages.extend(n.into_iter().map(|n| n.message));
            }
            if r.uploaded_local {
                out.messages.push("Uploaded the pending local changes.".into());
            }
            out.alerts.extend(r.new_alerts.iter().map(|a| a.message.clone()));
        }
        Err(e @ rootvault_core::Error::Auth(_)) => out.error = Some(format!("{e}. Log in again under Vault store in the menu.")),
        Err(e) => out.error = Some(format!("Sync failed: {e} (showing the copy on this device)")),
    }
    out
}

fn pairs(a: &Value, k: &str) -> Vec<(String, String)> {
    a.get(k)
        .and_then(Value::as_array)
        .map(|v| v.iter().filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), p.get(1)?.as_str()?.to_string()))).collect())
        .unwrap_or_default()
}

fn draft(a: &Value) -> ItemDraft {
    let strs = |k: &str| -> Vec<String> { a.get(k).and_then(Value::as_array).map(|v| v.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default() };
    let values = a
        .get("values")
        .and_then(Value::as_array)
        .map(|v| {
            v.iter()
                .map(|x| DraftValue {
                    name: s(x, "name").to_string(),
                    value: super::secret(x, "value"),
                    kind: crate::editor::kind_from(s(x, "kind")),
                    url: b(x, "url"),
                })
                .collect()
        })
        .unwrap_or_default();
    let item = s(a, "item");
    ItemDraft {
        item: (!item.is_empty()).then(|| item.to_string()),
        template: s(a, "template").to_string(),
        title: s(a, "title").to_string(),
        values,
        removed: strs("removed"),
        tags: strs("tags"),
        new_tags: pairs(a, "newTags"),
    }
}

/// Whether the item form leaves an SSH key and its passphrase not fitting together:
/// `{title, message}` to ask before saving, or null. Takes the form of [`save_draft`].
pub fn key_warning(c: &mut Core, a: &Value) -> OpResult {
    let state = c.session.as_ref().and_then(|s| s.state()).ok_or("no vault is open")?;
    let problem = draft(a).changed_ssh_secrets(state).and_then(|k| k.problem());
    Ok(Reply::data(problem.map_or(Value::Null, |p| json!({ "title": p.title(), "message": p.message() }))))
}

/// Save the item form: `{item, template, title, values: [{name, value, kind, url}],
/// removed: [], tags: [], newTags: [[name, color]], initialTitle, initialTags: [[name, id]]}`.
/// Answers the item id.
pub fn save_draft(c: &mut Core, a: &Value) -> OpResult {
    let draft = draft(a);
    let initial_title = s(a, "initialTitle").to_string();
    let initial_tags = pairs(a, "initialTags");
    edit(c, move |st, clk| st.save_draft_changes(clk, &draft, &initial_title, &initial_tags, &[]))
}

pub fn update_tag(c: &mut Core, a: &Value) -> OpResult {
    let (old, name, color) = (s(a, "old").to_string(), s(a, "name").to_string(), s(a, "color").to_string());
    edit(c, move |st, clk| st.update_tag(clk, &old, (!name.is_empty()).then_some(name.as_str()), (!color.is_empty()).then_some(color.as_str())))
}

/// Note a generated value in the generator history.
pub fn record_generated(c: &mut Core, a: &Value) -> OpResult {
    let (kind, value) = (s(a, "kind").to_string(), super::secret(a, "value"));
    session(c, move |s| s.record_generated(&kind, &value))
}

/// `{name, spec: GenSpec}`.
pub fn save_preset(c: &mut Core, a: &Value) -> OpResult {
    let name = s(a, "name").to_string();
    let spec: rootvault_core::generator::GenSpec = serde_json::from_value(a.get("spec").cloned().unwrap_or(Value::Null)).map_err(|e| format!("bad preset: {e}"))?;
    edit(c, move |st, clk| st.save_preset(clk, &name, spec))
}

pub fn remove_preset(c: &mut Core, a: &Value) -> OpResult {
    let name = s(a, "name").to_string();
    edit(c, move |st, clk| st.remove_preset(clk, &name))
}

/// `{name}`; an empty name means no default.
pub fn set_default_preset(c: &mut Core, a: &Value) -> OpResult {
    let name = s(a, "name").to_string();
    edit(c, move |st, clk| st.set_default_preset(clk, (!name.is_empty()).then_some(name.as_str())))
}

/// The user's addresses for the email generator: `{emails: [], catchAll}`.
pub fn set_prefs(c: &mut Core, a: &Value) -> OpResult {
    let prefs = rootvault_core::model::Prefs {
        catch_all: s(a, "catchAll").trim().trim_start_matches('@').to_string(),
        emails: a
            .get("emails")
            .and_then(Value::as_array)
            .map(|v| v.iter().filter_map(Value::as_str).map(|e| e.trim().to_string()).filter(|e| !e.is_empty()).collect())
            .unwrap_or_default(),
    };
    edit(c, move |st, clk| st.set_prefs(clk, prefs))
}

/// `{name, color}`: a palette name or `#rrggbb`.
pub fn add_tag(c: &mut Core, a: &Value) -> OpResult {
    let (name, color) = (s(a, "name").trim().to_string(), s(a, "color").to_string());
    if !rootvault_core::model::is_valid_color(&color) {
        return Err("Enter the color as #rrggbb, for example #3daee9.".into());
    }
    edit(c, move |st, clk| st.add_tag(clk, &name, &color))
}

pub fn remove_tag(c: &mut Core, a: &Value) -> OpResult {
    let name = s(a, "name").to_string();
    edit(c, move |st, clk| st.remove_tag(clk, &name))
}

/// Create or change an item type: `{id?, name, fields: [{key?, label, kind}],
/// checkPasswords?}` (default true).
pub fn save_type(c: &mut Core, a: &Value) -> OpResult {
    let name = s(a, "name").trim().to_string();
    let fields: Vec<(Option<String>, String, rootvault_core::model::FieldKind)> = a
        .get("fields")
        .and_then(Value::as_array)
        .map(|v| {
            v.iter()
                .map(|f| {
                    let key = s(f, "key");
                    ((!key.is_empty()).then(|| key.to_string()), s(f, "label").trim().to_string(), crate::editor::kind_from(s(f, "kind")).unwrap_or(rootvault_core::model::FieldKind::Text))
                })
                .filter(|(_, label, _)| !label.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if name.is_empty() {
        return Err("Enter a name for the item type.".into());
    }
    if fields.is_empty() {
        return Err("Add at least one field.".into());
    }
    let id = s(a, "id").to_string();
    let check = a.get("checkPasswords").and_then(Value::as_bool).unwrap_or(true);
    edit(c, move |st, clk| {
        let id = if id.is_empty() { st.add_template(clk, &name, &fields)? } else { st.update_template(clk, &id, &name, &fields).map(|_| id)? };
        st.set_type_check(clk, &id, check)?;
        Ok(id)
    })
}

pub fn remove_type(c: &mut Core, a: &Value) -> OpResult {
    let id = s(a, "id").to_string();
    edit(c, move |st, clk| st.remove_template(clk, &id))
}

/// Import a shared item-type file `{path}`; answers the summary.
pub fn import_types(c: &mut Core, a: &Value) -> OpResult {
    let path = crate::queries::local_path(s(a, "path"));
    let bytes = std::fs::read(&path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    let shared = rootvault_core::templates::parse_shared(&bytes).map_err(|e| super::sentence(&e.to_string()))?;
    let r = edit(c, move |st, clk| st.import_types(clk, &shared).map(|r| r.summary()))?;
    Ok(r)
}

/// The online breach check (Have I Been Pwned, k-anonymity); remembered for Watchtower.
pub fn breach_check(c: &mut Core) -> OpResult {
    let s = c.session.as_ref().ok_or("No vault is open.")?;
    let st = s.state().ok_or("No vault is open.")?;
    let found = rootvault_core::audit::breaches(st, &mut |url| rootvault_core::audit::fetch_range(url)).map_err(|e| e.to_string())?;
    let n = found.len();
    if let Ok(mut b) = crate::queries::BREACHED.lock() {
        *b = Some((s.local_id().to_string(), found));
    }
    Ok(Reply::data(json!(if n == 0 { "No password was found in known breaches.".to_string() } else { format!("{n} password(s) found in known breaches.") })).view())
}

/// Move the vault to another store, or log in to the same one again:
/// `{place, user, secret}`.
pub fn relocate(c: &mut Core, a: &Value) -> OpResult {
    use rootvault_core::flows;
    use rootvault_core::store::StoreSpec;
    let place = s(a, "place").trim().to_string();
    let secret = super::secret(a, "secret");
    let s_ = c.session.as_mut().ok_or("No vault is open.")?;
    let current = s_.store_path().to_string();
    if StoreSpec::parse(&place, None).is_ok_and(|p| p.locator == current) && secret.is_empty() {
        return Ok(Reply::data(json!("")));
    }
    let spec = flows::store_from_form(&place, s(a, "user").trim(), &secret).map_err(|e| super::sentence(&e.to_string()))?;
    let same = spec.locator == current;
    let loc = spec.locator.clone();
    let r = s_.relocate(&spec).map_err(|e| super::sentence(&e.to_string()))?;
    Ok(Reply::data(json!(if same {
        "Login updated.".to_string()
    } else if r.old_reachable {
        format!("Moved to {loc} ({} files copied). Move the other devices too.", r.copied)
    } else {
        format!("Now using {loc}. The old store was not reachable, so this device's copy was written.")
    }))
    .view())
}
