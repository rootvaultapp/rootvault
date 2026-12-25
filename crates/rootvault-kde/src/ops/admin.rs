//! Devices, security settings, alerts, forks, sub-vault links and Travel Mode.

use std::sync::Mutex;

use rootvault_core::Error;
use rootvault_core::crypto::Hash;
use rootvault_core::flows::{self, SecurityAction};
use rootvault_core::tpm::{self, Access};
use rootvault_core::vault::{AlertKind, ForkChoice, Session, Status, UnlockLink};
use rootvault_desktop::{Core, View};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{OpResult, Reply, code_json, n, s, secret, sentence};

fn wrong_master(e: Error) -> String {
    match e {
        Error::WrongPassword => "Wrong master password.".to_string(),
        e => sentence(&e.to_string()),
    }
}

fn hash(a: &Value, key: &str) -> Result<Hash, String> {
    Hash::from_hex(s(a, key)).map_err(|e| e.to_string())
}

// ---- devices (read from the vault copy on the Qt thread)

/// The Devices page: requests, members, the membership history.
pub fn devices(v: &View) -> Value {
    let name_of = |id: &Hash| v.members.iter().find(|m| m.id == *id).map(|m| m.name.clone()).unwrap_or_else(|| format!("device {}", id.short()));
    let requests: Vec<Value> = v
        .requests
        .iter()
        .map(|r| json!({ "id": r.id.to_hex(), "name": r.name, "code": code_json(&r.code), "current": r.current }))
        .collect();
    let members: Vec<Value> = v
        .members
        .iter()
        .map(|m| {
            let paper = v.papers.iter().find(|p| p.device == m.id).map(|p| json!({ "summary": p.info.summary(), "hints": p.hints }));
            json!({ "id": m.id.to_hex(), "name": m.name, "me": m.id == v.device, "added": m.added, "by": name_of(&m.by), "paper": paper })
        })
        .collect();
    let chain: Vec<Value> = v
        .chain
        .iter()
        .rev()
        .map(|(height, hash, meta)| match meta {
            Some(m) => json!({ "title": format!("{} {}", m.member_name(&m.author), m.kind.describe()), "time": m.time, "note": format!("block {height} · {}", hash.short()) }),
            None => json!({ "title": "(a change this device cannot read)", "time": 0, "note": format!("block {height} · {}", hash.short()) }),
        })
        .collect();
    json!({
        "requests": requests,
        "requestsError": v.requests_error,
        "store": flows::display_location(&v.store),
        "members": members,
        "chain": chain,
        "readOnly": v.read_only,
    })
}

pub fn approve_request(c: &mut Core, a: &Value) -> OpResult {
    let (id, pw) = (hash(a, "id")?, secret(a, "password"));
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    s.approve_request(&id, pw.as_bytes()).map_err(wrong_master)?;
    Ok(Reply::data(json!("Device approved.")).view())
}

pub fn reject_request(c: &mut Core, a: &Value) -> OpResult {
    let id = hash(a, "id")?;
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    s.reject_request(&id).map_err(|e| sentence(&e.to_string()))?;
    Ok(Reply::data(Value::Null).view())
}

pub fn revoke(c: &mut Core, a: &Value) -> OpResult {
    let (id, pw) = (hash(a, "id")?, secret(a, "password"));
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    s.revoke(&id, pw.as_bytes()).map_err(wrong_master)?;
    Ok(Reply::data(json!("Device revoked.")).view())
}

/// A request read from a file or the camera, waiting for the master password; and the
/// sign-in file that came out of approving it, waiting to be saved. Both hold what the
/// new device needs to reach the store, so they stay in Rust.
static REQUEST: Mutex<Option<Zeroizing<Vec<u8>>>> = Mutex::new(None);
static SIGNIN: Mutex<Option<Zeroizing<Vec<u8>>>> = Mutex::new(None);

pub fn forget_pending() {
    for m in [&REQUEST, &SIGNIN] {
        if let Ok(mut r) = m.lock() {
            *r = None;
        }
    }
}

/// Keep a request (from the camera) and describe it: `{name, code}`.
pub fn take_request(bytes: Vec<u8>) -> Result<Value, String> {
    let (req, code) = Session::inspect_request_file(&bytes).map_err(|e| sentence(&e.to_string()))?;
    if let Ok(mut r) = REQUEST.lock() {
        *r = Some(Zeroizing::new(bytes));
    }
    Ok(json!({ "name": req.name, "code": code_json(&code) }))
}

/// Read a request file `{path}`: `{name, code}`.
pub fn inspect_request(_c: &mut Core, a: &Value) -> OpResult {
    let path = crate::queries::local_path(s(a, "path"));
    let bytes = std::fs::read(&path).map_err(|e| format!("Cannot read the file: {e}"))?;
    Ok(Reply::data(take_request(bytes)?))
}

fn pending_request() -> Result<Zeroizing<Vec<u8>>, String> {
    REQUEST.lock().ok().and_then(|r| r.clone()).ok_or_else(|| "Open the request again.".to_string())
}

/// Approve the request file read before: the sign-in file waits to be saved; answers
/// the second code the new device shows after opening it.
pub fn approve_request_file(c: &mut Core, a: &Value) -> OpResult {
    let (bytes, pw) = (pending_request()?, secret(a, "password"));
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    let (signin, second) = s.approve_request_file(&bytes, pw.as_bytes()).map_err(wrong_master)?;
    forget_pending();
    if let Ok(mut p) = SIGNIN.lock() {
        *p = Some(Zeroizing::new(signin));
    }
    Ok(Reply::data(json!({ "second": code_json(&second) })).view())
}

/// Write the waiting sign-in file to `{path}`.
pub fn save_signin(_c: &mut Core, a: &Value) -> OpResult {
    let path = crate::queries::local_path(s(a, "path"));
    let signin = SIGNIN.lock().ok().and_then(|p| p.clone()).ok_or("The sign-in file is gone; revoke the device and start again.")?;
    std::fs::write(&path, &*signin).map_err(|e| format!("Cannot write the file: {e}"))?;
    if let Ok(mut p) = SIGNIN.lock() {
        *p = None;
    }
    Ok(Reply::data(Value::Null))
}

/// Approve the request scanned before: the answer as QR frames for the new device.
pub fn approve_request_qr(c: &mut Core, a: &Value) -> OpResult {
    let (bytes, pw) = (pending_request()?, secret(a, "password"));
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    let answer = Zeroizing::new(s.approve_request_qr(&bytes, pw.as_bytes()).map_err(wrong_master)?);
    forget_pending();
    let frames = rootvault_core::pairing::qr_frames(&answer);
    Ok(Reply::data(json!({ "frames": crate::qr::modules_json(&frames) })).view())
}

// ---- security

fn action(name: &str) -> Result<SecurityAction, String> {
    Ok(match name {
        "tpmOn" => SecurityAction::SetTpm(true),
        "tpmOff" => SecurityAction::SetTpm(false),
        "newUnlock" => SecurityAction::NewUnlock,
        "linkMaster" => SecurityAction::LinkMaster,
        "changeMaster" => SecurityAction::ChangeMaster,
        _ => return Err(format!("unknown security action “{name}”")),
    })
}

/// What the Security page shows.
pub fn security_info(c: &mut Core) -> OpResult {
    let s = c.session.as_ref().ok_or("No vault is open.")?;
    let v = c.view().ok_or("No vault is open.")?;
    let linked_here = matches!(&v.unlock_link, Some(UnlockLink::Vault { local_id, .. }) if *local_id == v.local_id);
    let how = match &v.unlock_link {
        Some(UnlockLink::Vault { .. }) if linked_here => "The master password of this vault",
        Some(UnlockLink::Vault { .. }) => "The master password of another vault on this device",
        Some(UnlockLink::Pending) => "Will be the master password of the next vault you create or join",
        Some(UnlockLink::Separate) => "A separate passphrase",
        None => "Unknown",
    };
    let access = if c.use_tpm { tpm::probe() } else { Access::Absent };
    let tpm = match &access {
        _ if v.tpm_bound => json!({ "state": "bound" }),
        Access::Ready => json!({ "state": "ready" }),
        Access::NoPermission { group, listed: true, .. } => json!({ "state": "relogin", "group": group }),
        Access::NoPermission { .. } => json!({ "state": "noPermission", "cmd": access.group_command() }),
        Access::NotBuilt => json!({ "state": "notBuilt" }),
        Access::Absent => json!({ "state": "absent" }),
        Access::Error(e) => json!({ "state": "error", "error": e }),
    };
    let (label, _) = super::launcher::unlock_label(c);
    let _ = s;
    Ok(Reply::data(json!({
        "how": how,
        "linkedHere": linked_here,
        "separate": matches!(v.unlock_link, Some(UnlockLink::Separate)),
        "outdated": v.unlock_outdated,
        "readOnly": v.read_only,
        "tpm": tpm,
        "alerts": v.alerts.len(),
        "unlockLabel": label,
        "name": v.name,
        "checklist": rootvault_core::travel::CHECKLIST,
    })))
}

/// Check the current secret before asking for a new one: `{action, current}`.
pub fn security_check(c: &mut Core, a: &Value) -> OpResult {
    let (act, current) = (action(s(a, "action"))?, secret(a, "current"));
    let (Some(app), Some(s)) = (c.app.as_ref(), c.session.as_ref()) else { return Err("Rootvault is locked.".into()) };
    flows::check_current(app, s, act, current.as_bytes()).map_err(|e| sentence(&e.to_string()))?;
    Ok(Reply::data(Value::Null))
}

/// `{action, current, new, repeat}` → the message for the user.
pub fn security_apply(c: &mut Core, a: &Value) -> OpResult {
    let act = action(s(a, "action"))?;
    let (current, new, repeat) = (secret(a, "current"), secret(a, "new"), secret(a, "repeat"));
    let (Some(app), Some(s)) = (c.app.as_mut(), c.session.as_mut()) else { return Err("Rootvault is locked.".into()) };
    let msg = flows::security(app, s, act, current.as_bytes(), new.as_bytes(), repeat.as_bytes()).map_err(|e| sentence(&e.to_string()))?;
    let linked_here = matches!(app.unlock_link(), Ok(UnlockLink::Vault { ref local_id, .. }) if local_id == s.local_id());
    // Keep the unlock secret the worker remembers in step with the keystore.
    match act {
        SecurityAction::NewUnlock => c.unlock = Some(new),
        SecurityAction::LinkMaster => c.unlock = Some(current),
        SecurityAction::ChangeMaster if linked_here => c.unlock = Some(new),
        _ => {}
    }
    Ok(Reply::data(json!(msg)).view())
}

// ---- alerts and forks

pub fn alerts(v: &View) -> Value {
    Value::Array(
        v.alerts
            .iter()
            .map(|a| {
                let title = match a.kind {
                    AlertKind::Rollback => "Data disappeared from the vault folder",
                    AlertKind::Fork => "The membership history forked",
                    AlertKind::Tamper => "A file failed verification",
                    AlertKind::Revoked => "This device was removed",
                };
                json!({ "id": a.id, "title": title, "message": a.message, "time": a.time, "fork": a.kind == AlertKind::Fork, "rollback": a.kind == AlertKind::Rollback })
            })
            .collect(),
    )
}

pub fn dismiss_alert(c: &mut Core, a: &Value) -> OpResult {
    let id = n(a, "id") as u64;
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    s.dismiss_alert(id).map_err(|e| sentence(&e.to_string()))?;
    Ok(Reply::data(Value::Null).view())
}

/// The competing branches of a fork, or null when there is none.
pub fn fork_branches(c: &mut Core) -> OpResult {
    let s = c.session.as_ref().ok_or("No vault is open.")?;
    let r = s.fork_branches().map_err(|e| format!("Cannot read the fork: {e}"))?;
    Ok(Reply::data(match r {
        None => Value::Null,
        Some((height, branches)) => json!({
            "height": height,
            "branches": branches.iter().map(|b| json!({ "author": b.author, "time": b.time, "members": b.members, "blocks": b.blocks, "member": b.member })).collect::<Vec<_>>(),
        }),
    }))
}

/// `{choice: "keep" | "merge" | "compromised", index, password, new, repeat}`.
pub fn resolve_fork(c: &mut Core, a: &Value) -> OpResult {
    let choice = match s(a, "choice") {
        "merge" => ForkChoice::Merge,
        "compromised" => ForkChoice::Compromised,
        _ => ForkChoice::Keep(n(a, "index").max(0) as usize),
    };
    let (pw, new, repeat) = (secret(a, "password"), secret(a, "new"), secret(a, "repeat"));
    let new = if choice == ForkChoice::Compromised {
        if new.is_empty() {
            return Err("Enter a new master password.".into());
        }
        if new != repeat {
            return Err("The two new entries differ.".into());
        }
        Some(new)
    } else {
        None
    };
    let (Some(app), Some(s)) = (c.app.as_mut(), c.session.as_mut()) else { return Err("Rootvault is locked.".into()) };
    s.resolve_fork(choice, pw.as_bytes(), new.as_ref().map(|n| n.as_bytes())).map_err(wrong_master)?;
    if let Some(n) = new
        && app.master_password_changed(s, n.as_bytes()).unwrap_or(false)
    {
        c.unlock = Some(n);
    }
    Ok(Reply::data(json!("Fork resolved.")).view())
}

// ---- sub-vault links and Travel Mode

pub fn links(v: &View) -> Value {
    let Some(st) = v.state.as_ref() else { return Value::Null };
    let held: Vec<&str> = v.vaults.iter().filter(|x| x.status == Status::Active).map(|x| x.vault.as_str()).collect();
    let live = st.live_links();
    let linked: Vec<&str> = live.iter().map(|(_, l)| l.vault.as_str()).collect();
    let links: Vec<Value> = live.iter().map(|(id, l)| json!({ "id": id, "name": l.name, "store": l.store, "here": held.contains(&l.vault.as_str()) })).collect();
    let others: Vec<Value> = v
        .vaults
        .iter()
        .filter(|x| x.status == Status::Active && x.local_id != v.local_id && !linked.contains(&x.vault.as_str()))
        .map(|x| json!({ "localId": x.local_id, "name": x.name }))
        .collect();
    json!({ "name": v.name, "device": v.device_name, "links": links, "others": others, "readOnly": v.read_only })
}

/// Link another vault of this device: `{localId, password}` (its master password).
pub fn create_link(c: &mut Core, a: &Value) -> OpResult {
    let (local_id, pw) = (s(a, "localId"), secret(a, "password"));
    let (Some(app), Some(s)) = (c.app.as_ref(), c.session.as_mut()) else { return Err("Rootvault is locked.".into()) };
    let mut sub = app.open_vault(local_id).map_err(|e| sentence(&e.to_string()))?;
    let _ = sub.sync();
    s.create_link(&mut sub, pw.as_bytes(), "Linked access").map_err(wrong_master)?;
    Ok(Reply::data(json!(format!("Linked “{}”.", sub.name()))).view())
}

/// Add this device to a linked sub-vault: `{id, device}`.
pub fn open_link(c: &mut Core, a: &Value) -> OpResult {
    let (Some(app), Some(s)) = (c.app.as_mut(), c.session.as_ref()) else { return Err("Rootvault is locked.".into()) };
    let sub = app.open_link(s, super::s(a, "id"), super::s(a, "device")).map_err(|e| sentence(&e.to_string()))?;
    Ok(Reply::data(json!(format!("This device is now a member of “{}”; open it with Switch vault.", sub.name()))).view())
}

pub fn remove_link(c: &mut Core, a: &Value) -> OpResult {
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    s.remove_link(super::s(a, "id")).map_err(|e| sentence(&e.to_string()))?;
    Ok(Reply::data(json!("Link removed.")).view())
}

/// Take the open vault off this device: `{password, new, repeat}`.
pub fn travel(c: &mut Core, a: &Value) -> OpResult {
    let (master, new, repeat) = (secret(a, "password"), secret(a, "new"), secret(a, "repeat"));
    if new.is_empty() {
        return Err("Choose a new unlock secret.".into());
    }
    if new != repeat {
        return Err("The new unlock secrets differ.".into());
    }
    let local_id = c.session.as_ref().ok_or("No vault is open.")?.local_id().to_string();
    let app = c.app.as_mut().ok_or("Rootvault is locked.")?;
    app.enter_travel(&local_id, master.as_bytes(), new.as_bytes()).map_err(wrong_master)?;
    c.session = None;
    c.unlock = Some(new);
    Ok(Reply::data(json!("Travel Mode: the vault is off this device, and the unlock secret has changed.")).view())
}
