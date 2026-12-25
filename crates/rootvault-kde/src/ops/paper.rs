//! Paper backups (design.md §16): making one, and getting into a vault with one.

use std::sync::Mutex;

use rootvault_core::flows::{self, PaperStep};
use rootvault_core::paper::{KeyPlace, PageSize, PaperBackup, PaperInput, PaperOptions, Split, StoreNote};
use rootvault_core::Error;
use rootvault_desktop::Core;
use rootvault_desktop::backend::plain;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{OpResult, Reply, b, n, s, secret, sentence};
use crate::queries::local_path;

/// The backup on screen. It holds the sheet and its key, so it stays in Rust until the
/// user is done, or Rootvault locks.
struct Making {
    backup: PaperBackup,
    size: PageSize,
    /// To take the backup out of the vault again when the user gives up.
    master: Zeroizing<String>,
    /// The user typed the key back from the paper.
    checked: bool,
}

static MAKING: Mutex<Option<Making>> = Mutex::new(None);
/// The key of a backup that was not finished when Rootvault locked ([`PaperBackup::reminder`]).
static REMINDER: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);
/// The code the camera read, waiting to be used.
static SCANNED: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

pub fn forget_pending() {
    if let Ok(mut m) = MAKING.lock() {
        *m = None;
    }
    if let Ok(mut m) = SCANNED.lock() {
        *m = None;
    }
}

/// Rootvault locks: keep only the key of an unfinished backup, to show it once more.
pub fn locked() {
    let unfinished = MAKING.lock().ok().and_then(|m| m.as_ref().filter(|m| !m.checked).and_then(|m| m.backup.reminder()));
    if let (Some(text), Ok(mut r)) = (unfinished, REMINDER.lock()) {
        *r = Some(text);
    }
    forget_pending();
}

/// What to tell the user about an unfinished backup, or ""; `{done: true}` forgets it (a query).
pub fn reminder(a: &Value) -> Value {
    let Ok(mut r) = REMINDER.lock() else { return json!("") };
    if b(a, "done") {
        *r = None;
    }
    json!(r.as_ref().map(|t| t.as_str()).unwrap_or_default())
}

fn making<R>(f: impl FnOnce(&Making) -> Result<R, String>) -> Result<R, String> {
    let m = MAKING.lock().map_err(|e| e.to_string())?;
    f(m.as_ref().ok_or("The paper backup is gone. Revoke it under Devices and make a new one.")?)
}

fn says(e: Error) -> String {
    sentence(&plain(e))
}

/// `{name, key: 0 on the sheet | 1 own page | 2 none, protect, split, need, of}`.
fn options(a: &Value) -> PaperOptions {
    let count = |k| u8::try_from(n(a, k)).unwrap_or(0);
    PaperOptions {
        name: s(a, "name").trim().to_string(),
        key: match n(a, "key") {
            0 => KeyPlace::Sheet,
            1 => KeyPlace::Separate,
            _ => KeyPlace::None,
        },
        protect: b(a, "protect"),
        split: b(a, "split").then(|| Split { need: count("need"), of: count("of") }),
    }
}

/// What the form starts with: `{name, note, letter}`.
pub fn defaults(c: &mut Core) -> OpResult {
    let s = c.session.as_ref().ok_or("No vault is open.")?;
    let note = StoreNote::of(&s.store_spec()).warning().unwrap_or_default();
    Ok(Reply::data(json!({ "name": s.next_paper_name(), "note": note, "letter": PageSize::from_env() == PageSize::Letter })))
}

/// What someone who finds the sheet can do with it (a query).
pub fn risk(a: &Value) -> Value {
    let o = options(a);
    match o.check() {
        Ok(()) => json!({ "ok": true, "text": o.risk() }),
        Err(e) => json!({ "ok": false, "text": says(e) }),
    }
}

/// Make the backup: `options` plus `{letter, password}` → `{key, pages, steps}`.
pub fn create(c: &mut Core, a: &Value) -> OpResult {
    let master = secret(a, "password");
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    let backup = s.create_paper(&options(a), master.as_bytes()).map_err(|e| match e {
        Error::WrongPassword => "Wrong master password.".to_string(),
        e => says(e),
    })?;
    let data = json!({ "key": backup.key().unwrap_or_default(), "pages": backup.pages(), "steps": backup.next_steps(), "file": backup.file_name() });
    let size = if b(a, "letter") { PageSize::Letter } else { PageSize::A4 };
    *MAKING.lock().map_err(|e| e.to_string())? = Some(Making { backup, size, master, checked: false });
    Ok(Reply::data(data).view())
}

/// The PDF for the print dialog.
pub fn pdf() -> Result<(Vec<u8>, PageSize), String> {
    making(|m| Ok((m.backup.pdf(m.size).map_err(says)?, m.size)))
}

/// Write the PDF to `{path}`.
pub fn save(a: &Value) -> OpResult {
    let (pdf, _) = pdf()?;
    rootvault_desktop::save_private(&local_path(s(a, "path")), &pdf).map_err(|e| format!("Cannot write the file: {e}"))?;
    Ok(Reply::data(Value::Null))
}

/// Whether `{key}` is the key of the backup on screen (a query).
pub fn check_key(a: &Value) -> Value {
    match making(|m| m.backup.check_key(s(a, "key")).map_err(says)) {
        Ok(()) => {
            if let Ok(mut m) = MAKING.lock() {
                m.iter_mut().for_each(|m| m.checked = true);
            }
            json!({ "ok": true, "text": "Correct." })
        }
        Err(e) => json!({ "ok": false, "text": e }),
    }
}

/// Take the backup on screen out of the vault again.
pub fn discard(c: &mut Core) -> OpResult {
    let (id, master) = making(|m| Ok((m.backup.device, m.master.clone())))?;
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    s.revoke(&id, master.as_bytes()).map_err(says)?;
    forget_pending();
    Ok(Reply::data(Value::Null).view())
}

/// The user is done with the backup on screen.
pub fn done() -> OpResult {
    forget_pending();
    Ok(Reply::data(Value::Null))
}

// ---- restoring

/// Keep the code the camera read for [`restore`].
pub fn keep_scan(text: String) {
    if let Ok(mut m) = SCANNED.lock() {
        *m = Some(Zeroizing::new(text));
    }
}

/// How far the typed code `{text}` is (a query): `{complete, ok, text}`.
pub fn typing(a: &Value) -> Value {
    match PaperInput::check_typing(s(a, "text")) {
        Ok((complete, help)) => json!({ "complete": complete, "ok": true, "text": help }),
        Err(e) => json!({ "complete": false, "ok": false, "text": says(e) }),
    }
}

/// One step on the way into the vault; answers what to show next. `{step}` is "start",
/// "scanned", "files" `{paths}`, "typed" `{text}`, "unlock" `{key, password}` or "reach"
/// `{store, user, secret}`.
pub fn restore(c: &mut Core, a: &Value) -> OpResult {
    let next = match s(a, "step") {
        "start" => {
            c.paper = Default::default();
            c.paper_step(|p, app| p.next(app))
        }
        "scanned" => {
            let text = SCANNED.lock().map_err(|e| e.to_string())?.take().ok_or("Scan the sheet again.")?;
            c.paper_step(|p, app| p.input.add_scan(&text).and_then(|()| p.next(app)))
        }
        "files" => {
            let paths: Vec<_> = a["paths"].as_array().into_iter().flatten().filter_map(Value::as_str).map(local_path).collect();
            c.paper_step(|p, app| paths.iter().try_for_each(|f| p.input.add_file(f)).and_then(|()| p.next(app)))
        }
        "typed" => c.paper_step(|p, app| p.input.add(s(a, "text")).and_then(|()| p.next(app))),
        "unlock" => {
            let (key, password) = (secret(a, "key"), secret(a, "password"));
            c.paper_step(|p, app| p.unlock(app, &key, password.as_bytes()))
        }
        "reach" => {
            let pass = secret(a, "secret");
            c.paper_step(|p, app| p.reach(app, &flows::store_from_form(s(a, "store"), s(a, "user"), &pass)?))
        }
        step => Err(format!("unknown step “{step}”")),
    };
    Ok(Reply::data(match next.map_err(|e| sentence(&e))? {
        PaperStep::Sheets { status } => json!({ "kind": "sheets", "status": status }),
        PaperStep::Unlock { key, password } => json!({ "kind": "unlock", "key": key, "password": password }),
        PaperStep::Store { hint, error } => json!({ "kind": "store", "hint": hint, "error": error.map(|e| sentence(&e)).unwrap_or_default() }),
        PaperStep::Found { name, items, last_change, problem } => {
            json!({ "kind": "found", "name": name, "items": items, "lastChange": last_change, "problem": problem.unwrap_or_default() })
        }
    }))
}

/// The last step: `{device, password}` adds this device, `{copy: true, device, password,
/// name, store, user, secret}` copies the entries into a new vault.
pub fn finish(c: &mut Core, a: &Value) -> OpResult {
    let (device, password) = (s(a, "device").trim().to_string(), secret(a, "password"));
    let msg = if b(a, "copy") {
        let pass = secret(a, "secret");
        c.paper_finish(|p, app, unlock| {
            let store = flows::store_from_form(s(a, "store"), s(a, "user"), &pass)?;
            p.copy(app, &store, s(a, "name").trim(), &device, password.as_bytes(), unlock)
        })
    } else {
        c.paper_finish(|p, app, unlock| p.join(app, &device, password.as_bytes(), unlock))
    }
    .map_err(|e| sentence(&e))?;
    let notice = msg.split_once(". ").map(|(title, text)| json!({ "title": title, "text": text }));
    Ok(Reply::data(json!({ "kind": "vault", "msg": if notice.is_none() { msg.as_str() } else { "" }, "notice": notice })).view())
}
