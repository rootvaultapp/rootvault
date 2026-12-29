//! Before a vault is open: setup, unlock, the vault picker and adding a vault (the same
//! steps as the GNOME app's launcher).

use std::cell::RefCell;

use rootvault_core::flows::{self, AddVault, Added, FoundStore, UnlockChoice};
use rootvault_core::keystore::FileKeystore;
use rootvault_core::store::StoreSpec;
use rootvault_core::tpm::{self, Access};
use rootvault_core::vault::{Status, TpmOffer, VaultSummary};
use rootvault_core::{App, Error, Session};
use rootvault_desktop::Core;
use serde_json::{Value, json};

use super::{OpResult, Reply, b, code_json, n, s, secret, sentence};

/// Action numbers of the add form, in the order the form lists them.
const CREATE: i64 = 0;
const JOIN_STORE: i64 = 1;
const JOIN_FILE: i64 = 2;
/// Get into a vault with a printed sheet (`super::paper`).
const PAPER: i64 = 3;
/// Reconnect a vault that was taken off this device for Travel Mode.
const RETURN: i64 = 4;

thread_local! {
    /// The other copy of a held vault the add form found, until the user chose which copy
    /// to use (only ever touched on the worker thread).
    static PENDING_COPY: RefCell<Option<(VaultSummary, StoreSpec)>> = const { RefCell::new(None) };
}

pub fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "This device".into())
}

/// The group command for a desktop session: `pkexec` asks for the password in a dialog,
/// where `sudo` would need a terminal.
fn gui_command(cmd: &[String]) -> Option<Vec<String>> {
    let pkexec = ["/usr/bin/pkexec", "/bin/pkexec"].into_iter().find(|p| std::path::Path::new(p).exists())?;
    match cmd.split_first() {
        Some((first, rest)) if first == "sudo" => Some(std::iter::once(pkexec.to_string()).chain(rest.iter().cloned()).collect()),
        _ => None,
    }
}

pub fn unlock_label(c: &Core) -> (&'static str, bool) {
    let master = c.home.settings().map(|s| s.unlock_is_master).unwrap_or(false);
    let bound = FileKeystore::open(&c.home.keystore_path()).map(|k| k.is_tpm_bound()).unwrap_or(false);
    let label = match (master, bound) {
        (true, _) => "Master password",
        (false, true) => "TPM PIN",
        (false, false) => "Unlock secret",
    };
    (label, bound)
}

/// A one-time offer to let this user use the TPM (group membership), as JSON for a
/// question in QML; `null` when there is nothing to ask.
fn group_offer(c: &Core, cmd: Vec<String>) -> Value {
    match gui_command(&cmd) {
        Some(gui) => {
            let offer = TpmOffer::JoinGroup(gui.clone());
            json!({
                "kind": "group",
                "title": "Use the TPM?",
                "text": format!(
                    "{}\n\n{}\n\nAfterwards, log out and back in; Rootvault then offers to bind the keystore to the TPM.",
                    offer.explanation().replace('\n', " "),
                    offer.question()
                ),
                "action": "Run",
                "cmd": gui,
            })
        }
        // No polkit: record the answer, the message names the command for a terminal.
        None => match c.home.answer_group_offer(&cmd, false) {
            Ok(msg) => json!({ "kind": "message", "title": "TPM", "text": format!("{}\n\n{msg}", TpmOffer::JoinGroup(Vec::new()).explanation()) }),
            Err(_) => Value::Null,
        },
    }
}

fn tpm_offer_json(c: &Core, offer: TpmOffer) -> Value {
    match offer {
        TpmOffer::JoinGroup(cmd) => group_offer(c, cmd),
        TpmOffer::Bind => json!({
            "kind": "bind",
            "title": "Bind to the TPM?",
            "text": format!("{}\n\n{}", offer.explanation().replace('\n', " "), offer.question()),
            "action": "Bind",
        }),
    }
}

/// What the first screen needs: unlock or setup, and for setup what the TPM allows.
pub fn start(c: &mut Core) -> OpResult {
    let set_up = c.home.is_set_up();
    let (label, bound) = unlock_label(c);
    let mut data = json!({
        "setUp": set_up,
        "unlockLabel": label,
        "tpmBound": bound,
        "hostname": hostname(),
        "tpmReady": false,
        "intro": "",
        "offer": Value::Null,
    });
    if !set_up {
        let access = if c.use_tpm { tpm::probe() } else { Access::Absent };
        data["tpmReady"] = json!(access == Access::Ready);
        data["intro"] = json!(match &access {
            Access::Ready => "This device has a TPM. Bound to it, the keystore file is useless on another machine and wrong guesses are throttled.".to_string(),
            Access::NoPermission { group, listed: true, .. } => format!("This device has a TPM. You are in the group “{group}”; log out and back in to use it."),
            Access::NoPermission { .. } => "This device has a TPM, but this user may not use it yet.".to_string(),
            Access::NotBuilt => "This device has a TPM, but this build has no TPM support.".to_string(),
            _ => "No TPM found: the keystore is protected by Argon2id over the unlock secret.".to_string(),
        });
        // The TPM exists but this user may not use it: offer the group command once.
        if c.use_tpm
            && let Ok(Some(TpmOffer::JoinGroup(cmd))) = c.home.tpm_offer(None)
        {
            data["offer"] = group_offer(c, cmd);
        }
    }
    Ok(Reply::data(data))
}

pub fn group_offer_answer(c: &mut Core, a: &Value) -> OpResult {
    let cmd: Vec<String> = a.get("cmd").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    let msg = c.home.answer_group_offer(&cmd, b(a, "yes")).map_err(|e| e.to_string())?;
    Ok(Reply::data(json!(msg)))
}

pub fn unlock(c: &mut Core, a: &Value) -> OpResult {
    let secret = secret(a, "secret");
    let (what, _) = unlock_label(c);
    let app = App::open(&c.home, secret.as_bytes(), c.profile).map_err(|e| match e {
        Error::WrongPassword => format!("Wrong {}.", what.to_lowercase()),
        e => e.to_string(),
    })?;
    let offer = if c.use_tpm { app.tpm_offer().ok().flatten() } else { None };
    let vaults = app.vaults().map_err(|e| e.to_string())?;
    let start = app.start_vault(&vaults).map(|v| v.local_id.clone());
    c.app = Some(app);
    c.unlock = Some(secret);
    let offer = offer.map(|o| tpm_offer_json(c, o)).unwrap_or(Value::Null);
    Ok(Reply::data(json!({ "vaults": vaults_json(&vaults), "start": start, "offer": offer })).unlocked())
}

pub fn tpm_bind(c: &mut Core, a: &Value) -> OpResult {
    let secret = c.unlock.clone().unwrap_or_default();
    let app = c.app.as_mut().ok_or("locked")?;
    let msg = app.answer_tpm_offer(&TpmOffer::Bind, b(a, "yes"), secret.as_bytes()).map_err(|e| format!("Could not bind to the TPM: {e}"))?;
    Ok(Reply::data(json!(msg)))
}

fn vaults_json(vaults: &[VaultSummary]) -> Value {
    Value::Array(
        vaults
            .iter()
            .map(|v| {
                let (title, subtitle) = match (&v.error, v.status) {
                    (Some(e), _) => (v.name.clone(), format!("Cannot be read: {e}")),
                    (None, Status::Joining) => (if v.name.is_empty() { "(joining)".into() } else { v.name.clone() }, "Waiting for approval".into()),
                    (None, Status::Revoked) => (v.name.clone(), format!("Revoked · {}", v.store)),
                    (None, Status::Active) => (v.name.clone(), v.store.clone()),
                };
                json!({ "id": v.local_id, "name": v.name, "title": title, "subtitle": subtitle, "error": v.error.is_some() })
            })
            .collect(),
    )
}

pub fn vaults(c: &mut Core) -> OpResult {
    c.session = None;
    c.signin = None;
    let app = c.app.as_ref().ok_or("locked")?;
    let v = app.vaults().map_err(|e| format!("Cannot list the vaults: {e}"))?;
    Ok(Reply::data(vaults_json(&v)))
}

pub fn close_vault(c: &mut Core) -> OpResult {
    c.session = None;
    c.signin = None;
    Ok(Reply::data(Value::Null).view())
}

pub fn remove_vault(c: &mut Core, a: &Value) -> OpResult {
    let app = c.app.as_mut().ok_or("locked")?;
    app.remove_vault(s(a, "id")).map_err(|e| format!("Cannot remove the vault: {e}"))?;
    let v = app.vaults().map_err(|e| e.to_string())?;
    Ok(Reply::data(vaults_json(&v)))
}

/// Make `s` the open vault; the answer says whether it shows the vault or waits for a join.
fn open_session(c: &mut Core, s: Session, msg: String) -> Reply {
    let joining = (s.status() == Status::Joining).then(|| joining_json(&s));
    c.signin = None;
    c.open_session(s);
    match joining {
        Some(j) => Reply::data(j).view(),
        None => Reply::data(json!({ "kind": "vault", "msg": msg })).view(),
    }
}

/// A join in progress: the code to compare and, for a join without a store, the request
/// shown as QR codes and saved as a file.
pub fn joining_json(s: &Session) -> Value {
    let request = s.join_request().filter(|_| s.is_file_join());
    json!({
        "kind": "joining",
        "code": s.join_code().map(|c| code_json(&c)),
        "file": request.is_some(),
        "frames": request.map(|r| crate::qr::modules_json(&rootvault_core::pairing::qr_frames(r))).unwrap_or(json!([])),
    })
}

fn copy_json(v: VaultSummary, spec: StoreSpec) -> Value {
    let heading = if v.name.is_empty() { "Another copy of a vault you use".to_string() } else { format!("Another copy of “{}”", v.name) };
    let j = json!({
        "kind": "copy",
        "heading": heading,
        "text": flows::copy_message(&v),
        "joining": v.status == Status::Joining,
        "old": flows::display_location(&v.store),
    });
    PENDING_COPY.with(|p| *p.borrow_mut() = Some((v, spec)));
    j
}

pub fn open_vault(c: &mut Core, a: &Value) -> OpResult {
    let app = c.app.as_ref().ok_or("locked")?;
    let s = app.open_vault(s(a, "id")).map_err(|e| format!("Cannot open the vault: {e}"))?;
    Ok(open_session(c, s, String::new()))
}

/// The answer to "another copy": `use` this folder from now on, or `keep` the old one.
pub fn choose_copy(c: &mut Core, a: &Value) -> OpResult {
    let (v, spec) = PENDING_COPY.with(|p| p.borrow_mut().take()).ok_or("nothing to choose")?;
    let app = c.app.as_ref().ok_or("locked")?;
    if s(a, "answer") == "use" {
        let (session, msg) = flows::use_copy(app, &v.local_id, &spec).map_err(|e| format!("{e}\n\nThis device still uses {}.", flows::display_location(&v.store)))?;
        let mut r = open_session(c, session, String::new());
        // Too long for a passive message, and the part about the other devices matters.
        r.data["notice"] = json!({ "title": "This folder is the vault's store now", "text": msg });
        Ok(r)
    } else {
        let session = app.open_vault(&v.local_id).map_err(|e| e.to_string())?;
        let msg = format!("Opened from {}, as before.", flows::display_location(&v.store));
        Ok(open_session(c, session, msg))
    }
}

pub fn join_needs_master(c: &mut Core) -> OpResult {
    Ok(Reply::data(json!(c.app.as_ref().is_some_and(flows::join_needs_master))))
}

/// Look at a local folder typed into the add form: what it holds, and the action that fits.
pub fn inspect_store(c: &mut Core, a: &Value) -> OpResult {
    let text = s(a, "store").trim();
    let found = StoreSpec::parse(text, None).and_then(|spec| flows::inspect_store(c.app.as_ref(), &spec));
    Ok(Reply::data(match found {
        Ok(f) => {
            let kind = match f {
                FoundStore::Empty => "empty",
                FoundStore::Joinable => "joinable",
                FoundStore::Held(_) => "held",
                FoundStore::Copy(_) => "copy",
            };
            json!({ "store": text, "kind": kind, "hint": f.hint(), "warning": false })
        }
        Err(e) => json!({ "store": text, "kind": "error", "hint": sentence(&e.to_string()), "warning": true }),
    }))
}

/// Submit the setup / add-vault form. An error answer carries `setUp: true` when the
/// keystore was created before the error (then only adding the vault is left).
pub fn add_vault(c: &mut Core, a: &Value) -> OpResult {
    match add_vault_inner(c, a) {
        Ok(r) => Ok(r),
        Err((e, true)) => Ok(Reply::data(json!({ "kind": "error", "error": e, "setUp": true })).unlocked()),
        Err((e, false)) => Err(e),
    }
}

fn add_vault_inner(c: &mut Core, a: &Value) -> Result<Reply, (String, bool)> {
    let setup = b(a, "setup");
    let action = n(a, "action");
    let store = s(a, "store").trim().to_string();
    let store_user = s(a, "storeUser").trim().to_string();
    let store_secret = secret(a, "storeSecret");
    let name = s(a, "name").trim().to_string();
    let device = s(a, "device").trim().to_string();
    let master = secret(a, "master");
    let use_master = b(a, "useMaster");
    let unlock_secret = secret(a, "secret");
    let tpm = b(a, "tpm");
    // Look at the picked store first: a vault this device holds is opened (or, for
    // another copy of it, the user chooses which copy), and a mismatch between the folder
    // and the chosen action is explained.
    if action <= JOIN_STORE {
        let spec = flows::store_from_form(&store, &store_user, &store_secret).map_err(|e| (sentence(&e.to_string()), false))?;
        match flows::inspect_store(c.app.as_ref(), &spec) {
            Ok(FoundStore::Held(v)) => {
                let app = c.app.as_ref().ok_or_else(|| ("locked".to_string(), false))?;
                let s = app.open_vault(&v.local_id).map_err(|e| (e.to_string(), false))?;
                let msg = if v.name.is_empty() { "This device already uses this vault.".to_string() } else { format!("This device already uses “{}”.", v.name) };
                return Ok(open_session(c, s, msg));
            }
            Ok(FoundStore::Copy(v)) => return Ok(Reply::data(copy_json(v, spec))),
            Ok(FoundStore::Joinable) if action == CREATE => {
                return Err(("This folder already holds a vault, so no new one can be created in it. To use that vault on this device, choose “Join through a shared folder”.".into(), false));
            }
            Ok(FoundStore::Empty) if action == JOIN_STORE => {
                return Err(("There is no vault in this folder yet. Pick the folder the vault's other devices use, or choose “Create a new vault”.".into(), false));
            }
            Err(e) if spec.is_local() => return Err((sentence(&e.to_string()), false)),
            // A remote store: the step below reports its own errors.
            _ => {}
        }
    }
    let mut set_up = false;
    if setup {
        let (choice, secret) = if use_master { (UnlockChoice::MasterPassword, master.clone()) } else { (UnlockChoice::Separate, unlock_secret) };
        let app = flows::setup(&c.home, c.profile, choice, secret.as_bytes(), tpm).map_err(|e| (format!("Cannot create the keystore: {e}"), false))?;
        c.app = Some(app);
        c.unlock = Some(secret);
        set_up = true;
    }
    if action == PAPER {
        // The page for the sheet goes on from here.
        return Ok(Reply::data(json!({ "kind": "paper" })).unlocked());
    }
    let app = c.app.as_mut().ok_or_else(|| ("locked".to_string(), set_up))?;
    let spec = if action == JOIN_FILE {
        None
    } else {
        Some(flows::store_from_form(&store, &store_user, &store_secret).map_err(|e| (e.to_string(), set_up))?)
    };
    if let (RETURN, Some(spec)) = (action, &spec) {
        let (s, _) = app.return_from_travel(spec, master.as_bytes()).map_err(|e| match e {
            Error::Revoked => ("This device was removed from the vault during the trip; pair it again.".to_string(), set_up),
            e => (e.to_string(), set_up),
        })?;
        c.open_session(s);
        return Ok(Reply::data(json!({ "kind": "vault", "msg": "Back from Travel Mode." })).view().unlocked());
    }
    let what = match (action, &spec) {
        (CREATE, Some(spec)) => AddVault::Create { store: spec, name: &name },
        (JOIN_STORE, Some(spec)) => AddVault::JoinStore { store: spec },
        // No store: the request goes out as QR codes or a file the joining page offers to save.
        _ => {
            let (session, _, _) = app.begin_join_file(&device).map_err(|e| (e.to_string(), set_up))?;
            let j = joining_json(&session);
            c.open_session(session);
            return Ok(Reply::data(j).view().unlocked());
        }
    };
    let r = match flows::add_vault(app, what, &device, master.as_bytes()).map_err(|e| (e.to_string(), set_up))? {
        Added::Created(s, msg) => {
            c.open_session(s);
            Reply::data(json!({ "kind": "vault", "msg": msg, "created": true })).view()
        }
        Added::Joining { session, .. } => {
            let j = joining_json(&session);
            c.open_session(session);
            Reply::data(j).view()
        }
        // Only when the store changed since it was looked at above.
        Added::AlreadyHeld(v) => return Ok(Reply::data(copy_json(v, spec.expect("a join through a store")))),
    };
    Ok(r.unlocked())
}

// ---- finishing a join

/// Joined: link the unlock secret if the user chose that, and show the vault.
fn joined(c: &mut Core) -> Reply {
    let unlock = c.unlock.clone().unwrap_or_default();
    let msg = match (c.app.as_mut(), c.session.as_mut()) {
        (Some(app), Some(s)) => flows::finish_join(app, s, unlock.as_bytes()),
        _ => String::new(),
    };
    Reply::data(json!({ "kind": "vault", "msg": msg })).view()
}

/// Ask the vault folder whether the request was approved: `{kind: "vault"}` once
/// joined, else `{kind: "waiting"}`.
pub fn poll_join(c: &mut Core) -> OpResult {
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    let r = s.sync().map_err(|e| format!("Cannot reach the vault folder: {e}"))?;
    if r.join_stale {
        return Err("The vault changed before this request was approved. Go back and start the join again.".into());
    }
    if !r.joined {
        return Ok(Reply::data(json!({ "kind": "waiting" })));
    }
    Ok(joined(c))
}

/// Write the join request of a join without a store to `{path}`.
pub fn save_request(c: &mut Core, a: &Value) -> OpResult {
    let s = c.session.as_ref().ok_or("No vault is open.")?;
    let request = s.join_request().ok_or("This join has no request file.")?;
    let path = crate::queries::local_path(s_(a, "path"));
    std::fs::write(&path, request).map_err(|e| format!("Cannot write the file: {e}"))?;
    Ok(Reply::data(json!("Request file saved.")))
}

fn s_<'a>(a: &'a Value, key: &str) -> &'a str {
    s(a, key)
}

/// Open the sign-in file `{path}`, with the store on this device `{store, user, pass}`
/// (empty: as named in the file). Answers the second code to compare.
pub fn open_signin(c: &mut Core, a: &Value) -> OpResult {
    let path = crate::queries::local_path(s(a, "path"));
    let (store, user, pass) = (s(a, "store").trim(), s(a, "user").trim(), secret(a, "pass"));
    let bytes = std::fs::read(&path).map_err(|e| format!("Cannot read the file: {e}"))?;
    let session = c.session.as_ref().ok_or("No vault is open.")?;
    let mut p = session.open_signin(&bytes, None).map_err(|e| sentence(&e.to_string()))?;
    if !store.is_empty() {
        p.set_store(flows::store_from_form(store, user, &pass).map_err(|e| sentence(&e.to_string()))?);
    } else if p.store().locator.is_empty() {
        return Err("The sign-in file names no store; enter the vault folder.".into());
    } else if flows::store_login_labels(&p.store().locator).is_some() {
        let loc = p.store().locator.clone();
        let spec = flows::store_from_form(&loc, user, &pass).map_err(|_| format!("The vault is stored at {loc}; enter this device's login for it."))?;
        p.set_store(spec);
    }
    let code = code_json(&p.code);
    c.signin = Some(p);
    Ok(Reply::data(json!({ "code": code })))
}

/// The user compared the second code: `{yes}` joins, otherwise the sign-in is dropped.
pub fn confirm_signin(c: &mut Core, a: &Value) -> OpResult {
    let p = c.signin.take().ok_or("The sign-in expired; open the file again.")?;
    if !b(a, "yes") {
        return Ok(Reply::data(json!({ "kind": "aborted" })));
    }
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    s.confirm_signin(p).map_err(|e| sentence(&e.to_string()))?;
    Ok(joined(c))
}

/// The other device's answer, read with the camera, waiting to be used.
static ANSWER: std::sync::Mutex<Option<zeroize::Zeroizing<Vec<u8>>>> = std::sync::Mutex::new(None);

pub fn keep_answer(bytes: Vec<u8>) {
    if let Ok(mut a) = ANSWER.lock() {
        *a = Some(zeroize::Zeroizing::new(bytes));
    }
}

pub fn forget_answer() {
    if let Ok(mut a) = ANSWER.lock() {
        *a = None;
    }
}

/// QR join, last step: join with the scanned answer. A folder path of the other device
/// is used only when it is here too; otherwise the answer is `{kind: "folder", named,
/// why}` and QML asks for the folder on this computer (`{folder}`).
pub fn qr_answer(c: &mut Core, a: &Value) -> OpResult {
    let bytes = ANSWER.lock().ok().and_then(|a| a.clone()).ok_or("Scan the answer again.")?;
    let folder = s(a, "folder").trim();
    let session = c.session.as_ref().ok_or("No vault is open.")?;
    let named = session.qr_signin_store(&bytes).map_err(|e| sentence(&e.to_string()))?;
    let spec = if !folder.is_empty() {
        Some(flows::store_from_form(folder, "", "").map_err(|e| sentence(&e.to_string()))?)
    } else if named.is_local() && !std::path::Path::new(&named.locator).is_dir() {
        return Ok(Reply::data(json!({ "kind": "folder", "named": named.locator, "why": null })));
    } else {
        None
    };
    let p = match session.open_qr_signin(&bytes, spec.as_ref()) {
        Ok(p) => p,
        Err(e) if named.is_local() => return Ok(Reply::data(json!({ "kind": "folder", "named": named.locator, "why": sentence(&e.to_string()) }))),
        Err(e) => return Err(sentence(&e.to_string())),
    };
    let s = c.session.as_mut().ok_or("No vault is open.")?;
    s.confirm_signin(p).map_err(|e| sentence(&e.to_string()))?;
    forget_answer();
    Ok(joined(c))
}
