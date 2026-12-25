//! The operations QML can ask for. Each runs on the worker thread with `&mut Core`,
//! takes its arguments as JSON and answers with JSON. Secret item values never go into
//! an answer unless QML asked for exactly that value (reveal); copying happens in Rust.

mod admin;
mod launcher;
pub mod paper;
mod transfer;
mod vault;
pub mod wifi;

pub use admin::{alerts, devices, links, take_request};
pub use launcher::keep_answer;

/// Drop requests, sign-in files and answers waiting in memory (on lock).
pub fn forget_pending() {
    admin::forget_pending();
    launcher::forget_answer();
    paper::locked();
}
pub use vault::sync;

use rootvault_core::pairing::Code;
use rootvault_desktop::Core;
use serde_json::{Value, json};
use zeroize::Zeroize;

/// What an operation answers.
pub struct Reply {
    pub data: Value,
    /// The vault view changed: send a fresh copy to QML.
    pub view: bool,
    /// The keystore was opened (`Some(true)`) or closed.
    pub unlocked: Option<bool>,
}

impl Reply {
    pub fn data(data: Value) -> Reply {
        Reply { data, view: false, unlocked: None }
    }

    pub fn view(mut self) -> Reply {
        self.view = true;
        self
    }

    pub fn unlocked(mut self) -> Reply {
        self.unlocked = Some(true);
        self
    }
}

pub type OpResult = Result<Reply, String>;

pub fn run(c: &mut Core, op: &str, a: &Value) -> OpResult {
    match op {
        "start" => launcher::start(c),
        "groupOfferAnswer" => launcher::group_offer_answer(c, a),
        "unlock" => launcher::unlock(c, a),
        "tpmBind" => launcher::tpm_bind(c, a),
        "vaults" => launcher::vaults(c),
        "openVault" => launcher::open_vault(c, a),
        "removeVault" => launcher::remove_vault(c, a),
        "closeVault" => launcher::close_vault(c),
        "inspectStore" => launcher::inspect_store(c, a),
        "joinNeedsMaster" => launcher::join_needs_master(c),
        "addVault" => launcher::add_vault(c, a),
        "chooseCopy" => launcher::choose_copy(c, a),
        "archive" => vault::archive(c, a),
        "trash" => vault::trash(c, a),
        "setRule" => vault::set_rule(c, a),
        "restore" => vault::restore(c, a),
        "ackConflict" => vault::ack_conflict(c, a),
        "putBack" => vault::put_back(c, a),
        "saveDraft" => vault::save_draft(c, a),
        "keyWarning" => vault::key_warning(c, a),
        "updateTag" => vault::update_tag(c, a),
        "recordGenerated" => vault::record_generated(c, a),
        "clearGenHistory" => vault::session(c, |s| s.clear_generator_history()),
        "savePreset" => vault::save_preset(c, a),
        "removePreset" => vault::remove_preset(c, a),
        "setDefaultPreset" => vault::set_default_preset(c, a),
        "setPrefs" => vault::set_prefs(c, a),
        "addTag" => vault::add_tag(c, a),
        "removeTag" => vault::remove_tag(c, a),
        "saveType" => vault::save_type(c, a),
        "removeType" => vault::remove_type(c, a),
        "importTypes" => vault::import_types(c, a),
        "breachCheck" => vault::breach_check(c),
        "relocate" => vault::relocate(c, a),
        "approveRequest" => admin::approve_request(c, a),
        "rejectRequest" => admin::reject_request(c, a),
        "revoke" => admin::revoke(c, a),
        "inspectRequest" => admin::inspect_request(c, a),
        "approveRequestFile" => admin::approve_request_file(c, a),
        "saveSignin" => admin::save_signin(c, a),
        "approveRequestQr" => admin::approve_request_qr(c, a),
        "paperDefaults" => paper::defaults(c),
        "paperCreate" => paper::create(c, a),
        "paperSave" => paper::save(a),
        "paperDiscard" => paper::discard(c),
        "paperDone" => paper::done(),
        "paperRestore" => paper::restore(c, a),
        "paperFinish" => paper::finish(c, a),
        "securityInfo" => admin::security_info(c),
        "securityCheck" => admin::security_check(c, a),
        "securityApply" => admin::security_apply(c, a),
        "dismissAlert" => admin::dismiss_alert(c, a),
        "forkBranches" => admin::fork_branches(c),
        "resolveFork" => admin::resolve_fork(c, a),
        "createLink" => admin::create_link(c, a),
        "openLink" => admin::open_link(c, a),
        "removeLink" => admin::remove_link(c, a),
        "travel" => admin::travel(c, a),
        "pollJoin" => launcher::poll_join(c),
        "saveRequest" => launcher::save_request(c, a),
        "openSignin" => launcher::open_signin(c, a),
        "confirmSignin" => launcher::confirm_signin(c, a),
        "qrAnswer" => launcher::qr_answer(c, a),
        "wifiStatus" => wifi::status(c),
        "wifiSet" => wifi::set(c, a),
        "wifiSyncNow" => wifi::sync_now(c),
        "wifiReadPicture" => wifi::read_picture(a),
        "export" => transfer::export(c, a),
        "inspectImport" => transfer::inspect_import(c, a),
        "import" => transfer::import(c, a),
        _ => Err(format!("unknown operation “{op}”")),
    }
}

/// A string argument (empty when missing).
pub fn s<'a>(a: &'a Value, key: &str) -> &'a str {
    a.get(key).and_then(Value::as_str).unwrap_or("")
}

pub fn b(a: &Value, key: &str) -> bool {
    a.get(key).and_then(Value::as_bool).unwrap_or(false)
}

pub fn n(a: &Value, key: &str) -> i64 {
    a.get(key).and_then(Value::as_i64).unwrap_or(0)
}

/// A secret argument, copied into memory that is wiped on drop.
pub fn secret(a: &Value, key: &str) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(s(a, key).to_string())
}

/// Overwrite every string in the arguments once the operation is done: they may hold
/// passwords.
pub fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => o.values_mut().for_each(wipe),
        _ => {}
    }
}

pub fn code_json(c: &Code) -> Value {
    json!({ "grid": c.grid(), "letters": c.letters })
}

/// An error text as a sentence: capital first letter, full stop.
pub fn sentence(e: &str) -> String {
    let mut c = e.chars();
    let mut s: String = c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default();
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}
