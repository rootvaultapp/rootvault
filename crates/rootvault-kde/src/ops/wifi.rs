//! Wi-Fi sync of the open vault (`rootvault_desktop::wifi`; design.md §9).

use rootvault_desktop::Core;
use rootvault_desktop::wifi::{self, Outcome, Status};
use serde_json::{Value, json};

use super::{OpResult, Reply, b};

pub fn status_json(st: &Status) -> Value {
    json!({ "import": st.import, "export": st.export, "available": st.unavailable.is_none(), "text": st.describe() })
}

/// `{status, summary, problems}`; carries the new view when the vault changed.
fn reply(c: &mut Core, out: Option<Outcome>) -> Reply {
    let out = out.unwrap_or_default();
    let r = Reply::data(json!({ "status": status_json(&wifi::status(c)), "summary": out.summary, "problems": out.problems }));
    if out.summary.is_some() { r.view() } else { r }
}

pub fn status(c: &mut Core) -> OpResult {
    Ok(Reply::data(json!({ "status": status_json(&wifi::status(c)) })))
}

/// `{import, export}`.
pub fn set(c: &mut Core, a: &Value) -> OpResult {
    let out = wifi::set_directions(c, b(a, "import"), b(a, "export"))?;
    Ok(reply(c, out))
}

pub fn sync_now(c: &mut Core) -> OpResult {
    let out = wifi::sync_now(c);
    Ok(reply(c, out))
}
