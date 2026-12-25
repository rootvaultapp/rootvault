//! Wi-Fi sync of the open vault (`rootvault_desktop::wifi`; design.md §9), and Wi-Fi QR
//! codes for the item form.

use rootvault_core::wifi::Network;
use rootvault_desktop::Core;
use rootvault_desktop::wifi::{self, Outcome, Status};
use serde_json::{Value, json};

use super::{OpResult, Reply, b, s, sentence};

pub fn status_json(st: &Status) -> Value {
    json!({ "import": st.import, "export": st.export, "available": st.unavailable.is_none(), "text": st.describe() })
}

/// A network from a QR code as the values of the item form, with the title for a new item.
pub fn fields_json(n: &Network) -> Value {
    json!({
        "title": n.name,
        "fields": { "ssid": n.ssid, "password": *n.password, "security": n.security.label(), "hidden": if n.hidden { "yes" } else { "no" } },
    })
}

/// The Wi-Fi QR code in a picture: `{path}`, or the clipboard without one.
pub fn read_picture(a: &Value) -> OpResult {
    use rootvault_desktop::qr;
    let n = match s(a, "path") {
        "" => qr::clipboard_picture().and_then(|p| qr::wifi_in_picture(&p)),
        p => qr::wifi_in_file(&crate::queries::local_path(p)),
    };
    Ok(Reply::data(fields_json(&n.map_err(|e| sentence(&e))?)))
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
