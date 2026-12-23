//! Export and import (design.md §11).

use rootvault_core::Error;
use rootvault_core::export::{self, ExportFormat};
use rootvault_desktop::Core;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{OpResult, Reply, s, secret};
use crate::queries::local_path;

fn format_from(name: &str) -> ExportFormat {
    match name {
        "json" => ExportFormat::Json,
        "csv" => ExportFormat::Csv,
        _ => ExportFormat::Encrypted,
    }
}

/// `{path, format: encrypted|json|csv, pass, query, tag}` → the message for the user.
/// Never replaces a file.
pub fn export(c: &mut Core, a: &Value) -> OpResult {
    let fmt = format_from(s(a, "format"));
    let pass = secret(a, "pass");
    if fmt == ExportFormat::Encrypted && pass.is_empty() {
        return Err("Choose a passphrase for the file.".into());
    }
    let tag = s(a, "tag");
    let path = local_path(s(a, "path"));
    let session = c.session.as_ref().ok_or("No vault is open.")?;
    let (bytes, r) = session
        .export(s(a, "query"), (!tag.is_empty()).then_some(tag), fmt, (fmt == ExportFormat::Encrypted).then_some(pass.as_bytes()))
        .map_err(|e| e.to_string())?;
    export::write_file(&path, &bytes).map_err(|e| match e {
        Error::Exists(_) => "That file exists already; exports never replace a file. Choose a new name.".to_string(),
        e => e.to_string(),
    })?;
    let mut msg = format!("{} item(s) written to {}.", r.items, path.display());
    if r.formula_cells > 0 {
        msg.push_str(&format!(
            "\n\n{} value(s) start with = + - or @. A spreadsheet may run them as formulas: import the file with all columns as text.",
            r.formula_cells
        ));
    }
    if fmt != ExportFormat::Encrypted {
        msg.push_str("\n\nThis file is NOT encrypted. Delete it when you no longer need it.");
    }
    Ok(Reply::data(json!(msg)))
}

/// Whether the file at `{path}` is an encrypted export (it then needs a passphrase).
pub fn inspect_import(_c: &mut Core, a: &Value) -> OpResult {
    let path = local_path(s(a, "path"));
    let bytes = Zeroizing::new(std::fs::read(&path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?);
    Ok(Reply::data(json!({ "encrypted": export::is_encrypted(&bytes) })))
}

/// `{path, pass}` → the message for the user.
pub fn import(c: &mut Core, a: &Value) -> OpResult {
    let path = local_path(s(a, "path"));
    let bytes = Zeroizing::new(std::fs::read(&path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?);
    let pass = secret(a, "pass");
    let (file, source) = export::read(&bytes, export::is_encrypted(&bytes).then_some(pass.as_bytes())).map_err(|e| match e {
        Error::WrongPassword => "Wrong passphrase.".to_string(),
        e => e.to_string(),
    })?;
    let session = c.session.as_mut().ok_or("No vault is open.")?;
    let r = session.import(&file).map_err(|e| e.to_string())?;
    let mut msg = format!("Read {} item(s) from a {}.\nAdded {}; skipped {} already in the vault.", file.items.len(), source.name(), r.added, r.duplicates);
    if r.new_tags + r.new_types > 0 {
        msg.push_str(&format!("\nNew: {} tag(s), {} item type(s).", r.new_tags, r.new_types));
    }
    if r.adjusted > 0 {
        msg.push_str(&format!("\n{} value(s) could not be stored as given and became text fields.", r.adjusted));
    }
    Ok(Reply::data(json!(msg)).view())
}
