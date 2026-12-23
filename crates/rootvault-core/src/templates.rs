//! Built-in item templates; user-defined ones live in `VaultState::templates`. Item
//! types can be shared as plain JSON files ([`SharedTypes`]).

use serde::{Deserialize, Serialize};

use crate::hlc::Clock;
use crate::model::{FieldKind, TemplateDef, TemplateFieldDef, VaultState, eq_fold};
use crate::{Error, Result};

pub struct TemplateField {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: FieldKind,
}

pub struct Template {
    pub id: &'static str,
    pub name: &'static str,
    /// Whether the health audit rates the passwords of these items (crate::audit).
    pub check_passwords: bool,
    pub fields: &'static [TemplateField],
}

const fn f(key: &'static str, label: &'static str, kind: FieldKind) -> TemplateField {
    TemplateField { key, label, kind }
}

use FieldKind::*;

pub const TEMPLATES: &[Template] = &[
    Template {
        id: "login",
        name: "Login",
        check_passwords: true,
        fields: &[
            f("username", "Username", Text),
            f("email", "Email", Email),
            f("password", "Password", Secret),
            f("url", "Website", Url),
            f("totp", "One-time code", Totp),
            f("notes", "Notes", Multiline),
        ],
    },
    Template { id: "note", name: "Secure Note", check_passwords: true, fields: &[f("notes", "Notes", Multiline)] },
    Template {
        id: "api_key",
        name: "API Key",
        check_passwords: true,
        fields: &[
            f("key", "Key", Secret),
            f("environment", "Environment", Text),
            f("scopes", "Scopes", Multiline),
            f("expires", "Expires", Date),
            f("notes", "Notes", Multiline),
        ],
    },
    Template {
        id: "ssh_key",
        name: "SSH Key",
        check_passwords: true,
        fields: &[
            f("private_key", "Private key", Secret),
            f("public_key", "Public key", Multiline),
            f("fingerprint", "Fingerprint", Text),
            f("passphrase", "Passphrase", Secret),
            f("notes", "Notes", Multiline),
        ],
    },
    Template {
        id: "card",
        name: "Credit Card",
        check_passwords: true,
        fields: &[
            f("cardholder", "Cardholder", Text),
            f("number", "Number", Secret),
            f("expiry", "Expiry (MM/YY)", Text),
            f("cvv", "Security code", Secret),
            f("pin", "PIN", Secret),
            f("notes", "Notes", Multiline),
        ],
    },
    Template {
        id: "identity",
        name: "Identity",
        check_passwords: true,
        fields: &[
            f("first_name", "First name", Text),
            f("last_name", "Last name", Text),
            f("email", "Email", Email),
            f("phone", "Phone", Text),
            f("address", "Address", Multiline),
            f("city", "City", Text),
            f("postal_code", "Postal code", Text),
            f("country", "Country", Text),
            f("birthday", "Birthday", Date),
            f("notes", "Notes", Multiline),
        ],
    },
    // The desktop apps sync these with the system's network list (crate::wifi).
    Template {
        id: crate::wifi::TEMPLATE,
        name: "Wi-Fi Network",
        check_passwords: true,
        fields: &[
            f("ssid", "Network name (SSID)", Text),
            f("password", "Password", Secret),
            f("security", "Security", Text),
            f("hidden", "Hidden network", Bool),
            f("notes", "Notes", Multiline),
        ],
    },
    // Alarm systems, phones, locks, safes: their codes are short by design and nobody can
    // guess them offline, so the health audit leaves them alone.
    Template {
        id: "device",
        name: "Physical Device",
        check_passwords: false,
        fields: &[
            f("pin", "PIN", Secret),
            f("model", "Model", Text),
            f("location", "Location", Text),
            f("notes", "Notes", Multiline),
        ],
    },
];

pub fn get(id: &str) -> Option<&'static Template> {
    TEMPLATES.iter().find(|t| t.id == id)
}

impl Template {
    pub fn field(&self, key: &str) -> Option<(usize, &TemplateField)> {
        self.fields.iter().enumerate().find(|(_, f)| f.key == key)
    }
}

/// A built-in or user-defined template, as the apps see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateInfo {
    pub id: String,
    pub name: String,
    pub builtin: bool,
    /// Whether the health audit rates the passwords of these items.
    pub check_passwords: bool,
    pub fields: Vec<TemplateFieldDef>,
}

impl TemplateInfo {
    pub fn field(&self, key: &str) -> Option<(usize, &TemplateFieldDef)> {
        self.fields.iter().enumerate().find(|(_, f)| f.key == key)
    }
}

impl From<&Template> for TemplateInfo {
    fn from(t: &Template) -> Self {
        TemplateInfo {
            id: t.id.into(),
            name: t.name.into(),
            builtin: true,
            check_passwords: t.check_passwords,
            fields: t.fields.iter().map(|f| TemplateFieldDef { key: f.key.into(), kind: f.kind, label: f.label.into() }).collect(),
        }
    }
}

impl TemplateInfo {
    pub fn custom(id: &str, def: &TemplateDef, check_passwords: bool) -> Self {
        TemplateInfo { id: id.into(), name: def.name.clone(), builtin: false, check_passwords, fields: def.fields.clone() }
    }
}

/// Order value for custom fields so they follow template fields.
pub const CUSTOM_ORDER_BASE: u32 = 100;

// ---- sharing item types (docs/format.md §12)

/// `format` value of an item-type file.
pub const SHARE_FORMAT: &str = "rootvault-item-types";
/// Version of the item-type file this build writes and reads.
pub const SHARE_VERSION: u32 = 1;

/// A file with item types to share: plain JSON with names, labels, kinds and the
/// password-check setting only, never items or values. Written by [`VaultState::share_types`], read by [`parse_shared`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedTypes {
    pub format: String,
    pub v: u32,
    pub types: Vec<SharedType>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedType {
    pub name: String,
    pub fields: Vec<SharedField>,
    /// Whether the health audit rates the passwords of these items; left out when it does.
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub check_passwords: bool,
}

pub(crate) fn yes() -> bool {
    true
}

pub(crate) fn is_yes(v: &bool) -> bool {
    *v
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedField {
    pub label: String,
    pub kind: FieldKind,
}

impl From<&TemplateInfo> for SharedType {
    fn from(t: &TemplateInfo) -> Self {
        SharedType {
            name: t.name.clone(),
            fields: t.fields.iter().map(|f| SharedField { label: f.label.clone(), kind: f.kind }).collect(),
            check_passwords: t.check_passwords,
        }
    }
}

impl SharedTypes {
    pub fn new(types: Vec<SharedType>) -> Self {
        SharedTypes { format: SHARE_FORMAT.into(), v: SHARE_VERSION, types }
    }

    /// Pretty JSON, ending with a newline.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("item types serialize");
        s.push('\n');
        s
    }
}

/// A file name for sharing one type: `<name>.rootvault-type.json`, without path
/// separators and characters some file systems reject.
pub fn share_file_name(name: &str) -> String {
    let base: String = name.trim().chars().map(|c| if c.is_control() || r#"/\:*?"<>|"#.contains(c) { '-' } else { c }).collect();
    let base = base.trim_matches(['.', ' ']);
    format!("{}.rootvault-type.json", if base.is_empty() { "item-type" } else { base })
}

/// Read an item-type file: the full form, or a single `{"name", "fields"}` object
/// (handy when writing one by hand).
pub fn parse_shared(bytes: &[u8]) -> Result<SharedTypes> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Any {
        File(SharedTypes),
        One(SharedType),
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Format("an item-type file is UTF-8 JSON".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let file = match serde_json::from_str::<Any>(text) {
        Ok(Any::File(f)) => f,
        Ok(Any::One(t)) => SharedTypes::new(vec![t]),
        Err(_) => {
            // Say what is wrong with the full form; that error names the bad key or kind.
            let e = serde_json::from_str::<SharedTypes>(text).err().map_or_else(|| "not an item-type file".to_string(), |e| e.to_string());
            return Err(Error::Format(format!("not a Rootvault item-type file: {e}")));
        }
    };
    if file.format != SHARE_FORMAT {
        return Err(Error::Format(format!("not a Rootvault item-type file (format {:?})", file.format)));
    }
    if file.v > SHARE_VERSION {
        return Err(Error::Format(format!("this item-type file needs a newer Rootvault (version {})", file.v)));
    }
    Ok(file)
}

/// What [`VaultState::import_types`] did, by type name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeImport {
    /// Types added under their own name.
    pub added: Vec<String>,
    /// Types added under a new name because another type has the name: (file, vault).
    pub renamed: Vec<(String, String)>,
    /// Types the vault has already (same name, same fields): not added again.
    pub existing: Vec<String>,
}

impl TypeImport {
    /// One-line summary for the apps.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        let names = |v: &[String]| v.iter().map(|n| format!("“{n}”")).collect::<Vec<_>>().join(", ");
        if !self.added.is_empty() {
            parts.push(format!("added {}", names(&self.added)));
        }
        for (from, to) in &self.renamed {
            parts.push(format!("added “{from}” as “{to}” (the name was taken)"));
        }
        if !self.existing.is_empty() {
            parts.push(format!("{} already in the vault", names(&self.existing)));
        }
        let s = parts.join("; ");
        let mut c = s.chars();
        c.next().map_or_else(|| "The file holds no item types.".into(), |f| format!("{}{}.", f.to_uppercase(), c.as_str()))
    }
}

/// Same fields: labels (case-insensitive) and kinds in the same order.
fn same_fields(a: &[TemplateFieldDef], b: &[SharedField]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.kind == y.kind && eq_fold(&x.label, y.label.trim()))
}

impl VaultState {
    /// The given types (by id) as a file to share.
    pub fn share_types(&self, ids: &[&str]) -> Result<SharedTypes> {
        let types = ids
            .iter()
            .map(|id| self.template(id).map(|t| SharedType::from(&t)).ok_or_else(|| Error::NotFound(format!("item type {id}"))))
            .collect::<Result<Vec<_>>>()?;
        Ok(SharedTypes::new(types))
    }

    /// Add the types of a shared file as custom types. A type the vault has already
    /// (same name and fields) is skipped; one whose name is taken by a different type
    /// gets "Name (2)", "Name (3)", …. All or nothing: an invalid type fails the import.
    pub fn import_types(&mut self, clock: &mut Clock, file: &SharedTypes) -> Result<TypeImport> {
        self.edit_batch(clock, |st, clock| st.apply_type_import(clock, file))
    }

    fn apply_type_import(&mut self, clock: &mut Clock, file: &SharedTypes) -> Result<TypeImport> {
        let mut out = TypeImport::default();
        for t in &file.types {
            let name = t.name.trim();
            let fields: Vec<(Option<String>, String, FieldKind)> = t.fields.iter().map(|f| (None, f.label.clone(), f.kind)).collect();
            let taken = |st: &Self, n: &str| st.all_templates().into_iter().find(|x| eq_fold(&x.name, n));
            match taken(self, name) {
                None => {
                    let id = self.add_template(clock, name, &fields).map_err(|e| invalid_in(name, e))?;
                    self.set_type_check(clock, &id, t.check_passwords)?;
                    out.added.push(name.to_string());
                }
                Some(x) if same_fields(&x.fields, &t.fields) => out.existing.push(x.name),
                Some(_) => {
                    let mut n = 2;
                    let new = loop {
                        let suffix = format!(" ({n})");
                        // Names have at most 64 characters (ops.rs); shorten the base to fit.
                        let base: String = name.chars().take(64usize.saturating_sub(suffix.chars().count())).collect();
                        let candidate = format!("{}{suffix}", base.trim_end());
                        if taken(self, &candidate).is_none() {
                            break candidate;
                        }
                        n += 1;
                    };
                    let id = self.add_template(clock, &new, &fields).map_err(|e| invalid_in(name, e))?;
                    self.set_type_check(clock, &id, t.check_passwords)?;
                    out.renamed.push((name.to_string(), new));
                }
            }
        }
        Ok(out)
    }
}

fn invalid_in(name: &str, e: Error) -> Error {
    match e {
        Error::Invalid(m) => Error::invalid(format!("item type {name:?}: {m}")),
        e => e,
    }
}

#[cfg(test)]
mod tests;
