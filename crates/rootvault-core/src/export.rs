//! Import and export (design.md §11): Rootvault JSON, CSV, the encrypted `.rootvault`
//! container, and imports from Bitwarden and KeePass.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, KdfCost, KdfParams};
use crate::encoding::{self, b64_bytes};
use crate::error::{Error, Result};
use crate::hlc::Clock;
use crate::model::{Field, FieldKind, Item, VaultState};
use crate::templates;

const FORMAT: &str = "rootvault-export";
const SEALED_FORMAT: &str = "rootvault-export-encrypted";
const SEALED_AAD: &[u8] = b"rootvault-export";

/// CSV columns of a Rootvault export (template field keys of a login, plus the rest).
pub const CSV_COLUMNS: [&str; 10] = ["type", "title", "username", "email", "password", "url", "totp", "notes", "tags", "archived"];

// ---------------------------------------------------------------------------
// Interchange model

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportFile {
    pub format: String,
    pub items: Vec<ExportItem>,
    #[serde(default)]
    pub tags: Vec<ExportTag>,
    /// Custom item types used by the items.
    #[serde(default)]
    pub types: Vec<ExportType>,
    pub v: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportItem {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub archived: bool,
    pub fields: Vec<ExportField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub title: String,
    /// Built-in type id (`login`, `note`, …) or the name of a custom type.
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportField {
    /// Key of a template field; absent for custom fields.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    pub kind: FieldKind,
    pub label: String,
    pub value: String,
}

impl Drop for ExportField {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl std::fmt::Debug for ExportField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ExportField({:?}, {:?})", self.key, self.label)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportTag {
    pub color: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportType {
    /// Whether the health audit rates the passwords of these items; left out when it does.
    #[serde(default = "templates::yes", skip_serializing_if = "templates::is_yes")]
    pub check_passwords: bool,
    pub fields: Vec<ExportTypeField>,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportTypeField {
    pub key: String,
    pub kind: FieldKind,
    pub label: String,
}

impl ExportItem {
    /// A field of a built-in template, with its label and kind from the template.
    fn set(&mut self, key: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        let (label, kind) = templates::get(&self.kind)
            .and_then(|t| t.fields.iter().find(|f| f.key == key))
            .map(|f| (f.label.to_string(), f.kind))
            // A secret that the target type has no field for (a password on a note) stays hidden.
            .unwrap_or_else(|| {
                let kind = match key {
                    "password" | "passphrase" | "pin" | "cvv" | "private_key" => FieldKind::Secret,
                    "totp" => FieldKind::Totp,
                    _ => FieldKind::Text,
                };
                (key.to_string(), kind)
            });
        match self.fields.iter_mut().find(|f| f.key == key) {
            // A second value for the same field (a second URL): keep it as a custom field.
            Some(_) => self.custom(&format!("{label} 2"), value, kind),
            None => self.fields.push(ExportField { key: key.into(), kind, label, value: value.into() }),
        }
    }

    fn custom(&mut self, label: &str, value: &str, kind: FieldKind) {
        if value.is_empty() || label.trim().is_empty() {
            return;
        }
        self.fields.push(ExportField { key: String::new(), kind, label: label.trim().to_string(), value: value.into() });
    }

    fn get(&self, key: &str) -> &str {
        self.fields.iter().find(|f| f.key == key).map_or("", |f| f.value.as_str())
    }
}

// ---------------------------------------------------------------------------
// Export

/// What an export wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    pub items: usize,
    /// Field values that a CSV export could not hold.
    pub dropped_fields: usize,
    /// CSV cells that start like a spreadsheet formula (`=`, `+`, `-`, `@`, tab or carriage
    /// return). They are written unchanged, because a prefix would alter real passwords;
    /// the apps warn that a spreadsheet may run them as formulas.
    pub formula_cells: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Csv,
    /// The encrypted `.rootvault` container.
    Encrypted,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "json" => Some(ExportFormat::Json),
            "csv" => Some(ExportFormat::Csv),
            "encrypted" | "rootvault" | "container" => Some(ExportFormat::Encrypted),
            _ => None,
        }
    }

    /// The usual file name ending.
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
            ExportFormat::Encrypted => "rootvault",
        }
    }
}

impl VaultState {
    /// The items to export: not in the trash, with the given tag (name) and matching the
    /// search query (`""` = all).
    pub fn export_selection(&self, query: &str, tag: Option<&str>) -> Result<Vec<String>> {
        let tid = match tag {
            Some(t) => Some(self.tag_by_name(t).ok_or_else(|| Error::NotFound(format!("no tag {t:?}")))?.to_string()),
            None => None,
        };
        let mut ids: Vec<String> = self
            .items
            .iter()
            .filter(|(id, i)| !i.is_trashed() && (query.trim().is_empty() || self.item_matches(id, i, query)))
            .filter(|(_, i)| tid.as_ref().is_none_or(|t| i.tags.val.contains(t)))
            .map(|(id, _)| id.clone())
            .collect();
        ids.sort_by_key(|id| self.items[id].title.val.to_lowercase());
        Ok(ids)
    }

    /// Build the interchange form of these items.
    pub fn export(&self, ids: &[String]) -> Result<ExportFile> {
        let mut out = ExportFile { format: FORMAT.into(), v: 1, ..Default::default() };
        let mut tags = BTreeSet::new();
        let mut types = BTreeSet::new();
        for id in ids {
            let i: &Item = self.item(id)?;
            let builtin = templates::get(&i.template).is_some();
            let kind = if builtin { i.template.clone() } else { self.template_name(&i.template) };
            if !builtin {
                types.insert(i.template.clone());
            }
            let template_keys: Vec<String> = self.template(&i.template).map(|t| t.fields.iter().map(|f| f.key.clone()).collect()).unwrap_or_default();
            let fields = i
                .live_fields()
                .into_iter()
                .map(|(k, f)| ExportField {
                    key: if template_keys.iter().any(|t| t == k) { k.to_string() } else { String::new() },
                    kind: f.kind,
                    label: f.label.clone(),
                    value: f.value.clone(),
                })
                .collect();
            let item_tags: Vec<String> = i.tags.val.iter().filter_map(|t| self.tag_name(t).map(str::to_string)).collect();
            tags.extend(i.tags.val.iter().cloned());
            out.items.push(ExportItem { archived: i.archived.val, fields, tags: item_tags, title: i.title.val.clone(), kind });
        }
        out.tags = tags
            .iter()
            .filter_map(|t| self.tags.get(t).and_then(|r| r.val.as_ref()).map(|d| ExportTag { color: d.color.clone(), name: d.name.clone() }))
            .collect();
        out.types = types
            .iter()
            .filter_map(|id| self.template(id))
            .map(|t| ExportType {
                check_passwords: t.check_passwords,
                fields: t.fields.iter().map(|f| ExportTypeField { key: f.key.clone(), kind: f.kind, label: f.label.clone() }).collect(),
                name: t.name.clone(),
            })
            .collect();
        Ok(out)
    }
}

/// Encode an export. `passphrase` is needed for [`ExportFormat::Encrypted`].
pub fn encode(file: &ExportFile, format: ExportFormat, passphrase: Option<&[u8]>, cost: KdfCost) -> Result<(Zeroizing<Vec<u8>>, ExportReport)> {
    let mut report = ExportReport { items: file.items.len(), dropped_fields: 0, formula_cells: 0 };
    let bytes = match format {
        ExportFormat::Json => Zeroizing::new(serde_json::to_vec_pretty(file).map_err(|e| Error::Format(e.to_string()))?),
        ExportFormat::Csv => {
            let mut rows = vec![CSV_COLUMNS.iter().map(|s| s.to_string()).collect::<Vec<_>>()];
            for i in &file.items {
                let mut row = vec![i.kind.clone(), i.title.clone()];
                for key in &CSV_COLUMNS[2..8] {
                    row.push(i.get(key).to_string());
                }
                row.push(i.tags.join(","));
                row.push(if i.archived { "yes".into() } else { String::new() });
                report.dropped_fields += i.fields.iter().filter(|f| !CSV_COLUMNS[2..8].contains(&f.key.as_str())).count();
                report.formula_cells += row.iter().filter(|c| c.starts_with(['=', '+', '-', '@', '\t', '\r'])).count();
                rows.push(row);
            }
            let out = Zeroizing::new(csv_write(&rows).into_bytes());
            for r in &mut rows {
                for c in r {
                    c.zeroize();
                }
            }
            out
        }
        ExportFormat::Encrypted => {
            let pass = passphrase.filter(|p| !p.is_empty()).ok_or_else(|| Error::invalid("an encrypted export needs a passphrase"))?;
            let plain = Zeroizing::new(encoding::to_canonical(file)?);
            let kdf = cost.with_new_salt();
            let key = crypto::argon2id(pass, &kdf.salt, &kdf)?;
            let sealed = Sealed { ct: crypto::seal(&key, SEALED_AAD, &plain), format: SEALED_FORMAT.into(), kdf, v: 1 };
            Zeroizing::new(encoding::to_canonical(&sealed)?)
        }
    };
    Ok((bytes, report))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sealed {
    #[serde(with = "b64_bytes")]
    ct: Vec<u8>,
    format: String,
    kdf: KdfParams,
    v: u32,
}

// ---------------------------------------------------------------------------
// Reading an import file

/// The source an import file was recognized as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Rootvault,
    RootvaultCsv,
    Bitwarden,
    BitwardenCsv,
    KeePassXml,
    KeePassCsv,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Rootvault => "Rootvault export",
            Source::RootvaultCsv => "Rootvault CSV",
            Source::Bitwarden => "Bitwarden JSON",
            Source::BitwardenCsv => "Bitwarden CSV",
            Source::KeePassXml => "KeePass XML",
            Source::KeePassCsv => "KeePassXC CSV",
        }
    }
}

/// Whether a file is an encrypted Rootvault container (the caller then asks for the
/// passphrase).
pub fn is_encrypted(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Value>(bytes).ok().and_then(|v| v.get("format").and_then(Value::as_str).map(|f| f == SEALED_FORMAT)).unwrap_or(false)
}

/// Read an import file in any supported format.
pub fn read(bytes: &[u8], passphrase: Option<&[u8]>) -> Result<(ExportFile, Source)> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Format("the file is not UTF-8 text".into()))?;
    let text = text.trim_start_matches('\u{feff}');
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        let v: Value = serde_json::from_str(text).map_err(|e| Error::Format(format!("not valid JSON: {e}")))?;
        return match v.get("format").and_then(Value::as_str) {
            Some(SEALED_FORMAT) => {
                let pass = passphrase.ok_or_else(|| Error::invalid("this export is encrypted; a passphrase is needed"))?;
                let sealed: Sealed = serde_json::from_value(v).map_err(|e| Error::Format(e.to_string()))?;
                if sealed.v != 1 {
                    return Err(Error::Format(format!("unsupported Rootvault container version {}", sealed.v)));
                }
                let key = crypto::argon2id(pass, &sealed.kdf.salt, &sealed.kdf)?;
                let plain = Zeroizing::new(crypto::open(&key, SEALED_AAD, &sealed.ct).map_err(|_| Error::WrongPassword)?);
                Ok((rootvault_json(&serde_json::from_slice(&plain).map_err(|e| Error::Format(e.to_string()))?)?, Source::Rootvault))
            }
            Some(FORMAT) => Ok((rootvault_json(&v)?, Source::Rootvault)),
            _ if v.get("items").is_some() => Ok((bitwarden_json(&v)?, Source::Bitwarden)),
            _ => Err(Error::Format("unknown JSON file: not a Rootvault or Bitwarden export".into())),
        };
    }
    if trimmed.starts_with('<') {
        return Ok((keepass_xml(text)?, Source::KeePassXml));
    }
    let rows = parse_csv(text)?;
    if let Some(header) = rows.first() {
        if rows.iter().skip(1).any(|row| row.len() != header.len()) {
            return Err(Error::Format("CSV row has the wrong number of columns".into()));
        }
    }
    let header: Vec<String> = rows.first().map(|h| h.iter().map(|c| c.trim().to_ascii_lowercase()).collect()).unwrap_or_default();
    if header.iter().collect::<BTreeSet<_>>().len() != header.len() {
        return Err(Error::Format("CSV has duplicate column names".into()));
    }
    let has = |c: &str| header.iter().any(|h| h == c);
    if has("login_password") || has("login_username") {
        Ok((bitwarden_csv(&header, &rows[1..]), Source::BitwardenCsv))
    } else if has("title") && has("password") && has("group") {
        Ok((keepass_csv(&header, &rows[1..]), Source::KeePassCsv))
    } else if has("type") && has("title") {
        Ok((rootvault_csv(&header, &rows[1..]), Source::RootvaultCsv))
    } else {
        Err(Error::Format("unknown file: expected a Rootvault, Bitwarden or KeePass export".into()))
    }
}

fn rootvault_json(v: &Value) -> Result<ExportFile> {
    let f: ExportFile = serde_json::from_value(v.clone()).map_err(|e| Error::Format(format!("damaged Rootvault export: {e}")))?;
    if f.v != 1 {
        return Err(Error::Format("unsupported Rootvault export version".into()));
    }
    Ok(f)
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn bitwarden_json(v: &Value) -> Result<ExportFile> {
    if v.get("encrypted").and_then(Value::as_bool) == Some(true) {
        return Err(Error::invalid("this Bitwarden export is encrypted; export again as unencrypted JSON (or CSV)"));
    }
    let folders: BTreeMap<&str, &str> =
        v.get("folders").and_then(Value::as_array).into_iter().flatten().map(|f| (s(f, "id"), s(f, "name"))).collect();
    let mut out = ExportFile { format: FORMAT.into(), v: 1, ..Default::default() };
    let items = v.get("items").and_then(Value::as_array).ok_or_else(|| Error::Format("Bitwarden items must be an array".into()))?;
    for it in items {
        if !it.is_object() {
            return Err(Error::Format("Bitwarden item must be an object".into()));
        }
        let kind = match it.get("type").and_then(Value::as_u64) {
            Some(1) => "login",
            Some(2) => "note",
            Some(3) => "card",
            Some(4) => "identity",
            Some(5) => "ssh_key",
            _ => "note",
        };
        let mut i = ExportItem { kind: kind.into(), title: s(it, "name").to_string(), ..Default::default() };
        if let Some(l) = it.get("login") {
            i.set("username", s(l, "username"));
            i.set("password", s(l, "password"));
            for u in l.get("uris").and_then(Value::as_array).into_iter().flatten() {
                i.set("url", s(u, "uri"));
            }
            i.set("totp", s(l, "totp"));
        }
        if let Some(c) = it.get("card") {
            i.set("cardholder", s(c, "cardholderName"));
            i.set("number", s(c, "number"));
            let (m, y) = (s(c, "expMonth"), s(c, "expYear"));
            if !m.is_empty() || !y.is_empty() {
                i.set("expiry", &format!("{:0>2}/{}", m, y.get(y.len().saturating_sub(2)..).unwrap_or(y)));
            }
            i.set("cvv", s(c, "code"));
        }
        if let Some(d) = it.get("identity") {
            for (from, to) in [("firstName", "first_name"), ("lastName", "last_name"), ("email", "email"), ("phone", "phone"), ("city", "city"), ("postalCode", "postal_code"), ("country", "country")] {
                i.set(to, s(d, from));
            }
            let addr: Vec<&str> = ["address1", "address2", "address3"].iter().map(|k| s(d, k)).filter(|a| !a.is_empty()).collect();
            i.set("address", &addr.join("\n"));
            for (from, label) in [("username", "Username"), ("company", "Company"), ("state", "State"), ("ssn", "Social security number"), ("passportNumber", "Passport number"), ("licenseNumber", "License number")] {
                i.custom(label, s(d, from), if from == "ssn" || from == "passportNumber" { FieldKind::Secret } else { FieldKind::Text });
            }
        }
        if let Some(k) = it.get("sshKey") {
            i.set("private_key", s(k, "privateKey"));
            i.set("public_key", s(k, "publicKey"));
            i.set("fingerprint", s(k, "keyFingerprint"));
        }
        i.set("notes", s(it, "notes"));
        for f in it.get("fields").and_then(Value::as_array).into_iter().flatten() {
            let kind = match f.get("type").and_then(Value::as_u64) {
                Some(1) => FieldKind::Secret,
                Some(2) => FieldKind::Bool,
                _ => FieldKind::Text,
            };
            i.custom(s(f, "name"), s(f, "value"), kind);
        }
        if let Some(folder) = it.get("folderId").and_then(Value::as_str).and_then(|id| folders.get(id)) {
            i.tags.push(clean_tag(folder));
        }
        if it.get("favorite").and_then(Value::as_bool) == Some(true) {
            i.tags.push("Favorite".into());
        }
        out.items.push(i);
    }
    Ok(out)
}

fn bitwarden_csv(header: &[String], rows: &[Vec<String>]) -> ExportFile {
    let col = |r: &Vec<String>, name: &str| header.iter().position(|h| h == name).and_then(|i| r.get(i)).cloned().unwrap_or_default();
    let mut out = ExportFile { format: FORMAT.into(), v: 1, ..Default::default() };
    for r in rows.iter().filter(|r| r.iter().any(|c| !c.is_empty())) {
        let kind = if col(r, "type") == "note" { "note" } else { "login" };
        let mut i = ExportItem { kind: kind.into(), title: col(r, "name"), ..Default::default() };
        i.set("username", &col(r, "login_username"));
        i.set("password", &col(r, "login_password"));
        for u in col(r, "login_uri").split(',') {
            i.set("url", u);
        }
        i.set("totp", &col(r, "login_totp"));
        i.set("notes", &col(r, "notes"));
        for line in col(r, "fields").lines() {
            if let Some((k, v)) = line.split_once(": ") {
                i.custom(k, v, FieldKind::Text);
            }
        }
        if !col(r, "folder").is_empty() {
            i.tags.push(clean_tag(&col(r, "folder")));
        }
        if col(r, "favorite") == "1" {
            i.tags.push("Favorite".into());
        }
        out.items.push(i);
    }
    out
}

fn keepass_csv(header: &[String], rows: &[Vec<String>]) -> ExportFile {
    let col = |r: &Vec<String>, name: &str| header.iter().position(|h| h == name).and_then(|i| r.get(i)).cloned().unwrap_or_default();
    let mut out = ExportFile { format: FORMAT.into(), v: 1, ..Default::default() };
    for r in rows.iter().filter(|r| r.iter().any(|c| !c.is_empty())) {
        // Like the XML import: entries in the recycle bin are not imported.
        if col(r, "group").split('/').any(|g| g.trim() == "Recycle Bin") {
            continue;
        }
        let mut i = ExportItem { kind: "login".into(), title: col(r, "title"), ..Default::default() };
        i.set("username", &col(r, "username"));
        i.set("password", &col(r, "password"));
        i.set("url", &col(r, "url"));
        i.set("totp", &col(r, "totp"));
        i.set("notes", &col(r, "notes"));
        if let Some(t) = keepass_group_tag(col(r, "group").split('/').map(str::to_string).collect()) {
            i.tags.push(t);
        }
        out.items.push(i);
    }
    out
}

fn rootvault_csv(header: &[String], rows: &[Vec<String>]) -> ExportFile {
    let col = |r: &Vec<String>, name: &str| header.iter().position(|h| h == name).and_then(|i| r.get(i)).cloned().unwrap_or_default();
    let mut out = ExportFile { format: FORMAT.into(), v: 1, ..Default::default() };
    for r in rows.iter().filter(|r| r.iter().any(|c| !c.is_empty())) {
        let kind = col(r, "type");
        let kind = templates::TEMPLATES.iter().find(|t| t.id == kind || t.name.eq_ignore_ascii_case(&kind)).map_or(kind.clone(), |t| t.id.to_string());
        let mut i = ExportItem { kind, title: col(r, "title"), ..Default::default() };
        for key in &CSV_COLUMNS[2..8] {
            let v = col(r, key);
            if templates::get(&i.kind).is_some_and(|t| t.fields.iter().any(|f| f.key == *key)) {
                i.set(key, &v);
            } else {
                let kind = if *key == "password" { FieldKind::Secret } else { FieldKind::Text };
                i.custom(&key[..1].to_uppercase().chars().chain(key[1..].chars()).collect::<String>(), &v, kind);
            }
        }
        i.tags = col(r, "tags").split(',').map(clean_tag).filter(|t| !t.is_empty()).collect();
        i.archived = matches!(col(r, "archived").to_ascii_lowercase().as_str(), "yes" | "true" | "1");
        out.items.push(i);
    }
    out
}

/// Tag names have no commas and at most 40 characters.
fn clean_tag(name: &str) -> String {
    name.replace(',', " ").trim().chars().take(40).collect::<String>().trim().to_string()
}

/// The innermost group of a KeePass path, without the root group and the recycle bin.
fn keepass_group_tag(path: Vec<String>) -> Option<String> {
    let path: Vec<String> = path.into_iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
    if path.len() < 2 {
        return None;
    }
    path.last().map(|g| clean_tag(g)).filter(|g| !g.is_empty())
}

fn keepass_xml(text: &str) -> Result<ExportFile> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(text);
    let mut out = ExportFile { format: FORMAT.into(), v: 1, ..Default::default() };
    let mut path: Vec<String> = Vec::new(); // element names
    let mut groups: Vec<String> = Vec::new(); // group names
    let mut entry: Option<Vec<(String, String, bool)>> = None;
    let mut in_history = 0usize;
    let (mut key, mut value, mut protected) = (String::new(), Zeroizing::new(String::new()), false);
    let mut root_seen = false;
    loop {
        match reader.read_event().map_err(|e| Error::Format(format!("not valid KeePass XML: {e}")))? {
            Event::Start(e) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                if path.is_empty() {
                    if root_seen || name != "KeePassFile" {
                        return Err(Error::Format("expected a single KeePassFile XML root".into()));
                    }
                    root_seen = true;
                }
                protected |= name == "Value" && e.attributes().try_fold(false, |found, attr| {
                    let attr = attr.map_err(|e| Error::Format(format!("not valid KeePass XML: {e}")))?;
                    Ok::<_, Error>(found || (attr.key.as_ref() == b"ProtectInMemory" && attr.value.as_ref() == b"True"))
                })?;
                match name.as_str() {
                    "Group" => groups.push(String::new()),
                    "Entry" if in_history == 0 => entry = Some(Vec::new()),
                    "History" => in_history += 1,
                    "String" => {
                        key.clear();
                        value.clear();
                        protected = false;
                    }
                    _ => {}
                }
                path.push(name);
            }
            ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)) => {
                let t: String = match ev {
                    Event::Text(t) => t.decode().map_err(|e| Error::Format(e.to_string()))?.into_owned(),
                    Event::CData(c) => String::from_utf8(c.into_inner().into_owned()).map_err(|e| Error::Format(e.to_string()))?,
                    Event::GeneralRef(r) => {
                        let name = String::from_utf8_lossy(r.as_ref()).into_owned();
                        let ch = match name.as_str() {
                            "amp" => Some('&'),
                            "lt" => Some('<'),
                            "gt" => Some('>'),
                            "quot" => Some('"'),
                            "apos" => Some('\''),
                            n => n
                                .strip_prefix("#x")
                                .map(|h| u32::from_str_radix(h, 16))
                                .or_else(|| n.strip_prefix('#').map(str::parse::<u32>))
                                .and_then(|v| v.ok())
                                .and_then(char::from_u32),
                        };
                        if name.starts_with('#') && ch.is_none() {
                            return Err(Error::Format("invalid XML character reference".into()));
                        }
                        ch.ok_or_else(|| Error::Format("unsupported named XML entity in KeePass file".into()))?.to_string()
                    }
                    _ => unreachable!(),
                };
                if path.is_empty() && !t.trim().is_empty() {
                    return Err(Error::Format("unexpected text outside KeePassFile".into()));
                }
                match (path.iter().rev().nth(1).map(String::as_str), path.last().map(String::as_str)) {
                    (Some("String"), Some("Key")) => key.push_str(&t),
                    (Some("String"), Some("Value")) => value.push_str(&t),
                    (Some("Group"), Some("Name")) if entry.is_none() => {
                        if let Some(g) = groups.last_mut() {
                            g.push_str(&t);
                        }
                    }
                    _ => {}
                }
            }
            Event::End(e) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                path.pop();
                match name.as_str() {
                    "Group" => {
                        groups.pop();
                    }
                    "History" => in_history = in_history.saturating_sub(1),
                    "String" if in_history == 0 => {
                        if let Some(en) = entry.as_mut() {
                            en.push((std::mem::take(&mut key), value.to_string(), protected));
                        }
                    }
                    "Entry" if in_history == 0 => {
                        let Some(en) = entry.take() else { continue };
                        if groups.iter().any(|g| g == "Recycle Bin") {
                            continue;
                        }
                        let mut i = ExportItem { kind: "login".into(), ..Default::default() };
                        for (k, v, prot) in &en {
                            match k.as_str() {
                                "Title" => i.title = v.clone(),
                                "UserName" => i.set("username", v),
                                "Password" => i.set("password", v),
                                "URL" => i.set("url", v),
                                "Notes" => i.set("notes", v),
                                "otp" | "TOTP Seed" => i.set("totp", v),
                                _ => i.custom(k, v, if *prot { FieldKind::Secret } else { FieldKind::Text }),
                            }
                        }
                        if let Some(t) = keepass_group_tag(groups.clone()) {
                            i.tags.push(t);
                        }
                        out.items.push(i);
                    }
                    _ => {}
                }
            }
            Event::Empty(e) if path.is_empty() => {
                if root_seen || e.name().as_ref() != b"KeePassFile" {
                    return Err(Error::Format("expected a single KeePassFile XML root".into()));
                }
                root_seen = true;
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !root_seen || !path.is_empty() {
        return Err(Error::Format("incomplete KeePass XML".into()));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Import into a vault

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub added: usize,
    /// Items equal to one already in the vault.
    pub duplicates: usize,
    pub new_tags: usize,
    pub new_types: usize,
    /// Values that could not be stored as given (e.g. an invalid one-time code), kept as
    /// text fields instead.
    pub adjusted: usize,
}

/// Compare the stored field identities and values after applying import conversions.
fn signature(item: &Item, template: &templates::TemplateInfo) -> Result<[u8; 32]> {
    let mut fields: Vec<_> = item.live_fields().into_iter().map(|(key, field)| {
        let template_key = template.field(key).map(|_| key);
        (template_key, field.label.as_str(), field.kind, field.value.as_str())
    }).collect();
    fields.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    serde_json::to_writer(&mut hasher, &(&item.template, &item.title.val, fields)).map_err(|e| Error::Format(e.to_string()))?;
    Ok(*hasher.finalize().as_bytes())
}

impl VaultState {
    pub fn import(&mut self, clock: &mut Clock, file: &ExportFile) -> Result<ImportReport> {
        self.edit_batch(clock, |st, clock| st.apply_import(clock, file))
    }

    fn apply_import(&mut self, clock: &mut Clock, file: &ExportFile) -> Result<ImportReport> {
        let mut report = ImportReport::default();
        let mut existing = BTreeSet::new();
        let mut template_info = BTreeMap::new();
        for item in self.items.values().filter(|i| !i.is_trashed()) {
            let info = template_info.entry(item.template.clone()).or_insert_with(|| self.template(&item.template));
            if let Some(info) = info {
                existing.insert(signature(item, info)?);
            }
        }
        for t in &file.tags {
            if self.tag_by_name(&t.name).is_none() && !t.name.trim().is_empty() {
                let color = if crate::model::is_valid_color(&t.color) { t.color.clone() } else { self.next_tag_color().to_string() };
                self.add_tag(clock, &t.name, &color)?;
                report.new_tags += 1;
            }
        }
        for item in &file.items {
            // The type: built-in id, else a custom type by name (created when missing).
            let template = if templates::get(&item.kind).is_some() {
                item.kind.clone()
            } else if let Ok(t) = self.resolve_template(&item.kind) {
                t.id
            } else {
                let def = file.types.iter().find(|t| t.name.eq_ignore_ascii_case(&item.kind));
                let mut fields: Vec<(Option<String>, String, FieldKind)> =
                    def.map(|d| d.fields.iter().map(|f| (Some(f.key.clone()), f.label.clone(), f.kind)).collect()).unwrap_or_default();
                if fields.is_empty() {
                    // No definition (a CSV row): the type gets the fields of this item.
                    fields = item.fields.iter().filter(|f| !f.key.is_empty()).take(50).map(|f| (Some(f.key.clone()), f.label.clone(), f.kind)).collect();
                }
                if fields.is_empty() {
                    fields.push((None, "Notes".into(), FieldKind::Multiline));
                }
                let name = if item.kind.trim().is_empty() { "Imported".to_string() } else { item.kind.clone() };
                match self.resolve_template(&name) {
                    Ok(t) => t.id,
                    Err(_) => {
                        report.new_types += 1;
                        let id = self.add_template(clock, &name, &fields)?;
                        self.set_type_check(clock, &id, def.is_none_or(|d| d.check_passwords))?;
                        id
                    }
                }
            };
            let title = if item.title.trim().is_empty() {
                item.fields.iter().find(|f| f.key == "url").and_then(|f| crate::ops::title_from_url(&f.value)).unwrap_or_else(|| "Untitled".into())
            } else {
                item.title.clone()
            };
            let info = self.template(&template).ok_or_else(|| Error::invalid("unknown imported item type"))?;
            let mut imported = Item::new(&template, &title, clock.last);
            let mut seen_keys = BTreeSet::new();
            let mut adjusted = 0;
            for f in &item.fields {
                let bound = (!f.key.is_empty()).then(|| info.field(&f.key)).flatten();
                if let Some((_, def)) = bound
                    && !seen_keys.insert(def.key.as_str())
                {
                    return Err(Error::Format("repeated template field in imported item".into()));
                }
                let invalid_totp = f.kind == FieldKind::Totp && !f.value.is_empty() && crate::totp::Totp::parse(&f.value).is_err();
                let (bound, label, kind) = if invalid_totp {
                    adjusted += 1;
                    (None, format!("{} (as imported)", f.label), FieldKind::Secret)
                } else {
                    (bound, f.label.clone(), f.kind)
                };
                let (key, order) = match bound {
                    Some((index, def)) => (def.key.clone(), index as u32),
                    None => {
                        if label.trim().is_empty() {
                            return Err(Error::Format("imported custom field has no label".into()));
                        }
                        let slug: String = label.to_lowercase().chars().map(|c| if c.is_alphanumeric() { c } else { '_' }).collect();
                        let base = format!("c_{}", slug.trim_matches('_'));
                        let base = if base == "c_" { "c_field".to_string() } else { base };
                        let mut key = base.clone();
                        let mut suffix = 2;
                        while imported.fields.contains_key(&key) || info.field(&key).is_some() {
                            key = format!("{base}_{suffix}");
                            suffix += 1;
                        }
                        (key, templates::CUSTOM_ORDER_BASE + imported.fields.len() as u32)
                    }
                };
                imported.set_field(&key, Field { label, kind, order, value: f.value.clone() }, clock.last);
            }
            let sig = signature(&imported, &info)?;
            if !existing.insert(sig) {
                report.duplicates += 1;
                continue;
            }
            let id = self.add_item(clock, &template, "Untitled")?;
            let stored = self.items.get_mut(&id).unwrap();
            stored.title.val = title;
            stored.fields = imported.fields;
            for field in stored.fields.values_mut() {
                field.hlc = clock.last;
            }
            let mut tags: Vec<String> = Vec::new();
            for t in item.tags.iter().map(|t| clean_tag(t)).filter(|t| !t.is_empty()) {
                if self.tag_by_name(&t).is_none() {
                    let color = self.next_tag_color().to_string();
                    self.add_tag(clock, &t, &color)?;
                    report.new_tags += 1;
                }
                tags.push(t);
            }
            if !tags.is_empty() {
                self.set_item_tags(clock, &id, &tags)?;
            }
            if item.archived {
                self.set_archived(clock, &id, true)?;
            }
            report.added += 1;
            report.adjusted += adjusted;
        }
        Ok(report)
    }
}

// ---------------------------------------------------------------------------
// Files

/// Write an export file: never overwrites an existing file; owner-only (0600) on Unix,
/// because plaintext exports hold every secret.
pub fn write_file(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => Error::Exists(path.display().to_string()),
        _ => Error::from(e),
    })?;
    let r = f.write_all(bytes).and_then(|()| f.sync_all());
    if let Err(e) = r {
        drop(f);
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CSV (RFC 4180)

pub fn csv_parse(text: &str) -> Vec<Vec<String>> {
    parse_csv(text).unwrap_or_default()
}

fn parse_csv(text: &str) -> Result<Vec<Vec<String>>> {
    #[derive(PartialEq)]
    enum Cell {
        Start,
        Unquoted,
        Quoted,
        Closed,
    }
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut state = Cell::Start;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (&state, c) {
            (Cell::Quoted, '"') if chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
            }
            (Cell::Quoted, '"') => state = Cell::Closed,
            (Cell::Quoted, c) => cell.push(c),
            (Cell::Start, '"') => state = Cell::Quoted,
            (_, ',') => {
                row.push(std::mem::take(&mut cell));
                state = Cell::Start;
            }
            (_, '\r' | '\n') => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                if state != Cell::Start || !row.is_empty() {
                    row.push(std::mem::take(&mut cell));
                    rows.push(std::mem::take(&mut row));
                }
                state = Cell::Start;
            }
            (Cell::Closed, _) | (_, '"') => return Err(Error::Format("misplaced quote in CSV".into())),
            (_, c) => {
                state = Cell::Unquoted;
                cell.push(c);
            }
        }
    }
    if state == Cell::Quoted {
        return Err(Error::Format("unterminated quoted CSV field".into()));
    }
    if state != Cell::Start || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    Ok(rows)
}

pub fn csv_write(rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    for r in rows {
        let cells: Vec<String> = r
            .iter()
            .map(|c| if c.contains([',', '"', '\n', '\r']) || c.starts_with([' ', '=', '+', '-', '@']) { format!("\"{}\"", c.replace('"', "\"\"")) } else { c.clone() })
            .collect();
        out.push_str(&cells.join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests;
