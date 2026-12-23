//! Secret references `rv://[TAG/]ITEM/FIELD` and template injection (design.md §13).

use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::model::{FieldKind, Item, VaultState, eq_fold};
use crate::totp::Totp;

pub const SCHEME: &str = "rv://";

/// Characters escaped in a reference segment: the separators and what would end a
/// template placeholder.
const SEGMENT: &AsciiSet = &CONTROLS.add(b'%').add(b'/').add(b'?').add(b'#').add(b'{').add(b'}').add(b'"').add(b'\'');

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    pub tag: Option<String>,
    /// Item title or id prefix (at least 4 characters).
    pub item: String,
    /// Field key or label.
    pub field: String,
}

impl Reference {
    pub fn parse(s: &str) -> Result<Reference> {
        let s = s.trim();
        let rest = s.strip_prefix(SCHEME).ok_or_else(|| Error::invalid(format!("a secret reference starts with {SCHEME}")))?;
        let parts: Vec<String> = rest
            .split('/')
            .map(|p| percent_decode_str(p).decode_utf8().map(|c| c.trim().to_string()).map_err(|_| Error::invalid("a secret reference must be UTF-8")))
            .collect::<Result<_>>()?;
        let bad = || Error::invalid(format!("{s:?} is not a secret reference: use {SCHEME}ITEM/FIELD or {SCHEME}TAG/ITEM/FIELD"));
        if parts.iter().any(String::is_empty) {
            return Err(bad());
        }
        match parts.as_slice() {
            [item, field] => Ok(Reference { tag: None, item: item.clone(), field: field.clone() }),
            [tag, item, field] => Ok(Reference { tag: Some(tag.clone()), item: item.clone(), field: field.clone() }),
            _ => Err(bad()),
        }
    }
}

impl std::fmt::Display for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let enc = |s: &str| utf8_percent_encode(s, SEGMENT).to_string();
        f.write_str(SCHEME)?;
        if let Some(t) = &self.tag {
            write!(f, "{}/", enc(t))?;
        }
        write!(f, "{}/{}", enc(&self.item), enc(&self.field))
    }
}

impl VaultState {
    fn ref_candidates<'a>(&'a self, tag: Option<&str>, item: &str) -> Result<Vec<(&'a str, &'a Item)>> {
        let tid = match tag {
            Some(t) => Some(self.tag_by_name(t).ok_or_else(|| Error::NotFound(format!("no tag {t:?}")))?.to_string()),
            None => None,
        };
        let live = || self.items.iter().filter(|(_, i)| !i.is_trashed()).filter(|(_, i)| tid.as_ref().is_none_or(|t| i.tags.val.contains(t)));
        if item.len() >= 4 && item.chars().all(|c| c.is_ascii_hexdigit()) {
            let lower = item.to_ascii_lowercase();
            let by_id: Vec<_> = live().filter(|(id, _)| id.starts_with(&lower)).map(|(id, i)| (id.as_str(), i)).collect();
            if by_id.len() == 1 {
                return Ok(by_id);
            }
        }
        Ok(live().filter(|(_, i)| eq_fold(&i.title.val, item)).map(|(id, i)| (id.as_str(), i)).collect())
    }

    /// The value a reference points to; a one-time code field gives the current code.
    pub fn resolve_ref(&self, r: &Reference, now_secs: u64) -> Result<Zeroizing<String>> {
        let hits = self.ref_candidates(r.tag.as_deref(), &r.item)?;
        let (id, item) = match hits.as_slice() {
            [one] => *one,
            [] => return Err(Error::NotFound(format!("{r}: no item {:?}", r.item))),
            _ => {
                return Err(Error::invalid(format!("{r}: {} items are titled {:?}; add a tag ({SCHEME}TAG/ITEM/FIELD) or use the item id", hits.len(), r.item)));
            }
        };
        let key = self.field_key(id, &r.field)?;
        let f = item.field(&key).ok_or_else(|| Error::NotFound(format!("{r}: {:?} has no field {:?}", item.title.val, r.field)))?;
        if f.kind == FieldKind::Totp {
            return Ok(Zeroizing::new(Totp::parse(&f.value)?.code_at(now_secs)));
        }
        Ok(Zeroizing::new(f.value.clone()))
    }

    /// A reference to a field that resolves to it today: the title, with the first tag
    /// that makes it unique, or the id; the template key or the field label.
    pub fn reference(&self, id: &str, key: &str) -> Result<Reference> {
        let item = self.item(id)?;
        let f = item.field(key).ok_or_else(|| Error::NotFound(format!("no field {key:?}")))?;
        let unique = |tag: Option<&str>, name: &str| self.ref_candidates(tag, name).is_ok_and(|h| h.len() == 1 && h[0].0 == id);
        let title = item.title.val.trim();
        let (tag, name) = if !title.is_empty() && unique(None, title) {
            (None, title.to_string())
        } else if let Some(t) = item.tags.val.iter().filter_map(|t| self.tag_name(t)).find(|t| !title.is_empty() && unique(Some(t), title)) {
            (Some(t.to_string()), title.to_string())
        } else {
            (None, id.chars().take(12).collect())
        };
        let builtin = self.template(&item.template).is_some_and(|t| t.fields.iter().any(|tf| tf.key == key));
        let label_unique = item.live_fields().iter().filter(|(_, g)| eq_fold(&g.label, &f.label)).count() == 1;
        let field = if builtin || !label_unique || self.field_key(id, f.label.trim()).as_deref().ok() != Some(key) { key.to_string() } else { f.label.trim().to_string() };
        Ok(Reference { tag, item: name, field })
    }
}

/// Replace every `{{ rv://… }}` in `template` with the value of the reference.
pub fn render(template: &str, resolve: &mut dyn FnMut(&Reference) -> Result<Zeroizing<String>>) -> Result<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(template.len()));
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else { break };
        let inner = after[..end].trim();
        if !inner.starts_with(SCHEME) {
            out.push_str(&rest[..start + 2]);
            rest = after;
            continue;
        }
        out.push_str(&rest[..start]);
        out.push_str(&resolve(&Reference::parse(inner)?)?);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// The value for an environment variable: a whole `rv://` reference, or text with
/// `{{ rv://… }}` placeholders. `None` when the value holds no reference.
pub fn env_value(value: &str, resolve: &mut dyn FnMut(&Reference) -> Result<Zeroizing<String>>) -> Result<Option<Zeroizing<String>>> {
    if value.trim().starts_with(SCHEME) {
        return resolve(&Reference::parse(value)?).map(Some);
    }
    if value.contains("{{") && value.contains(SCHEME) {
        return render(value, resolve).map(Some);
    }
    Ok(None)
}

/// Parse a dotenv-style file: `NAME=VALUE` lines, `#` comments, optional `export `,
/// values optionally in single or double quotes.
pub fn parse_env_file(text: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let l = l.strip_prefix("export ").unwrap_or(l);
        let (k, v) = l.split_once('=').ok_or_else(|| Error::invalid(format!("line {}: expected NAME=VALUE", n + 1)))?;
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || k.starts_with(|c: char| c.is_ascii_digit()) {
            return Err(Error::invalid(format!("line {}: {k:?} is not a variable name", n + 1)));
        }
        let v = v.trim();
        let v = if v.len() >= 2 && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\''))) { &v[1..v.len() - 1] } else { v };
        out.push((k.to_string(), v.to_string()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hlc::{Clock, Hlc};
    use crate::model::Field;

    fn setup() -> (VaultState, String, String, String) {
        let mut c = Clock::new([1; 8], Hlc::ZERO);
        let mut st = VaultState::empty("a", Hlc::ZERO);
        let mut add = |st: &mut VaultState, title: &str, pw: &str, tag: Option<&str>| {
            let id = st.add_item(&mut c, "login", title).unwrap();
            let h = c.tick();
            let item = st.items.get_mut(&id).unwrap();
            item.set_field("password", Field { kind: FieldKind::Secret, label: "Password".into(), order: 2, value: pw.into() }, h);
            let h = c.tick();
            item.set_field("c_db_host", Field { kind: FieldKind::Text, label: "DB host".into(), order: 9, value: format!("{title}.example") }, h);
            if let Some(t) = tag {
                let tid = match st.tag_by_name(t) {
                    Some(id) => id.to_string(),
                    None => st.add_tag(&mut c, t, "blue").unwrap(),
                };
                let h = c.tick();
                st.items.get_mut(&id).unwrap().tags.set(vec![tid], h);
            }
            id
        };
        let gh = add(&mut st, "GitHub", "gh-pw", None);
        let prod = add(&mut st, "Database", "prod-pw", Some("prod"));
        let staging = add(&mut st, "Database", "staging-pw", Some("staging"));
        (st, gh, prod, staging)
    }

    #[test]
    fn parse_print_and_resolve() {
        let (st, gh, prod, _) = setup();
        let r = Reference::parse("rv://GitHub/password").unwrap();
        assert_eq!(*st.resolve_ref(&r, 0).unwrap(), "gh-pw");
        assert_eq!(*st.resolve_ref(&Reference::parse("rv://github/DB host").unwrap(), 0).unwrap(), "GitHub.example");
        assert_eq!(*st.resolve_ref(&Reference::parse("rv://prod/Database/password").unwrap(), 0).unwrap(), "prod-pw");
        let e = st.resolve_ref(&Reference::parse("rv://Database/password").unwrap(), 0).unwrap_err();
        assert!(e.to_string().contains("add a tag"), "{e}");
        assert!(st.resolve_ref(&Reference::parse(&format!("rv://{}/password", &gh[..8])).unwrap(), 0).is_ok());
        assert!(Reference::parse("rv://only-one").is_err());
        assert!(Reference::parse("https://x/y").is_err());
        assert!(Reference::parse("rv://a//b").is_err());

        // Built references resolve back, with the tag when the title is shared.
        assert_eq!(st.reference(&gh, "password").unwrap().to_string(), "rv://GitHub/password");
        assert_eq!(st.reference(&gh, "c_db_host").unwrap().to_string(), "rv://GitHub/DB host");
        let r = st.reference(&prod, "password").unwrap();
        assert_eq!(r.to_string(), "rv://prod/Database/password");
        assert_eq!(*st.resolve_ref(&Reference::parse(&r.to_string()).unwrap(), 0).unwrap(), "prod-pw");
        let odd = Reference { tag: None, item: "a/b {x}".into(), field: "p".into() };
        assert_eq!(Reference::parse(&odd.to_string()).unwrap(), odd);
    }

    #[test]
    fn generated_reference_avoids_another_fields_key() {
        let (mut st, id, ..) = setup();
        let mut clock = Clock::new([2; 8], st.max_hlc());
        st.items.get_mut(&id).unwrap().set_field(
            "c_secondary",
            Field { kind: FieldKind::Text, label: "c_db_host".into(), order: 10, value: "secondary".into() },
            clock.tick(),
        );
        let reference = st.reference(&id, "c_secondary").unwrap();
        assert_eq!(*st.resolve_ref(&reference, 0).unwrap(), "secondary");
    }

    #[test]
    fn templates_and_env() {
        let (st, ..) = setup();
        let mut res = |r: &Reference| st.resolve_ref(r, 0);
        let out = render("user=me\npass={{ rv://GitHub/password }}\nkeep={{ other }}\n", &mut res).unwrap();
        assert_eq!(*out, "user=me\npass=gh-pw\nkeep={{ other }}\n");
        assert!(render("x={{ rv://Nope/password }}", &mut res).is_err());
        assert_eq!(env_value("rv://staging/Database/password", &mut res).unwrap().as_deref().map(|s| s.as_str()), Some("staging-pw"));
        assert_eq!(env_value("postgres://u:{{rv://prod/Database/password}}@h/db", &mut res).unwrap().as_deref().map(|s| s.as_str()), Some("postgres://u:prod-pw@h/db"));
        assert!(env_value("plain", &mut res).unwrap().is_none());
        let env = parse_env_file("# c\nexport A=rv://GitHub/password\nB = \"two words\"\n\nC='x'\n").unwrap();
        assert_eq!(env, vec![("A".into(), "rv://GitHub/password".into()), ("B".into(), "two words".into()), ("C".into(), "x".into())]);
        assert!(parse_env_file("1A=x").is_err());
    }
}
