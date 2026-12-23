//! Canonical JSON encoding (format.md §1) and serde helpers for binary values.

use serde::{Serialize, de::DeserializeOwned};

use crate::error::{Error, Result};

/// Largest integer allowed in canonical JSON (2^53 - 1).
pub const MAX_INT: u64 = (1 << 53) - 1;

/// Encode a value as canonical JSON: sorted keys, no whitespace, integers only.
pub fn to_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let v = serde_json::to_value(value).map_err(|e| Error::Format(e.to_string()))?;
    check_value(&v)?;
    // serde_json::Value uses a BTreeMap (no `preserve_order` feature), so keys are sorted.
    serde_json::to_vec(&v).map_err(|e| Error::Format(e.to_string()))
}

/// Decode canonical JSON strictly: the bytes must be exactly the canonical encoding
/// of the decoded value.
pub fn from_canonical<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let v: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| Error::Format(e.to_string()))?;
    check_value(&v)?;
    let reencoded = serde_json::to_vec(&v).map_err(|e| Error::Format(e.to_string()))?;
    if reencoded != bytes {
        return Err(Error::Format("not canonical JSON".into()));
    }
    let t: T = serde_json::from_value(v).map_err(|e| Error::Format(e.to_string()))?;
    // Guards against lossy decoding (e.g. fields the type silently drops).
    if to_canonical(&t)? != bytes {
        return Err(Error::Format("non-canonical field encoding".into()));
    }
    Ok(t)
}

/// Decode an encrypted payload: JSON followed by optional space padding. No canonical check.
pub fn from_padded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|e| Error::Format(e.to_string()))
}

/// Encode a value as JSON padded with spaces to a multiple of `block`.
pub fn to_padded<T: Serialize>(value: &T, block: usize) -> Result<Vec<u8>> {
    let mut out = to_canonical(value)?;
    let target = out.len().div_ceil(block).max(1) * block;
    out.resize(target, b' ');
    Ok(out)
}

pub(crate) fn check_value(v: &serde_json::Value) -> Result<()> {
    use serde_json::Value;
    match v {
        Value::Null => Err(Error::Format("null is not allowed".into())),
        Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(n) => match n.as_u64() {
            Some(i) if i <= MAX_INT => Ok(()),
            _ => Err(Error::Format("only non-negative integers below 2^53 are allowed".into())),
        },
        Value::Array(a) => a.iter().try_for_each(check_value),
        Value::Object(o) => o.values().try_for_each(check_value),
    }
}

pub fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let out = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| Error::Format(format!("base64: {e}")))?;
    // Reject non-canonical base64 (trailing bits set).
    if b64(&out) != s {
        return Err(Error::Format("non-canonical base64".into()));
    }
    Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

pub fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(Error::Format("odd hex length".into()));
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::Format("invalid hex (lowercase required)".into())),
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Ok((nib(p[0])? << 4) | nib(p[1])?))
        .collect()
}

/// Serde adapter: `Vec<u8>` as base64url without padding.
pub mod b64_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::b64(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        super::unb64(&s).map_err(serde::de::Error::custom)
    }
}

/// Serde adapter: fixed-size arrays as base64url.
pub mod b64_array {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::b64(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
        d: D,
    ) -> Result<[u8; N], D::Error> {
        let s = String::deserialize(d)?;
        let v = super::unb64(&s).map_err(serde::de::Error::custom)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom(format!("expected {N} bytes")))
    }
}

/// Serde adapter: `Vec<Vec<u8>>` as a list of base64url strings.
pub mod b64_list {
    use serde::{Deserialize, Deserializer, Serializer, ser::SerializeSeq};

    pub fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(Some(v.len()))?;
        for item in v {
            seq.serialize_element(&super::b64(item))?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        let v = Vec::<String>::deserialize(d)?;
        v.iter()
            .map(|s| super::unb64(s).map_err(serde::de::Error::custom))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct T {
        z: u64,
        a: String,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        o: Option<u64>,
    }

    #[test]
    fn canonical_roundtrip_and_sorted_keys() {
        let t = T { z: 1, a: "é\n".into(), o: None };
        let bytes = to_canonical(&t).unwrap();
        assert_eq!(bytes, "{\"a\":\"é\\n\",\"z\":1}".as_bytes());
        assert_eq!(from_canonical::<T>(&bytes).unwrap(), t);
    }

    #[test]
    fn rejects_non_canonical() {
        for bad in [
            &b"{\"z\":1,\"a\":\"x\"}"[..],         // unsorted
            b"{\"a\":\"x\", \"z\":1}",            // whitespace
            b"{\"a\":\"\\u00e9\",\"z\":1}",       // needless escape
            b"{\"a\":\"x\",\"a\":\"y\",\"z\":1}", // duplicate key
            b"{\"a\":\"x\",\"o\":null,\"z\":1}",  // null
            b"{\"a\":\"x\",\"z\":1.0}",           // float
            b"{\"a\":\"x\",\"q\":1,\"z\":1}",     // unknown field
            b"{\"a\":\"x\",\"z\":9007199254740992}",
            b"{\"a\":\"x\",\"z\":-1}",          // negative
            b"{\"a\":\"x\",\"z\":01}",          // leading zero
            b"{\"a\":\"x\",\"z\":1}x",          // trailing data
            b"{\"a\":\"x\",\"z\":1}{}",         // second value
            b"{\"a\":\"x\",\"z\":1}\n",        // trailing newline
            b"",
        ] {
            assert!(from_canonical::<T>(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn padding_roundtrip() {
        let t = T { z: 5, a: "x".into(), o: Some(3) };
        let p = to_padded(&t, 64).unwrap();
        assert_eq!(p.len(), 64);
        assert_eq!(from_padded::<T>(&p).unwrap(), t);
    }

    #[test]
    fn base64_and_hex() {
        assert_eq!(unb64(&b64(b"\x00\xffab")).unwrap(), b"\x00\xffab");
        assert!(unb64("AB").is_err()); // trailing bits set
        assert_eq!(hex(&[0xab, 0x01]), "ab01");
        assert_eq!(unhex("ab01").unwrap(), vec![0xab, 0x01]);
        assert!(unhex("AB01").is_err());
    }
}
