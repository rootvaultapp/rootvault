//! TOTP codes (RFC 6238) from `otpauth://` URIs or raw base32 secrets.

use hmac::{Hmac, KeyInit, Mac};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub issuer: Option<String>,
    pub label: Option<String>,
}

impl Totp {
    /// Parse an `otpauth://totp/...` URI or a bare base32 secret.
    pub fn parse(input: &str) -> Result<Totp> {
        Self::parse_input(input, false)
    }

    /// Reject incomplete Base32 for newly entered secrets. Stored values keep
    /// the historical decoding rules so existing authenticators remain usable.
    pub(crate) fn parse_new(input: &str) -> Result<Totp> {
        Self::parse_input(input, true)
    }

    fn parse_input(input: &str, check_tail: bool) -> Result<Totp> {
        let input = input.trim();
        let mut t = Totp {
            secret: Zeroizing::new(Vec::new()),
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            label: None,
        };
        // Scheme and type are case-insensitive ("otpauth://TOTP/..." is common).
        let Some(rest) = strip_prefix_ci(input, "otpauth://") else {
            t.secret = base32_decode(input, check_tail)?;
            return t.validated();
        };
        let rest = strip_prefix_ci(rest, "totp/").ok_or_else(|| Error::invalid("only otpauth://totp URIs are supported"))?;
        let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
        if !label.is_empty() {
            t.label = Some(percent_decode(label)?);
        }
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode(k).ok();
            let value = Zeroizing::new(percent_decode(v)?);
            match key.as_deref().unwrap_or(k).to_ascii_lowercase().as_str() {
                "secret" => t.secret = base32_decode(&value, check_tail)?,
                "issuer" => t.issuer = Some(value.to_string()),
                "algorithm" => {
                    t.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(Error::invalid("unsupported TOTP algorithm")),
                    }
                }
                "digits" => {
                    t.digits = value.parse().map_err(|_| Error::invalid("invalid digits"))?
                }
                "period" => {
                    t.period = value.parse().map_err(|_| Error::invalid("invalid period"))?
                }
                _ => {}
            }
        }
        t.validated()
    }

    fn validated(self) -> Result<Totp> {
        if self.secret.is_empty() {
            return Err(Error::invalid("TOTP secret is empty"));
        }
        if !(6..=10).contains(&self.digits) {
            return Err(Error::invalid("TOTP digits must be between 6 and 10"));
        }
        if self.period == 0 || self.period > 3600 {
            return Err(Error::invalid("TOTP period out of range"));
        }
        Ok(self)
    }

    pub fn code_at(&self, unix_secs: u64) -> String {
        let counter = (unix_secs / self.period).to_be_bytes();
        let mac = hmac_sha(self.algorithm, &self.secret, &counter);
        let offset = (mac[mac.len() - 1] & 0x0f) as usize;
        let bin = u32::from_be_bytes(mac[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
        let code = u64::from(bin) % 10u64.pow(self.digits);
        format!("{code:0width$}", width = self.digits as usize)
    }

    /// Current code and seconds until it changes.
    pub fn now(&self) -> (String, u64) {
        let secs = crate::hlc::now_millis() / 1000;
        (self.code_at(secs), self.period - secs % self.period)
    }
}

macro_rules! hmac_with {
    ($d:ty, $key:expr, $msg:expr) => {{
        let mut m = <Hmac<$d> as KeyInit>::new_from_slice($key).expect("HMAC accepts any key length");
        m.update($msg);
        m.finalize().into_bytes().to_vec()
    }};
}

fn hmac_sha(alg: Algorithm, key: &[u8], msg: &[u8]) -> Vec<u8> {
    match alg {
        Algorithm::Sha1 => hmac_with!(sha1::Sha1, key, msg),
        Algorithm::Sha256 => hmac_with!(sha2::Sha256, key, msg),
        Algorithm::Sha512 => hmac_with!(sha2::Sha512, key, msg),
    }
}

fn base32_decode(s: &str, check_tail: bool) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    let (mut buf, mut bits) = (0u64, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=' && *c != '-') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u64 - 'A' as u64,
            c @ '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return Err(Error::invalid("TOTP secret is not valid base32")),
        };
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    if check_tail && (bits >= 5 || buf != 0) {
        return Err(Error::invalid("TOTP secret has an incomplete Base32 ending"));
    }
    Ok(out)
}

fn percent_decode(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len() {
                    return Err(Error::invalid("invalid percent escape"));
                }
                let hex = |c: u8| char::from(c).to_digit(16).map(|d| d as u8);
                let (Some(high), Some(low)) = (hex(b[i + 1]), hex(b[i + 2])) else {
                    return Err(Error::invalid("invalid percent escape"));
                };
                out.push(high * 16 + low);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| Error::invalid("invalid UTF-8 in URI"))
}


fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len()).filter(|h| h.eq_ignore_ascii_case(prefix)).map(|_| &s[prefix.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_b32(raw: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0);
        for &b in raw {
            buf = (buf << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(A[((buf >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    #[test]
    fn parameter_boundaries() {
        let uri = |q: &str| Totp::parse(&format!("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&{q}"));
        for ok in ["digits=6", "digits=10", "period=1", "period=3600"] {
            assert!(uri(ok).is_ok(), "{ok}");
        }
        for bad in ["digits=5", "digits=11", "digits=x", "period=0", "period=3601", "period=18446744073709551616", "period=-1", "algorithm=MD5"] {
            assert!(uri(bad).is_err(), "{bad}");
        }
        assert!(Totp::parse("otpauth://totp/x?digits=6").is_err(), "missing secret");
        assert!(Totp::parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(Totp::parse("OTPAUTH://TOTP/x?secret=JBSWY3DPEHPK3PXP").is_ok(), "scheme and type ignore case");
        assert!(Totp::parse("otpauth://tötp/x?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(Totp::parse("not base32!").is_err());
    }

    #[test]
    fn rfc6238_vectors() {
        let s1 = secret_b32(b"12345678901234567890");
        let s256 = secret_b32(b"12345678901234567890123456789012");
        let s512 = secret_b32(b"1234567890123456789012345678901234567890123456789012345678901234");
        let cases = [
            (59u64, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (t, c1, c256, c512) in cases {
            let u = |s: &str, a: &str| format!("otpauth://totp/x?secret={s}&digits=8&algorithm={a}");
            assert_eq!(Totp::parse(&u(&s1, "SHA1")).unwrap().code_at(t), c1);
            assert_eq!(Totp::parse(&u(&s256, "SHA256")).unwrap().code_at(t), c256);
            assert_eq!(Totp::parse(&u(&s512, "SHA512")).unwrap().code_at(t), c512);
        }
    }

    #[test]
    fn legacy_secret_spellings_and_encoded_query_keys() {
        let expected = Totp::parse("JBSWY3DPEHPK3PXP").unwrap().code_at(59);
        for input in [
            "jbsw-y3dp ehpk-3pxp==",
            "JBSWY3DPEHPK3PXP7",
            "otpauth://totp/demo?s%65cret=%4ABS W-Y3DP EHPK3PXP%3D&vendor=custom",
        ] {
            assert_eq!(Totp::parse(input).unwrap().code_at(59), expected);
        }
        assert!(Totp::parse_new("JBSWY3DPEHPK3PXP7").is_err());
        assert!(Totp::parse_new("MY======").is_ok());
        assert!(Totp::parse_new("MZ").is_err());
        assert!(Totp::parse("otpauth://totp/%+A?secret=JBSWY3DPEHPK3PXP").is_err());
    }

    #[test]
    fn parse_uri_and_bare_secret() {
        let t = Totp::parse("otpauth://totp/ACME%20Co:john@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co").unwrap();
        assert_eq!(t.issuer.as_deref(), Some("ACME Co"));
        assert_eq!(t.label.as_deref(), Some("ACME Co:john@example.com"));
        assert_eq!(t.digits, 6);
        let bare = Totp::parse("jbsw y3dp ehpk 3pxp").unwrap();
        assert_eq!(bare.code_at(1_700_000_000), t.code_at(1_700_000_000));
        assert!(Totp::parse("not base32 !").is_err());
        assert!(Totp::parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP").is_err());
    }
}
