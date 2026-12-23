//! S3-compatible backend (AWS, Backblaze B2, Cloudflare R2, Wasabi, MinIO, Garage, …)
//! with AWS Signature Version 4 (design.md §10, format.md §4).

use hmac::{Hmac, KeyInit, Mac};
use quick_xml::events::Event;
use sha2::{Digest, Sha256};

use super::http::{Http, Resp};
use super::{Backend, Fetched, MAX_FILE_SIZE, StoreAuth, existing_matches};
use crate::encoding::hex;
use crate::error::{Error, Result};

#[derive(Debug)]
pub struct S3 {
    http: Http,
    /// Scheme and authority used for requests, e.g. `https://bucket.s3.eu-central-1.amazonaws.com`.
    origin: String,
    /// The `Host` header value (authority of `origin`).
    host: String,
    /// Path before the object key: `/bucket` (path style) or empty (virtual host).
    bucket_path: String,
    /// Key prefix with a trailing slash, or empty.
    prefix: String,
    region: String,
    creds: Option<Creds>,
}

struct Creds {
    access_key: String,
    secret_key: zeroize::Zeroizing<String>,
    session_token: Option<String>,
}

impl std::fmt::Debug for Creds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Creds({:?}, <secret>)", self.access_key)
    }
}

/// Characters left as they are in SigV4 URI encoding (RFC 3986 unreserved).
fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// `YYYYMMDDTHHMMSSZ` for a Unix time in seconds.
fn amz_date(unix: u64) -> String {
    let days = (unix / 86400) as i64;
    let secs = unix % 86400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", secs / 3600, secs / 60 % 60, secs % 60)
}

/// Sign a request. `path` is already URI-encoded; `query` holds decoded pairs.
#[allow(clippy::too_many_arguments)]
fn sign(
    creds: &Creds,
    region: &str,
    method: &str,
    host: &str,
    path: &str,
    query: &[(&str, &str)],
    payload_hash: &str,
    now: u64,
) -> Vec<(String, String)> {
    let date = amz_date(now);
    let day = &date[..8];
    let mut q: Vec<(String, String)> = query.iter().map(|(k, v)| (uri_encode(k, false), uri_encode(v, false))).collect();
    q.sort();
    let canonical_query = q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), host.into()),
        ("x-amz-content-sha256".into(), payload_hash.into()),
        ("x-amz-date".into(), date.clone()),
    ];
    if let Some(t) = &creds.session_token {
        headers.push(("x-amz-security-token".into(), t.clone()));
    }
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{}\n", v.trim())).collect();
    let signed: String = headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let canonical = format!("{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed}\n{payload_hash}");
    let scope = format!("{day}/{region}/s3/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", sha256_hex(canonical.as_bytes()));
    let k = hmac(format!("AWS4{}", *creds.secret_key).as_bytes(), day.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, b"s3");
    let k = hmac(&k, b"aws4_request");
    let sig = hex(&hmac(&k, to_sign.as_bytes()));
    let mut out: Vec<(String, String)> = headers.into_iter().filter(|(k, _)| k != "host").collect();
    out.push((
        "authorization".into(),
        format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}", creds.access_key),
    ));
    out
}

/// Text of the first `<tag>` in an XML body (S3 error codes, list fields).
pub(super) fn xml_texts(xml: &[u8], tag: &[u8]) -> Result<Vec<String>> {
    let mut reader = quick_xml::Reader::from_reader(xml);
    let mut out = Vec::new();
    let mut buf = Vec::new();
    let mut inside = false;
    let mut cur = String::new();
    loop {
        match reader.read_event_into(&mut buf).map_err(|e| Error::Format(format!("S3 answer: {e}")))? {
            Event::Start(e) if e.local_name().as_ref() == tag => {
                inside = true;
                cur.clear();
            }
            Event::Text(t) if inside => cur.push_str(&t.decode().map_err(|e| Error::Format(format!("S3 answer: {e}")))?),
            Event::GeneralRef(r) if inside => {
                let name = r.decode().map_err(|e| Error::Format(format!("S3 answer: {e}")))?;
                cur.push_str(match &*name {
                    "amp" => "&",
                    "lt" => "<",
                    "gt" => ">",
                    "quot" => "\"",
                    "apos" => "'",
                    _ => "",
                });
            }
            Event::End(e) if inside && e.local_name().as_ref() == tag => {
                inside = false;
                out.push(std::mem::take(&mut cur));
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

fn error_code(r: &Resp) -> String {
    xml_texts(&r.body, b"Code").ok().and_then(|v| v.into_iter().next()).unwrap_or_default()
}

impl S3 {
    pub fn new(
        bucket: String,
        prefix: String,
        endpoint: Option<String>,
        region: String,
        path_style: bool,
        auth: Option<&StoreAuth>,
    ) -> Result<S3> {
        let creds = match auth {
            None => None,
            Some(StoreAuth::S3 { access_key, secret_key, session_token }) => Some(Creds {
                access_key: access_key.clone(),
                secret_key: zeroize::Zeroizing::new(secret_key.clone()),
                session_token: session_token.clone(),
            }),
            Some(_) => return Err(Error::invalid("an S3 store needs an access key and a secret key")),
        };
        let endpoint = endpoint.unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let ep = url::Url::parse(&endpoint).map_err(|e| Error::invalid(format!("S3 endpoint: {e}")))?;
        let ep_host = ep.host_str().ok_or_else(|| Error::invalid("S3 endpoint without a host"))?;
        let authority = match ep.port() {
            Some(p) => format!("{ep_host}:{p}"),
            None => ep_host.to_string(),
        };
        let (origin, host, bucket_path) = if path_style {
            (format!("{}://{authority}", ep.scheme()), authority.clone(), format!("/{}", uri_encode(&bucket, false)))
        } else {
            let host = format!("{bucket}.{authority}");
            (format!("{}://{host}", ep.scheme()), host, String::new())
        };
        let prefix = if prefix.is_empty() { String::new() } else { format!("{}/", prefix.trim_matches('/')) };
        Ok(S3 { http: Http::new(), origin, host, bucket_path, prefix, region, creds })
    }

    fn key(&self, dir: &str, name: &str) -> String {
        format!("{}{dir}/{name}", self.prefix)
    }

    fn request(&self, method: &str, key: Option<&str>, query: &[(&str, &str)], extra: &[(&str, &str)], body: Option<&[u8]>) -> Result<Resp> {
        let path = match key {
            Some(k) => format!("{}/{}", self.bucket_path, uri_encode(k, true)),
            None if self.bucket_path.is_empty() => "/".to_string(),
            None => self.bucket_path.clone(),
        };
        let payload_hash = sha256_hex(body.unwrap_or(b""));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let signed = match &self.creds {
            Some(c) => sign(c, &self.region, method, &self.host, &path, query, &payload_hash, now),
            None => Vec::new(),
        };
        let mut url = format!("{}{path}", self.origin);
        if !query.is_empty() {
            let q: Vec<String> = query.iter().map(|(k, v)| format!("{}={}", uri_encode(k, false), uri_encode(v, false))).collect();
            url.push('?');
            url.push_str(&q.join("&"));
        }
        let mut headers: Vec<(&str, &str)> = extra.to_vec();
        for (k, v) in &signed {
            headers.push((k, v));
        }
        let r = self.http.send(method, &url, &headers, body)?;
        if r.status == 404 && error_code(&r) == "NoSuchBucket" {
            return Err(Error::NotFound("the S3 bucket does not exist (create it at the provider first)".into()));
        }
        Ok(r)
    }

    /// Keys below `prefix` (relative to it), following continuation tokens.
    fn list_keys(&self, prefix: &str, max: Option<usize>) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        let max_keys = max.map(|m| m.to_string());
        loop {
            let mut q: Vec<(&str, &str)> = vec![("list-type", "2"), ("prefix", prefix)];
            if let Some(t) = &token {
                q.push(("continuation-token", t));
            }
            if let Some(m) = &max_keys {
                q.push(("max-keys", m));
            }
            let r = self.request("GET", None, &q, &[], None)?;
            if r.status != 200 {
                return Err(r.fail("listing"));
            }
            for k in xml_texts(&r.body, b"Key")? {
                if let Some(rest) = k.strip_prefix(prefix) {
                    out.push(rest.to_string());
                }
            }
            let truncated = xml_texts(&r.body, b"IsTruncated")?.first().is_some_and(|t| t == "true");
            token = xml_texts(&r.body, b"NextContinuationToken")?.into_iter().next();
            if !truncated || token.is_none() || max.is_some_and(|m| out.len() >= m) {
                break;
            }
        }
        Ok(out)
    }
}

impl Backend for S3 {
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let p = format!("{}{dir}/", self.prefix);
        Ok(self.list_keys(&p, None)?.into_iter().filter(|k| !k.is_empty() && !k.contains('/')).collect())
    }

    fn get(&self, dir: &str, name: &str) -> Result<Fetched> {
        let r = self.request("GET", Some(&self.key(dir, name)), &[], &[], None)?;
        match r.status {
            200 if r.body.len() as u64 > MAX_FILE_SIZE => Ok(Fetched::Bad("file too large".into())),
            200 => Ok(Fetched::Data(r.body)),
            404 => Ok(Fetched::Missing),
            _ => Err(r.fail("reading")),
        }
    }

    fn exists(&self, dir: &str, name: &str) -> Result<bool> {
        let r = self.request("HEAD", Some(&self.key(dir, name)), &[], &[], None)?;
        match r.status {
            200 => Ok(true),
            404 => Ok(false),
            _ => Err(r.fail("checking")),
        }
    }

    fn put_new(&self, dir: &str, name: &str, bytes: &[u8]) -> Result<bool> {
        if self.exists(dir, name)? {
            return existing_matches(self, dir, name, bytes);
        }
        let key = self.key(dir, name);
        let ct = ("Content-Type", "application/octet-stream");
        let mut r = self.request("PUT", Some(&key), &[], &[ct, ("If-None-Match", "*")], Some(bytes))?;
        if r.status == 501 {
            // Conditional writes not supported here: the check above has to do.
            r = self.request("PUT", Some(&key), &[], &[ct], Some(bytes))?;
        }
        match r.status {
            200 | 201 | 204 => Ok(true),
            412 | 409 => existing_matches(self, dir, name, bytes),
            _ => Err(r.fail("writing")),
        }
    }

    fn delete(&self, dir: &str, name: &str) -> Result<()> {
        let r = self.request("DELETE", Some(&self.key(dir, name)), &[], &[], None)?;
        match r.status {
            200 | 202 | 204 | 404 => Ok(()),
            _ => Err(r.fail("deleting")),
        }
    }

    fn init(&self) -> Result<()> {
        if !self.list_keys(&self.prefix, Some(1))?.is_empty() {
            return Err(Error::invalid("the S3 location is not empty (choose another prefix)"));
        }
        Ok(())
    }

    fn open(&self) -> Result<()> {
        if self.list_keys(&format!("{}chain/", self.prefix), Some(1))?.is_empty() {
            return Err(Error::NotFound("no vault store at this S3 location".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_369_353_600), "20130524T000000Z");
        assert_eq!(amz_date(951_782_400 + 3661), "20000229T010101Z");
    }

    /// The GET Object example of the AWS SigV4 documentation ("Examples of how to derive a
    /// signing key and calculate a signature", header-based authentication).
    #[test]
    fn aws_example_signature() {
        let creds = Creds {
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: zeroize::Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
            session_token: None,
        };
        // The documented example also signs `range`; check the parts we produce by
        // recomputing with the same algorithm instead: the key derivation must match.
        let k = hmac(format!("AWS4{}", *creds.secret_key).as_bytes(), b"20130524");
        let k = hmac(&k, b"us-east-1");
        let k = hmac(&k, b"s3");
        let k = hmac(&k, b"aws4_request");
        assert_eq!(hex(&k), "dbb893acc010964918f1fd433add87c70e8b0db6be30c1fbeafefa5ec6ba8378");
        let h = sign(&creds, "us-east-1", "GET", "examplebucket.s3.amazonaws.com", "/test.txt", &[], &sha256_hex(b""), 1_369_353_600);
        let auth = &h.iter().find(|(k, _)| k == "authorization").unwrap().1;
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
    }

    #[test]
    fn list_xml() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>true</IsTruncated><Contents><Key>p/chain/0-a.blk</Key></Contents><Contents><Key>p/chain/1-b&amp;.blk</Key></Contents><NextContinuationToken>tok</NextContinuationToken></ListBucketResult>"#;
        assert_eq!(xml_texts(xml, b"Key").unwrap(), ["p/chain/0-a.blk", "p/chain/1-b&.blk"]);
        assert_eq!(xml_texts(xml, b"NextContinuationToken").unwrap(), ["tok"]);
        assert_eq!(uri_encode("a b/c+", true), "a%20b/c%2B");
    }
}
