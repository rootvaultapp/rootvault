//! Shared HTTP client for the remote backends: blocking ureq + rustls with the
//! platform certificate verifier, no redirects, bounded bodies.

use std::time::Duration;

use ureq::http;

use super::MAX_FILE_SIZE;
use crate::error::{Error, Result};

#[derive(Debug, Clone)]
pub(crate) struct Http {
    agent: ureq::Agent,
}

#[derive(Debug)]
pub(crate) struct Resp {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Resp {
    /// Map an unexpected status to an error. `what` names the request for the message.
    pub fn fail(&self, what: &str) -> Error {
        status_error(self.status, what, &self.body)
    }
}

pub(crate) fn status_error(status: u16, what: &str, body: &[u8]) -> Error {
    let detail = String::from_utf8_lossy(&body[..body.len().min(200)]).replace(['\n', '\r'], " ");
    let detail = detail.trim();
    let msg = if status == 401 {
        format!(
            "{what}: the server refused the login (HTTP 401). Check the user name and the password; \
             many providers (Koofr, Nextcloud with two-factor login, pCloud) accept only an app password here"
        )
    } else if status == 429 {
        format!("{what}: the server limits how many requests it takes right now (HTTP 429). Wait a few minutes and try again")
    } else if detail.is_empty() || detail.starts_with('<') {
        format!("{what}: HTTP {status}")
    } else {
        format!("{what}: HTTP {status} ({detail})")
    };
    match status {
        401 | 403 => Error::Auth(msg),
        404 => Error::NotFound(msg),
        408 | 429 | 500..=599 => Error::Unreachable(msg),
        _ => Error::Invalid(msg),
    }
}

fn transport_error(e: ureq::Error, url: &str) -> Error {
    // Never echo the URL's query (S3 presigning is not used, but be safe).
    let host = url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    match e {
        ureq::Error::BodyExceedsLimit(n) => Error::Format(format!("{host}: response larger than {n} bytes")),
        ureq::Error::BadUri(m) => Error::Invalid(format!("bad address: {m}")),
        e => Error::Unreachable(format!("{host}: {e}")),
    }
}

impl Http {
    pub fn new() -> Http {
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .allow_non_standard_methods(true)
            .max_redirects(0)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent(concat!("rootvault/", env!("CARGO_PKG_VERSION")))
            .build()
            .into();
        Http { agent }
    }

    /// Send a request. The response body is read up to `MAX_FILE_SIZE` + 1 MiB (the
    /// slack covers XML listings around file data).
    ///
    /// A server that is rate limiting (429) or briefly unavailable (503) did not carry out
    /// the request, so it is sent again after a short wait (the server's `Retry-After` up
    /// to [`MAX_RETRY_WAIT`], else 1, 2, 4 s), at most [`RETRIES`] times.
    pub fn send(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>) -> Result<Resp> {
        self.send_bounded(method, url, headers, body, MAX_FILE_SIZE + (1 << 20))
    }

    pub fn send_bounded(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>, limit: u64) -> Result<Resp> {
        let mut attempt = 0;
        loop {
            let (resp, retry_after) = self.send_once(method, url, headers, body, limit)?;
            if !matches!(resp.status, 429 | 503) || attempt == RETRIES {
                return Ok(resp);
            }
            std::thread::sleep(retry_wait(retry_after, attempt));
            attempt += 1;
        }
    }

    fn send_once(&self, method: &str, url: &str, headers: &[(&str, &str)], body: Option<&[u8]>, limit: u64) -> Result<(Resp, Option<String>)> {
        let mut b = http::Request::builder().method(method).uri(url);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let res = match body {
            Some(data) => self.agent.run(b.body(data).map_err(|e| Error::invalid(format!("bad request: {e}")))?),
            None => self.agent.run(b.body(()).map_err(|e| Error::invalid(format!("bad request: {e}")))?),
        };
        let mut resp = res.map_err(|e| transport_error(e, url))?;
        let status = resp.status().as_u16();
        let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()).map(str::to_string);
        let body = if method == "HEAD" {
            Vec::new()
        } else {
            resp.body_mut()
                .with_config()
                .limit(limit)
                .read_to_vec()
                .map_err(|e| transport_error(e, url))?
        };
        Ok((Resp { status, body }, retry_after))
    }
}

/// How often a rate-limited request is sent again.
const RETRIES: u32 = 3;
/// Longest wait between two attempts, also when the server asks for more.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(10);

/// Wait before the next attempt: `Retry-After` in seconds if the server sent it (an HTTP
/// date is treated like a missing value), else exponential backoff from 1 s.
fn retry_wait(retry_after: Option<String>, attempt: u32) -> Duration {
    let backoff = Duration::from_secs(1 << attempt.min(4));
    let asked = retry_after.and_then(|v| v.trim().parse::<u64>().ok()).map(Duration::from_secs);
    asked.unwrap_or(backoff).min(MAX_RETRY_WAIT)
}

/// `Authorization: Basic …` value.
pub(crate) fn basic_auth(user: &str, password: &str) -> String {
    use base64::Engine;
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_limit_applies_to_chunked_bodies() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!("http://{}/assetlinks.json", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                line.clear();
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nabcd\r\n4\r\nefgh\r\n0\r\n\r\n").unwrap();
        });
        let result = Http::new().send_bounded("GET", &url, &[], None, 7);
        server.join().unwrap();
        assert!(matches!(result, Err(Error::Format(_))), "{result:?}");
    }

    #[test]
    fn retry_wait_follows_the_server_within_bounds() {
        assert_eq!(retry_wait(None, 0), Duration::from_secs(1));
        assert_eq!(retry_wait(None, 2), Duration::from_secs(4));
        assert_eq!(retry_wait(Some("3".into()), 0), Duration::from_secs(3));
        assert_eq!(retry_wait(Some("600".into()), 0), MAX_RETRY_WAIT);
        assert_eq!(retry_wait(Some("Wed, 21 Oct 2026 07:28:00 GMT".into()), 1), Duration::from_secs(2));
    }

    #[test]
    fn refused_login_mentions_app_passwords() {
        let e = status_error(401, "listing", b"");
        assert!(matches!(&e, Error::Auth(m) if m.contains("app password")), "{e:?}");
    }

    #[test]
    fn rate_limit_message_says_what_to_do() {
        let e = status_error(429, "PROPFIND /", b"Too Many Requests");
        assert!(matches!(&e, Error::Unreachable(m) if m.contains("Wait a few minutes")), "{e:?}");
    }
}
