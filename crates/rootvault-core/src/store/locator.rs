//! Store locators and credentials (format.md §8, design.md §10).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::Backend;
use crate::error::{Error, Result};

/// Credentials for a remote store. Kept only inside the encrypted vault box.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StoreAuth {
    /// WebDAV: user name and (app) password.
    Basic { password: String, user: String },
    /// S3: access key pair, optionally with a session token.
    S3 {
        access_key: String,
        secret_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_token: Option<String>,
    },
    /// SFTP with a password over the built-in SSH client (Android, design.md §10).
    /// `host_key` is the server key the user confirmed (OpenSSH public key line).
    Ssh { host_key: String, password: String },
}

impl std::fmt::Debug for StoreAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreAuth::Basic { user, .. } => write!(f, "Basic({user:?}, <password>)"),
            StoreAuth::S3 { access_key, .. } => write!(f, "S3({access_key:?}, <secret>)"),
            StoreAuth::Ssh { host_key, .. } => write!(f, "Ssh(<password>, {host_key:?})"),
        }
    }
}

impl Drop for StoreAuth {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        match self {
            StoreAuth::Basic { password, .. } | StoreAuth::Ssh { password, .. } => password.zeroize(),
            StoreAuth::S3 { secret_key, session_token, .. } => {
                secret_key.zeroize();
                if let Some(t) = session_token {
                    t.zeroize();
                }
            }
        }
    }
}

/// Where a vault store lives, parsed from its locator string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Locator {
    Local(PathBuf),
    /// Base URL of a WebDAV collection, without a trailing slash.
    WebDav(url::Url),
    S3 { bucket: String, prefix: String, endpoint: Option<String>, region: String, path_style: bool },
    /// `path` is relative to the login directory unless it starts with `/`.
    Sftp { user: Option<String>, host: String, port: Option<u16>, path: String },
    /// A folder the platform opens for the app (`content://…` on Android), kept verbatim.
    Platform(String),
}

/// What kind of store a locator names (for the apps' forms).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreKind {
    Local,
    WebDav,
    S3,
    Sftp,
}

impl StoreKind {
    pub fn label(self) -> &'static str {
        match self {
            StoreKind::Local => "Local folder",
            StoreKind::WebDav => "WebDAV",
            StoreKind::S3 => "S3",
            StoreKind::Sftp => "SFTP",
        }
    }

    /// Credentials this kind needs: none, user + password, or access key + secret.
    pub fn auth_labels(self) -> Option<(&'static str, &'static str)> {
        match self {
            StoreKind::Local | StoreKind::Sftp => None,
            StoreKind::WebDav => Some(("User name", "App password")),
            StoreKind::S3 => Some(("Access key ID", "Secret access key")),
        }
    }

    /// Build credentials of this kind from the two form values.
    pub fn auth(self, first: &str, second: &str) -> Option<StoreAuth> {
        match self {
            StoreKind::Local | StoreKind::Sftp => None,
            StoreKind::WebDav => Some(StoreAuth::Basic { user: first.to_string(), password: second.to_string() }),
            StoreKind::S3 => {
                Some(StoreAuth::S3 { access_key: first.to_string(), secret_key: second.to_string(), session_token: None })
            }
        }
    }
}

/// The `sftp://` address of form values. An empty `port` is 22; a `folder` without a leading
/// `/` starts in the login directory.
pub fn sftp_address(server: &str, port: &str, user: &str, folder: &str) -> Result<String> {
    let (server, port, user) = (server.trim(), port.trim(), user.trim());
    let server = server.strip_prefix("sftp://").unwrap_or(server).trim_end_matches('/');
    if server.is_empty() {
        return Err(Error::invalid("enter the SSH server"));
    }
    let host = if server.matches(':').count() > 1 && !server.starts_with('[') { format!("[{server}]") } else { server.to_string() };
    let bad = |e: &dyn std::fmt::Display| Error::invalid(format!("invalid SSH server: {e}"));
    let mut url = url::Url::parse(&format!("sftp://{host}/")).map_err(|e| bad(&e))?;
    if !port.is_empty() {
        let port: u16 = port.parse().ok().filter(|p| *p > 0).ok_or_else(|| Error::invalid("the port is a number from 1 to 65535"))?;
        url.set_port(Some(port).filter(|p| *p != 22)).map_err(|()| bad(&"port"))?;
    }
    if !user.is_empty() {
        url.set_username(user).map_err(|()| bad(&"user name"))?;
    }
    let folder = folder.trim();
    let parts: Vec<&str> = folder.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return Err(Error::invalid("choose a folder for the vault store"));
    }
    {
        let mut path = url.path_segments_mut().map_err(|()| bad(&"folder"))?;
        path.clear();
        if !folder.starts_with('/') {
            path.push("~");
        }
        path.extend(parts);
    }
    Ok(url.into())
}

fn is_loopback(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(d) => d.eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(a) => a.is_loopback(),
        url::Host::Ipv6(a) => a.is_loopback(),
    }
}

impl Locator {
    /// Parse what a user typed (or a stored locator). Relative local paths are made
    /// absolute against the current directory.
    pub fn parse(input: &str) -> Result<Locator> {
        let input = input.trim();
        if input.is_empty() {
            return Err(Error::invalid("the store location is empty"));
        }
        if !input.contains("://") {
            let p = Path::new(input);
            let p = if input == "~" {
                dirs::home_dir().ok_or_else(|| Error::invalid("no home directory"))?
            } else if let Some(rest) = input.strip_prefix("~/") {
                dirs::home_dir().ok_or_else(|| Error::invalid("no home directory"))?.join(rest)
            } else if p.is_absolute() {
                p.to_path_buf()
            } else {
                std::env::current_dir()?.join(p)
            };
            if p.to_str().is_none() {
                return Err(Error::invalid("the store path must be valid UTF-8"));
            }
            // Drops a trailing slash and `.` components.
            return Ok(Locator::Local(p.components().collect()));
        }
        let url = url::Url::parse(input).map_err(|e| Error::invalid(format!("invalid store address: {e}")))?;
        if !url.password().unwrap_or("").is_empty() {
            return Err(Error::invalid("do not put a password into the store address; enter it as credentials"));
        }
        if url.fragment().is_some() {
            return Err(Error::invalid("the store address must not have a #fragment"));
        }
        let host = || url.host_str().filter(|h| !h.is_empty()).ok_or_else(|| Error::invalid("the store address has no host"));
        match url.scheme() {
            "content" => {
                host()?;
                Ok(Locator::Platform(input.to_string()))
            }
            "file" => {
                let p = url.to_file_path().map_err(|()| Error::invalid("invalid file:// address"))?;
                Locator::parse(p.to_str().ok_or_else(|| Error::invalid("the store path must be valid UTF-8"))?)
            }
            "https" | "http" | "webdav" | "davs" => {
                let mut u = url.clone();
                if matches!(url.scheme(), "webdav" | "davs") {
                    u = url::Url::parse(&format!("https{}", &url.as_str()[url.scheme().len()..]))
                        .map_err(|e| Error::invalid(format!("invalid store address: {e}")))?;
                }
                host()?;
                if u.scheme() == "http" && !u.host().is_some_and(|h| is_loopback(&h)) {
                    return Err(Error::invalid("plain http:// is only allowed for this computer (localhost); use https://"));
                }
                if u.query().is_some() || !u.username().is_empty() {
                    return Err(Error::invalid("a WebDAV address has no ?query and no user name; enter the user as credentials"));
                }
                let path = u.path().trim_end_matches('/').to_string();
                u.set_path(&path);
                Ok(Locator::WebDav(u))
            }
            "s3" => {
                let bucket = host()?.to_string();
                let prefix = percent_decode(url.path())?.trim_matches('/').to_string();
                let (mut endpoint, mut region, mut style) = (None, None, None);
                for (k, v) in url.query_pairs() {
                    match &*k {
                        "endpoint" => {
                            let e = url::Url::parse(&v).map_err(|e| Error::invalid(format!("invalid S3 endpoint: {e}")))?;
                            if !matches!(e.scheme(), "https" | "http") || e.host_str().is_none() {
                                return Err(Error::invalid("the S3 endpoint must be an https:// address"));
                            }
                            if e.scheme() == "http" && !e.host().is_some_and(|h| is_loopback(&h)) {
                                return Err(Error::invalid("a plain http:// S3 endpoint is only allowed for localhost"));
                            }
                            endpoint = Some(e.as_str().trim_end_matches('/').to_string());
                        }
                        "region" => region = Some(v.into_owned()),
                        "style" => match &*v {
                            "path" => style = Some(true),
                            "virtual" => style = Some(false),
                            _ => return Err(Error::invalid("style must be path or virtual")),
                        },
                        other => return Err(Error::invalid(format!("unknown S3 option {other:?}"))),
                    }
                }
                let path_style = style.unwrap_or(endpoint.is_some());
                Ok(Locator::S3 { bucket, prefix, endpoint, region: region.unwrap_or_else(|| "us-east-1".into()), path_style })
            }
            "sftp" => {
                // ssh wants an IPv6 address without the URL brackets; printing adds them again.
                let host = host()?.trim_start_matches('[').trim_end_matches(']').to_string();
                if url.query().is_some() {
                    return Err(Error::invalid("an SFTP address has no ?query"));
                }
                let raw = percent_decode(url.path())?;
                let path = if raw == "/~" || raw == "/~/" {
                    String::new()
                } else if let Some(rest) = raw.strip_prefix("/~/") {
                    rest.trim_end_matches('/').to_string()
                } else if raw.is_empty() || raw == "/" {
                    return Err(Error::invalid("the SFTP address needs a folder path (use /~/folder for one in the home directory)"));
                } else {
                    raw.trim_end_matches('/').to_string()
                };
                let user = if url.username().is_empty() { None } else { Some(percent_decode(url.username())?) };
                Ok(Locator::Sftp { user, host, port: url.port(), path })
            }
            s => Err(Error::invalid(format!(
                "unsupported store address {s}://; use a folder path, https:// (WebDAV), s3:// or sftp://"
            ))),
        }
    }

    pub fn kind(&self) -> StoreKind {
        match self {
            Locator::Local(_) => StoreKind::Local,
            Locator::WebDav(_) => StoreKind::WebDav,
            Locator::S3 { .. } => StoreKind::S3,
            Locator::Sftp { .. } => StoreKind::Sftp,
            Locator::Platform(_) => StoreKind::Local,
        }
    }

    /// The canonical locator string (what the vault box stores).
    pub fn to_locator_string(&self) -> String {
        match self {
            Locator::Local(p) => p.to_string_lossy().into_owned(),
            Locator::Platform(u) => u.clone(),
            Locator::WebDav(u) => u.as_str().trim_end_matches('/').to_string(),
            Locator::S3 { bucket, prefix, endpoint, region, path_style } => {
                let mut s = format!("s3://{bucket}");
                if !prefix.is_empty() {
                    s.push('/');
                    s.push_str(&percent_encode_path(prefix));
                }
                let mut q = url::form_urlencoded::Serializer::new(String::new());
                if let Some(e) = endpoint {
                    q.append_pair("endpoint", e);
                }
                if region != "us-east-1" {
                    q.append_pair("region", region);
                }
                if *path_style != endpoint.is_some() {
                    q.append_pair("style", if *path_style { "path" } else { "virtual" });
                }
                let q = q.finish();
                if !q.is_empty() {
                    s.push('?');
                    s.push_str(&q);
                }
                s
            }
            Locator::Sftp { user, host, port, path } => {
                let mut s = "sftp://".to_string();
                if let Some(u) = user {
                    s.push_str(&percent_encode(u));
                    s.push('@');
                }
                if host.contains(':') && !host.starts_with('[') {
                    s.push_str(&format!("[{host}]"));
                } else {
                    s.push_str(host);
                }
                if let Some(p) = port {
                    s.push_str(&format!(":{p}"));
                }
                if path.starts_with('/') {
                    s.push_str(&percent_encode_path(path));
                } else {
                    s.push_str("/~/");
                    s.push_str(&percent_encode_path(path));
                }
                s.trim_end_matches('/').to_string()
            }
        }
    }
}

fn percent_decode(s: &str) -> Result<String> {
    percent_encoding::percent_decode_str(s)
        .decode_utf8()
        .map(|c| c.into_owned())
        .map_err(|_| Error::invalid("the store address is not valid UTF-8"))
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn percent_encode_path(s: &str) -> String {
    s.split('/').map(percent_encode).collect::<Vec<_>>().join("/")
}

/// A store location plus the credentials this device uses for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreSpec {
    pub locator: String,
    pub auth: Option<StoreAuth>,
}

impl StoreSpec {
    /// Parse and normalize what the user entered.
    pub fn parse(input: &str, auth: Option<StoreAuth>) -> Result<StoreSpec> {
        let loc = Locator::parse(input)?;
        Ok(StoreSpec { locator: loc.to_locator_string(), auth })
    }

    pub fn local(path: &Path) -> Result<StoreSpec> {
        let s = path.to_str().ok_or_else(|| Error::invalid("the store path must be valid UTF-8"))?;
        if s.contains("://") {
            return Err(Error::invalid("not a folder path"));
        }
        StoreSpec::parse(s, None)
    }

    pub fn kind(&self) -> Result<StoreKind> {
        Ok(Locator::parse(&self.locator)?.kind())
    }

    pub fn is_local(&self) -> bool {
        !self.locator.contains("://")
    }

    pub(super) fn backend(&self) -> Result<Box<dyn Backend>> {
        let loc = Locator::parse(&self.locator)?;
        Ok(match loc {
            Locator::Local(p) => Box::new(super::local::Local::new(&p)),
            Locator::WebDav(u) => Box::new(super::webdav::WebDav::new(u, self.auth.as_ref())?),
            Locator::S3 { bucket, prefix, endpoint, region, path_style } => {
                Box::new(super::s3::S3::new(bucket, prefix, endpoint, region, path_style, self.auth.as_ref())?)
            }
            Locator::Sftp { user, host, port, path } => {
                Box::new(super::sftp::Sftp::new(user, host, port, path, self.auth.as_ref())?)
            }
            Locator::Platform(u) => super::platform_folder(&u)?,
        })
    }
}

impl TryFrom<&Path> for StoreSpec {
    type Error = Error;
    fn try_from(p: &Path) -> Result<StoreSpec> {
        StoreSpec::local(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sftp_form() {
        let address = |server, port, user, folder| sftp_address(server, port, user, folder).ok();
        let some = |s: &str| Some(s.to_string());
        assert_eq!(address(" nas.example.org ", "", "alice", "Sync/Root vault"), some("sftp://alice@nas.example.org/~/Sync/Root%20vault"));
        assert_eq!(address("nas.example.org", "2222", "", "/srv/vault/"), some("sftp://nas.example.org:2222/srv/vault"));
        assert_eq!(address("2001:db8::1", "22", "a@b", "v"), some("sftp://a%40b@[2001:db8::1]/~/v"));
        for s in ["sftp://alice@nas.example.org/~/Sync/Root%20vault", "sftp://a%40b@[2001:db8::1]/~/v", "sftp://x/~/50%25"] {
            assert_eq!(canon(s), s);
        }
        assert_eq!(address("x", "", "", "50%"), some("sftp://x/~/50%25"));
        for (server, port, folder) in [("", "", "v"), ("x", "0", "v"), ("x", "70000", "v"), ("x", "ssh", "v"), ("x", "", ""), ("x", "", "/"), ("a b", "", "v")] {
            assert_eq!(address(server, port, "", folder), None, "{server} {port} {folder}");
        }
    }

    fn canon(s: &str) -> String {
        Locator::parse(s).unwrap().to_locator_string()
    }

    #[test]
    fn parses_and_normalizes() {
        #[cfg(unix)]
        {
            assert_eq!(canon("/tmp/./v/"), "/tmp/v");
            assert_eq!(canon("file:///tmp/v"), "/tmp/v");
        }
        #[cfg(windows)]
        assert_eq!(canon(r"C:\tmp\.\v\"), r"C:\tmp\v");
        assert_eq!(canon("https://cloud.example.com/remote.php/dav/files/u/Rootvault/"), "https://cloud.example.com/remote.php/dav/files/u/Rootvault");
        assert_eq!(canon("webdav://h.example/x"), "https://h.example/x");
        assert_eq!(canon("http://127.0.0.1:8080/dav"), "http://127.0.0.1:8080/dav");
        assert!(Locator::parse("http://cloud.example.com/x").is_err());
        assert!(Locator::parse("https://u:pw@cloud.example.com/x").is_err());
        assert_eq!(canon("s3://bucket/a/b/"), "s3://bucket/a/b");
        assert_eq!(canon("s3://bucket/a b/c%20d"), "s3://bucket/a%20b/c%20d");
        assert!(matches!(Locator::parse("s3://bucket/a%20b").unwrap(), Locator::S3 { prefix, .. } if prefix == "a b"));
        assert_eq!(canon("s3://bucket?region=eu-central-1"), "s3://bucket?region=eu-central-1");
        assert_eq!(
            canon("s3://b/p?endpoint=https://x.r2.cloudflarestorage.com/&region=auto"),
            "s3://b/p?endpoint=https%3A%2F%2Fx.r2.cloudflarestorage.com&region=auto"
        );
        assert_eq!(
            Locator::parse("s3://b/p?endpoint=https://x.example&style=virtual").unwrap(),
            Locator::S3 { bucket: "b".into(), prefix: "p".into(), endpoint: Some("https://x.example".into()), region: "us-east-1".into(), path_style: false }
        );
        let round = canon("s3://b/p?endpoint=http://localhost:9000&style=virtual");
        assert_eq!(canon(&round), round);
        assert_eq!(canon("sftp://me@host:2222/~/vaults/Personal/"), "sftp://me@host:2222/~/vaults/Personal");
        assert_eq!(canon("sftp://host/srv/vault"), "sftp://host/srv/vault");
        assert_eq!(
            Locator::parse("sftp://host/~/a%20b").unwrap(),
            Locator::Sftp { user: None, host: "host".into(), port: None, path: "a b".into() }
        );
        // `Url::parse` drops leading control characters; the https form must come from the
        // parsed URL, not from the raw input (found by the `locator` fuzz target).
        assert_eq!(canon("\0\0\0\0webdav://h.example/v"), "https://h.example/v");
        // A user name with an encoded `@` keeps its value through any number of round trips
        // (found by the `locator` fuzz target: it used to gain one more `%25` per round).
        let at = Locator::parse("sftp://me%40corp@host/srv/v").unwrap();
        assert_eq!(at, Locator::Sftp { user: Some("me@corp".into()), host: "host".into(), port: None, path: "/srv/v".into() });
        assert_eq!(canon(&canon("sftp://me%40corp@host/srv/v")), canon("sftp://me%40corp@host/srv/v"));
        assert_eq!(canon("sftp://me%40corp@host/srv/v"), "sftp://me%40corp@host/srv/v");
        assert!(Locator::parse("sftp://host/").is_err());
        assert!(Locator::parse("ftp://host/x").is_err());
        assert_eq!(Locator::parse("s3://b").unwrap().kind(), StoreKind::S3);
    }

    #[test]
    fn auth_is_not_printed() {
        let a = StoreAuth::Basic { user: "u".into(), password: "hunter2".into() };
        assert!(!format!("{a:?}").contains("hunter2"));
        let spec = StoreSpec { locator: "https://h/x".into(), auth: Some(a) };
        assert!(!format!("{spec:?}").contains("hunter2"));
    }
}
