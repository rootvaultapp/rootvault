//! WebDAV backend (Nextcloud, ownCloud, Hetzner Storage Box, …) and Nextcloud
//! Login Flow v2 (design.md §10, format.md §4).

use quick_xml::events::Event;

use super::http::{Http, basic_auth, status_error};
use super::{Backend, DIRS, Fetched, MAX_FILE_SIZE, StoreAuth, StoreSpec, existing_matches};
use crate::error::{Error, Result};

pub struct WebDav {
    http: Http,
    /// Base collection URL without a trailing slash.
    base: String,
    auth: Option<String>,
}

// By hand: `auth` holds the Basic credentials (design.md §3: no Debug of secrets).
impl std::fmt::Debug for WebDav {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebDav").field("base", &self.base).field("auth", &self.auth.as_ref().map(|_| "<secret>")).finish()
    }
}

const PROPFIND_BODY: &[u8] = br#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#;

/// One entry of a PROPFIND answer: decoded path and whether it is a collection.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct DavEntry {
    path: String,
    collection: bool,
}

/// Parse a `207 Multi-Status` body. Element names are matched without their namespace
/// prefix (servers use `d:`, `D:` or a default namespace).
pub(super) fn parse_multistatus(xml: &[u8]) -> Result<Vec<DavEntry>> {
    let mut reader = quick_xml::Reader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut out = Vec::new();
    let mut buf = Vec::new();
    let (mut in_response, mut in_href, mut href, mut collection) = (false, false, String::new(), false);
    loop {
        let ev = reader.read_event_into(&mut buf).map_err(|e| Error::Format(format!("WebDAV answer: {e}")))?;
        match ev {
            Event::Start(e) | Event::Empty(e) if e.local_name().as_ref() == b"response" => {
                in_response = true;
                href.clear();
                collection = false;
            }
            Event::Start(e) if in_response && e.local_name().as_ref() == b"href" => in_href = true,
            Event::Start(e) | Event::Empty(e) if in_response && e.local_name().as_ref() == b"collection" => collection = true,
            Event::Text(t) if in_href => {
                href.push_str(&t.decode().map_err(|e| Error::Format(format!("WebDAV answer: {e}")))?);
            }
            Event::GeneralRef(r) if in_href => {
                // Entity references inside the href (&amp; and friends).
                let name = r.decode().map_err(|e| Error::Format(format!("WebDAV answer: {e}")))?;
                href.push_str(match &*name {
                    "amp" => "&",
                    "lt" => "<",
                    "gt" => ">",
                    "quot" => "\"",
                    "apos" => "'",
                    _ => "",
                });
            }
            Event::End(e) if e.local_name().as_ref() == b"href" => in_href = false,
            Event::End(e) if e.local_name().as_ref() == b"response" => {
                in_response = false;
                // An href may be a full URL or an absolute path.
                let path = match url::Url::parse(&href) {
                    Ok(u) => u.path().to_string(),
                    Err(_) => href.clone(),
                };
                let path = percent_encoding::percent_decode_str(&path).decode_utf8_lossy().into_owned();
                out.push(DavEntry { path, collection });
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

fn last_segment(path: &str) -> &str {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

impl WebDav {
    pub fn new(base: url::Url, auth: Option<&StoreAuth>) -> Result<WebDav> {
        let auth = match auth {
            None => None,
            Some(StoreAuth::Basic { user, password }) => Some(basic_auth(user, password)),
            Some(_) => return Err(Error::invalid("a WebDAV store needs a user name and password")),
        };
        Ok(WebDav { http: Http::new(), base: base.as_str().trim_end_matches('/').to_string(), auth })
    }

    fn url(&self, dir: &str, name: &str) -> String {
        format!("{}/{dir}/{name}", self.base)
    }

    fn send(&self, method: &str, url: &str, extra: &[(&str, &str)], body: Option<&[u8]>) -> Result<super::http::Resp> {
        let mut headers: Vec<(&str, &str)> = extra.to_vec();
        if let Some(a) = &self.auth {
            headers.push(("Authorization", a));
        }
        self.http.send(method, url, &headers, body)
    }

    /// PROPFIND with depth 1 on a collection URL (ending in `/`). `None` if it is missing.
    fn propfind(&self, url: &str, depth: &str) -> Result<Option<Vec<DavEntry>>> {
        let r = self.send(
            "PROPFIND",
            url,
            &[("Depth", depth), ("Content-Type", "application/xml; charset=utf-8")],
            Some(PROPFIND_BODY),
        )?;
        match r.status {
            207 => Ok(Some(parse_multistatus(&r.body)?)),
            404 => Ok(None),
            _ => Err(r.fail("listing")),
        }
    }

    /// The child entries of a collection, without the collection itself.
    fn children(&self, url: &str) -> Result<Option<Vec<DavEntry>>> {
        let Some(entries) = self.propfind(url, "1")? else { return Ok(None) };
        let own = url::Url::parse(url).map(|u| percent_encoding::percent_decode_str(u.path()).decode_utf8_lossy().into_owned());
        let own = own.unwrap_or_default();
        Ok(Some(entries.into_iter().filter(|e| e.path.trim_end_matches('/') != own.trim_end_matches('/')).collect()))
    }

    fn mkcol(&self, url: &str) -> Result<u16> {
        let r = self.send("MKCOL", url, &[], None)?;
        match r.status {
            200 | 201 | 405 => Ok(r.status), // 405: exists already
            409 => Ok(409),                  // parent missing
            _ => Err(r.fail("creating a folder")),
        }
    }

    /// MKCOL the base collection, creating up to four missing parents.
    fn mkcol_base(&self) -> Result<()> {
        let mut pending = vec![format!("{}/", self.base)];
        while let Some(url) = pending.last().cloned() {
            match self.mkcol(&url)? {
                409 if pending.len() < 5 => {
                    let parent = url.trim_end_matches('/').rsplit_once('/').map(|(p, _)| format!("{p}/"));
                    match parent {
                        Some(p) if p.len() > "https://x/".len() => pending.push(p),
                        _ => return Err(Error::NotFound("the parent folder of the store does not exist".into())),
                    }
                }
                409 => return Err(Error::NotFound("the parent folder of the store does not exist".into())),
                _ => {
                    pending.pop();
                }
            }
        }
        Ok(())
    }
}

impl Backend for WebDav {
    fn list(&self, dir: &str) -> Result<Vec<String>> {
        let url = format!("{}/{dir}/", self.base);
        let entries = self.children(&url)?.ok_or_else(|| Error::NotFound(format!("{dir}/ is missing in the store")))?;
        Ok(entries.into_iter().filter(|e| !e.collection).map(|e| last_segment(&e.path).to_string()).collect())
    }

    fn get(&self, dir: &str, name: &str) -> Result<Fetched> {
        let r = self.send("GET", &self.url(dir, name), &[], None)?;
        match r.status {
            200 if r.body.len() as u64 > MAX_FILE_SIZE => Ok(Fetched::Bad("file too large".into())),
            200 => Ok(Fetched::Data(r.body)),
            404 => Ok(Fetched::Missing),
            _ => Err(r.fail("reading")),
        }
    }

    fn exists(&self, dir: &str, name: &str) -> Result<bool> {
        let r = self.send("HEAD", &self.url(dir, name), &[], None)?;
        match r.status {
            200 | 204 => Ok(true),
            404 => Ok(false),
            _ => Err(r.fail("checking")),
        }
    }

    fn put_new(&self, dir: &str, name: &str, bytes: &[u8]) -> Result<bool> {
        // Some servers ignore If-None-Match on PUT, so check first; the remaining race
        // only matters for two writers of the same name, which means the same bytes.
        if self.exists(dir, name)? {
            return existing_matches(self, dir, name, bytes);
        }
        let r = self.send(
            "PUT",
            &self.url(dir, name),
            &[("If-None-Match", "*"), ("Content-Type", "application/octet-stream")],
            Some(bytes),
        )?;
        match r.status {
            200 | 201 | 204 => Ok(true),
            412 | 405 => existing_matches(self, dir, name, bytes),
            _ => Err(r.fail("writing")),
        }
    }

    fn delete(&self, dir: &str, name: &str) -> Result<()> {
        let r = self.send("DELETE", &self.url(dir, name), &[], None)?;
        match r.status {
            200 | 202 | 204 | 404 => Ok(()),
            _ => Err(r.fail("deleting")),
        }
    }

    fn init(&self) -> Result<()> {
        match self.children(&format!("{}/", self.base))? {
            Some(c) if !c.is_empty() => return Err(Error::invalid(format!("{} is not empty", self.base))),
            Some(_) => {}
            None => self.mkcol_base()?,
        }
        for d in DIRS {
            self.mkcol(&format!("{}/{d}/", self.base))?;
        }
        Ok(())
    }

    fn open(&self) -> Result<()> {
        let children =
            self.children(&format!("{}/", self.base))?.ok_or_else(|| Error::NotFound(format!("no vault store at {}", self.base)))?;
        let names: Vec<&str> = children.iter().filter(|e| e.collection).map(|e| last_segment(&e.path)).collect();
        if !names.contains(&"chain") {
            return Err(Error::NotFound(format!("no vault store at {}", self.base)));
        }
        for d in DIRS {
            if !names.contains(&d) {
                self.mkcol(&format!("{}/{d}/", self.base))?;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Nextcloud Login Flow v2

/// A started login: open `login_url` in the browser, then poll.
pub struct NextcloudLogin {
    pub login_url: String,
    endpoint: String,
    token: String,
}

impl std::fmt::Debug for NextcloudLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NextcloudLogin").field("login_url", &self.login_url).finish_non_exhaustive()
    }
}

/// The account a finished login produced, with an app password for this device.
pub struct NextcloudAccount {
    pub server: String,
    pub login_name: String,
    pub user_id: String,
    app_password: String,
}

impl std::fmt::Debug for NextcloudAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NextcloudAccount").field("server", &self.server).field("user_id", &self.user_id).finish_non_exhaustive()
    }
}

impl NextcloudAccount {
    /// The store in `folder` (relative to the user's files, e.g. `Rootvault/Personal`).
    pub fn spec(&self, folder: &str) -> Result<StoreSpec> {
        let folder = folder.trim().trim_matches('/');
        if folder.is_empty() {
            return Err(Error::invalid("choose a folder for the vault store"));
        }
        let mut u = url::Url::parse(&self.server).map_err(|e| Error::invalid(format!("server address: {e}")))?;
        {
            let mut seg = u.path_segments_mut().map_err(|()| Error::invalid("server address"))?;
            seg.pop_if_empty().extend(["remote.php", "dav", "files", &self.user_id]);
            seg.extend(folder.split('/').filter(|s| !s.is_empty()));
        }
        StoreSpec::parse(
            u.as_str(),
            Some(StoreAuth::Basic { user: self.login_name.clone(), password: self.app_password.clone() }),
        )
    }
}

/// The store in `folder` of a Nextcloud account whose app password the user typed. `user` is
/// the login name and has to be the user id too, which the WebDAV address needs.
pub fn nextcloud_store(server: &str, user: &str, app_password: &str, folder: &str) -> Result<StoreSpec> {
    let user = user.trim();
    if server.trim().is_empty() {
        return Err(Error::invalid("enter the address of the Nextcloud server"));
    }
    if user.is_empty() {
        return Err(Error::invalid("enter the user name for this store"));
    }
    if app_password.is_empty() {
        return Err(Error::invalid("enter the app password for this store"));
    }
    let server = server_url(server)?.to_string();
    NextcloudAccount { server, login_name: user.into(), user_id: user.into(), app_password: app_password.into() }.spec(folder)
}

fn server_url(server: &str) -> Result<url::Url> {
    let s = server.trim().trim_end_matches('/');
    let s = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    // The same rule as for stores: https, or http on this computer.
    match super::Locator::parse(&s)? {
        super::Locator::WebDav(u) => Ok(u),
        _ => Err(Error::invalid("the server address must start with https://")),
    }
}

fn json(body: &[u8]) -> Result<serde_json::Value> {
    serde_json::from_slice(body).map_err(|e| Error::Format(format!("unexpected answer from the server: {e}")))
}

/// Start Nextcloud Login Flow v2 on `server` (e.g. `cloud.example.com`).
pub fn nextcloud_login_start(server: &str) -> Result<NextcloudLogin> {
    let base = server_url(server)?;
    let http = Http::new();
    let r = http.send("POST", &format!("{}/index.php/login/v2", base.as_str().trim_end_matches('/')), &[], Some(b""))?;
    if r.status != 200 {
        return Err(r.fail("starting the Nextcloud login"));
    }
    let v = json(&r.body)?;
    let get = |p: &str| v.pointer(p).and_then(|x| x.as_str()).map(str::to_string);
    let (Some(login_url), Some(endpoint), Some(token)) = (get("/login"), get("/poll/endpoint"), get("/poll/token")) else {
        return Err(Error::Format("unexpected answer from the server (is this a Nextcloud server?)".into()));
    };
    for u in [&login_url, &endpoint] {
        let parsed = server_url(u)?;
        if parsed.host_str() != base.host_str() {
            return Err(Error::Security("the server sent a login address on another host".into()));
        }
    }
    Ok(NextcloudLogin { login_url, endpoint, token })
}

/// Poll once: `None` while the user has not approved the login yet.
pub fn nextcloud_login_poll(login: &NextcloudLogin) -> Result<Option<NextcloudAccount>> {
    let http = Http::new();
    let body = format!("token={}", url::form_urlencoded::byte_serialize(login.token.as_bytes()).collect::<String>());
    let r = http.send("POST", &login.endpoint, &[("Content-Type", "application/x-www-form-urlencoded")], Some(body.as_bytes()))?;
    match r.status {
        404 => return Ok(None),
        200 => {}
        _ => return Err(r.fail("Nextcloud login")),
    }
    let v = json(&r.body)?;
    let get = |p: &str| v.pointer(p).and_then(|x| x.as_str()).map(str::to_string);
    let (Some(server), Some(login_name), Some(app_password)) = (get("/server"), get("/loginName"), get("/appPassword")) else {
        return Err(Error::Format("unexpected answer from the server".into()));
    };
    let server = server_url(&server)?.as_str().trim_end_matches('/').to_string();
    // The WebDAV path uses the user id, which can differ from the login name.
    let auth = basic_auth(&login_name, &app_password);
    let r = http.send(
        "GET",
        &format!("{server}/ocs/v1.php/cloud/user?format=json"),
        &[("OCS-APIRequest", "true"), ("Authorization", &auth)],
        None,
    )?;
    if r.status != 200 {
        return Err(status_error(r.status, "reading the Nextcloud user", &r.body));
    }
    let user_id = json(&r.body)?
        .pointer("/ocs/data/id")
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .ok_or_else(|| Error::Format("unexpected answer from the server".into()))?;
    Ok(Some(NextcloudAccount { server, login_name, user_id, app_password }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multistatus() {
        let xml = br#"<?xml version="1.0"?>
<d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
 <d:response><d:href>/remote.php/dav/files/u/V/chain/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>
 <d:response><d:href>/remote.php/dav/files/u/V/chain/0-ab%20c.blk</d:href><d:propstat><d:prop><d:resourcetype/></d:prop></d:propstat></d:response>
 <D:response xmlns:D="DAV:"><D:href>https://h/x/a&amp;b</D:href><D:propstat><D:prop><D:resourcetype/></D:prop></D:propstat></D:response>
</d:multistatus>"#;
        let e = parse_multistatus(xml).unwrap();
        assert_eq!(e.len(), 3);
        assert!(e[0].collection);
        assert_eq!(last_segment(&e[1].path), "0-ab c.blk");
        assert!(!e[1].collection);
        assert_eq!(e[2].path, "/x/a&b");
    }

    #[test]
    fn nextcloud_with_an_app_password() {
        let s = nextcloud_store(" cloud.example.com/ ", "me", "x", "Rootvault").unwrap();
        assert_eq!(s.locator, "https://cloud.example.com/remote.php/dav/files/me/Rootvault");
        for (server, user, password, folder) in [("", "me", "x", "V"), ("c.example", "", "x", "V"), ("c.example", "me", "", "V"), ("c.example", "me", "x", "/"), ("http://c.example", "me", "x", "V")] {
            assert!(nextcloud_store(server, user, password, folder).is_err());
        }
    }

    #[test]
    fn nextcloud_store_path() {
        let a = NextcloudAccount {
            server: "https://cloud.example.com/nc".into(),
            login_name: "me@example.com".into(),
            user_id: "me".into(),
            app_password: "x".into(),
        };
        let s = a.spec("/Rootvault/My Vault/").unwrap();
        assert_eq!(s.locator, "https://cloud.example.com/nc/remote.php/dav/files/me/Rootvault/My%20Vault");
        assert!(matches!(&s.auth, Some(StoreAuth::Basic { user, .. }) if user == "me@example.com"));
    }
}
