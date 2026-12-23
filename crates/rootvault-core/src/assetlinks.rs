//! Digital Asset Links (design.md §14): a website can name the Android apps that may use
//! its logins in `https://<domain>/.well-known/assetlinks.json`. Rootvault fetches that
//! file directly from the site (never through Google's API), and only for the domains of
//! items the autofill already guessed for an app, so an app the site names can be offered
//! its items like a matching website.

use crate::error::{Error, Result};

/// Largest file accepted: the response is untrusted input, and real files are a few KiB.
const MAX_SIZE: u64 = 256 * 1024;

/// Relations that let an app use the site's logins.
const RELATIONS: [&str; 2] = ["delegate_permission/common.get_login_creds", "delegate_permission/common.handle_all_urls"];

/// Whether `domain` can be fetched as `https://<domain>/…`: host name characters only, so
/// nothing in it can change the address (no `/`, `@`, `:` or `?`).
fn valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// Fetch the asset links file of `domain`. `Ok(None)` when the site has none (any status
/// other than 200, redirects included: the file must be served at that address).
pub fn fetch(domain: &str) -> Result<Option<Vec<u8>>> {
    let domain = domain.trim().to_ascii_lowercase();
    if !valid_domain(&domain) {
        return Err(Error::invalid(format!("{domain:?} is not a domain name")));
    }
    let r = crate::store::http::Http::new().send_bounded("GET", &format!("https://{domain}/.well-known/assetlinks.json"), &[], None, MAX_SIZE)?;
    if r.status != 200 {
        return Ok(None);
    }
    Ok(Some(r.body))
}

/// Normalize a SHA-256 certificate fingerprint: hex digits only, upper case.
fn cert_hex(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_hexdigit()).map(|c| c.to_ascii_uppercase()).collect()
}

/// Whether the statements in `file` let the app `package`, signed with one of `certs`
/// (SHA-256 of the signing certificate, hex with or without colons), use the site's logins.
pub fn names_app(file: &[u8], package: &str, certs: &[String]) -> bool {
    let Ok(serde_json::Value::Array(statements)) = serde_json::from_slice::<serde_json::Value>(file) else { return false };
    let certs: Vec<String> = certs.iter().map(|c| cert_hex(c)).filter(|c| c.len() == 64).collect();
    statements.iter().any(|st| {
        let relation_ok = st["relation"]
            .as_array()
            .is_some_and(|rs| rs.iter().any(|r| r.as_str().is_some_and(|r| RELATIONS.contains(&r))));
        let t = &st["target"];
        relation_ok
            && t["namespace"] == "android_app"
            && t["package_name"] == package
            && t["sha256_cert_fingerprints"]
                .as_array()
                .is_some_and(|fs| fs.iter().filter_map(|f| f.as_str()).any(|f| certs.contains(&cert_hex(f))))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5";

    fn file(relation: &str, package: &str) -> Vec<u8> {
        format!(
            r#"[{{"relation":["{relation}"],"target":{{"namespace":"android_app","package_name":"{package}","sha256_cert_fingerprints":["{CERT}"]}}}},
               {{"relation":["delegate_permission/common.get_login_creds"],"target":{{"namespace":"web","site":"https://example.com"}}}}]"#
        )
        .into_bytes()
    }

    #[test]
    fn checks_package_cert_and_relation() {
        let cert = vec![CERT.replace(':', "").to_lowercase()];
        assert!(names_app(&file("delegate_permission/common.get_login_creds", "com.example.app"), "com.example.app", &cert));
        assert!(names_app(&file("delegate_permission/common.handle_all_urls", "com.example.app"), "com.example.app", &cert));
        assert!(!names_app(&file("delegate_permission/common.get_login_creds", "com.example.app"), "com.evil.app", &cert));
        assert!(!names_app(&file("delegate_permission/common.other", "com.example.app"), "com.example.app", &cert));
        let other = vec!["00".repeat(32)];
        assert!(!names_app(&file("delegate_permission/common.get_login_creds", "com.example.app"), "com.example.app", &other));
        assert!(!names_app(b"not json", "com.example.app", &cert));
        assert!(!names_app(b"{}", "com.example.app", &cert));
    }

    #[test]
    fn only_plain_domains_are_fetched() {
        assert!(valid_domain("example.com"));
        assert!(valid_domain("login.example.co.uk"));
        for bad in ["", "example", "evil.com/x", "a@evil.com", "evil.com:8080", "evil.com?x", "-.", "a..b"] {
            assert!(!valid_domain(bad), "{bad}");
            assert!(fetch(bad).is_err());
        }
    }

    /// Against a real site; run by hand with `cargo test -p rootvault-core --lib assetlinks -- --ignored`.
    #[test]
    #[ignore = "network: fetches github.com"]
    fn real_site() {
        let f = fetch("github.com").unwrap().expect("github.com has an assetlinks.json");
        let cert = vec!["94:53:53:34:54:66:B1:30:4B:3C:67:9D:E7:9C:C2:AA:77:E4:4E:FF:1B:1A:F8:D9:64:C8:79:82:16:CC:88:68".to_string()];
        assert!(names_app(&f, "com.github.android.dev", &cert));
        assert!(!names_app(&f, "io.github.rootvaultapp.testform", &cert));
        assert_eq!(fetch("www.github.com").unwrap(), None, "a redirect counts as no file");
    }
}
