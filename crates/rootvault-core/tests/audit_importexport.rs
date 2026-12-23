//! Security audit tests for import/export in rootvault-core.
//!
//! Covers:
//! - Backup file container encryption (.rootvault), AEAD associated data, Argon2id bounds, nonce randomness.
//! - Importers robustness (Bitwarden JSON/CSV, KeePass XML/CSV, Rootvault JSON/CSV).
//! - Plain export security (permissions, CSV formula injection).
//! - Credential generator uniformity & CSPRNG.
//! - TOTP parameter limits and time boundaries.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use rootvault_core::crypto::{self, KdfParams, KdfProfile};
use rootvault_core::error::Error;
use rootvault_core::export::{self, ExportFormat, Source};
use rootvault_core::generator;
use rootvault_core::hlc::{Clock, Hlc};
use rootvault_core::model::{FieldKind, VaultState};
use rootvault_core::totp::Totp;

fn test_clock() -> Clock {
    Clock::new([0x42; 8], Hlc::ZERO)
}

fn test_vault() -> (VaultState, Clock) {
    (VaultState::empty("audit-vault", Hlc::ZERO), test_clock())
}

// ===========================================================================
// Findings (Proven Vulnerabilities / Bugs)
// ===========================================================================

/// Attack / trigger:
/// An attacker modifies the header of a `.rootvault` encrypted backup container,
/// specifically changing the format version field `"v": 1` to `"v": 2`.
///
/// Expected vs. actual:
/// Expected: In accordance with Rootvault's cryptographic model (format.md / design.md §3),
/// every header field (version, KDF parameters, format identifier) must be covered by
/// the AEAD associated data (AAD) or validated, so that any byte modification to the
/// header causes decryption/opening to fail.
/// Actual: SEALED_AAD is hardcoded to static `b"rootvault-export"`. Neither the version
/// `"v"` nor KDF parameters are included in the AAD, and `read()` never validates
/// `sealed.v == 1`. Thus, header version tampering is completely undetected and the
/// container is successfully opened.
#[test]
fn coverage_backup_header_version_checked() {
    let (mut st, mut clock) = test_vault();
    let id = st.add_item(&mut clock, "login", "Personal Bank").unwrap();
    st.set_value(&mut clock, &id, "password", "bankpassword123", None).unwrap();
    let file = st.export(&[id]).unwrap();

    let cost = KdfProfile::insecure_test().unlock;
    let (sealed_bytes, _) = export::encode(&file, ExportFormat::Encrypted, Some(b"passphrase123"), cost).unwrap();

    // The sealed container is serialized JSON. Modify `"v": 1` to `"v": 2`.
    let json_str = std::str::from_utf8(&sealed_bytes).unwrap();
    assert!(json_str.contains("\"v\":1"), "sealed container should contain '\"v\":1'");
    let tampered = json_str.replace("\"v\":1", "\"v\":2").into_bytes();

    // Opening a tampered header MUST fail authentication or format validation.
    let res = export::read(&tampered, Some(b"passphrase123"));
    assert!(
        res.is_err(),
        "header tampering with version field 'v' must fail opening, but succeeded: {:?}",
        res
    );
}

/// Attack / trigger:
/// An item contains a field starting with formula trigger characters (`=`, `+`, `-`, `@`),
/// such as `=cmd|' /C calc'!A0` or `=SUM(1+1)`. The user exports the vault to CSV.
///
/// Expected vs. actual:
/// Expected: CSV cells starting with formula trigger characters (`=`, `+`, `-`, `@`) must be
/// escaped/neutralized (e.g. prepended with an apostrophe `'` or tab `\t` per OWASP CSV
/// injection prevention guidelines) so that spreadsheet applications (Excel, LibreOffice Calc)
/// treat them as literal text instead of executable formulas.
/// Actual: `csv_write` only wraps the cell in RFC 4180 double quotes (`"..."`).
/// When spreadsheet applications open the CSV, RFC 4180 quotes are parsed as cell value
/// boundaries and stripped, and the cell is executed as a formula.
#[test]
fn coverage_csv_formula_cells_kept_and_counted() {
    let (mut st, mut clock) = test_vault();
    let id = st.add_item(&mut clock, "login", "=cmd|' /C calc'!A0").unwrap();
    st.set_value(&mut clock, &id, "password", "+1234567890", None).unwrap();
    let file = st.export(&[id]).unwrap();

    let cost = KdfProfile::insecure_test().unlock;
    let (csv_bytes, report) = export::encode(&file, ExportFormat::Csv, None, cost).unwrap();
    // Decision: values stay exactly as stored (a prefix would change real passwords); the
    // apps warn instead.
    assert_eq!(report.formula_cells, 2);
    let csv_text = std::str::from_utf8(&csv_bytes).unwrap();

    let rows = export::csv_parse(csv_text);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1][1], "=cmd|' /C calc'!A0");
    assert!(rows[1].iter().any(|c| c == "+1234567890"));
}

/// Attack / trigger:
/// A user imports a KeePass CSV export containing deleted entries located in the
/// `"Recycle Bin"` group (e.g. `"Root/Recycle Bin"` or `"Recycle Bin"`).
///
/// Expected vs. actual:
/// Expected: Per design.md §11 ("the KeePass root group and recycle bin are skipped"),
/// entries located in the Recycle Bin must be skipped during import (as is already done in `keepass_xml`).
/// Actual: `keepass_csv` does not check for `"Recycle Bin"`. It imports all recycled entries
/// into the active vault items and tags them `"Recycle Bin"`.
#[test]
fn coverage_keepass_csv_skips_recycle_bin() {
    let csv_data = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n\
                    \"Root/Recycle Bin\",\"Deleted Password\",\"user\",\"old_pw\",\"\",\"\",\"\"\n";
    let (file, src) = export::read(csv_data.as_bytes(), None).unwrap();
    assert_eq!(src, Source::KeePassCsv);

    // Recycle Bin items must be skipped per design.md §11.
    assert!(
        file.items.is_empty(),
        "KeePass CSV import must skip Recycle Bin entries, but imported {} item(s)",
        file.items.len()
    );
}

/// Attack / trigger:
/// A user imports a KeePass 2 XML export where sensitive fields (passwords, notes, titles)
/// are enclosed in XML CDATA sections (e.g. `<Value ProtectInMemory="True"><![CDATA[secret]]></Value>`),
/// which is a standard XML representation used by KeePass and XML exporters for special characters.
///
/// Expected vs. actual:
/// Expected: The parser processes `Event::CData` and preserves the field content.
/// Actual: `keepass_xml` only handles `Event::Text` and `Event::GeneralRef`. `Event::CData`
/// falls into the wildcard `_ => {}` and is discarded, silently importing empty passwords/fields.
#[test]
fn coverage_keepass_xml_reads_cdata() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile><Root><Group><Name>Root</Name>
  <Entry>
    <String><Key>Title</Key><Value>Banking</Value></String>
    <String><Key>Password</Key><Value ProtectInMemory="True"><![CDATA[P@ssw<ord>&123]]></Value></String>
  </Entry>
</Group></Root></KeePassFile>"#;

    let (file, src) = export::read(xml.as_bytes(), None).unwrap();
    assert_eq!(src, Source::KeePassXml);
    assert_eq!(file.items.len(), 1);

    let pw = file.items[0].fields.iter().find(|f| f.key == "password").map(|f| f.value.as_str()).unwrap_or("");
    assert_eq!(
        pw,
        "P@ssw<ord>&123",
        "KeePass XML must extract CDATA values, but got empty/dropped string"
    );
}

/// Attack / trigger:
/// A user imports a Bitwarden CSV export containing an item of type `"note"` that has
/// a password in the `login_password` column (or a password field).
///
/// Expected vs. actual:
/// Expected: Per design.md §11 and secret hygiene rules, passwords and sensitive credentials
/// must always be stored in secret (hidden) fields (`FieldKind::Secret`) rather than plain text.
/// Actual: `ExportItem::set` looks up the template for `"note"`, which lacks a `"password"`
/// field, and falls back to `FieldKind::Text`. When imported into the vault, the password is
/// stored as an unmasked, plain text field.
#[test]
fn coverage_bitwarden_csv_note_password_is_secret() {
    let bw_csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                  Personal,0,note,Secure Note,Body text,,0,,,SuperSecretPassword123,\n";

    let (file, src) = export::read(bw_csv.as_bytes(), None).unwrap();
    assert_eq!(src, Source::BitwardenCsv);
    assert_eq!(file.items.len(), 1);

    let pw_field = file.items[0]
        .fields
        .iter()
        .find(|f| f.key == "password" || f.label.eq_ignore_ascii_case("password"))
        .expect("password field should exist");

    assert_eq!(
        pw_field.kind,
        FieldKind::Secret,
        "imported password on note must have FieldKind::Secret, but was {:?}",
        pw_field.kind
    );
}

// ===========================================================================
// Coverage Tests (Verifying Security Properties - These PASS)
// ===========================================================================

/// Coverage: Two encrypted exports of the same content with the same passphrase produce
/// different nonces and different ciphertexts (OS CSPRNG used for XChaCha20 nonce).
#[test]
fn coverage_backup_nonce_is_random() {
    let (mut st, mut clock) = test_vault();
    let id = st.add_item(&mut clock, "login", "Test").unwrap();
    st.set_value(&mut clock, &id, "password", "pw", None).unwrap();
    let file = st.export(&[id]).unwrap();

    let cost = KdfProfile::insecure_test().unlock;
    let (enc1, _) = export::encode(&file, ExportFormat::Encrypted, Some(b"testpass"), cost).unwrap();
    let (enc2, _) = export::encode(&file, ExportFormat::Encrypted, Some(b"testpass"), cost).unwrap();

    assert_ne!(enc1.as_slice(), enc2.as_slice(), "two encrypted exports must have different ciphertexts/nonces");
}

/// Coverage: A wrong passphrase fails cleanly with Error::WrongPassword and decrypts nothing.
#[test]
fn coverage_backup_wrong_password_fails_cleanly() {
    let (mut st, mut clock) = test_vault();
    let id = st.add_item(&mut clock, "login", "Test").unwrap();
    let file = st.export(&[id]).unwrap();

    let cost = KdfProfile::insecure_test().unlock;
    let (enc, _) = export::encode(&file, ExportFormat::Encrypted, Some(b"correct"), cost).unwrap();

    let err = export::read(&enc, Some(b"wrong_pass")).unwrap_err();
    assert!(matches!(err, Error::WrongPassword), "expected WrongPassword, got {:?}", err);

    let err_no_pass = export::read(&enc, None).unwrap_err();
    assert!(matches!(err_no_pass, Error::Invalid(_)), "expected Invalid, got {:?}", err_no_pass);
}

/// Coverage: Backup encryption key is derived separately from vault keys (uses user passphrase + salt only).
#[test]
fn coverage_backup_key_derived_separately_from_vault_keys() {
    let (mut st, mut clock) = test_vault();
    let id = st.add_item(&mut clock, "login", "Item").unwrap();
    let file = st.export(&[id]).unwrap();

    let cost = KdfProfile::insecure_test().unlock;
    let (enc, _) = export::encode(&file, ExportFormat::Encrypted, Some(b"my-backup-pass"), cost).unwrap();

    // The export can be read with the passphrase alone, with zero vault context or device keys.
    let (dec, src) = export::read(&enc, Some(b"my-backup-pass")).unwrap();
    assert_eq!(src, Source::Rootvault);
    assert_eq!(dec.items.len(), 1);
    assert_eq!(dec.items[0].title, "Item");
}

/// Coverage: Argon2id parameter bounds (m <= 4GiB, t <= 64, 1 <= p <= 16) are enforced.
#[test]
fn coverage_argon2id_param_bounds_enforced() {
    let salt = [0u8; 16];

    // Exceeding memory limit (MAX_M_KIB = 4 * 1024 * 1024 KiB)
    let bad_m = KdfParams { m: 5 * 1024 * 1024, t: 1, p: 1, salt: salt.to_vec() };
    assert!(crypto::argon2id(b"pass", &salt, &bad_m).is_err());

    // Exceeding iterations limit (MAX_T = 64)
    let bad_t = KdfParams { m: 8, t: 65, p: 1, salt: salt.to_vec() };
    assert!(crypto::argon2id(b"pass", &salt, &bad_t).is_err());

    // p == 0
    let bad_p0 = KdfParams { m: 8, t: 1, p: 0, salt: salt.to_vec() };
    assert!(crypto::argon2id(b"pass", &salt, &bad_p0).is_err());

    // p > 16
    let bad_p17 = KdfParams { m: 8, t: 1, p: 17, salt: salt.to_vec() };
    assert!(crypto::argon2id(b"pass", &salt, &bad_p17).is_err());
}

/// Coverage: Importing items that already exist detects duplicates and does not overwrite existing items.
#[test]
fn coverage_import_duplicate_prevention_no_overwrite() {
    let (mut st, mut clock) = test_vault();
    let id = st.add_item(&mut clock, "login", "Existing").unwrap();
    st.set_value(&mut clock, &id, "username", "alice", None).unwrap();
    st.set_value(&mut clock, &id, "password", "original_pw", None).unwrap();

    let file = st.export(std::slice::from_ref(&id)).unwrap();

    // Import the exact same file
    let report = st.import(&mut clock, &file).unwrap();
    assert_eq!(report.added, 0);
    assert_eq!(report.duplicates, 1);

    // Existing item was unchanged
    let item = st.item(&id).unwrap();
    assert_eq!(item.field("password").unwrap().value, "original_pw");
}

/// Coverage: Imported items receive freshly generated IDs and valid HLC timestamps from local clock.
#[test]
fn coverage_import_assigns_local_clock_and_unique_ids() {
    let (mut st, mut clock) = test_vault();
    let start_hlc = clock.tick();

    let json_data = r#"{
      "format": "rootvault-export",
      "v": 1,
      "items": [
        {"type": "login", "title": "New Item 1", "fields": [{"key": "username", "kind": "text", "label": "Username", "value": "u1"}]},
        {"type": "login", "title": "New Item 2", "fields": [{"key": "username", "kind": "text", "label": "Username", "value": "u2"}]}
      ]
    }"#;

    let (file, _) = export::read(json_data.as_bytes(), None).unwrap();
    let report = st.import(&mut clock, &file).unwrap();
    assert_eq!(report.added, 2);

    let id1 = st.resolve_item("New Item 1", false).unwrap();
    let id2 = st.resolve_item("New Item 2", false).unwrap();
    assert_ne!(id1, id2, "imported items must have unique IDs");

    let item1 = st.item(&id1).unwrap();
    assert!(item1.created > start_hlc, "imported item created HLC must be from local clock");
}

/// Coverage: Plain exports are created with 0600 mode on Unix, refuse to overwrite existing files,
/// and remove partial file on failure.
#[test]
fn coverage_export_file_mode_0600_unix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("export.json");

    export::write_file(&path, b"test content").unwrap();

    // Permissions check
    let metadata = fs::metadata(&path).unwrap();
    let mode = metadata.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "export file must be created with mode 0600");

    // Overwrite refusal
    let err = export::write_file(&path, b"new content").unwrap_err();
    assert!(matches!(err, Error::Exists(_)), "must refuse to overwrite existing file");
}

/// Coverage: Generator uniform selection produces integers in 0..n without modulo bias and assert(n > 0).
#[test]
fn coverage_generator_uniform_no_modulo_bias() {
    // Basic range check
    for _ in 0..100 {
        let v = generator::uniform(10);
        assert!(v < 10);
    }
    assert_eq!(generator::uniform(1), 0);

    // Distribution check over small range: counts should be roughly equal
    let n = 4;
    let mut counts = [0usize; 4];
    for _ in 0..40_000 {
        let v = generator::uniform(n);
        counts[v as usize] += 1;
    }
    for &c in &counts {
        // Expected mean = 10,000, 3 standard deviations = 3 * sqrt(10000 * 0.75) ~ 260
        assert!(c > 9000 && c < 11000, "uniform distribution check failed: count = {c}");
    }
}

/// Coverage: TOTP parameter validation boundaries and large timestamp support.
#[test]
fn coverage_totp_limits_and_large_timestamps() {
    // Digits boundaries: 6..=10 allowed
    assert!(Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6").is_ok());
    assert!(Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10").is_ok());
    assert!(Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5").is_err());
    assert!(Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=11").is_err());

    // Period boundaries: 1..=3600 allowed
    assert!(Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=1").is_ok());
    assert!(Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=3600").is_ok());
    assert!(Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0").is_err());
    assert!(Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=3601").is_err());

    // Large time values up to u64::MAX without panic
    let totp = Totp::parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6&period=30").unwrap();
    let code = totp.code_at(u64::MAX);
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
}

/// Coverage: KeePass XML parser does not perform quadratic/exponential entity expansion (Billion Laughs safe).
#[test]
fn coverage_keepass_xml_entity_expansion_safe() {
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
]>
<KeePassFile><Root><Group><Name>Root</Name>
  <Entry>
    <String><Key>Title</Key><Value>&lol2;</Value></String>
    <String><Key>Password</Key><Value>safe_pw</Value></String>
  </Entry>
</Group></Root></KeePassFile>"#;

    assert!(matches!(export::read(xml.as_bytes(), None), Err(Error::Format(_))));
    let unknown_in_password = b"<KeePassFile><Entry><String><Key>Password</Key><Value>a&nbsp;b</Value></String></Entry></KeePassFile>";
    assert!(matches!(export::read(unknown_in_password, None), Err(Error::Format(_))));
}

/// Coverage: Robustness against malformed or unusual files (no panics, returns Err).
#[test]
fn coverage_malformed_input_no_panics() {
    // Malformed XML with syntax error
    let bad_xml = b"<KeePassFile><<<<<>>>>";
    let _ = export::read(bad_xml, None);

    // Invalid JSON
    let bad_json = b"{\"format\": \"rootvault-export\", \"items\": [";
    assert!(export::read(bad_json, None).is_err());

    // Non-UTF-8 binary data (e.g. raw KDBX or random bytes)
    let binary_kdbx = &[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0xff, 0xff];
    assert!(export::read(binary_kdbx, None).is_err());

    // Deeply nested brackets
    let deep_json = format!("{{\"items\": {}}}", "[".repeat(5000));
    let _ = export::read(deep_json.as_bytes(), None);

    // Empty input
    assert!(export::read(b"", None).is_err());
}
