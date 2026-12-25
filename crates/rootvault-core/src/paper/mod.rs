//! Paper backups (design.md §16, format.md §12): a sheet of paper that is a device of the
//! vault. It holds the device's secret and the way to the vault store, encrypted so that
//! neither the printer nor a finder can use it alone.
//!
//! [`Session::create_paper`](crate::Session::create_paper) makes one, [`PaperBackup::pdf`]
//! draws it. To restore, a [`PaperInput`] collects what is scanned or typed and opens it,
//! [`App::open_paper`](crate::App::open_paper) goes to the vault with it.

mod pdf;
mod shamir;
mod text;

use std::collections::BTreeMap;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, Hash, KdfCost, KdfParams, Key};
use crate::device::DeviceKeys;
use crate::encoding::{self, b64_bytes};
use crate::error::{Error, Result};
use crate::store::{Locator, StoreAuth, StoreSpec};

pub use pdf::PageSize;
pub use text::normalize_key;

/// Start of the text in the QR code.
pub const QR_PREFIX: &str = "RVP1:";
/// Name suggested for a new paper backup.
pub const DEFAULT_NAME: &str = "Paper backup";

const VERSION: u8 = 1;
const SHARE: u8 = 2;
const FLAG_PASSWORD: u8 = 1;
const FLAG_KEY: u8 = 2;
const FLAG_SPLIT: u8 = 4;

/// type, flags, log2 of the Argon2id memory in KiB, Argon2id passes.
const HEADER: usize = 4;
const SALT: usize = 16;
/// Bytes of the anchor block's hash in the typed code.
const ANCHOR: usize = 22;
const MAIN_BLOCK: usize = 6 * text::LINE_BYTES;
const SHARE_BLOCK: usize = 3 * text::LINE_BYTES;

const QR_AAD: &[u8] = b"rootvault-paper-qr";
const TEXT_AAD: &[u8] = b"rootvault-paper-text";

/// Where the one-time key goes after printing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyPlace {
    /// Written by hand into a field of the sheet.
    #[default]
    Sheet,
    /// Written by hand on a page of its own, kept somewhere else.
    Separate,
    /// No one-time key.
    None,
}

impl KeyPlace {
    pub fn parse(s: &str) -> Option<KeyPlace> {
        Some(match s {
            "sheet" => KeyPlace::Sheet,
            "separate" => KeyPlace::Separate,
            "none" => KeyPlace::None,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            KeyPlace::Sheet => "sheet",
            KeyPlace::Separate => "separate",
            KeyPlace::None => "none",
        }
    }
}

/// `need` of `of` sheets restore the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Split {
    pub need: u8,
    pub of: u8,
}

/// What the user chooses for a new paper backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaperOptions {
    /// Its name in the vault's device list.
    pub name: String,
    pub key: KeyPlace,
    /// Restoring also asks for the master password that is valid now.
    pub protect: bool,
    pub split: Option<Split>,
}

impl Default for PaperOptions {
    fn default() -> Self {
        PaperOptions { name: DEFAULT_NAME.into(), key: KeyPlace::Sheet, protect: true, split: None }
    }
}

impl PaperOptions {
    pub fn check(&self) -> Result<()> {
        match self.split {
            Some(s) if s.need < 2 => Err(Error::invalid("at least 2 sheets have to be needed; for 1, make several backups instead")),
            Some(s) if s.need > s.of => Err(Error::invalid("a backup cannot need more sheets than it has")),
            _ => Ok(()),
        }
    }

    /// What a finder can do with this choice, in a sentence or two; the apps show it
    /// under the options.
    pub fn risk(&self) -> String {
        let who = match self.split {
            Some(s) => format!("Whoever has {} of the {} sheets", s.need, s.of),
            None => "Whoever finds the sheet".into(),
        };
        match (self.protect, self.key) {
            (true, KeyPlace::Sheet) => format!("{who} also needs your current master password."),
            (true, KeyPlace::Separate) => format!("{who} also needs the key and your current master password."),
            (true, KeyPlace::None) => format!("{who} also needs your current master password. Without a key, so does everyone who can read the print job."),
            (false, KeyPlace::Sheet) => format!("{who} can read every entry of the vault. In return it still helps if you forget the master password."),
            (false, KeyPlace::Separate) => format!("{who} also needs the key. Sheet and key together show every entry of the vault, also if you forget the master password."),
            (false, KeyPlace::None) => format!("Nothing protects this backup: {} and everyone who can read the print job can read every entry of the vault.", who.replacen('W', "w", 1)),
        }
    }
}

/// How much of the way to the vault store is on the sheet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreNote {
    /// Address and login.
    Complete,
    /// The vault is in a folder of this device.
    Folder,
    /// The address; this device logs in with something it does not know (SSH keys).
    NoLogin,
    /// The address; the login is too long for the QR code.
    TooLong,
}

impl StoreNote {
    /// What a store gives a sheet, before one is made.
    pub fn of(spec: &StoreSpec) -> StoreNote {
        match Locator::parse(&spec.locator) {
            Ok(Locator::Local(_) | Locator::Platform(_)) | Err(_) => StoreNote::Folder,
            Ok(Locator::Sftp { .. }) if spec.auth.is_none() => StoreNote::NoLogin,
            Ok(_) => StoreNote::Complete,
        }
    }

    /// A warning for the user, if there is one.
    pub fn warning(self) -> Option<&'static str> {
        match self {
            StoreNote::Complete => None,
            StoreNote::Folder => Some("This vault is in a folder on this device. A paper backup holds no entries, so you also need a copy of that folder to restore."),
            StoreNote::NoLogin => Some("This device logs in to the vault store with its own SSH key, which is not on the sheet. To restore you need another way to log in."),
            StoreNote::TooLong => Some("The login of the vault store is too long for the QR code. You need it at hand to restore."),
        }
    }
}

/// The encrypted content of the QR code.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    /// The block that added the paper device: verification of the chain starts here.
    anchor: Hash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth: Option<StoreAuth>,
    /// Device secret.
    #[serde(with = "b64_bytes")]
    ds: Vec<u8>,
    height: u64,
    /// The encrypted device seed of the key file, from which the key file is rebuilt.
    #[serde(with = "b64_bytes")]
    seed: Vec<u8>,
    store: String,
    v: u32,
    vault: String,
}

impl Drop for Contents {
    fn drop(&mut self) {
        self.ds.zeroize();
    }
}

/// One printed sheet.
struct Sheet {
    qr: String,
    code: Vec<String>,
}

/// A new paper backup, ready to print. It exists only in memory: it cannot be printed
/// again later.
pub struct PaperBackup {
    pub device: Hash,
    pub vault: String,
    /// When it was made (Unix ms).
    pub created: u64,
    pub options: PaperOptions,
    pub store: StoreNote,
    key: Option<Zeroizing<String>>,
    sheets: Vec<Sheet>,
}

/// What goes on a new sheet.
pub(crate) struct Making<'a> {
    pub device: &'a DeviceKeys,
    pub anchor: Hash,
    pub height: u64,
    pub vault: &'a str,
    pub vault_name: &'a str,
    pub store: &'a StoreSpec,
    pub created: u64,
    pub master_password: &'a [u8],
    pub cost: KdfCost,
}

/// The two encryption keys of a sheet.
fn keys(header: &[u8], salt: &[u8], one_time: &str, password: &[u8], share_secret: Option<&Key>) -> Result<(Key, Key)> {
    let secret = Zeroizing::new([one_time.as_bytes(), password].concat());
    let base = if header[1] & (FLAG_PASSWORD | FLAG_KEY) == 0 {
        // Nothing to slow down a guess for.
        crypto::hkdf_extract(salt, b"rootvault-paper-open")
    } else {
        let params = KdfParams { m: 1u32.checked_shl(header[2].into()).unwrap_or(u32::MAX), p: 1, salt: salt.to_vec(), t: header[3].into() };
        crypto::argon2id(&secret, salt, &params)?
    };
    let mut ikm = Zeroizing::new(base.to_vec());
    if let Some(s) = share_secret {
        ikm.extend_from_slice(s.as_ref());
    }
    Ok((crypto::hkdf(&ikm, &[QR_AAD]), crypto::hkdf(&ikm, &[TEXT_AAD])))
}

fn aad(label: &[u8], head: &[u8]) -> Vec<u8> {
    [label, &[0], head].concat()
}

/// The text key encrypts exactly one message, so the nonce is constant and not printed.
fn text_cipher(key: &Key) -> (XChaCha20Poly1305, XNonce) {
    (XChaCha20Poly1305::new((&**key).into()), XNonce::from([0u8; crypto::NONCE_LEN]))
}

fn set_id(salt: &[u8]) -> [u8; 8] {
    Hash::of(&[b"rootvault-paper-set".as_slice(), salt].concat()).0[..8].try_into().unwrap()
}

fn share_block(salt: &[u8], split: Split, x: u8, y: &Key) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(vec![SHARE, split.need, split.of, x]);
    b.extend_from_slice(&set_id(salt));
    b.extend_from_slice(y.as_ref());
    b.resize(SHARE_BLOCK, 0);
    b
}

/// The QR code with the most redundancy that holds the text.
fn qr_code(text: &str) -> Option<qrcode::QrCode> {
    use qrcode::EcLevel;
    [EcLevel::H, EcLevel::Q, EcLevel::M, EcLevel::L].into_iter().find_map(|l| qrcode::QrCode::with_error_correction_level(text, l).ok())
}

impl PaperBackup {
    pub(crate) fn make(options: &PaperOptions, m: Making<'_>) -> Result<PaperBackup> {
        options.check()?;
        let key = (options.key != KeyPlace::None).then(text::new_key);
        let one_time = match &key {
            Some(k) => normalize_key(k)?,
            None => Zeroizing::new(String::new()),
        };
        let mut flags = 0;
        for (on, flag) in [(options.protect, FLAG_PASSWORD), (key.is_some(), FLAG_KEY), (options.split.is_some(), FLAG_SPLIT)] {
            if on {
                flags |= flag;
            }
        }
        debug_assert!(m.cost.m.is_power_of_two() && m.cost.p == 1 && m.cost.t < 256);
        let mut head = if flags & (FLAG_PASSWORD | FLAG_KEY) == 0 {
            vec![VERSION, flags, 0, 0]
        } else {
            vec![VERSION, flags, m.cost.m.ilog2() as u8, m.cost.t as u8]
        };
        head.extend(crypto::random::<SALT>());
        let password = if options.protect { m.master_password } else { &[] };
        let share_secret = options.split.map(|_| crypto::random_key());
        let (qr_key, text_key) = keys(&head, &head[HEADER..], &one_time, password, share_secret.as_ref())?;

        // The typed code: device secret and the start of the anchor's hash. Everything
        // else is found in the vault store.
        let plain = Zeroizing::new([m.device.secret.as_slice(), &m.anchor.0[..ANCHOR]].concat());
        let (cipher, nonce) = text_cipher(&text_key);
        let sealed = cipher.encrypt(&nonce, Payload { msg: &plain, aad: &aad(TEXT_AAD, &head) }).map_err(|_| Error::Crypto("encryption failed"))?;
        let main = [head.as_slice(), &sealed].concat();
        debug_assert_eq!(main.len(), MAIN_BLOCK);

        let shares: Vec<Zeroizing<Vec<u8>>> = match (options.split, &share_secret) {
            (Some(s), Some(secret)) => {
                shamir::split(secret, s.need, s.of)?.iter().zip(1..).map(|(y, x)| share_block(&head[HEADER..], s, x, y)).collect()
            }
            _ => Vec::new(),
        };

        let mut store = StoreNote::of(m.store);
        let mut contents = Contents {
            anchor: m.anchor,
            auth: m.store.auth.clone(),
            ds: m.device.secret.to_vec(),
            height: m.height,
            seed: m.device.sealed_seed()?,
            store: m.store.locator.clone(),
            v: 1,
            vault: m.vault.to_string(),
        };
        let sheets = loop {
            let plain = Zeroizing::new(encoding::to_canonical(&contents)?);
            let sealed = crypto::seal(&qr_key, &aad(QR_AAD, &head), &plain);
            let body = format!("{QR_PREFIX}{}", text::b32(&[head.as_slice(), &sealed].concat()));
            let mut sheets = Vec::new();
            for share in shares.iter().map(Some).chain(shares.is_empty().then_some(None)) {
                let mut qr = body.clone();
                let mut code = text::lines(&main);
                if let Some(share) = share {
                    qr.push(':');
                    qr.push_str(&text::b32(share));
                    code.extend(text::lines(share));
                }
                sheets.push(Sheet { qr, code });
            }
            if sheets.iter().all(|s| qr_code(&s.qr).is_some()) {
                break sheets;
            }
            if contents.auth.take().is_none() {
                return Err(Error::invalid("the address of the vault store is too long for a QR code"));
            }
            store = StoreNote::TooLong;
        };
        Ok(PaperBackup { device: m.device.id, vault: m.vault_name.to_string(), created: m.created, options: options.clone(), store, key, sheets })
    }

    /// The one-time key to write down by hand. It goes on the screen and nowhere else: not
    /// to the printer, not into a file.
    pub fn key(&self) -> Option<&str> {
        self.key.as_ref().map(|k| k.as_str())
    }

    /// Compare what the user wrote down (typed in again) with the key.
    pub fn check_key(&self, typed: &str) -> Result<()> {
        let Some(key) = &self.key else { return Ok(()) };
        let typed = normalize_key(typed)?;
        if !crypto::ct_eq(typed.as_bytes(), normalize_key(key)?.as_bytes()) {
            return Err(Error::invalid("this is not the key of this backup"));
        }
        Ok(())
    }

    /// What to show after unlocking when Rootvault locked while the user was still writing
    /// down the key (on the way to the printer, say). Apps keep only this text over a
    /// lock: the key opens nothing without the sheet, but the sheet is worthless without
    /// the key. `None` for a backup without a key.
    pub fn reminder(&self) -> Option<Zeroizing<String>> {
        let key = self.key.as_ref()?;
        Some(Zeroizing::new(format!(
            "Rootvault locked before you finished “{}”. Its key is:\n\n{}\n\nWrite it down now if you have not. It is not shown again. If the sheet was not printed, remove the backup under Devices and make a new one.",
            self.options.name,
            key.as_str()
        )))
    }

    /// The QR texts, one per sheet.
    pub fn qr_texts(&self) -> Vec<&str> {
        self.sheets.iter().map(|s| s.qr.as_str()).collect()
    }

    /// The code to type instead of scanning, one text per sheet.
    pub fn typed_codes(&self) -> Vec<String> {
        self.sheets.iter().map(|s| s.code.join("\n")).collect()
    }

    /// Pages of the PDF: one per sheet, and one for a key kept separately.
    pub fn pages(&self) -> usize {
        self.sheets.len() + usize::from(self.options.key == KeyPlace::Separate)
    }

    /// The document to print. It never holds the one-time key.
    pub fn pdf(&self, size: PageSize) -> Result<Vec<u8>> {
        pdf::draw(self, size)
    }

    /// The date on the sheet, `YYYY-MM-DD` (UTC).
    pub fn date(&self) -> String {
        crate::audit::date(self.created)
    }

    /// A name for the PDF file.
    pub fn file_name(&self) -> String {
        format!("rootvault-paper-backup-{}.pdf", self.date())
    }

    /// What to do once it is printed, one step per entry; the apps show the list next to
    /// the key.
    pub fn next_steps(&self) -> Vec<String> {
        let mut v = Vec::new();
        match (self.options.key, self.options.split) {
            (KeyPlace::Sheet, None) => v.push("Write the key into the empty field of the sheet, by hand.".into()),
            (KeyPlace::Sheet, Some(_)) => v.push("Write the key into the empty field of every sheet, by hand. It is the same for all of them.".into()),
            (KeyPlace::Separate, _) => v.push("Write the key on the separate key page, by hand, and keep that page away from the backup.".into()),
            (KeyPlace::None, _) => {}
        }
        if let Some(s) = self.options.split {
            v.push(format!("Keep the {} sheets in different places or give them to different people. Any {} of them restore the vault.", s.of, s.need));
        }
        if self.options.protect {
            v.push(format!("Remember the master password as it is today ({}). This backup keeps asking for it, also after you change it.", self.date()));
        }
        if let Some(w) = self.store.warning() {
            v.push(w.into());
        }
        v
    }
}

// ---------------------------------------------------------------------------
// Restoring

struct Main {
    head: Vec<u8>,
    /// Encrypted content of the QR code.
    qr: Option<Vec<u8>>,
    /// Encrypted content of the typed code.
    typed: Option<Vec<u8>>,
}

/// Collects a paper backup from scanned and typed text, sheet by sheet.
#[derive(Default)]
pub struct PaperInput {
    main: Option<Main>,
    split: Option<Split>,
    set: Option<[u8; 8]>,
    shares: BTreeMap<u8, Key>,
}

/// What an opened paper backup holds.
pub struct PaperSecret {
    pub(crate) secret: Key,
    /// From the QR code; the typed code needs the key file from the store.
    pub(crate) device: Option<DeviceKeys>,
    pub(crate) anchor: Vec<u8>,
    pub(crate) vault: Option<String>,
    /// The vault store on the sheet: absent on the typed code.
    pub store: Option<StoreSpec>,
}

impl PaperSecret {
    /// The store on the sheet if this device can use it as it is. Otherwise the user has
    /// to say where the vault is; [`PaperSecret::store_hint`] helps.
    pub fn usable_store(&self) -> Option<&StoreSpec> {
        self.store.as_ref().filter(|s| StoreNote::of(s) == StoreNote::Complete && s.kind().is_ok_and(|k| k.auth_labels().is_none() || s.auth.is_some()))
    }

    /// The address on the sheet, for prefilling a form.
    pub fn store_hint(&self) -> &str {
        // A folder another Android phone picked means nothing here.
        self.store.as_ref().map(|s| s.locator.as_str()).filter(|l| !l.starts_with("content://")).unwrap_or_default()
    }
}

fn foreign() -> Error {
    Error::invalid("this sheet belongs to another paper backup")
}

/// `at` counts from 0.
fn wrong_line(at: usize) -> Error {
    Error::invalid(format!("there is a mistake in line {}; compare it character by character", at + 1))
}

fn check_head(h: &[u8]) -> Result<()> {
    if h.first() != Some(&VERSION) || h.len() < HEADER + SALT || h[1] & !(FLAG_PASSWORD | FLAG_KEY | FLAG_SPLIT) != 0 {
        return Err(Error::invalid("this paper backup was made by a newer version of Rootvault; update Rootvault to use it"));
    }
    Ok(())
}

impl PaperInput {
    pub fn new() -> PaperInput {
        PaperInput::default()
    }

    /// Whether a scanned text is the QR code of a paper backup.
    pub fn is_paper_qr(text: &str) -> bool {
        text.trim_start().get(..QR_PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(QR_PREFIX))
    }

    /// Add one scanned QR code or the typed code of one sheet; several sheets may be typed
    /// at once. From the second sheet of a split backup its last three lines are enough.
    pub fn add(&mut self, input: &str) -> Result<()> {
        if Self::is_paper_qr(input) {
            self.add_qr(&input.trim()[QR_PREFIX.len()..])
        } else {
            self.add_typed(input)
        }
    }

    /// Add a file: a PDF written by Rootvault. Pictures are read by the apps
    /// ([`crate::qr`]), which hand their text to [`PaperInput::add`].
    pub fn add_pdf(&mut self, bytes: &[u8]) -> Result<()> {
        let codes = pdf::codes(bytes);
        if codes.is_empty() {
            return Err(Error::invalid("this PDF is not a paper backup as Rootvault wrote it; take a picture of the page instead"));
        }
        codes.iter().try_for_each(|c| self.add(c))
    }

    /// Add a file: a PDF as in [`PaperInput::add_pdf`], or a photo or scan of a sheet.
    #[cfg(feature = "qr")]
    pub fn add_file(&mut self, path: &std::path::Path) -> Result<()> {
        use std::io::Read;
        /// A photo has a few MB, a PDF of ours less than one per sheet.
        const MAX: u64 = 256 * 1024 * 1024;
        let mut bytes = Vec::new();
        std::fs::File::open(path)?.take(MAX).read_to_end(&mut bytes)?;
        self.add_file_bytes(&bytes)
    }

    #[cfg(feature = "qr")]
    pub fn add_file_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.starts_with(b"%PDF-") {
            return self.add_pdf(bytes);
        }
        let text = crate::qr::decode_picture(bytes).map_err(|e| Error::invalid(format!("{e} The whole code has to be in the picture, sharp and without shadows.")))?;
        self.add_scan(&text)
    }

    /// Add a scanned code, and only that: other QR codes are an error.
    pub fn add_scan(&mut self, text: &str) -> Result<()> {
        if !Self::is_paper_qr(text) {
            return Err(Error::invalid("this QR code is not a Rootvault paper backup"));
        }
        self.add(text)
    }

    /// How many lines are missing after those typed so far (0: complete), for typing line by
    /// line. A mistake shows as an error right after the line that has it.
    pub fn missing_lines(typed: &str) -> Result<usize> {
        const SHARE_LINES: usize = SHARE_BLOCK / text::LINE_BYTES;
        let lines = text::split_lines(typed)?;
        let line = |at: usize, n: usize| text::line_bytes(&lines[at + n], n).ok_or_else(|| wrong_line(at + n));
        let (mut at, mut missing) = (0, MAIN_BLOCK / text::LINE_BYTES);
        while at < lines.len() {
            let first = line(at, 0)?;
            let (size, after) = match first[0] {
                SHARE => (SHARE_LINES, 0),
                _ => (MAIN_BLOCK / text::LINE_BYTES, if first[1] & FLAG_SPLIT != 0 { SHARE_LINES } else { 0 }),
            };
            let have = size.min(lines.len() - at);
            (1..have).try_for_each(|n| line(at, n).map(drop))?;
            missing = size - have + after;
            at += have;
        }
        Ok(missing)
    }

    /// Whether a typed code is complete, and a line of help for the text field it is typed
    /// into; an error is a mistake in a finished line. Fast enough for every key press.
    pub fn check_typing(typed: &str) -> Result<(bool, String)> {
        if typed.trim().is_empty() {
            return Ok((false, String::new()));
        }
        if Self::is_paper_qr(typed) {
            return Ok((true, String::new()));
        }
        if let Some((before, n)) = text::open_line(typed)? {
            Self::missing_lines(before)?;
            return Ok((false, format!("{n} of {} characters of this line", text::LINE_CHARS)));
        }
        Ok(match Self::missing_lines(typed)? {
            0 => (true, "The code is complete.".into()),
            1 => (false, "Correct so far, 1 line to go.".into()),
            n => (false, format!("Correct so far, {n} lines to go.")),
        })
    }

    fn add_qr(&mut self, text: &str) -> Result<()> {
        let bad = |_| Error::invalid("the QR code of this paper backup is damaged");
        let (body, share) = match text.split_once(':') {
            Some((b, s)) => (b, Some(text::unb32(s).map_err(bad)?)),
            None => (text, None),
        };
        let mut head = text::unb32(body).map_err(bad)?;
        check_head(&head)?;
        let sealed = head.split_off(HEADER + SALT);
        self.add_main(head, |m| m.qr = Some(sealed))?;
        share.map_or(Ok(()), |s| self.add_share(&s))
    }

    fn add_typed(&mut self, text: &str) -> Result<()> {
        let lines = text::split_lines(text)?;
        if lines.is_empty() {
            return Err(Error::invalid("enter the code from the sheet"));
        }
        let mut at = 0;
        while at < lines.len() {
            let first = text::line_bytes(&lines[at], 0).ok_or_else(|| wrong_line(at))?;
            let size = if first[0] == SHARE { SHARE_BLOCK } else { MAIN_BLOCK } / text::LINE_BYTES;
            let mut block = Zeroizing::new(first);
            for n in 1..size {
                let line = lines.get(at + n).ok_or_else(|| Error::invalid(format!("the code is incomplete: line {} is missing", at + n + 1)))?;
                block.extend(text::line_bytes(line, n).ok_or_else(|| wrong_line(at + n))?);
            }
            at += size;
            if block[0] == SHARE {
                self.add_share(&block)?;
            } else {
                check_head(&block)?;
                let (head, sealed) = block.split_at(HEADER + SALT);
                self.add_main(head.to_vec(), |m| m.typed = Some(sealed.to_vec()))?;
            }
        }
        Ok(())
    }

    fn add_main(&mut self, head: Vec<u8>, fill: impl FnOnce(&mut Main)) -> Result<()> {
        let split = head[1] & FLAG_SPLIT != 0;
        let set = set_id(&head[HEADER..]);
        if self.set.is_some_and(|s| s != set) {
            // One sheet of a split backup is there already: do not lose it to a mix-up.
            if self.split.is_some() && !self.shares.is_empty() {
                return Err(foreign());
            }
            *self = PaperInput::default();
        }
        if split {
            self.set = Some(set);
        }
        match &mut self.main {
            Some(m) if m.head == head => fill(m),
            m => fill(m.insert(Main { head, qr: None, typed: None })),
        }
        Ok(())
    }

    fn add_share(&mut self, b: &[u8]) -> Result<()> {
        let bad = || Error::invalid("the share on this sheet is damaged");
        if b.len() != SHARE_BLOCK || b[0] != SHARE || b[44] != 0 {
            return Err(bad());
        }
        let split = Split { need: b[1], of: b[2] };
        let (x, set) = (b[3], b[4..12].try_into().unwrap());
        if split.need < 2 || split.need > split.of || x == 0 || x > split.of {
            return Err(bad());
        }
        if self.set.is_some_and(|s| s != set) || self.split.is_some_and(|s| s != split) {
            return Err(foreign());
        }
        self.set = Some(set);
        self.split = Some(split);
        self.shares.insert(x, Zeroizing::new(b[12..44].try_into().unwrap()));
        Ok(())
    }

    /// Sheets read and sheets needed; (0, 1) at the start.
    pub fn progress(&self) -> (usize, usize) {
        match self.split {
            Some(s) => (self.shares.len(), s.need.into()),
            None => (self.main.is_some().into(), 1),
        }
    }

    /// Everything is there to [`open`](PaperInput::open) it.
    pub fn is_complete(&self) -> bool {
        let (have, need) = self.progress();
        self.main.is_some() && have >= need
    }

    /// What is still missing, for the user; empty when complete.
    pub fn status(&self) -> String {
        let (have, need) = self.progress();
        match (self.main.is_some(), self.is_complete()) {
            (_, true) => String::new(),
            (false, _) if have > 0 => "Now enter all nine lines of one of the sheets.".into(),
            (true, false) if have > 0 => format!("Read {have} of {need} sheets. Go on with the next one."),
            _ => "No sheet read yet.".into(),
        }
    }

    fn flag(&self, f: u8) -> bool {
        self.main.as_ref().is_some_and(|m| m.head[1] & f != 0)
    }

    /// The sheet asks for its one-time key.
    pub fn needs_key(&self) -> bool {
        self.flag(FLAG_KEY)
    }

    /// The sheet asks for the master password from the day it was made.
    pub fn needs_password(&self) -> bool {
        self.flag(FLAG_PASSWORD)
    }

    /// Decrypt it (slow: one Argon2id derivation). `key` and `password` are ignored when
    /// the sheet does not ask for them.
    pub fn open(&self, key: &str, password: &[u8]) -> Result<PaperSecret> {
        let main = self.main.as_ref().filter(|_| self.is_complete()).ok_or_else(|| Error::invalid(self.status()))?;
        let one_time = if self.needs_key() { normalize_key(key)? } else { Zeroizing::new(String::new()) };
        let password = if self.needs_password() { password } else { &[] };
        let share_secret = match self.split {
            Some(s) => Some(shamir::combine(&self.shares.iter().take(s.need.into()).map(|(x, y)| (*x, y)).collect::<Vec<_>>())?),
            None => None,
        };
        let (qr_key, text_key) = keys(&main.head, &main.head[HEADER..], &one_time, password, share_secret.as_ref())?;
        let wrong = || {
            Error::invalid(match (self.needs_key(), self.needs_password()) {
                (_, true) => "this does not open the paper backup. It asks for the master password that was valid on the day it was printed, which may be an older one",
                (true, false) => "this key does not open the paper backup",
                (false, false) => "the paper backup is damaged",
            })
        };
        if let Some(sealed) = &main.qr {
            let plain = crypto::open(&qr_key, &aad(QR_AAD, &main.head), sealed).map_err(|_| wrong())?;
            let c: Contents = encoding::from_canonical(&plain)?;
            if c.v != 1 {
                return Err(Error::Format("unsupported paper backup".into()));
            }
            let secret: Key = Zeroizing::new(c.ds.as_slice().try_into().map_err(|_| Error::Format("invalid paper backup".into()))?);
            return Ok(PaperSecret {
                device: Some(DeviceKeys::from_sealed_seed(secret.clone(), &c.seed)?),
                secret,
                anchor: c.anchor.0.to_vec(),
                vault: Some(c.vault.clone()),
                store: Some(StoreSpec { locator: c.store.clone(), auth: c.auth.clone() }),
            });
        }
        let sealed = main.typed.as_ref().ok_or_else(wrong)?;
        let (cipher, nonce) = text_cipher(&text_key);
        let plain = cipher.decrypt(&nonce, Payload { msg: sealed, aad: &aad(TEXT_AAD, &main.head) }).map(Zeroizing::new).map_err(|_| wrong())?;
        Ok(PaperSecret {
            secret: Zeroizing::new(plain[..32].try_into().map_err(|_| Error::Decrypt)?),
            device: None,
            anchor: plain[32..].to_vec(),
            vault: None,
            store: None,
        })
    }
}

#[cfg(test)]
mod tests;
