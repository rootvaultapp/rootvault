//! Device pairing: requests, out-of-band verification codes and sign-in files (format.md §9).

use serde::{Deserialize, Serialize};

use crate::crypto::{self, Hash, KdfParams, KemSecret};
use crate::encoding::{self, b64_bytes, b64_list};
use crate::error::{Error, Result};

/// Fixed emoji palette for verification grids. Part of the format: never reorder.
/// All entries are single code points with default emoji presentation (Unicode ≤ 11).
pub const PALETTE: [&str; 200] = [
    "🐶", "🐱", "🐭", "🐹", "🐰", "🦊", "🐻", "🐼", "🐨", "🐯",
    "🦁", "🐮", "🐷", "🐸", "🐵", "🐔", "🐧", "🐦", "🦆", "🦅",
    "🦉", "🦇", "🐺", "🐗", "🐴", "🦄", "🐝", "🐛", "🦋", "🐌",
    "🐞", "🐜", "🐢", "🐍", "🦎", "🦖", "🐙", "🦑", "🦐", "🦀",
    "🐠", "🐬", "🐳", "🦈", "🐊", "🐅", "🦓", "🦍", "🐘", "🐪",
    "🦒", "🦘", "🦜", "🍎", "🍊", "🍋", "🍌", "🍉", "🍇", "🍓",
    "🍒", "🍑", "🍍", "🥥", "🥝", "🍅", "🍆", "🥑", "🥦", "🥕",
    "🌽", "🥐", "🧀", "🥚", "🍳", "🍔", "🍟", "🍕", "🌮", "🍩",
    "🍪", "🎂", "🍬", "🍯", "☕", "🍺", "🌵", "🌲", "🌳", "🌴",
    "🌱", "🌿", "🍀", "🍁", "🍄", "🌷", "🌹", "🌻", "🌸", "🌍",
    "🌙", "⭐", "🌈", "🔥", "⛄", "🌊", "💧", "⚡", "🌀", "⌚",
    "📱", "💻", "📷", "🎥", "📺", "📻", "⏰", "🔋", "🔌", "💡",
    "💰", "💎", "🔧", "🔨", "🧲", "💣", "🔪", "🧭", "🔮", "🔭",
    "🔬", "💊", "🧪", "🧹", "🔑", "🚪", "🧸", "🎁", "🎈", "🎀",
    "🎉", "📦", "📝", "📎", "🔒", "🔔", "📣", "🎸", "🎺", "🎻",
    "🥁", "🎲", "🎯", "🎮", "🧩", "⚽", "🏀", "🏈", "⚾", "🎾",
    "🎱", "🏓", "🏸", "🚗", "🚕", "🚙", "🚌", "🚓", "🚑", "🚒",
    "🚚", "🚜", "🛵", "🚲", "🛴", "🚂", "🚀", "🛸", "🚁", "⛵",
    "🚤", "🛶", "⚓", "🏠", "🏰", "🗼", "⛺", "🎡", "🎢", "🗽",
    "👑", "🎩", "👓", "🧢", "👟", "👠", "🧤", "🧣", "💍", "🌂",
];

/// Upper memory bound (KiB) for Argon2id parameters in pairing requests.
pub const MAX_PAIRING_M_KIB: u32 = 256 * 1024;

/// Out-of-band verification code shown on both devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Code {
    pub emojis: [&'static str; 9],
    /// 15 uppercase letters, formatted `ABCDE-FGHIJ-KLMNO`.
    pub letters: String,
}

impl Code {
    pub fn from_hash(h: &[u8; 32]) -> Code {
        let hi = u128::from_be_bytes(h[..16].try_into().unwrap()) % 200u128.pow(9);
        let lo = u128::from_be_bytes(h[16..].try_into().unwrap()) % 26u128.pow(15);
        let mut emojis = [""; 9];
        let mut v = hi;
        for slot in emojis.iter_mut().rev() {
            *slot = PALETTE[(v % 200) as usize];
            v /= 200;
        }
        let mut letters = [b'A'; 15];
        let mut v = lo;
        for slot in letters.iter_mut().rev() {
            *slot = b'A' + (v % 26) as u8;
            v /= 26;
        }
        let l = String::from_utf8(letters.to_vec()).unwrap();
        Code { emojis, letters: format!("{}-{}-{}", &l[..5], &l[5..10], &l[10..]) }
    }

    /// The 3×3 grid as three lines.
    pub fn grid(&self) -> [String; 3] {
        [0, 1, 2].map(|r| self.emojis[r * 3..r * 3 + 3].join(" "))
    }
}

/// Pairing request written by the new device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    /// Latest block hash as seen by the new device (absent for file-based onboarding).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<Hash>,
    pub kdf: KdfParams,
    /// The new device's key file.
    #[serde(with = "b64_bytes")]
    pub key: Vec<u8>,
    pub name: String,
    pub v: u32,
}

impl Request {
    pub fn parse(bytes: &[u8]) -> Result<Request> {
        let r: Request = encoding::from_canonical(bytes)?;
        if r.v != 1 {
            return Err(Error::Format("unsupported pairing request version".into()));
        }
        if r.name.trim().is_empty() || r.name.len() > 64 {
            return Err(Error::Format("invalid device name".into()));
        }
        // Requests are unauthenticated: cap the work they can demand.
        if r.kdf.m > MAX_PAIRING_M_KIB || r.kdf.t > 10 || r.kdf.p > 4 || r.kdf.salt.len() != 16 {
            return Err(Error::Format("pairing request asks for unreasonable Argon2id parameters".into()));
        }
        Ok(r)
    }

    /// Device id of the requesting device.
    pub fn device_id(&self) -> Hash {
        Hash::of(&self.key)
    }
}

/// Code over the whole request (vault store pairing, and first file-based check).
pub fn request_code(request_bytes: &[u8], kdf: &KdfParams) -> Result<Code> {
    let h = Hash::of(request_bytes);
    let k = crypto::argon2id(&h.0, &kdf.salt, kdf)?;
    Ok(Code::from_hash(&k))
}

/// Second file-based check over the new block and the request.
pub fn signin_code(new_block: &Hash, request_bytes: &[u8], kdf: &KdfParams) -> Result<Code> {
    let mut input = new_block.0.to_vec();
    input.extend_from_slice(&Hash::of(request_bytes).0);
    let k = crypto::argon2id(&input, &kdf.salt, kdf)?;
    Ok(Code::from_hash(&k))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigninFile {
    #[serde(with = "b64_bytes")]
    ct: Vec<u8>,
    v: u32,
}

/// Content of `rootvault-signin.txt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signin {
    /// The previous block and the new block, as file bytes.
    #[serde(with = "b64_list")]
    pub blocks: Vec<Vec<u8>>,
    pub store: String,
    pub v: u32,
    pub vault: String,
}

const SIGNIN_AAD: &[u8] = b"rootvault-signin";

pub fn seal_signin(kem_pk: &[u8], signin: &Signin) -> Result<Vec<u8>> {
    let (ss, ct) = crypto::kem_encapsulate(kem_pk)?;
    let key = crypto::hkdf(ss.as_ref(), &[b"rootvault-signin"]);
    let plain = zeroize::Zeroizing::new(encoding::to_canonical(signin)?);
    let mut out = ct;
    out.extend(crypto::seal(&key, SIGNIN_AAD, &plain));
    encoding::to_canonical(&SigninFile { ct: out, v: 1 })
}

pub fn open_signin(kem: &KemSecret, bytes: &[u8]) -> Result<Signin> {
    let f: SigninFile = encoding::from_canonical(bytes)?;
    if f.v != 1 || f.ct.len() <= crypto::XWING_CT_LEN {
        return Err(Error::Format("invalid sign-in file".into()));
    }
    let (ct, sealed) = f.ct.split_at(crypto::XWING_CT_LEN);
    let ss = kem.decapsulate(ct)?;
    let key = crypto::hkdf(ss.as_ref(), &[b"rootvault-signin"]);
    let plain = crypto::open(&key, SIGNIN_AAD, sealed)?;
    let s: Signin = encoding::from_canonical(&plain)?;
    if s.v != 1 || s.blocks.len() != 2 {
        return Err(Error::Format("invalid sign-in payload".into()));
    }
    Ok(s)
}

/// QR pairing, second code (README "2-Way QR-Code", format.md §9): what the old device
/// shows after it approved the request it scanned. The blocks are in the store already,
/// so the code names them by hash and carries the store with its credentials; the new
/// device needs nothing typed. Sealed to the new device's key like a sign-in file.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrSignin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<crate::store::StoreAuth>,
    /// Height and hash of the new block; the previous block is one lower.
    pub block: String,
    pub height: u64,
    pub prev: String,
    pub store: String,
    pub v: u32,
    pub vault: String,
}

impl std::fmt::Debug for QrSignin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "QrSignin({} at {}, block {} {})", self.vault, self.store, self.height, self.block)
    }
}

const QR_AAD: &[u8] = b"rootvault-qr-signin";

pub fn seal_qr_signin(kem_pk: &[u8], s: &QrSignin) -> Result<Vec<u8>> {
    let (ss, ct) = crypto::kem_encapsulate(kem_pk)?;
    let key = crypto::hkdf(ss.as_ref(), &[QR_AAD]);
    let plain = zeroize::Zeroizing::new(encoding::to_canonical(s)?);
    let mut out = ct;
    out.extend(crypto::seal(&key, QR_AAD, &plain));
    Ok(out)
}

pub fn open_qr_signin(kem: &KemSecret, bytes: &[u8]) -> Result<QrSignin> {
    if bytes.len() <= crypto::XWING_CT_LEN {
        return Err(Error::Format("this QR code is not a Rootvault sign-in code".into()));
    }
    let (ct, sealed) = bytes.split_at(crypto::XWING_CT_LEN);
    let ss = kem.decapsulate(ct)?;
    let key = crypto::hkdf(ss.as_ref(), &[QR_AAD]);
    let plain = zeroize::Zeroizing::new(
        crypto::open(&key, QR_AAD, sealed).map_err(|_| Error::invalid("this QR code was made for another device or another join"))?,
    );
    let s: QrSignin = encoding::from_canonical(&plain)?;
    if s.v != 1 || s.height == 0 {
        return Err(Error::Format("invalid sign-in code".into()));
    }
    Ok(s)
}

/// Payload bytes per QR frame. About 680 characters per code after base64 and the
/// header, which is QR version 20 or less: small enough to scan from a phone screen
/// with a laptop webcam.
pub const QR_FRAME_BYTES: usize = 480;
/// Most frames a scanned payload may announce. The frame header comes from the camera,
/// i.e. untrusted input; this bounds the memory it can make us reserve (~120 KiB).
pub const QR_MAX_FRAMES: usize = 256;
const QR_PREFIX: &str = "RV1";

/// Split `payload` into the texts of an animated QR code, shown in a loop:
/// `RV1:<index>:<count>:<id>:<base64url part>`, `id` naming the payload so frames of
/// different codes never mix.
pub fn qr_frames(payload: &[u8]) -> Vec<String> {
    let id = encoding::hex(&Hash::of(payload).0[..6]);
    let parts: Vec<&[u8]> = if payload.is_empty() { vec![&[][..]] } else { payload.chunks(QR_FRAME_BYTES).collect() };
    let n = parts.len();
    parts.iter().enumerate().map(|(i, p)| format!("{QR_PREFIX}:{i}:{n}:{id}:{}", encoding::b64(p))).collect()
}

/// Collects the frames of an animated QR code in any order.
#[derive(Default)]
pub struct QrAssembler {
    id: String,
    parts: Vec<Option<Vec<u8>>>,
}

impl QrAssembler {
    pub fn new() -> QrAssembler {
        QrAssembler::default()
    }

    /// (frames seen, frames in total); (0, 0) before the first frame.
    pub fn progress(&self) -> (usize, usize) {
        (self.parts.iter().filter(|p| p.is_some()).count(), self.parts.len())
    }

    /// Add one scanned text. Returns the payload once every frame was seen. A frame of
    /// another code starts over with that code (the user pointed the camera elsewhere).
    pub fn push(&mut self, text: &str) -> Result<Option<Vec<u8>>> {
        let bad = || Error::invalid("this QR code is not a Rootvault pairing code");
        let mut it = text.trim().splitn(5, ':');
        if it.next() != Some(QR_PREFIX) {
            return Err(bad());
        }
        let i: usize = it.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
        let n: usize = it.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
        let id = it.next().filter(|v| v.len() == 12).ok_or_else(bad)?;
        let part = encoding::unb64(it.next().ok_or_else(bad)?).map_err(|_| bad())?;
        if n == 0 || n > QR_MAX_FRAMES || i >= n || part.len() > QR_FRAME_BYTES {
            return Err(bad());
        }
        if self.id != id || self.parts.len() != n {
            self.id = id.to_string();
            self.parts = vec![None; n];
        }
        self.parts[i] = Some(part);
        if self.parts.iter().any(Option::is_none) {
            return Ok(None);
        }
        let payload: Vec<u8> = self.parts.iter().flatten().flatten().copied().collect();
        if encoding::hex(&Hash::of(&payload).0[..6]) != self.id {
            // A misread frame: start over rather than hand on wrong bytes.
            self.parts = vec![None; n];
            return Ok(None);
        }
        Ok(Some(payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_is_unique_single_codepoints() {
        let mut seen = std::collections::BTreeSet::new();
        for e in PALETTE {
            assert_eq!(e.chars().count(), 1, "{e}");
            assert!(seen.insert(e), "duplicate {e}");
        }
    }

    #[test]
    fn code_is_deterministic_and_sensitive() {
        let a = Code::from_hash(&[1; 32]);
        assert_eq!(a, Code::from_hash(&[1; 32]));
        let mut h = [1; 32];
        h[31] ^= 1;
        let b = Code::from_hash(&h);
        assert_eq!(a.emojis, b.emojis);
        assert_ne!(a.letters, b.letters);
        assert_eq!(a.letters.len(), 17);
        assert!(a.letters.chars().all(|c| c == '-' || c.is_ascii_uppercase()));
        assert_eq!(Code::from_hash(&[0; 32]).emojis, [PALETTE[0]; 9]);
    }

    #[test]
    fn request_limits() {
        let ok = Request {
            block: None,
            kdf: KdfParams { m: 64 * 1024, p: 1, salt: vec![0; 16], t: 3 },
            key: vec![1; 32],
            name: "Phone".into(),
            v: 1,
        };
        let parses = |r: &Request| Request::parse(&encoding::to_canonical(r).unwrap()).is_ok();
        assert!(parses(&ok));
        let bad: [fn(&mut Request); 7] = [
            |r| r.kdf.m = MAX_PAIRING_M_KIB + 1,
            |r| r.kdf.t = 11,
            |r| r.kdf.p = 5,
            |r| r.kdf.salt = vec![0; 8],
            |r| r.name = "  ".into(),
            |r| r.name = "a".repeat(65),
            |r| r.v = 2,
        ];
        for (i, f) in bad.iter().enumerate() {
            let mut r = ok.clone();
            f(&mut r);
            assert!(!parses(&r), "case {i}");
        }
    }

    #[test]
    fn signin_roundtrip() {
        let kem = KemSecret::from_seed(crypto::random_key());
        let s = Signin { blocks: vec![b"a".to_vec(), b"b".to_vec()], store: "/x".into(), v: 1, vault: "00".into() };
        let bytes = seal_signin(&kem.public(), &s).unwrap();
        assert_eq!(open_signin(&kem, &bytes).unwrap(), s);
        let other = KemSecret::from_seed(crypto::random_key());
        assert!(open_signin(&other, &bytes).is_err());
    }

    #[test]
    fn qr_frames_round_trip_in_any_order() {
        let payload: Vec<u8> = (0..2000u32).map(|i| (i * 7) as u8).collect();
        let frames = qr_frames(&payload);
        assert_eq!(frames.len(), 5);
        assert!(frames.iter().all(|f| f.len() < 700));
        let mut a = QrAssembler::new();
        // A frame of another code first, then this code backwards, one frame twice.
        assert!(a.push(&qr_frames(b"other")[0]).unwrap().is_some());
        let mut a = QrAssembler::new();
        for f in frames.iter().rev().skip(1) {
            assert_eq!(a.push(f).unwrap(), None);
        }
        assert_eq!(a.push(&frames[1]).unwrap(), None);
        assert_eq!(a.progress(), (4, 5));
        assert_eq!(a.push(&frames[4]).unwrap(), Some(payload));
        assert!(a.push("otpauth://totp/x").is_err());
        assert!(a.push("RV1:0:100000:000000000000:AA").is_err());
    }
}
