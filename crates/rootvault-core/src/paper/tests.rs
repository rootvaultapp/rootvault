use super::*;

const COST: KdfCost = KdfCost { m: 8, t: 1, p: 1 };

fn store() -> StoreSpec {
    StoreSpec {
        locator: "https://cloud.example.org/remote.php/dav/files/alice/Vault".into(),
        auth: Some(StoreAuth::Basic { password: "aBcDe-fGhIj-kLmNo-pQrSt-uVwXy".into(), user: "alice".into() }),
    }
}

fn make(options: &PaperOptions, store: &StoreSpec) -> (PaperBackup, DeviceKeys) {
    let device = DeviceKeys::generate().unwrap();
    let m = Making {
        device: &device,
        anchor: Hash::of(b"anchor"),
        height: 3,
        vault: "00112233445566778899aabbccddeeff",
        vault_name: "Family (Müller)",
        store,
        created: 1_798_200_000_000,
        master_password: b"hunter2",
        cost: COST,
    };
    (PaperBackup::make(options, m).unwrap(), device)
}

fn options(key: KeyPlace, protect: bool, split: Option<Split>) -> PaperOptions {
    PaperOptions { name: "Safe".into(), key, protect, split }
}

fn all() -> Vec<PaperOptions> {
    let mut v = Vec::new();
    for key in [KeyPlace::Sheet, KeyPlace::Separate, KeyPlace::None] {
        for protect in [true, false] {
            for split in [None, Some(Split { need: 2, of: 3 })] {
                v.push(options(key, protect, split));
            }
        }
    }
    v
}

#[test]
fn scan_and_typed_code_restore_every_kind() {
    for o in all() {
        let (b, device) = make(&o, &store());
        assert_eq!(b.key().is_some(), o.key != KeyPlace::None);
        let key = b.key().unwrap_or("").to_string();
        let n = o.split.map_or(1, |s| usize::from(s.need));
        for texts in [b.qr_texts().iter().map(|s| s.to_string()).collect::<Vec<_>>(), b.typed_codes()] {
            assert_eq!(texts.len(), o.split.map_or(1, |s| s.of.into()));
            let scanned = PaperInput::is_paper_qr(&texts[0]);
            let mut input = PaperInput::new();
            assert_eq!(input.progress(), (0, 1));
            for (i, t) in texts.iter().rev().take(n).enumerate() {
                assert!(!input.is_complete());
                assert!(input.open(&key, b"hunter2").is_err());
                input.add(t).unwrap();
                input.add(t).unwrap();
                assert_eq!(input.progress(), (i + 1, n));
            }
            assert!(input.is_complete() && input.status().is_empty());
            assert_eq!((input.needs_key(), input.needs_password()), (o.key != KeyPlace::None, o.protect));
            let s = input.open(&key, b"hunter2").unwrap();
            assert_eq!(*s.secret, *device.secret);
            assert!(Hash::of(b"anchor").0.starts_with(&s.anchor));
            assert_eq!(s.store.is_some(), scanned);
            if let Some(d) = &s.device {
                assert_eq!((d.id, &d.key_file), (device.id, &device.key_file));
                assert_eq!(s.usable_store(), Some(&store()));
            }
            if o.protect {
                assert!(input.open(&key, b"hunter3").is_err());
            }
            if o.key != KeyPlace::None {
                assert!(input.open(&text::new_key(), b"hunter2").is_err());
                assert!(input.open("", b"hunter2").is_err());
            }
        }
    }
}

#[test]
fn later_sheets_need_only_their_share_lines() {
    let (b, device) = make(&options(KeyPlace::Sheet, true, Some(Split { need: 3, of: 4 })), &store());
    let codes = b.typed_codes();
    let share = |i: usize| codes[i].lines().skip(6).collect::<Vec<_>>().join("\n");
    let mut input = PaperInput::new();
    input.add(&share(3)).unwrap();
    assert!(input.status().contains("nine lines"), "{}", input.status());
    input.add(&codes[0]).unwrap();
    assert_eq!(input.progress(), (2, 3));
    // A scanned sheet and typed lines go together.
    input.add(b.qr_texts()[1]).unwrap();
    assert_eq!(*input.open(b.key().unwrap(), b"hunter2").unwrap().secret, *device.secret);

    // A sheet of another backup is refused and changes nothing.
    let (other, _) = make(&options(KeyPlace::Sheet, true, Some(Split { need: 3, of: 4 })), &store());
    assert!(input.add(other.qr_texts()[0]).unwrap_err().to_string().contains("another paper backup"));
    assert!(input.add(&other.typed_codes()[0]).is_err());
    assert_eq!(input.progress(), (3, 3));

    // Without a split the last sheet counts.
    let (one, _) = make(&PaperOptions::default(), &store());
    let (two, d2) = make(&PaperOptions::default(), &store());
    let mut input = PaperInput::new();
    input.add(one.qr_texts()[0]).unwrap();
    input.add(two.qr_texts()[0]).unwrap();
    assert_eq!(*input.open(two.key().unwrap(), b"hunter2").unwrap().secret, *d2.secret);
}

#[test]
fn typing_mistakes_name_the_line() {
    let (b, _) = make(&PaperOptions::default(), &store());
    let code = &b.typed_codes()[0];
    let mut lines: Vec<String> = code.lines().map(str::to_string).collect();
    assert_eq!(lines.len(), 6);
    lines.swap(2, 3);
    assert!(PaperInput::new().add(&lines.join("\n")).unwrap_err().to_string().contains("line 3"));
    lines.swap(2, 3);
    let c = if lines[4].starts_with('7') { "8" } else { "7" };
    lines[4].replace_range(..1, c);
    assert!(PaperInput::new().add(&lines.join("\n")).unwrap_err().to_string().contains("line 5"));
    assert!(PaperInput::new().add(&code[..code.len() - 30]).unwrap_err().to_string().contains("line 6 is missing"));
    assert!(PaperInput::new().add("").is_err());
    assert!(PaperInput::new().add("hello world").is_err());
    PaperInput::new().add(&code.to_lowercase().replace('0', "o").replace(' ', "")).unwrap();
}

#[test]
fn damaged_and_hostile_codes_are_errors() {
    let (b, _) = make(&options(KeyPlace::None, false, Some(Split { need: 2, of: 2 })), &store());
    let qr = b.qr_texts()[0].to_string();
    for end in 0..qr.len() {
        let mut i = PaperInput::new();
        let _ = i.add(&qr[..end]);
        assert!(i.open("", b"").is_err());
    }
    // A header asking for absurd Argon2id costs, unknown flags, another version.
    for head in [[1, FLAG_KEY, 255, 255], [1, FLAG_KEY, 31, 1], [1, 0x80, 0, 0], [9, 0, 0, 0]] {
        let mut body = head.to_vec();
        body.resize(80, 7);
        let mut i = PaperInput::new();
        let r = i.add(&format!("{QR_PREFIX}{}", text::b32(&body)));
        assert!(r.is_err() || i.open(&text::new_key(), b"").is_err());
    }
    // A changed header does not decrypt.
    let raw = text::unb32(qr[QR_PREFIX.len()..].split(':').next().unwrap()).unwrap();
    let mut changed = raw.clone();
    changed[1] ^= FLAG_PASSWORD;
    let mut i = PaperInput::new();
    i.add(&format!("{QR_PREFIX}{}", text::b32(&changed))).unwrap();
    assert!(i.open("", b"").is_err());
}

#[test]
fn neither_print_nor_file_holds_the_key() {
    for o in all() {
        let (b, _) = make(&o, &store());
        for size in [PageSize::A4, PageSize::Letter] {
            let pdf = b.pdf(size).unwrap();
            assert!(pdf.starts_with(b"%PDF-1.4\n") && pdf.ends_with(b"%%EOF\n"));
            let text = String::from_utf8_lossy(&pdf).to_uppercase();
            if let Some(k) = b.key() {
                assert!(!text.contains(k) && !text.contains(&k.replace('-', "")));
                b.check_key(&k.to_lowercase()).unwrap();
                assert!(b.check_key(&text::new_key()).is_err());
            }
            for secret in ["HUNTER2", "KLMNO", "CLOUD.EXAMPLE.ORG"] {
                assert!(!text.contains(secret), "{secret}");
            }
            let pages = usize::from(o.split.map_or(1, |s| s.of)) + usize::from(o.key == KeyPlace::Separate);
            assert_eq!((b.pages(), String::from_utf8_lossy(&pdf).matches("/Type /Page ").count()), (pages, pages));
            // Restoring from the file itself.
            let mut i = PaperInput::new();
            i.add_pdf(&pdf).unwrap();
            i.open(b.key().unwrap_or(""), b"hunter2").unwrap();
        }
    }
    assert!(PaperInput::new().add_pdf(b"%PDF-1.7\n%x\n1 0 obj").is_err());
}

#[test]
fn qr_has_the_highest_redundancy() {
    let (b, _) = make(&PaperOptions::default(), &store());
    let (c, split) = (qr_code(b.qr_texts()[0]).unwrap(), make(&options(KeyPlace::Sheet, true, Some(Split { need: 2, of: 3 })), &store()).0);
    assert_eq!(c.error_correction_level(), qrcode::EcLevel::H);
    assert!(c.width() <= 145, "{}", c.width());
    assert_eq!(qr_code(split.qr_texts()[0]).unwrap().error_correction_level(), qrcode::EcLevel::H);
    // A login that is too long is left out rather than failing.
    let long = StoreSpec { auth: Some(StoreAuth::S3 { access_key: "a".into(), secret_key: "s".into(), session_token: Some("t".repeat(4000)) }), locator: "s3://bucket/vault".into() };
    let (b, _) = make(&PaperOptions::default(), &long);
    assert_eq!(b.store, StoreNote::TooLong);
    let mut i = PaperInput::new();
    i.add(b.qr_texts()[0]).unwrap();
    let s = i.open(b.key().unwrap(), b"hunter2").unwrap();
    assert!(s.usable_store().is_none());
    assert_eq!(s.store_hint(), "s3://bucket/vault");
}

#[test]
fn choices_are_checked() {
    assert!(options(KeyPlace::Sheet, true, Some(Split { need: 1, of: 3 })).check().is_err());
    assert!(options(KeyPlace::Sheet, true, Some(Split { need: 4, of: 3 })).check().is_err());
    for o in all() {
        o.check().unwrap();
        assert!(o.risk().ends_with('.'));
    }
}

/// Writes the sheets to look at: `ROOTVAULT_PAPER_OUT=dir cargo test … -- --ignored`.
#[test]
#[ignore = "writes files for a look at the layout"]
fn write_samples() {
    let dir = std::path::PathBuf::from(std::env::var_os("ROOTVAULT_PAPER_OUT").expect("set ROOTVAULT_PAPER_OUT"));
    for o in all() {
        let (b, _) = make(&o, &store());
        for (size, name) in [(PageSize::A4, "a4"), (PageSize::Letter, "letter")] {
            let split = if o.split.is_some() { "-split" } else { "" };
            let pw = if o.protect { "-pw" } else { "" };
            std::fs::write(dir.join(format!("{}{pw}{split}-{name}.pdf", o.key.as_str())), b.pdf(size).unwrap()).unwrap();
        }
    }
}

#[test]
fn typing_line_by_line() {
    let (b, _) = make(&PaperOptions::default(), &store());
    let code = b.typed_codes()[0].clone();
    let l: Vec<&str> = code.lines().collect();
    let left = |typed: &[&str]| PaperInput::missing_lines(&typed.join("\n")).unwrap();
    assert_eq!((0..=6).map(|n| left(&l[..n])).collect::<Vec<_>>(), [6, 5, 4, 3, 2, 1, 0]);
    assert!(PaperInput::missing_lines(&[l[0], l[2]].join("\n")).unwrap_err().to_string().contains("line 2"));

    let typing = |t: &str| PaperInput::check_typing(t).map(|(done, _)| done);
    for n in 0..code.len() {
        assert!(!typing(&code[..n]).unwrap(), "{n}");
    }
    assert!(typing(&code).unwrap() && typing(&format!("{}\n\n", code.to_lowercase())).unwrap());
    assert!(typing(&code.replace([' ', '\n'], "")).unwrap(), "without line breaks");
    let swapped = format!("{}\n{}\n{}", l[0], l[2], &l[3][..4]);
    assert!(typing(&swapped).unwrap_err().to_string().contains("line 2"));

    let (b, _) = make(&options(KeyPlace::None, false, Some(Split { need: 2, of: 2 })), &store());
    let (one, two) = (b.typed_codes()[0].clone(), b.typed_codes()[1].clone());
    let l: Vec<&str> = one.lines().chain(two.lines().skip(6)).collect();
    assert_eq!((0..=12).map(|n| left(&l[..n])).collect::<Vec<_>>(), [6, 8, 7, 6, 5, 4, 3, 2, 1, 0, 2, 1, 0]);
}

/// A picture of a code, 5 pixels per module, with a round stain over about 7 % of it, beside
/// the finder patterns.
#[cfg(feature = "qr")]
fn stained(text: &str) -> Vec<u8> {
    let c = qr_code(text).unwrap();
    let (n, px) = (c.width(), 5);
    let colors = c.to_colors();
    let side = ((n + 8) * px) as u32;
    let (center, r) = (i64::from(side) * 6 / 10, i64::from(side) * 15 / 100);
    let img = image::GrayImage::from_fn(side, side, |x, y| {
        if (i64::from(x) - center).pow(2) + (i64::from(y) - center).pow(2) < r * r {
            return image::Luma([90]);
        }
        let (x, y) = ((x as usize / px).wrapping_sub(4), (y as usize / px).wrapping_sub(4));
        image::Luma([if x < n && y < n && colors[y * n + x] == qrcode::Color::Dark { 40 } else { 215 }])
    });
    let mut out = std::io::Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Png).unwrap();
    out.into_inner()
}

/// A photo of a sheet with a stain on the code still reads.
#[cfg(feature = "qr")]
#[test]
fn stained_picture() {
    let (b, _) = make(&PaperOptions::default(), &store());
    let mut i = PaperInput::new();
    i.add_file_bytes(&stained(b.qr_texts()[0])).unwrap();
    i.open(b.key().unwrap(), b"hunter2").unwrap();
    assert!(PaperInput::new().add_file_bytes(b"GIF89a").is_err());
}

/// Codes as big as on a sheet, always the same ones: the decoder misses some of them unless the
/// picture is turned.
#[cfg(feature = "qr")]
#[test]
fn every_code_reads_from_a_picture() {
    for i in 0..12u32 {
        let text: String = (0..13u32).map(|n| Hash::of(&[i.to_be_bytes(), n.to_be_bytes()].concat()).to_hex().to_uppercase()).collect();
        assert_eq!(qr_code(&text).unwrap().width(), 121, "as on a sheet");
        assert_eq!(crate::qr::decode_picture(&stained(&text)), Ok(text), "code {i}");
    }
}
