//! Draws a paper backup as a PDF with the standard fonts and without any library: text,
//! lines and the QR code as filled squares.
//!
//! The one-time key is not passed in here on purpose. The QR texts also stand in comments
//! of the file, so that Rootvault can restore from the PDF itself.

use super::{KeyPlace, PaperBackup, QR_PREFIX, Sheet, StoreNote, qr_code};
use crate::error::{Error, Result};

/// Paper sizes, in points (1/72 inch).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PageSize {
    #[default]
    A4,
    Letter,
}

impl PageSize {
    /// The usual paper of the user's region (`LC_ALL`, `LC_PAPER`, `LANG`).
    pub fn from_env() -> PageSize {
        ["LC_ALL", "LC_PAPER", "LANG"].iter().find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty())).map_or(PageSize::A4, |l| PageSize::for_locale(&l))
    }

    /// For a locale such as `en_US.UTF-8`.
    pub fn for_locale(locale: &str) -> PageSize {
        let region = locale.split(['.', '@']).next().and_then(|l| l.split(['_', '-']).nth(1)).unwrap_or("");
        match region {
            "US" | "CA" | "MX" | "PH" | "CL" | "CO" | "VE" | "PR" | "GT" | "CR" | "PA" | "SV" | "NI" | "DO" => PageSize::Letter,
            _ => PageSize::A4,
        }
    }

    fn points(self) -> (f64, f64) {
        match self {
            PageSize::A4 => (595.0, 842.0),
            PageSize::Letter => (612.0, 792.0),
        }
    }
}

const MARGIN: f64 = 42.0;
/// The QR code is this wide if the page has room: 15 cm.
const QR_WIDTH: f64 = 425.0;
const QUIET: usize = 4;

#[derive(Clone, Copy, PartialEq)]
enum Font {
    Regular = 1,
    Bold = 2,
    Mono = 3,
}

/// Widths of the characters 32 to 126 in thousandths of the font size (Adobe AFM files).
#[rustfmt::skip]
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667,
    611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833,
    556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];
#[rustfmt::skip]
const HELVETICA_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667,
    611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889,
    611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

fn width(text: &str, font: Font, size: f64) -> f64 {
    let units: u32 = text
        .chars()
        .map(|c| match (font, c) {
            (Font::Mono, _) => 600,
            (Font::Regular, ' '..='~') => HELVETICA[c as usize - 32].into(),
            (Font::Bold, ' '..='~') => HELVETICA_BOLD[c as usize - 32].into(),
            (Font::Regular, '“' | '”') => 333,
            (Font::Bold, '“' | '”') => 500,
            (_, '·') => 278,
            (_, '…') => 1000,
            _ => 611,
        })
        .sum();
    f64::from(units) * size / 1000.0
}

/// WinAnsiEncoding; characters it lacks become `?`.
fn ansi(c: char) -> u8 {
    match c {
        ' '..='~' | '\u{a0}'..='\u{ff}' => c as u8,
        '€' => 0x80,
        '…' => 0x85,
        '‘' => 0x91,
        '’' => 0x92,
        '“' => 0x93,
        '”' => 0x94,
        '•' => 0x95,
        '–' => 0x96,
        '—' => 0x97,
        _ => b'?',
    }
}

/// Shorten a name so that it fits.
fn fit(text: &str, font: Font, size: f64, max: f64) -> String {
    if width(text, font, size) <= max {
        return text.to_string();
    }
    let mut t: String = text.to_string();
    while !t.is_empty() && width(&t, font, size) + width("…", font, size) > max {
        t.pop();
    }
    t + "…"
}

struct Page {
    ops: Vec<u8>,
    w: f64,
    /// Where the next line goes, from the bottom.
    y: f64,
}

impl Page {
    fn new(size: PageSize) -> Page {
        let (w, h) = size.points();
        Page { ops: Vec::new(), w, y: h - MARGIN }
    }

    fn op(&mut self, s: &str) {
        self.ops.extend_from_slice(s.as_bytes());
        self.ops.push(b'\n');
    }

    fn inner(&self) -> f64 {
        self.w - 2.0 * MARGIN
    }

    fn text_at(&mut self, x: f64, y: f64, font: Font, size: f64, text: &str) {
        self.op(&format!("BT /F{} {size} Tf {x:.2} {y:.2} Td", font as u8));
        self.ops.push(b'(');
        for c in text.chars().map(ansi) {
            if matches!(c, b'(' | b')' | b'\\') {
                self.ops.push(b'\\');
            }
            self.ops.push(c);
        }
        self.op(") Tj ET");
    }

    /// One line of text; moves down.
    fn line(&mut self, x: f64, font: Font, size: f64, text: &str) {
        self.y -= size;
        self.text_at(x, self.y, font, size, text);
        self.y -= size * 0.3;
    }

    /// Wrapped text, `x` away from both edges, an optional bold start in front.
    fn paragraph(&mut self, x: f64, size: f64, bold: &str, text: &str) {
        let max = self.w - 2.0 * x;
        let space = width(" ", Font::Regular, size);
        let mut at = 0.0;
        self.y -= size;
        for (font, word) in bold.split_whitespace().map(|w| (Font::Bold, w)).chain(text.split_whitespace().map(|w| (Font::Regular, w))) {
            let w = width(word, font, size);
            if at > 0.0 && at + w > max {
                at = 0.0;
                self.y -= size * 1.25;
            }
            self.text_at(x + at, self.y, font, size, word);
            at += w + space;
        }
        self.y -= size * 0.3;
    }

    fn gap(&mut self, h: f64) {
        self.y -= h;
    }

    fn frame(&mut self, x: f64, y: f64, w: f64, h: f64, line: f64) {
        self.op(&format!("{line} w {x:.2} {y:.2} {w:.2} {h:.2} re S"));
    }

    fn rule(&mut self, x: f64, y: f64, w: f64) {
        self.op(&format!("0.6 w {x:.2} {y:.2} m {:.2} {y:.2} l S", x + w));
    }

    /// Wrapped text in a frame.
    fn boxed(&mut self, bold: &str, text: &str) {
        let top = self.y;
        self.gap(5.0);
        self.paragraph(MARGIN + 8.0, 10.0, bold, text);
        self.gap(5.0);
        self.frame(MARGIN, self.y, self.inner(), top - self.y, 1.2);
        self.gap(7.0);
    }

    /// Empty boxes for the 20 characters of the one-time key, in groups of four.
    fn key_field(&mut self) {
        const BOX: f64 = 21.0;
        const GAP: f64 = 14.0;
        let mut x = (self.w - 20.0 * BOX - 4.0 * GAP) / 2.0;
        self.gap(3.0);
        let y = self.y - 25.0;
        for group in 0..5 {
            for i in 0..4 {
                self.frame(x + f64::from(i) * BOX, y, BOX, 25.0, 0.8);
            }
            x += 4.0 * BOX + GAP;
            if group < 4 {
                self.rule(x - GAP + 4.0, y + 12.5, GAP - 8.0);
            }
        }
        self.y = y - 6.0;
    }

    fn qr(&mut self, text: &str, side: f64) -> Result<()> {
        let code = qr_code(text).ok_or_else(|| Error::invalid("too much data for a QR code"))?;
        let n = code.width();
        let dark: Vec<bool> = code.to_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect();
        let module = side / (n + 2 * QUIET) as f64;
        let x = (self.w - side) / 2.0 + QUIET as f64 * module;
        let bottom = self.y - side + QUIET as f64 * module;
        // Module units, and a single fill of one path, so no gaps show between the squares.
        self.op(&format!("q {module:.5} 0 0 {module:.5} {x:.3} {bottom:.3} cm"));
        for (row, line) in dark.chunks(n).enumerate() {
            let mut i = 0;
            while i < n {
                let run = line[i..].iter().take_while(|d| **d).count();
                if run > 0 {
                    self.op(&format!("{i} {} {run} 1 re", n - 1 - row));
                }
                i += run.max(1);
            }
        }
        self.op("f Q");
        self.y -= side;
        Ok(())
    }
}

/// What the finder of the sheet needs to know, and how to use it.
fn sheet_page(b: &PaperBackup, sheet: &Sheet, n: usize, size: PageSize) -> Result<Page> {
    let mut p = Page::new(size);
    let o = &b.options;
    p.line(MARGIN, Font::Bold, 18.0, "Rootvault paper backup");
    let mut facts = format!("Vault {}  ·  Created {}", fit(&b.vault, Font::Regular, 10.0, 190.0), b.date());
    if let Some(s) = o.split {
        facts.push_str(&format!("  ·  Sheet {n} of {}", s.of));
    }
    p.line(MARGIN, Font::Bold, 11.0, &fit(&o.name, Font::Bold, 11.0, p.inner()));
    p.line(MARGIN, Font::Regular, 10.0, &facts);
    p.gap(5.0);
    if let Some(s) = o.split {
        p.boxed(
            &format!("This is one of {} sheets. Any {} of them restore the vault;", s.of, s.need),
            "fewer open nothing. Keep them in different places or with different people, never all together.",
        );
    }

    // Everything below the code, to know how much room it leaves.
    let mut below = Page { ops: Vec::new(), w: p.w, y: 0.0 };
    lower_part(b, sheet, &mut below);
    let side = QR_WIDTH.min(p.y - MARGIN + below.y - 16.0).min(p.inner());
    p.qr(&sheet.qr, side)?;
    lower_part(b, sheet, &mut p);
    p.y = MARGIN - 8.0;
    p.rule(MARGIN, p.y + 2.0, p.inner());
    p.line(MARGIN, Font::Regular, 7.5, &format!("Backup {}  ·  Made with Rootvault {}  ·  https://rootvault.sprei.cloud", b.device.short(), env!("CARGO_PKG_VERSION")));
    Ok(p)
}

fn lower_part(b: &PaperBackup, sheet: &Sheet, p: &mut Page) {
    let o = &b.options;
    const SMALL: f64 = 9.0;
    match o.key {
        KeyPlace::Sheet => {
            p.paragraph(MARGIN, 10.0, "Key:", "copy it from the screen into these boxes by hand. It was not sent to the printer.");
            p.key_field();
        }
        KeyPlace::Separate => p.boxed("A key is needed and kept somewhere else.", "It has 20 characters and is written on a page of its own. Never keep it together with this sheet."),
        KeyPlace::None => {}
    }
    match (o.protect, o.key) {
        (true, _) => p.paragraph(
            MARGIN,
            SMALL,
            &format!("Master password needed: the one from {}.", b.date()),
            "It stays the same for this sheet even if you change it in the vault. Do not write it on this sheet.",
        ),
        (false, KeyPlace::None) => p.boxed(
            "Not protected.",
            if o.split.is_some() { "Whoever has enough of these sheets can read every entry of the vault. Lock them away like cash." } else { "Whoever holds this sheet can read every entry of the vault. Lock it away like cash." },
        ),
        (false, KeyPlace::Sheet) => p.paragraph(
            MARGIN,
            SMALL,
            "Not protected by the master password.",
            if o.split.is_some() { "Whoever has enough filled-in sheets can read every entry of the vault." } else { "Whoever finds this sheet with the key on it can read every entry of the vault. Lock it away like cash." },
        ),
        (false, KeyPlace::Separate) => p.paragraph(MARGIN, SMALL, "Not protected by the master password.", "Sheet and key together show every entry of the vault."),
    }
    p.gap(4.0);

    let mut needs = Vec::new();
    if o.key != KeyPlace::None {
        needs.push("the key");
    }
    if o.protect {
        needs.push("the master password named above");
    }
    let scan = match o.split {
        Some(s) => format!("scan this QR code and those of the other sheets until {} are read", s.need),
        None => "scan this QR code".into(),
    };
    let enter = if needs.is_empty() { String::new() } else { format!(" Then enter {}.", needs.join(" and ")) };
    p.paragraph(
        MARGIN,
        SMALL,
        "To restore:",
        &format!("install Rootvault on a new device, choose “Restore from a paper backup” and {scan}.{enter} Your current master password then adds the new device to the vault."),
    );
    p.gap(4.0);
    let typed = match o.split {
        Some(_) => "Without a camera, type this code instead. From the second sheet on, lines 7 to 9 are enough.",
        None => "Without a camera, type this code instead.",
    };
    p.paragraph(MARGIN, SMALL, "Code:", &format!("{typed} It uses the digits 0 and 1, never the letters O, I or L. You also need the address of the vault store:"));
    p.gap(12.0);
    p.rule(MARGIN, p.y, p.inner());
    p.gap(6.0);
    // Two columns, read downwards.
    let rows = sheet.code.len().div_ceil(2);
    let top = p.y;
    for (i, line) in sheet.code.iter().enumerate() {
        let x = MARGIN + (i / rows) as f64 * (p.inner() / 2.0 + 6.0);
        let y = top - 11.0 - (i % rows) as f64 * 15.0;
        p.text_at(x, y, Font::Regular, 8.0, &(i + 1).to_string());
        p.text_at(x + 11.0, y, Font::Mono, 12.5, line);
    }
    p.y = top - rows as f64 * 15.0 - 3.0;
    let store = match b.store {
        StoreNote::Complete => "Print a new one after you change the vault store or its login",
        StoreNote::Folder => "The vault is in a folder, not online: keep a copy of it. Print a new sheet after you move it",
        StoreNote::NoLogin | StoreNote::TooLong => "The login of the vault store is not on it, so keep that too. Print a new sheet after you change the store",
    };
    let password = if o.protect { ", or when you may forget the master password of this one" } else { "" };
    p.paragraph(
        MARGIN,
        SMALL,
        "Good to know:",
        &format!(
            "this sheet holds none of your entries. It opens the vault store, which must still exist. {store}{password}. If a sheet is lost, remove “{}” from the devices of the vault: it stops working.",
            fit(&o.name, Font::Regular, SMALL, 200.0)
        ),
    );
}

/// The page for a key that is kept apart from the backup.
fn key_page(b: &PaperBackup, size: PageSize) -> Page {
    let mut p = Page::new(size);
    p.line(MARGIN, Font::Bold, 18.0, "Key of a Rootvault paper backup");
    p.line(MARGIN, Font::Bold, 11.0, &fit(&b.options.name, Font::Bold, 11.0, p.inner()));
    p.line(MARGIN, Font::Regular, 10.0, &format!("Vault {}  ·  Created {}  ·  Backup {}", fit(&b.vault, Font::Regular, 10.0, 190.0), b.date(), b.device.short()));
    p.gap(14.0);
    p.paragraph(MARGIN, 11.0, "Key:", "copy it from the screen into these boxes by hand. It was not sent to the printer.");
    p.gap(6.0);
    p.key_field();
    p.gap(10.0);
    p.boxed("Keep this page away from the backup.", "The key opens nothing on its own. Together with the backup it helps a finder to get into the vault.");
    if b.options.split.is_some() {
        p.paragraph(MARGIN, 10.0, "All sheets have the same key.", "Whoever restores the vault needs it once. Copy it by hand for the people who should be able to restore without you.");
        p.gap(6.0);
    }
    if b.options.protect {
        p.paragraph(MARGIN, 10.0, "The backup also needs the master password", &format!("from {}. Do not write it on this page.", b.date()));
    }
    p
}

pub(super) fn draw(b: &PaperBackup, size: PageSize) -> Result<Vec<u8>> {
    let mut pages = Vec::new();
    for (i, s) in b.sheets.iter().enumerate() {
        pages.push(sheet_page(b, s, i + 1, size)?);
    }
    if b.options.key == KeyPlace::Separate {
        pages.push(key_page(b, size));
    }

    let mut out: Vec<u8> = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    for s in &b.sheets {
        out.extend_from_slice(format!("%{}\n", s.qr).as_bytes());
    }
    let mut offsets = Vec::new();
    let mut object = |out: &mut Vec<u8>, body: &[u8]| {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", offsets.len()).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    };
    let (w, h) = size.points();
    // 1 catalog, 2 page tree, 3 to 5 fonts, 6 info, then page and content in turn.
    let kids: Vec<String> = (0..pages.len()).map(|i| format!("{} 0 R", 7 + 2 * i)).collect();
    object(&mut out, b"<< /Type /Catalog /Pages 2 0 R >>");
    object(&mut out, format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids.join(" "), pages.len()).as_bytes());
    for font in ["Helvetica", "Helvetica-Bold", "Courier-Bold"] {
        object(&mut out, format!("<< /Type /Font /Subtype /Type1 /BaseFont /{font} /Encoding /WinAnsiEncoding >>").as_bytes());
    }
    object(&mut out, b"<< /Title (Rootvault paper backup) /Producer (Rootvault) >>");
    for (i, p) in pages.iter().enumerate() {
        object(
            &mut out,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w} {h}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {} 0 R >>",
                8 + 2 * i
            )
            .as_bytes(),
        );
        let mut stream = format!("<< /Length {} >>\nstream\n", p.ops.len()).into_bytes();
        stream.extend_from_slice(&p.ops);
        stream.extend_from_slice(b"\nendstream");
        object(&mut out, &stream);
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).as_bytes());
    for o in &offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref}\n%%EOF\n", offsets.len() + 1).as_bytes());
    Ok(out)
}

/// The QR texts in the comments of a PDF that [`draw`] wrote.
pub(super) fn codes(bytes: &[u8]) -> Vec<String> {
    if !bytes.starts_with(b"%PDF-") {
        return Vec::new();
    }
    bytes
        .split(|b| *b == b'\n')
        .take_while(|l| l.starts_with(b"%"))
        .filter_map(|l| std::str::from_utf8(&l[1..]).ok())
        .filter(|l| l.starts_with(QR_PREFIX))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_sizes() {
        assert_eq!(PageSize::for_locale("en_US.UTF-8"), PageSize::Letter);
        assert_eq!(PageSize::for_locale("en-CA"), PageSize::Letter);
        assert_eq!(PageSize::for_locale("de_DE.UTF-8"), PageSize::A4);
        assert_eq!(PageSize::for_locale("C"), PageSize::A4);
    }

    #[test]
    fn names_are_shortened_and_encoded() {
        let long = "x".repeat(200);
        assert!(width(&fit(&long, Font::Regular, 10.0, 100.0), Font::Regular, 10.0) <= 100.0);
        assert_eq!(fit("Safe", Font::Bold, 10.0, 100.0), "Safe");
        assert_eq!([ansi('ü'), ansi('€'), ansi('🔑')], [0xfc, 0x80, b'?']);
    }
}
