//! Reading QR codes in camera frames, picture files and the clipboard. The apps own the
//! camera and the dialogs; what a scan collects is a [`Reader`].
//!
//! Decoding is in [`rootvault_core::qr`].

use std::io::Read;

use rootvault_core::pairing::QrAssembler;
use rootvault_core::paper::PaperInput;
pub use rootvault_core::qr::{decode_gray, decode_picture};
use rootvault_core::wifi::Network;

/// What a scan is after one more code was read.
pub enum Step<T> {
    Done(T),
    /// Keep going; the text says how far it is.
    More(String),
}

/// Takes the text of each code the camera sees; an error is shown and the scan goes on.
pub type Reader<T> = Box<dyn FnMut(&str) -> Result<Step<T>, String> + Send>;

/// Collects the parts of an animated Rootvault code (format.md §9).
pub fn payload_reader() -> Reader<Vec<u8>> {
    let mut parts = QrAssembler::new();
    Box::new(move |text| match parts.push(text) {
        Ok(Some(payload)) => Ok(Step::Done(payload)),
        Ok(None) => {
            let (seen, total) = parts.progress();
            Ok(Step::More(format!("Read {seen} of {total} parts")))
        }
        Err(e) => Err(e.to_string()),
    })
}

/// Takes the first Wi-Fi code.
pub fn wifi_reader() -> Reader<Network> {
    Box::new(|text| Network::from_qr(text).map(Step::Done))
}

/// Takes the code of a paper backup.
pub fn paper_reader() -> Reader<String> {
    Box::new(|text| if PaperInput::is_paper_qr(text) { Ok(Step::Done(text.to_string())) } else { Err("This is not the code of a Rootvault paper backup.".into()) })
}

/// The Wi-Fi network in the QR code of a picture.
pub fn wifi_in_picture(bytes: &[u8]) -> Result<Network, String> {
    Network::from_qr(&decode_picture(bytes)?)
}

/// The largest picture file read; a photo has a few MB.
const MAX_PICTURE: u64 = 256 * 1024 * 1024;

pub fn wifi_in_file(path: &std::path::Path) -> Result<Network, String> {
    let fail = |e: std::io::Error| format!("Cannot read the picture: {e}");
    let mut bytes = Vec::new();
    std::fs::File::open(path).map_err(fail)?.take(MAX_PICTURE).read_to_end(&mut bytes).map_err(fail)?;
    wifi_in_picture(&bytes)
}

/// The picture on the clipboard, read over the Wayland data-control protocol. Blocks until
/// the app that copied it answers.
pub fn clipboard_picture() -> Result<Vec<u8>, String> {
    use wl_clipboard_rs::paste::{ClipboardType, Error, MimeType, Seat, get_contents, get_mime_types};
    let none = || "There is no picture on the clipboard. Copy a screenshot first.".to_string();
    let fail = |e: Error| match e {
        Error::NoSeats | Error::ClipboardEmpty | Error::NoMimeType => none(),
        e => format!("Cannot read the clipboard: {e}"),
    };
    let types = get_mime_types(ClipboardType::Regular, Seat::Unspecified).map_err(fail)?;
    let mime = ["image/png", "image/jpeg", "image/webp"].into_iter().find(|m| types.contains(*m)).ok_or_else(none)?;
    let (pipe, _) = get_contents(ClipboardType::Regular, Seat::Unspecified, MimeType::Specific(mime)).map_err(fail)?;
    let mut bytes = Vec::new();
    pipe.take(MAX_PICTURE).read_to_end(&mut bytes).map_err(|e| format!("Cannot read the clipboard: {e}"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootvault_core::wifi::Security;

    /// Draw a code with `px` pixels per module and a quiet zone, with padded rows.
    fn draw(text: &str, px: usize) -> (usize, usize, Vec<u8>) {
        let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L).unwrap();
        let (n, quiet) = (code.width(), 4);
        let side = (n + 2 * quiet) * px;
        let stride = side + 3;
        let mut img = vec![255u8; stride * side];
        for (i, c) in code.to_colors().into_iter().enumerate() {
            if c == qrcode::Color::Dark {
                let (x, y) = ((i % n + quiet) * px, (i / n + quiet) * px);
                for row in y..y + px {
                    img[row * stride + x..][..px].fill(0);
                }
            }
        }
        (side, stride, img)
    }

    #[test]
    fn camera_frames_of_an_animated_code() {
        let payload: Vec<u8> = (0..2433u32).map(|i| (i * 7 + 3) as u8).collect();
        let frames = rootvault_core::pairing::qr_frames(&payload);
        let mut reader = payload_reader();
        let mut out = None;
        for f in &frames {
            let (side, stride, img) = draw(f, 4);
            let text = decode_gray(side, side, stride, &img).unwrap();
            assert_eq!(text, *f);
            if let Step::Done(p) = reader(&text).unwrap() {
                out = Some(p);
            }
        }
        assert_eq!(out.unwrap(), payload);
        assert!(payload_reader()("https://example.org").is_err());
    }

    #[test]
    fn big_frames_are_halved_and_bad_ones_refused() {
        let f = &rootvault_core::pairing::qr_frames(b"hello")[0];
        let (side, stride, img) = draw(f, 40);
        assert!(side > 1280);
        assert_eq!(decode_gray(side, side, stride, &img).as_ref(), Some(f));
        assert!(decode_gray(0, 0, 0, &[]).is_none());
        assert!(decode_gray(10, 10, 10, &[0; 20]).is_none());
        assert!(decode_gray(64, 64, 64, &[255; 64 * 64]).is_none());
    }

    fn png(w: usize, h: usize, stride: usize, data: &[u8], invert: bool) -> Vec<u8> {
        let px = (0..h).flat_map(|y| &data[y * stride..][..w]).map(|p| if invert { 255 - p } else { *p }).collect();
        let mut out = std::io::Cursor::new(Vec::new());
        image::GrayImage::from_raw(w as u32, h as u32, px).unwrap().write_to(&mut out, image::ImageFormat::Png).unwrap();
        out.into_inner()
    }

    #[test]
    fn pictures() {
        let (side, stride, img) = draw("WIFI:T:WPA;S:Home;P:12345678;;", 6);
        for invert in [false, true] {
            let n = wifi_in_picture(&png(side, side, stride, &img, invert)).unwrap();
            assert_eq!((n.ssid.as_str(), n.password.as_str()), ("Home", "12345678"));
        }
        let (side, stride, img) = draw("https://example.org", 6);
        assert!(wifi_in_picture(&png(side, side, stride, &img, false)).unwrap_err().contains("not a Wi-Fi network"));
        assert!(wifi_in_picture(&png(200, 200, 200, &[255; 40000], false)).unwrap_err().contains("No QR code"));
        assert!(wifi_in_picture(b"%PDF-1.7").unwrap_err().contains("not a picture"));
    }

    /// The code as Android 16 draws it on the share screen of a network.
    #[test]
    fn decorated_android_code() {
        let n = wifi_in_picture(include_bytes!("../tests/data/wifi-android16.png")).unwrap();
        assert_eq!((n.ssid.as_str(), n.password.as_str(), n.security, n.hidden), ("testnet1", "changed-pw-1", Security::Wpa, false));
    }
}
