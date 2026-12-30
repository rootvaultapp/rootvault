//! QR codes for the Windows app: reading them in camera frames and pictures, and drawing the
//! ones for pairing. Like `desktop.rs`, this is compiled for Windows alone; Android reads and
//! draws them itself.

use qrcode::{Color, EcLevel, QrCode};
use rootvault_core::qr;

use crate::{R, invalid};

/// A QR code as `width` × `width` modules, row by row, without the quiet zone around it.
#[derive(uniffi::Record, Clone, Debug)]
pub struct QrModules {
    pub width: u32,
    /// 1 for a dark module, 0 for a light one.
    pub dark: Vec<u8>,
}

/// A code for showing on a screen. Level L holds the most, and a screen has no dirt or creases.
#[uniffi::export]
pub fn qr_modules(text: String) -> R<QrModules> {
    let code = QrCode::with_error_correction_level(text.as_bytes(), EcLevel::L).map_err(|e| invalid(&format!("This does not fit into a QR code: {e}")))?;
    Ok(QrModules { width: code.width() as u32, dark: code.to_colors().into_iter().map(|c| u8::from(c == Color::Dark)).collect() })
}

/// The text of the QR code in a gray camera frame with `stride` bytes per row.
#[uniffi::export]
pub fn read_qr_frame(width: u32, height: u32, stride: u32, pixels: Vec<u8>) -> Option<String> {
    qr::decode_gray(width as usize, height as usize, stride as usize, &pixels)
}

/// The text of the QR code in a PNG, JPEG or WebP picture. A large one takes a moment.
#[uniffi::export]
pub fn read_qr_picture(bytes: Vec<u8>) -> R<String> {
    qr::decode_picture(&bytes).map_err(|e| invalid(&e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{QrScanner, qr_frames};

    /// The code with `px` pixels per module and a quiet zone, as the app draws it.
    fn draw(m: &QrModules, px: usize) -> (usize, Vec<u8>) {
        let n = m.width as usize;
        let side = (n + 8) * px;
        let mut img = vec![255u8; side * side];
        for (i, _) in m.dark.iter().enumerate().filter(|(_, d)| **d == 1) {
            let (x, y) = ((i % n + 4) * px, (i / n + 4) * px);
            for row in y..y + px {
                img[row * side + x..][..px].fill(0);
            }
        }
        (side, img)
    }

    #[test]
    fn what_is_drawn_can_be_read() {
        let payload: Vec<u8> = (0..2433u32).map(|i| (i * 7 + 3) as u8).collect();
        let scan = QrScanner::new();
        let mut out = None;
        for frame in qr_frames(payload.clone()) {
            let (side, img) = draw(&qr_modules(frame).unwrap(), 4);
            let text = read_qr_frame(side as u32, side as u32, side as u32, img).unwrap();
            out = scan.push(text).unwrap();
        }
        assert_eq!(out.unwrap(), payload);
        // Every part has to be read, also when nothing in the picture moves.
        let long: Vec<u8> = (0..480 * 60u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        for frame in qr_frames(long) {
            let (side, img) = draw(&qr_modules(frame.clone()).unwrap(), 4);
            assert_eq!(read_qr_frame(side as u32, side as u32, side as u32, img), Some(frame));
        }
        assert!(qr_modules("x".repeat(5000)).is_err());
        assert!(read_qr_frame(100, 100, 100, vec![255; 50]).is_none() && read_qr_frame(0, 0, 0, vec![]).is_none());
        assert!(read_qr_picture(b"%PDF-1.7".to_vec()).is_err());
    }
}
