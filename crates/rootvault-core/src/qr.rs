//! Reading QR codes in camera frames and picture files.
//!
//! Decoding uses rxing (ZXing in Rust): recent Android versions draw Wi-Fi codes with
//! round corners, dots and shapes, which stricter decoders do not find.

use std::io::Cursor;
use std::panic::catch_unwind;

use rxing::common::{GlobalHistogramBinarizer, HybridBinarizer};
use rxing::qrcode::QRCodeReader;
use rxing::{Binarizer, BinaryBitmap, DecodeHints, Luma8LuminanceSource, Reader as _};

fn read<B: Binarizer>(b: B) -> Option<String> {
    let hints = DecodeHints { TryHarder: Some(true), ..Default::default() };
    // The code comes from outside: a bug in the decoder must not take the app down.
    catch_unwind(std::panic::AssertUnwindSafe(|| QRCodeReader.decode_with_hints(&mut BinaryBitmap::new(b), &hints).ok().map(|r| r.getText().to_string())))
        .ok()
        .flatten()
}

fn source(w: usize, h: usize, pixels: Vec<u8>) -> Option<Luma8LuminanceSource> {
    Luma8LuminanceSource::new(pixels, u32::try_from(w).ok()?, u32::try_from(h).ok()?).ok()
}

/// Every `step`th pixel of a gray image with `stride` bytes per row.
fn thinned(w: usize, h: usize, stride: usize, data: &[u8], step: usize, invert: bool) -> (usize, usize, Vec<u8>) {
    let (tw, th) = (w / step, h / step);
    let mut v = Vec::with_capacity(tw * th);
    for y in 0..th {
        let row = &data[y * step * stride..];
        v.extend((0..tw).map(|x| if invert { 255 - row[x * step] } else { row[x * step] }));
    }
    (tw, th, v)
}

/// The text of the QR code in a gray camera frame (`stride` bytes per row).
pub fn decode_gray(w: usize, h: usize, stride: usize, data: &[u8]) -> Option<String> {
    if w == 0 || h == 0 || stride < w || data.len() < stride * (h - 1) + w {
        return None;
    }
    // Big frames are halved first: a code that fills part of a 1080p picture still has
    // several pixels per module, and decoding gets about four times faster.
    let (w, h, pixels) = thinned(w, h, stride, data, if w > 1280 { 2 } else { 1 }, false);
    // rxing misses about 5 in 100 of the codes for pairing, however sharp they are, and always the
    // same ones: a camera that stands still would never get past them. Upside down it reads them.
    let turned = pixels.iter().rev().copied().collect();
    read(HybridBinarizer::new(source(w, h, pixels)?)).or_else(|| read(HybridBinarizer::new(source(w, h, turned)?)))
}

/// The text of the QR code in a PNG, JPEG or WebP picture. Takes more time than
/// [`decode_gray`]: several sizes, and light on dark as well.
pub fn decode_picture(bytes: &[u8]) -> Result<String, String> {
    // The picture reader has its own limits on size and memory.
    let img = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| e.to_string())
        .and_then(|r| r.decode().map_err(|e| e.to_string()))
        .map_err(|_| "This is not a picture Rootvault can read. It reads PNG, JPEG and WebP.")?;
    // Transparent parts count as white.
    let mut rgba = img.into_rgba8();
    for p in rgba.pixels_mut() {
        let a = u16::from(p[3]);
        for i in 0..3 {
            p[i] = ((u16::from(p[i]) * a + 255 * (255 - a)) / 255) as u8;
        }
    }
    let gray = image::DynamicImage::ImageRgba8(rgba).into_luma8();
    // Upside down as well, and then lying on its side: rxing misses about one in ten of the big
    // codes of paper backups, however sharp they are, and always the same ones. In another
    // position it reads them.
    let lying = image::imageops::rotate90(&gray);
    for picture in [gray, lying] {
        let (w, h) = (picture.width() as usize, picture.height() as usize);
        for step in [1, 2, 3, 4, 6, 8] {
            if w.min(h) / step < 21 {
                break;
            }
            for invert in [false, true] {
                let (tw, th, pixels) = thinned(w, h, w, picture.as_raw(), step, invert);
                let turned = pixels.iter().rev().copied().collect();
                for p in [pixels, turned] {
                    let found = source(tw, th, p.clone()).and_then(|s| read(HybridBinarizer::new(s)));
                    if let Some(t) = found.or_else(|| source(tw, th, p).and_then(|s| read(GlobalHistogramBinarizer::new(s)))) {
                        return Ok(t);
                    }
                }
            }
        }
    }
    Err("No QR code found in this picture.".into())
}
