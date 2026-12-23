//! QR codes for pairing without a shared store (README "2-Way QR-Code"): the modules of
//! the animated request and answer codes for QML to draw, and reading codes with a camera.
//!
//! The camera runs through GStreamer like in the GNOME app: the chosen source (a webcam
//! from the device monitor, or `ROOTVAULT_CAMERA_SOURCE`) → `videoconvert` → gray frames
//! → `appsink`. Frames are decoded with `rqrr` on GStreamer's streaming thread; the
//! parts are put together with `pairing::QrAssembler`. QML sees a small preview picture
//! and the progress.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app as gst_app;
use rootvault_core::pairing::QrAssembler;
use serde_json::{Value, json};

/// The dark modules of each frame's code, row by row as "0"/"1" strings. Level L holds
/// the most per code; the codes are read from a screen, not from paper.
pub fn modules_json(frames: &[String]) -> Value {
    Value::Array(
        frames
            .iter()
            .filter_map(|f| qrcode::QrCode::with_error_correction_level(f.as_bytes(), qrcode::EcLevel::L).ok())
            .map(|code| {
                let w = code.width();
                let colors = code.to_colors();
                let rows: Vec<String> = colors.chunks(w).map(|r| r.iter().map(|c| if *c == qrcode::Color::Dark { '1' } else { '0' }).collect()).collect();
                json!({ "width": w, "rows": rows })
            })
            .collect(),
    )
}

/// The texts of the QR codes in a gray image (`stride` bytes per row).
pub fn decode_gray(w: usize, h: usize, stride: usize, data: &[u8]) -> Vec<String> {
    if w == 0 || h == 0 || stride < w || data.len() < stride * (h - 1) + w {
        return Vec::new();
    }
    // Big frames are halved first: a code that fills part of a 1080p picture still has
    // several pixels per module, and decoding gets about four times faster.
    let step = if w > 1280 { 2 } else { 1 };
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(w / step, h / step, |x, y| data[y * step * stride + x * step]);
    img.detect_grids().into_iter().filter_map(|g| g.decode().ok().map(|(_, text)| text)).collect()
}

/// A gray frame as a small BMP picture (a data URL QML can show), at most `max` pixels
/// wide.
fn preview(w: usize, h: usize, stride: usize, data: &[u8], max: usize) -> String {
    let step = w.div_ceil(max).max(1);
    let (pw, ph) = (w / step, h / step);
    let row = pw.div_ceil(4) * 4;
    let pixels = 1078 + row * ph;
    let mut b = Vec::with_capacity(pixels);
    b.extend_from_slice(b"BM");
    b.extend_from_slice(&(pixels as u32).to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    b.extend_from_slice(&1078u32.to_le_bytes());
    b.extend_from_slice(&40u32.to_le_bytes());
    b.extend_from_slice(&(pw as i32).to_le_bytes());
    // Negative height: rows top to bottom.
    b.extend_from_slice(&(-(ph as i32)).to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&8u16.to_le_bytes());
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&256u32.to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    for i in 0..=255u8 {
        b.extend_from_slice(&[i, i, i, 0]);
    }
    for y in 0..ph {
        for x in 0..pw {
            b.push(data[y * step * stride + x * step]);
        }
        b.extend(std::iter::repeat_n(0, row - pw));
    }
    {
        use base64::Engine;
        format!("data:image/bmp;base64,{}", base64::engine::general_purpose::STANDARD.encode(&b))
    }
}

/// What the camera thread reports to the Qt thread.
pub enum ScanEvent {
    /// A preview picture and the progress text ("" while no part was read).
    Frame { picture: String, progress: String },
    /// A part could not be used, or the camera stopped.
    Problem(String),
    /// Every part was read: the whole payload.
    Done(Vec<u8>),
}

/// A running camera; stops when dropped.
pub struct Camera {
    pipeline: gst::Pipeline,
}

impl Drop for Camera {
    fn drop(&mut self) {
        let _ = self.pipeline.set_state(gst::State::Null);
    }
}

fn test_source() -> Option<String> {
    std::env::var("ROOTVAULT_CAMERA_SOURCE").ok()
}

/// The cameras the device monitor knows, by name (a camera can show up through more
/// than one provider, e.g. PipeWire and Video4Linux, under the same name).
fn camera_devices() -> Vec<gst::Device> {
    if gst::init().is_err() || test_source().is_some() {
        return Vec::new();
    }
    let m = gst::DeviceMonitor::new();
    m.add_filter(Some("Video/Source"), None);
    if m.start().is_err() {
        return Vec::new();
    }
    let mut seen = std::collections::BTreeSet::new();
    let list: Vec<gst::Device> = m.devices().into_iter().filter(|d| seen.insert(d.display_name().to_string())).collect();
    m.stop();
    list
}

pub fn camera_names() -> Vec<String> {
    camera_devices().iter().map(|d| d.display_name().to_string()).collect()
}

/// The source element for camera `i`, or the test source from `ROOTVAULT_CAMERA_SOURCE`
/// (a `gst-launch-1.0` description, e.g. `multifilesrc location=f%d.png loop=true
/// caps=image/png,framerate=3/1 ! pngdec`).
fn source(i: usize) -> Result<gst::Element, String> {
    if let Some(desc) = test_source() {
        return gst::parse::bin_from_description(&desc, true).map(|b| b.upcast()).map_err(|e| format!("ROOTVAULT_CAMERA_SOURCE: {e}"));
    }
    let list = camera_devices();
    let d = list.get(i).ok_or("No camera found. Connect a webcam, or use the file instead.")?;
    d.create_element(None).map_err(|e| format!("Cannot open {}: {e}", d.display_name()))
}

/// Start camera `i`; `events` gets previews, progress and the payload once complete.
pub fn start(i: usize, events: impl Fn(ScanEvent) + Send + Sync + 'static) -> Result<Camera, String> {
    gst::init().map_err(|e| format!("GStreamer could not start: {e}"))?;
    let fail = |e: &dyn std::fmt::Display| format!("Cannot start the camera: {e}");
    let source = source(i)?;
    let pipeline = gst::Pipeline::new();
    let convert = gst::ElementFactory::make("videoconvert").build().map_err(|e| fail(&e))?;
    let caps = gst::Caps::builder("video/x-raw").field("format", "GRAY8").build();
    let sink = gst_app::AppSink::builder().caps(&caps).max_buffers(1).drop(true).sync(false).build();
    let events = Arc::new(events);
    let state = Arc::new(Mutex::new((QrAssembler::new(), None::<Instant>, false)));
    let ev = events.clone();
    sink.set_callbacks(
        gst_app::AppSinkCallbacks::builder()
            .new_sample(move |sink| {
                let sample = sink.pull_sample().map_err(|_| gst::FlowError::Eos)?;
                let (Some(buffer), Some(caps)) = (sample.buffer(), sample.caps()) else { return Ok(gst::FlowSuccess::Ok) };
                let Some(s) = caps.structure(0) else { return Ok(gst::FlowSuccess::Ok) };
                let (Ok(w), Ok(h)) = (s.get::<i32>("width"), s.get::<i32>("height")) else { return Ok(gst::FlowSuccess::Ok) };
                let Ok(map) = buffer.map_readable() else { return Ok(gst::FlowSuccess::Ok) };
                if w <= 0 || h <= 0 {
                    return Ok(gst::FlowSuccess::Ok);
                }
                let (w, h) = (w as usize, h as usize);
                // Rows of a raw video frame are padded (to 4 bytes for GRAY8).
                let stride = map.len() / h;
                let texts = decode_gray(w, h, stride, &map);
                let Ok(mut st) = state.lock() else { return Err(gst::FlowError::Error) };
                if st.2 {
                    return Err(gst::FlowError::Eos);
                }
                for text in texts {
                    match st.0.push(&text) {
                        Ok(Some(payload)) => {
                            st.2 = true;
                            ev(ScanEvent::Done(payload));
                            return Err(gst::FlowError::Eos);
                        }
                        Ok(None) => {}
                        Err(e) => ev(ScanEvent::Problem(crate::ops::sentence(&e.to_string()))),
                    }
                }
                // About eight previews a second are enough to aim the camera.
                if st.1.is_none_or(|t| t.elapsed() >= Duration::from_millis(120)) {
                    st.1 = Some(Instant::now());
                    let (seen, total) = st.0.progress();
                    let progress = if seen == 0 { String::new() } else { format!("Read {seen} of {total} parts") };
                    ev(ScanEvent::Frame { picture: preview(w, h, stride, &map, 480), progress });
                }
                Ok(gst::FlowSuccess::Ok)
            })
            .build(),
    );
    pipeline.add_many([&source, &convert, sink.upcast_ref()]).map_err(|e| fail(&e))?;
    gst::Element::link_many([&source, &convert, sink.upcast_ref()]).map_err(|e| fail(&e))?;
    let bus = pipeline.bus().ok_or_else(|| fail(&"no message bus"))?;
    let ev = events.clone();
    bus.set_sync_handler(move |_, msg| {
        if let gst::MessageView::Error(e) = msg.view() {
            ev(ScanEvent::Problem(format!("The camera stopped: {}", e.error())));
        }
        gst::BusSyncReply::Drop
    });
    pipeline.set_state(gst::State::Playing).map_err(|e| fail(&e))?;
    Ok(Camera { pipeline })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modules_round_trip_through_the_decoder() {
        let frames = rootvault_core::pairing::qr_frames(b"hello from the test");
        let m = modules_json(&frames);
        let rows: Vec<&str> = m[0]["rows"].as_array().unwrap().iter().map(|r| r.as_str().unwrap()).collect();
        let (w, px, quiet) = (rows.len(), 4, 4);
        let side = (w + 2 * quiet) * px;
        let mut img = vec![255u8; side * side];
        for (y, r) in rows.iter().enumerate() {
            for (x, c) in r.chars().enumerate() {
                if c == '1' {
                    for dy in 0..px {
                        for dx in 0..px {
                            img[((y + quiet) * px + dy) * side + (x + quiet) * px + dx] = 0;
                        }
                    }
                }
            }
        }
        assert_eq!(decode_gray(side, side, side, &img), vec![frames[0].clone()]);
        assert!(preview(side, side, side, &img, 100).starts_with("data:image/bmp;base64,"));
    }
}
