//! QR codes: drawing the animated codes for pairing without a shared store (README "2-Way
//! QR-Code"), and reading those and Wi-Fi codes with a camera.
//!
//! The camera runs through GStreamer: the chosen source (a webcam from the device monitor,
//! or `ROOTVAULT_CAMERA_SOURCE`) → `videoconvert` → gray frames → `appsink`. Frames are
//! decoded on GStreamer's streaming thread and the texts go to the UI, which hands them to
//! the scan's `rootvault_desktop::qr::Reader`.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gstreamer as gst;
use gstreamer::prelude::*;
// Named like gdk's `DeviceExt` from the GTK prelude, so the glob imports cancel out.
use gstreamer::prelude::DeviceExt as _;
use gstreamer_app as gst_app;
use gtk::{gdk, glib};
use rootvault_desktop::qr::{Reader, Step, decode_gray, payload_reader};

use crate::ui::Ui;
use crate::widgets;

/// How long each part of an animated code stays on screen; the phone shows its parts at
/// the same pace.
const FRAME_TIME: Duration = Duration::from_millis(350);

/// Quiet zone around a QR code, in modules (ISO/IEC 18004 asks for 4).
const QUIET: usize = 4;

/// One QR code as its dark modules, `width` × `width`.
struct Modules {
    width: usize,
    dark: Vec<bool>,
}

fn encode(text: &str) -> Option<Modules> {
    // Level L holds the most per code; the codes are read from a screen, not from paper.
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L).ok()?;
    let dark = code.to_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect();
    Some(Modules { width: code.width(), dark })
}

/// The codes in `frames`, one after the other, with "Part i of n" under them. Always
/// black on white, also in a dark style: scanners expect dark modules on light ground.
pub fn animated(frames: &[String]) -> gtk::Box {
    let codes: Rc<Vec<Modules>> = Rc::new(frames.iter().filter_map(|f| encode(f)).collect());
    let shown = Rc::new(Cell::new(0usize));
    let area = gtk::DrawingArea::builder().content_width(340).content_height(340).halign(gtk::Align::Center).build();
    {
        let (codes, shown) = (codes.clone(), shown.clone());
        area.set_draw_func(move |_, cr, w, h| {
            let Some(m) = codes.get(shown.get()) else { return };
            let side = w.min(h) as f64;
            let n = (m.width + 2 * QUIET) as f64;
            // Whole pixels per module keep the edges sharp.
            let px = (side / n).floor().max(1.0);
            let (x0, y0) = (((w as f64) - px * n) / 2.0, ((h as f64) - px * n) / 2.0);
            cr.set_source_rgb(1.0, 1.0, 1.0);
            cr.rectangle(x0, y0, px * n, px * n);
            let _ = cr.fill();
            cr.set_source_rgb(0.0, 0.0, 0.0);
            for (i, d) in m.dark.iter().enumerate() {
                if *d {
                    let (x, y) = ((i % m.width + QUIET) as f64, (i / m.width + QUIET) as f64);
                    cr.rectangle(x0 + x * px, y0 + y * px, px, px);
                }
            }
            let _ = cr.fill();
        });
    }
    let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
    b.append(&area);
    if codes.len() > 1 {
        let part = gtk::Label::new(Some(&format!("Part 1 of {}", codes.len())));
        part.add_css_class("dim-label");
        part.add_css_class("numeric");
        b.append(&part);
        let (area, part) = (area.downgrade(), part.downgrade());
        glib::timeout_add_local(FRAME_TIME, move || {
            let (Some(area), Some(part)) = (area.upgrade(), part.upgrade()) else { return glib::ControlFlow::Break };
            let i = (shown.get() + 1) % codes.len();
            shown.set(i);
            part.set_label(&format!("Part {} of {}", i + 1, codes.len()));
            area.queue_draw();
            glib::ControlFlow::Continue
        });
    }
    b
}

/// A gray camera frame and the code found in it.
struct Frame {
    width: i32,
    height: i32,
    stride: usize,
    pixels: glib::Bytes,
    text: Option<String>,
}

/// A running camera; stops when dropped.
struct Camera {
    pipeline: gst::Pipeline,
    _bus: gst::bus::BusWatchGuard,
}

impl Drop for Camera {
    fn drop(&mut self) {
        let _ = self.pipeline.set_state(gst::State::Null);
    }
}

/// The cameras the device monitor knows, by name (a camera can show up through more
/// than one provider, e.g. PipeWire and Video4Linux, under the same name).
fn cameras() -> Vec<gst::Device> {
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

/// Start `source` → gray frames → `frames`; errors of the running pipeline go to `error`.
fn start(source: gst::Element, frames: async_channel::Sender<Frame>, error: impl Fn(String) + 'static) -> Result<Camera, String> {
    let fail = |e: &dyn std::fmt::Display| format!("Cannot start the camera: {e}");
    let pipeline = gst::Pipeline::new();
    let convert = gst::ElementFactory::make("videoconvert").build().map_err(|e| fail(&e))?;
    let caps = gst::Caps::builder("video/x-raw").field("format", "GRAY8").build();
    let sink = gst_app::AppSink::builder().caps(&caps).max_buffers(1).drop(true).sync(false).build();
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
                // Rows of a raw video frame are padded (to 4 bytes for GRAY8).
                let stride = map.len() / h as usize;
                let text = decode_gray(w as usize, h as usize, stride, &map);
                let f = Frame { width: w, height: h, stride, pixels: glib::Bytes::from(&map[..]), text };
                // A full channel means the UI is behind: drop the frame.
                let _ = frames.try_send(f);
                if frames.is_closed() { Err(gst::FlowError::Eos) } else { Ok(gst::FlowSuccess::Ok) }
            })
            .build(),
    );
    pipeline.add_many([&source, &convert, sink.upcast_ref()]).map_err(|e| fail(&e))?;
    gst::Element::link_many([&source, &convert, sink.upcast_ref()]).map_err(|e| fail(&e))?;
    let bus = pipeline.bus().ok_or_else(|| fail(&"no message bus"))?;
    let guard = bus
        .add_watch_local(move |_, msg| {
            if let gst::MessageView::Error(e) = msg.view() {
                error(e.error().to_string());
            }
            glib::ControlFlow::Continue
        })
        .map_err(|e| fail(&e))?;
    let camera = Camera { pipeline, _bus: guard };
    camera.pipeline.set_state(gst::State::Playing).map_err(|e| fail(&e))?;
    Ok(camera)
}

/// The source element for camera `i`, or the test source from `ROOTVAULT_CAMERA_SOURCE`
/// (a `gst-launch-1.0` description, e.g. `multifilesrc location=f%d.png loop=true
/// caps=image/png,framerate=3/1 ! pngdec`).
fn source(list: &[gst::Device], i: usize) -> Result<gst::Element, String> {
    if let Ok(desc) = std::env::var("ROOTVAULT_CAMERA_SOURCE") {
        return gst::parse::bin_from_description(&desc, true).map(|b| b.upcast()).map_err(|e| format!("ROOTVAULT_CAMERA_SOURCE: {e}"));
    }
    let d = list.get(i).ok_or("No camera found. Connect a webcam, or use the file instead.")?;
    d.create_element(None).map_err(|e| format!("Cannot open {}: {e}", d.display_name()))
}

/// Show the camera until a whole (possibly animated) Rootvault code was read; its bytes,
/// or `None` when the user closed the dialog.
pub async fn scan(ui: &Rc<Ui>, title: &str, intro: &str) -> Option<Vec<u8>> {
    scan_with(ui, title, intro, payload_reader).await
}

/// Show the camera until a reader made by `reader` has what it wants (each camera the user
/// picks starts with a new one); `None` when the user closed the dialog.
pub async fn scan_with<T: 'static>(ui: &Rc<Ui>, title: &str, intro: &str, reader: fn() -> Reader<T>) -> Option<T> {
    if let Err(e) = gst::init() {
        widgets::message(ui, "The camera is not available", &format!("GStreamer could not start: {e}"));
        return None;
    }
    let test = std::env::var_os("ROOTVAULT_CAMERA_SOURCE").is_some();
    let list = if test { Vec::new() } else { cameras() };

    let body = gtk::Box::new(gtk::Orientation::Vertical, 12);
    body.set_margin_top(12);
    body.set_margin_bottom(18);
    body.set_margin_start(18);
    body.set_margin_end(18);
    body.append(&widgets::label(intro, &[]));
    let picker = gtk::DropDown::from_strings(&list.iter().map(|d| d.display_name().to_string()).collect::<Vec<_>>().iter().map(String::as_str).collect::<Vec<_>>());
    picker.set_visible(list.len() > 1);
    body.append(&picker);
    let picture = gtk::Picture::builder().content_fit(gtk::ContentFit::Contain).height_request(300).vexpand(true).build();
    picture.add_css_class("card");
    body.append(&picture);
    let progress = widgets::label("", &["heading"]);
    progress.set_xalign(0.5);
    body.append(&progress);
    let status = widgets::label("", &["warning"]);
    status.set_xalign(0.5);
    status.set_visible(false);
    body.append(&status);
    let (d, _) = widgets::dialog(title, 560, 560, &body);

    let (done_tx, done_rx) = async_channel::bounded::<Option<T>>(1);
    let camera: Rc<RefCell<Option<Camera>>> = Rc::new(RefCell::new(None));
    let say = {
        let status = status.downgrade();
        move |text: &str| {
            if let Some(s) = status.upgrade() {
                s.set_label(text);
                s.set_visible(!text.is_empty());
            }
        }
    };
    let run = {
        let (camera, picture, progress, done_tx, list) = (camera.clone(), picture.downgrade(), progress.downgrade(), done_tx.clone(), Rc::new(list));
        let say = say.clone();
        move |i: usize| {
            camera.borrow_mut().take();
            say("");
            if let Some(p) = progress.upgrade() {
                p.set_label("Hold the code in front of the camera.");
            }
            let (tx, rx) = async_channel::bounded::<Frame>(2);
            let err = say.clone();
            match source(&list, i).and_then(|s| start(s, tx, move |e| err(&format!("The camera stopped: {e}")))) {
                Ok(c) => *camera.borrow_mut() = Some(c),
                Err(e) => return say(&e),
            }
            let (mut reader, picture, progress, done_tx, say) = (reader(), picture.clone(), progress.clone(), done_tx.clone(), say.clone());
            Ui::spawn(async move {
                while let Ok(f) = rx.recv().await {
                    let Some(pic) = picture.upgrade() else { return };
                    let tex = gdk::MemoryTexture::new(f.width, f.height, gdk::MemoryFormat::G8, &f.pixels, f.stride);
                    pic.set_paintable(Some(&tex));
                    let Some(text) = f.text else { continue };
                    match reader(&text) {
                        Ok(Step::Done(found)) => {
                            let _ = done_tx.try_send(Some(found));
                            return;
                        }
                        Ok(Step::More(so_far)) => {
                            say("");
                            if let Some(p) = progress.upgrade() {
                                p.set_label(&so_far);
                            }
                        }
                        Err(e) => say(&crate::launcher::sentence(&e)),
                    }
                }
            });
        }
    };
    run(0);
    {
        let run = run.clone();
        picker.connect_selected_notify(move |p| run(p.selected() as usize));
    }
    {
        let (camera, done_tx) = (camera.clone(), done_tx.clone());
        d.connect_closed(move |_| {
            camera.borrow_mut().take();
            let _ = done_tx.try_send(None);
        });
    }
    ui.present(&d);
    let r = done_rx.recv().await.ok().flatten();
    camera.borrow_mut().take();
    d.close();
    r
}

#[cfg(test)]
mod tests {
    /// For GUI tests with `ROOTVAULT_CAMERA_SOURCE`: the frame texts of the file
    /// `RV_QR_IN`, one per line, to `RV_QR_OUT` (draw them with `qrencode`).
    #[test]
    #[ignore = "test helper"]
    fn frames_of_file() {
        let bytes = std::fs::read(std::env::var("RV_QR_IN").unwrap()).unwrap();
        std::fs::write(std::env::var("RV_QR_OUT").unwrap(), rootvault_core::pairing::qr_frames(&bytes).join("\n")).unwrap();
    }
}
