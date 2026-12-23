//! Debug builds only: drive the window from `ROOTVAULT_GTK_SCRIPT` for visual checks
//! under a headless compositor. Steps are separated by `;`:
//! `wait:<ms>`, `type:<text>` (into the focused entry), `enter`, `action:<name>`
//! (`app.*` or `vault.*`), `item:<n>` (select the n-th list row), `close` (the open dialog),
//! `click:<label of a button or title of a row>`, `focus:<title of a row>`, `select:<title of a choice row>=<index>`, `shot:<png path>`, `pick:<x>,<y>` (print the widget under a window point), `dialog` (print the open dialog's title), `quit`.

use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gtk::glib;

use crate::ui::Ui;

pub fn start(ui: &Rc<Ui>) {
    let Ok(script) = std::env::var("ROOTVAULT_GTK_SCRIPT") else { return };
    let steps: Vec<String> = script.split(';').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    // Weak like every other holder: a strong reference here once hid a bug where the
    // release build dropped the whole UI after unlocking.
    let weak = Rc::downgrade(ui);
    glib::spawn_future_local(async move {
        for step in steps {
            // Wait without holding the UI.
            if let Some(ms) = step.strip_prefix("wait:") {
                glib::timeout_future(Duration::from_millis(ms.parse().unwrap_or(500))).await;
                continue;
            }
            let Some(ui) = weak.upgrade() else {
                eprintln!("script: the UI is gone");
                return;
            };
            let (cmd, arg) = step.split_once(':').unwrap_or((step.as_str(), ""));
            match cmd {
                "type" => match gtk::prelude::RootExt::focus(&ui.window).and_then(|w| w.downcast::<gtk::Editable>().ok().or_else(|| None)) {
                    Some(e) => e.set_text(arg),
                    None => eprintln!("script: no entry has the focus for {step:?}"),
                },
                "enter" => {
                    // `Widget::activate` does nothing on the text inside an entry row.
                    match gtk::prelude::RootExt::focus(&ui.window) {
                        Some(w) if w.is::<gtk::Text>() => w.emit_by_name::<()>("activate", &[]),
                        Some(w) => {
                            w.activate();
                        }
                        None => {}
                    }
                }
                "dialog" => eprintln!("script: dialog {:?}", ui.window.visible_dialog().map(|d| d.title())),
                "close" => {
                    if let Some(d) = ui.window.visible_dialog() {
                        d.force_close();
                    }
                }
                "action" => {
                    let target: gtk::Widget = match ui.vault.borrow().as_ref() {
                        Some(p) if arg.starts_with("vault.") => p.widget().clone().upcast(),
                        _ => ui.window.clone().upcast(),
                    };
                    if let Err(e) = target.activate_action(arg, None) {
                        eprintln!("script: {e}");
                    }
                }
                "item" => {
                    if let Some(p) = ui.vault.borrow().as_ref() {
                        p.select_index(arg.parse().unwrap_or(0));
                    }
                }
                "click" => {
                    let root: gtk::Widget = match ui.window.visible_dialog() {
                        Some(d) => d.upcast(),
                        None => ui.window.clone().upcast(),
                    };
                    match find(&root, arg) {
                        Some(w) => {
                            w.activate();
                        }
                        None => eprintln!("script: nothing to click for {step:?}"),
                    }
                }
                "focus" => match find(ui.window.upcast_ref(), arg) {
                    Some(w) => {
                        w.grab_focus();
                    }
                    None => eprintln!("script: nothing to focus for {step:?}"),
                },
                "select" => {
                    let (title, n) = arg.rsplit_once('=').unwrap_or((arg, "0"));
                    match find(ui.window.upcast_ref(), title).and_then(|w| w.downcast::<adw::ComboRow>().ok()) {
                        Some(c) => c.set_selected(n.parse().unwrap_or(0)),
                        None => eprintln!("script: no choice row for {step:?}"),
                    }
                }
                "sh" => {
                    if let Err(e) = std::process::Command::new("sh").arg("-c").arg(arg).status() {
                        eprintln!("script: {e}");
                    }
                }
                "shot" => shot(&ui, arg),
                "pick" => {
                    // The widget under a window point and its ancestors, innermost first.
                    let (x, y) = arg.split_once(',').unwrap_or(("0", "0"));
                    let mut w = ui.window.pick(x.parse().unwrap_or(0.0), y.parse().unwrap_or(0.0), gtk::PickFlags::DEFAULT);
                    let mut path = Vec::new();
                    while let Some(cur) = w {
                        let ctl = cur.observe_controllers();
                        let mut cs = Vec::new();
                        for i in 0..ctl.n_items() {
                            if let Some(c) = ctl.item(i).and_downcast::<gtk::EventController>() {
                                cs.push(format!("{}:{:?}", c.type_().name(), c.propagation_phase()));
                            }
                        }
                        path.push(format!("{}{}{}[{}]", cur.type_().name(), if cur.is_sensitive() { "" } else { "(insensitive)" }, if cur.can_target() { "" } else { "(no-target)" }, cs.join(",")));
                        w = cur.parent();
                    }
                    eprintln!("script: pick {arg}: {}", path.join(" < "));
                }
                "quit" => ui.app.quit(),
                _ => eprintln!("script: unknown step {step:?}"),
            }
        }
    });
}

fn shot(ui: &Ui, path: &str) {
    let w = &ui.window;
    let paintable = gtk::WidgetPaintable::new(Some(w));
    let snapshot = gtk::Snapshot::new();
    paintable.snapshot(&snapshot, f64::from(w.width()), f64::from(w.height()));
    let (Some(node), Some(renderer)) = (snapshot.to_node(), w.native().and_then(|n| n.renderer())) else {
        eprintln!("script: nothing to render for {path}");
        return;
    };
    if let Err(e) = renderer.render_texture(&node, None).save_to_png(path) {
        eprintln!("script: cannot write {path}: {e}");
    }
}

/// The first visible button labelled `text` or row titled `text` below `w`.
fn find(w: &gtk::Widget, text: &str) -> Option<gtk::Widget> {
    if !w.is_visible() {
        return None;
    }
    let hit = w.downcast_ref::<gtk::Button>().is_some_and(|b| b.label().is_some_and(|l| l == text))
        || w.downcast_ref::<adw::PreferencesRow>().is_some_and(|r| r.title() == text);
    if hit {
        return Some(w.clone());
    }
    let mut child = w.first_child();
    while let Some(c) = child {
        if let Some(found) = find(&c, text) {
            return Some(found);
        }
        child = c.next_sibling();
    }
    None
}
