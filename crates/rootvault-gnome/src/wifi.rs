//! Wi-Fi networks: when the sync runs, what it tells the user, and its preferences
//! (`rootvault_desktop::wifi` does the work on the worker; design.md §9).

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use adw::prelude::*;
use gtk::glib;
use rootvault_desktop::wifi::{self, Outcome, Status};

use crate::ui::Ui;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// After a change in the vault or on the system; leaves out what needs an
    /// administrator password.
    Background,
    SystemChanged,
    /// The user pressed "Sync now".
    Now,
}

/// Run the sync on the worker and tell the user what happened. `done` gets the new status.
pub fn run(ui: &Rc<Ui>, mode: Mode, done: Option<Box<dyn Fn(Status)>>) {
    let ui = ui.clone();
    Ui::spawn(async move {
        let job = ui.call(move |c| {
            let out = match mode {
                Mode::Background => wifi::background(c),
                Mode::SystemChanged => wifi::system_changed(c),
                Mode::Now => wifi::sync_now(c),
            };
            let changed = out.as_ref().is_some_and(|o| o.summary.is_some());
            (out, changed.then(|| c.view()).flatten(), wifi::status(c))
        });
        let Some((out, view, status)) = job.await else { return };
        if view.is_some() {
            ui.set_view(view);
        }
        tell(&ui, out, mode == Mode::Now);
        if let Some(done) = done {
            done(status);
        }
    });
}

fn tell(ui: &Ui, out: Option<Outcome>, manual: bool) {
    let Some(out) = out else { return };
    if let Some(s) = &out.summary {
        ui.notify("Rootvault", s);
    }
    match out.problems.as_slice() {
        [] if manual && out.summary.is_none() => ui.toast("Wi-Fi: everything is up to date."),
        [] => {}
        [one] => ui.notify("Rootvault", one),
        many => ui.notify("Rootvault", &format!("Wi-Fi: {} problems, see Preferences → Wi-Fi.", many.len())),
    }
}

/// Run when NetworkManager's saved networks change (a second after the last signal: one
/// change sends several).
pub fn start_watch(ui: &Rc<Ui>) {
    let rx = wifi::watch();
    let weak = Rc::downgrade(ui);
    let seq = Rc::new(Cell::new(0u64));
    glib::spawn_future_local(async move {
        while rx.recv().await.is_ok() {
            let Some(ui) = weak.upgrade() else { break };
            if !ui.is_unlocked() || ui.view().is_none() {
                continue;
            }
            let n = seq.get() + 1;
            seq.set(n);
            let (weak, seq) = (Rc::downgrade(&ui), seq.clone());
            glib::timeout_add_local_once(Duration::from_secs(1), move || {
                if let Some(ui) = weak.upgrade()
                    && seq.get() == n
                    && ui.is_unlocked()
                {
                    run(&ui, Mode::SystemChanged, None);
                }
            });
        }
    });
}

/// The preferences group for the open vault, or `None` when no vault is open.
pub fn prefs_group(ui: &Rc<Ui>) -> Option<adw::PreferencesGroup> {
    let view = ui.view()?;
    let group = adw::PreferencesGroup::builder()
        .title("Wi-Fi networks")
        .description(format!(
            "Keeps the Wi-Fi networks of the vault “{}” and this computer's networks (NetworkManager) in step. Each computer chooses for itself; the vault keeps the networks as items of the type Wi-Fi Network.",
            view.name
        ))
        .build();
    let import = adw::SwitchRow::builder().title("Save this computer's networks in the vault").subtitle("New networks and changed passwords on this computer go into the vault").sensitive(false).build();
    let export = adw::SwitchRow::builder()
        .title("Set up the vault's networks on this computer")
        .subtitle("Saved for your user only. A network you remove here stays in the vault; one moved to the vault's trash is removed here")
        .sensitive(false)
        .build();
    let state = adw::ActionRow::builder().title("Status").use_markup(false).subtitle_selectable(true).build();
    let now = gtk::Button::builder().label("Sync now").valign(gtk::Align::Center).sensitive(false).build();
    state.add_suffix(&now);
    group.add(&import);
    group.add(&export);
    group.add(&state);

    // Filled in from the worker; `updating` keeps the switches from saving while that happens.
    let updating = Rc::new(Cell::new(true));
    let show: Rc<dyn Fn(Status)> = {
        let (import, export, state, now, updating) = (import.clone(), export.clone(), state.clone(), now.clone(), updating.clone());
        Rc::new(move |st: Status| {
            updating.set(true);
            import.set_active(st.import);
            export.set_active(st.export);
            updating.set(false);
            import.set_sensitive(true);
            export.set_sensitive(true);
            now.set_sensitive(st.import || st.export);
            state.set_subtitle(&st.describe());
        })
    };
    {
        let show = show.clone();
        let ui2 = ui.clone();
        Ui::spawn(async move {
            if let Some(st) = ui2.call(|c| wifi::status(c)).await {
                show(st);
            }
        });
    }
    let save = {
        let (ui, import, export, updating, show) = (ui.clone(), import.clone(), export.clone(), updating.clone(), show.clone());
        move || {
            if updating.get() {
                return;
            }
            let (i, e) = (import.is_active(), export.is_active());
            let (ui2, show) = (ui.clone(), show.clone());
            Ui::spawn(async move {
                let Some(r) = ui2.call(move |c| {
                    let r = wifi::set_directions(c, i, e);
                    let view = r.as_ref().ok().and_then(|o| o.as_ref()).is_some_and(|o| o.summary.is_some()).then(|| c.view()).flatten();
                    (r, view, wifi::status(c))
                })
                .await
                else {
                    return;
                };
                let (r, view, st) = r;
                if view.is_some() {
                    ui2.set_view(view);
                }
                match r {
                    Ok(out) => tell(&ui2, out, false),
                    Err(e) => ui2.toast(&format!("Could not change the Wi-Fi sync: {e}")),
                }
                show(st);
            });
        }
    };
    let save = Rc::new(save);
    {
        let save = save.clone();
        import.connect_active_notify(move |_| save());
    }
    export.connect_active_notify(move |_| save());
    {
        let (ui, show) = (ui.clone(), show.clone());
        now.connect_clicked(move |b| {
            b.set_sensitive(false);
            let (b, show) = (b.clone(), show.clone());
            run(
                &ui,
                Mode::Now,
                Some(Box::new(move |st| {
                    b.set_sensitive(true);
                    show(st);
                })),
            );
        });
    }
    Some(group)
}
