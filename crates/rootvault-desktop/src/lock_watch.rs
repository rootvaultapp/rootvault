//! Lock on suspend (always) and on screen lock (if the user wants it), from the system's
//! D-Bus signals: logind's `PrepareForSleep` and `Session.Lock`, and the `ActiveChanged`
//! signal of the freedesktop (KDE) and GNOME screen savers.
//!
//! Screen lockers of wlroots compositors (hyprlock, swaylock) send none of these by
//! themselves; there `rootvault lock` (or `loginctl lock-session` with a lock handler)
//! in the idle daemon's lock command does the job (design.md §9).

use futures_lite::StreamExt;
use futures_lite::stream::{self, Stream};
use std::pin::Pin;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockEvent {
    /// The computer is about to sleep.
    Suspend,
    /// The screen was locked.
    ScreenLock,
}

type Events = Pin<Box<dyn Stream<Item = LockEvent> + Send>>;

/// Start watching. The receiver gets every event; it ends if no bus is reachable.
pub fn start() -> async_channel::Receiver<LockEvent> {
    let (tx, rx) = async_channel::unbounded();
    let spawned = std::thread::Builder::new().name("lock-watch".into()).spawn(move || {
        futures_lite::future::block_on(async move {
            let mut all: Events = Box::pin(stream::pending());
            if let Ok(system) = zbus::Connection::system().await {
                for (iface, member, why, flag) in [
                    ("org.freedesktop.login1.Manager", "PrepareForSleep", LockEvent::Suspend, true),
                    ("org.freedesktop.login1.Session", "Lock", LockEvent::ScreenLock, false),
                ] {
                    if let Some(s) = subscribe(&system, "org.freedesktop.login1", iface, member, why, flag).await {
                        all = Box::pin(all.or(s));
                    }
                }
            }
            if let Ok(session) = zbus::Connection::session().await {
                for iface in ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"] {
                    if let Some(s) = subscribe(&session, iface, iface, "ActiveChanged", LockEvent::ScreenLock, true).await {
                        all = Box::pin(all.or(s));
                    }
                }
            }
            while let Some(ev) = all.next().await {
                if tx.send(ev).await.is_err() {
                    break;
                }
            }
        })
    });
    if let Err(e) = spawned {
        eprintln!("lock watch: cannot start: {e}");
    }
    rx
}

/// Subscribe to `member`; with `flag`, the signal's first argument must be `true` (sleep
/// starts, screen saver activates).
async fn subscribe(conn: &zbus::Connection, sender: &str, iface: &str, member: &str, why: LockEvent, flag: bool) -> Option<Events> {
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(sender)
        .ok()?
        .interface(iface)
        .ok()?
        .member(member)
        .ok()?
        .build()
        .to_owned();
    let s = zbus::MessageStream::for_match_rule(rule, conn, None).await.ok()?;
    Some(Box::pin(s.filter_map(move |m| {
        let m = m.ok()?;
        if flag && !m.body().deserialize::<bool>().unwrap_or(false) {
            return None;
        }
        Some(why)
    })))
}
