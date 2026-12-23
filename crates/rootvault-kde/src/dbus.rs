//! Single instance and outside control over D-Bus, like a GApplication: the first
//! instance owns the app ID and exports `org.freedesktop.Application` (Activate,
//! ActivateAction "lock" / "quit"); a second start asks it to show its window and exits.
//! `rootvault lock` (hypridle's `lock_cmd`) and the GNOME app use the same interface.

use std::collections::HashMap;

use rootvault_core::desktop_app::{APP_ID, OBJECT_PATH};
use zbus::zvariant::{OwnedValue, Value};

/// What the outside asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEvent {
    Activate,
    Lock,
    Quit,
}

struct AppIface {
    tx: async_channel::Sender<AppEvent>,
}

#[zbus::interface(name = "org.freedesktop.Application")]
impl AppIface {
    fn activate(&self, _platform_data: HashMap<String, OwnedValue>) {
        let _ = self.tx.try_send(AppEvent::Activate);
    }

    fn open(&self, _uris: Vec<String>, _platform_data: HashMap<String, OwnedValue>) {
        let _ = self.tx.try_send(AppEvent::Activate);
    }

    fn activate_action(&self, name: String, _parameter: Vec<OwnedValue>, _platform_data: HashMap<String, OwnedValue>) -> zbus::fdo::Result<()> {
        let event = match name.as_str() {
            "lock" => AppEvent::Lock,
            "quit" => AppEvent::Quit,
            "activate" | "show" => AppEvent::Activate,
            _ => return Err(zbus::fdo::Error::InvalidArgs(format!("no action “{name}”"))),
        };
        let _ = self.tx.try_send(event);
        Ok(())
    }
}

pub enum Start {
    /// This process owns the app ID; events arrive on the receiver. Keep the connection.
    Primary(zbus::blocking::Connection, async_channel::Receiver<AppEvent>),
    /// Another instance runs and was asked to show its window.
    Forwarded,
    /// No session bus, or a separate home (tests, demos) that must not take over the real
    /// instance's name: run without the service.
    Alone,
}

pub fn claim() -> Start {
    if std::env::var_os("ROOTVAULT_HOME").is_some() {
        return Start::Alone;
    }
    let (tx, rx) = async_channel::unbounded();
    let built = zbus::blocking::connection::Builder::session().and_then(|b| b.serve_at(OBJECT_PATH, AppIface { tx })).and_then(|b| b.build());
    let conn = match built {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rootvault-kde: no session bus ({e}); running without single-instance support");
            return Start::Alone;
        }
    };
    use zbus::fdo::{RequestNameFlags, RequestNameReply};
    match conn.request_name_with_flags(APP_ID, RequestNameFlags::DoNotQueue.into()) {
        Ok(RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner) => Start::Primary(conn, rx),
        Ok(_) | Err(zbus::Error::NameTaken) => {
            let r = conn.call_method(Some(APP_ID), OBJECT_PATH, Some("org.freedesktop.Application"), "Activate", &(HashMap::<&str, Value>::new(),));
            match r {
                Ok(_) => Start::Forwarded,
                Err(e) => {
                    eprintln!("rootvault-kde: another instance owns {APP_ID} but does not answer ({e})");
                    Start::Forwarded
                }
            }
        }
        Err(e) => {
            eprintln!("rootvault-kde: cannot own {APP_ID} ({e}); running without single-instance support");
            Start::Alone
        }
    }
}
