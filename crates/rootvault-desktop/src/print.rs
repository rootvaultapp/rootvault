//! Printing a PDF through the print portal of the desktop (`org.freedesktop.portal.Print`):
//! it shows the system's print dialog, and the PDF goes to it through a pipe instead of a
//! file. The GNOME app uses GTK's print dialog, which does the same.

use std::collections::HashMap;
use std::io::Write;
use std::sync::OnceLock;
use std::time::Duration;

use rootvault_core::paper::PageSize;
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{Fd, ObjectPath, OwnedValue, Value};

const PORTAL: &str = "org.freedesktop.portal.Desktop";
const PATH: &str = "/org/freedesktop/portal/desktop";

const NO_DIALOG: &str = "this desktop has no print dialog Rootvault can use";

static CONNECTION: OnceLock<Connection> = OnceLock::new();

/// Introduce this process to the portal. Call it before core dumps are turned off
/// (`rootvault_core::harden`): the portal cannot identify a process after that, but it
/// keeps what it knows about a connection. Waits a second at most.
pub fn connect() {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if let Ok(c) = Connection::session() {
            // Any call does; the answer does not matter.
            let _ = c.call_method(Some(PORTAL), PATH, Some("org.freedesktop.portal.Settings"), "ReadAll", &(vec!["org.freedesktop.appearance"],));
            let _ = CONNECTION.set(c);
        }
        let _ = tx.send(());
    });
    let _ = rx.recv_timeout(Duration::from_secs(1));
}

/// Show the print dialog and print. Blocks until the user is done with the dialog, so call
/// it on a thread of its own. `false` when the user cancelled.
pub fn print_pdf(title: &str, pdf: Vec<u8>, size: PageSize) -> Result<bool, String> {
    let c = CONNECTION.get().ok_or(NO_DIALOG)?;
    print_with(c, PORTAL, title, pdf, size)
}

fn print_with(c: &Connection, service: &str, title: &str, pdf: Vec<u8>, size: PageSize) -> Result<bool, String> {
    let err = |e: zbus::Error| match &e {
        zbus::Error::MethodError(name, _, _) if name.ends_with(".UnknownMethod") || name.ends_with(".ServiceUnknown") => NO_DIALOG.to_string(),
        _ => format!("the desktop's print dialog did not open: {e}"),
    };
    let portal = Proxy::new(c, service.to_string(), PATH, "org.freedesktop.portal.Print").map_err(err)?;
    let (format, w, h) = match size {
        PageSize::A4 => ("iso_a4", 210.0, 297.0),
        PageSize::Letter => ("na_letter", 215.9, 279.4),
    };
    // Two sheets of a split backup must not end up on one paper.
    let settings: HashMap<&str, Value> = [("duplex", "simplex".into()), ("scale", "100".into()), ("paper-format", format.into())].into();
    let setup: HashMap<&str, Value> =
        [("PPDName", if w == 210.0 { "A4" } else { "Letter" }.into()), ("Name", format.into()), ("Width", w.into()), ("Height", h.into()), ("Orientation", "portrait".into())].into();
    let Some(answer) = ask(c, service, "print", |token| {
        let options: HashMap<&str, Value> = [("handle_token", token.into()), ("modal", true.into())].into();
        portal.call_method("PreparePrint", &("", title, &settings, &setup, options)).map_err(err)?.body().deserialize::<ObjectPath>().map(|p| p.to_string()).map_err(err)
    })?
    else {
        return Ok(false);
    };
    let token = answer.get("token").and_then(|t| u32::try_from(t).ok()).ok_or("the print dialog gave no answer")?;
    let (read, mut write) = std::io::pipe().map_err(|e| e.to_string())?;
    // The PDF can be larger than the pipe. An error here means nobody read it, which the
    // portal reports as well.
    std::thread::spawn(move || write.write_all(&pdf));
    let done = ask(c, service, "send", |handle| {
        let options: HashMap<&str, Value> = [("handle_token", handle.into()), ("token", token.into())].into();
        portal.call_method("Print", &("", title, Fd::from(&read), options)).map_err(err)?.body().deserialize::<ObjectPath>().map(|p| p.to_string()).map_err(err)
    })?;
    done.map(|_| true).ok_or_else(|| "the desktop did not accept the print job. Is a printer set up?".into())
}

/// One portal request: `call` starts it with the given token; then wait for the answer.
/// `None` when the user cancelled.
fn ask(c: &Connection, service: &str, kind: &str, call: impl FnOnce(&str) -> Result<String, String>) -> Result<Option<HashMap<String, OwnedValue>>, String> {
    let err = |e: zbus::Error| e.to_string();
    let token = format!("rootvault_{kind}_{}", rootvault_core::hlc::now_millis());
    let me = c.unique_name().map(|n| n.trim_start_matches(':').replace('.', "_")).unwrap_or_else(|| "me".into());
    // Listen before asking: the answer may come first.
    let path = format!("{PATH}/request/{me}/{token}");
    let request = Proxy::new(c, service.to_string(), path.clone(), "org.freedesktop.portal.Request").map_err(err)?;
    let mut answers = request.receive_signal("Response").map_err(err)?;
    let real = call(&token)?;
    if real != path {
        // Very old portals choose the path themselves.
        let request = Proxy::new(c, service.to_string(), real, "org.freedesktop.portal.Request").map_err(err)?;
        answers = request.receive_signal("Response").map_err(err)?;
    }
    let answer = answers.next().ok_or("the print dialog went away")?;
    let (code, results): (u32, HashMap<String, OwnedValue>) = answer.body().deserialize().map_err(err)?;
    match code {
        0 => Ok(Some(results)),
        1 => Ok(None),
        _ => Err("the print dialog failed".into()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};

    use zbus::blocking::connection::Builder;
    use zbus::object_server::SignalEmitter;
    use zbus::zvariant::OwnedObjectPath;

    use super::*;

    /// A portal whose user presses Print (or Cancel).
    struct Portal {
        cancel: bool,
        got: Arc<Mutex<Vec<u8>>>,
    }

    struct Request;

    #[zbus::interface(name = "org.freedesktop.portal.Request")]
    impl Request {
        #[zbus(signal)]
        async fn response(e: &SignalEmitter<'_>, code: u32, results: HashMap<&str, Value<'_>>) -> zbus::Result<()>;
    }

    /// Answer a request a moment later, on the path the app expects.
    fn answer(c: &zbus::Connection, options: &HashMap<String, OwnedValue>, code: u32, results: Vec<(&'static str, Value<'static>)>, before: impl FnOnce() + Send + 'static) -> OwnedObjectPath {
        let path = format!("{PATH}/request/me/{}", <&str>::try_from(&options["handle_token"]).unwrap());
        let (conn, p) = (c.clone(), path.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            before();
            let e = SignalEmitter::new(&conn, p).unwrap();
            zbus::block_on(Request::response(&e, code, results.into_iter().collect())).unwrap();
        });
        ObjectPath::try_from(path).unwrap().into()
    }

    #[zbus::interface(name = "org.freedesktop.portal.Print")]
    impl Portal {
        #[allow(clippy::too_many_arguments)]
        fn prepare_print(
            &self,
            #[zbus(connection)] c: &zbus::Connection,
            _parent: &str,
            title: &str,
            settings: HashMap<String, OwnedValue>,
            _setup: HashMap<String, OwnedValue>,
            options: HashMap<String, OwnedValue>,
        ) -> OwnedObjectPath {
            assert_eq!(title, "Test");
            assert_eq!(<&str>::try_from(&settings["duplex"]).unwrap(), "simplex");
            answer(c, &options, u32::from(self.cancel), vec![("token", 7u32.into())], || {})
        }

        fn print(&self, #[zbus(connection)] c: &zbus::Connection, _parent: &str, _title: &str, fd: zbus::zvariant::OwnedFd, options: HashMap<String, OwnedValue>) -> OwnedObjectPath {
            assert_eq!(u32::try_from(&options["token"]), Ok(7));
            let got = self.got.clone();
            answer(c, &options, 0, vec![], move || {
                let mut f = std::fs::File::from(std::os::fd::OwnedFd::from(fd));
                f.read_to_end(&mut got.lock().unwrap()).unwrap();
            })
        }
    }

    fn run(cancel: bool) -> (Result<bool, String>, Vec<u8>) {
        let (a, b) = UnixStream::pair().unwrap();
        let got = Arc::new(Mutex::new(Vec::new()));
        let portal = Portal { cancel, got: got.clone() };
        let server = std::thread::spawn(move || {
            Builder::async_io_unix_stream(a).server(zbus::Guid::generate()).unwrap().p2p().serve_at(PATH, portal).unwrap().build().unwrap()
        });
        let client = Builder::async_io_unix_stream(b).p2p().build().unwrap();
        let _server = server.join().unwrap();
        // More than a pipe holds.
        let r = print_with(&client, PORTAL, "Test", vec![b'x'; 200_000], PageSize::A4);
        let got = got.lock().unwrap().clone();
        (r, got)
    }

    #[test]
    fn prints_through_the_portal() {
        let (r, got) = run(false);
        assert_eq!(r, Ok(true));
        assert_eq!(got.len(), 200_000);
    }

    #[test]
    fn cancelling_prints_nothing() {
        let (r, got) = run(true);
        assert_eq!(r, Ok(false));
        assert!(got.is_empty());
    }
}
