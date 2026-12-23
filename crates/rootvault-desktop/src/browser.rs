//! The browser extension's socket (design.md §15). Off by default; switching it on in the
//! settings writes the native host manifests and starts listening.
//!
//! The socket server runs connection threads in the core. Vault requests go to the worker
//! (`Backend::call_blocking`), the same queue as every other job, so a lock in between
//! drops them like any job of the old session. Everything that touches the window (the
//! pairing dialog, the clipboard, the idle timer) is sent to the UI thread as a [`UiMsg`].

use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use rootvault_core::Home;
use rootvault_core::browser::{self, CustomHostDirs, ErrorCode, Frontend, Installed, PairedBrowser, PairedBrowsers, Reply, Server, VaultJob};
use rootvault_core::pairing::Code;
use zeroize::Zeroizing;

use crate::backend::Backend;

/// Drop jobs that are still queued before the extension's 15-second request timeout.
pub const QUEUE_WAIT: Duration = Duration::from_secs(10);

/// Total wait for a job once it has started. The job may finish after a timeout.
pub const WORKER_WAIT: Duration = Duration::from_secs(60);

/// What a connection thread needs from the UI thread.
pub enum UiMsg {
    /// Ask the user whether to allow this browser; answer on `reply` (dropping it = no).
    Pair { name: String, code: Code, reply: mpsc::Sender<bool> },
    /// Bring the window up so the user can unlock.
    ShowUnlock,
    /// Copy a value the user picked in the browser (only while unlocked).
    Copy { value: Zeroizing<String>, what: String, epoch: u64 },
    /// The user did something through the browser: restart the idle timer.
    Touch,
    /// The vault changed (a login was saved): refresh the view.
    Changed,
}

struct DesktopFrontend {
    backend: Backend,
    ui: async_channel::Sender<UiMsg>,
}

impl Frontend for DesktopFrontend {
    fn ask_pairing(&self, name: &str, code: &Code) -> bool {
        let (tx, rx) = mpsc::channel();
        if self.ui.send_blocking(UiMsg::Pair { name: name.into(), code: code.clone(), reply: tx }).is_err() {
            return false;
        }
        // A closed dialog drops the sender: no.
        rx.recv().unwrap_or(false)
    }

    fn unlocked(&self) -> Option<Option<String>> {
        self.backend.call_blocking(|c| c.app.is_some().then(|| c.session.as_ref().map(|s| s.name().to_string()))).flatten()
    }

    fn show_unlock(&self) {
        let _ = self.ui.send_blocking(UiMsg::ShowUnlock);
    }

    fn with_session(&self, job: VaultJob) -> Option<Reply> {
        match self.backend.call_blocking(move |c| match c.session.as_mut() {
            Some(session) => job(session),
            None if c.app.is_some() => Reply::err(ErrorCode::NoVault, "No vault is open in Rootvault."),
            None => Reply::err(ErrorCode::Locked, "Rootvault is locked."),
        }) {
            Some(reply) => Some(reply),
            None => Some(Reply::err(ErrorCode::Failed, "Rootvault did not answer in time.")),
        }
    }

    fn copy(&self, value: Zeroizing<String>, what: &str) {
        let _ = self.ui.send_blocking(UiMsg::Copy { value, what: what.into(), epoch: self.backend.epoch() });
    }

    fn touched(&self) {
        let _ = self.ui.send_blocking(UiMsg::Touch);
    }

    fn changed(&self) {
        let _ = self.ui.send_blocking(UiMsg::Changed);
    }
}

/// The running socket server, while Browser extension is on.
pub struct Link {
    server: Server,
}

impl Link {
    pub fn notify(&self, event: &str) {
        self.server.notify(event);
    }

    pub fn forget(&self, client: &str) -> rootvault_core::Result<()> {
        self.server.forget(client)
    }
}

/// Write the host manifests and start listening. Returns the server, what was set up
/// and the messages for the UI thread.
pub fn start(home: &Home, backend: &Backend) -> Result<(Link, Installed, async_channel::Receiver<UiMsg>), String> {
    let installed = install(home)?;
    let (tx, rx) = async_channel::unbounded::<UiMsg>();
    let frontend = Arc::new(DesktopFrontend { backend: backend.clone(), ui: tx });
    let server = Server::start(home, frontend).map_err(|e| format!("Could not open the browser extension's socket: {e}"))?;
    Ok((Link { server }, installed, rx))
}

/// Write the host manifests for the browsers found and the user's own folders.
pub fn install(home: &Home) -> Result<Installed, String> {
    let host = browser::host_next_to_exe().ok_or("rootvault-native-host was not found next to the Rootvault app; install it there to use the browser extension")?;
    let user = std::env::home_dir().ok_or("no home directory")?;
    browser::install_manifests(&user, &host, &CustomHostDirs::load(home).chromium).map_err(|e| format!("Could not set up the browsers: {e}"))
}

/// Stop listening and remove the host manifests.
pub fn stop(home: &Home, link: Option<Link>) {
    drop(link);
    if let Some(user) = std::env::home_dir() {
        browser::uninstall_manifests(&user, &CustomHostDirs::load(home).chromium);
    }
}

/// Add a folder for a Chromium-based browser Rootvault does not know (`~/` allowed). With
/// Browser extension on (`active`), the manifest is written at once. Returns a line for
/// the user.
pub fn add_custom_dir(home: &Home, typed: &str, active: bool) -> Result<String, String> {
    let user = std::env::home_dir().ok_or("no home directory")?;
    let host = if active { browser::host_next_to_exe() } else { None };
    browser::add_custom_dir(home, &user, typed, host.as_deref()).map_err(|e| e.to_string())
}

/// Remove one of the user's folders and the manifest Rootvault wrote there.
pub fn remove_custom_dir(home: &Home, dir: &std::path::Path) -> Result<(), String> {
    browser::remove_custom_dir(home, dir).map_err(|e| format!("Could not remove the folder: {e}"))
}

/// The user's folders for Chromium-based browsers, as shown (`~/...`), with the paths.
pub fn custom_dirs(home: &Home) -> Vec<(String, std::path::PathBuf)> {
    let user = std::env::home_dir().unwrap_or_default();
    CustomHostDirs::load(home).chromium.into_iter().map(|d| (browser::display_dir(&user, &d), d)).collect()
}

/// The paired browsers for the settings.
pub fn paired(home: &Home) -> Vec<PairedBrowser> {
    PairedBrowsers::load(home).browsers
}

/// Remove a paired browser and close its connections.
pub fn forget(home: &Home, link: Option<&Link>, client: &str) -> Result<(), String> {
    match link {
        Some(link) => link.forget(client),
        None => PairedBrowsers::forget(home, client),
    }.map_err(|e| e.to_string())
}

/// The text of the pairing question; both apps show it with the code below it.
pub fn pairing_question(name: &str) -> String {
    format!(
        "“{name}” asks to fill and save logins with Rootvault.\n\nAllow it only if the browser shows the same emoji and letters. A browser you allow can ask for any login of the open vault while Rootvault is unlocked; it gets one only when you pick it there."
    )
}
