//! Updates of the Windows app (design.md §9): the window asks here, and everything that decides
//! what counts as an update is in `rootvault_core::update`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use rootvault_core::update::{self, Installer, Manifest, Source, State};
use rootvault_core::{Home, hlc};

use crate::{R, invalid};

/// A version that is newer than this one.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub version: String,
    pub build: u64,
    pub size: u64,
    /// Milliseconds since 1970.
    pub published: u64,
    pub changes: Vec<String>,
    /// It runs on this Windows.
    pub fits: bool,
}

/// All calls that ask the server block. They do not use the engine: updates have nothing to do
/// with vaults, and work while Rootvault is locked.
#[derive(uniffi::Object)]
pub struct Updates {
    home: Home,
    build: u64,
    windows: u32,
    source: Option<Source>,
    state: Mutex<State>,
}

/// How far a download is, and the way to stop it.
#[derive(uniffi::Object, Default)]
pub struct DownloadProgress {
    received: AtomicU64,
    stopped: AtomicBool,
}

#[uniffi::export]
impl DownloadProgress {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    pub fn received(&self) -> u64 {
        self.received.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}

/// A checked installer, kept from being changed until it runs or this goes.
#[derive(uniffi::Object)]
pub struct ReadyUpdate(Mutex<Option<Installer>>);

#[uniffi::export]
impl ReadyUpdate {
    /// Start it, once. The app has to end then: the installer waits for that.
    pub fn start(&self, arguments: Vec<String>) -> R<()> {
        let installer = self.0.lock().map_err(|_| invalid("poisoned"))?.take().ok_or_else(|| invalid("it runs already"))?;
        Ok(installer.start(&arguments.iter().map(String::as_str).collect::<Vec<_>>())?)
    }
}

/// ML-DSA keeps large values on the stack, and .NET's threads have little of it.
fn with_stack<T: Send>(job: impl FnOnce() -> T + Send) -> T {
    thread::scope(|s| thread::Builder::new().stack_size(32 << 20).spawn_scoped(s, job).expect("cannot start a thread").join()).unwrap_or_else(|e| std::panic::resume_unwind(e))
}

impl Updates {
    fn source(&self) -> R<&Source> {
        self.source.as_ref().ok_or_else(|| invalid("this build has no key to check updates with"))
    }

    fn change(&self, change: impl FnOnce(&mut State)) -> R<()> {
        let mut state = self.state.lock().map_err(|_| invalid("poisoned"))?;
        change(&mut state);
        Ok(state.save(&self.home)?)
    }

    fn state(&self) -> State {
        self.state.lock().map(|s| s.clone()).unwrap_or_default()
    }

    fn newer(&self) -> Option<Manifest> {
        let source = self.source.as_ref()?;
        let state = self.state();
        with_stack(|| state.newer(source, self.build))
    }
}

#[uniffi::export]
impl Updates {
    /// `build` is the number of the running version, `windows` that of the system.
    #[uniffi::constructor]
    pub fn new(home: String, build: u64, windows: u32) -> Arc<Self> {
        let home = Home::new(home);
        let state = Mutex::new(State::load(&home));
        Arc::new(Updates { home, build, windows, source: Source::built_in(), state })
    }

    /// Whether this build can tell a real update from another file. Without a key it asks nobody.
    pub fn works(&self) -> bool {
        self.source.is_some()
    }

    pub fn automatic(&self) -> bool {
        self.state().automatic
    }

    pub fn set_automatic(&self, on: bool) -> R<()> {
        self.change(|s| s.automatic = on)
    }

    /// When the server last answered with something valid, in milliseconds since 1970.
    pub fn checked(&self) -> Option<u64> {
        self.state().checked
    }

    /// A day has passed since then. Also when the clock went back meanwhile.
    pub fn is_due(&self) -> bool {
        const DAY: u64 = 24 * 60 * 60 * 1000;
        let state = self.state();
        self.works() && state.automatic && state.checked.is_none_or(|t| hlc::now_millis().checked_sub(t).is_none_or(|ago| ago >= DAY))
    }

    /// What is known already; asks nobody.
    pub fn known(&self) -> Option<Update> {
        self.newer().map(|m| Update { fits: m.min_windows <= self.windows, version: m.version, build: m.build, size: m.size, published: m.published.saturating_mul(1000), changes: m.changes })
    }

    /// The app offered this one by itself. From then on it is only in the settings.
    pub fn was_offered(&self, build: u64) -> bool {
        self.state().offered >= build
    }

    pub fn set_offered(&self, build: u64) -> R<()> {
        self.change(|s| s.offered = s.offered.max(build))
    }

    /// Ask the server; [`Updates::known`] has the answer then. False when nothing has been
    /// published there yet.
    pub fn check(&self) -> R<bool> {
        let source = self.source()?;
        with_stack(|| {
            let Some(answer) = source.fetch()? else { return Ok(false) };
            let mut state = self.state.lock().map_err(|_| invalid("poisoned"))?;
            state.answered(source, answer, hlc::now_millis())?;
            // Not kept is no reason to say nothing about the new version.
            let _ = state.save(&self.home);
            Ok(true)
        })
    }

    /// Download the version in [`Updates::known`] and check it.
    pub fn download(&self, progress: Arc<DownloadProgress>) -> R<Arc<ReadyUpdate>> {
        let source = self.source()?;
        let manifest = self.newer().ok_or_else(|| invalid("there is no newer version"))?;
        let installer = source.download(&manifest, &State::downloads(&self.home), |done| {
            progress.received.store(done, Ordering::Relaxed);
            !progress.stopped.load(Ordering::Relaxed)
        })?;
        Ok(Arc::new(ReadyUpdate(Mutex::new(Some(installer)))))
    }

    /// Remove the downloads of earlier updates.
    pub fn clean(&self) {
        update::clean(&self.home);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_settings_stay() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home").display().to_string();
        let new = || Updates::new(home.clone(), 500, 19045);
        let updates = new();
        assert!(updates.automatic() && updates.checked().is_none() && updates.known().is_none());
        assert_eq!(updates.is_due(), updates.works());
        updates.set_automatic(false).unwrap();
        updates.set_offered(501).unwrap();
        updates.set_offered(400).unwrap();
        let updates = new();
        assert!(!updates.automatic() && !updates.is_due());
        assert!(updates.was_offered(501) && updates.was_offered(400) && !updates.was_offered(502));
    }

    #[test]
    fn nothing_happens_without_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let updates = Updates { source: None, ..Arc::into_inner(Updates::new(dir.path().display().to_string(), 1, 19045)).unwrap() };
        assert!(!updates.works() && !updates.is_due());
        assert!(updates.check().is_err() && updates.download(DownloadProgress::new()).is_err());
        assert!(!dir.path().join("updates").exists());
    }
}
