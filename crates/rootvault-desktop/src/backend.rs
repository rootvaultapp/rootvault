//! The worker thread. It owns the installation (`App`) and the open vault (`Session`);
//! the UI thread never calls into the core directly, because nearly every core call
//! blocks: Argon2id (seconds with the master password), the TPM, and the vault folder,
//! which may be a slow or hanging network mount. Jobs run one after another, in the
//! order the UI sent them.

use std::sync::{Arc, mpsc};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use std::thread;

use rootvault_core::chain::BlockMeta;
use rootvault_core::crypto::{Hash, KdfProfile};
use rootvault_core::model::{GenEntry, VaultState};
use rootvault_core::flows::{PaperRestore, PaperStep};
use rootvault_core::vault::{Alert, PaperStatus, PendingRequest, PendingSignin, Status, UnlockLink, VaultSummary};
use rootvault_core::{App, Home, Session};
use zeroize::Zeroizing;

/// Everything the worker holds. Jobs get `&mut Core`.
pub struct Core {
    pub home: Home,
    pub profile: KdfProfile,
    /// False in tests and the insecure test mode: no TPM probing.
    pub use_tpm: bool,
    pub app: Option<App>,
    pub session: Option<Session>,
    /// The unlock secret, kept while unlocked: binding the TPM after a one-time offer and
    /// linking the master password after a join need it.
    pub unlock: Option<Zeroizing<String>>,
    /// A file-based sign-in waiting for the user to compare the second code.
    pub signin: Option<PendingSignin>,
    /// A paper backup being restored.
    pub paper: rootvault_core::flows::PaperRestore,
    /// Wi-Fi sync runs (crate::wifi).
    pub wifi: crate::wifi::Runtime,
}

/// An error for the user: what is wrong with the input, without "invalid input:" before it.
pub fn plain(e: rootvault_core::Error) -> String {
    match e {
        rootvault_core::Error::Invalid(m) => m,
        e => e.to_string(),
    }
}

impl Core {
    pub fn new(home: Home, profile: KdfProfile, use_tpm: bool) -> Self {
        Core { home, profile, use_tpm, app: None, session: None, unlock: None, signin: None, paper: Default::default(), wifi: Default::default() }
    }

    /// Drop every key: the vault session, the opened keystore and the unlock secret
    /// (all zeroized on drop).
    pub fn lock(&mut self) {
        self.signin = None;
        self.paper = Default::default();
        self.session = None;
        self.wifi = Default::default();
        self.app = None;
        self.unlock = None;
    }

    pub fn is_unlocked(&self) -> bool {
        self.app.is_some()
    }

    /// Make `s` the open vault, and the one that opens after the next unlock.
    pub fn open_session(&mut self, s: Session) {
        if let Some(app) = self.app.as_mut() {
            // Only a convenience: the vault opens without it too.
            let _ = app.remember_vault(s.local_id());
        }
        self.session = Some(s);
    }

    /// One step of restoring a paper backup, before the vault is joined or copied.
    pub fn paper_step(&mut self, step: impl FnOnce(&mut PaperRestore, &App) -> rootvault_core::Result<PaperStep>) -> Result<PaperStep, String> {
        let app = self.app.as_ref().ok_or("Rootvault is locked")?;
        step(&mut self.paper, app).map_err(plain)
    }

    /// Join or copy the vault of the paper backup and make it the open one; the job gets
    /// the unlock secret. Returns a message for the user.
    pub fn paper_finish(&mut self, job: impl FnOnce(&mut PaperRestore, &mut App, &[u8]) -> rootvault_core::Result<(Session, String)>) -> Result<String, String> {
        let app = self.app.as_mut().ok_or("Rootvault is locked")?;
        let unlock = self.unlock.clone().unwrap_or_default();
        let (session, msg) = job(&mut self.paper, app, unlock.as_bytes()).map_err(plain)?;
        self.paper = Default::default();
        self.signin = None;
        self.open_session(session);
        Ok(msg)
    }

    /// A copy of what the vault view shows, taken after every job that may change it.
    pub fn view(&self) -> Option<View> {
        let s = self.session.as_ref()?;
        let app = self.app.as_ref();
        let meta = s.latest_meta().ok().flatten();
        // A store that cannot be read must not look like "nobody is waiting".
        let (requests, requests_error) = match s.pending_requests() {
            Ok(r) => (r, None),
            Err(e) if rootvault_core::vault::is_offline(&e) => (Vec::new(), Some(format!("The vault store is not reachable right now, so waiting devices cannot be shown ({e})."))),
            Err(e) => (Vec::new(), Some(format!("Cannot read the join requests from the vault store: {e}"))),
        };
        Some(View {
            local_id: s.local_id().to_string(),
            name: s.name().to_string(),
            store: s.store_path().to_string(),
            store_user: rootvault_core::flows::store_login_user(&s.store_spec()),
            device: s.device_id(),
            device_name: s.device_name(),
            status: s.status(),
            read_only: s.is_read_only(),
            pending_upload: s.pending_upload_message(),
            state: s.state().cloned(),
            alerts: s.alerts().to_vec(),
            requests,
            requests_error,
            members: meta.map(|m| m.members.into_iter().map(|m| MemberView { id: m.id, name: m.name, added: m.added, by: m.by }).collect()).unwrap_or_default(),
            papers: s.papers().unwrap_or_default(),
            chain: s.chain_history(),
            gen_history: s.generator_history().to_vec(),
            tpm_bound: app.is_some_and(App::is_tpm_bound),
            unlock_link: app.and_then(|a| a.unlock_link().ok()),
            unlock_outdated: app.and_then(|a| a.unlock_link_outdated(s).ok()).unwrap_or(false),
            vaults: app.and_then(|a| a.vaults().ok()).unwrap_or_default(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct MemberView {
    pub id: Hash,
    pub name: String,
    pub added: u64,
    pub by: Hash,
}

/// What the vault view shows. The item values are in `state`; `Field` zeroizes its value
/// when this copy is dropped.
#[derive(Clone)]
pub struct View {
    pub local_id: String,
    pub name: String,
    pub store: String,
    /// User name or access key of the store login (never the secret).
    pub store_user: String,
    pub device: Hash,
    pub device_name: String,
    pub status: Status,
    pub read_only: bool,
    pub pending_upload: Option<String>,
    pub state: Option<VaultState>,
    pub alerts: Vec<Alert>,
    pub requests: Vec<PendingRequest>,
    /// Why `requests` could not be read from the store (then it is empty).
    pub requests_error: Option<String>,
    pub members: Vec<MemberView>,
    /// The members that are paper backups.
    pub papers: Vec<PaperStatus>,
    pub chain: Vec<(u64, Hash, Option<BlockMeta>)>,
    pub gen_history: Vec<GenEntry>,
    pub tpm_bound: bool,
    pub unlock_link: Option<UnlockLink>,
    pub unlock_outdated: bool,
    /// The vaults on this device (for sub-vault links).
    pub vaults: Vec<VaultSummary>,
}

type Job = Box<dyn FnOnce(&mut Core) + Send>;

/// Handle to the worker thread. Cloning it shares the same worker.
#[derive(Clone)]
pub struct Backend {
    tx: mpsc::Sender<Job>,
    epoch: Arc<AtomicU64>,
}

impl Backend {
    pub fn start(core: Core) -> Backend {
        let (tx, rx) = mpsc::channel::<Job>();
        thread::Builder::new()
            .name("rootvault-core".into())
            // ML-DSA keeps large values on the stack, more so in debug builds.
            .stack_size(32 * 1024 * 1024)
            .spawn(move || {
                let mut core = core;
                while let Ok(job) = rx.recv() {
                    job(&mut core);
                }
                core.lock();
            })
            .expect("cannot start the worker thread");
        Backend { tx, epoch: Arc::new(AtomicU64::new(0)) }
    }

    /// Run `f` on the worker and wait (asynchronously) for its result.
    pub async fn call<R: Send + 'static>(&self, f: impl FnOnce(&mut Core) -> R + Send + 'static) -> R {
        let (tx, rx) = async_channel::bounded(1);
        let job: Job = Box::new(move |core| {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(core)));
            let _ = tx.send_blocking(r);
        });
        self.tx.send(job).expect("the worker thread is gone");
        match rx.recv().await.expect("the worker thread is gone") {
            Ok(r) => r,
            Err(p) => std::panic::resume_unwind(p),
        }
    }

    /// Block a connection thread while its job runs on the worker.
    pub fn call_blocking<R: Send + 'static>(&self, f: impl FnOnce(&mut Core) -> R + Send + 'static) -> Option<R> {
        self.call_with_timeouts(crate::browser::QUEUE_WAIT, crate::browser::WORKER_WAIT, f)
    }

    fn call_with_timeouts<R: Send + 'static>(&self, queue_wait: Duration, total_wait: Duration, f: impl FnOnce(&mut Core) -> R + Send + 'static) -> Option<R> {
        let queued_at = Instant::now();
        let (start, started) = mpsc::sync_channel(0);
        let (tx, rx) = mpsc::sync_channel(1);
        let job: Job = Box::new(move |core| {
            // The caller must still be waiting for this job to start.
            if queued_at.elapsed() >= queue_wait || start.send(()).is_err() {
                return;
            }
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(core)));
            let _ = tx.send(r.ok());
        });
        self.tx.send(job).ok()?;
        started.recv_timeout(queue_wait.saturating_sub(queued_at.elapsed())).ok()?;
        rx.recv_timeout(total_wait.saturating_sub(queued_at.elapsed())).ok().flatten()
    }

    /// Queue the lock and update the worker's epoch in queue order.
    pub fn lock(&self, epoch: u64) {
        let worker_epoch = self.epoch.clone();
        self.send(move |core| {
            core.lock();
            worker_epoch.store(epoch, Ordering::Relaxed);
        });
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Relaxed)
    }

    /// Run `f` on the worker without waiting for it.
    pub fn send(&self, f: impl FnOnce(&mut Core) + Send + 'static) {
        let _ = self.tx.send(Box::new(f));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootvault_core::flows::{self, AddVault, Added, UnlockChoice};

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        futures_lite::future::block_on(f)
    }

    #[test]
    fn expired_job_is_skipped_when_worker_becomes_available() {
        let dir = tempfile::tempdir().unwrap();
        let backend = Backend::start(Core::new(Home::new(dir.path()), KdfProfile::insecure_test(), false));
        let (release, blocked) = mpsc::channel();
        backend.send(move |_| blocked.recv().unwrap());
        let (ran, observed) = mpsc::channel();
        assert_eq!(backend.call_with_timeouts(Duration::from_millis(10), Duration::from_secs(1), move |_| ran.send(()).unwrap()), None);
        release.send(()).unwrap();
        block_on(backend.call(|_| ()));
        assert!(matches!(observed.try_recv(), Err(mpsc::TryRecvError::Disconnected)));
    }

    #[test]
    fn worker_runs_jobs_in_order_and_locks() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let store = dir.path().join("store");
        let b = Backend::start(Core::new(home, KdfProfile::insecure_test(), false));
        let view = block_on(b.call(move |c| -> rootvault_core::Result<Option<View>> {
            let mut app = flows::setup(&c.home, c.profile, UnlockChoice::Separate, b"pin", false)?;
            let Added::Created(s, _) = flows::add_vault(&mut app, AddVault::Create { store: &rootvault_core::store::StoreSpec::local(&store)?, name: "Personal" }, "Laptop", b"pw")? else {
                unreachable!()
            };
            c.app = Some(app);
            c.session = Some(s);
            Ok(c.view())
        }))
        .unwrap()
        .unwrap();
        assert_eq!(view.name, "Personal");
        assert_eq!(view.members.len(), 1);
        assert_eq!(view.unlock_link, Some(UnlockLink::Separate));

        b.send(|c| {
            c.session.as_mut().unwrap().edit(|st, clk| st.add_item(clk, "note", "First")).unwrap();
        });
        let n = block_on(b.call(|c| c.view().unwrap().state.unwrap().items.len()));
        assert_eq!(n, 1, "the job sent before ran first");
        assert!(block_on(b.call(|c| c.view().unwrap().requests_error.is_none())));

        // A store that cannot be read is reported, not shown as "nobody is waiting".
        let gone = dir.path().join("gone");
        std::fs::rename(dir.path().join("store"), &gone).unwrap();
        let err = block_on(b.call(|c| c.view().unwrap().requests_error));
        assert!(err.is_some_and(|e| e.contains("not reachable")));
        std::fs::rename(&gone, dir.path().join("store")).unwrap();

        b.lock(1);
        assert!(block_on(b.call(|c| c.view().is_none() && !c.is_unlocked())));
        assert_eq!(b.epoch(), 1);
        let reopened = block_on(b.call(|c| App::open(&c.home, b"pin", c.profile).map(|a| a.vaults().unwrap().len())));
        assert_eq!(reopened.unwrap(), 1);
    }

    /// Not a test: makes a demo installation (insecure test profile, unlock secret
    /// `demo`, master password `master`) in `ROOTVAULT_DEMO_DIR` for visual checks.
    #[test]
    #[ignore]
    fn make_demo_vault() {
        let dir = std::path::PathBuf::from(std::env::var_os("ROOTVAULT_DEMO_DIR").expect("set ROOTVAULT_DEMO_DIR"));
        let home = Home::new(dir.join("home"));
        let mut app = flows::setup(&home, KdfProfile::insecure_test(), UnlockChoice::Separate, b"demo", false).unwrap();
        let Added::Created(mut s, _) = flows::add_vault(&mut app, AddVault::Create { store: &rootvault_core::store::StoreSpec::local(&dir.join("store")).unwrap(), name: "Personal" }, "Laptop", b"master").unwrap() else {
            unreachable!()
        };
        s.edit(|st, clk| {
            st.add_tag(clk, "Work", "blue")?;
            st.add_tag(clk, "Bank & Money", "#c061cb")?;
            let id = st.add_item(clk, "login", "Example <Mail> & Co")?;
            st.set_value(clk, &id, "username", "alice@example.org", None)?;
            st.set_value(clk, &id, "password", "correct horse battery staple", None)?;
            st.set_value(clk, &id, "url", "https://mail.example.org/login", None)?;
            st.set_value(clk, &id, "totp", "JBSWY3DPEHPK3PXP", None)?;
            st.set_value(clk, &id, "notes", "Recovery codes are in the safe.\nSecond line.", None)?;
            st.set_item_tags(clk, &id, &["Work".to_string()])?;
            let id = st.add_item(clk, "card", "Visa")?;
            st.set_value(clk, &id, "cardholder", "Alice Example", None)?;
            st.set_value(clk, &id, "number", "4111 1111 1111 1111", None)?;
            st.set_item_tags(clk, &id, &["Bank & Money".to_string()])?;
            let id = st.add_item(clk, "note", "Wi-Fi at home")?;
            st.set_value(clk, &id, "notes", "SSID: example\nKey: see the router", None)?;
            Ok(())
        })
        .unwrap();
    }
}
