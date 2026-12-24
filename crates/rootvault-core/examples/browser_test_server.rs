//! Stands in for the desktop app in the browser extension's end-to-end tests
//! (`tools/browser-test/`): a test vault (insecure KDF profile) served on the app's socket
//! of `$ROOTVAULT_HOME`, which must be set.
//!
//! `cargo run -p rootvault-core --example browser_test_server -- <port>`: `port` is the
//! test web server's, whose pages the test logins are for.
//!
//! Prints one JSON line per thing the app would show (`ready`, `pair`, `copy`, `unlock`,
//! `changed`). Reads commands from standard input: `lock`, `unlock`, `deny` (refuse the
//! next pairings), `allow`, `dump` (print the logins with their passwords).
//!
//! A copy named like the desktop app stands in for it when the extension starts the app:
//! the native host starts it without arguments and input, so the port comes from
//! `ROOTVAULT_TEST_LAUNCHED_PORT`, and it runs until the test ends it.

use std::io::BufRead;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rootvault_core::browser::{Frontend, Reply, Server, VaultJob};
use rootvault_core::crypto::KdfProfile;
use rootvault_core::flows::{self, AddVault, Added, UnlockChoice};
use rootvault_core::model::{AutofillRule, UriMatch};
use rootvault_core::store::StoreSpec;
use rootvault_core::{App, Home, Session};
use serde_json::json;
use zeroize::Zeroizing;

struct Test {
    session: Mutex<Option<Session>>,
    parked: Mutex<Option<Session>>,
    allow: AtomicBool,
}

fn say(v: serde_json::Value) {
    println!("{v}");
}

impl Frontend for Test {
    fn ask_pairing(&self, name: &str, code: &rootvault_core::pairing::Code) -> bool {
        let allow = self.allow.load(Ordering::SeqCst);
        say(json!({ "pair": code.letters, "emojis": code.emojis, "name": name, "allowed": allow }));
        allow
    }
    fn unlocked(&self) -> Option<Option<String>> {
        self.session.lock().unwrap().as_ref().map(|s| Some(s.name().to_string()))
    }
    fn show_unlock(&self) {
        say(json!({ "unlock": true }));
    }
    fn with_session(&self, job: VaultJob) -> Option<Reply> {
        self.session.lock().unwrap().as_mut().map(job)
    }
    fn copy(&self, value: Zeroizing<String>, what: &str) {
        say(json!({ "copy": &*value, "what": what }));
    }
    fn touched(&self) {}
    fn changed(&self) {
        say(json!({ "changed": true }));
    }
}

fn main() {
    let argument = std::env::args().nth(1);
    let launched = argument.is_none();
    let port: u16 = argument.or_else(|| std::env::var("ROOTVAULT_TEST_LAUNCHED_PORT").ok()).and_then(|p| p.parse().ok()).expect("usage: browser_test_server <web port>");
    let home = Home::from_env().unwrap();
    assert!(std::env::var_os("ROOTVAULT_HOME").is_some(), "set ROOTVAULT_HOME to a test directory");
    let profile = KdfProfile::insecure_test();
    let session = if home.is_set_up() {
        let app = App::open(&home, b"test", profile).unwrap();
        let id = app.vaults().unwrap()[0].local_id.clone();
        app.open_vault(&id).unwrap()
    } else {
        let mut app = flows::setup(&home, profile, UnlockChoice::Separate, b"test", false).unwrap();
        let store = StoreSpec::local(&home.dir.join("store")).unwrap();
        let Added::Created(mut s, _) = flows::add_vault(&mut app, AddVault::Create { store: &store, name: "Test vault" }, "Test", b"master").unwrap() else {
            unreachable!()
        };
        let site = format!("http://127.0.0.1:{port}/login");
        s.edit(|st, clk| {
            // An IP address has no registrable domain: the host rule fits it.
            let host = AutofillRule { apps: vec![], matching: UriMatch::Host };
            let id = st.add_item(clk, "login", "Test Login")?;
            st.set_value(clk, &id, "username", "alice", None)?;
            st.set_value(clk, &id, "password", "correct horse", None)?;
            st.set_value(clk, &id, "url", &site, None)?;
            st.set_value(clk, &id, "totp", "JBSWY3DPEHPK3PXP", None)?;
            st.set_autofill(clk, &id, host.clone())?;
            let id = st.add_item(clk, "login", "Other Site")?;
            st.set_value(clk, &id, "username", "bob", None)?;
            st.set_value(clk, &id, "password", "other secret", None)?;
            st.set_value(clk, &id, "url", "https://other.example.com", None)?;
            Ok(())
        })
        .unwrap();
        s
    };
    let test = Arc::new(Test { session: Mutex::new(Some(session)), parked: Mutex::new(None), allow: AtomicBool::new(true) });
    let server = Server::start(&home, test.clone()).unwrap();
    say(json!({ "ready": server.path() }));
    if launched {
        loop {
            std::thread::park();
        }
    }
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        match line.trim() {
            "lock" => {
                let s = test.session.lock().unwrap().take();
                *test.parked.lock().unwrap() = s;
                server.notify("locked");
            }
            "unlock" => {
                let s = test.parked.lock().unwrap().take();
                if s.is_some() {
                    *test.session.lock().unwrap() = s;
                }
                server.notify("unlocked");
            }
            "deny" => test.allow.store(false, Ordering::SeqCst),
            "allow" => test.allow.store(true, Ordering::SeqCst),
            "dump" => {
                let g = test.session.lock().unwrap();
                let logins: Vec<_> = g
                    .as_ref()
                    .and_then(|s| s.state())
                    .map(|st| {
                        st.items
                            .values()
                            .map(|i| json!({ "title": i.title.val, "username": i.field("username").map(|f| f.value.clone()), "password": i.field("password").map(|f| f.value.clone()), "url": i.field("url").map(|f| f.value.clone()) }))
                            .collect()
                    })
                    .unwrap_or_default();
                say(json!({ "dump": logins }));
            }
            _ => {}
        }
    }
}
