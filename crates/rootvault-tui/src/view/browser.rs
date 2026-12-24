//! Browser extension (`B`): switch the socket on or off, list and remove paired browsers
//! (design.md §15), and answer the browser's requests on the open vault.

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    style::Stylize,
    text::{Line, Span},
};

use super::{Action, DialogKind, Mode, Tui};
use crate::browser::Msg;
use crate::ui::{Dialog, Row, fmt_time, popup_window};

/// What the dialog for another Chromium-based browser starts with: on Windows the browsers
/// look in the registry, elsewhere in a folder.
const CUSTOM_START: &str = if cfg!(windows) { r"HKCU\Software\" } else { "~/.config/" };

impl Tui {
    /// Answer what browsers asked since the last call.
    pub(super) fn browser_messages(&mut self) {
        for m in self.bridge.drain() {
            match m {
                Msg::Job(job) => job.run(Some(&mut self.s), true),
                Msg::Copy(value, what) => self.copy(&value, &format!("{what} (from the browser)")),
                Msg::Changed => {
                    self.refresh();
                    self.status = "saved from the browser".into();
                    self.mark_local();
                }
                // Already unlocked.
                Msg::ShowUnlock | Msg::Pair { .. } => {}
            }
        }
    }

    pub(super) fn key_browser(&mut self, k: KeyEvent, sel: usize) -> Mode {
        let paired = self.bridge.paired();
        let dirs = self.bridge.custom_dirs();
        // Row 0 is the switch, then one row per paired browser, then one per folder.
        let rows = 1 + paired.len() + dirs.len();
        match k.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('B') => Mode::Normal,
            KeyCode::Up | KeyCode::Char('k') => Mode::Browser(sel.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => Mode::Browser((sel + 1).min(rows - 1)),
            KeyCode::Enter | KeyCode::Char(' ') if sel == 0 => {
                self.status = self.bridge.set_enabled(!self.bridge.enabled());
                Mode::Browser(0)
            }
            KeyCode::Char('a') => {
                let mut d = Dialog::new("Other Chromium-based browser", vec![if cfg!(windows) { Row::text("dir", "Key", CUSTOM_START) } else { Row::text("dir", "Folder", CUSTOM_START) }])
                    .intro(if cfg!(windows) {
                        vec![
                            Line::from("A Chromium-based browser that is not set up by itself looks for the connector in a"),
                            Line::from("registry key of its own, usually named NativeMessagingHosts, for example"),
                            Line::from(r"HKCU\Software\MyBrowser\NativeMessagingHosts. Firefox-based browsers need nothing here."),
                        ]
                    } else {
                        vec![
                            Line::from("A Chromium-based browser that is not set up by itself looks for the connector in a"),
                            Line::from("folder of its own, usually NativeMessagingHosts in its profile folder, for example"),
                            Line::from("~/.config/my-browser/NativeMessagingHosts. Firefox-based browsers need nothing here."),
                        ]
                    })
                    .width(90);
                d.footer = "Enter add · Esc back".into();
                Mode::Dialog(Box::new(d), DialogKind::BrowserDir)
            }
            KeyCode::Char('x') | KeyCode::Char('d') | KeyCode::Delete if sel > 0 && sel <= paired.len() => {
                let b = &paired[sel - 1];
                Mode::Confirm(
                    format!("Remove the browser {:?}? It can pair again from its Rootvault button.", b.name),
                    Action::ForgetBrowser(b.id.clone(), b.name.clone()),
                )
            }
            KeyCode::Char('x') | KeyCode::Char('d') | KeyCode::Delete if sel > paired.len() => match dirs.get(sel - 1 - paired.len()) {
                Some((shown, dir)) => {
                    self.status = match self.bridge.remove_custom_dir(dir) {
                        Ok(()) => format!("{} {shown} removed", if cfg!(windows) { "key" } else { "folder" }),
                        Err(e) => format!("error: {e}"),
                    };
                    Mode::Browser(sel.min(rows - 2))
                }
                None => Mode::Browser(sel),
            },
            _ => Mode::Browser(sel),
        }
    }

    /// Browser extension `a`: add the folder. `Err` keeps the dialog open.
    pub(super) fn submit_browser_dir(&mut self, d: &Dialog) -> Result<Mode, String> {
        self.status = self.bridge.add_custom_dir(&d.text("dir"))?;
        let rows = 1 + self.bridge.paired().len() + self.bridge.custom_dirs().len();
        Ok(Mode::Browser(rows - 1))
    }

    pub(super) fn draw_browser(&self, frame: &mut Frame, sel: usize) {
        let mut head = vec![
            Line::from("Fill and save logins in Firefox, Zen, Chromium and other browsers with the Rootvault extension."),
            Line::from(""),
        ];
        let switch = if self.bridge.enabled() { Span::raw("on").green().bold() } else { Span::raw("off").dim() };
        let state = match (self.bridge.enabled(), self.bridge.listening(), self.bridge.error()) {
            (false, _, _) => Line::from("Off: no browser can reach Rootvault.").dim(),
            (true, true, _) => Line::from("Listening: paired browsers can ask for the logins of the open vault.").green(),
            (true, false, Some(e)) => Line::from(e.to_string()).yellow(),
            (true, false, None) => Line::from("Not listening.").yellow(),
        };
        head.push(state);
        if self.bridge.enabled() {
            if let Some(done) = self.bridge.installed() {
                head.push(Line::from(done.to_string()).dim());
            }
            head.push(Line::from(
                "The terminal UI does not lock by itself: while it runs unlocked, a paired browser can ask for any login (it gets one only when you pick it there). Quit or switch off when you leave the computer.".dim(),
            ));
        }
        head.push(Line::from(""));
        // Each list line with the row a selection points at (headings have none).
        let mut rows: Vec<(Option<usize>, Line<'static>)> = vec![(Some(0), Line::from(vec![Span::raw("Browser extension   "), switch]))];
        let paired = self.bridge.paired();
        if paired.is_empty() {
            rows.push((None, Line::from("  No paired browser: click the Rootvault button in the browser to pair it.".dim())));
        } else {
            rows.push((None, Line::from("  Paired browsers:".dim())));
        }
        for (i, b) in paired.iter().enumerate() {
            rows.push((Some(1 + i), Line::from(format!("  {:<40} paired {}", b.name, fmt_time(b.added.saturating_mul(1000))))));
        }
        let dirs = self.bridge.custom_dirs();
        let place = if cfg!(windows) { "key" } else { "folder" };
        rows.push((None, Line::from("")));
        if dirs.is_empty() {
            rows.push((None, Line::from(format!("  Other Chromium-based browsers: none (a adds the browser's NativeMessagingHosts {place})").dim())));
        } else {
            rows.push((None, Line::from(format!("  Other Chromium-based browsers ({place}s):").dim())));
        }
        for (i, (shown, _)) in dirs.iter().enumerate() {
            rows.push((Some(1 + paired.len() + i), Line::from(format!("  {shown}"))));
        }
        let at = rows.iter().position(|(r, _)| *r == Some(sel)).unwrap_or(0);
        let marked: Vec<Line<'static>> = rows.into_iter().map(|(r, l)| if r == Some(sel) { l.reversed() } else { l }).collect();
        let tail = vec![Line::from(""), Line::from(format!("Enter switch on/off · a add a {place} · x remove a browser or {place} · Esc close").dim())];
        popup_window(frame, "Browser extension", head, marked, at, tail, 90);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::{Terminal, backend::TestBackend};
    use rootvault_core::crypto::KdfProfile;
    use rootvault_core::{App as Installation, Home};

    use super::super::{Mode, Tui};
    use crate::browser::Bridge;
    use crate::browser::tests::{Client, key};

    fn screen(t: &mut Tui, term: &mut Terminal<TestBackend>) -> String {
        term.draw(|f| t.draw(f)).unwrap();
        term.backend().buffer().content.iter().map(|c| c.symbol()).collect()
    }

    #[test]
    fn serves_the_open_vault() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().join("home"));
        let mut inst = Installation::setup(&home, b"u", KdfProfile::insecure_test()).unwrap();
        let mut s = inst.create_vault(&dir.path().join("store"), "Personal", "Laptop", b"pw").unwrap();
        s.edit(|st, clk| {
            let id = st.add_item(clk, "login", "Example Mail")?;
            st.set_value(clk, &id, "username", "alice", None)?;
            st.set_value(clk, &id, "password", "hunter2", None)?;
            st.set_value(clk, &id, "url", "https://mail.example.com", None)?;
            st.set_value(clk, &id, "totp", "JBSWY3DPEHPK3PXP", None)
        })
        .unwrap();
        let sock = dir.path().join("run").join("browser.sock");
        let mut bridge = Bridge::off();
        bridge.listen_at(&sock, &home);
        let mut t = Tui::new(inst, s, Duration::from_secs(30)).with_bridge(bridge);
        t.clipboard = None;
        t.sync();
        t.bridge.set_state(Some(Some(t.s.name().to_string())));

        let client = std::thread::spawn(move || {
            let mut c = Client::connect(&sock);
            assert_eq!(c.pair()["ok"], true);
            let st = c.ask(serde_json::json!({"type": "status"}));
            assert_eq!((st["result"]["vault"].as_str(), st["result"]["app"].as_str()), (Some("Personal"), Some("terminal")));
            let found = c.ask(serde_json::json!({"type": "matches", "url": "https://mail.example.com/inbox"}));
            let logins = found["result"]["logins"].as_array().unwrap().clone();
            assert_eq!(logins.len(), 1, "{found}");
            let fill = c.ask(serde_json::json!({"type": "fill", "item": logins[0]["id"], "url": "https://mail.example.com/inbox"}));
            assert_eq!((fill["result"]["username"].as_str(), fill["result"]["password"].as_str()), (Some("alice"), Some("hunter2")), "{fill}");
            assert_eq!(fill["result"]["totp_copied"], true);
            let saved = c.ask(serde_json::json!({"type": "save", "url": "https://shop.example.org/login", "username": "bob", "password": "pa55"}));
            assert_eq!(saved["ok"], true, "{saved}");
        });
        let mut statuses = Vec::new();
        while !client.is_finished() {
            t.bridge.wait(Duration::from_millis(20)).ok();
            t.browser_messages();
            t.bridge.key(&key('y'));
            if statuses.last() != Some(&t.status) {
                statuses.push(t.status.clone());
            }
        }
        client.join().unwrap();
        t.browser_messages();
        assert!(statuses.iter().any(|s| s == "clipboard unavailable"), "the one-time code was handed to the TUI's clipboard: {statuses:?}");
        assert!(t.status.starts_with("saved from the browser"), "{}", t.status);
        let titles: Vec<String> = t.s.state().unwrap().items.values().map(|i| i.title.val.clone()).collect();
        assert!(titles.iter().any(|x| x.contains("shop.example.org")), "{titles:?}");

        // The B popup lists the paired browser and removes it.
        let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
        t.key(KeyEvent::new(KeyCode::Char('B'), KeyModifiers::NONE));
        let shown = screen(&mut t, &mut term);
        assert!(shown.contains("Listening") && shown.contains("Test browser"), "{shown}");
        t.key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        t.key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
        assert!(matches!(t.mode, Mode::Confirm(..)));
        t.key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
        assert!(matches!(t.mode, Mode::Browser(0)));
        assert!(t.bridge.paired().is_empty(), "{}", t.status);
        assert!(screen(&mut t, &mut term).contains("No paired browser"));

        // `a` adds a folder for a Chromium fork; `x` on it removes it again.
        let fork = if cfg!(windows) { r"HKCU\Software\RootvaultTestFork\NativeMessagingHosts".into() } else { dir.path().join("fork").join("NativeMessagingHosts") };
        t.key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        assert!(matches!(t.mode, Mode::Dialog(..)));
        for _ in 0..super::CUSTOM_START.len() {
            t.key(KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE));
        }
        for c in fork.to_str().unwrap().chars() {
            t.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        }
        t.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(matches!(t.mode, Mode::Browser(1)), "{}", t.status);
        assert!(t.status.starts_with("Added "), "{}", t.status);
        assert!(screen(&mut t, &mut term).contains(if cfg!(windows) { r"RootvaultTestFork\NativeMessagingHosts" } else { "fork/NativeMessagingHosts" }));
        assert_eq!(rootvault_core::browser::CustomHostDirs::load(&home).chromium, [fork]);
        t.key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE));
        assert!(rootvault_core::browser::CustomHostDirs::load(&home).chromium.is_empty(), "{}", t.status);
        assert!(matches!(t.mode, Mode::Browser(0)));
    }
}
