//! Sub-vault links (`K`) and Travel Mode (security popup), design.md §6.

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    style::Stylize,
    text::{Line, Span},
};
use rootvault_core::vault::Status;
use zeroize::Zeroizing;

use super::{Action, DialogKind, Mode, Pending, Tui};
use crate::ui::{Dialog, Row, popup_window, short};

impl Tui {
    /// Live links of the open vault: (id, name, store, held on this device).
    fn links(&self) -> Vec<(String, String, String, bool)> {
        let held: Vec<String> = self.inst.vaults().unwrap_or_default().into_iter().filter(|v| v.status == Status::Active).map(|v| v.vault).collect();
        self.st()
            .map(|st| st.live_links().into_iter().map(|(id, l)| (id.to_string(), l.name.clone(), l.store.clone(), held.contains(&l.vault))).collect())
            .unwrap_or_default()
    }

    /// The other vaults on this device that can be linked: (local id, name).
    fn linkable(&self) -> Vec<(String, String)> {
        let linked: Vec<String> = self.st().map(|st| st.live_links().into_iter().map(|(_, l)| l.vault.clone()).collect()).unwrap_or_default();
        self.inst
            .vaults()
            .unwrap_or_default()
            .into_iter()
            .filter(|v| v.status == Status::Active && v.local_id != self.s.local_id() && !linked.contains(&v.vault))
            .map(|v| (v.local_id, v.name))
            .collect()
    }

    pub(super) fn key_links(&mut self, k: KeyEvent, sel: usize) -> Mode {
        let links = self.links();
        match k.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('K') => Mode::Normal,
            KeyCode::Up | KeyCode::Char('k') => Mode::Links(sel.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => Mode::Links((sel + 1).min(links.len().saturating_sub(1))),
            KeyCode::Char('a') | KeyCode::Char('n') => {
                let subs = self.linkable();
                if subs.is_empty() {
                    self.status = "no other vault on this device to link: create or join the sub-vault first (V, then n)".into();
                    return Mode::Links(sel);
                }
                let names: Vec<&str> = subs.iter().map(|(_, n)| n.as_str()).collect();
                let ids: Vec<&str> = subs.iter().map(|(id, _)| id.as_str()).collect();
                let mut d = Dialog::new(
                    "Link a sub-vault",
                    vec![
                        Row::choice("sub", "Sub-vault", &names, 0),
                        Row::secret("pw", "Its master password"),
                        Row::text("name", "Name of the link in its devices", "Linked access"),
                        Row::text("ids", "", &ids.join(",")),
                    ],
                )
                .intro(vec![
                    Line::from(format!("Every device of {:?} can then add itself to the sub-vault, without pairing.", self.s.name())),
                    Line::from("The link adds one device to the sub-vault; the sub-vault holds nothing about this vault.".dim()),
                ])
                .width(80);
                d.set_hidden("ids", true);
                Mode::Dialog(Box::new(d), DialogKind::AddLink)
            }
            KeyCode::Enter => match links.get(sel) {
                Some((_, name, _, true)) => {
                    self.status = format!("{name:?} is already on this device; open it with V");
                    Mode::Links(sel)
                }
                Some((id, name, _, false)) => {
                    let mut d = Dialog::new(
                        "Add this device to the sub-vault",
                        vec![Row::text("device", "This device's name", &self.device_name_hint()), Row::text("link", "", id)],
                    )
                    .intro(vec![Line::from(format!("Join {name:?} through the link (no pairing code needed)."))])
                    .width(70);
                    d.set_hidden("link", true);
                    Mode::Dialog(Box::new(d), DialogKind::OpenLink)
                }
                None => Mode::Links(sel),
            },
            KeyCode::Char('d') | KeyCode::Delete => match links.get(sel) {
                Some((id, name, _, _)) => Mode::Confirm(
                    format!("Remove the link to {name:?}? Its device stays in the sub-vault until you remove it there (D)."),
                    Action::RemoveLink(id.clone()),
                ),
                None => Mode::Links(sel),
            },
            _ => Mode::Links(sel),
        }
    }

    fn device_name_hint(&self) -> String {
        self.s.device_name()
    }

    /// Queue the slow part of a links or Travel Mode dialog. `Err` keeps the dialog open
    /// with the message.
    pub(super) fn submit_links_dialog(&mut self, d: &Dialog, kind: DialogKind) -> Result<Mode, String> {
        let (action, inputs, note) = match kind {
            DialogKind::AddLink => {
                let ids = d.text("ids");
                let id = ids.split(',').nth(d.choice("sub")).unwrap_or_default().to_string();
                if d.secret("pw").is_empty() {
                    return Err("Enter the sub-vault's master password.".into());
                }
                if d.text("name").trim().is_empty() {
                    return Err("Enter a name for the link.".into());
                }
                (Action::AddLink(id), vec![d.secret("pw"), Zeroizing::new(d.text("name"))], "Adding the link device (signing a block)…")
            }
            DialogKind::OpenLink => {
                if d.text("device").trim().is_empty() {
                    return Err("Enter a name for this device.".into());
                }
                (Action::OpenLink(d.text("link")), vec![Zeroizing::new(d.text("device"))], "Joining the sub-vault (signing a block)…")
            }
            DialogKind::Travel => {
                if d.secret("master").is_empty() {
                    return Err("Enter the master password.".into());
                }
                if d.secret("new").is_empty() {
                    return Err("Choose a new unlock secret.".into());
                }
                if d.secret("new") != d.secret("new2") {
                    return Err("The new unlock secrets differ.".into());
                }
                (Action::EnterTravel, vec![d.secret("master"), d.secret("new")], "Sealing the Travel Mode sign-in (this takes a few seconds)…")
            }
            _ => unreachable!("not a links dialog"),
        };
        self.busy = Some(note.into());
        self.pending = Some(Pending::Run(action, inputs));
        Ok(Mode::Normal)
    }

    pub(super) fn travel_dialog(&self) -> Dialog {
        let mut intro = vec![
            Line::from(format!("Travel Mode takes {:?} off this device until you return.", self.s.name()).bold()),
            Line::from("Its data, settings and store location are erased here; a hidden sign-in that only its master"),
            Line::from("password opens stays. Other vaults on this device stay. To come back: V, n, \"Return from Travel Mode\"."),
            Line::from(""),
            Line::from("Some ideas for before the trip, all optional:"),
        ];
        intro.extend(rootvault_core::travel::CHECKLIST.iter().map(|l| Line::from(format!("  * {l}")).dim()));
        intro.push(Line::from(""));
        intro.push(Line::from("The unlock secret changes now. One you have never used for Rootvault protects best, because older".yellow()));
        intro.push(Line::from("copies of its data still open with the old one.".yellow()));
        let mut d = Dialog::new(
            "Travel Mode",
            vec![
                Row::secret("master", &format!("Master password of {:?}", self.s.name())),
                Row::secret("new", "New unlock secret"),
                Row::secret("new2", "Repeat the new unlock secret"),
            ],
        )
        .intro(intro)
        .width(100);
        d.footer = "Tab/↑↓ move · Enter next/start · Ctrl+R show · Esc cancel".into();
        d
    }

    /// Run a links or Travel Mode action; returns the status message.
    pub(super) fn perform_links(&mut self, action: Action, inputs: &[Zeroizing<String>]) -> rootvault_core::Result<String> {
        let input = |i: usize| inputs.get(i).map(|p| p.as_str()).unwrap_or_default();
        match action {
            Action::AddLink(local_id) => {
                let mut sub = self.inst.open_vault(&local_id)?;
                match sub.sync() {
                    Ok(_) => {}
                    Err(e) if rootvault_core::vault::is_offline(&e) => {}
                    Err(e) => return Err(e),
                }
                self.s.create_link(&mut sub, input(0).as_bytes(), input(1).trim())?;
                self.mode = Mode::Links(0);
                Ok(format!("{:?} now links to {:?}", self.s.name(), sub.name()))
            }
            Action::OpenLink(id) => {
                let sub = self.inst.open_link(&self.s, &id, input(0).trim())?;
                self.mode = Mode::Links(0);
                Ok(format!("this device is now a member of {:?}; open it with V", sub.name()))
            }
            Action::RemoveLink(id) => {
                self.s.remove_link(&id)?;
                self.mode = Mode::Links(0);
                Ok("link removed".into())
            }
            Action::EnterTravel => {
                let local_id = self.s.local_id().to_string();
                self.inst.enter_travel(&local_id, input(0).as_bytes(), input(1).as_bytes())?;
                self.exit = Some(super::Exit::SwitchVault);
                Ok("Travel Mode: the vault is off this device".into())
            }
            _ => unreachable!("not a links action"),
        }
    }

    pub(super) fn draw_links(&self, frame: &mut Frame, sel: usize) {
        let links = self.links();
        let head = vec![
            Line::from(format!("Sub-vaults that {:?} links to. Any device of this vault can add itself to them.", self.s.name())),
            Line::from(""),
        ];
        let rows: Vec<Line<'static>> = if links.is_empty() {
            vec![Line::from("No links yet: a links another vault of this device.".dim())]
        } else {
            links
                .iter()
                .map(|(id, name, store, here)| {
                    let state = if *here { Span::raw("on this device").green() } else { Span::raw("not on this device").dim() };
                    Line::from(vec![Span::raw(format!("{}  {name:<24} {store:<36} ", short(id))), state])
                })
                .collect()
        };
        let tail = vec![Line::from(""), Line::from("Enter add this device · a link a vault · d remove · Esc close".dim())];
        popup_window(frame, "Sub-vault links", head, rows, sel, tail, 100);
    }
}
