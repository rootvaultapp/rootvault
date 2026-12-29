//! Security popup (`S`): TPM binding, the unlock secret and the master password, as a
//! list chosen with ↑/↓ and Enter like the other popups.

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    style::{Color, Style, Stylize},
    text::{Line, Span, Text},
};
use rootvault_core::Error;
use rootvault_core::tpm::{self, Access};
use rootvault_core::vault::UnlockLink;
use zeroize::Zeroizing;

use super::{Action, Mode, Prompt, Tui};
use crate::ui::popup_fit;

/// The choices of the popup, top to bottom.
pub(super) const TPM: usize = 0;
pub(super) const NEW_UNLOCK: usize = 1;
pub(super) const LINK_MASTER: usize = 2;
pub(super) const CHANGE_MASTER: usize = 3;
pub(super) const TRAVEL: usize = 4;

/// The row of the popup that leads to `action`, so that the selection stays on it.
pub(super) fn security_row(action: &Action) -> usize {
    match action {
        Action::SetTpm(_) => TPM,
        Action::NewUnlock => NEW_UNLOCK,
        Action::LinkMaster => LINK_MASTER,
        _ => CHANGE_MASTER,
    }
}

impl Tui {
    /// The row selected when the popup opens: following a master password changed
    /// elsewhere, if that is due.
    pub(super) fn security_start(&self) -> usize {
        if self.unlock_outdated { LINK_MASTER } else { TPM }
    }

    pub(super) fn key_security(&mut self, k: KeyEvent, sel: usize) -> Mode {
        match k.code {
            KeyCode::Up | KeyCode::Char('k') => Mode::Security(sel.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => Mode::Security((sel + 1).min(TRAVEL)),
            KeyCode::Enter => self.choose_security(sel),
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('S') => Mode::Normal,
            _ => Mode::Security(sel),
        }
    }

    fn choose_security(&mut self, sel: usize) -> Mode {
        let action = match sel {
            TPM if self.inst.is_tpm_bound() => Action::SetTpm(false),
            TPM if self.tpm == Access::Ready => Action::SetTpm(true),
            TPM => {
                self.status = format!("cannot bind to the TPM: {}", tpm_text(&self.tpm));
                return Mode::Security(sel);
            }
            NEW_UNLOCK => Action::NewUnlock,
            LINK_MASTER => Action::LinkMaster,
            TRAVEL => return Mode::Dialog(Box::new(self.travel_dialog()), super::DialogKind::Travel),
            _ => Action::ChangeMaster,
        };
        Mode::Prompt(self.security_prompt(action))
    }

    /// The prompt for a security action. The first input is always the current secret.
    pub(super) fn security_prompt(&self, action: Action) -> Prompt {
        match action {
            Action::SetTpm(false) => Prompt::new("Release the TPM binding: enter the current unlock secret".into(), action),
            Action::SetTpm(true) => Prompt::new("Bind the keystore to the TPM: enter the current unlock secret".into(), action),
            Action::NewUnlock => Prompt::new("New unlock secret: enter the CURRENT unlock secret".into(), action)
                .new_secret("Choose the new unlock secret", "Repeat the new unlock secret"),
            Action::LinkMaster => Prompt::new(format!("Unlock with the master password: enter the master password of {:?}", self.s.name()), action),
            Action::ChangeMaster => Prompt::new("Change the master password: enter the CURRENT master password".into(), action)
                .new_secret("Choose the new master password", "Repeat the new master password"),
            _ => unreachable!("not a security action"),
        }
    }

    /// Run a security action; returns the message for the status line. A wrong current
    /// secret is [`Error::WrongPassword`], and then nothing was changed.
    pub(super) fn perform_security(&mut self, action: &Action, inputs: &[Zeroizing<String>]) -> rootvault_core::Result<String> {
        let secret = |i: usize| inputs.get(i).map(|p| p.as_bytes()).unwrap_or_default();
        let new_pair = || -> rootvault_core::Result<()> {
            if secret(1).is_empty() {
                return Err(Error::invalid("the new secret must not be empty"));
            }
            if secret(1) != secret(2) {
                return Err(Error::invalid("the two new entries differ"));
            }
            Ok(())
        };
        let msg = match action {
            Action::SetTpm(bind) => {
                self.inst.verify_unlock_secret(secret(0))?;
                self.inst.set_tpm(secret(0), *bind)?;
                if *bind { "the keystore is now bound to this device's TPM" } else { "the keystore is no longer bound to the TPM" }.to_string()
            }
            Action::NewUnlock => {
                new_pair()?;
                self.inst.verify_unlock_secret(secret(0))?;
                self.inst.change_unlock_secret(secret(1))?;
                "unlock secret changed; Rootvault no longer unlocks with a master password".to_string()
            }
            Action::LinkMaster => {
                self.inst.link_unlock(&self.s, secret(0), true)?;
                format!("Rootvault now unlocks with the master password of {:?}", self.s.name())
            }
            Action::ChangeMaster => {
                new_pair()?;
                self.s.change_master_password(secret(0), secret(1))?;
                if self.inst.master_password_changed(&self.s, secret(1))? {
                    "master password changed; this device now unlocks with the new one".to_string()
                } else {
                    "master password changed on all devices".to_string()
                }
            }
            _ => unreachable!("not a security action"),
        };
        self.unlock_outdated = self.inst.unlock_link_outdated(&self.s).unwrap_or(false);
        Ok(msg)
    }

    pub(super) fn draw_security(&self, frame: &mut Frame, sel: usize) {
        let bound = self.inst.is_tpm_bound();
        let label = |s: &str| Span::styled(format!("{s:<13}"), Style::default().fg(Color::Cyan));
        let keystore = if bound { Span::raw("bound to this device's TPM").green() } else { Span::raw(format!("file only — {}", tpm_text(&self.tpm))) };
        let unlock = match self.inst.unlock_link() {
            Ok(UnlockLink::Vault { local_id, .. }) if local_id == self.s.local_id() => format!("the master password of {:?}", self.s.name()),
            Ok(UnlockLink::Vault { .. }) => "the master password of another vault".into(),
            Ok(UnlockLink::Pending) => "the master password of the next vault you create or join".into(),
            Ok(UnlockLink::Separate) => "a separate unlock secret".into(),
            Err(e) => format!("unknown ({e})"),
        };
        let mut lines = vec![Line::from(vec![label("Keystore"), keystore]), Line::from(vec![label("Unlock with"), Span::raw(unlock)])];
        if self.unlock_outdated {
            lines.push(Line::from(""));
            lines.push(Line::from(
                "The master password was changed on another device. This device still unlocks with the OLD one: choose the master password below and enter the new one."
                    .yellow(),
            ));
        }
        if !bound && self.tpm == Access::Ready {
            lines.push(Line::from(""));
            lines.push(Line::from(format!("Bound to the TPM, the keystore file is useless elsewhere and wrong guesses are throttled. {}", tpm::WAY_BACK).dim()));
        }
        if !bound {
            lines.push(Line::from(""));
            lines.push(Line::from(
                "Without the TPM, a master password used as unlock secret is only as safe as the keystore file: whoever brute-forces it can also sign membership changes."
                    .dim(),
            ));
        }
        lines.push(Line::from(""));
        let tpm_usable = bound || self.tpm == Access::Ready;
        let rows = [
            (if bound { "Release the TPM binding".to_string() } else { "Bind the keystore to the TPM".to_string() }, tpm_usable),
            ("Unlock with a separate secret (a new one)".to_string(), true),
            (format!("Unlock with the master password of {:?}", self.s.name()), true),
            ("Change the master password (all devices; writes a block)".to_string(), true),
            (format!("Travel Mode: take {:?} off this device for a trip", self.s.name()), true),
        ];
        for (i, (text, usable)) in rows.into_iter().enumerate() {
            let mark = if i == sel { "> " } else { "  " };
            let mut text = Span::raw(text);
            if i == sel {
                text = text.bold();
            }
            if !usable {
                text = text.dim();
            }
            lines.push(Line::from(vec![Span::raw(mark), text]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from("↑/↓ select · Enter choose · Esc close".dim()));
        popup_fit(frame, "Security", Text::from(lines), 80);
    }
}

/// What the TPM state means for the user.
pub(super) fn tpm_text(a: &Access) -> String {
    match a {
        Access::Ready => "a TPM is available".into(),
        Access::Absent => "this device has no TPM".into(),
        Access::NotBuilt => "this build has no TPM support".into(),
        Access::NoPermission { group, listed: true, .. } => format!("you are in the group {group:?}; log out and in again to use the TPM"),
        Access::NoPermission { .. } => match a.group_command() {
            Some(cmd) => format!("this user may not use the TPM yet (run: {}, then log in again)", cmd.join(" ")),
            None => "this user may not use the TPM yet".into(),
        },
        Access::Error(e) => format!("TPM error: {e}"),
    }
}
