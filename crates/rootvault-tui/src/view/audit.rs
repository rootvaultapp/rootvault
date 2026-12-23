//! Watchtower (`W`): the vault health audit, design.md §12.

use std::collections::BTreeMap;

use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    Frame,
    style::{Color, Stylize},
    text::{Line, Span},
};
use rootvault_core::audit::{self, Audit, Check, Finding};
use rootvault_core::hlc::Hlc;
use rootvault_core::model::{FieldKind, VaultState};

use super::{Action, Mode, Tui, View};
use crate::ui::popup_window;

fn color(c: Check) -> Color {
    match c {
        Check::Breached | Check::Expired => Color::Red,
        Check::Reused | Check::Weak | Check::Expiring => Color::Yellow,
        Check::NoTotp | Check::Old => Color::Cyan,
    }
}

fn label(c: Check) -> &'static str {
    match c {
        Check::Breached => "breached",
        Check::Reused => "reused",
        Check::Weak => "weak",
        Check::Expired => "expired",
        Check::Expiring => "expiring",
        Check::NoTotp => "2FA",
        Check::Old => "old",
    }
}

type SecretRevisions = BTreeMap<String, BTreeMap<String, Hlc>>;

pub(super) struct BreachResults {
    revisions: SecretRevisions,
    findings: Vec<Finding>,
}

impl BreachResults {
    pub(super) fn new(st: &VaultState, findings: Vec<Finding>) -> Self {
        Self { revisions: secret_revisions(st), findings }
    }
}

fn secret_revisions(st: &VaultState) -> SecretRevisions {
    st.items
        .iter()
        .filter(|(_, item)| !item.is_trashed() && !item.archived.val && st.checks_passwords(&item.template))
        .filter_map(|(id, item)| {
            let fields: BTreeMap<_, _> = item
                .live_fields()
                .into_iter()
                .filter(|(_, field)| field.kind == FieldKind::Secret && !field.value.is_empty())
                .map(|(key, _)| (key.to_string(), item.fields[key].hlc))
                .collect();
            (!fields.is_empty()).then(|| (id.clone(), fields))
        })
        .collect()
}

impl Tui {
    /// Run the offline checks and open the popup.
    pub(super) fn open_audit(&mut self) -> Mode {
        let now = rootvault_core::hlc::now_millis();
        let mut complete = false;
        self.audit = self.st().map(|st| {
            let mut result = st.audit(now);
            if let Some(checked) = &self.breaches {
                let revisions = secret_revisions(st);
                // Every secret of now was in the check; ones that left (trash, a type that is
                // no longer checked) do not matter.
                complete = revisions.iter().all(|(id, now)| checked.revisions.get(id).is_some_and(|then| now.iter().all(|(key, r)| then.get(key) == Some(r))));
                let current = checked.findings.iter().filter_map(|f| {
                    let key = f.field.as_ref()?;
                    let revision = revisions.get(&f.item)?.get(key)?;
                    if checked.revisions.get(&f.item)?.get(key)? != revision {
                        return None;
                    }
                    let mut finding = f.clone();
                    finding.title.clone_from(&st.items[&f.item].title.val);
                    Some(finding)
                });
                result.findings.splice(0..0, current);
            }
            result
        });
        self.audit_online = complete;
        Mode::Audit(0)
    }

    pub(super) fn key_audit(&mut self, k: KeyEvent, sel: usize) -> Mode {
        let n = self.audit.as_ref().map_or(0, |a| a.findings.len());
        match k.code {
            KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('W') => Mode::Normal,
            KeyCode::Up | KeyCode::Char('k') => Mode::Audit(sel.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => Mode::Audit((sel + 1).min(n.saturating_sub(1))),
            KeyCode::Char('b') => {
                let pw = self.audit.as_ref().map_or(0, |a| a.passwords);
                Mode::Confirm(
                    format!("Check {pw} password(s) against known data breaches online (Have I Been Pwned)? Only the first 5 characters of each password's SHA-1 hash leave this device."),
                    Action::Breaches,
                )
            }
            KeyCode::Enter => {
                let Some(f) = self.audit.as_ref().and_then(|a| a.findings.get(sel)) else { return Mode::Audit(sel) };
                let id = f.item.clone();
                self.query.clear();
                self.tag_filter = None;
                self.view = View::Items;
                self.refresh();
                if let Some(i) = self.ids.iter().position(|x| *x == id) {
                    self.list.select(Some(i));
                }
                Mode::Normal
            }
            _ => Mode::Audit(sel),
        }
    }

    /// The online breach check; returns the status message.
    pub(super) fn perform_breaches(&mut self) -> rootvault_core::Result<String> {
        let st = self.s.state().ok_or(rootvault_core::Error::Revoked)?;
        let found = audit::breaches(st, &mut |url| audit::fetch_range(url))?;
        let n = found.len();
        self.breaches = Some(BreachResults::new(st, found));
        self.mode = self.open_audit();
        Ok(if n == 0 { "no password was found in known breaches".into() } else { format!("{n} password(s) found in known breaches") })
    }

    pub(super) fn draw_audit(&self, frame: &mut Frame, sel: usize) {
        let empty = Audit::default();
        let a = self.audit.as_ref().unwrap_or(&empty);
        let mut summary: Vec<Span<'static>> = vec![Span::raw(format!("{} items, {} passwords checked. ", a.items, a.passwords))];
        for c in Check::ALL {
            let n = a.count(c);
            if n > 0 {
                summary.push(Span::raw(format!("{n} {}", label(c))).fg(color(c)));
                summary.push(Span::raw("  "));
            }
        }
        let mut head = vec![Line::from(summary)];
        if !self.audit_online {
            let message = if self.breaches.is_some() {
                "Vault secrets changed since the last breach check. Press b to check again."
            } else {
                "Not checked against data breaches: b checks online (only hash prefixes leave this device)."
            };
            head.push(Line::from(message.dim()));
        }
        head.push(Line::from(""));
        let rows: Vec<Line<'static>> = if a.findings.is_empty() {
            vec![Line::from("Nothing to report.".green())]
        } else {
            a.findings
                .iter()
                .map(|f| Line::from(vec![Span::raw(format!("{:<9}", label(f.check))).fg(color(f.check)), Span::raw(format!("{:<26} ", trunc(&f.title, 25))).bold(), Span::raw(f.detail.clone())]))
                .collect()
        };
        let mut tail = vec![Line::from("")];
        if let Some(f) = a.findings.get(sel) {
            tail.push(Line::from(f.check.advice().to_string()).dim());
        }
        tail.push(Line::from("Enter show the item · b check breaches online · Esc close".dim()));
        popup_window(frame, "Watchtower", head, rows, sel, tail, 100);
    }
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}
