//! `o`: where a login is offered for autofill (design.md §14 rules, §15 page rules).

use ratatui::style::Stylize;
use ratatui::text::Line;
use rootvault_core::autofill::RuleChoice;

use super::{Mode, Tui};
use crate::ui::{Dialog, Row};

impl Tui {
    /// The website of the selected item.
    fn autofill_url(&self) -> String {
        self.selected().and_then(|id| self.st()?.items.get(&id)?.field("url").map(|f| f.value.clone())).unwrap_or_default()
    }

    /// The dialog for the selected item, or why there is none.
    pub(super) fn autofill_dialog(&self) -> Result<Dialog, String> {
        if self.s.is_read_only() {
            return Err("this vault is read-only on this device".into());
        }
        let item = self.selected().and_then(|id| self.st()?.items.get(&id).cloned()).ok_or("no item selected")?;
        if item.is_trashed() {
            return Err("restore the item first".into());
        }
        let names: Vec<&str> = RuleChoice::ALL.iter().map(|c| c.name()).collect();
        let mut d = Dialog::new(
            "Where to offer this login",
            vec![
                Row::choice("rule", "Offer on", &names, RuleChoice::of(&item).index()),
                Row::text("pattern", "Address or pattern", item.page_rule().map(|p| p.pattern.as_str()).unwrap_or("")),
            ],
        )
        .width(80);
        d.footer = "Tab/↑↓ move · ←→/Space change the rule · Enter next/save · Esc cancel".into();
        self.autofill_dialog_update(&mut d);
        Ok(d)
    }

    /// Show the pattern row only for rules that take one, and explain the rule.
    pub(super) fn autofill_dialog_update(&self, d: &mut Dialog) {
        let choice = RuleChoice::from_index(d.choice("rule"));
        let (pattern, url) = (d.text("pattern"), self.autofill_url());
        d.set_hidden("pattern", !choice.takes_pattern());
        let mut intro = vec![
            Line::from("Browsers and apps offer this login only on pages that fit this rule. You still pick it each time."),
            Line::from(""),
            Line::from(choice.label().to_string()).bold(),
        ];
        match choice.check(&pattern, &url) {
            Ok(()) => intro.push(Line::from(choice.note(&pattern, &url)).dim()),
            // A regex error points at the spot with a caret on its own line.
            Err(e) => {
                let m = match e {
                    rootvault_core::Error::Invalid(m) => m,
                    e => e.to_string(),
                };
                intro.extend(m.lines().map(|l| Line::from(l.to_string()).yellow()));
            }
        }
        d.intro = intro;
    }

    pub(super) fn submit_autofill(&mut self, d: &Dialog) -> Result<Mode, String> {
        let id = self.selected().ok_or("no item selected")?;
        let (choice, pattern) = (RuleChoice::from_index(d.choice("rule")), d.text("pattern"));
        let pattern = if choice.takes_pattern() { pattern } else { String::new() };
        match self.s.edit(|st, c| st.set_rule_choice(c, &id, choice, &pattern)) {
            Ok(_) => {
                self.refresh();
                self.status = rootvault_core::autofill::describe(self.st().and_then(|s| s.items.get(&id)).ok_or("item gone")?);
                self.mark_local();
                Ok(Mode::Normal)
            }
            Err(rootvault_core::Error::Invalid(m)) => Err(m),
            Err(e) => Err(e.to_string()),
        }
    }
}
