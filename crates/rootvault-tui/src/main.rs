//! `rootvault-tui`: terminal UI — setup, unlock, pairing and daily vault use.

mod browser;
mod edit;
mod ui;

mod launcher;
mod view;

use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use rootvault_core::Home;
use rootvault_core::crypto::KdfProfile;

use launcher::{Launcher, Step};
use view::{Exit, Tui};

#[derive(Parser)]
#[command(name = "rootvault-tui", version, about = "Rootvault terminal UI")]
struct Cli {
    /// Vault to open (name or local id prefix).
    #[arg(long, env = "ROOTVAULT_VAULT")]
    vault: Option<String>,
    /// Seconds after which copied values are cleared from the clipboard; 0 = never
    /// (still cleared when you quit).
    #[arg(long, default_value_t = 30)]
    clear_after: u64,
}

fn profile() -> KdfProfile {
    if cfg!(debug_assertions) && std::env::var_os("ROOTVAULT_INSECURE_TEST").is_some() {
        KdfProfile::insecure_test()
    } else {
        KdfProfile::standard()
    }
}

fn main() -> Result<()> {
    #[cfg(windows)]
    rootvault_core::harden::no_crash_reports();
    let cli = Cli::parse();
    if std::env::var_os("TSS2_LOG").is_none() {
        // The TPM library logs every failed authorization to stderr. Safe: no other
        // threads exist yet.
        unsafe { std::env::set_var("TSS2_LOG", "all+NONE") };
    }
    let home = Home::from_env()?;
    let use_tpm = std::env::var_os("ROOTVAULT_INSECURE_TEST").is_none();
    let bridge = browser::Bridge::new(&home);
    let mut launcher = Launcher::new(home, profile(), cli.vault.clone(), use_tpm);
    launcher.set_bridge(bridge);
    let mut terminal = ratatui::init();
    let res = run(&mut terminal, &mut launcher, Duration::from_secs(cli.clear_after));
    ratatui::restore();
    res
}

/// Launcher (setup, unlock, vault picker) and vault view take turns on one terminal.
fn run(terminal: &mut ratatui::DefaultTerminal, launcher: &mut Launcher, clear_after: Duration) -> Result<()> {
    loop {
        match launcher.run(terminal)? {
            Step::Quit => return Ok(()),
            Step::Shell(cmd) => {
                // sudo asks for a password on the real terminal.
                ratatui::restore();
                println!("Running: {}", cmd.join(" "));
                let msg = launcher.home().answer_group_offer(&cmd, true)?;
                println!("{msg}\nPress Enter to continue.");
                let mut line = String::new();
                std::io::stdin().read_line(&mut line)?;
                *terminal = ratatui::init();
                launcher.after_shell();
            }
            Step::Open(inst, session, msg) => {
                let mut tui = Tui::new(inst, *session, clear_after).with_bridge(launcher.take_bridge());
                tui.sync();
                if !msg.is_empty() {
                    tui.set_status(msg);
                }
                if launcher.take_created() {
                    tui.offer_paper();
                }
                let res = tui.run(terminal);
                tui.clear_clipboard(true);
                res?;
                let back_to = tui.vault_id();
                let (inst, exit, bridge) = tui.into_parts();
                match exit {
                    Exit::Quit => return Ok(()),
                    Exit::SwitchVault => {
                        let l = std::mem::replace(launcher, Launcher::new(Home::new(""), profile(), None, false));
                        *launcher = l.with_app(inst, Some(back_to));
                        launcher.set_bridge(bridge);
                    }
                }
            }
        }
    }
}
