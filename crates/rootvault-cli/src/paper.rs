//! `rootvault paper`: paper backups (design.md §16).

use std::io::BufRead;
use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use clap::Subcommand;
use rootvault_core::paper::{KeyPlace, PageSize, PaperInput, PaperOptions, PaperSecret, Split, StoreNote, normalize_key};
use rootvault_core::store::StoreSpec;
use rootvault_core::vault::PaperAccess;
use rootvault_core::{App, Error, Session, flows};
use zeroize::Zeroizing;

use super::{home, interactive, open_app_secret, output_temp, persist_output, setup, store_spec, wrong_pw};
use crate::term::{self, Ask};

pub const HELP: &str = "A paper backup is a printed sheet that can add a new device to the vault when all
others are lost. It holds no entries, only the way to them: an encrypted device key
and the address of the vault store.

  rootvault paper create -o sheet.pdf     print the file, then delete it
  rootvault paper restore scan.jpg        or without a file: type the code from the sheet

To invalidate a backup, remove its device: rootvault device revoke \"Paper backup\"";

#[derive(Subcommand)]
pub enum PaperCmd {
    /// Make a paper backup and write it as a PDF to print (asks for the master password).
    Create {
        /// The PDF to write; an existing file is never overwritten
        /// (default: rootvault-paper-backup-DATE.pdf).
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        /// Its name in the device list (default: "Paper backup", numbered).
        #[arg(long)]
        name: Option<String>,
        /// Where you write the one-time key by hand: into a field of the sheet, on a
        /// separate page, or none (no key).
        #[arg(long, default_value = "sheet", value_parser = ["sheet", "separate", "none"])]
        key: String,
        /// Do not protect the sheet with the current master password. It then also helps
        /// when the password is forgotten, but whoever has the sheet and its key can read
        /// every entry.
        #[arg(long)]
        no_password: bool,
        /// Split the backup over N sheets of which any K restore the vault, e.g. 2/3.
        #[arg(long, value_name = "K/N")]
        split: Option<String>,
        /// Paper size (default: by the locale).
        #[arg(long, value_parser = ["a4", "letter"])]
        paper: Option<String>,
    },
    /// List the paper backups of the vault and whether they are up to date.
    List,
    /// Get into a vault with a paper backup and add this device to it.
    Restore {
        /// Photos or scans of the sheets, or the PDF. Without files the code is typed in.
        files: Vec<PathBuf>,
        /// This device's name in the vault.
        #[arg(long)]
        device: String,
        /// Where the vault is, when the sheet does not say it or it moved (see
        /// `rootvault store --help`).
        #[arg(long)]
        store: Option<String>,
        /// User name or access key for a remote store (asked when missing).
        #[arg(long)]
        user: Option<String>,
        /// The current master password is lost: copy the entries into a new vault in this
        /// empty folder or remote store, with a new master password.
        #[arg(long, value_name = "STORE")]
        copy_to: Option<String>,
        /// Name of the new vault (default: the old name).
        #[arg(long, requires = "copy_to")]
        name: Option<String>,
    },
}

fn parse_split(s: &str) -> Result<Split> {
    let (need, of) = s.split_once('/').ok_or_else(|| anyhow!("--split expects K/N, e.g. 2/3"))?;
    let n = |x: &str| x.trim().parse::<u8>().map_err(|_| anyhow!("--split {s}: K and N are numbers up to 255"));
    Ok(Split { need: n(need)?, of: n(of)? })
}

/// `create` and `list`; `restore` needs no open vault.
pub fn session_cmd(s: &mut Session, cmd: PaperCmd) -> Result<()> {
    match cmd {
        PaperCmd::Create { output, name, key, no_password, split, paper } => {
            let options = PaperOptions {
                name: name.unwrap_or_else(|| s.next_paper_name()),
                key: KeyPlace::parse(&key).unwrap_or_default(),
                protect: !no_password,
                split: split.as_deref().map(parse_split).transpose()?,
            };
            options.check()?;
            create(s, &options, output, paper.as_deref())
        }
        PaperCmd::List => {
            let papers = s.papers()?;
            if papers.is_empty() {
                println!("This vault has no paper backup. Make one with: rootvault paper create");
            }
            for p in papers {
                println!("{}  {:<20} made {} on {:?}: {}", p.device.short(), p.name, term::fmt_time(p.added), p.by, p.info.summary());
                for h in &p.hints {
                    println!("    {h}");
                }
            }
            Ok(())
        }
        PaperCmd::Restore { .. } => unreachable!("handled without a session"),
    }
}

fn create(s: &mut Session, options: &PaperOptions, output: Option<PathBuf>, paper: Option<&str>) -> Result<()> {
    let size = match paper {
        Some("letter") => PageSize::Letter,
        Some(_) => PageSize::A4,
        None => PageSize::from_env(),
    };
    // Before a device is added that nobody could print.
    let probe = output.clone().unwrap_or_else(|| "rootvault-paper-backup.pdf".into());
    if output.as_ref().is_some_and(|o| o.symlink_metadata().is_ok()) {
        bail!("{} exists; choose another file name", probe.display());
    }
    let temp = output_temp(&probe)?;
    eprintln!("{}", options.risk());
    if let Some(w) = StoreNote::of(&s.store_spec()).warning() {
        eprintln!("note: {w}");
    }
    let pw = term::secret(Ask::Master, "Master password: ")?;
    println!("Adding the backup to the vault (this takes a few seconds)...");
    let b = s.create_paper(options, pw.as_bytes()).map_err(wrong_pw)?;
    let out = output.unwrap_or_else(|| b.file_name().into());
    let written = b.pdf(size).map_err(anyhow::Error::from).and_then(|pdf| persist_output(temp, &out, &pdf, false).with_context(|| format!("writing {}", out.display())));
    if let Err(e) = written {
        return Err(match s.revoke(&b.device, pw.as_bytes()) {
            Ok(_) => e,
            Err(r) => e.context(format!("the backup cannot be printed; remove its device {:?} ({r})", options.name)),
        });
    }
    println!("Wrote {} ({} page(s)). Print it at actual size.\n", out.display(), b.pages());
    if let Some(k) = b.key() {
        println!("Key of this backup, shown only now:\n\n    {k}\n");
    }
    for (n, step) in b.next_steps().iter().enumerate() {
        println!("{}. {step}", n + 1);
    }
    println!("Delete the PDF once it is printed.");
    if b.key().is_some() && interactive() {
        loop {
            let typed = Zeroizing::new(term::line("\nTo check what you wrote down, type the key from the paper (Enter to skip): ")?);
            if typed.trim().is_empty() {
                break;
            }
            match b.check_key(&typed) {
                Ok(()) => {
                    println!("Correct.");
                    break;
                }
                Err(e) => println!("{e}"),
            }
        }
    }
    Ok(())
}

pub fn restore(files: &[PathBuf], device: &str, store: Option<&str>, user: Option<String>, copy_to: Option<&str>, name: Option<String>) -> Result<()> {
    let mut input = PaperInput::new();
    for f in files {
        input.add_file(f).with_context(|| format!("{}", f.display()))?;
    }
    while !input.is_complete() {
        if !files.is_empty() {
            println!("{}", input.status());
        }
        type_sheet(&mut input)?;
    }
    if !home()?.is_set_up() {
        println!("First set up Rootvault on this device.\n");
        setup()?;
    }
    let (mut app, unlock) = open_app_secret()?;
    let (secret, old) = open(&input)?;
    let mut access = reach(&app, &secret, store, user.clone())?;
    println!("Found the vault {:?} with {}. {}.", access.vault_name(), flows::entries(access.items()), access.last_change_text());
    println!("If you know of newer changes, the store holds an old copy; stop then.");

    if let Some(to) = copy_to {
        let spec = store_spec(to, user)?;
        let name = name.unwrap_or_else(|| access.vault_name().to_string());
        println!("The entries go into the new vault {name:?} in {}.", spec.locator);
        if !term::confirm("Continue?")? {
            bail!("cancelled");
        }
        let pw = term::new_secret(Ask::NewMaster, "Master password of the new vault: ")?;
        println!("Creating the vault (this takes a few seconds)...");
        let (_, msg) = flows::copy_with_paper(&mut app, &access, &spec, &name, device, pw.as_bytes(), unlock.as_bytes())?;
        println!("{msg}");
        return Ok(());
    }
    if let Some(p) = access.problem() {
        bail!("{p}\nTo copy the entries into a new vault instead, run this again with --copy-to STORE");
    }
    if !term::confirm(&format!("Add this device to {:?}?", access.vault_name()))? {
        bail!("cancelled");
    }
    // Often it is still the password the sheet just asked for.
    let mut known = old;
    loop {
        let (pw, first) = match known.take() {
            Some(p) => (p, true),
            None => (term::secret(Ask::NewMaster, &format!("Current master password of {:?}: ", access.vault_name()))?, false),
        };
        println!("Adding this device (this takes a few seconds)...");
        match flows::join_with_paper(&mut app, &mut access, device, pw.as_bytes(), unlock.as_bytes()) {
            Ok((_, msg)) => {
                println!("{msg}\nThe paper backup stays valid.");
                return Ok(());
            }
            Err(Error::WrongPassword) if first => println!("The master password was changed since the backup was printed."),
            Err(Error::WrongPassword) if interactive() => println!("Wrong master password. If it is lost, press Ctrl+C and run this again with --copy-to STORE."),
            Err(e) => return Err(wrong_pw(e)),
        }
    }
}

/// One line of standard input; an error at its end, so that a script cannot loop.
fn input_line(prompt: &str) -> Result<Zeroizing<String>> {
    use std::io::Write;
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut s = Zeroizing::new(String::new());
    if std::io::stdin().lock().read_line(&mut s)? == 0 {
        bail!("no more input");
    }
    Ok(Zeroizing::new(s.trim().to_string()))
}

/// Type the code of one sheet, checked line by line.
fn type_sheet(input: &mut PaperInput) -> Result<()> {
    let (have, need) = input.progress();
    if have == 0 {
        println!("Type the code under the QR code, line by line. Capitals and spaces do not matter.");
    } else {
        println!("Sheet {} of {need}: lines 7 to 9 are enough.", have + 1);
    }
    let mut typed = Zeroizing::new(String::new());
    let mut n = 1;
    loop {
        let line = input_line(&format!("Line {n}: "))?;
        if line.is_empty() {
            continue;
        }
        if PaperInput::is_paper_qr(&line) {
            input.add(&line)?;
            return Ok(());
        }
        let next = Zeroizing::new(format!("{}{}\n", *typed, *line));
        match PaperInput::missing_lines(&next) {
            Ok(0) => {
                if let Err(e) = input.add(&next) {
                    eprintln!("{e}");
                }
                return Ok(());
            }
            Ok(_) => {
                typed = next;
                n += 1;
            }
            Err(e) => eprintln!("{e}"),
        }
    }
}

/// Decrypt the sheet. Also returns the master password it asked for.
fn open(input: &PaperInput) -> Result<(PaperSecret, Option<Zeroizing<String>>)> {
    loop {
        let key = loop {
            if !input.needs_key() {
                break Zeroizing::new(String::new());
            }
            let k = input_line("Handwritten key: ")?;
            match normalize_key(&k) {
                Ok(_) => break k,
                Err(e) => eprintln!("{e}"),
            }
        };
        let pw = match input.needs_password() {
            true => Some(term::secret(Ask::Master, "Master password from the day the backup was printed: ")?),
            false => None,
        };
        println!("Opening the paper backup...");
        match input.open(&key, pw.as_ref().map_or(b"", |p| p.as_bytes())) {
            Ok(s) => return Ok((s, pw)),
            Err(e) if interactive() => eprintln!("{e}. Try again (Ctrl+C to stop)."),
            Err(e) => return Err(e.into()),
        }
    }
}

/// Go to the vault store: the given one, the one on the sheet, or ask.
fn reach(app: &App, secret: &PaperSecret, store: Option<&str>, user: Option<String>) -> Result<PaperAccess> {
    let mut spec: Option<StoreSpec> = match store {
        Some(s) => Some(store_spec(s, user.clone())?),
        None => secret.usable_store().cloned(),
    };
    loop {
        if let Some(spec) = spec.take() {
            println!("Reading the vault in {}...", spec.locator);
            match app.open_paper(secret, &spec) {
                Ok(a) => return Ok(a),
                Err(e) if interactive() => eprintln!("{e}"),
                Err(e) => return Err(anyhow::Error::from(e).context("the vault could not be opened; pass its location with --store")),
            }
        }
        let hint = secret.store_hint();
        if !interactive() {
            bail!("the sheet does not hold the full way to the vault store{}; pass --store", if hint.is_empty() { String::new() } else { format!(" ({hint})") });
        }
        let shown = if hint.is_empty() { String::new() } else { format!(" [{hint}]") };
        let typed = term::line(&format!("Where is the vault (folder or address, see `rootvault store --help`)?{shown} "))?;
        let place = if typed.trim().is_empty() { hint } else { typed.trim() };
        if place.is_empty() {
            continue;
        }
        match store_spec(place, user.clone()) {
            Ok(s) => spec = Some(s),
            Err(e) => eprintln!("{e:#}"),
        }
    }
}
