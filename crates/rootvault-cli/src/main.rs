//! `rootvault` command-line interface.

mod paper;
mod term;

use rootvault_core::model::eq_fold;
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use rootvault_core::crypto::Hash;
use rootvault_core::flows;
use rootvault_core::generator::{self, CharSet, GenSpec, Generated, PassphraseOptions, PasswordOptions, SetRule, UsernameOptions, UsernameStyle};
use rootvault_core::model::{FieldKind, Item, VaultState};
use rootvault_core::ops::title_from_url;
use rootvault_core::store::{self, Store, StoreAuth, StoreKind, StoreSpec};
use rootvault_core::tpm::{self, Access};
use rootvault_core::vault::{AlertKind, ForkChoice, Status, SyncReport, TpmOffer, UnlockLink};
use rootvault_core::{App, Error, Home, Session, export, inject, ssh, strength, totp::Totp};
use zeroize::Zeroizing;

use term::Ask;

#[derive(Parser)]
#[command(name = "rootvault", version, about = "Serverless post-quantum password manager")]
struct Cli {
    /// Vault to use (name or local id prefix) when this device holds several.
    #[arg(long, global = true, env = "ROOTVAULT_VAULT")]
    vault: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// First launch: create the local keystore.
    Setup,
    /// Create, join, list or remove vaults on this device.
    #[command(subcommand)]
    Vault(VaultCmd),
    /// Synchronize with the vault store and show notifications.
    Sync,
    /// Clean up the vault store now (runs once a day on its own): delete items that have
    /// been in the trash for 30 days, and old snapshots beyond the 10 newest and 10
    /// milestones.
    Gc {
        /// Only show what would be deleted.
        #[arg(long)]
        dry_run: bool,
    },
    /// Vault status: chain, members, alerts.
    Status,
    /// Watchtower: reused, weak and old passwords, missing one-time codes, expiring cards
    /// and keys. Runs offline.
    Audit {
        /// Also check the passwords against known data breaches (Have I Been Pwned). Sends
        /// only the first 5 characters of each password's SHA-1 hash.
        #[arg(long)]
        breaches: bool,
    },
    /// List items (search by title, tag, username, email or URL; `type:NAME` or
    /// `--type NAME` keeps only items of that type).
    List {
        query: Option<String>,
        /// Only items of this type (name or id prefix, e.g. login, note, "credit card").
        #[arg(long = "type", value_name = "TYPE")]
        kind: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long, conflicts_with = "trash")]
        archived: bool,
        #[arg(long)]
        trash: bool,
    },
    /// Show an item.
    Show {
        item: String,
        /// Show secret values.
        #[arg(long)]
        reveal: bool,
    },
    /// Print a field value to stdout (default: password).
    Get { item: String, field: Option<String> },
    /// Copy a field value to the clipboard and clear it after a timeout.
    Copy {
        item: String,
        field: Option<String>,
        #[arg(long, default_value_t = 30)]
        seconds: u64,
    },
    /// Print the current one-time code of an item.
    Totp { item: String },
    /// Add an item from a template.
    Add {
        template: String,
        /// Defaults to the host of the URL field (e.g. `github.com`).
        title: Option<String>,
        #[command(flatten)]
        fields: FieldArgs,
    },
    /// Edit an item.
    Edit {
        item: String,
        /// Change the title.
        #[arg(long)]
        title: Option<String>,
        #[command(flatten)]
        fields: FieldArgs,
        /// Remove a field.
        #[arg(long = "remove", value_name = "FIELD")]
        remove: Vec<String>,
        /// Archive the item: hidden from lists and search unless only archived items match.
        #[arg(long, conflicts_with = "unarchive")]
        archive: bool,
        /// Take the item out of the archive.
        #[arg(long)]
        unarchive: bool,
    },
    /// Move an item to the trash.
    Rm { item: String },
    /// Restore an item from the trash.
    Restore { item: String },
    /// Show the history of an item's fields.
    History {
        item: String,
        field: Option<String>,
        /// Show secret values.
        #[arg(long)]
        reveal: bool,
    },
    /// Acknowledge an auto-resolved conflict marker.
    Ack { item: String },
    /// Manage tags.
    #[command(subcommand)]
    Tag(TagCmd),
    /// List item templates.
    Templates,
    /// Export items to a file: everything outside the trash, or what matches QUERY/--tag.
    #[command(after_long_help = EXPORT_HELP)]
    Export {
        query: Option<String>,
        /// Only items with this tag.
        #[arg(long)]
        tag: Option<String>,
        /// json, csv or encrypted (default: from the file name ending, else encrypted).
        #[arg(long)]
        format: Option<String>,
        /// The file to write; an existing file is never overwritten.
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,
    },
    /// Print the value a secret reference points to (rv://[TAG/]ITEM/FIELD).
    Read { reference: String },
    /// Print the secret reference of an item's field, for `run`, `inject` and `read`.
    Ref {
        item: String,
        /// Field name or key (default: password).
        field: Option<String>,
    },
    /// Show or change where a login is offered for autofill (browser extension, Android).
    Autofill {
        item: String,
        /// domain (the same site, default), host, exact, prefix, regex or never.
        #[arg(long = "match", value_name = "RULE")]
        matching: Option<String>,
        /// The address (exact, prefix) or regular expression (regex) the page's full
        /// address is compared with; exact and prefix default to the login's website.
        #[arg(long)]
        pattern: Option<String>,
    },
    /// Fill `{{ rv://… }}` placeholders in a template with values from the vault.
    #[command(after_long_help = INJECT_HELP)]
    Inject {
        /// Template file (default: standard input).
        #[arg(short, long, value_name = "FILE")]
        input: Option<PathBuf>,
        /// Output file, written readable by you only; an existing file is kept unless
        /// --force (default: standard output).
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Run a command with secrets in its environment: variables whose value is a
    /// rv:// reference (or holds `{{ rv://… }}`) get the secret; nothing is written to disk.
    #[command(after_long_help = RUN_HELP)]
    Run {
        /// Read variables from a dotenv-style file (NAME=VALUE lines); repeatable.
        #[arg(long, value_name = "FILE")]
        env_file: Vec<PathBuf>,
        /// Set a variable, e.g. --env DB_PASSWORD=rv://prod/Database/password; repeatable.
        #[arg(short, long, value_name = "NAME=VALUE")]
        env: Vec<String>,
        /// The command and its arguments (after --).
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Import items from a Rootvault export, Bitwarden (JSON/CSV), KeePass XML or
    /// KeePassXC CSV. Items equal to existing ones are skipped.
    Import { file: PathBuf },
    /// Generate a password, passphrase or username.
    #[command(subcommand)]
    Generate(GenCmd),
    /// Manage devices: pairing, revocation.
    #[command(subcommand)]
    Device(DeviceCmd),
    /// Paper backups: print a sheet that restores access to the vault, or restore with one.
    #[command(subcommand, after_long_help = paper::HELP)]
    Paper(paper::PaperCmd),
    /// Where the vault is stored: show, test, move, log in again.
    #[command(subcommand, after_long_help = STORE_HELP)]
    Store(StoreCmd),
    /// Travel Mode: take a vault off this device for a trip and reconnect afterwards.
    #[command(subcommand, after_long_help = TRAVEL_HELP)]
    Travel(TravelCmd),
    /// Links from this vault to sub-vaults: any device of this vault can add itself to them.
    #[command(subcommand)]
    Link(LinkCmd),
    /// Show or dismiss security alerts.
    Alerts {
        #[arg(long, value_name = "ID")]
        dismiss: Option<u64>,
    },
    /// Inspect or resolve a chain fork.
    #[command(subcommand)]
    Fork(ForkCmd),
    /// Change the master password (writes a block).
    Password,
    /// Change the local unlock secret of this device, or bind the keystore to the TPM.
    Unlock {
        /// Bind the keystore to this device's TPM (keeps the unlock secret).
        #[arg(long)]
        tpm: bool,
        /// Release the keystore from the TPM (keeps the unlock secret).
        #[arg(long, conflicts_with = "tpm")]
        no_tpm: bool,
        /// Use the master password of the selected vault as the unlock secret.
        #[arg(long, conflicts_with_all = ["tpm", "no_tpm"])]
        master: bool,
    },
    /// Manage item types (templates).
    #[command(subcommand)]
    Template(TemplateCmd),
    /// Generate an Ed25519 SSH key pair and store it as an SSH Key item.
    SshKeygen {
        title: String,
        /// Ask for a passphrase, encrypt the private key with it and store both.
        #[arg(long)]
        passphrase: bool,
        /// Key comment (default: the title).
        #[arg(long)]
        comment: Option<String>,
        /// Comma-separated tag names.
        #[arg(long)]
        tags: Option<String>,
    },
    /// Start the desktop app: rootvault-kde on KDE Plasma and LXQt, rootvault-gnome on
    /// every other desktop (ROOTVAULT_GUI=gnome or kde picks one).
    Gui,
    /// Lock the running desktop app (for screen lockers and idle daemons such as
    /// hypridle or swayidle). Does nothing when it does not run.
    Lock,
}

#[derive(Subcommand)]
enum TemplateCmd {
    /// List built-in and user-defined item types.
    List,
    /// Create an item type: --field "Label:kind" (kinds: text, secret, url, email, totp,
    /// multiline, bool, date; default text).
    Add {
        name: String,
        #[arg(long = "field", value_name = "LABEL[:KIND]", required = true)]
        fields: Vec<String>,
        /// Leave the passwords of these items out of `rootvault audit` (for PINs and codes
        /// of physical devices); `template check` changes it later.
        #[arg(long)]
        no_password_check: bool,
    },
    /// Switch the password checks of `rootvault audit` (weak, reused, old, breached, no
    /// one-time code) on or off for a user-defined item type. Expiry dates are always
    /// checked.
    Check {
        name: String,
        #[arg(value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set, value_name = "on|off")]
        on: bool,
    },
    /// Remove a user-defined item type (its items keep their fields).
    Rm { name: String },
    /// Write item types as plain JSON to share them (names, labels and kinds only, no
    /// items or values). Without names: all your own types.
    Export {
        names: Vec<String>,
        /// The file to write (default: print to stdout); an existing file is never overwritten.
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Add the item types of a shared JSON file ("-" reads stdin). Types the vault has
    /// already are skipped; a taken name gets a number.
    Import { file: PathBuf },
}

#[derive(Args, Default)]
struct FieldArgs {
    /// Set a field: NAME=VALUE (name is a field key or label; new names become custom fields).
    #[arg(long = "set", value_name = "NAME=VALUE")]
    set: Vec<String>,
    /// Set a secret field; prompts for the value if no =VALUE is given.
    #[arg(long = "secret", value_name = "NAME[=VALUE]")]
    secret: Vec<String>,
    /// Fill a field with a generated password.
    #[arg(long = "generate", value_name = "NAME")]
    generate: Vec<String>,
    /// Set the kind of a field: NAME=KIND (text, secret, url, email, totp, multiline, bool, date).
    /// `secret` makes a hidden field.
    #[arg(long = "kind", value_name = "NAME=KIND")]
    kind: Vec<String>,
    /// Comma-separated tag names (created if missing).
    #[arg(long)]
    tags: Option<String>,
}

#[derive(Subcommand)]
enum VaultCmd {
    /// Create a new vault in an empty folder or remote store.
    Create {
        /// Store location (see `rootvault store --help`).
        store: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        device: String,
        /// User name or access key for a remote store (asked when missing).
        #[arg(long)]
        user: Option<String>,
    },
    /// Join a vault through its store ("Vault Store as a Server").
    Join {
        /// Store location (see `rootvault store --help`).
        store: String,
        #[arg(long)]
        device: String,
        /// User name or access key for a remote store (asked when missing).
        #[arg(long)]
        user: Option<String>,
    },
    /// Continue waiting for approval of a store join.
    Wait,
    /// File-based onboarding: write rootvault-new-device.txt.
    JoinFile {
        #[arg(long)]
        device: String,
        #[arg(long, default_value = "rootvault-new-device.txt")]
        out: PathBuf,
    },
    /// File-based onboarding: finish with rootvault-signin.txt.
    FinishFile {
        signin: PathBuf,
        /// Store location on this device (defaults to the one of the approving device).
        #[arg(long)]
        store: Option<String>,
        /// User name or access key for a remote store (asked when missing).
        #[arg(long)]
        user: Option<String>,
    },
    /// List the vaults on this device.
    List,
    /// Local sign-out: erase this device's copy of a vault (no block is written).
    Remove { vault: String },
}

const TRAVEL_HELP: &str = "Travel Mode signs this device out of one vault (choose it with --vault) without
writing a block: the vault's data, settings and store location are erased from this
device, and a hidden sign-in that only its master password opens stays in the
keystore. The unlock secret changes at the same time, so the old one (which old
copies of the keystore file may still answer to) is never handed over. Other vaults
on this device stay. After the trip, `rootvault travel return LOCATION` reconnects
without pairing; a device that was removed from the vault meanwhile cannot return.";

#[derive(Subcommand)]
enum TravelCmd {
    /// Ideas for before a trip.
    Checklist,
    /// Take the vault off this device (asks for its master password and a new unlock secret).
    Enter {
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Reconnect after a trip: the vault's store location and its master password.
    Return {
        /// Store location (see `rootvault store --help`).
        store: String,
        /// User name or access key for a remote store (asked when missing).
        #[arg(long)]
        user: Option<String>,
    },
}

#[derive(Subcommand)]
enum LinkCmd {
    /// List the sub-vaults this vault links to.
    List,
    /// Link a sub-vault that this device also holds: `rootvault --vault Main link add Family`.
    /// Adds a device to the sub-vault (asks for its master password).
    Add {
        /// The sub-vault (name or local id prefix).
        sub: String,
        /// Name of the link's device in the sub-vault's member list.
        #[arg(long, default_value = "Linked access")]
        name: String,
    },
    /// Add this device to a linked sub-vault.
    Open {
        link: String,
        /// This device's name in the sub-vault.
        #[arg(long)]
        device: String,
    },
    /// Remove a link. To stop it from working, also remove its device in the sub-vault.
    Rm { link: String },
}

const STORE_HELP: &str = "Store locations:
  /path/to/folder                     a local folder (also one kept in sync by Syncthing, Dropbox, …)
  https://host/path                   a WebDAV folder (Nextcloud: https://host/remote.php/dav/files/USER/FOLDER)
  nextcloud://host/FOLDER             Nextcloud with browser login (creates an app password for this device)
  s3://bucket/prefix?endpoint=URL&region=R   an S3-compatible bucket (AWS when no endpoint is given)
  sftp://[user@]host[:port]/path      an SFTP folder (/~/folder is in the home directory; uses your ssh keys)

Credentials are asked for and kept encrypted on this device only. For scripts:
ROOTVAULT_STORE_USER and ROOTVAULT_STORE_SECRET (or AWS_ACCESS_KEY_ID and
AWS_SECRET_ACCESS_KEY for S3).";

#[derive(Subcommand)]
enum StoreCmd {
    /// Show the store of the selected vault.
    Show,
    /// Check a store location without changing anything.
    Test {
        store: String,
        #[arg(long)]
        user: Option<String>,
    },
    /// Move the vault to another store, or log in to the current one again. An empty
    /// location is set up; one that holds this vault already is used as it is. Run it
    /// on every device.
    Set {
        store: String,
        #[arg(long)]
        user: Option<String>,
    },
}

#[derive(Subcommand)]
enum TagCmd {
    /// List tags with their colors and item counts.
    List,
    /// Create a tag.
    Add {
        name: String,
        /// gray, red, orange, yellow, green, teal, blue, purple, pink or #rrggbb (default: next unused).
        #[arg(long)]
        color: Option<String>,
    },
    /// Rename a tag.
    Rename { name: String, new_name: String },
    /// Change the color of a tag.
    Color { name: String, color: String },
    /// Delete a tag.
    Rm { name: String },
}

#[derive(Subcommand)]
enum GenCmd {
    /// Random password from the chosen character sets.
    Password {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_upper: bool,
        #[arg(long)]
        no_lower: bool,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_symbols: bool,
        /// Each set without an exact count appears at least this many times.
        #[arg(long, default_value_t = 1)]
        min_each: usize,
        /// A set appears exactly N times, e.g. `--exact symbols=1` for a site that wants
        /// exactly one special character (sets: lower, upper, digits, symbols; repeatable).
        #[arg(long, value_name = "SET=N")]
        exact: Vec<String>,
        #[arg(long)]
        avoid_ambiguous: bool,
        /// Save these settings as a preset in the vault.
        #[arg(long, value_name = "NAME")]
        save_preset: Option<String>,
    },
    /// Passphrase of random words from the EFF word list.
    Passphrase {
        #[arg(long, default_value_t = 6)]
        words: usize,
        #[arg(long, default_value = "-")]
        separator: String,
        #[arg(long)]
        capitalize: bool,
        #[arg(long)]
        number: bool,
        /// Use the EFF short word list (easier to type on phones).
        #[arg(long)]
        short: bool,
        /// Save these settings as a preset in the vault.
        #[arg(long, value_name = "NAME")]
        save_preset: Option<String>,
    },
    /// Username: adjective + noun + digits, or random letters and digits.
    Username {
        #[arg(long)]
        random: bool,
        /// Length of a random username.
        #[arg(long, default_value_t = 12)]
        length: usize,
        #[arg(long)]
        capitalize: bool,
        /// Digits at the end of a memorable username (0: none).
        #[arg(long, default_value_t = 3)]
        digits: usize,
        /// No digits at the end of a memorable username (same as --digits 0).
        #[arg(long, conflicts_with = "digits")]
        no_number: bool,
    },
    /// Email address: plus-addressed for a site, or random at a catch-all domain.
    Email {
        /// Your address for plus addressing (alice@example.com → alice+site@example.com).
        #[arg(long, requires = "site", conflicts_with = "catch_all")]
        plus: Option<String>,
        /// Site name or URL for plus addressing.
        #[arg(long)]
        site: Option<String>,
        /// Your catch-all domain.
        #[arg(long)]
        catch_all: Option<String>,
    },
    /// Generate with a preset saved in the vault (without a name: the default preset).
    Preset { name: Option<String> },
    /// Choose the preset the generators start with (`item add --generate` too).
    DefaultPreset {
        #[arg(required_unless_present = "clear")]
        name: Option<String>,
        /// No default preset any more.
        #[arg(long, conflicts_with = "name")]
        clear: bool,
    },
    /// List the presets saved in the vault.
    Presets,
    /// Remove a preset.
    RmPreset { name: String },
    /// Rate a password: pattern-based estimate and cracking times.
    Strength,
    /// Show the history of generated values (stored encrypted in the vault and synced).
    History {
        /// Show the values (default: only kind and time).
        #[arg(long)]
        reveal: bool,
        /// Clear the history on every device of the vault.
        #[arg(long, conflicts_with = "reveal")]
        clear: bool,
    },
}

#[derive(Subcommand)]
enum DeviceCmd {
    /// List the member devices of the vault.
    List,
    /// List pending pairing requests in the vault store.
    Pending,
    /// Approve a pairing request (compare the code first).
    Approve { request: String },
    /// Approve a rootvault-new-device.txt file and write rootvault-signin.txt.
    ApproveFile {
        file: PathBuf,
        #[arg(long, default_value = "rootvault-signin.txt")]
        out: PathBuf,
    },
    /// Remote sign-out of a device (writes a block).
    Revoke { device: String },
}

#[derive(Subcommand)]
enum ForkCmd {
    /// Show both branches of a chain fork.
    Show,
    /// Keep one branch (number from `fork show`).
    Keep { branch: usize },
    /// Merge both branches; revocations win.
    Merge,
    /// "I didn't do this": restore the membership before the fork and set a new master password.
    Compromised,
}

fn main() {
    #[cfg(windows)]
    rootvault_core::harden::no_crash_reports();
    let cli = Cli::parse();
    if std::env::var_os("TSS2_LOG").is_none() {
        // The TPM library logs every failed authorization to stderr; Rootvault reports
        // errors itself. Safe: no other threads exist yet.
        unsafe { std::env::set_var("TSS2_LOG", "all+NONE") };
    }
    if let Err(e) = run(cli) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn home() -> Result<Home> {
    Ok(Home::from_env()?)
}

fn open_app() -> Result<App> {
    Ok(open_app_secret()?.0)
}

/// Open the installation and keep the unlock secret (for TPM binding).
fn open_app_secret() -> Result<(App, Zeroizing<String>)> {
    let home = home()?;
    if !home.is_set_up() {
        bail!("Rootvault is not set up on this device. Run `rootvault setup` first.");
    }
    let unlock = term::secret(Ask::Unlock, "Unlock secret: ")?;
    let mut app = App::open(&home, unlock.as_bytes(), term::profile()).map_err(|e| match e {
        Error::WrongPassword => anyhow!("wrong unlock secret"),
        e => e.into(),
    })?;
    if interactive()
        && let Some(offer) = app.tpm_offer()?
    {
        eprintln!("{}", offer.explanation());
        let yes = confirm_stderr(&offer.question())?;
        match app.answer_tpm_offer(&offer, yes, unlock.as_bytes()) {
            Ok(msg) => eprintln!("{msg}\n"),
            Err(e) => eprintln!("warning: {e}\n"),
        }
    }
    Ok((app, unlock))
}

/// One-time questions are only asked in an interactive terminal session.
fn interactive() -> bool {
    !term::test_mode() && std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

fn confirm_stderr(question: &str) -> Result<bool> {
    use std::io::{BufRead, Write};
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut a = String::new();
    std::io::stdin().lock().read_line(&mut a)?;
    Ok(matches!(a.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// Open the selected vault and sync it (falls back to cached data when the store is
/// unreachable).
fn open_session(app: &App, vault: Option<&str>, require_sync: bool) -> Result<Session> {
    let v = app.find_vault(vault)?;
    let mut s = app.open_vault(&v.local_id)?;
    match s.sync() {
        Ok(r) => report(&mut s, &r)?,
        Err(e) if require_sync => {
            if let Some(message) = s.pending_upload_message() {
                eprintln!("note: {message}");
            }
            return Err(e.into());
        }
        Err(e @ Error::Auth(_)) => eprintln!(
            "warning: {e}; using the data cached on this device. Log in again with: rootvault store set {}",
            s.store_path()
        ),
        Err(e) if rootvault_core::vault::is_offline(&e) => {
            eprintln!("warning: vault store not reachable ({e}); using the data cached on this device")
        }
        Err(e) if s.is_unsynced() => {
            eprintln!("warning: sync failed ({e}); using the data cached on this device");
        }
        Err(e) => return Err(e.into()),
    }
    Ok(s)
}

fn report(s: &mut Session, r: &SyncReport) -> Result<()> {
    if r.joined {
        eprintln!("Joined vault {:?}.", s.name());
    }
    if r.uploaded_local {
        eprintln!("Uploaded the pending local changes.");
    }
    for n in s.take_notices()? {
        eprintln!("notice: {} ({})", n.message, term::fmt_time(n.time));
    }
    for a in &r.new_alerts {
        eprintln!("ALERT [{}] {:?}: {}", a.id, a.kind, a.message);
    }
    if s.status() == Status::Revoked {
        eprintln!("This device was revoked from the vault. Its vault data has been erased.");
    } else if s.status() == Status::Joining {
        eprintln!("This device is still waiting to be approved by a member of the vault.");
    } else if s.needs_update() {
        eprintln!("The vault is READ-ONLY here: it was changed by a newer version of Rootvault. Update Rootvault to edit it.");
    } else if s.is_read_only() {
        eprintln!("The vault is READ-ONLY until the security alert is handled (`rootvault alerts`).");
    }
    Ok(())
}

fn state(s: &Session) -> Result<&VaultState> {
    s.state().ok_or_else(|| anyhow!("no vault data on this device"))
}

fn run(cli: Cli) -> Result<()> {
    let vault = cli.vault.as_deref();
    match cli.cmd {
        Cmd::Gui => gui(),
        Cmd::Lock => lock_desktop_app(),
        Cmd::Setup => setup(),
        Cmd::Vault(c) => vault_cmd(c),
        Cmd::Store(StoreCmd::Test { store, user }) => store_test(&store, user),
        Cmd::Generate(g) => generate(g, vault),
        Cmd::Paper(paper::PaperCmd::Restore { files, device, store, user, copy_to, name }) => {
            paper::restore(&files, &device, store.as_deref(), user, copy_to.as_deref(), name)
        }
        Cmd::Travel(TravelCmd::Checklist) => {
            print_checklist();
            Ok(())
        }
        Cmd::Travel(TravelCmd::Enter { yes }) => {
            let mut app = open_app()?;
            let v = app.find_vault(vault)?;
            println!("Travel Mode for {:?}: this device forgets the vault until you return.\n", v.name);
            print_checklist();
            if !yes && !term::confirm(&format!("\nTake {:?} off this device now?", v.name))? {
                bail!("cancelled");
            }
            let pw = term::secret(Ask::Master, &format!("Master password of {:?}: ", v.name))?;
            println!("The unlock secret of this device changes now and has to differ from the current one.\nOne you have never used for Rootvault protects best, because older copies of its data still open with the old one.");
            let new = term::new_secret(Ask::NewUnlock, "New unlock secret: ")?;
            println!("Checking the master password and sealing the sign-in (this takes a few seconds)...");
            app.enter_travel(&v.local_id, pw.as_bytes(), new.as_bytes()).map_err(wrong_pw)?;
            println!(
                "{:?} is gone from this device and the unlock secret has changed.\n\
                 To come back: rootvault travel return LOCATION (the vault's store) and its master password.",
                v.name
            );
            Ok(())
        }
        Cmd::Travel(TravelCmd::Return { store, user }) => {
            let mut app = open_app()?;
            let spec = store_spec(&store, user)?;
            let pw = term::secret(Ask::Master, "Master password of the vault: ")?;
            println!("Opening the Travel Mode sign-in (this takes a few seconds)...");
            let (mut s, r) = app.return_from_travel(&spec, pw.as_bytes()).map_err(|e| match e {
                Error::Revoked => anyhow!("this device was removed from the vault during the trip; pair it again"),
                e => e.into(),
            })?;
            report(&mut s, &r)?;
            println!("Back in {:?}: chain height {}, {} item(s).", s.name(), s.height().unwrap_or(0), s.state().map_or(0, |st| st.search("", false).len()));
            Ok(())
        }
        Cmd::Unlock { tpm, no_tpm, master } => {
            let (mut app, current) = open_app_secret()?;
            if tpm || no_tpm {
                if tpm == app.is_tpm_bound() {
                    println!("Nothing to do: the keystore is {} bound to the TPM.", if tpm { "already" } else { "not" });
                    return Ok(());
                }
                app.set_tpm(current.as_bytes(), tpm)?;
                if tpm {
                    println!("The keystore is now bound to this device's TPM.\n{}", tpm::WAY_BACK);
                } else {
                    println!("The keystore is no longer bound to the TPM.");
                }
                return Ok(());
            }
            if master {
                let s = open_session(&app, vault, false)?;
                println!("{}", UNLOCK_TRADE_OFF);
                let pw = term::secret(Ask::Master, &format!("Master password of {:?}: ", s.name()))?;
                println!("Checking the master password (this takes a few seconds)...");
                app.link_unlock(&s, pw.as_bytes(), true).map_err(wrong_pw)?;
                println!("Rootvault now unlocks with the master password of {:?}; it follows when you change it here.", s.name());
                return Ok(());
            }
            let new = term::new_secret(Ask::Unlock, "New unlock secret: ")?;
            app.change_unlock_secret(new.as_bytes())?;
            println!("Unlock secret changed.");
            Ok(())
        }
        cmd => {
            let mut app = open_app()?;
            let mut s = open_session(&app, vault, matches!(&cmd, Cmd::Sync))?;
            if app.unlock_link_outdated(&s)? {
                eprintln!(
                    "note: the master password of {:?} was changed on another device. This device still\n      \
                     unlocks with the old one; run `rootvault unlock --master` to switch to the new one.",
                    s.name()
                );
            }
            session_cmd(&mut app, &mut s, cmd)?;
            if let Some(message) = s.pending_upload_message() {
                eprintln!("note: {message}");
            }
            Ok(())
        }
    }
}

const UNLOCK_TRADE_OFF: &str = "Note: without the TPM, using the master password as unlock secret means that whoever\n\
     brute-forces the keystore file gets both the vault and the ability to sign membership\n\
     changes. A separate passphrase limits the damage to this device.";

fn setup() -> Result<()> {
    let home = home()?;
    if home.is_set_up() {
        bail!("Rootvault is already set up in {}", home.dir.display());
    }
    let mut use_tpm = false;
    if !term::test_mode() {
        match tpm::probe() {
            Access::Ready => {
                println!(
                    "This device has a TPM. Bound to it, the keystore file is useless on another machine,\n\
                     and the TPM blocks repeated wrong unlock secrets (dictionary-attack lockout).\n\
                     {}",
                    tpm::WAY_BACK
                );
                use_tpm = term::confirm("Bind the keystore to the TPM?")?;
                home.update_settings(|s| s.tpm_bind_asked = true)?;
                println!();
            }
            Access::NoPermission { group, listed: true, .. } => println!(
                "This device has a TPM. You are in the group {group:?}, but this login session is not yet.\n\
                 Log out and back in, then bind the keystore with `rootvault unlock --tpm`.\n"
            ),
            Access::NoPermission { .. } => {
                if let Some(TpmOffer::JoinGroup(cmd)) = home.tpm_offer(None)? {
                    println!("{}", TpmOffer::JoinGroup(cmd.clone()).explanation());
                    let yes = term::confirm(&TpmOffer::JoinGroup(cmd.clone()).question())?;
                    println!("{}\n", home.answer_group_offer(&cmd, yes)?);
                }
            }
            Access::NotBuilt => println!("Note: this device has a TPM, but this build has no TPM support (cargo feature `tpm`).\n"),
            Access::Absent | Access::Error(_) => {}
        }
    }
    println!(
        "Choose the local unlock secret for this device. It protects the keystore file\n\
         (Argon2id{}). You can use the master password of your vault or a separate passphrase.\n",
        if use_tpm { " and the TPM" } else { "" }
    );
    if !use_tpm {
        println!("{UNLOCK_TRADE_OFF}\n");
    }
    let use_master = if term::test_mode() {
        std::env::var_os("ROOTVAULT_TEST_UNLOCK_MASTER").is_some()
    } else {
        term::confirm("Use the master password of the vault you create or join next?")?
    };
    let secret = if use_master {
        println!("Enter the master password: a new one if you create a vault next, the existing one if you join.");
        term::new_secret(Ask::Unlock, "Master password: ")?
    } else if use_tpm {
        println!("The TPM limits guessing, so a PIN of 6 or more digits is acceptable.");
        term::new_secret(Ask::Unlock, "TPM PIN: ")?
    } else {
        term::new_secret(Ask::Unlock, "Unlock secret: ")?
    };
    let mut app = App::setup_with(&home, secret.as_bytes(), term::profile(), use_tpm)?;
    if use_master {
        app.set_unlock_pending()?;
    }
    let how = if use_tpm { " (bound to the TPM)" } else { "" };
    println!("Keystore created in {}{how}.", home.dir.display());
    Ok(())
}

/// After joining: if setup chose "use the master password", check that the unlock secret
/// is this vault's master password and link it.
fn finish_unlock_link(app: &mut App, s: &Session, unlock: &str) -> Result<()> {
    if app.unlock_link()? != UnlockLink::Pending {
        return Ok(());
    }
    println!("Checking that your unlock secret is this vault's master password...");
    match app.link_unlock(s, unlock.as_bytes(), true) {
        Ok(()) => println!("Rootvault unlocks with the master password of {:?} from now on.", s.name()),
        Err(Error::WrongPassword) => {
            app.set_unlock_separate()?;
            println!(
                "Your unlock secret is not the master password of {:?}; it stays a separate secret.\n\
                 To use the master password instead: rootvault unlock --master",
                s.name()
            );
        }
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn vault_cmd(c: VaultCmd) -> Result<()> {
    match c {
        VaultCmd::Create { store, name, device, user } => {
            let (mut app, unlock) = open_app_secret()?;
            let spec = store_spec(&store, user)?;
            let pending = app.unlock_link()? == UnlockLink::Pending;
            let pw = if pending {
                println!("Using your unlock secret as the master password (chosen at setup).");
                unlock.clone()
            } else {
                println!("Choose the master password. It is needed for membership changes only.");
                term::new_secret(Ask::Master, "Master password: ")?
            };
            println!("Deriving keys (this takes a few seconds)...");
            let s = app.create_vault(&spec, &name, &device, pw.as_bytes())?;
            if pending {
                app.link_unlock(&s, pw.as_bytes(), false)?;
            }
            println!("Vault {:?} created in {}.", s.name(), s.store_path());
            println!("If you lose all devices of a vault, only a paper backup gets you back in: rootvault paper create");
        }
        VaultCmd::Join { store, device, user } => {
            let (mut app, unlock) = open_app_secret()?;
            let spec = store_spec(&store, user)?;
            match flows::inspect_store(Some(&app), &spec) {
                Ok(flows::FoundStore::Held(v)) if v.status == Status::Joining => {
                    println!("This device has already asked to join this vault; waiting for the approval.");
                    let s = app.open_vault(&v.local_id)?;
                    return wait_for_join(&mut app, &unlock, s);
                }
                Ok(flows::FoundStore::Held(v)) => {
                    println!("This device already uses the vault {:?} in {}. Nothing to do.", v.name, spec.locator);
                    return Ok(());
                }
                Ok(f @ flows::FoundStore::Copy(_)) => {
                    println!("{}", f.hint());
                    if let flows::FoundStore::Copy(v) = &f
                        && v.status != Status::Joining
                    {
                        println!("\nTo use this folder from now on: rootvault --vault {} store set {:?}", &v.local_id[..8], spec.locator);
                    }
                    return Ok(());
                }
                Ok(flows::FoundStore::Empty) => bail!("there is no vault in {} yet; pick the folder the vault's other devices use, or create one with `rootvault vault create`", spec.locator),
                _ => {}
            }
            let (s, code) = app.begin_join(&spec, &device)?;
            term::print_code("Pairing request written. Compare this code with the approving device:", &code);
            println!("On a device that is already a member run: rootvault device pending");
            wait_for_join(&mut app, &unlock, s)?;
        }
        VaultCmd::Wait => {
            let (mut app, unlock) = open_app_secret()?;
            let joining: Vec<_> = app.vaults()?.into_iter().filter(|v| v.status == Status::Joining).collect();
            let [v] = joining.as_slice() else { bail!("no single pending join on this device") };
            let s = app.open_vault(&v.local_id)?;
            wait_for_join(&mut app, &unlock, s)?;
        }
        VaultCmd::JoinFile { device, out } => {
            let mut app = open_app()?;
            let (s, bytes, code) = app.begin_join_file(&device)?;
            if let Err(e) = export::write_file(&out, &bytes) {
                // Without the request file the join can never finish: drop it again.
                let id = s.local_id().to_string();
                drop(s);
                return Err(anyhow::Error::new(e).context(match app.remove_vault(&id) {
                    Ok(()) => format!("writing request file {}", out.display()),
                    Err(cleanup) => format!("writing request file {} failed and pending join {id} could not be removed ({cleanup})", out.display()),
                }));
            }
            println!("Wrote {}. Transfer it to a device that is already a member and run:", out.display());
            println!("    rootvault device approve-file {}", out.display());
            term::print_code("The other device must show this code:", &code);
        }
        VaultCmd::FinishFile { signin, store, user } => {
            let (mut app, unlock) = open_app_secret()?;
            let bytes = std::fs::read(&signin)?;
            let joining: Vec<_> = app.vaults()?.into_iter().filter(|v| v.status == Status::Joining).collect();
            let mut found = None;
            for v in joining {
                let s = app.open_vault(&v.local_id)?;
                if let Ok(p) = s.open_signin(&bytes, None) {
                    found = Some((s, p));
                    break;
                }
            }
            let (mut s, mut pending) = found.ok_or_else(|| anyhow!("this sign-in file is not for a pending join on this device"))?;
            match store {
                Some(st) => pending.set_store(store_spec(&st, user)?),
                None if pending.store().locator.is_empty() => bail!("the sign-in file names no store; pass --store"),
                None if pending.store().kind()?.auth_labels().is_some() => {
                    println!("The vault is stored at {}.", pending.store().locator);
                    let spec = store_spec(&pending.store().locator.clone(), user)?;
                    pending.set_store(spec);
                }
                None => {}
            }
            term::print_code("Compare this code with the one shown by the approving device:", &pending.code);
            if !term::confirm("Do both codes match?")? {
                bail!("codes do not match; sign-in aborted");
            }
            let r = s.confirm_signin(pending)?;
            report(&mut s, &r)?;
            finish_unlock_link(&mut app, &s, &unlock)?;
        }
        VaultCmd::List => {
            let app = open_app()?;
            for v in app.vaults()? {
                match &v.error {
                    Some(e) => println!("{}  {:<20} cannot be read: {e}", short(&v.local_id), v.name),
                    None => println!("{}  {:<20} {:<8} {}", short(&v.local_id), v.name, format!("{:?}", v.status).to_lowercase(), v.store),
                }
            }
        }
        VaultCmd::Remove { vault } => {
            let mut app = open_app()?;
            let v = app.find_vault(Some(&vault))?;
            println!("This erases the local copy of {:?} on this device. The vault itself and the", v.name);
            println!("membership chain are not changed; to rejoin you have to pair again.");
            if !term::confirm("Continue?")? {
                return Ok(());
            }
            app.remove_vault(&v.local_id)?;
            println!("Removed.");
        }
    }
    Ok(())
}

fn wait_for_join(app: &mut App, unlock: &str, mut s: Session) -> Result<()> {
    println!("Waiting for approval (Ctrl+C to stop; resume with `rootvault vault wait`)...");
    loop {
        let r = s.sync()?;
        if r.joined {
            println!("Approved. Joined vault {:?}.", s.name());
            return finish_unlock_link(app, &s, unlock);
        }
        if r.join_stale {
            bail!(
                "the vault changed before this request was approved; run `rootvault vault remove {}` to discard this pending request, then run `rootvault vault join` with the same store again",
                s.local_id()
            );
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Print a generated value; the strength estimate goes to stderr.
fn print_generated(g: &Generated) {
    println!("{}", g.value.as_str());
    let e = strength::estimate(&g.value, Some((&g.value, g.entropy_bits)), &[]);
    eprintln!("({:.0} bits, {}{})", e.bits, strength::score_label(e.score), crack_summary(e.bits));
}

fn crack_summary(bits: f64) -> String {
    let t = strength::crack_table(bits, term::profile().unlock);
    format!(
        "; average time to crack on a consumer GPU: {} as SHA-256, {} with Argon2id",
        strength::human_duration(t.rows[0].1[0]),
        strength::human_duration(t.rows[1].1[0])
    )
}

/// `generate` subcommands that need the vault (presets, history) open it themselves.
fn generate(g: GenCmd, vault: Option<&str>) -> Result<()> {
    let with_session = |f: &mut dyn FnMut(&mut Session) -> Result<()>| -> Result<()> {
        let app = open_app()?;
        let mut s = open_session(&app, vault, false)?;
        f(&mut s)?;
        if let Some(message) = s.pending_upload_message() {
            eprintln!("note: {message}");
        }
        Ok(())
    };
    let save = |name: Option<String>, spec: GenSpec| -> Result<()> {
        if let Some(name) = name {
            with_session(&mut |s| {
                s.edit(|st, c| st.save_preset(c, &name, spec.clone()))?;
                eprintln!("Saved preset {name:?}.");
                Ok(())
            })?;
        }
        Ok(())
    };
    match g {
        GenCmd::Password { length, no_upper, no_lower, no_digits, no_symbols, min_each, exact, avoid_ambiguous, save_preset } => {
            let mut o = PasswordOptions {
                length,
                lower: !no_lower,
                upper: !no_upper,
                digits: !no_digits,
                symbols: !no_symbols,
                min_each,
                avoid_ambiguous,
                ..Default::default()
            };
            for e in &exact {
                let (set, n) = e.split_once('=').ok_or_else(|| anyhow!("--exact expects SET=N, e.g. symbols=1"))?;
                let set = match set.trim().to_ascii_lowercase().as_str() {
                    "lower" | "lowercase" => CharSet::Lower,
                    "upper" | "uppercase" => CharSet::Upper,
                    "digits" | "digit" => CharSet::Digits,
                    "symbols" | "symbol" => CharSet::Symbols,
                    other => bail!("unknown character set {other:?} (lower, upper, digits, symbols)"),
                };
                let n: usize = n.trim().parse().map_err(|_| anyhow!("--exact {e}: N must be a whole number"))?;
                if o.rule(set) == SetRule::Off {
                    bail!("--exact {e}: that set is switched off");
                }
                o.set_rule(set, SetRule::Exactly(n));
            }
            print_generated(&generator::password(&o)?);
            save(save_preset, GenSpec::Password(o))?;
        }
        GenCmd::Passphrase { words, separator, capitalize, number, short, save_preset } => {
            let o = PassphraseOptions { words, separator, capitalize, number, short_words: short };
            print_generated(&generator::passphrase(&o)?);
            save(save_preset, GenSpec::Passphrase(o))?;
        }
        GenCmd::Username { random, length, capitalize, digits, no_number } => {
            let style = if random { UsernameStyle::Random } else { UsernameStyle::Memorable };
            let digits = if no_number { 0 } else { digits };
            let g = generator::username(&UsernameOptions { capitalize, length, digits, style })?;
            println!("{}", g.value.as_str());
        }
        GenCmd::Email { plus, site, catch_all } => match (plus, catch_all) {
            (Some(email), _) => {
                let site = site.unwrap_or_default();
                let label = generator::site_label(&site).unwrap_or(site);
                println!("{}", generator::plus_address(&email, &label)?);
            }
            (None, Some(domain)) => println!("{}", generator::catch_all(&domain)?.value.as_str()),
            (None, None) => bail!("use --plus <email> --site <site> or --catch-all <domain>"),
        },
        GenCmd::Preset { name } => with_session(&mut |s| {
            let st = state(s)?;
            let p = match &name {
                Some(name) => st.live_presets().into_iter().find(|(_, p)| eq_fold(&p.name, name)).map(|(_, p)| p.clone()).ok_or_else(|| anyhow!("no preset named {name:?}"))?,
                None => st.default_preset().cloned().ok_or_else(|| anyhow!("no default preset; choose one with `rootvault generate default-preset NAME`"))?,
            };
            let g = p.spec.generate()?;
            print_generated(&g);
            s.record_generated(if matches!(p.spec, GenSpec::Password(_)) { "password" } else { "passphrase" }, &g.value)?;
            Ok(())
        })?,
        GenCmd::Presets => with_session(&mut |s| {
            for (_, p) in state(s)?.live_presets() {
                println!("{:<20} {}{}", p.name, p.spec.describe(), if p.default { " (default)" } else { "" });
            }
            Ok(())
        })?,
        GenCmd::DefaultPreset { name, clear: _ } => with_session(&mut |s| {
            s.edit(|st, c| st.set_default_preset(c, name.as_deref()))?;
            match &name {
                Some(n) => println!("The generators start with the preset {n:?} now."),
                None => println!("No default preset."),
            }
            Ok(())
        })?,
        GenCmd::RmPreset { name } => with_session(&mut |s| {
            s.edit(|st, c| st.remove_preset(c, &name))?;
            println!("Removed.");
            Ok(())
        })?,
        GenCmd::Strength => {
            let pw = term::secret(Ask::Value, "Password to rate: ")?;
            let e = strength::estimate(&pw, None, &[]);
            println!("Strength: {:.0} bits ({})", e.bits, strength::score_label(e.score));
            if let Some(w) = &e.warning {
                println!("Warning:  {w}");
            }
            for line in strength::crack_table(e.bits, term::profile().unlock).lines() {
                println!("{line}");
            }
        }
        GenCmd::History { reveal, clear } => with_session(&mut |s| {
            if clear {
                s.clear_generator_history()?;
                println!("Generator history cleared.");
                return Ok(());
            }
            for r in s.generator_history() {
                let v = if reveal { r.value.as_str() } else { "••••••••" };
                println!("{}  {:<10} {v}", term::fmt_time(r.hlc.wall), r.kind);
            }
            Ok(())
        })?,
    }
    Ok(())
}

fn print_checklist() {
    println!("Some ideas for before a trip, all optional:");
    for line in rootvault_core::travel::CHECKLIST {
        println!("  * {line}");
    }
}

fn link_cmd(app: &mut App, s: &mut Session, c: LinkCmd) -> Result<()> {
    match c {
        LinkCmd::List => {
            let held: Vec<String> = app.vaults()?.into_iter().filter(|v| v.status == Status::Active).map(|v| v.vault).collect();
            let st = state(s)?;
            let links = st.live_links();
            if links.is_empty() {
                println!("No sub-vault links. Add one with: rootvault --vault {:?} link add SUBVAULT", s.name());
            }
            for (id, l) in links {
                let here = if held.contains(&l.vault) { "on this device" } else { "not on this device" };
                println!("{}  {:<24} {:<40} {here}", short(id), l.name, l.store);
            }
        }
        LinkCmd::Add { sub, name } => {
            let v = app.find_vault(Some(&sub))?;
            let mut sub = app.open_vault(&v.local_id)?;
            let r = sub.sync()?;
            report(&mut sub, &r)?;
            let pw = term::secret(Ask::Master, &format!("Master password of {:?}: ", sub.name()))?;
            println!("Adding the link device {name:?} to {:?} (this takes a few seconds)...", sub.name());
            s.create_link(&mut sub, pw.as_bytes(), &name).map_err(wrong_pw)?;
            println!(
                "{:?} now links to {:?}. Its devices can join it with: rootvault --vault {:?} link open {:?} --device NAME",
                s.name(),
                sub.name(),
                s.name(),
                sub.name()
            );
        }
        LinkCmd::Open { link, device } => {
            let sub = app.open_link(s, &link, &device)?;
            println!("This device is now a member of {:?} ({} item(s)).", sub.name(), sub.state().map_or(0, |st| st.search("", false).len()));
        }
        LinkCmd::Rm { link } => {
            s.remove_link(&link)?;
            println!("Link removed. Its device stays a member of the sub-vault until you remove it there (rootvault --vault SUBVAULT device revoke ...).");
        }
    }
    Ok(())
}

fn find_device(s: &Session, q: &str) -> Result<Hash> {
    let members = s.members()?;
    let hits: Vec<_> = members
        .iter()
        .filter(|m| m.id.to_hex().starts_with(q) || eq_fold(&m.name, q))
        .collect();
    match hits.as_slice() {
        [m] => Ok(m.id),
        [] => bail!("no device matches {q:?}"),
        _ => bail!("several devices match {q:?}; use the id"),
    }
}

fn audit_cmd(s: &Session, online: bool) -> Result<()> {
    use rootvault_core::audit::{self, Check};
    let st = state(s)?;
    let mut a = st.audit(rootvault_core::hlc::now_millis());
    if online {
        eprintln!("Checking {} password(s) against known breaches…", a.passwords);
        let mut found = audit::breaches(st, &mut |url| audit::fetch_range(url))?;
        found.append(&mut a.findings);
        a.findings = found;
    }
    println!("Checked {} item(s), {} password(s).", a.items, a.passwords);
    if a.findings.is_empty() {
        println!("Nothing to report.");
    }
    for check in Check::ALL {
        let list = a.of(check);
        if list.is_empty() {
            continue;
        }
        println!();
        println!("{} ({})", check.title(), list.len());
        println!("  {}", check.advice());
        for f in list {
            println!("  {}  {:<28} {}", short(&f.item), f.title, f.detail);
        }
    }
    if !online {
        println!();
        println!("Not checked against data breaches; `rootvault audit --breaches` does (online).");
    }
    Ok(())
}

const INJECT_HELP: &str = "\
A placeholder is {{ rv://ITEM/FIELD }} or {{ rv://TAG/ITEM/FIELD }}; the tag picks one of
several items with the same title. ITEM is a title or an id prefix, FIELD a field name or
key; a one-time code field gives the current code. `rootvault ref ITEM FIELD` prints the
reference of a field. Example:

  echo 'password: {{ rv://prod/Database/password }}' | rootvault inject";

const RUN_HELP: &str = "\
Examples:
  DB_PASSWORD=rv://prod/Database/password rootvault run -- ./server
  rootvault run --env-file .env.rootvault -- npm start
  rootvault run -e TOKEN=rv://GitHub/token -- gh api user

Values that are not references pass through unchanged. The secrets exist only in the
command's environment (and memory); child processes inherit them like any variable.";

fn now_secs() -> u64 {
    rootvault_core::hlc::now_millis() / 1000
}

fn run_cmd(s: &Session, env_files: Vec<PathBuf>, env: Vec<String>, command: Vec<String>) -> Result<()> {
    let st = state(s)?;
    let now = now_secs();
    // Non-UTF-8 variables cannot hold a reference; the command inherits them as they are.
    let mut vars: BTreeMap<String, String> = std::env::vars_os().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).collect();
    for f in &env_files {
        let text = std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
        vars.extend(inject::parse_env_file(&text).with_context(|| f.display().to_string())?);
    }
    for e in env {
        let (k, v) = e.split_once('=').ok_or_else(|| anyhow!("--env needs NAME=VALUE, got {e:?}"))?;
        vars.insert(k.to_string(), v.to_string());
    }
    let mut cmd = std::process::Command::new(program(&command[0]));
    cmd.args(&command[1..]);
    let mut n = 0;
    for (k, v) in &vars {
        if let Some(value) = inject::env_value(v, &mut |r| st.resolve_ref(r, now)).with_context(|| format!("${k}"))? {
            cmd.env(k, value.as_str());
            n += 1;
        } else {
            cmd.env(k, v);
        }
    }
    if n == 0 {
        eprintln!("warning: no variable holds a rv:// reference");
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Replace this process: the command gets the terminal, signals and exit code.
        let e = cmd.exec();
        bail!("cannot run {:?}: {e}", command[0]);
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // This process turned crash reports off for itself, not for the command.
            const CREATE_DEFAULT_ERROR_MODE: u32 = 0x0400_0000;
            cmd.creation_flags(CREATE_DEFAULT_ERROR_MODE);
        }
        let status = cmd.status().with_context(|| format!("cannot run {:?}", command[0]))?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

/// The program `rootvault run` starts for `name`.
#[cfg(not(windows))]
fn program(name: &str) -> PathBuf {
    name.into()
}

/// The program `rootvault run` starts for `name`. Starting a process only finds `.exe`
/// files by their bare name, but `npm` and many other tools are `.cmd` files: look on
/// `PATH` for the endings in `PATHEXT`, as the Windows shells do.
#[cfg(windows)]
fn program(name: &str) -> PathBuf {
    let bare = Path::new(name).components().count() == 1 && Path::new(name).extension().is_none();
    let endings = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    let path = std::env::var_os("PATH").unwrap_or_default();
    bare.then(|| {
        std::env::split_paths(&path)
            .filter(|dir| dir.is_absolute())
            .flat_map(|dir| endings.split(';').filter(|e| e.starts_with('.')).map(move |e| dir.join(format!("{name}{e}"))).collect::<Vec<_>>())
            .find(|p| p.is_file())
    })
    .flatten()
    .unwrap_or_else(|| name.into())
}

fn output_temp(path: &Path) -> Result<tempfile::NamedTempFile> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    tempfile::NamedTempFile::new_in(dir).with_context(|| format!("preparing to write {}", path.display()))
}

fn persist_output(mut temp: tempfile::NamedTempFile, path: &Path, bytes: &[u8], replace: bool) -> std::io::Result<()> {
    use std::io::Write;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    if replace {
        temp.persist(path)?;
    } else {
        temp.persist_noclobber(path)?;
    }
    Ok(())
}

const EXPORT_HELP: &str = "\
Formats:
  encrypted  Rootvault JSON sealed with a passphrase (Argon2id + XChaCha20-Poly1305);
             safe to keep as a backup. Import it with `rootvault import`.
  json       Every item with all fields, tags and custom item types. NOT encrypted.
  csv        One row per item: type,title,username,email,password,url,totp,notes,tags,
             archived. Other fields are left out. NOT encrypted.

Plaintext files are written readable by you only (mode 0600). Delete them when done.
History, the trash and conflict markers are not exported.";

fn export_cmd(s: &Session, query: Option<String>, tag: Option<String>, format: Option<String>, output: PathBuf) -> Result<()> {
    let format = match format {
        Some(f) => export::ExportFormat::parse(&f).ok_or_else(|| anyhow!("unknown format {f:?}: use json, csv or encrypted"))?,
        None => match output.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref() {
            Some("json") => export::ExportFormat::Json,
            Some("csv") => export::ExportFormat::Csv,
            _ => export::ExportFormat::Encrypted,
        },
    };
    if output.exists() {
        bail!("{} exists; choose another file name", output.display());
    }
    let pass = match format {
        export::ExportFormat::Encrypted => Some(term::new_secret(Ask::Passphrase, "Passphrase for the export: ")?),
        _ => None,
    };
    let (bytes, r) = s.export(query.as_deref().unwrap_or(""), tag.as_deref(), format, pass.as_ref().map(|p| p.as_bytes()))?;
    export::write_file(&output, &bytes)?;
    println!("Exported {} item(s) to {}.", r.items, output.display());
    if r.dropped_fields > 0 {
        println!("{} field(s) do not fit the CSV columns and were left out; use json or encrypted to keep them.", r.dropped_fields);
    }
    if r.formula_cells > 0 {
        eprintln!("Note: {} value(s) start with = + - or @. A spreadsheet may run them as formulas; open the file as text or import it with all columns as text.", r.formula_cells);
    }
    if format != export::ExportFormat::Encrypted {
        eprintln!("Warning: this file is NOT encrypted and holds your passwords. Delete it when you no longer need it.");
    }
    Ok(())
}

/// Say when the private key and the passphrase of an SSH key item do not fit together.
fn warn_ssh(st: &VaultState, id: &str) {
    if let Some(p) = st.ssh_secrets(id).and_then(|k| k.problem()) {
        eprintln!("Warning: {}", p.message());
    }
}

fn session_cmd(app: &mut App, s: &mut Session, cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Sync => {
            if s.status() == Status::Active && !s.is_unsynced() {
                println!("Synchronized. Chain height {}, {} head(s).", s.height().unwrap_or(0), s.heads().len());
            }
        }
        Cmd::Status => status(app, s)?,
        Cmd::Link(c) => link_cmd(app, s, c)?,
        Cmd::Gc { dry_run } => {
            let r = s.collect_garbage(dry_run)?;
            let (verb, items) = if dry_run { ("Would delete", "would be deleted") } else { ("Deleted", "deleted") };
            println!("Trash: {} item(s) {items} for good.", r.purged_items);
            println!("Snapshots: {verb} {}, {} stay.", r.deleted_snapshots.len(), r.kept_snapshots);
            if let Some(why) = r.skipped {
                println!("Snapshot cleanup skipped: {why}. Try again later.");
            }
            if r.more {
                println!("More to delete; the next run continues.");
            }
        }
        Cmd::List { query, kind, tag, archived, trash } => {
            let st = state(s)?;
            let q = match kind {
                Some(k) => format!("type:\"{}\" {}", k.replace('"', ""), query.as_deref().unwrap_or("")),
                None => query.clone().unwrap_or_default(),
            };
            let q = q.as_str();
            let mut items = if archived { st.archived_items() } else { st.search(q, trash) };
            if archived {
                items.retain(|(id, i)| st.item_matches(id, i, q));
            }
            if let Some(t) = tag {
                let tid = st.tag_by_name(&t).ok_or_else(|| anyhow!("no tag {t:?}"))?.to_string();
                items.retain(|(_, i)| i.tags.val.contains(&tid));
            }
            for (id, item) in items {
                print_line(st, id, item);
            }
        }
        Cmd::Show { item, reveal } => {
            let st = state(s)?;
            let id = st.resolve_item(&item, true)?;
            show(st, &id, reveal)?;
        }
        Cmd::Get { item, field } => {
            let st = state(s)?;
            let id = st.resolve_item(&item, false)?;
            println!("{}", field_value(st, &id, field.as_deref())?.as_str());
        }
        Cmd::Copy { item, field, seconds } => {
            let st = state(s)?;
            let id = st.resolve_item(&item, false)?;
            let v = field_value(st, &id, field.as_deref())?;
            copy(&v, seconds)?;
        }
        Cmd::Totp { item } => {
            let st = state(s)?;
            let id = st.resolve_item(&item, false)?;
            let f = st
                .item(&id)?
                .live_fields()
                .into_iter()
                .find(|(_, f)| f.kind == FieldKind::Totp && !f.value.is_empty())
                .ok_or_else(|| anyhow!("item has no one-time code"))?;
            let (code, left) = Totp::parse(&f.1.value)?.now();
            println!("{code}");
            eprintln!("(valid for {left} s)");
        }
        Cmd::Add { template, title, fields } => {
            let values = collect_fields(&fields, &default_spec(state(s)?))?;
            let tags = parse_tags(&fields);
            let template = state(s)?.resolve_template(&template)?.id;
            let title = match title.filter(|t| !t.trim().is_empty()) {
                Some(t) => t,
                None => values
                    .iter()
                    .find(|(k, ..)| eq_fold(k, "url"))
                    .and_then(|(_, v, _)| title_from_url(v))
                    .ok_or_else(|| anyhow!("give a title, or a URL (--set url=...) to take it from"))?,
            };
            let id = s.edit(|st, c| {
                let id = st.add_item(c, &template, &title)?;
                for (k, v, kind) in &values {
                    st.set_value(c, &id, k, v, *kind)?;
                }
                if let Some(t) = &tags {
                    st.set_item_tags(c, &id, t)?;
                }
                Ok(id)
            })?;
            println!("Added {} ({}).", title, short(&id));
            warn_ssh(state(s)?, &id);
        }
        Cmd::Edit { item, title, fields, remove, archive, unarchive } => {
            let id = state(s)?.resolve_item(&item, true)?;
            if state(s)?.item(&id)?.is_trashed() {
                bail!("{item:?} is in the trash; run `rootvault restore` first");
            }
            let values = collect_fields(&fields, &default_spec(state(s)?))?;
            let tags = parse_tags(&fields);
            s.edit(|st, c| {
                if let Some(t) = &title {
                    st.set_title(c, &id, t)?;
                }
                for (k, v, kind) in &values {
                    st.set_value(c, &id, k, v, *kind)?;
                }
                for k in &remove {
                    st.remove_value(c, &id, k)?;
                }
                if let Some(t) = &tags {
                    st.set_item_tags(c, &id, t)?;
                }
                if archive || unarchive {
                    st.set_archived(c, &id, archive)?;
                }
                Ok(())
            })?;
            println!("Saved.");
            let secret = |k: &str| ["private_key", "private key", "passphrase"].iter().any(|n| eq_fold(k, n));
            if values.iter().any(|(k, ..)| secret(k)) || remove.iter().any(|k| secret(k)) {
                warn_ssh(state(s)?, &id);
            }
        }
        Cmd::Rm { item } => {
            let id = state(s)?.resolve_item(&item, false)?;
            s.edit(|st, c| st.delete_item(c, &id))?;
            println!("Moved to trash. It is deleted for good after {} days.", rootvault_core::gc::TRASH_DAYS);
        }
        Cmd::Restore { item } => {
            let id = state(s)?.resolve_item(&item, true)?;
            if !state(s)?.item(&id)?.is_trashed() {
                bail!("{item:?} is not in the trash");
            }
            s.edit(|st, c| st.restore_item(c, &id))?;
            println!("Restored.");
        }
        Cmd::History { item, field, reveal } => {
            let st = state(s)?;
            let id = st.resolve_item(&item, true)?;
            history(st, &id, field.as_deref(), reveal)?;
        }
        Cmd::Ack { item } => {
            let id = state(s)?.resolve_item(&item, true)?;
            if !state(s)?.item(&id)?.has_open_conflict() {
                println!("{item:?} has no conflict to acknowledge.");
                return Ok(());
            }
            s.edit(|st, _| st.ack_conflict(&id))?;
            println!("Conflict marker cleared.");
        }
        Cmd::Tag(t) => tag_cmd(s, t)?,
        Cmd::Device(d) => device_cmd(s, d)?,
        Cmd::Paper(p) => paper::session_cmd(s, p)?,
        Cmd::Alerts { dismiss } => match dismiss {
            Some(id) => {
                let a = s.alerts().iter().find(|a| a.id == id).cloned().ok_or_else(|| anyhow!("no alert {id}"))?;
                if a.kind == AlertKind::Rollback {
                    println!("Dismissing a rollback alert republishes this device's chain and data.");
                    if !term::confirm("Are you sure the missing data was removed on purpose or should be restored?")? {
                        return Ok(());
                    }
                }
                s.dismiss_alert(id)?;
                println!("Dismissed.");
            }
            None => {
                if s.alerts().is_empty() {
                    println!("No alerts.");
                }
                for a in s.alerts() {
                    println!("[{}] {:<8} {}  {}", a.id, format!("{:?}", a.kind).to_lowercase(), term::fmt_time(a.time), a.message);
                }
            }
        },
        Cmd::Fork(f) => fork_cmd(app, s, f)?,
        Cmd::Password => {
            let old = term::secret(Ask::Master, "Current master password: ")?;
            let new = term::new_secret(Ask::NewMaster, "New master password: ")?;
            println!("Deriving keys (this takes a few seconds)...");
            s.change_master_password(old.as_bytes(), new.as_bytes()).map_err(wrong_pw)?;
            println!("Master password changed.");
            if app.master_password_changed(s, new.as_bytes())? {
                println!("This device now unlocks with the new master password.");
            }
        }
        Cmd::Audit { breaches } => audit_cmd(s, breaches)?,
        Cmd::Read { reference } => {
            let r = inject::Reference::parse(&reference)?;
            println!("{}", state(s)?.resolve_ref(&r, now_secs())?.as_str());
        }
        Cmd::Ref { item, field } => {
            let st = state(s)?;
            let id = st.resolve_item(&item, false)?;
            let name = field.as_deref().unwrap_or("password");
            let key = st.field_key(&id, name)?;
            if st.item(&id)?.field(&key).is_none() {
                bail!("{item:?} has no field {name:?}");
            }
            println!("{}", st.reference(&id, &key)?);
        }
        Cmd::Autofill { item, matching, pattern } => {
            let id = state(s)?.resolve_item(&item, false)?;
            if let Some(m) = matching {
                use rootvault_core::autofill::RuleChoice;
                let choice = RuleChoice::parse(&m).ok_or_else(|| anyhow!("unknown rule {m:?}: use domain, host, exact, prefix, regex or never"))?;
                if pattern.is_some() && !choice.takes_pattern() {
                    bail!("--pattern goes with exact, prefix or regex");
                }
                let pattern = pattern.unwrap_or_default();
                s.edit(|st, c| st.set_rule_choice(c, &id, choice, &pattern))?;
            }
            println!("{}", rootvault_core::autofill::describe(state(s)?.item(&id)?));
        }
        Cmd::Inject { input, output, force } => {
            let text = match &input {
                Some(p) => std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
                None => std::io::read_to_string(std::io::stdin())?,
            };
            let st = state(s)?;
            let now = now_secs();
            let out = inject::render(&text, &mut |r| st.resolve_ref(r, now))?;
            match output {
                Some(p) => {
                    let temp = output_temp(&p)?;
                    persist_output(temp, &p, out.as_bytes(), force).map_err(|e| match e.kind() {
                        std::io::ErrorKind::AlreadyExists if !force => anyhow!("{} exists; use --force to replace it", p.display()),
                        _ => anyhow::Error::new(e).context(format!("writing {}", p.display())),
                    })?;
                    eprintln!("Wrote {} (readable by you only). It holds secrets in plain text.", p.display());
                }
                None => {
                    use std::io::Write;
                    std::io::stdout().write_all(out.as_bytes())?;
                }
            }
        }
        Cmd::Run { env_file, env, command } => run_cmd(s, env_file, env, command)?,
        Cmd::Export { query, tag, format, output } => export_cmd(s, query, tag, format, output)?,
        Cmd::Import { file } => {
            let bytes = Zeroizing::new(std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?);
            let pass = if export::is_encrypted(&bytes) { Some(term::secret(Ask::Passphrase, "Passphrase of the export: ")?) } else { None };
            let (f, source) = export::read(&bytes, pass.as_ref().map(|p| p.as_bytes())).map_err(|e| match e {
                Error::WrongPassword => anyhow!("wrong passphrase"),
                e => e.into(),
            })?;
            println!("Read {} item(s) from a {}.", f.items.len(), source.name());
            let r = s.import(&f)?;
            println!("Added {} item(s); skipped {} already in the vault.", r.added, r.duplicates);
            if r.new_tags + r.new_types > 0 {
                println!("New: {} tag(s), {} item type(s).", r.new_tags, r.new_types);
            }
            if r.adjusted > 0 {
                println!("{} value(s) could not be stored as given (e.g. an invalid one-time code) and became text fields.", r.adjusted);
            }
        }
        Cmd::Templates | Cmd::Template(TemplateCmd::List) => {
            for t in state(s)?.all_templates() {
                let fields: Vec<String> = t.fields.iter().map(|f| format!("{} ({})", f.label, f.kind.as_str())).collect();
                let kind = if t.builtin { "built-in" } else { "custom" };
                let unchecked = if t.check_passwords { "" } else { "  [passwords not checked]" };
                println!("{:<15} {:<8} {}{unchecked}", t.name, kind, fields.join(", "));
            }
        }
        Cmd::Template(TemplateCmd::Add { name, fields, no_password_check }) => {
            let mut defs = Vec::new();
            for f in &fields {
                let (label, kind) = match f.rsplit_once(':') {
                    Some((l, k)) => (l, FieldKind::parse(k.trim()).ok_or_else(|| anyhow!("unknown field kind {k:?}"))?),
                    None => (f.as_str(), FieldKind::Text),
                };
                defs.push((None, label.to_string(), kind));
            }
            s.edit(|st, c| {
                let id = st.add_template(c, &name, &defs)?;
                st.set_type_check(c, &id, !no_password_check)
            })?;
            println!("Item type {name:?} created. Add items with: rootvault add {name:?} <title>");
        }
        Cmd::Template(TemplateCmd::Check { name, on }) => {
            let t = state(s)?.resolve_template(&name)?;
            s.edit(|st, c| st.set_type_check(c, &t.id, on))?;
            println!("The audit {} the passwords of {:?} items.", if on { "checks" } else { "no longer checks" }, t.name);
        }
        Cmd::Template(TemplateCmd::Export { names, output }) => {
            let st = state(s)?;
            let ids: Vec<String> = if names.is_empty() {
                st.all_templates().into_iter().filter(|t| !t.builtin).map(|t| t.id).collect()
            } else {
                names.iter().map(|n| st.resolve_template(n).map(|t| t.id)).collect::<rootvault_core::Result<_>>()?
            };
            if ids.is_empty() {
                bail!("you have no item types of your own; name a built-in one to export it");
            }
            let json = st.share_types(&ids.iter().map(String::as_str).collect::<Vec<_>>())?.to_json();
            match output {
                None => print!("{json}"),
                Some(path) => {
                    use std::io::Write;
                    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).map_err(|e| match e.kind() {
                        std::io::ErrorKind::AlreadyExists => anyhow!("{} exists; choose another name", path.display()),
                        _ => anyhow!("writing {}: {e}", path.display()),
                    })?;
                    f.write_all(json.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
                    eprintln!("{} item type(s) written to {}.", ids.len(), path.display());
                }
            }
        }
        Cmd::Template(TemplateCmd::Import { file }) => {
            let bytes = if file.as_os_str() == "-" {
                let mut b = Vec::new();
                std::io::Read::read_to_end(&mut std::io::stdin(), &mut b)?;
                b
            } else {
                std::fs::read(&file).with_context(|| format!("reading {}", file.display()))?
            };
            let shared = rootvault_core::templates::parse_shared(&bytes)?;
            let r = s.edit(|st, c| st.import_types(c, &shared))?;
            println!("{}", r.summary());
        }
        Cmd::Template(TemplateCmd::Rm { name }) => {
            let id = state(s)?.resolve_template(&name)?.id;
            s.edit(|st, c| st.remove_template(c, &id))?;
            println!("Removed. Existing items of this type keep their fields.");
        }
        Cmd::SshKeygen { title, passphrase, comment, tags } => {
            let passphrase = if passphrase { term::new_secret(Ask::Passphrase, "Passphrase for the private key: ")? } else { Zeroizing::default() };
            let key = ssh::generate_ed25519(comment.as_deref().unwrap_or(&title), &passphrase)?;
            let tags: Option<Vec<String>> = tags.map(|t| t.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect());
            let id = s.edit(|st, c| {
                let id = st.add_item(c, "ssh_key", &title)?;
                st.set_value(c, &id, "private_key", &key.private_key, None)?;
                st.set_value(c, &id, "public_key", &key.public_key, None)?;
                st.set_value(c, &id, "fingerprint", &key.fingerprint, None)?;
                if !passphrase.is_empty() {
                    st.set_value(c, &id, "passphrase", &passphrase, None)?;
                }
                if let Some(t) = &tags {
                    st.set_item_tags(c, &id, t)?;
                }
                Ok(id)
            })?;
            s.record_generated("ssh", &key.public_key)?;
            println!("{}", key.public_key);
            eprintln!("Stored as {:?} ({}), fingerprint {}.", title, short(&id), key.fingerprint);
        }
        Cmd::Store(StoreCmd::Show) => {
            let spec = s.store_spec();
            let kind = spec.kind().map(|k| k.label()).unwrap_or("unknown");
            println!("Store:   {} ({kind})", spec.locator);
            match &spec.auth {
                Some(StoreAuth::Basic { user, .. }) => println!("Login:   user {user:?} (password kept on this device)"),
                Some(StoreAuth::S3 { access_key, .. }) => println!("Login:   access key {access_key:?} (secret kept on this device)"),
                Some(StoreAuth::Ssh { host_key, .. }) => println!(
                    "Login:   SSH password (kept on this device), host key {}",
                    store::ssh_fingerprint(host_key).unwrap_or_else(|e| e.to_string())
                ),
                None => {}
            }
            match s.sync() {
                Ok(_) => println!("Status:  reachable"),
                Err(e) => println!("Status:  {e}"),
            }
        }
        Cmd::Store(StoreCmd::Set { store, user }) => {
            let spec = store_spec(&store, user)?;
            let same = spec.locator == s.store_path();
            println!("{}", if same { "Checking the new login..." } else { "Moving the vault (this can take a while)..." });
            let r = s.relocate(&spec)?;
            report(s, &r.report)?;
            if same {
                println!("Login updated for {}.", spec.locator);
            } else {
                if r.created {
                    println!("Set up a new vault store at {}.", spec.locator);
                }
                if r.old_reachable {
                    println!("Copied {} file(s) from the old store.", r.copied);
                } else {
                    println!("The old store was not reachable; this device's copy of the vault was written instead.");
                }
                println!("This device now uses {}. Run `rootvault store set` on the other devices too.", spec.locator);
            }
        }
        Cmd::Setup | Cmd::Vault(_) | Cmd::Generate(_) | Cmd::Unlock { .. } | Cmd::Store(StoreCmd::Test { .. }) | Cmd::Travel(_) | Cmd::Gui | Cmd::Lock => unreachable!(),
    }
    Ok(())
}

fn wrong_pw(e: Error) -> anyhow::Error {
    match e {
        Error::WrongPassword => anyhow!("wrong master password"),
        e => e.into(),
    }
}

/// Turn a store location into a spec, asking for credentials where the kind needs them.
fn store_spec(input: &str, user: Option<String>) -> Result<StoreSpec> {
    if let Some(rest) = input.trim().strip_prefix("nextcloud://") {
        return nextcloud_spec(rest);
    }
    let spec = StoreSpec::parse(input, None)?;
    let kind = spec.kind()?;
    let Some((first, second)) = kind.auth_labels() else { return Ok(spec) };
    let env = |names: &[&str]| names.iter().find_map(|n| std::env::var(n).ok().filter(|v| !v.is_empty()));
    let (user_env, secret_env): (&[&str], &[&str]) = match kind {
        StoreKind::S3 => (&["ROOTVAULT_STORE_USER", "AWS_ACCESS_KEY_ID"], &["ROOTVAULT_STORE_SECRET", "AWS_SECRET_ACCESS_KEY"]),
        _ => (&["ROOTVAULT_STORE_USER"], &["ROOTVAULT_STORE_SECRET"]),
    };
    let user = match user.or_else(|| env(user_env)) {
        Some(u) => u,
        None => term::line(&format!("{first}: "))?.trim().to_string(),
    };
    if user.is_empty() {
        bail!("{} is needed for this store", first.to_lowercase());
    }
    let secret = match env(secret_env) {
        Some(v) => Zeroizing::new(v),
        None => Zeroizing::new(rpassword::prompt_password(format!("{second}: "))?),
    };
    let mut auth = kind.auth(&user, &secret);
    if let (Some(StoreAuth::S3 { session_token, .. }), Ok(t)) = (auth.as_mut(), std::env::var("AWS_SESSION_TOKEN")) {
        *session_token = Some(t);
    }
    Ok(StoreSpec { auth, ..spec })
}

/// `nextcloud://host[:port][/path-of-the-server]/FOLDER`: Login Flow v2 in the browser.
fn nextcloud_spec(rest: &str) -> Result<StoreSpec> {
    let (server, folder) = match rest.split_once('/') {
        Some((h, f)) => (h.to_string(), f.trim_matches('/').to_string()),
        None => (rest.to_string(), String::new()),
    };
    if folder.is_empty() {
        bail!("name the folder for the vault store: nextcloud://{server}/FOLDER (e.g. Rootvault/Personal)");
    }
    let login = store::nextcloud_login_start(&server)?;
    println!("Open this address in a browser, log in and grant access to Rootvault:\n\n    {}\n", login.login_url);
    println!("Waiting for the approval (Ctrl+C to cancel)...");
    let start = Instant::now();
    loop {
        if let Some(account) = store::nextcloud_login_poll(&login)? {
            println!("Logged in as {:?}; this device got its own app password.", account.login_name);
            return Ok(account.spec(&folder)?);
        }
        if start.elapsed() > Duration::from_secs(20 * 60) {
            bail!("the login was not approved within 20 minutes");
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn store_test(input: &str, user: Option<String>) -> Result<()> {
    let spec = store_spec(input, user)?;
    match Store::open(&spec) {
        Ok(store) => {
            let blocks = store.block_names()?;
            let snaps = store.snapshot_ids()?.0.len();
            match blocks.iter().map(|(h, _)| *h).max() {
                Some(h) => println!("{}: a vault store (chain height {h}, {snaps} snapshot(s)).", spec.locator),
                None => println!("{}: a vault store without blocks (damaged or still being set up).", spec.locator),
            }
        }
        Err(Error::NotFound(_)) => println!(
            "{}: reachable, but no vault store here. `rootvault vault create` can set one up if the location is empty.",
            spec.locator
        ),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn status(app: &App, s: &Session) -> Result<()> {
    println!("Vault:   {} ({})", s.name(), s.vault_id());
    println!("Store:   {}", s.store_path());
    println!("Device:  {} ({})", s.device_name(), s.device_id().short());
    println!("Status:  {:?}{}", s.status(), if s.is_read_only() { ", read-only" } else { "" });
    if let Some(h) = s.height() {
        println!("Chain:   height {h}, latest block {}", s.latest_block().unwrap().short());
    }
    println!("Heads:   {}", s.heads().len());
    if let Some(st) = s.state() {
        println!("Items:   {} ({} in trash)", st.search("", false).len(), st.search("", true).len());
    }
    let alerts = s.alerts().len();
    if alerts > 0 {
        println!("Alerts:  {alerts} (see `rootvault alerts`)");
    }
    let tpm = if app.is_tpm_bound() {
        "bound to the TPM".to_string()
    } else {
        match tpm::probe() {
            Access::Ready => "not bound (a TPM is available: rootvault unlock --tpm)".into(),
            Access::NoPermission { group, .. } => format!("not bound (a TPM exists; join the group {group:?} to use it)"),
            Access::NotBuilt => "not bound (this build has no TPM support)".into(),
            Access::Absent => "not bound (no TPM on this device)".into(),
            Access::Error(e) => format!("not bound (TPM error: {e})"),
        }
    };
    println!("Keystore: {tpm}");
    let unlock = match app.unlock_link()? {
        UnlockLink::Vault { local_id, .. } if local_id == s.local_id() => {
            if app.unlock_link_outdated(s)? { "the OLD master password of this vault (changed elsewhere)" } else { "the master password of this vault" }
        }
        UnlockLink::Vault { .. } => "the master password of another vault",
        UnlockLink::Pending => "the master password of the next vault you create or join",
        UnlockLink::Separate => "a separate unlock secret",
    };
    println!("Unlock:   {unlock}");
    Ok(())
}

fn print_line(st: &VaultState, id: &str, item: &Item) {
    let tags: Vec<&str> = item.tags.val.iter().filter_map(|t| st.tag_name(t)).collect();
    let user = item.public_login_name().unwrap_or_default();
    let mut flags = String::new();
    if item.archived.val {
        flags.push_str(" [archived]");
    }
    if item.has_open_conflict() {
        flags.push_str(" [conflict auto-resolved]");
    }
    if let Some(d) = rootvault_core::gc::trash_days_left(item, rootvault_core::hlc::now_millis()) {
        flags.push_str(&format!(" [deleted for good {}]", rootvault_core::gc::trash_days_text(d)));
    }
    let tags = if tags.is_empty() { String::new() } else { format!(" #{}", tags.join(" #")) };
    let kind: String = st.template_name(&item.template).chars().take(13).collect();
    println!("{}  {kind:<13} {:<28} {:<24}{tags}{flags}", short(id), item.title.val, user);
}

fn show(st: &VaultState, id: &str, reveal: bool) -> Result<()> {
    let item = st.item(id)?;
    let tname = st.template_name(&item.template);
    println!("{}  ({tname}, {})", item.title.val, short(id));
    if item.is_trashed() {
        println!("  [in trash]");
    }
    if item.archived.val {
        println!("  [archived]");
    }
    if item.has_open_conflict() {
        println!("  [conflict auto-resolved — see `rootvault history`, clear with `rootvault ack`]");
    }
    let tags: Vec<&str> = item.tags.val.iter().filter_map(|t| st.tag_name(t)).collect();
    if !tags.is_empty() {
        println!("  Tags: {}", tags.join(", "));
    }
    for (key, f) in item.live_fields() {
        if f.value.is_empty() {
            continue;
        }
        let value = match f.kind {
            FieldKind::Totp => match Totp::parse(&f.value) {
                Ok(t) => {
                    let (code, left) = t.now();
                    if reveal { format!("{code} ({left} s)  secret: {}", f.value) } else { format!("{code} ({left} s)") }
                }
                Err(_) => "(invalid TOTP secret)".into(),
            },
            k if k.is_sensitive() && !reveal => "••••••••".into(),
            FieldKind::Multiline => f.value.trim_end().replace('\n', &format!("\n  {:<17}", "")),
            _ => f.value.clone(),
        };
        let custom = if key.starts_with("c_") { "  (custom)" } else { "" };
        println!("  {:<16} {value}{custom}", format!("{}:", f.label));
    }
    println!("  Created {}", term::fmt_time(item.created.millis()));
    Ok(())
}

fn history(st: &VaultState, id: &str, field: Option<&str>, reveal: bool) -> Result<()> {
    let item = st.item(id)?;
    // "title" means the title unless the item has a field of that name.
    let title_only = field.is_some_and(|f| eq_fold(f.trim(), "title") && !item.live_fields().iter().any(|(_, x)| eq_fold(&x.label, "title")));
    let keys: Vec<String> = match field {
        _ if title_only => Vec::new(),
        Some(f) => {
            let k = st.field_key(id, f)?;
            if !item.fields.contains_key(&k) {
                bail!("item has no field {f:?}");
            }
            vec![k]
        }
        None => item.fields.keys().cloned().collect(),
    };
    if field.is_none() || title_only {
        println!("Title:");
        println!("  {}  {}", term::fmt_time(item.title.hlc.millis()), item.title.val);
        for h in &item.title.hist {
            println!("  {}  {}{}", term::fmt_time(h.hlc.millis()), h.val, if h.c { "  (lost a concurrent edit)" } else { "" });
        }
    }
    for k in keys {
        let Some(r) = item.fields.get(&k) else { continue };
        let label = r.val.as_ref().map(|f| f.label.clone()).or_else(|| r.hist.iter().find_map(|h| h.val.as_ref().map(|f| f.label.clone()))).unwrap_or(k.clone());
        println!("{label}:");
        let fmt = |v: &rootvault_core::model::Opt<rootvault_core::model::Field>| match v.as_ref() {
            Some(f) if f.kind.is_sensitive() && !reveal => "••••••••".into(),
            Some(f) => f.value.clone(),
            None => "(removed)".into(),
        };
        println!("  {}  {}", term::fmt_time(r.hlc.millis()), fmt(&r.val));
        for h in &r.hist {
            println!("  {}  {}{}", term::fmt_time(h.hlc.millis()), fmt(&h.val), if h.c { "  (lost a concurrent edit)" } else { "" });
        }
    }
    Ok(())
}

fn field_value(st: &VaultState, id: &str, field: Option<&str>) -> Result<zeroize::Zeroizing<String>> {
    let item = st.item(id)?;
    let name = field.unwrap_or("password");
    let key = st.field_key(id, name)?;
    let f = item.field(&key).ok_or_else(|| anyhow!("item has no field {name:?}"))?;
    if f.kind == FieldKind::Totp {
        return Ok(zeroize::Zeroizing::new(Totp::parse(&f.value)?.now().0));
    }
    Ok(zeroize::Zeroizing::new(f.value.clone()))
}

fn copy(value: &str, seconds: u64) -> Result<()> {
    let mut cb = arboard::Clipboard::new().map_err(|e| anyhow!("clipboard unavailable: {e}"))?;
    eprintln!("Copied. The clipboard is cleared in {seconds} s (Ctrl+C keeps it until another copy).");
    let deadline = Instant::now() + Duration::from_secs(seconds);
    #[cfg(target_os = "linux")]
    {
        use arboard::SetExtLinux;
        cb.set().exclude_from_history().wait_until(deadline).text(value.to_string())?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        #[cfg(windows)]
        use arboard::SetExtWindows;
        #[cfg(windows)]
        let set = cb.set().exclude_from_monitoring();
        #[cfg(not(windows))]
        let set = cb.set();
        set.text(value.to_string())?;
        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
    }
    if cb.get_text().map(|t| t == value).unwrap_or(false) {
        cb.clear()?;
        eprintln!("Clipboard cleared.");
    }
    Ok(())
}

fn parse_tags(f: &FieldArgs) -> Option<Vec<String>> {
    f.tags.as_ref().map(|t| t.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
}

type FieldValues = Vec<(String, String, Option<FieldKind>)>;

/// What `--generate` fills a field with: the default preset, or the generator's defaults.
fn default_spec(st: &VaultState) -> GenSpec {
    st.default_preset().map(|p| p.spec.clone()).unwrap_or_else(|| GenSpec::Password(PasswordOptions::default()))
}

fn collect_fields(f: &FieldArgs, spec: &GenSpec) -> Result<FieldValues> {
    let mut out = Vec::new();
    for s in &f.set {
        let (k, v) = s.split_once('=').ok_or_else(|| anyhow!("--set expects NAME=VALUE"))?;
        out.push((k.to_string(), v.replace("\\n", "\n"), None));
    }
    for s in &f.secret {
        let (k, v) = match s.split_once('=') {
            Some((k, v)) => (k.to_string(), v.to_string()),
            None => (s.clone(), term::secret(Ask::Value, &format!("{s}: "))?.to_string()),
        };
        out.push((k, v, Some(FieldKind::Secret)));
    }
    for k in &f.generate {
        let g = spec.generate()?;
        out.push((k.clone(), g.value.to_string(), Some(FieldKind::Secret)));
    }
    for s in &f.kind {
        let (k, kind) = s.split_once('=').ok_or_else(|| anyhow!("--kind expects NAME=KIND"))?;
        let kind = FieldKind::parse(kind.trim()).ok_or_else(|| anyhow!("unknown field kind {kind:?}"))?;
        match out.iter_mut().find(|(name, ..)| name == k) {
            Some(entry) => entry.2 = Some(kind),
            None => bail!("--kind {k}: set the field's value with --set or --secret as well"),
        }
    }
    Ok(out)
}

fn tag_cmd(s: &mut Session, t: TagCmd) -> Result<()> {
    match t {
        TagCmd::List => {
            let st = state(s)?;
            for (id, tag) in st.live_tags() {
                let n = st.search("", false).iter().filter(|(_, i)| i.tags.val.iter().any(|x| x == id)).count();
                println!("{:<20} {:<10} {n} item(s)", tag.name, tag.color);
            }
        }
        TagCmd::Add { name, color } => {
            s.edit(|st, c| {
                let color = color.clone().unwrap_or_else(|| st.next_tag_color().to_string());
                st.add_tag(c, &name, &color)
            })?;
            println!("Tag {:?} added.", name.trim());
        }
        TagCmd::Rename { name, new_name } => {
            s.edit(|st, c| st.update_tag(c, &name, Some(&new_name), None))?;
            println!("Tag renamed to {:?}.", new_name.trim());
        }
        TagCmd::Color { name, color } => {
            s.edit(|st, c| st.update_tag(c, &name, None, Some(&color)))?;
            println!("Color of {name:?} set to {color}.");
        }
        TagCmd::Rm { name } => {
            s.edit(|st, c| st.remove_tag(c, &name))?;
            println!("Tag {name:?} removed.");
        }
    }
    Ok(())
}

fn device_cmd(s: &mut Session, d: DeviceCmd) -> Result<()> {
    match d {
        DeviceCmd::List => {
            let me = s.device_id();
            let papers = s.papers()?;
            for m in s.members()? {
                println!(
                    "{}  {:<20} added {}{}{}",
                    m.id.short(),
                    m.name,
                    term::fmt_time(m.added),
                    if m.id == me { "  (this device)" } else { "" },
                    if papers.iter().any(|p| p.device == m.id) { "  (paper backup)" } else { "" }
                );
            }
        }
        DeviceCmd::Pending => {
            let reqs = s.pending_requests()?;
            if reqs.is_empty() {
                println!("No pending pairing requests.");
            }
            for r in reqs {
                println!("Request {} from {:?}{}", r.id.short(), r.name, if r.current { "" } else { " (outdated)" });
                for row in r.code.grid() {
                    println!("    {row}");
                }
                println!("    {}\n", r.code.letters);
            }
        }
        DeviceCmd::Approve { request } => {
            let reqs = s.pending_requests()?;
            let hits: Vec<_> = reqs.iter().filter(|r| r.id.to_hex().starts_with(&request) || eq_fold(&r.name, &request)).collect();
            let [r] = hits.as_slice() else { bail!("no single request matches {request:?}") };
            term::print_code(&format!("Request from {:?}. The new device must show exactly this code:", r.name), &r.code);
            if !term::confirm("Do both codes match?")? {
                bail!("not approved");
            }
            let pw = term::secret(Ask::Master, "Master password: ")?;
            println!("Signing the new block (this takes a few seconds)...");
            s.approve_request(&r.id, pw.as_bytes()).map_err(wrong_pw)?;
            println!("{:?} was added.", r.name);
        }
        DeviceCmd::ApproveFile { file, out } => {
            let bytes = std::fs::read(&file)?;
            let (req, code) = Session::inspect_request_file(&bytes)?;
            term::print_code(&format!("Request from {:?}. The new device must show exactly this code:", req.name), &code);
            if !term::confirm("Do both codes match?")? {
                bail!("not approved");
            }
            if out.symlink_metadata().is_ok() {
                bail!("{} exists; remove it or choose another path with --out", out.display());
            }
            let temp = output_temp(&out)?;
            let pw = term::secret(Ask::Master, "Master password: ")?;
            println!("Signing the new block (this takes a few seconds)...");
            let (signin, code2) = s.approve_request_file(&bytes, pw.as_bytes()).map_err(wrong_pw)?;
            persist_output(temp, &out, &signin, false).with_context(|| {
                format!("writing {} failed; retry approval with the same request file and a writable output path", out.display())
            })?;
            println!("{:?} was added. Transfer {} to the new device and run:", req.name, out.display());
            println!("    rootvault vault finish-file {}", out.display());
            term::print_code("The new device must then show this second code:", &code2);
        }
        DeviceCmd::Revoke { device } => {
            let id = find_device(s, &device)?;
            let name = s.members()?.into_iter().find(|m| m.id == id).map(|m| m.name).unwrap_or_default();
            if id == s.device_id() {
                println!("Warning: this revokes THIS device. Its vault data will be erased.");
            }
            println!("Revoking {name:?} protects data written from now on; it keeps what it already had.");
            if !term::confirm("Continue?")? {
                return Ok(());
            }
            let pw = term::secret(Ask::Master, "Master password: ")?;
            println!("Signing the new block (this takes a few seconds)...");
            s.revoke(&id, pw.as_bytes()).map_err(wrong_pw)?;
            println!("{name:?} was revoked.");
        }
    }
    Ok(())
}

fn fork_cmd(app: &mut App, s: &mut Session, f: ForkCmd) -> Result<()> {
    let Some((height, branches)) = s.fork_branches()? else {
        if !matches!(f, ForkCmd::Show) {
            bail!("there is no chain fork to resolve");
        }
        println!("There is no chain fork.");
        return Ok(());
    };
    match f {
        ForkCmd::Show => {
            println!("Chain fork at height {height}. Two blocks were written concurrently, which only");
            println!("happens if the master password was used twice at once — or by an attacker.\n");
            for (i, b) in branches.iter().enumerate() {
                println!("Branch {i}: block {}", b.hash.short());
                println!("  written by {} at {}", b.author, if b.time > 0 { term::fmt_time(b.time) } else { "?".into() });
                println!("  members: {}", b.members.join(", "));
                if b.blocks > 1 {
                    println!("  changes on this branch: {}", b.blocks);
                }
                if !b.member {
                    println!("  (this device is not a member of this branch)");
                }
            }
            println!("\nResolve with: rootvault fork keep <n> | fork merge | fork compromised");
        }
        ForkCmd::Keep { branch } => {
            if branch >= branches.len() {
                bail!("no branch {branch}");
            }
            let pw = term::secret(Ask::Master, &format!("Master password of branch {branch}: "))?;
            s.resolve_fork(ForkChoice::Keep(branch), pw.as_bytes(), None).map_err(wrong_pw)?;
            app.master_password_changed(s, pw.as_bytes())?;
            println!("Fork resolved.");
        }
        ForkCmd::Merge => {
            let pw = term::secret(Ask::Master, "Master password (of the first branch this device belongs to): ")?;
            s.resolve_fork(ForkChoice::Merge, pw.as_bytes(), None).map_err(wrong_pw)?;
            app.master_password_changed(s, pw.as_bytes())?;
            println!("Fork resolved by merging (revocations win).");
        }
        ForkCmd::Compromised => {
            let pw = term::secret(Ask::Master, "Current master password: ")?;
            let new = term::new_secret(Ask::NewMaster, "New master password: ")?;
            s.resolve_fork(ForkChoice::Compromised, pw.as_bytes(), Some(new.as_bytes())).map_err(wrong_pw)?;
            app.master_password_changed(s, new.as_bytes())?;
            println!("Membership restored to before the fork; master password changed.");
        }
    }
    Ok(())
}

/// First 8 characters of an id (ids from other devices are not trusted to be long).
fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// `rootvault gui`: replace this process with the desktop app (on Windows: start it).
fn gui() -> Result<()> {
    use rootvault_core::desktop_app;
    let app = desktop_app::find().ok_or_else(|| anyhow!(desktop_app::NOT_INSTALLED))?;
    #[cfg(unix)]
    let err = std::os::unix::process::CommandExt::exec(&mut std::process::Command::new(&app));
    #[cfg(not(unix))]
    let Err(err) = desktop_app::start_detached(&app) else { return Ok(()) };
    Err(anyhow!("cannot start {}: {err}", app.display()))
}

/// `rootvault lock`: ask the running desktop app to lock through the standard
/// `org.freedesktop.Application.ActivateAction` call (both apps export the action `lock`).
#[cfg(target_os = "linux")]
fn lock_desktop_app() -> Result<()> {
    use rootvault_core::desktop_app::{APP_ID, OBJECT_PATH};
    use std::collections::HashMap;
    let conn = zbus::blocking::Connection::session().context("no D-Bus session bus")?;
    let running = zbus::blocking::fdo::DBusProxy::new(&conn)?.name_has_owner(APP_ID.try_into()?)?;
    if !running {
        return Ok(());
    }
    let params: Vec<zbus::zvariant::Value> = Vec::new();
    let platform: HashMap<&str, zbus::zvariant::Value> = HashMap::new();
    conn.call_method(Some(APP_ID), OBJECT_PATH, Some("org.freedesktop.Application"), "ActivateAction", &("lock", params, platform))
        .context("the desktop app did not accept the lock request")?;
    Ok(())
}

/// `rootvault lock`: there is no desktop app for this system yet, so none can run.
#[cfg(not(target_os = "linux"))]
fn lock_desktop_app() -> Result<()> {
    Ok(())
}
