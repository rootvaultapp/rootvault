//! The generator for the phone: passwords, passphrases, usernames and email addresses,
//! the synced presets, the synced email preferences and the synced history of generated
//! values (README "Credential Generator"). Same rules as the desktop generator
//! (`rootvault-gnome/src/generator.rs`); the values come from `rootvault_core::generator`.

use rootvault_core::crypto::KdfProfile;
use rootvault_core::generator::{self as core_gen, ExactCounts, GenSpec, Generated, PassphraseOptions, PasswordOptions, UsernameOptions, UsernameStyle};
use rootvault_core::model::Prefs;
use rootvault_core::strength;
use rootvault_core::Error;

use crate::{invalid, Engine, R};

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct PasswordOpts {
    pub length: u32,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
    /// Sets that appear exactly this many times; the others at least once.
    pub exact: Exactly,
}

/// Exact counts per character set (`None`: at least once). Only for enabled sets.
#[derive(uniffi::Record, Clone, Debug, Default, PartialEq, Eq)]
pub struct Exactly {
    pub lower: Option<u32>,
    pub upper: Option<u32>,
    pub digits: Option<u32>,
    pub symbols: Option<u32>,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct PassphraseOpts {
    pub words: u32,
    pub separator: String,
    pub capitalize: bool,
    pub number: bool,
    pub short_words: bool,
}

#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct UsernameOpts {
    /// Two words and a number (`swiftotter417`); otherwise random letters and digits.
    pub memorable: bool,
    /// Length of a random username.
    pub length: u32,
    /// Random digits at the end (memorable only; 0: none).
    pub digits: u32,
    pub capitalize: bool,
}

/// What a preset stores.
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum GenSettings {
    Password { opts: PasswordOpts },
    Passphrase { opts: PassphraseOpts },
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct PresetView {
    pub name: String,
    /// E.g. "password, 20 chars, a-z A-Z 0-9 symbols".
    pub description: String,
    pub settings: GenSettings,
    /// The generator starts with this preset.
    pub is_default: bool,
}

/// One row of the cracking-time table: the hash and the average time on one consumer GPU
/// and in a 10,000-GPU datacenter.
#[derive(uniffi::Record, Clone, Debug)]
pub struct CrackRow {
    pub hash: String,
    pub consumer: String,
    pub datacenter: String,
}

/// How strong a value is.
#[derive(uniffi::Record, Clone, Debug)]
pub struct StrengthView {
    pub bits: f64,
    /// 0 (very weak) to 4 (very strong).
    pub score: u8,
    /// "very weak" … "very strong".
    pub label: String,
    /// What weakens a typed value most; only for values rated fair or below.
    pub warning: Option<String>,
    pub crack: Vec<CrackRow>,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct GeneratedValue {
    pub value: String,
    /// The generator's entropy; pass it back to [`password_strength`] after an edit.
    pub bits: f64,
    pub strength: StrengthView,
}

/// The user's addresses for the email generator, synced in the vault.
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct EmailPrefs {
    pub emails: Vec<String>,
    /// Domain with a catch-all mailbox (empty: none).
    pub catch_all: String,
}

#[derive(uniffi::Record, Clone, Debug)]
pub struct HistoryEntry {
    /// Identifies the entry for [`Engine::history_value`].
    pub id: String,
    /// "password", "passphrase", "username", "email" or "ssh".
    pub kind: String,
    /// Shown for usernames and email addresses; `None` for secrets, which cross into the
    /// app only when the user reveals or copies them ([`Engine::history_value`]).
    pub value: Option<String>,
    /// When it was generated (milliseconds since 1970).
    pub millis: u64,
}

fn secret_kind(kind: &str) -> bool {
    !matches!(kind, "username" | "email")
}

impl From<PasswordOpts> for PasswordOptions {
    fn from(o: PasswordOpts) -> Self {
        // The desktop generator also asks for one character of every chosen set.
        let n = |v: Option<u32>| v.map(|v| v as usize);
        PasswordOptions {
            length: o.length as usize,
            lower: o.lower,
            upper: o.upper,
            digits: o.digits,
            symbols: o.symbols,
            min_each: 1,
            avoid_ambiguous: o.avoid_ambiguous,
            exact: ExactCounts { lower: n(o.exact.lower), upper: n(o.exact.upper), digits: n(o.exact.digits), symbols: n(o.exact.symbols) },
        }
    }
}

impl From<&PasswordOptions> for PasswordOpts {
    fn from(o: &PasswordOptions) -> Self {
        PasswordOpts {
            length: u32::try_from(o.length).unwrap_or(u32::MAX),
            lower: o.lower,
            upper: o.upper,
            digits: o.digits,
            symbols: o.symbols,
            avoid_ambiguous: o.avoid_ambiguous,
            exact: {
                let n = |v: Option<usize>| v.map(|v| u32::try_from(v).unwrap_or(u32::MAX));
                let e = &o.exact;
                Exactly { lower: n(e.lower), upper: n(e.upper), digits: n(e.digits), symbols: n(e.symbols) }
            },
        }
    }
}

impl From<PassphraseOpts> for PassphraseOptions {
    fn from(o: PassphraseOpts) -> Self {
        PassphraseOptions { words: o.words as usize, separator: o.separator, capitalize: o.capitalize, number: o.number, short_words: o.short_words }
    }
}

impl From<&PassphraseOptions> for PassphraseOpts {
    fn from(o: &PassphraseOptions) -> Self {
        PassphraseOpts {
            words: u32::try_from(o.words).unwrap_or(u32::MAX),
            separator: o.separator.clone(),
            capitalize: o.capitalize,
            number: o.number,
            short_words: o.short_words,
        }
    }
}

impl From<GenSettings> for GenSpec {
    fn from(s: GenSettings) -> Self {
        match s {
            GenSettings::Password { opts } => GenSpec::Password(opts.into()),
            GenSettings::Passphrase { opts } => GenSpec::Passphrase(opts.into()),
        }
    }
}

impl From<&GenSpec> for GenSettings {
    fn from(s: &GenSpec) -> Self {
        match s {
            GenSpec::Password(o) => GenSettings::Password { opts: o.into() },
            GenSpec::Passphrase(o) => GenSettings::Passphrase { opts: o.into() },
        }
    }
}

fn strength_view(bits: f64, score: u8, warning: Option<String>) -> StrengthView {
    let table = strength::crack_table(bits, KdfProfile::standard().unlock);
    StrengthView {
        bits,
        score,
        label: strength::score_label(score).to_string(),
        warning,
        crack: table
            .rows
            .into_iter()
            .map(|(hash, t)| CrackRow { hash, consumer: strength::human_duration(t[0]), datacenter: strength::human_duration(t[1]) })
            .collect(),
    }
}

fn generated(g: Generated) -> GeneratedValue {
    let strength = strength_view(g.entropy_bits, strength::rating(g.entropy_bits), None);
    GeneratedValue { value: g.value.to_string(), bits: g.entropy_bits, strength }
}

/// The generator's default settings.
#[derive(uniffi::Record, Clone, Debug)]
pub struct GenDefaults {
    pub password: PasswordOpts,
    pub passphrase: PassphraseOpts,
    pub username: UsernameOpts,
}

/// A generated SSH key pair for the item form.
#[derive(uniffi::Record, Clone)]
pub struct SshKey {
    /// `-----BEGIN OPENSSH PRIVATE KEY-----` block.
    pub private_key: String,
    /// `ssh-ed25519 AAAA… comment`
    pub public_key: String,
    /// `SHA256:…` as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

#[uniffi::export]
pub fn generator_defaults() -> GenDefaults {
    let u = UsernameOptions::default();
    GenDefaults {
        password: (&PasswordOptions::default()).into(),
        passphrase: (&PassphraseOptions::default()).into(),
        username: UsernameOpts {
            memorable: u.style == UsernameStyle::Memorable,
            length: u32::try_from(u.length).unwrap_or(u32::MAX),
            digits: u32::try_from(u.digits).unwrap_or(u32::MAX),
            capitalize: u.capitalize,
        },
    }
}

/// The table's column names: hardware classes.
#[uniffi::export]
pub fn crack_columns() -> Vec<String> {
    vec![strength::CONSUMER.name.to_string(), strength::DATACENTER.name.to_string()]
}

#[uniffi::export]
pub fn generate_password(opts: PasswordOpts) -> R<GeneratedValue> {
    Ok(generated(core_gen::password(&opts.into())?))
}

#[uniffi::export]
pub fn generate_passphrase(opts: PassphraseOpts) -> R<GeneratedValue> {
    Ok(generated(core_gen::passphrase(&opts.into())?))
}

#[uniffi::export]
pub fn generate_with(settings: GenSettings) -> R<GeneratedValue> {
    Ok(generated(GenSpec::from(settings).generate()?))
}

#[uniffi::export]
pub fn generate_username(opts: UsernameOpts) -> R<GeneratedValue> {
    let o = UsernameOptions {
        capitalize: opts.capitalize,
        length: opts.length as usize,
        digits: opts.digits as usize,
        style: if opts.memorable { UsernameStyle::Memorable } else { UsernameStyle::Random },
    };
    Ok(generated(core_gen::username(&o)?))
}

/// `alice@example.com` + `GitHub` → `alice+github@example.com`.
#[uniffi::export]
pub fn plus_address(email: String, site: String) -> R<String> {
    Ok(core_gen::plus_address(&email, &site)?)
}

/// A random address at a catch-all domain.
#[uniffi::export]
pub fn catch_all_address(domain: String) -> R<String> {
    Ok(core_gen::catch_all(&domain)?.value.to_string())
}

/// The site name of a web address, for plus addresses: `login.example.co.uk` → `example`.
#[uniffi::export]
pub fn site_label(url: String) -> Option<String> {
    core_gen::site_label(&url)
}

/// Strength of a value in a password field. `origin` and `origin_bits`: the generated
/// value it came from and its entropy, so an edit changes the figure only by what it
/// changes; `inputs`: the username, email and title, which an attacker may know.
#[uniffi::export]
pub fn password_strength(value: String, origin: Option<String>, origin_bits: Option<f64>, inputs: Vec<String>) -> StrengthView {
    let value = zeroize::Zeroizing::new(value);
    let origin = origin.map(zeroize::Zeroizing::new);
    let inputs: Vec<&str> = inputs.iter().map(String::as_str).filter(|s| !s.trim().is_empty()).collect();
    let generated = origin.as_ref().zip(origin_bits).map(|(o, b)| (o.as_str(), b));
    let e = strength::estimate(&value, generated, &inputs);
    strength_view(e.bits, e.score, e.warning)
}

/// How a new master password or device passphrase holds up, for the one-time warning
/// when a weak one is chosen.
#[derive(uniffi::Record, Clone, Debug)]
pub struct MasterCheck {
    /// "very weak" … "very strong" (the same scale as item passwords).
    pub label: String,
    pub bits: f64,
    /// A 10,000-GPU datacenter guesses it within a year through Argon2id.
    pub weak: bool,
    /// That datacenter's average time, e.g. "3 minutes".
    pub crack: String,
    /// What weakens it most, e.g. "This is a commonly used password."
    pub warning: Option<String>,
}

/// Rate a master password or passphrase the user is about to choose. Nothing is refused:
/// the apps warn once when `weak` is set.
#[uniffi::export]
pub fn master_password_check(value: String) -> MasterCheck {
    let value = zeroize::Zeroizing::new(value);
    let kdf = KdfProfile::standard().unlock;
    let e = strength::estimate(&value, None, &[]);
    MasterCheck {
        label: strength::score_label(e.score).to_string(),
        bits: e.bits,
        weak: strength::weak_master(e.bits, kdf),
        crack: strength::human_duration(strength::master_crack_seconds(e.bits, kdf)),
        warning: e.warning,
    }
}

#[uniffi::export]
impl Engine {
    /// The vault's presets, by name.
    pub fn generator_presets(&self) -> R<Vec<PresetView>> {
        self.call(|c| {
            let st = c.state()?;
            Ok(st
                .live_presets()
                .into_iter()
                .map(|(_, p)| PresetView { name: p.name.clone(), description: p.spec.describe(), settings: (&p.spec).into(), is_default: p.default })
                .collect())
        })?
    }

    /// The settings the generator starts with: the default preset's, if there is one.
    pub fn default_preset(&self) -> R<Option<GenSettings>> {
        self.call(|c| Ok(c.state()?.default_preset().map(|p| (&p.spec).into())))?
    }

    /// Make the named preset the default (`None`: no default any more).
    pub fn set_default_preset(&self, name: Option<String>) -> R<()> {
        self.call(move |c| Ok(c.session()?.edit(|st, clk| st.set_default_preset(clk, name.as_deref()))?))?
    }

    /// Save the settings as a preset; one with the same name is replaced.
    pub fn save_preset(&self, name: String, settings: GenSettings) -> R<()> {
        self.call(move |c| {
            c.session()?.edit(|st, clk| st.save_preset(clk, &name, settings.into()))?;
            Ok(())
        })?
    }

    pub fn remove_preset(&self, name: String) -> R<()> {
        self.call(move |c| Ok(c.session()?.edit(|st, clk| st.remove_preset(clk, &name))?))?
    }

    pub fn email_prefs(&self) -> R<EmailPrefs> {
        self.call(|c| {
            let p = &c.state()?.prefs.val;
            Ok(EmailPrefs { emails: p.emails.clone(), catch_all: p.catch_all.clone() })
        })?
    }

    /// Save the user's addresses; blanks are dropped, a leading `@` of the domain too.
    pub fn set_email_prefs(&self, prefs: EmailPrefs) -> R<EmailPrefs> {
        self.call(move |c| {
            let p = Prefs {
                catch_all: prefs.catch_all.trim().trim_start_matches('@').to_string(),
                emails: prefs.emails.iter().map(|e| e.trim().to_string()).filter(|e| !e.is_empty()).collect(),
            };
            let saved = EmailPrefs { emails: p.emails.clone(), catch_all: p.catch_all.clone() };
            c.session()?.edit(|st, clk| st.set_prefs(clk, p))?;
            Ok(saved)
        })?
    }

    /// The usernames used most often in the vault, most frequent first.
    pub fn frequent_usernames(&self) -> R<Vec<String>> {
        self.call(|c| Ok(c.state()?.frequent_values("username", 8)))?
    }

    /// Values generated lately on any device of the vault, newest first.
    pub fn generator_history(&self) -> R<Vec<HistoryEntry>> {
        self.call(|c| {
            let s = c.session.as_ref().ok_or_else(|| invalid("no vault is open"))?;
            Ok(s.generator_history()
                .iter()
                .map(|e| HistoryEntry {
                    id: entry_id(e),
                    kind: e.kind.clone(),
                    value: (!secret_kind(&e.kind)).then(|| e.value.clone()),
                    millis: e.hlc.millis(),
                })
                .collect())
        })?
    }

    /// The value of a history entry, to reveal or copy it.
    pub fn history_value(&self, id: String) -> R<String> {
        self.call(move |c| {
            let s = c.session.as_ref().ok_or_else(|| invalid("no vault is open"))?;
            s.generator_history()
                .iter()
                .find(|e| entry_id(e) == id)
                .map(|e| e.value.clone())
                .ok_or_else(|| Error::NotFound("history entry".into()).into())
        })?
    }

    /// Remember a value the user copied or used. A read-only vault skips it silently.
    pub fn record_generated(&self, kind: String, value: String) -> R<()> {
        let value = zeroize::Zeroizing::new(value);
        self.call(move |c| Ok(c.session()?.record_generated(&kind, &value)?))?
    }

    /// A new Ed25519 key pair for an SSH key item, in OpenSSH format, as the desktop
    /// apps make it. The comment usually names the key (the item title). The private key
    /// is encrypted with `passphrase` (the form's, empty for none). The public key goes
    /// into the generator history.
    pub fn generate_ssh_key(&self, comment: String, passphrase: String) -> R<SshKey> {
        let passphrase = zeroize::Zeroizing::new(passphrase);
        let comment = comment.trim();
        let k = rootvault_core::ssh::generate_ed25519(if comment.is_empty() { "rootvault" } else { comment }, &passphrase)?;
        self.call(move |c| {
            c.session()?.record_generated("ssh", &k.public_key)?;
            Ok(SshKey { private_key: k.private_key.to_string(), public_key: k.public_key, fingerprint: k.fingerprint })
        })?
    }

    /// Clear the history on every device of the vault.
    pub fn clear_generator_history(&self) -> R<()> {
        self.call(|c| Ok(c.session()?.clear_generator_history()?))?
    }
}

fn entry_id(e: &rootvault_core::model::GenEntry) -> String {
    let node: String = e.hlc.node.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{node}", e.hlc.wall, e.hlc.counter)
}

