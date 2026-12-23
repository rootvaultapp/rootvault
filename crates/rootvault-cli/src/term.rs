//! Terminal prompts and formatting.

use std::io::{BufRead, Write};

use anyhow::{Result, bail};
use rootvault_core::crypto::KdfProfile;
use rootvault_core::pairing::Code;
use zeroize::Zeroizing;

/// Debug builds only: `ROOTVAULT_INSECURE_TEST=1` switches to tiny Argon2 parameters and
/// reads secrets from `ROOTVAULT_TEST_*` variables, for scripted smoke tests.
pub fn test_mode() -> bool {
    cfg!(debug_assertions) && std::env::var_os("ROOTVAULT_INSECURE_TEST").is_some()
}

pub fn profile() -> KdfProfile {
    if test_mode() { KdfProfile::insecure_test() } else { KdfProfile::standard() }
}

#[derive(Clone, Copy)]
pub enum Ask {
    Unlock,
    Master,
    NewMaster,
    NewUnlock,
    Passphrase,
    Value,
}

impl Ask {
    fn env(self) -> &'static str {
        match self {
            Ask::Unlock => "ROOTVAULT_TEST_UNLOCK",
            Ask::Master => "ROOTVAULT_TEST_MASTER",
            Ask::NewMaster => "ROOTVAULT_TEST_NEW_MASTER",
            Ask::NewUnlock => "ROOTVAULT_TEST_NEW_UNLOCK",
            Ask::Passphrase => "ROOTVAULT_TEST_PASSPHRASE",
            Ask::Value => "ROOTVAULT_TEST_VALUE",
        }
    }
}

pub fn secret(kind: Ask, prompt: &str) -> Result<Zeroizing<String>> {
    if test_mode()
        && let Ok(v) = std::env::var(kind.env())
    {
        return Ok(Zeroizing::new(v));
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

/// Ask for a new secret twice.
pub fn new_secret(kind: Ask, prompt: &str) -> Result<Zeroizing<String>> {
    let a = secret(kind, prompt)?;
    if test_mode() {
        return Ok(a);
    }
    if a.is_empty() {
        bail!("the secret must not be empty");
    }
    let b = secret(kind, "Repeat: ")?;
    if a != b {
        bail!("the entries do not match");
    }
    Ok(a)
}

pub fn line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\n', '\r']).to_string())
}

pub fn confirm(question: &str) -> Result<bool> {
    if test_mode() {
        return Ok(true);
    }
    let a = line(&format!("{question} [y/N] "))?;
    Ok(matches!(a.trim().to_lowercase().as_str(), "y" | "yes"))
}

pub fn print_code(title: &str, code: &Code) {
    println!("\n{title}\n");
    for row in code.grid() {
        println!("    {row}");
    }
    println!("\n    {}\n", code.letters);
}

/// UTC timestamp for display (no time zone database needed).
pub fn fmt_time(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3600, rem % 3600 / 60)
}

#[cfg(test)]
mod tests {
    #[test]
    fn time_format() {
        assert_eq!(super::fmt_time(0), "1970-01-01 00:00 UTC");
        assert_eq!(super::fmt_time(1_731_150_000_000), "2024-11-09 11:00 UTC");
    }
}
