//! Exit codes and basic flows of the `rootvault` binary in test mode (debug build).

use std::path::Path;
use std::process::{Child, Command, Output};

struct TestServer(Child);

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run(home: &Path, args: &[&str]) -> Output {
    run_env(home, args, &[])
}

fn run_env(home: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rootvault"))
        .args(args)
        .env_clear()
        // Windows needs it to load its network library.
        .envs(std::env::var_os("SystemRoot").map(|r| ("SystemRoot", r)))
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_RUNTIME_DIR", home.join("run"))
        .env("ROOTVAULT_HOME", home.join("rootvault"))
        .env("ROOTVAULT_INSECURE_TEST", "1")
        .env("ROOTVAULT_TEST_UNLOCK", "unlock secret for tests")
        .env("ROOTVAULT_TEST_MASTER", "master password for tests 1")
        .env("ROOTVAULT_TEST_NEW_MASTER", "master password for tests 1")
        .env("ROOTVAULT_TEST_VALUE", "value")
        .envs(env.iter().copied())
        .output()
        .expect("run rootvault")
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exit code")
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let store = home.join("store");

    let o = run(home, &["list"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(text(&o).contains("rootvault setup"), "{}", text(&o));

    let o = run(home, &["setup"]);
    assert_eq!(code(&o), 0, "{}", text(&o));

    let store_arg = store.to_str().unwrap();
    let o = run(home, &["vault", "create", store_arg, "--name", "Test", "--device", "Laptop"]);
    assert_eq!(code(&o), 0, "{}", text(&o));

    let o = run(home, &["add", "login", "Example", "--set", "username=alice", "--set", "password=hunter2"]);
    assert_eq!(code(&o), 0, "{}", text(&o));

    let o = run(home, &["add", "login", "Hidden identity", "--secret", "username=private-user", "--secret", "email=private-mail"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = run(home, &["list", "Hidden identity"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Hidden identity"));
    assert!(!text(&o).contains("private-user") && !text(&o).contains("private-mail"));

    let o = run(home, &["list", "private-user"]);
    assert!(!text(&o).contains("Hidden identity"));
    // Without a title the URL's host names the item; `--type` filters the list.
    let o = run(home, &["add", "login", "--set", "url=https://www.github.com/login"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = run(home, &["add", "note", "Github notes"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = run(home, &["add", "note"]);
    assert_eq!(code(&o), 1, "no title and no URL: {}", text(&o));
    let o = run(home, &["list", "--type", "login", "git"]);
    assert!(text(&o).contains("github.com") && !text(&o).contains("Github notes"), "{}", text(&o));
    let o = run(home, &["list", "type:note"]);
    assert!(!text(&o).contains("github.com") && text(&o).contains("Github notes"), "{}", text(&o));

    let o = run(home, &["get", "Example"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "hunter2");

    let o = run(home, &["show", "Example"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(!text(&o).contains("hunter2") && text(&o).contains("••••"), "show must mask secrets: {}", text(&o));
    let o = run(home, &["show", "Example", "--reveal"]);
    assert!(text(&o).contains("hunter2"), "{}", text(&o));

    let o = run(home, &["history", "Example", "password"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(!text(&o).contains("hunter2") && text(&o).contains("••••"), "history must mask secrets: {}", text(&o));
    assert!(!text(&o).contains("Title:"), "only the asked field: {}", text(&o));
    let o = run(home, &["history", "Example", "password", "--reveal"]);
    assert!(text(&o).contains("hunter2"), "{}", text(&o));
    let o = run(home, &["history", "Example", "title"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Title:") && !text(&o).contains("Password"), "{}", text(&o));

    // Restore and ack only act when there is something to do.
    let o = run(home, &["restore", "Example"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    let o = run(home, &["ack", "Example"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("no conflict"), "{}", text(&o));

    // An empty name never picks the only item.
    let o = run(home, &["rm", ""]);
    assert_eq!(code(&o), 1, "{}", text(&o));

    // `list QUERY --archived` filters the archive.
    for t in ["Archived Alice", "Archived Bob"] {
        assert_eq!(code(&run(home, &["add", "note", t])), 0);
        assert_eq!(code(&run(home, &["edit", t, "--archive"])), 0);
    }
    let o = run(home, &["list", "alice", "--archived"]);
    assert!(text(&o).contains("Archived Alice") && !text(&o).contains("Archived Bob"), "{}", text(&o));

    // A trashed item must be restored before it can be edited.
    assert_eq!(code(&run(home, &["rm", "Archived Bob"])), 0);
    let o = run(home, &["edit", "Archived Bob", "--title", "X"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(text(&o).contains("restore"), "{}", text(&o));
    let o = run(home, &["list", "--trash"]);
    assert!(text(&o).contains("Archived Bob") && text(&o).contains("deleted for good in 30 days"), "{}", text(&o));
    let o = run(home, &["gc", "--dry-run"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Trash: 0 item(s) would be deleted") && text(&o).contains("Would delete 0"), "{}", text(&o));
    let o = run(home, &["gc"]);
    assert_eq!(code(&o), 0, "{}", text(&o));

    let o = run(home, &["history", "Example", "nosuchfield"]);
    assert_eq!(code(&o), 1, "{}", text(&o));

    let o = run(home, &["get", "No such item"]);
    assert_eq!(code(&o), 1, "{}", text(&o));

    let offline = home.join("offline-store");
    std::fs::rename(&store, &offline).unwrap();
    let o = run(home, &["sync"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(!text(&o).contains("Synchronized"), "{}", text(&o));
    let o = run(home, &["list"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Example") && text(&o).contains("cached"), "{}", text(&o));
    std::fs::rename(&offline, &store).unwrap();

    // Argument errors come from clap and exit with 2.
    let o = run(home, &["edit", "Example", "--archive", "--unarchive"]);
    assert_eq!(code(&o), 2, "{}", text(&o));
    let o = run(home, &["list", "--archived", "--trash"]);
    assert_eq!(code(&o), 2, "{}", text(&o));
    let o = run(home, &["no-such-command"]);
    assert_eq!(code(&o), 2, "{}", text(&o));

    let o = run(home, &["fork", "keep", "1"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(text(&o).contains("no chain fork"), "{}", text(&o));
}

/// A private key and a passphrase that do not fit together are saved with a warning.
#[test]
fn ssh_key_passphrases() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(code(&run(home, &["setup"])), 0);
    let store = home.join("store");
    assert_eq!(code(&run(home, &["vault", "create", store.to_str().unwrap(), "--name", "Test", "--device", "Laptop"])), 0);

    let o = run_env(home, &["ssh-keygen", "Server", "--passphrase"], &[("ROOTVAULT_TEST_PASSPHRASE", "key secret")]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(String::from_utf8_lossy(&run(home, &["get", "Server", "passphrase"]).stdout).trim(), "key secret");
    let key = String::from_utf8(run(home, &["get", "Server", "private_key"]).stdout).unwrap();
    assert_eq!(rootvault_core::ssh::passphrase_problem(&key, "key secret"), None);

    let warned = |args: &[&str]| {
        let o = run(home, args);
        assert_eq!(code(&o), 0, "{}", text(&o));
        String::from_utf8_lossy(&o.stderr).lines().find(|l| l.starts_with("Warning: ")).map(str::to_owned)
    };
    assert!(warned(&["edit", "Server", "--set", "passphrase=other"]).unwrap().contains("cannot be opened"));
    assert_eq!(warned(&["edit", "Server", "--set", "notes=x"]), None);
    assert!(warned(&["edit", "Server", "--remove", "passphrase"]).unwrap().contains("is encrypted"));
    assert_eq!(warned(&["edit", "Server", "--set", "passphrase=key secret"]), None);
    assert_eq!(warned(&["ssh-keygen", "Open"]), None);
    assert!(warned(&["edit", "Open", "--set", "passphrase=x"]).unwrap().contains("not encrypted"));
}

#[test]
fn wrong_unlock_secret_fails() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(code(&run(home, &["setup"])), 0);
    let o = Command::new(env!("CARGO_BIN_EXE_rootvault"))
        .arg("status")
        .env_clear()
        // Windows needs it to load its network library.
        .envs(std::env::var_os("SystemRoot").map(|r| ("SystemRoot", r)))
        .env("HOME", home)
        .env("ROOTVAULT_HOME", home.join("rootvault"))
        .env("ROOTVAULT_INSECURE_TEST", "1")
        .env("ROOTVAULT_TEST_UNLOCK", "wrong")
        .output()
        .unwrap();
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(text(&o).contains("wrong unlock secret"), "{}", text(&o));
}

/// A vault on a WebDAV store (rclone serve webdav), then moved to a local folder.
#[test]
fn remote_store_commands() {
    let rclone = Command::new("rclone").arg("version").output();
    if rclone.is_err() {
        eprintln!("skipped: rclone is not installed");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let served = home.join("served");
    std::fs::create_dir_all(&served).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let server = TestServer(Command::new("rclone")
        .args(["serve", "webdav", "--user", "u", "--pass", "pw", "--dir-cache-time", "0s", "--addr"])
        .arg(format!("127.0.0.1:{port}"))
        .arg(&served)
        .env("RCLONE_CONFIG", "/dev/null")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap());
    let start = std::time::Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(start.elapsed().as_secs() < 15, "rclone did not start");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let url = format!("http://127.0.0.1:{port}/Rootvault");
    let login = [("ROOTVAULT_STORE_USER", "u"), ("ROOTVAULT_STORE_SECRET", "pw")];
    let wrong = [("ROOTVAULT_STORE_USER", "u"), ("ROOTVAULT_STORE_SECRET", "nope")];

    let o = run(home, &["setup"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = run_env(home, &["store", "test", &url], &login);
    assert!(text(&o).contains("no vault store here"), "{}", text(&o));
    let o = run_env(home, &["store", "test", &url], &wrong);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(text(&o).contains("login failed"), "{}", text(&o));

    let o = run_env(home, &["vault", "create", &url, "--name", "Cloud", "--device", "Laptop"], &login);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = run(home, &["add", "note", "In the cloud"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(served.join("Rootvault/chain").is_dir());
    let o = run(home, &["store", "show"]);
    assert!(text(&o).contains(&url) && text(&o).contains("WebDAV") && text(&o).contains("\"u\"") && !text(&o).contains("pw)"), "{}", text(&o));
    assert!(text(&o).contains("reachable"), "{}", text(&o));
    let o = run_env(home, &["store", "test", &url], &login);
    assert!(text(&o).contains("a vault store (chain height 0"), "{}", text(&o));

    // A failed login leaves the existing store credentials working.
    let o = run_env(home, &["store", "set", &url], &wrong);
    assert_eq!(code(&o), 1, "{}", text(&o));
    let o = run(home, &["list"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = run(home, &["sync"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Synchronized"), "{}", text(&o));

    // Move to a local folder.
    let local = home.join("local-store");
    let o = run(home, &["store", "set", local.to_str().unwrap()]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Copied") && text(&o).contains("Set up a new vault store"), "{}", text(&o));
    drop(server);
    let o = run(home, &["list"]);
    assert!(code(&o) == 0 && text(&o).contains("In the cloud") && !text(&o).contains("warning"), "{}", text(&o));
}

#[test]
fn travel_mode_and_links() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let (main, sub) = (home.join("main"), home.join("sub"));
    assert_eq!(code(&run(home, &["setup"])), 0);
    for (store, name) in [(&main, "Main"), (&sub, "Family")] {
        let o = run(home, &["vault", "create", store.to_str().unwrap(), "--name", name, "--device", "Laptop"]);
        assert_eq!(code(&o), 0, "{}", text(&o));
    }
    assert_eq!(code(&run(home, &["--vault", "Main", "add", "note", "Hidden"])), 0);

    let o = run(home, &["--vault", "Main", "link", "add", "Family"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = run(home, &["--vault", "Main", "link", "list"]);
    assert!(text(&o).contains("Family") && text(&o).contains("on this device"), "{}", text(&o));
    let o = run(home, &["--vault", "Family", "device", "list"]);
    assert!(text(&o).contains("Linked access"), "{}", text(&o));

    let o = run(home, &["travel", "checklist"]);
    assert!(text(&o).contains("sync clients"), "{}", text(&o));
    let new_unlock = [("ROOTVAULT_TEST_NEW_UNLOCK", "unlock for the trip")];
    let o = run_env(home, &["--vault", "Main", "travel", "enter", "--yes"], &new_unlock);
    assert_eq!(code(&o), 0, "{}", text(&o));
    // Now only the travel vault is there, behind the new unlock secret.
    let o = run(home, &["vault", "list"]);
    assert_eq!(code(&o), 1, "the old unlock secret no longer works: {}", text(&o));
    let trip = [("ROOTVAULT_TEST_UNLOCK", "unlock for the trip")];
    let o = run_env(home, &["vault", "list"], &trip);
    assert!(text(&o).contains("Family") && !text(&o).contains("Main"), "{}", text(&o));

    let o = run_env(home, &["travel", "return", main.to_str().unwrap()], &trip);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Back in \"Main\""), "{}", text(&o));
    let o = run_env(home, &["--vault", "Main", "list"], &trip);
    assert!(text(&o).contains("Hidden"), "{}", text(&o));
}

#[test]
fn export_and_import() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let pass = [("ROOTVAULT_TEST_PASSPHRASE", "export passphrase")];
    assert_eq!(code(&run(home, &["setup"])), 0);
    let o = run(home, &["vault", "create", home.join("store").to_str().unwrap(), "--name", "A", "--device", "Laptop"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    for (title, pw) in [("Mail", "pw-mail"), ("Bank", "pw-bank")] {
        let o = run(home, &["add", "login", title, "--set", "username=alice", "--set", &format!("password={pw}")]);
        assert_eq!(code(&o), 0, "{}", text(&o));
    }

    // Encrypted by default (no known ending), plaintext by ending, filtered by query.
    let enc = home.join("backup.rootvault");
    let o = run_env(home, &["export", "-o", enc.to_str().unwrap()], &pass);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Exported 2 item(s)") && !text(&o).contains("NOT encrypted"), "{}", text(&o));
    assert!(!std::fs::read_to_string(&enc).unwrap().contains("pw-mail"));
    let csv = home.join("mail.csv");
    let o = run(home, &["export", "Mail", "-o", csv.to_str().unwrap()]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Exported 1 item(s)") && text(&o).contains("NOT encrypted"), "{}", text(&o));
    let body = std::fs::read_to_string(&csv).unwrap();
    assert!(body.contains("pw-mail") && !body.contains("pw-bank"), "{body}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&csv).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // Never overwrites.
    let o = run(home, &["export", "-o", csv.to_str().unwrap()]);
    assert_eq!(code(&o), 1, "{}", text(&o));

    // Importing into the same vault adds nothing; into a fresh vault everything.
    let o = run_env(home, &["import", enc.to_str().unwrap()], &pass);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Added 0 item(s); skipped 2"), "{}", text(&o));
    let o = run(home, &["vault", "create", home.join("store2").to_str().unwrap(), "--name", "B", "--device", "Laptop"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let o = run_env(home, &["--vault", "B", "import", enc.to_str().unwrap()], &[("ROOTVAULT_TEST_PASSPHRASE", "wrong")]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(text(&o).contains("wrong passphrase"), "{}", text(&o));
    let o = run_env(home, &["--vault", "B", "import", enc.to_str().unwrap()], &pass);
    assert!(text(&o).contains("Added 2 item(s)"), "{}", text(&o));
    let o = run(home, &["--vault", "B", "get", "Bank"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "pw-bank");

    // A Bitwarden CSV.
    let bw = home.join("bitwarden.csv");
    std::fs::write(
        &bw,
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,,login,Jira,,,0,https://jira.example,bob,pw-jira,\n",
    )
    .unwrap();
    let o = run(home, &["--vault", "B", "import", bw.to_str().unwrap()]);
    assert!(text(&o).contains("Bitwarden CSV") && text(&o).contains("Added 1 item(s)"), "{}", text(&o));
    let o = run(home, &["--vault", "B", "list", "--tag", "Work"]);
    assert!(text(&o).contains("Jira"), "{}", text(&o));

    // Watchtower (offline): the short test passwords are weak.
    let o = run(home, &["--vault", "B", "audit"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("Weak passwords (3)") && text(&o).contains("--breaches"), "{}", text(&o));
}

#[test]
fn secret_injection() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    assert_eq!(code(&run(home, &["setup"])), 0);
    let o = run(home, &["vault", "create", home.join("store").to_str().unwrap(), "--name", "A", "--device", "Laptop"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    for (tag, pw) in [("prod", "prod-pw"), ("staging", "staging-pw")] {
        let o = run(home, &["add", "login", "Database", "--set", &format!("password={pw}"), "--tags", tag]);
        assert_eq!(code(&o), 0, "{}", text(&o));
    }

    let o = run(home, &["read", "rv://prod/Database/password"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "prod-pw\n");
    let o = run(home, &["read", "rv://Database/password"]);
    assert_eq!(code(&o), 1);
    assert!(text(&o).contains("add a tag"), "{}", text(&o));
    let o = run(home, &["ref", "prod-pw"]);
    assert_eq!(code(&o), 1, "a search does not find values: {}", text(&o));

    // inject: stdin → file, never over an existing one without --force.
    let tpl = home.join("app.tpl");
    std::fs::write(&tpl, "db_password = \"{{ rv://staging/Database/password }}\"\n").unwrap();
    let out = home.join("app.conf");
    let o = run(home, &["inject", "-i", tpl.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "db_password = \"staging-pw\"\n");
    let o = run(home, &["inject", "-i", tpl.to_str().unwrap(), "-o", out.to_str().unwrap()]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    let prior = home.join("prior.conf");
    std::fs::hard_link(&out, &prior).unwrap();
    std::fs::write(&tpl, "db_password = \"{{ rv://prod/Database/password }}\"\n").unwrap();
    let o = run(home, &["inject", "-i", tpl.to_str().unwrap(), "-o", out.to_str().unwrap(), "--force"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "db_password = \"prod-pw\"\n");
    assert_eq!(std::fs::read_to_string(&prior).unwrap(), "db_password = \"staging-pw\"\n");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o077, 0);
    }
    let before = std::fs::read_dir(home).unwrap().count();
    let o = run(home, &["inject", "-i", tpl.to_str().unwrap(), "-o", home.join("store").to_str().unwrap(), "--force"]);
    assert_eq!(code(&o), 1, "{}", text(&o));
    assert!(home.join("store").is_dir());
    assert_eq!(std::fs::read_dir(home).unwrap().count(), before, "staged output must be removed after failure");

    // run: references in the environment, an env file and --env.
    let envf = home.join(".env");
    std::fs::write(&envf, "FROM_FILE=rv://staging/Database/password\nPLAIN=hello\n").unwrap();
    let o = run_env(
        home,
        &["run", "--env-file", envf.to_str().unwrap(), "-e", "URL=pg://u:{{rv://prod/Database/password}}@h", "--", "sh", "-c", "echo \"$FROM_ENV $FROM_FILE $PLAIN $URL\"; exit 3"],
        &[("FROM_ENV", "rv://prod/Database/password")],
    );
    assert_eq!(code(&o), 3, "the command's exit code: {}", text(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "prod-pw staging-pw hello pg://u:prod-pw@h");

    let overrides = home.join(".overrides");
    std::fs::write(&envf, "OVERRIDE=rv://missing/password\nFROM_FILE=rv://missing/password\n").unwrap();
    std::fs::write(&overrides, "FROM_FILE=rv://staging/Database/password\n").unwrap();
    let o = run_env(
        home,
        &[
            "run", "--env-file", envf.to_str().unwrap(), "--env-file", overrides.to_str().unwrap(),
            "-e", "OVERRIDE=rv://missing/password", "-e", "OVERRIDE=final", "--",
            "sh", "-c", "echo \"$OVERRIDE $FROM_FILE\"",
        ],
        &[("OVERRIDE", "rv://missing/password")],
    );
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "final staging-pw");
}

#[test]
fn share_item_types() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let store = home.join("store");
    assert_eq!(code(&run(home, &["setup"])), 0);
    let o = run(home, &["vault", "create", store.to_str().unwrap(), "--name", "Test", "--device", "Laptop"]);
    assert_eq!(code(&o), 0, "{}", text(&o));

    let o = run(home, &["template", "export"]);
    assert_eq!(code(&o), 1, "no own types yet: {}", text(&o));
    let o = run(home, &["template", "add", "Wi-Fi", "--field", "Network", "--field", "Password:secret"]);
    assert_eq!(code(&o), 0, "{}", text(&o));

    // stdout: the plain JSON, nothing else.
    let o = run(home, &["template", "export", "wi-fi"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    let json = String::from_utf8(o.stdout).unwrap();
    assert!(json.contains("\"format\": \"rootvault-item-types\"") && json.contains("\"kind\": \"secret\""), "{json}");

    let file = home.join("wifi.json");
    let f = file.to_str().unwrap();
    let o = run(home, &["template", "export", "-o", f]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), json);
    let o = run(home, &["template", "export", "-o", f]);
    assert_ne!(code(&o), 0, "an existing file is never overwritten");

    let o = run(home, &["template", "import", f]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&o).contains("already in the vault"), "{}", text(&o));
    assert_eq!(code(&run(home, &["template", "rm", "Wi-Fi"])), 0);
    let o = run(home, &["template", "import", f]);
    assert!(text(&o).contains("Added “Wi-Fi”"), "{}", text(&o));
    let o = run(home, &["add", "Wi-Fi", "Home", "--set", "Network=home"]);
    assert_eq!(code(&o), 0, "{}", text(&o));

    // The password check of a type.
    let o = run(home, &["add", "Wi-Fi", "Guest", "--set", "Password=1234"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&run(home, &["audit"])).contains("Guest"));
    let o = run(home, &["template", "check", "wi-fi", "off"]);
    assert!(text(&o).contains("no longer checks"), "{}", text(&o));
    let o = run(home, &["audit"]);
    assert!(!text(&o).contains("Guest"), "{}", text(&o));
    assert!(text(&run(home, &["template", "list"])).contains("[passwords not checked]"));
    assert_ne!(code(&run(home, &["template", "check", "login", "off"])), 0, "built-in types are fixed");
    let o = run(home, &["template", "add", "Safe", "--field", "Password:secret", "--no-password-check"]);
    assert_eq!(code(&o), 0, "{}", text(&o));
    assert!(text(&run(home, &["template", "export", "Safe"])).contains("\"check_passwords\": false"));

    std::fs::write(&file, "{\"format\": \"rootvault-export\", \"items\": [], \"v\": 1}").unwrap();
    let o = run(home, &["template", "import", f]);
    assert_ne!(code(&o), 0);
    assert!(text(&o).contains("item-type file"), "{}", text(&o));
}

#[test]
fn edit_reports_local_save_when_webdav_rejects_snapshot() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU16, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}/vault");
    let served = dir.path().join("served");
    std::fs::create_dir(&served).unwrap();
    let result = AtomicU16::new(0);

    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            for mut stream in listener.incoming().map(Result::unwrap) {
                let mut reader = BufReader::new(&mut stream);
                let mut request = String::new();
                if reader.read_line(&mut request).unwrap() == 0 {
                    break;
                }
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            length = value.trim().parse().unwrap();
                        }
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let mut parts = request.split_whitespace();
                let method = parts.next().unwrap();
                let path = parts.next().unwrap();
                let target = served.join(path.trim_matches('/'));
                let mut response = Vec::new();
                let status = match method {
                    "PROPFIND" if target.is_dir() => {
                        let mut xml = String::from("<d:multistatus xmlns:d=\"DAV:\">");
                        for entry in std::fs::read_dir(&target).unwrap() {
                            let entry = entry.unwrap();
                            let name = entry.file_name();
                            let collection = if entry.path().is_dir() { "<d:collection/>" } else { "" };
                            xml.push_str(&format!("<d:response><d:href>{}{}</d:href>{collection}</d:response>", path, name.to_str().unwrap()));
                        }
                        xml.push_str("</d:multistatus>");
                        response = xml.into_bytes();
                        207
                    }
                    "MKCOL" => {
                        std::fs::create_dir_all(&target).unwrap();
                        201
                    }
                    "HEAD" if target.is_file() => 200,
                    "GET" if target.is_file() => {
                        response = std::fs::read(&target).unwrap();
                        200
                    }
                    "PUT" => {
                        let rejection = result.load(Ordering::Relaxed);
                        if rejection != 0 && path.starts_with("/vault/snapshots/") {
                            rejection
                        } else {
                            std::fs::write(&target, body).unwrap();
                            201
                        }
                    }
                    _ => 404,
                };
                write!(stream, "HTTP/1.1 {status} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", response.len()).unwrap();
                stream.write_all(&response).unwrap();
            }
        });

        let exercise = std::panic::catch_unwind(|| {
            let home = dir.path();
            let o = run(home, &["setup"]);
            assert_eq!(code(&o), 0, "{}", text(&o));
            let login = [("ROOTVAULT_STORE_USER", "test"), ("ROOTVAULT_STORE_SECRET", "test password")];
            let o = run_env(home, &["vault", "create", &url, "--name", "Vault", "--device", "Laptop"], &login);
            assert_eq!(code(&o), 0, "{}", text(&o));
            let count = || std::fs::read_dir(served.join("vault/snapshots")).unwrap().count();
            let before = count();

            for (status, title, reason) in [(413, "Queued one", "HTTP 413"), (403, "Queued two", "store login failed")] {
                result.store(status, Ordering::Relaxed);
                let o = run(home, &["add", "note", title]);
                assert_eq!(code(&o), 0, "{}", text(&o));
                let stderr = String::from_utf8_lossy(&o.stderr);
                assert!(stderr.contains("Changes saved on this device. Upload pending") && stderr.contains(reason), "{stderr}");
                assert!(!stderr.contains("store not reachable"), "{stderr}");
                assert_eq!(count(), before);
                let read = run(home, &["list"]);
                assert_eq!(code(&read), 0, "{}", text(&read));
                assert!(String::from_utf8_lossy(&read.stdout).contains(title), "{}", text(&read));

                let sync = run(home, &["sync"]);
                assert_eq!(code(&sync), 1, "{}", text(&sync));
                assert!(text(&sync).contains("Upload pending") && text(&sync).contains(reason), "{}", text(&sync));
                assert!(!text(&sync).contains("Synchronized"), "{}", text(&sync));
                assert_eq!(count(), before);
            }

            result.store(0, Ordering::Relaxed);
            let o = run(home, &["sync"]);
            assert_eq!(code(&o), 0, "{}", text(&o));
            assert!(text(&o).contains("Uploaded the pending local changes"), "{}", text(&o));
            assert_eq!(count(), before + 1);
            let o = run(home, &["list"]);
            assert!(text(&o).contains("Queued one") && text(&o).contains("Queued two"), "{}", text(&o));
            assert!(!text(&o).contains("Upload pending"), "{}", text(&o));
        });
        drop(TcpStream::connect(addr).unwrap());
        server.join().unwrap();
        if let Err(panic) = exercise {
            std::panic::resume_unwind(panic);
        }
    });
}

/// Print a paper backup, lose the device, come back with the PDF and with the typed code,
/// also after the master password changed or was forgotten.
#[test]
fn paper_backup() {
    let dir = tempfile::tempdir().unwrap();
    let (home, new) = (dir.path().join("old"), dir.path().join("new"));
    std::fs::create_dir_all(&home).unwrap();
    let store = dir.path().join("store");
    let store = store.to_str().unwrap();
    let ok = |o: Output| {
        assert_eq!(code(&o), 0, "{}", text(&o));
        text(&o)
    };
    ok(run(&home, &["setup"]));
    assert!(ok(run(&home, &["vault", "create", store, "--name", "Main", "--device", "Laptop"])).contains("paper create"));
    ok(run(&home, &["add", "login", "Example", "--set", "password=hunter2"]));

    let pdf = dir.path().join("sheet.pdf");
    let pdf = pdf.to_str().unwrap();
    assert_eq!(code(&run(&home, &["paper", "create", "-o", pdf, "--split", "3/2"])), 1);
    assert_eq!(code(&run_env(&home, &["paper", "create", "-o", pdf], &[("ROOTVAULT_TEST_MASTER", "wrong")])), 1);
    assert!(!Path::new(pdf).exists());
    assert!(ok(run(&home, &["paper", "list"])).contains("no paper backup"));
    let out = ok(run(&home, &["paper", "create", "-o", pdf]));
    let key = out.lines().map(str::trim).find(|l| l.len() == 24 && l.matches('-').count() == 4).expect("the key").to_string();
    assert!(!String::from_utf8_lossy(&std::fs::read(pdf).unwrap()).contains(&key), "the file never holds the key");
    assert_eq!(code(&run(&home, &["paper", "create", "-o", pdf])), 1, "an existing file is kept");
    assert!(ok(run(&home, &["paper", "list"])).contains("needs the sheet + the key written on it + the master password"));
    assert!(ok(run(&home, &["device", "list"])).contains("(paper backup)"));

    // The master password changes; the sheet still asks for the old one.
    ok(run_env(&home, &["password"], &[("ROOTVAULT_TEST_NEW_MASTER", "second password")]));
    assert!(ok(run(&home, &["paper", "list"])).contains("old master password"));

    let restore = |home: &Path, args: &[&str], stdin: &str, new_master: &str| {
        use std::io::Write;
        std::fs::create_dir_all(home).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_rootvault"));
        c.args(["paper", "restore", "--device", "Phone", "--store", store]).args(args);
        c.env_clear().env("HOME", home).env("ROOTVAULT_HOME", home.join("rootvault")).env("XDG_RUNTIME_DIR", home.join("run"));
        c.env("ROOTVAULT_INSECURE_TEST", "1").env("ROOTVAULT_TEST_UNLOCK", "another secret");
        c.env("ROOTVAULT_TEST_MASTER", "master password for tests 1").env("ROOTVAULT_TEST_NEW_MASTER", new_master);
        c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        let mut c = c.spawn().unwrap();
        c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    };
    let o = restore(&new, &[pdf], &format!("{key}\n"), "wrong");
    assert_eq!(code(&o), 1, "{}", text(&o));
    let o = ok(restore(&new, &[pdf], &format!("{}\n", key.to_lowercase()), "second password"));
    assert!(o.contains("\"Main\" with 1 entry") && o.contains("Joined"), "{o}");
    let again = |home: &Path, args: &[&str]| run_env(home, args, &[("ROOTVAULT_TEST_UNLOCK", "another secret")]);
    assert_eq!(ok(again(&new, &["get", "Example"])).trim(), "hunter2");

    // Password lost: a sheet without password protection copies everything.
    let open = dir.path().join("open.pdf");
    ok(run_env(&home, &["paper", "create", "-o", open.to_str().unwrap(), "--key", "none", "--no-password"], &[("ROOTVAULT_TEST_MASTER", "second password")]));
    let (third, copy) = (dir.path().join("third"), dir.path().join("copy"));
    let o = ok(restore(&third, &[open.to_str().unwrap(), "--copy-to", copy.to_str().unwrap(), "--name", "Rescued"], "", "third password"));
    assert!(o.contains("Copied 1 entry"), "{o}");
    assert_eq!(ok(again(&third, &["get", "Example"])).trim(), "hunter2");
    assert!(ok(again(&third, &["paper", "list"])).contains("no paper backup"));

    // Removed sheets no longer work, and nothing typed is an error, not a loop.
    ok(run_env(&home, &["device", "revoke", "Paper backup"], &[("ROOTVAULT_TEST_MASTER", "second password")]));
    let fourth = dir.path().join("fourth");
    let o = restore(&fourth, &[pdf], &format!("{key}\n"), "second password");
    assert!(code(&o) == 1 && text(&o).contains("was removed from the vault"), "{}", text(&o));
    let o = restore(&fourth, &[], "ABC\n", "x");
    assert!(code(&o) == 1 && text(&o).contains("line 1 has 3") && text(&o).contains("no more input"), "{}", text(&o));
}
