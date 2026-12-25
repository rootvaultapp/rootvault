//! Which desktop app to start: `rootvault-gnome` (GTK 4 + libadwaita) or `rootvault-kde`
//! (Qt 6 + Kirigami). Both are the same app with the same settings and D-Bus name
//! ([`APP_ID`]); only one runs at a time. The browser's native host and `rootvault gui`
//! start the one that fits the desktop (design.md §9). Windows has one app, [`WINDOWS`].

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// Reverse-DNS application id of the desktop apps: D-Bus name, Wayland app id, desktop
/// file, icon and AppStream id.
pub const APP_ID: &str = "io.github.rootvaultapp.Rootvault";
/// D-Bus object path of the running app (`org.freedesktop.Application`).
pub const OBJECT_PATH: &str = "/io/github/rootvaultapp/Rootvault";

pub const GNOME: &str = "rootvault-gnome";
pub const KDE: &str = "rootvault-kde";
pub const WINDOWS: &str = "rootvault-windows.exe";

/// What to say when [`find`] finds nothing.
pub const NOT_INSTALLED: &str = if cfg!(windows) { "the Rootvault app for Windows is not installed" } else { "neither rootvault-gnome nor rootvault-kde is installed" };

/// The apps in the order to try. `choice` is `ROOTVAULT_GUI` (`gnome` or `kde`, wins when
/// set), `desktop` is `XDG_CURRENT_DESKTOP` (a colon-separated list). KDE Plasma and
/// LXQt (Qt desktops) prefer the KDE app; everything else (GNOME, XFCE, Cinnamon, MATE,
/// Budgie, Hyprland, Sway, ...) the GNOME app. The other one is the fallback.
pub fn order(choice: Option<&str>, desktop: Option<&str>) -> [&'static str; 2] {
    let qt_desktop = desktop.is_some_and(|d| d.split(':').any(|d| d.eq_ignore_ascii_case("KDE") || d.eq_ignore_ascii_case("LXQt")));
    let kde_first = match choice.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("kde" | "qt" | "rootvault-kde") => true,
        Some("gnome" | "gtk" | "rootvault-gnome") => false,
        _ => qt_desktop,
    };
    if kde_first { [KDE, GNOME] } else { [GNOME, KDE] }
}

/// Find the app to start: first in `dir` (the directory of the calling program, so a
/// build tree or `/usr/lib/...` install finds its own sibling), then on `path` (`PATH`).
pub fn find_in(order: &[&str], dir: Option<&Path>, path: Option<&OsStr>) -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = dir.map(Path::to_path_buf).into_iter().chain(path.map(|p| std::env::split_paths(p).collect::<Vec<_>>()).unwrap_or_default()).collect();
    for name in order {
        for d in &dirs {
            let p = d.join(name);
            if p.metadata().is_ok_and(|m| m.is_file() && executable(&m)) {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(unix)]
fn executable(m: &std::fs::Metadata) -> bool {
    std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0
}

#[cfg(not(unix))]
fn executable(_: &std::fs::Metadata) -> bool {
    true
}

/// [`find_in`] with this process's environment: `ROOTVAULT_GUI`, `XDG_CURRENT_DESKTOP`,
/// the directory of the running program and `PATH`.
pub fn find() -> Option<PathBuf> {
    let choice = std::env::var("ROOTVAULT_GUI").ok();
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").ok();
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    let order = if cfg!(windows) { vec![WINDOWS] } else { order(choice.as_deref(), desktop.as_deref()).to_vec() };
    find_in(&order, exe_dir.as_deref(), std::env::var_os("PATH").as_deref())
}

/// Start `program` on its own: it outlives the caller and gets none of its standard
/// streams (for the native host, standard output is the browser's message channel).
pub fn start_detached(program: &Path) -> io::Result<Child> {
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid is async-signal-safe and touches no memory of this process.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        cmd.spawn()
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::System::Threading::{CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
        keep_own_streams();
        let flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
        // Firefox puts the native host into a job object and ends everything in it when the
        // extension disconnects. A job may forbid leaving it: then start the app anyway.
        match cmd.creation_flags(flags | CREATE_BREAKAWAY_FROM_JOB).spawn() {
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => cmd.creation_flags(flags).spawn(),
            r => r,
        }
    }
}

/// Windows keeps a program that the user is not working with from coming to the front. The
/// browser, which they do work with, started this process: pass its permission on, so that the
/// app can show what the browser asked for. It ends with the user's next input.
#[cfg(windows)]
pub fn let_app_come_forward() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
    // SAFETY: no pointers. Without the permission the call fails, and the app only blinks in the taskbar.
    unsafe { AllowSetForegroundWindow(ASFW_ANY) };
}

/// A new process inherits every inheritable handle, not only the three it is given. The
/// ones we got from our own parent must not live on in the app: the browser would never
/// see its pipes to the native host close.
#[cfg(windows)]
fn keep_own_streams() {
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
    for stream in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: a missing or invalid handle only makes the call fail.
        unsafe { SetHandleInformation(GetStdHandle(stream), HANDLE_FLAG_INHERIT, 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_follows_choice_then_desktop() {
        assert_eq!(order(None, Some("KDE")), [KDE, GNOME]);
        assert_eq!(order(None, Some("ubuntu:GNOME")), [GNOME, KDE]);
        assert_eq!(order(None, Some("LXQt")), [KDE, GNOME]);
        assert_eq!(order(None, Some("Hyprland")), [GNOME, KDE]);
        assert_eq!(order(None, None), [GNOME, KDE]);
        assert_eq!(order(Some("kde"), Some("GNOME")), [KDE, GNOME]);
        assert_eq!(order(Some(" GNOME "), Some("KDE")), [GNOME, KDE]);
        assert_eq!(order(Some("something"), Some("KDE")), [KDE, GNOME], "an unknown choice falls back to the desktop");
    }

    #[test]
    fn a_detached_program_runs() {
        let program = if cfg!(windows) { Path::new(&std::env::var("SystemRoot").unwrap()).join(r"System32\whoami.exe") } else { "/bin/true".into() };
        assert!(start_detached(&program).unwrap().wait().unwrap().success());
        assert!(start_detached(Path::new("/nonexistent/app")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn find_prefers_order_then_dir() {
        use std::os::unix::fs::PermissionsExt;
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        for binary in [b.path().join(GNOME), b.path().join(KDE), a.path().join(GNOME)] {
            std::fs::write(&binary, b"").unwrap();
            std::fs::set_permissions(binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::join_paths([b.path()]).unwrap();
        // KDE first: only on PATH, still before GNOME next to the caller.
        assert_eq!(find_in(&[KDE, GNOME], Some(a.path()), Some(&path)), Some(b.path().join(KDE)));
        assert_eq!(find_in(&[GNOME, KDE], Some(a.path()), Some(&path)), Some(a.path().join(GNOME)), "the caller's directory wins");
        assert_eq!(find_in(&[KDE, GNOME], None, None), None);
        std::fs::set_permissions(b.path().join(KDE), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(find_in(&order(None, Some("KDE")), Some(a.path()), Some(&path)), Some(a.path().join(GNOME)));
    }
}
