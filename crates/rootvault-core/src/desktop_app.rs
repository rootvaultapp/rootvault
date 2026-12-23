//! Which desktop app to start: `rootvault-gnome` (GTK 4 + libadwaita) or `rootvault-kde`
//! (Qt 6 + Kirigami). Both are the same app with the same settings and D-Bus name
//! ([`APP_ID`]); only one runs at a time. The browser's native host and `rootvault gui`
//! start the one that fits the desktop (design.md §9).

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Reverse-DNS application id of the desktop apps: D-Bus name, Wayland app id, desktop
/// file, icon and AppStream id.
pub const APP_ID: &str = "io.github.rootvaultapp.Rootvault";
/// D-Bus object path of the running app (`org.freedesktop.Application`).
pub const OBJECT_PATH: &str = "/io/github/rootvaultapp/Rootvault";

pub const GNOME: &str = "rootvault-gnome";
pub const KDE: &str = "rootvault-kde";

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
pub fn find_in(order: [&str; 2], dir: Option<&Path>, path: Option<&OsStr>) -> Option<PathBuf> {
    let dirs: Vec<PathBuf> = dir.map(Path::to_path_buf).into_iter().chain(path.map(|p| std::env::split_paths(p).collect::<Vec<_>>()).unwrap_or_default()).collect();
    for name in order {
        for d in &dirs {
            let p = d.join(name);
            if p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0) {
                return Some(p);
            }
        }
    }
    None
}

/// [`find_in`] with this process's environment: `ROOTVAULT_GUI`, `XDG_CURRENT_DESKTOP`,
/// the directory of the running program and `PATH`.
pub fn find() -> Option<PathBuf> {
    let choice = std::env::var("ROOTVAULT_GUI").ok();
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").ok();
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
    find_in(order(choice.as_deref(), desktop.as_deref()), exe_dir.as_deref(), std::env::var_os("PATH").as_deref())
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
    fn find_prefers_order_then_dir() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        for binary in [b.path().join(GNOME), b.path().join(KDE), a.path().join(GNOME)] {
            std::fs::write(&binary, b"").unwrap();
            std::fs::set_permissions(binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = std::env::join_paths([b.path()]).unwrap();
        // KDE first: only on PATH, still before GNOME next to the caller.
        assert_eq!(find_in([KDE, GNOME], Some(a.path()), Some(&path)), Some(b.path().join(KDE)));
        assert_eq!(find_in([GNOME, KDE], Some(a.path()), Some(&path)), Some(a.path().join(GNOME)), "the caller's directory wins");
        assert_eq!(find_in([KDE, GNOME], None, None), None);
        std::fs::set_permissions(b.path().join(KDE), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(find_in(order(None, Some("KDE")), Some(a.path()), Some(&path)), Some(a.path().join(GNOME)));
    }
}
