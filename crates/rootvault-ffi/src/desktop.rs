//! What only the Windows app needs from the bridge. It is compiled for Windows alone, so
//! that nothing of it is in the Android app or its bindings.

use std::alloc::{GlobalAlloc, Layout, System};

use rootvault_core::gui_settings::GuiSettings;
use rootvault_core::{Home, harden};

use crate::R;

/// Overwrites all memory the library frees. The bridge moves every value through buffers it
/// allocates here, on both ways, and knows nothing about which of them are secret.
struct Wiping;

#[global_allocator]
static ALLOCATOR: Wiping = Wiping;

// SAFETY: passes everything on to the system's allocator. `realloc` is the trait's own, which
// allocates, copies and frees, so that a value that moves leaves nothing behind either.
unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // The compiler cannot leave this out: the pointer goes to a function it cannot see into.
        unsafe {
            block.write_bytes(0, layout.size());
            System.dealloc(std::hint::black_box(block), layout);
        }
    }
}

#[uniffi::remote(Record)]
pub struct GuiSettings {
    pub idle_lock_minutes: u32,
    pub lock_on_screen_lock: bool,
    pub tray: bool,
    pub clipboard_seconds: u32,
    pub browser_extension: bool,
    pub width: i32,
    pub height: i32,
}

/// The folder of this user's Rootvault installation (`Home::from_env`).
#[uniffi::export]
pub fn desktop_home() -> R<String> {
    Ok(Home::from_env()?.dir.to_string_lossy().into_owned())
}

/// The settings in `gui.json`, or the defaults.
#[uniffi::export]
pub fn load_gui_settings(home: String) -> GuiSettings {
    GuiSettings::load(&Home::new(home))
}

#[uniffi::export]
pub fn save_gui_settings(home: String, settings: GuiSettings) -> R<()> {
    Ok(settings.save(&Home::new(home)).map_err(rootvault_core::Error::from)?)
}

/// First thing in `main`: no memory dumps and reports of this process. The app's exception in
/// Windows Error Reporting stays in the user's registry until [`remove_registry_entries`].
#[uniffi::export]
pub fn harden_process() {
    harden::disable_core_dumps();
    harden::exclude_from_reports(true);
}

/// For uninstalling: remove what [`harden_process`] left in the user's registry.
#[uniffi::export]
pub fn remove_registry_entries() -> bool {
    harden::exclude_from_reports(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_of_other_apps_survive() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_str().unwrap().to_string();
        std::fs::write(dir.path().join("gui.json"), br#"{"tray": true, "browser_extension": true, "clipboard_seconds": 7}"#).unwrap();
        let settings = GuiSettings { idle_lock_minutes: 0, ..load_gui_settings(home.clone()) };
        save_gui_settings(home.clone(), settings).unwrap();
        let back = load_gui_settings(home);
        assert!(back.tray && back.browser_extension);
        assert_eq!((back.idle_lock_minutes, back.clipboard_seconds), (0, 7));
    }

    #[test]
    fn blocks_keep_their_content_when_they_move() {
        let mut v = vec![7u8; 10];
        for size in [100, 1 << 20, 50] {
            v.resize(size, 7);
            v.shrink_to_fit();
            assert!(v.iter().all(|b| *b == 7) && v.len() == size);
        }
    }
}
