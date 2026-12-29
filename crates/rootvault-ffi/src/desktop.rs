//! What only the Windows app needs from the bridge. It is compiled for Windows alone, so
//! that nothing of it is in the Android app or its bindings.

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use rootvault_core::gui_settings::GuiSettings;
use rootvault_core::model::Item;
use rootvault_core::{Home, gc, harden, hlc};

use crate::{Draft, DraftChanges, Engine, R, tag_names};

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
    pub hello_asked: bool,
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
    harden::die_on_unhandled_exceptions();
    harden::exclude_from_reports(true);
}

/// Set the error mode again that [`harden_process`] set. Windows and graphics drivers change it
/// for moments, and when two of them do that at the same time, it can stay changed. Call it
/// before secrets come into the process, and now and then while they are there.
#[uniffi::export]
pub fn renew_hardening() {
    harden::no_crash_reports();
}

/// For uninstalling: remove what [`harden_process`] left in the user's registry.
#[uniffi::export]
pub fn remove_registry_entries() -> bool {
    harden::exclude_from_reports(false)
}

/// A tag that is made together with an item.
#[derive(uniffi::Record, Clone, Debug)]
pub struct NewTag {
    pub name: String,
    /// A palette name or `#rrggbb`.
    pub color: String,
}

#[uniffi::export]
impl Engine {
    /// `save_item` and `save_item_changes` in one, with the colors the form chose for the tags
    /// it makes. A tag that is there by then keeps its color.
    pub fn save_form(&self, draft: Draft, changes: Option<DraftChanges>, new_tags: Vec<NewTag>) -> R<String> {
        self.apply_item_draft(draft, changes, new_tags.into_iter().map(|t| (t.name, t.color)).collect())
    }

    /// The ids of the tags of every item that has some, ordered by name.
    pub fn item_tags(&self) -> R<HashMap<String, Vec<String>>> {
        self.call(|c| {
            let st = c.state()?;
            let tags = |i: &Item| {
                let mut v: Vec<(String, String)> = i.tags.val.iter().filter_map(|id| Some((st.tag_name(id)?.to_lowercase(), id.clone()))).collect();
                v.sort();
                v.into_iter().map(|(_, id)| id).collect::<Vec<_>>()
            };
            Ok(st.items.iter().map(|(id, i)| (id.clone(), tags(i))).filter(|(_, t)| !t.is_empty()).collect())
        })?
    }

    /// Delete an item in the trash for good, on every device.
    pub fn purge_item(&self, id: String) -> R<()> {
        self.call(move |c| Ok(c.session()?.edit(|st, _| st.purge_item(&id))?))?
    }

    /// The last sync did not reach the store. When it failed for another reason this is
    /// false and `VaultView::sync_error` says why.
    pub fn sync_is_offline(&self) -> R<bool> {
        self.call(|c| c.sync_offline)
    }

    /// Changes whenever something changes that the item's page shows, also a secret; `None`
    /// when the item is gone. It says when to draw the page again after a sync, and is made
    /// of times only, not of values.
    pub fn item_mark(&self, id: String) -> R<Option<u64>> {
        self.call(move |c| {
            let st = c.state()?;
            Ok(st.items.get(&id).map(|i| {
                let mut h = DefaultHasher::new();
                (i.title.hlc, i.title.hist.len(), i.tags.hlc, i.archived.hlc, i.trash.hlc, i.has_open_conflict()).hash(&mut h);
                for (key, f) in &i.fields {
                    (key, f.hlc, f.hist.len()).hash(&mut h);
                }
                for tag in &i.tags.val {
                    st.tags.get(tag).and_then(|t| t.val.as_ref()).map(|t| &t.color).hash(&mut h);
                }
                // These change without the item: renamed and recolored tags, renamed types, the days left.
                (tag_names(st, i), st.template_name(&i.template), gc::trash_days_left(i, hlc::now_millis())).hash(&mut h);
                h.finish()
            }))
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Draft, DraftField, Opened};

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

    fn vault(dir: &std::path::Path) -> (std::sync::Arc<Engine>, std::path::PathBuf) {
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let e = Engine::new(dir.join("home").display().to_string(), true);
        e.setup(true, "pw".into()).unwrap();
        let made = e.create_vault(store.display().to_string(), String::new(), String::new(), "V".into(), "PC".into(), "pw".into()).unwrap();
        assert!(matches!(made, Opened::Vault { .. }));
        (e, store)
    }

    fn add(e: &Engine, title: &str) -> String {
        let fields = vec![DraftField { name: "password".into(), value: "one".into(), kind: None }];
        e.save_item(Draft { item: None, template: "login".into(), title: title.into(), fields, tags: vec!["Work".into()] }).unwrap()
    }

    #[test]
    fn purged_items_are_gone_after_a_sync_too() {
        let dir = tempfile::tempdir().unwrap();
        let (e, _) = vault(dir.path());
        let id = add(&e, "Old");
        assert!(e.purge_item(id.clone()).is_err(), "only from the trash");
        e.delete_item(id.clone()).unwrap();
        e.sync().unwrap();
        e.purge_item(id.clone()).unwrap();
        assert!(e.trash().unwrap().is_empty());
        let v = e.sync().unwrap();
        assert!(!v.unsynced && v.alerts.is_empty() && e.item(id).is_err());
    }

    #[test]
    fn the_mark_of_an_item_follows_what_is_shown() {
        let dir = tempfile::tempdir().unwrap();
        let (e, _) = vault(dir.path());
        let (id, other) = (add(&e, "A"), add(&e, "B"));
        let mut last = e.item_mark(id.clone()).unwrap();
        assert!(last.is_some());
        let mut changed = |what: &str| {
            let now = e.item_mark(id.clone()).unwrap();
            assert_ne!(now, last, "{what}");
            last = now;
        };
        e.set_field(id.clone(), "password".into(), "two".into()).unwrap();
        changed("a secret");
        let tag = e.tags().unwrap()[0].clone();
        e.update_tag(tag.id, "Office".into(), tag.color).unwrap();
        changed("the name of a tag");
        let tag = e.tags().unwrap()[0].clone();
        e.update_tag(tag.id, tag.name, "#123abc".into()).unwrap();
        changed("the color of a tag");
        e.set_archived(id.clone(), true).unwrap();
        changed("the archive");
        e.set_field(other, "password".into(), "two".into()).unwrap();
        e.sync().unwrap();
        assert_eq!(e.item_mark(id.clone()).unwrap(), last, "not another item and not a sync");
        e.delete_item(id.clone()).unwrap();
        e.purge_item(id.clone()).unwrap();
        assert_eq!(e.item_mark(id).unwrap(), None);
    }

    #[test]
    fn new_tags_get_the_color_of_the_form() {
        let dir = tempfile::tempdir().unwrap();
        let (e, _) = vault(dir.path());
        let draft = |item: Option<String>, tags: &[&str]| Draft {
            item,
            template: "login".into(),
            title: "Mail".into(),
            fields: vec![],
            tags: tags.iter().map(|t| t.to_string()).collect(),
        };
        let new = |name: &str, color: &str| NewTag { name: name.into(), color: color.into() };
        let color = |name: &str| e.tags().unwrap().into_iter().find(|t| t.name == name).map(|t| t.color);
        let id = e.save_form(draft(None, &["Zoo", "Bank"]), None, vec![new("Zoo", "#123abc"), new("Bank", "pink"), new("Not chosen", "red")]).unwrap();
        assert_eq!((color("Zoo").as_deref(), color("Bank").as_deref(), color("Not chosen")), (Some("#123abc"), Some("pink"), None));
        let changes = || DraftChanges { original_title: "Mail".into(), removed_fields: vec![], added_tag_ids: vec![], removed_tag_ids: vec![] };
        e.save_form(draft(Some(id.clone()), &["Work", "bank"]), Some(changes()), vec![new("Work", "teal"), new("bank", "red")]).unwrap();
        assert_eq!((color("Work").as_deref(), color("Bank").as_deref()), (Some("teal"), Some("pink")), "a tag that is there keeps its color");
        assert!(e.save_form(draft(Some(id.clone()), &["Odd"]), Some(changes()), vec![new("Odd", "no color")]).is_err());

        let ids = |names: &[&str]| -> Vec<String> { names.iter().map(|n| e.tags().unwrap().into_iter().find(|t| t.name == *n).unwrap().id).collect() };
        assert_eq!(e.item_tags().unwrap().get(&id), Some(&ids(&["Bank", "Work", "Zoo"])));
        e.remove_tag(ids(&["Bank"]).remove(0)).unwrap();
        assert_eq!(e.item_tags().unwrap().get(&id), Some(&ids(&["Work", "Zoo"])));
    }

    #[test]
    fn an_unreachable_store_is_offline() {
        let dir = tempfile::tempdir().unwrap();
        let (e, store) = vault(dir.path());
        let away = dir.path().join("away");
        std::fs::rename(&store, &away).unwrap();
        add(&e, "Saved here");
        let v = e.sync().unwrap();
        assert!(v.unsynced && v.sync_error.is_some() && e.sync_is_offline().unwrap(), "{:?}", v.sync_error);
        std::fs::rename(&away, &store).unwrap();
        let v = e.sync().unwrap();
        assert!(!v.unsynced && v.sync_error.is_none() && !e.sync_is_offline().unwrap(), "{:?}", v.sync_error);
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
