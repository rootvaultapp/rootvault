//! format.md §7.4: a vault changed by a newer build. Keys this build does not know are
//! kept; a state that needs a newer reader is read-only here.

use rootvault_core::crypto::KdfProfile;
use rootvault_core::{App, Error, Home, Session};

const P: KdfProfile = KdfProfile::insecure_test();
const PW: &[u8] = b"master password for tests 1";

fn app(dir: &std::path::Path, name: &str) -> App {
    App::setup(&Home::new(dir.join(format!("home-{name}"))), b"unlock", P).unwrap()
}

/// Two devices on one store folder.
fn two_devices(dir: &std::path::Path) -> (Session, Session) {
    let store = dir.join("store");
    let mut a = app(dir, "a").create_vault(&store, "Family", "Laptop", PW).unwrap();
    let (mut b, code) = app(dir, "b").begin_join(&store, "Phone").unwrap();
    let req = a.pending_requests().unwrap().into_iter().find(|r| r.name == "Phone").unwrap();
    assert_eq!(req.code, code);
    a.approve_request(&req.id, PW).unwrap();
    assert!(b.sync().unwrap().joined);
    (a, b)
}

fn add_note(s: &mut Session, title: &str) -> Result<String, Error> {
    s.edit(|st, c| st.add_item(c, "note", title))
}

#[test]
fn unknown_keys_written_elsewhere_survive_edits_here() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two_devices(dir.path());
    let id = add_note(&mut a, "One").unwrap();
    // A newer build on the laptop adds keys this build does not know.
    a.edit(|st, c| {
        let h = c.tick();
        st.extra.insert("future".into(), serde_json::json!({"hlc": h, "val": "x"}));
        st.items.get_mut(&id).unwrap().extra.insert("pins".into(), serde_json::json!({"hlc": h, "val": 7}));
        Ok(())
    })
    .unwrap();
    b.sync().unwrap();
    assert!(!b.is_read_only());
    // The phone edits the same item and writes a merged snapshot.
    b.edit(|st, c| st.set_value(c, &id, "notes", "from the phone", None)).unwrap();
    a.sync().unwrap();
    let st = a.state().unwrap();
    assert_eq!(st.extra["future"]["val"], "x");
    assert_eq!(st.items[&id].extra["pins"]["val"], 7);
    assert_eq!(st.items[&id].field("notes").unwrap().value, "from the phone");
}

#[test]
fn a_newer_state_version_makes_the_vault_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two_devices(dir.path());
    add_note(&mut a, "One").unwrap();
    a.edit(|st, _| {
        st.v = 2;
        Ok(())
    })
    .unwrap();
    b.sync().unwrap();
    assert!(b.needs_update() && b.is_read_only());
    assert!(b.alerts().is_empty(), "not a security alert");
    assert_eq!(b.state().unwrap().items.len(), 1, "the content is still shown");
    assert!(matches!(add_note(&mut b, "Two"), Err(Error::NeedsUpdate(2))));
}

#[test]
fn a_newer_state_in_a_shape_this_build_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b) = two_devices(dir.path());
    let id = add_note(&mut a, "One").unwrap();
    b.sync().unwrap();
    // A newer build changes the shape of a known key (here: an item title that is no
    // longer a register) and raises the version.
    a.edit(|st, _| {
        st.v = 2;
        st.items.get_mut(&id).unwrap().extra.insert("title".into(), serde_json::json!(5));
        Ok(())
    })
    .unwrap();
    let r = b.sync().unwrap();
    assert!(r.new_alerts.is_empty(), "no tamper alert: {:?}", r.new_alerts);
    assert!(b.needs_update() && b.is_read_only());
    assert_eq!(b.state().unwrap().items[&id].title.val, "One", "the last readable content stays");
    assert!(matches!(add_note(&mut b, "Two"), Err(Error::NeedsUpdate(2))));
}
