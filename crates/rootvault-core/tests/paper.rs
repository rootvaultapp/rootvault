//! Paper backups against a real vault folder (design.md §16).

mod common;

use std::fs;
use std::path::Path;

use common::{Env, PW, add_note};
use rootvault_core::paper::{KeyPlace, PaperBackup, PaperInput, PaperOptions, PaperSecret, Split};
use rootvault_core::vault::Status;
use rootvault_core::{Error, Session};

fn scan(b: &PaperBackup, password: &[u8]) -> PaperSecret {
    let mut i = PaperInput::new();
    for t in b.qr_texts() {
        i.add(t).unwrap();
    }
    i.open(b.key().unwrap_or(""), password).unwrap()
}

fn type_in(b: &PaperBackup, password: &[u8]) -> PaperSecret {
    let mut i = PaperInput::new();
    i.add(&b.typed_codes()[0]).unwrap();
    i.open(b.key().unwrap_or(""), password).unwrap()
}

fn titles(s: &Session) -> Vec<String> {
    let mut v: Vec<String> = s.state().unwrap().items.values().filter(|i| !i.is_trashed()).map(|i| i.title.val.clone()).collect();
    v.sort();
    v
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let p = e.unwrap().path();
        let t = to.join(p.file_name().unwrap());
        if p.is_dir() { copy_dir(&p, &t) } else { fs::copy(&p, &t).map(|_| ()).unwrap() }
    }
}

#[test]
fn restore_adds_a_device_and_keeps_the_sheet() {
    let env = Env::new();
    let store = env.path("vault");
    let mut laptop = env.app("laptop").create_vault(&store, "Main", "Laptop", PW).unwrap();
    add_note(&mut laptop, "First");
    assert!(matches!(laptop.create_paper(&PaperOptions::default(), b"wrong"), Err(Error::WrongPassword)));
    assert_eq!(laptop.members().unwrap().len(), 1);
    let b = laptop.create_paper(&PaperOptions::default(), PW).unwrap();
    add_note(&mut laptop, "Second");

    let p = &laptop.papers().unwrap()[0];
    assert_eq!((p.name.as_str(), p.by.as_str(), p.device), ("Paper backup", "Laptop", b.device));
    assert!(p.hints.is_empty() && p.info.protected);
    assert_eq!(laptop.next_paper_name(), "Paper backup 2");

    for (n, secret) in [scan(&b, PW), type_in(&b, PW)].into_iter().enumerate() {
        let mut app = env.app(&format!("new{n}"));
        let before = fs::read_dir(store.join("chain")).unwrap().count();
        let mut access = app.open_paper(&secret, &store).unwrap();
        assert_eq!((access.vault_name(), access.items()), ("Main", 2));
        if n == 0 {
            assert_eq!(access.last_change().unwrap().1, "Laptop");
        }
        assert!(access.problem().is_none());
        assert!(matches!(app.join_with_paper(&mut access, "Phone", b"wrong"), Err(Error::WrongPassword)));
        assert_eq!(fs::read_dir(store.join("chain")).unwrap().count(), before);
        assert_eq!(fs::read_dir(store.join("pending")).unwrap().count(), 0);
        assert!(app.vaults().unwrap().is_empty());
        let mut s = app.join_with_paper(&mut access, &format!("Phone {n}"), PW).unwrap();
        assert_eq!(titles(&s), ["First", "Second"]);
        assert!(app.join_with_paper(&mut access, "Again", PW).is_err(), "held already");
        // The new device is a full member.
        s.edit(|st, c| st.set_title(c, &st.resolve_item("Second", false)?, "Second")).unwrap();
        laptop.sync().unwrap();
        assert!(laptop.alerts().is_empty());
        assert_eq!(laptop.members().unwrap().len(), 3 + n);
        assert_eq!(s.papers().unwrap().len(), 1);
    }

    // Removed from the vault, the sheet opens nothing, scanned or typed.
    laptop.revoke(&b.device, PW).unwrap();
    assert!(laptop.papers().unwrap().is_empty());
    let app = env.app("late");
    for secret in [scan(&b, PW), type_in(&b, PW)] {
        let e = app.open_paper(&secret, &store).err().unwrap();
        assert!(e.to_string().contains("removed from the vault"), "{e}");
    }
}

#[test]
fn old_master_password_opens_the_sheet_and_the_new_one_the_vault() {
    let env = Env::new();
    let store = env.path("vault");
    let mut laptop = env.app("laptop").create_vault(&store, "Main", "Laptop", PW).unwrap();
    add_note(&mut laptop, "First");
    let b = laptop.create_paper(&PaperOptions::default(), PW).unwrap();
    let open = laptop.create_paper(&PaperOptions { name: "Open".into(), protect: false, ..Default::default() }, PW).unwrap();
    laptop.change_master_password(PW, b"new password").unwrap();
    let hints: Vec<usize> = laptop.papers().unwrap().iter().map(|p| p.hints.len()).collect();
    assert_eq!(hints, [1, 0]);

    let mut i = PaperInput::new();
    i.add(b.qr_texts()[0]).unwrap();
    assert!(i.open(b.key().unwrap(), b"new password").err().unwrap().to_string().contains("older one"));
    let secret = i.open(b.key().unwrap(), PW).unwrap();
    let mut app = env.app("new");
    let mut access = app.open_paper(&secret, &store).unwrap();
    assert!(matches!(app.join_with_paper(&mut access, "Phone", PW), Err(Error::WrongPassword)));

    // The new password is forgotten: copy everything into a new vault, with history,
    // trash and tags.
    laptop
        .edit(|st, c| {
            let id = st.resolve_item("First", false)?;
            st.set_value(c, &id, "notes", "changed", None)?;
            st.add_tag(c, "Work", "red")?;
            let gone = st.add_item(c, "note", "Gone")?;
            st.delete_item(c, &gone)
        })
        .unwrap();
    let access = app.open_paper(&scan(&open, b""), &store).unwrap();
    let mut copy = app.copy_with_paper(&access, &env.path("copy"), "Main again", "Phone", b"third").unwrap();
    assert_eq!(titles(&copy), ["First"]);
    let st = copy.state().unwrap();
    assert_eq!(st.items.len(), 2);
    assert!(st.tag_by_name("Work").is_some());
    let first = st.item(&st.resolve_item("First", false).unwrap()).unwrap();
    assert_eq!(first.fields["notes"].hist.len(), 1);
    assert!(copy.papers().unwrap().is_empty());
    copy.verify_master_password(b"third").unwrap();
    copy.edit(|st, c| st.set_title(c, &st.resolve_item("First", false)?, "Edited")).unwrap();
    copy.sync().unwrap();
    assert!(copy.alerts().is_empty() && !copy.is_unsynced());
    assert_eq!(titles(&copy), ["Edited"]);
    // The old vault is as it was.
    laptop.sync().unwrap();
    assert_eq!(titles(&laptop), ["First"]);
    assert!(laptop.alerts().is_empty());
}

#[test]
fn split_backup_and_separate_key() {
    let env = Env::new();
    let store = env.path("vault");
    let mut laptop = env.app("laptop").create_vault(&store, "Main", "Laptop", PW).unwrap();
    add_note(&mut laptop, "First");
    let o = PaperOptions { name: "Family".into(), key: KeyPlace::Separate, protect: false, split: Some(Split { need: 2, of: 3 }) };
    let b = laptop.create_paper(&o, PW).unwrap();
    assert_eq!(laptop.members().unwrap().len(), 2, "all sheets are one device");
    assert_eq!(laptop.papers().unwrap()[0].info.split, o.split);
    let mut i = PaperInput::new();
    i.add(b.qr_texts()[2]).unwrap();
    assert!(!i.is_complete() && i.open(b.key().unwrap(), b"").is_err());
    i.add(&b.typed_codes()[0]).unwrap();
    let mut app = env.app("new");
    let mut access = app.open_paper(&i.open(b.key().unwrap(), b"").unwrap(), &store).unwrap();
    assert_eq!(app.join_with_paper(&mut access, "Phone", PW).unwrap().status(), Status::Active);
}

#[test]
fn a_store_from_before_the_print_is_refused() {
    let env = Env::new();
    let store = env.path("vault");
    let mut laptop = env.app("laptop").create_vault(&store, "Main", "Laptop", PW).unwrap();
    add_note(&mut laptop, "Old");
    copy_dir(&store, &env.path("before"));
    let b = laptop.create_paper(&PaperOptions::default(), PW).unwrap();
    let other = env.path("other");
    env.app("other").create_vault(&other, "Other", "Other", PW).unwrap();
    let app = env.app("new");
    for secret in [scan(&b, PW), type_in(&b, PW)] {
        for wrong in [env.path("before"), other.clone()] {
            let e = app.open_paper(&secret, &wrong).err().unwrap();
            assert!(e.to_string().contains("older copy"), "{e}");
        }
    }
    // Moving the vault makes the maker suggest a new print.
    laptop.relocate(&env.path("moved")).unwrap();
    assert_eq!(laptop.papers().unwrap()[0].hints.len(), 1);
    // The sheet still works there.
    app.open_paper(&type_in(&b, PW), &env.path("moved")).unwrap();
}

#[test]
fn a_fork_blocks_joining_but_not_copying() {
    let env = Env::new();
    let store = env.path("vault");
    let mut laptop = env.app("laptop").create_vault(&store, "Main", "Laptop", PW).unwrap();
    add_note(&mut laptop, "First");
    let b = laptop.create_paper(&PaperOptions::default(), PW).unwrap();
    copy_dir(&store, &env.path("fork"));
    copy_dir(&env.path("home-laptop"), &env.path("home-twin"));
    // The same device, in a copy of the store, writes a competing block.
    let twin = env.app("twin");
    let id = twin.vaults().unwrap()[0].local_id.clone();
    let mut twin = twin.open_vault(&id).unwrap();
    twin.relocate(&env.path("fork")).unwrap();
    twin.create_paper(&PaperOptions { name: "B".into(), ..Default::default() }, PW).unwrap();
    laptop.create_paper(&PaperOptions { name: "A".into(), ..Default::default() }, PW).unwrap();
    copy_dir(&env.path("fork"), &store);

    let mut app = env.app("new");
    let mut access = app.open_paper(&scan(&b, PW), &store).unwrap();
    assert!(access.problem().unwrap().contains("fork"));
    assert!(app.join_with_paper(&mut access, "Phone", PW).is_err());
    assert!(app.vaults().unwrap().is_empty());
    let copy = app.copy_with_paper(&access, &env.path("copy"), "Main", "Phone", b"new").unwrap();
    assert_eq!(titles(&copy), ["First"]);
}
