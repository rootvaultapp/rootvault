use rootvault_core::crypto::KdfProfile;
use rootvault_core::{App, Home};
use rootvault_ffi::{Draft, DraftChanges, DraftField, Engine};

fn field(name: &str, value: &str) -> DraftField {
    DraftField {
        name: name.into(),
        value: value.into(),
        kind: None,
    }
}

#[test]
fn edit_keeps_updates_made_after_the_form_opened() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let phone = dir.path().join("phone");
    let engine = Engine::new(phone.to_string_lossy().into_owned(), true);
    engine.setup(false, "test-pin".into()).unwrap();
    engine
        .create_vault(
            store.to_string_lossy().into_owned(),
            String::new(),
            String::new(),
            "Test vault".into(),
            "Phone".into(),
            "test master".into(),
        )
        .unwrap();
    let id = engine
        .save_item(Draft {
            item: None,
            template: "login".into(),
            title: "Opening title".into(),
            fields: vec![
                field("url", "https://old.example"),
                field("password", "synthetic-old"),
            ],
            tags: vec!["Keep".into(), "Remove".into()],
        })
        .unwrap();

    let local_id = engine.vaults().unwrap().pop().unwrap().local_id;
    let app = App::open(&Home::new(phone), b"test-pin", KdfProfile::insecure_test()).unwrap();
    let mut other = app.open_vault(&local_id).unwrap();
    other.defer_uploads(true);
    let add_id = other
        .edit(|st, clk| st.add_tag(clk, "Add", "blue"))
        .unwrap();
    engine.sync().unwrap();

    let opening = engine.item_for_edit(id.clone()).unwrap();
    assert_eq!(
        opening
            .fields
            .iter()
            .find(|f| f.key == "password")
            .unwrap()
            .value
            .as_deref(),
        Some("synthetic-old")
    );
    assert!(
        engine
            .item(id.clone())
            .unwrap()
            .fields
            .iter()
            .find(|f| f.key == "password")
            .unwrap()
            .value
            .is_none()
    );
    let remove_id = opening
        .tags
        .iter()
        .find(|t| t.name == "Remove")
        .unwrap()
        .id
        .clone();
    let keep_id = opening
        .tags
        .iter()
        .find(|t| t.name == "Keep")
        .unwrap()
        .id
        .clone();
    other
        .edit(|st, clk| {
            st.set_title(clk, &id, "Other title")?;
            st.set_value(clk, &id, "url", "https://latest.example", None)?;
            st.set_value(clk, &id, "password", "synthetic-latest", None)?;
            st.update_tag(clk, "Remove", Some("Renamed remove"), None)?;
            st.update_tag(clk, "Keep", Some("Renamed keep"), None)?;
            st.update_tag(clk, "Add", Some("Renamed add"), None)?;
            st.set_item_tags(
                clk,
                &id,
                &[
                    "Renamed keep".into(),
                    "Renamed remove".into(),
                    "Concurrent".into(),
                ],
            )?;
            Ok(())
        })
        .unwrap();

    engine
        .save_item_changes(
            Draft {
                item: Some(id.clone()),
                template: "login".into(),
                title: opening.title.clone(),
                fields: vec![field("username", "synthetic-user")],
                tags: vec!["New typed tag".into()],
            },
            DraftChanges {
                original_title: opening.title,
                removed_fields: vec![],
                added_tag_ids: vec![add_id.clone()],
                removed_tag_ids: vec![remove_id],
            },
        )
        .unwrap();

    let saved = engine.item_for_edit(id.clone()).unwrap();
    assert_eq!(saved.title, "Other title");
    assert!(saved.selected_tag_ids.contains(&keep_id));
    assert!(saved.selected_tag_ids.contains(&add_id));
    assert_eq!(
        engine.item(id.clone()).unwrap().tags,
        ["Concurrent", "New typed tag", "Renamed add", "Renamed keep"]
    );
    assert_eq!(
        engine.field_value(id.clone(), "url".into()).unwrap(),
        "https://latest.example"
    );
    assert_eq!(
        engine.field_value(id.clone(), "password".into()).unwrap(),
        "synthetic-latest"
    );
    assert_eq!(
        engine.field_value(id.clone(), "username".into()).unwrap(),
        "synthetic-user"
    );

    engine
        .save_item_changes(
            Draft {
                item: Some(id.clone()),
                template: "login".into(),
                title: String::new(),
                fields: vec![],
                tags: vec![],
            },
            DraftChanges {
                original_title: saved.title,
                removed_fields: vec![],
                added_tag_ids: vec![],
                removed_tag_ids: vec![],
            },
        )
        .unwrap();
    assert_eq!(engine.item(id).unwrap().title, "latest.example");
}
