use scimtest_core::configuration::SettingsPatch;

use super::{oidc::reveal, *};

#[test]
fn opening_another_lifecycle_form_starts_clean() {
    let mut fixture = Fixture::new();
    fixture.rt.update(|state, _| state.edit_lifecycle("joiner"));
    fixture.settle();
    assert!(matches!(
        &fixture.state().editor,
        Some(Editor::Lifecycle(form)) if form.kind == "joiner"
    ));
    fixture.type_text("Troy");
    assert!(fixture.state().editor_dirty);
    fixture.click("lifecycle-kinds/mover");
    let Some(Editor::Lifecycle(form)) = &fixture.state().editor else {
        panic!("the mover form is open");
    };
    assert_eq!(form.kind, "mover");
    assert!(!form.user.is_empty(), "the mover starts on an active user");
    assert!(!fixture.state().editor_dirty);
    fixture.click("lifecycle-kinds/joiner");
    assert_eq!(fixture.state().scratch.text, "");
    let Some(Editor::Lifecycle(form)) = &fixture.state().editor else {
        panic!("the joiner form is open");
    };
    assert_eq!(form.values()[0], "", "the new form does not keep old edits");
    fixture.press(Key::Escape);
    assert!(fixture.state().editor.is_none());
}

#[test]
fn running_a_joiner_adds_a_run_to_the_lifecycle_page() {
    let mut fixture = Fixture::new();
    fixture.click("nav-Lifecycle");
    assert!(fixture.state().lifecycle.runs.is_empty());
    assert!(fixture.has("lifecycle-empty"));
    fixture.click("joiner-field-0/input");
    fixture.type_text("Garrett");
    fixture.click("joiner-field-1/input");
    fixture.type_text("Lambert");
    fixture.click("joiner-field-2/input");
    fixture.type_text("garrett.lambert@greendale.edu");
    fixture.click("joiner-field-3/input");
    fixture.type_text("glambert");
    let group = fixture.state().visible_groups()[0].id.clone();
    fixture.click(&format!("joiner-group-{group}"));
    fixture.click("run-joiner");
    fixture.wait("the joiner run", |state| {
        !state.busy && !state.lifecycle.runs.is_empty()
    });
    assert!(
        fixture
            .state()
            .message
            .starts_with("joiner scenario started for Garrett Lambert")
    );
    let run = fixture.state().lifecycle.runs[0].clone();
    assert_eq!(run.kind, "joiner");
    assert!(fixture.has(&run.id));
    assert!(!fixture.has("lifecycle-empty"));
    assert_eq!(
        fixture.text("run-title").as_deref(),
        Some(format!("Joiner: {}", run.user).as_str())
    );
    assert!(fixture.has(&format!("{}/create", run.id)));
    let garrett = fixture.user_id("glambert");
    assert!(
        fixture
            .state()
            .visible_groups()
            .into_iter()
            .any(|saved| saved.id == group && saved.fields.member_ids.contains(&garrett))
    );
}

#[test]
fn joiner_requires_given_name_and_email() {
    let mut fixture = Fixture::new();
    fixture.click("nav-Lifecycle");
    fixture.click("run-joiner");
    assert!(fixture.state().failed);
    assert!(fixture.has("lifecycle-error"));
}

#[test]
fn running_a_mover_needs_a_user_and_changes_groups() {
    let mut fixture = Fixture::new();
    fixture.click("nav-Lifecycle");
    let abed = fixture.user_id("anadir");
    fixture.click("mover-user");
    let choice = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.role.starts_with("menuitem")
                && element
                    .label
                    .as_deref()
                    .is_some_and(|label| label.starts_with("Abed"))
        })
        .and_then(|element| element.key)
        .expect("Abed's choice");
    fixture.click(&choice);
    let group = fixture
        .state()
        .visible_groups()
        .into_iter()
        .find(|group| !group.fields.member_ids.contains(&abed))
        .expect("a group Abed is not in");
    fixture.click(&format!("mover-add-group-{}", group.id));
    fixture.click("run-mover");
    fixture.wait("the mover run", |state| {
        !state.busy && !state.lifecycle.runs.is_empty()
    });
    let run = fixture.state().lifecycle.runs[0].clone();
    assert_eq!(run.kind, "mover");
    assert_eq!(run.user_id, abed);
    assert!(fixture.has(&run.id));
    assert!(
        fixture
            .state()
            .visible_groups()
            .into_iter()
            .any(|saved| saved.id == group.id && saved.fields.member_ids.contains(&abed))
    );
}

#[test]
fn running_a_leaver_deactivates_the_user_and_renders_saml_logout_controls() {
    let mut fixture = Fixture::new();
    let id = fixture.state().selected.clone().expect("an environment");
    fixture
        .store
        .update_environment(
            &id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    saml_enabled: Some(true),
                    saml_entity_id: Some("https://portal.greendale.edu".into()),
                    saml_acs_url: Some("https://portal.greendale.edu/saml/acs".into()),
                    saml_slo_url: Some("https://portal.greendale.edu/saml/slo".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("enable SAML");
    fixture.store.signing_key_views(&id).expect("signing key");
    let troy = fixture.user_id("tbarnes");
    let troy_email = fixture
        .state()
        .visible_users()
        .into_iter()
        .find(|user| user.id == troy)
        .expect("Troy")
        .fields
        .email;
    fixture
        .state()
        .identity
        .saml_sign_in(
            "greendale-portal",
            &scimtest_core::oidc::Parameters::from([
                ("user_id".into(), troy.clone()),
                ("login_identifier".into(), troy_email),
            ]),
            "",
            "http://127.0.0.1:1",
            "",
            true,
        )
        .expect("create SAML session");
    fixture.click("nav-Lifecycle");
    fixture.click("leaver-user");
    let choice = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.role.starts_with("menuitem")
                && element
                    .label
                    .as_deref()
                    .is_some_and(|label| label.starts_with("Troy"))
        })
        .and_then(|element| element.key)
        .expect("Troy's choice");
    fixture.click(&choice);
    fixture.click("run-leaver");
    fixture.wait("the leaver run", |state| {
        !state.busy && !state.lifecycle.runs.is_empty()
    });
    let run = fixture.state().lifecycle.runs[0].clone();
    assert_eq!(run.kind, "leaver");
    let saml_step = run
        .steps
        .iter()
        .find(|step| step.can_send_logout())
        .expect("SAML SLO step");
    let binding_key = format!("logout-binding-{}-{}", run.id, saml_step.id);
    let send_key = format!("send-logout-{}-{}", run.id, saml_step.id);
    assert!(fixture.has(&binding_key));
    assert!(fixture.has(&send_key));
    reveal(&mut fixture, "lifecycle-scroll", &binding_key);
    fixture.click(&binding_key);
    let post_item = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.label.as_deref() == Some("HTTP-POST") && element.role.starts_with("menuitem")
        })
        .and_then(|element| element.key)
        .expect("HTTP-POST menu item");
    fixture.click(&post_item);
    assert_eq!(fixture.text(&binding_key).as_deref(), Some("HTTP-POST"));
    fixture.wait("the deactivated user", |state| {
        state.directory().is_some_and(|directory| {
            directory
                .users
                .iter()
                .any(|saved| saved.id == troy && !saved.fields.active)
        })
    });
}
