use rune::Key;
use scimtest_core::configuration::SettingsPatch;

use super::{Fixture, oidc::reveal};
use crate::workspace::{Editor, connection::Export, environment::Section};

fn wizard(fixture: &Fixture) -> (Section, String, bool) {
    let state = fixture.state();
    let Some(Editor::Environment { settings, .. }) = &state.editor else {
        panic!("the environment editor must be open");
    };
    (settings.section, state.message.clone(), state.failed)
}

fn assert_section_tabbing(section: Section, want: usize) {
    let mut fixture = Fixture::new();
    fixture.rt.update(move |state, _| {
        let environment = state
            .directory()
            .map(|directory| directory.environment.clone());
        state.edit_environment(environment.as_ref());
        if let Some(Editor::Environment { settings, .. }) = &mut state.editor {
            settings.section = section;
            settings.toggles.insert("oidc_enabled", true);
            settings.toggles.insert("saml_enabled", true);
            settings.toggles.insert("scim_enabled", true);
        }
        state
            .disclosures
            .extend(["oidc-claims", "saml-signing", "saml-mappings"]);
    });
    fixture.settle();
    for (key, shift) in [("tab", false), ("shift-tab", true)] {
        let mut visited = Vec::new();
        let mut seen_focus = std::collections::HashSet::new();
        for _ in 0..100 {
            fixture.rt.key(rune::KeyEvent {
                key: Key::Tab,
                mods: rune::Mods {
                    shift,
                    ..Default::default()
                },
            });
            fixture.frame();
            fixture.frame();
            let elements = fixture.rt.elements();
            let Some(focused) = elements.iter().find(|element| element.focused) else {
                continue;
            };
            if !seen_focus.insert(focused.path.clone()) {
                break;
            }
            let in_panel = elements.iter().any(|element| {
                element.key.as_deref() == Some("environment-setup-panel")
                    && focused.path.starts_with(&element.path)
            });
            if !in_panel || focused.role != "textbox" {
                continue;
            }
            // Rune reveals focus in the nearest scroll view only, and a text area scrolls
            // itself, so only single-line fields are checked against the panel's viewport.
            let [_, top, _, height] = focused.visible;
            assert!(
                focused.path.contains("/scroll/")
                    || (height > 0.0 && top >= 0.0 && top + height <= 788.0),
                "{key}: {} is out of view at {:?}",
                focused.path,
                focused.visible
            );
            if !visited.contains(&focused.path) {
                visited.push(focused.path.clone());
            }
        }
        assert_eq!(visited.len(), want, "{section:?} {key}: {visited:#?}");
    }
}

#[test]
fn tabbing_moves_through_every_general_environment_field() {
    assert_section_tabbing(Section::General, 2);
}

#[test]
fn tabbing_moves_through_every_oidc_environment_field() {
    assert_section_tabbing(Section::Oidc, 11);
}

#[test]
fn tabbing_moves_through_every_saml_environment_field() {
    assert_section_tabbing(Section::Saml, 11);
}

#[test]
fn tabbing_moves_through_every_scim_environment_field() {
    assert_section_tabbing(Section::Scim, 2);
}

#[test]
fn environment_wizard_blocks_next_and_save_until_required_fields_are_set() {
    let mut fixture = Fixture::new();
    fixture.rt.update(|state, _| state.edit_environment(None));
    fixture.settle();
    fixture.click("wizard-next");
    let (step, message, failed) = wizard(&fixture);
    assert_eq!(step, Section::General);
    assert_eq!(message, "Enter an environment name.");
    assert!(failed);
    assert_eq!(
        fixture.text("editor-error").as_deref(),
        Some("Enter an environment name.")
    );

    fixture.click("environment-name/input");
    fixture.type_text("Troy Portal");
    if let Some(Editor::Environment { slug, .. }) = &fixture.state().editor {
        assert_eq!(slug.text, "troy-portal");
    }
    fixture.click("wizard-next");
    let (step, _, failed) = wizard(&fixture);
    assert_eq!(step, Section::Oidc);
    assert!(!failed);

    fixture.click("oidc_enabled-switch");
    assert_eq!(
        fixture.text("oidc_enabled-state").as_deref(),
        Some("Enabled")
    );
    assert!(fixture.state().editor_dirty);
    fixture.click("step-0");
    assert_eq!(wizard(&fixture).0, Section::General);
    let directories = fixture.state().directories.len();
    fixture.click("save");
    let (step, message, failed) = wizard(&fixture);
    assert_eq!(step, Section::Oidc);
    assert_eq!(message, "OIDC needs Client ID, Redirect URIs.");
    assert!(failed);
    assert_eq!(fixture.state().directories.len(), directories);

    fixture.click("oidc_client_id/input");
    fixture.type_text("greendale-portal");
    fixture.click("oidc_redirect_uris/input");
    fixture.type_text("https://portal.greendale.edu/callback");
    fixture.click("step-4");
    assert_eq!(wizard(&fixture).0, Section::Review);
    assert_eq!(
        fixture.text("review-oidc_enabled").as_deref(),
        Some("OIDC: Configured")
    );
    fixture.click("review-oidc_enabled");
    assert_eq!(wizard(&fixture).0, Section::Oidc);
    fixture.click("step-4");
    assert_eq!(wizard(&fixture).0, Section::Review);
    fixture.click("save");
    fixture.wait("the save", |state| !state.busy && state.editor.is_none());
    assert_eq!(fixture.state().message, "Environment saved");
    let saved = fixture
        .state()
        .directory()
        .expect("the new environment is selected")
        .environment
        .clone();
    assert_eq!(saved.name, "Troy Portal");
    assert_eq!(saved.slug, "troy-portal");
    assert_eq!(saved.settings.oidc_client_id, "greendale-portal");
    assert_eq!(
        saved.settings.oidc_redirect_uris,
        ["https://portal.greendale.edu/callback"]
    );
}

#[test]
fn new_environment_auto_slugifies_until_user_edits_slug() {
    let mut fixture = Fixture::new();
    fixture.rt.update(|state, _| state.edit_environment(None));
    fixture.settle();

    fixture.click("environment-name/input");
    fixture.type_text("Study Room F");
    let slug_text = match &fixture.state().editor {
        Some(Editor::Environment { slug, .. }) => slug.text.clone(),
        _ => panic!("expected environment editor"),
    };
    assert_eq!(slug_text, "study-room-f");

    fixture.click("environment-slug/input");
    fixture.type_text("-custom");
    fixture.click("environment-name/input");
    fixture.type_text(" Annex");
    let slug_text = match &fixture.state().editor {
        Some(Editor::Environment { slug, .. }) => slug.text.clone(),
        _ => panic!("expected environment editor"),
    };
    assert_eq!(slug_text, "study-room-f-custom");
}

#[test]
fn entra_persona_conditionally_shows_groups_overage_threshold() {
    let mut fixture = Fixture::new();
    fixture.click("environment-settings");
    assert!(!fixture.has("groups_overage_threshold/input"));

    fixture.click("persona-picker");
    let entra = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.label.as_deref() == Some("Microsoft Entra ID")
                && element.role.starts_with("menuitem")
        })
        .and_then(|element| element.key)
        .expect("the Microsoft Entra ID choice");
    fixture.click(&entra);
    assert!(fixture.has("groups_overage_threshold/input"));

    fixture.click("persona-picker");
    let generic = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.label.as_deref() == Some("Generic") && element.role.starts_with("menuitem")
        })
        .and_then(|element| element.key)
        .expect("the Generic choice");
    fixture.click(&generic);
    assert!(!fixture.has("groups_overage_threshold/input"));
}

#[test]
fn choices_and_toggles_save_with_the_environment() {
    let mut fixture = Fixture::new();
    fixture.click("environment-settings");
    fixture.click("persona-picker");
    let okta = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.label.as_deref() == Some("Okta") && element.role.starts_with("menuitem")
        })
        .and_then(|element| element.key)
        .expect("the Okta choice");
    fixture.click(&okta);
    assert_eq!(fixture.text("persona-picker").as_deref(), Some("Okta"));
    fixture.click("include_groups_claim");
    fixture.click("step-3");
    fixture.click("scim_enabled-switch");
    fixture.click("scim_base_url/input");
    fixture.type_text("https://portal.greendale.edu/scim/v2");
    fixture.click("scim_bearer_token/input");
    fixture.type_text("human-beings");
    fixture.click("scim_bearer_token/input/trailing/reveal");
    let reveal = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element
                .path
                .ends_with("scim_bearer_token/input/trailing/reveal")
        })
        .expect("the reveal button");
    assert_eq!(reveal.label.as_deref(), Some("Hide Bearer token"));
    fixture.click("save");
    fixture.wait("the save", |state| !state.busy && state.editor.is_none());
    let settings = &fixture
        .state()
        .directory()
        .expect("the environment is still selected")
        .environment
        .settings;
    assert_eq!(settings.persona, "okta");
    assert!(settings.include_groups_claim);
    assert!(settings.scim_enabled);
    assert_eq!(settings.scim_bearer_token, "human-beings");
}

#[test]
fn oidc_and_saml_steps_list_the_values_to_copy_into_the_app() {
    let mut fixture = Fixture::new();
    let clipboard = rune::clipboard::memory();
    fixture.rt.use_clipboard(&clipboard);
    let environment = fixture.state().selected.clone().unwrap();
    fixture
        .store
        .update_environment(
            &environment,
            scimtest_core::model::EnvironmentPatch {
                settings: SettingsPatch {
                    oidc_enabled: Some(true),
                    oidc_client_id: Some("greendale-portal".into()),
                    oidc_client_secret: Some("senor-chang-secret".into()),
                    oidc_redirect_uris: Some(vec!["https://portal.greendale.edu/cb".into()]),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    fixture.wait("snapshot", |state| {
        state
            .directory()
            .is_some_and(|dir| dir.environment.settings.oidc_client_secret == "senor-chang-secret")
    });
    let certificate = fixture
        .store
        .active_signing_key(&environment)
        .unwrap()
        .stored
        .certificate_pem;
    fixture.rt.update(|state, _| {
        let environment = state
            .directory()
            .map(|directory| directory.environment.clone());
        state.edit_environment(environment.as_ref());
        if let Some(Editor::Environment { settings, .. }) = &mut state.editor {
            settings.section = Section::Oidc;
        }
    });
    fixture.settle();
    let issuer = "http://127.0.0.1:1/oidc/greendale-portal";
    for (row, want) in [
        ("oidc-issuer", issuer.to_owned()),
        (
            "oidc-discovery",
            format!("{issuer}/.well-known/openid-configuration"),
        ),
        ("oidc-authorize", format!("{issuer}/authorize")),
        ("oidc-token", format!("{issuer}/token")),
        ("oidc-jwks", format!("{issuer}/jwks")),
    ] {
        assert_eq!(fixture.text(&format!("{row}-value")), Some(want.clone()));
        reveal(&mut fixture, "editor-content", &format!("{row}-copy"));
        fixture.click(&format!("{row}-copy"));
        assert_eq!(
            clipboard.text().as_deref().map(String::as_str),
            Some(want.as_str()),
            "{row}"
        );
    }

    // Saved OIDC client secret is pre-populated and revealable in both the input and setup card (v3.4.1 68cce86).
    reveal(&mut fixture, "editor-content", "oidc-client-secret-reveal");
    assert_eq!(
        fixture.text("oidc-client-secret-value").as_deref(),
        Some("••••••••••••••••••")
    );
    fixture.click("oidc-client-secret-reveal");
    assert_eq!(
        fixture.text("oidc-client-secret-value").as_deref(),
        Some("senor-chang-secret")
    );
    fixture.click("oidc-client-secret-copy");
    assert_eq!(
        clipboard.text().as_deref().map(String::as_str),
        Some("senor-chang-secret")
    );
    assert!(fixture.has("save-oidc-config"));

    fixture.rt.update(|state, _| {
        if let Some(Editor::Environment { settings, .. }) = &mut state.editor {
            settings.section = Section::Saml;
        }
    });
    fixture.settle();
    let prefix = "http://127.0.0.1:1/saml/greendale-portal";
    for (row, want) in [
        ("saml-sso", format!("{prefix}/sso")),
        ("saml-slo", format!("{prefix}/slo")),
        ("saml-idp-entity", format!("{prefix}/metadata")),
        ("saml-certificate", certificate),
    ] {
        reveal(&mut fixture, "editor-content", &format!("{row}-copy"));
        fixture.click(&format!("{row}-copy"));
        assert_eq!(
            clipboard.text().as_deref().map(String::as_str),
            Some(want.as_str()),
            "{row}"
        );
    }
    assert!(fixture.has("save-saml-metadata"));
    assert!(fixture.has("save-saml-certificate"));
}

#[test]
fn a_new_environment_waits_for_an_endpoint_name_and_a_save() {
    let mut fixture = Fixture::new();
    fixture.rt.update(|state, _| {
        state.edit_environment(None);
        if let Some(Editor::Environment { settings, .. }) = &mut state.editor {
            settings.section = Section::Saml;
        }
    });
    fixture.settle();
    assert!(fixture.has("saml-sso-value"));
    assert_eq!(
        fixture.text("saml-sso-value").as_deref(),
        Some("Enter an endpoint name to generate this URL")
    );
    assert!(!fixture.has("save-saml-metadata"));
    assert_eq!(
        fixture.text("saml-certificate-value"),
        Some("Save the environment to show its signing certificate.".into())
    );

    fixture.rt.update(|state, _| {
        if let Some(Editor::Environment { name, .. }) = &mut state.editor {
            name.text = "Troy and Abed's Dreamatorium".into();
        }
    });
    fixture.settle();
    assert_eq!(
        fixture.text("saml-sso-value").as_deref(),
        Some("http://127.0.0.1:1/saml/troy-and-abed-s-dreamatorium/sso")
    );
}

#[test]
fn saml_metadata_and_certificate_save_to_the_chosen_files() {
    let mut fixture = Fixture::new();
    let environment = fixture.state().selected.clone().unwrap();
    let certificate = fixture
        .store
        .active_signing_key(&environment)
        .unwrap()
        .stored
        .certificate_pem;
    let directory = tempfile::tempdir().unwrap();
    for (export, file_name, saved) in [
        (
            Export::Metadata,
            "greendale-portal-idp-metadata.xml",
            "SAML metadata",
        ),
        (
            Export::Certificate,
            "greendale-portal-idp-certificate.pem",
            "Certificate",
        ),
    ] {
        let id = environment.clone();
        fixture
            .rt
            .update(move |state, tx| state.export_connection(id, export, true, tx));
        fixture.frame();
        let (_, options) = fixture.rt.file_dialog().expect("a save dialog");
        assert_eq!(options.file_name.as_deref(), Some(file_name));
        let path = directory.path().join(file_name);
        fixture.rt.resolve_file_dialog(Some(path.clone())).unwrap();
        fixture.wait("the save", |state| !state.busy);
        assert_eq!(
            fixture.state().message,
            format!("{saved} saved to {}", path.display())
        );
        let contents = std::fs::read_to_string(&path).unwrap();
        match export {
            Export::Metadata => assert!(
                contents
                    .contains(r#"entityID="http://127.0.0.1:1/saml/greendale-portal/metadata""#)
            ),
            _ => assert_eq!(contents, certificate),
        }
    }
}

#[test]
fn browser_pairing_is_available_only_when_connected_and_does_not_edit_settings() {
    let mut fixture = Fixture::new();
    fixture.click("idp-tunnel");
    assert!(!fixture.has("pairing-code"));
    fixture.click("cancel");
    fixture.rt.update(|state, _| {
        state.tunnel_snapshot = scimtest_core::tunnel::Snapshot {
            supported: true,
            connected: true,
            public_url: Some("https://scimtest.example/greendale".into()),
            ..Default::default()
        };
    });
    fixture.settle();
    fixture.click("footer-tunnel-status");
    assert!(fixture.has("pairing-code"));
    fixture.click("pairing-code");
    fixture.type_text("123 456");
    fixture.press(Key::Enter);
    let Some(Editor::Idp { pairing_status, .. }) = &fixture.state().editor else {
        panic!("pairing must leave the dialog open");
    };
    assert!(
        pairing_status.contains("Invalid or expired code"),
        "{pairing_status}"
    );
    assert!(!fixture.state().editor_dirty);
}

#[test]
fn idp_modal_renders_tunnel_states_and_disables_base_url_when_connected() {
    let mut fixture = Fixture::new();
    fixture.click("idp-tunnel");
    assert!(fixture.has("idp"));
    assert!(fixture.has("idp-base-url/input"));
    assert!(fixture.has("trust-forwarded-headers"));

    fixture.rt.update(|state, _| {
        state.tunnel_snapshot = scimtest_core::tunnel::Snapshot {
            supported: true,
            connected: true,
            public_url: Some("https://greendale.scimtest.dev".into()),
            client_ip: Some("198.51.100.42".into()),
            ..Default::default()
        };
    });
    fixture.settle();
    fixture.click("idp-base-url/input");
    fixture.type_text("https://city-college.example");
    if let Some(Editor::Idp { base_url, .. }) = &fixture.state().editor {
        assert_eq!(base_url.text, "");
    } else {
        panic!("expected IDP editor");
    }

    fixture.rt.update(|state, _| {
        state.tunnel_snapshot = scimtest_core::tunnel::Snapshot {
            supported: true,
            retry_available: true,
            error: "connection refused".into(),
            ..Default::default()
        };
    });
    fixture.settle();
    assert!(fixture.has("tunnel-error"));
    assert!(fixture.has("retry-tunnel"));
    fixture.click("idp-base-url/input");
    fixture.type_text("https://idp.greendale.edu");
    if let Some(Editor::Idp { base_url, .. }) = &fixture.state().editor {
        assert_eq!(base_url.text, "https://idp.greendale.edu");
    }

    fixture.rt.update(|state, _| {
        state.tunnel_snapshot = scimtest_core::tunnel::Snapshot {
            supported: true,
            enrollment_url: "https://github.com/login/device".into(),
            enrollment_code: "DEAN-1234".into(),
            ..Default::default()
        };
    });
    fixture.settle();
    assert!(fixture.has("authorize-tunnel"));
}

#[test]
fn allow_any_oidc_redirect_is_disabled_when_tunnel_is_connected() {
    let mut fixture = Fixture::new();
    fixture.rt.update(|state, _| {
        state.tunnel_snapshot = scimtest_core::tunnel::Snapshot {
            supported: true,
            connected: true,
            public_url: Some("https://greendale.scimtest.dev".into()),
            ..Default::default()
        };
        let environment = state
            .directory()
            .map(|directory| directory.environment.clone());
        state.edit_environment(environment.as_ref());
        if let Some(Editor::Environment { settings, .. }) = &mut state.editor {
            settings.section = Section::Oidc;
            settings.toggles.insert("oidc_enabled", true);
        }
    });
    fixture.settle();
    reveal(&mut fixture, "editor-content", "allow_any_oidc_redirect");
    fixture.click("allow_any_oidc_redirect");
    if let Some(Editor::Environment { settings, .. }) = &fixture.state().editor {
        assert!(!settings.toggles["allow_any_oidc_redirect"]);
    } else {
        panic!("expected environment editor");
    }
}

#[test]
fn scim_test_connection_updates_status_and_capabilities() {
    let mut fixture = Fixture::new();
    let listener = fixture
        ._executor
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let address = listener.local_addr().unwrap();
    let app = axum::Router::new().route(
        "/scim/v2/ServiceProviderConfig",
        axum::routing::get(|| async {
            axum::Json(serde_json::json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                "patch": { "supported": true },
                "filter": { "supported": false, "maxResults": 100 }
            }))
        }),
    );
    fixture._executor.spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    fixture.click("environment-settings");
    fixture.click("step-3");
    fixture.click("scim_enabled-switch");
    fixture.click("scim_base_url/input");
    fixture.type_text(&format!("http://{address}/scim/v2"));
    fixture.click("scim_bearer_token/input");
    fixture.type_text("human-beings");
    fixture.click("test-scim-connection");

    fixture.wait("scim test", |state| {
        matches!(
            &state.editor,
            Some(Editor::Environment { settings, .. }) if settings.scim_test_done()
        )
    });
    assert_eq!(
        fixture.text("test-scim-status").as_deref(),
        Some("Connection successful.")
    );
    assert_eq!(
        fixture.text("scim-capabilities-summary").as_deref(),
        Some("PATCH: supported · Filters: not supported")
    );
}
