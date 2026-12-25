use scimtest_core::configuration::SettingsPatch;

use super::{oidc::reveal, *};

/// Turns on OIDC and SAML for the seeded environment and opens Fault Injection.
fn fault_injection() -> (Fixture, String) {
    let mut fixture = Fixture::new();
    let id = fixture.state().selected.clone().expect("an environment");
    fixture
        .store
        .update_environment(
            &id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    oidc_enabled: Some(true),
                    oidc_client_id: Some("greendale-portal".into()),
                    oidc_public_client: Some(true),
                    saml_enabled: Some(true),
                    oidc_redirect_uris: Some(vec!["https://portal.greendale.edu/callback".into()]),
                    saml_entity_id: Some("https://portal.greendale.edu".into()),
                    saml_acs_url: Some("https://portal.greendale.edu/saml/acs".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("enable OIDC and SAML");
    fixture.wait("the identity settings", |state| {
        state
            .directory()
            .is_some_and(|directory| directory.environment.settings.supports_saml())
    });
    fixture
        .store
        .signing_key_views(&id)
        .expect("create the signing keys before the page loads them");
    fixture.click("nav-Fault Injection");
    fixture.wait("the presets", |state| !state.resilience.presets.is_empty());
    (fixture, id)
}

fn menu_item(fixture: &Fixture, label: &str) -> String {
    fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.label.as_deref() == Some(label) && element.role.starts_with("menuitem")
        })
        .and_then(|element| element.key)
        .unwrap_or_else(|| panic!("no menu item {label}"))
}

#[test]
fn arming_a_preset_arms_the_identity_with_the_chosen_count() {
    let (mut fixture, id) = fault_injection();
    assert!(fixture.has("resilience-choose"));
    assert!(fixture.has("preset-token-outage"));
    assert!(fixture.has("preset-stale-jwks"));
    fixture.click("count-token-outage");
    let five = menu_item(&fixture, "5");
    fixture.click(&five);
    assert_eq!(
        fixture.state().resilience.counts.get("token-outage"),
        Some(&5)
    );
    fixture.click("arm-token-outage");
    fixture.wait("the armed scenario", |state| {
        !state.busy && state.resilience_active()
    });
    assert_eq!(fixture.state().message, "Armed Token endpoint outage");
    let run = fixture
        .state()
        .identity
        .resilience_run(&id)
        .expect("read the run")
        .expect("a run is armed");
    assert_eq!(run.preset_id, "token-outage");
    assert_eq!(run.total, 5);
    assert!(run.active());
    assert!(fixture.has("resilience-run"));
    assert!(fixture.has("resilience-waiting"));
    assert!(fixture.has("resilience-open-rp"));
    assert!(fixture.has("resilience-test-saml"));
    assert!(fixture.has("resilience-disarm"));
    assert!(
        !fixture.has("resilience-choose"),
        "preset grid hides while a scenario is active"
    );
    assert_eq!(
        fixture.text("add-entry").as_deref(),
        Some("Disarm scenario")
    );
}

#[test]
fn disarming_clears_the_armed_scenario() {
    let (mut fixture, id) = fault_injection();
    fixture.click("arm-stale-jwks");
    fixture.wait("the armed scenario", |state| {
        !state.busy && state.resilience_active()
    });
    fixture.click("resilience-disarm");
    fixture.wait("the disarm", |state| {
        !state.busy && !state.resilience_active()
    });
    assert_eq!(fixture.state().message, "Fault injection scenario disarmed");
    let run = fixture
        .state()
        .identity
        .resilience_run(&id)
        .expect("read the run");
    assert!(!run.is_some_and(|run| run.active()));
    assert!(fixture.has("resilience-choose"));
    assert!(fixture.has("resilience-run"));
}

#[test]
fn custom_faults_save_through_the_identity() {
    let (mut fixture, id) = fault_injection();
    reveal(&mut fixture, "resilience-scroll", "custom-fault-disclosure");
    fixture.click("custom-fault-disclosure");
    reveal(
        &mut fixture,
        "resilience-scroll",
        "inline-fault-field-2/input",
    );
    fixture.click("inline-fault-field-2/input");
    fixture.type_text("5m");
    reveal(
        &mut fixture,
        "resilience-scroll",
        "inline-tamper-wrong_issuer",
    );
    fixture.click("inline-tamper-wrong_issuer");
    reveal(
        &mut fixture,
        "resilience-scroll",
        "inline-tamper-xsw_assertion",
    );
    fixture.click("inline-tamper-xsw_assertion");
    reveal(
        &mut fixture,
        "resilience-scroll",
        "inline-tamper-nameid_comment",
    );
    fixture.click("inline-tamper-nameid_comment");
    reveal(
        &mut fixture,
        "resilience-scroll",
        "inline-fault-saml-status",
    );
    fixture.click("inline-fault-saml-status");
    let responder = menu_item(&fixture, "Responder");
    fixture.click(&responder);
    reveal(&mut fixture, "resilience-scroll", "arm-custom-faults");
    fixture.click("arm-custom-faults");
    fixture.wait("the armed faults", |state| {
        !state.busy && state.resilience.manual.active()
    });
    assert_eq!(
        fixture.state().message,
        "Custom faults armed for the next matching flow"
    );
    let faults = fixture
        .state()
        .identity
        .faults(&id)
        .expect("read the faults");
    assert!(faults.clock_skew.is_some());
    assert!(faults.tamper.contains(&"wrong_issuer".to_owned()));
    assert!(faults.tamper.contains(&"xsw_assertion".to_owned()));
    assert!(faults.tamper.contains(&"nameid_comment".to_owned()));
    assert_eq!(faults.saml_status, "Responder");
    assert!(fixture.has("manual-fault"));
    reveal(&mut fixture, "resilience-scroll", "clear-manual-fault");
    fixture.click("clear-manual-fault");
    fixture.wait("the cleared faults", |state| {
        !state.busy && !state.resilience.manual.active()
    });
    assert_eq!(fixture.state().message, "Armed faults cleared");
}

#[test]
fn custom_faults_need_at_least_one_fault() {
    let (mut fixture, _) = fault_injection();
    reveal(&mut fixture, "resilience-scroll", "custom-fault-disclosure");
    fixture.click("custom-fault-disclosure");
    reveal(&mut fixture, "resilience-scroll", "arm-custom-faults");
    fixture.click("arm-custom-faults");
    assert!(fixture.state().failed);
    assert_eq!(fixture.state().message, "Choose at least one fault");
    assert!(fixture.has("custom-faults-error"));
}

#[test]
fn inspector_links_and_open_built_in_rp_navigate() {
    let (mut fixture, _) = fault_injection();
    reveal(
        &mut fixture,
        "resilience-scroll",
        "resilience-oidc-inspector",
    );
    fixture.click("resilience-oidc-inspector");
    assert_eq!(fixture.state().tab, Tab::Oidc);
    fixture.click("nav-Fault Injection");
    reveal(
        &mut fixture,
        "resilience-scroll",
        "resilience-saml-inspector",
    );
    fixture.click("resilience-saml-inspector");
    assert_eq!(fixture.state().tab, Tab::Saml);
    fixture.click("nav-Fault Injection");
    fixture.click("arm-token-outage");
    fixture.wait("the armed scenario", |state| {
        !state.busy && state.resilience_active()
    });
    fixture.click("resilience-open-rp");
    assert_eq!(
        fixture.state().active_panel(),
        Some(WorkspacePanel::OidcPlayground)
    );
}

#[test]
fn countdown_ticker_only_runs_when_active_on_resilience_or_lifecycle() {
    let (mut fixture, _) = fault_injection();
    assert!(
        !*fixture.state().countdown_watch.borrow(),
        "idle Fault Injection tab should not run the 1s ticker"
    );
    fixture.click("arm-token-outage");
    fixture.wait("the armed scenario", |state| {
        !state.busy && state.resilience_active()
    });
    assert!(
        *fixture.state().countdown_watch.borrow(),
        "armed Fault Injection scenario should enable the 1s ticker"
    );
    fixture.click("nav-Users");
    assert!(
        !*fixture.state().countdown_watch.borrow(),
        "leaving Fault Injection should pause the 1s ticker"
    );
    fixture.click("nav-Fault Injection");
    assert!(
        *fixture.state().countdown_watch.borrow(),
        "returning to armed Fault Injection should resume the 1s ticker"
    );
    fixture.click("resilience-disarm");
    fixture.wait("disarm", |state| !state.busy && !state.resilience_active());
    assert!(
        !*fixture.state().countdown_watch.borrow(),
        "disarming should stop the 1s ticker"
    );
}
