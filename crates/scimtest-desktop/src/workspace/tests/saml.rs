use scimtest_core::configuration::SettingsPatch;

use super::{
    oidc::{choose, identity_fixture, reveal, shows, shows_containing},
    *,
};

fn run_saml(fixture: &mut Fixture) {
    let before = fixture.state().saml.inspections.len();
    fixture.click("add-entry");
    fixture.wait("the SAML sign-in", |state| {
        !state.busy && state.saml.inspections.len() > before && !state.identity_refreshing
    });
}

#[test]
fn a_saml_sign_in_shows_the_signed_response_and_previous_history() {
    let mut fixture = identity_fixture();
    fixture.click("rail-protocols");
    fixture.click("nav-SAML Inspector");
    assert!(fixture.has("saml-empty"));
    assert!(shows(&fixture, "No SAML response recorded"));
    assert!(fixture.has("saml-open-sign-in"));
    assert!(fixture.has("saml-download-metadata"));

    run_saml(&mut fixture);
    assert_eq!(fixture.state().message, "SAML response generated");
    assert!(!fixture.state().failed);
    assert!(fixture.has("saml-response-0"));
    assert!(fixture.has("saml-response-0/Decoded SAML response"));
    assert!(fixture.has("saml-response-0/Decoded SAML response/copy-saml-xml-0"));
    assert!(fixture.has("saml-response-0/Encoded SAMLResponse (base64, as posted)"));
    assert!(
        fixture.has("saml-response-0/Encoded SAMLResponse (base64, as posted)/copy-saml-base64-0")
    );
    assert!(!fixture.has("saml-response-0/faults"));
    assert!(!fixture.has("saml-previous-responses"));

    // Recent activity & Signing keys cards appear directly in the dashboard.
    reveal(&mut fixture, "saml-scroll", "signing-keys");
    assert!(fixture.has("signing-keys"));
    reveal(&mut fixture, "saml-scroll", "recent-activity");
    assert!(fixture.has("oidc-flow-0"));

    // Run a second SAML sign-in and expand Previous responses.
    run_saml(&mut fixture);
    reveal(&mut fixture, "saml-scroll", "saml-previous-responses");
    assert!(fixture.has("saml-previous-responses"));
    assert!(fixture.has("saml-response-1"));
    assert!(!fixture.has("copy-saml-xml-1"));
    reveal(&mut fixture, "saml-scroll", "saml-response-1");
    fixture.click("saml-response-1");
    assert!(fixture.has("copy-saml-xml-1"));
}

#[test]
fn the_saml_fault_picker_tampers_with_the_next_response() {
    let mut fixture = identity_fixture();
    fixture.click("rail-protocols");
    fixture.click("nav-SAML Inspector");
    fixture.click("saml-fault");
    choose(&mut fixture, "Wrong audience");
    assert_eq!(fixture.state().saml.fault, "Wrong audience");
    run_saml(&mut fixture);
    assert!(fixture.has("saml-response-0/faults"));
    let faults = fixture.text("faults").expect("the fault description");
    assert!(faults.to_lowercase().contains("audience"), "{faults}");
}

#[test]
fn logging_out_a_saml_session_uses_binding_selector_and_records_logout() {
    let mut fixture = identity_fixture();
    fixture.click("rail-protocols");
    fixture.click("nav-SAML Inspector");
    run_saml(&mut fixture);
    reveal(&mut fixture, "saml-scroll", "saml-idp-sessions");
    assert!(fixture.has("saml-session-0"));
    assert!(fixture.has("saml-logout-binding-0"));
    assert!(fixture.has("saml-logout-send-0"));
    assert!(!fixture.has("saml-logout-requests"));

    // Switch binding to HTTP-POST and send LogoutRequest.
    reveal(&mut fixture, "saml-scroll", "saml-logout-binding-0");
    fixture.click("saml-logout-binding-0");
    choose(&mut fixture, "HTTP-POST");

    fixture.rt.take_url_requests();
    fixture.click("saml-logout-send-0");
    fixture.wait("the logout request", |state| {
        !state.busy && !state.saml.logouts.is_empty() && !state.identity_refreshing
    });
    assert_eq!(
        fixture.state().message,
        "Logout request opened in your browser"
    );
    let slug = fixture
        .state()
        .directory()
        .map(|directory| directory.environment.slug.clone())
        .expect("an environment");
    let opened = fixture.rt.take_url_requests();
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert!(
        opened[0].starts_with(&format!(
            "{}/saml/{slug}/continue/",
            fixture.state().api_url
        )),
        "{opened:?}"
    );
    assert_eq!(fixture.state().saml.logouts[0]["binding"], "HTTP-POST");
    reveal(&mut fixture, "saml-scroll", "saml-logout-requests");
    assert!(fixture.has("saml-logout-0"));
    assert!(!fixture.has("saml-idp-sessions"));
}

#[test]
fn missing_slo_url_disables_logout_request_and_shows_hint() {
    let mut fixture = identity_fixture();
    let id = fixture.state().selected.clone().expect("an environment");
    fixture
        .store
        .update_environment(
            &id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    saml_slo_url: Some(String::new()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("clear SLO URL");
    fixture.wait("cleared SLO URL", |state| {
        state
            .directory()
            .is_some_and(|d| d.environment.settings.saml_slo_url.is_empty())
    });

    fixture.click("rail-protocols");
    fixture.click("nav-SAML Inspector");
    run_saml(&mut fixture);
    reveal(&mut fixture, "saml-scroll", "saml-idp-sessions");
    assert!(shows_containing(
        &fixture,
        "Set the environment's Single Logout URL to send LogoutRequests."
    ));
    fixture.rt.take_url_requests();
    fixture.click("saml-logout-send-0");
    assert!(!fixture.state().busy);
    assert!(fixture.rt.take_url_requests().is_empty());
}

#[test]
fn ending_a_saml_session_locally() {
    let mut fixture = identity_fixture();
    fixture.click("rail-protocols");
    fixture.click("nav-SAML Inspector");
    run_saml(&mut fixture);
    reveal(&mut fixture, "saml-scroll", "saml-end-session-0");
    fixture.click("saml-end-session-0");
    fixture.wait("the ended session", |state| {
        !state.busy && state.oidc.sessions.is_empty() && !state.identity_refreshing
    });
    assert_eq!(fixture.state().message, "Ended 1 sessions");
    assert!(!fixture.has("saml-idp-sessions"));
    assert!(fixture.rt.take_url_requests().is_empty());
}
