use std::{sync::mpsc, time::Duration};

use rune::{Env, Runtime};
use scimtest_core::configuration::SettingsPatch;

use super::*;

fn setup_identity_server(
    store: &Store,
    id: &str,
    identity: scimtest_core::oidc::Identity,
    executor: &tokio::runtime::Runtime,
) -> String {
    store
        .update_environment(
            id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    oidc_enabled: Some(true),
                    oidc_client_id: Some("greendale-portal".into()),
                    oidc_client_secret: Some("senor-chang".into()),
                    saml_enabled: Some(true),
                    saml_entity_id: Some("urn:greendale:sp".into()),
                    saml_acs_url: Some("https://greendale.example/acs".into()),
                    saml_slo_url: Some("https://greendale.example/slo".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("enable OIDC and SAML");
    store
        .active_signing_key(id)
        .expect("generate the signing key");
    let listener = executor
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("bind the issuer");
    let address = listener.local_addr().expect("read the issuer address");
    let router = scimtest_core::api::router_with_identity(
        store.clone(),
        "greendale-token".into(),
        address.to_string(),
        identity,
    );
    executor.spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("serve the issuer");
    });
    format!("http://{address}")
}

/// A fixture whose Greendale environment speaks OIDC and SAML, with the workspace's own
/// identity provider served on a local port so the playground runs real HTTP exchanges.
pub(super) fn identity_fixture() -> Fixture {
    let mut fixture = Fixture::new();
    let id = fixture.state().selected.clone().expect("an environment");
    let api_url = setup_identity_server(
        &fixture.store,
        &id,
        fixture.state().identity.clone(),
        &fixture._executor,
    );
    fixture.rt.state.api_url = api_url;
    fixture.wait("the protocols to show", |state| {
        state
            .directory()
            .is_some_and(|directory| directory.environment.settings.supports_saml())
    });
    fixture
}

/// View wrapper that routes `WorkspacePanel::OidcPlayground` to `Workspace::oidc_playground_panel`
/// so the full in-shell playground UI can be exercised directly in unit tests.
fn playground_view(s: &Workspace, cx: &mut rune::Cx<Workspace>) -> rune::El {
    if s.active_panel() == Some(WorkspacePanel::OidcPlayground) {
        let ui = crate::theme::Ui::new(cx.system_dark());
        let mut layer = Vec::new();
        let body = s.oidc_playground_panel(&ui, &mut layer);
        return rune_kit::root(body.font(ui.k.ty.ui).color(ui.p.text), layer);
    }
    view(s, cx)
}

fn playground_fixture() -> Fixture {
    let directory = tempfile::tempdir().expect("create a temporary directory");
    let store = Store::open(&directory.path().join("state.db")).expect("open the store");
    let environment = store
        .create_environment(EnvironmentInput {
            name: "Greendale Portal".into(),
            ..Default::default()
        })
        .expect("create an environment");
    store
        .seed_sample(&environment.id)
        .expect("seed the Greendale sample");
    let executor = tokio::runtime::Runtime::new().expect("start tokio");
    let tunnel = {
        let _entered = executor.enter();
        scimtest_core::tunnel::Service::new(store.clone(), None, 1)
            .expect("start the tunnel service")
    };
    let (sender, updates) = mpsc::channel::<Update>();
    let identity = scimtest_core::oidc::Identity::new(store.clone());
    let api_url = setup_identity_server(&store, &environment.id, identity.clone(), &executor);
    let workspace = Workspace::new(Services {
        identity,
        scim: scimtest_core::scim::Service::new(store.clone()),
        tunnel,
        executor: executor.handle().clone(),
        api_url,
        updates: crate::updates::Controller::new(None, store.clone()),
        lander: Lander::new(move |update| {
            let _ = sender.send(update);
        }),
        shell: None,
        preferences_path: None,
        store: store.clone(),
    });
    let mut rt = Runtime::new(
        workspace,
        playground_view,
        (1280.0, 788.0),
        Env {
            system_dark: true,
            scale: 1.0,
        },
    );
    rt.frame(0.0);
    let mut fixture = Fixture {
        rt,
        updates,
        time: 0.0,
        store,
        _directory: directory,
        _executor: executor,
    };
    fixture.wait("the protocols to show", |state| {
        state
            .directory()
            .is_some_and(|directory| directory.environment.settings.supports_saml())
    });
    fixture
}

/// Scrolls `scroll` until the element keyed `key` is in view, so a click lands on it.
pub(super) fn reveal(fixture: &mut Fixture, scroll: &str, key: &str) {
    let ([_, top, _, height], _) = fixture.rt.presented(scroll).expect("the scroll area");
    for _ in 0..40 {
        let (_, y) = fixture
            .rt
            .find(key)
            .unwrap_or_else(|| panic!("no element keyed {key}"));
        if (top..top + height).contains(&y) {
            return;
        }
        let (x, middle) = fixture.rt.find(scroll).expect("the scroll area");
        fixture
            .rt
            .wheel(x, middle, if y < top { 150.0 } else { -150.0 });
        fixture.settle();
    }
    panic!("could not scroll {key} into view");
}

/// Whether some element shows exactly `text`.
pub(super) fn shows(fixture: &Fixture, text: &str) -> bool {
    fixture
        .rt
        .elements()
        .into_iter()
        .any(|element| element.text.as_deref() == Some(text) && !element.exiting)
}

/// Whether some element contains `needle` in its visible text.
pub(super) fn shows_containing(fixture: &Fixture, needle: &str) -> bool {
    fixture.rt.elements().into_iter().any(|element| {
        !element.exiting && element.text.as_deref().is_some_and(|t| t.contains(needle))
    })
}

/// Picks the menu item labelled `label` from the open dropdown.
pub(super) fn choose(fixture: &mut Fixture, label: &str) {
    let key = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.label.as_deref() == Some(label) && element.role.starts_with("menuitem")
        })
        .and_then(|element| element.key)
        .unwrap_or_else(|| panic!("no menu item {label}"));
    fixture.click(&key);
}

fn wait_oidc_sign_in(fixture: &mut Fixture) {
    assert!(fixture.state().busy);
    fixture.wait("the sign-in", |state| {
        !state.busy && state.oidc.result.is_some() && !state.identity_refreshing
    });
}

fn run_oidc_and_close_panel(fixture: &mut Fixture) {
    let before = fixture.state().oidc.inspections.len();
    fixture.click("run-oidc");
    wait_oidc_sign_in(fixture);
    fixture.wait("the inspection", |state| {
        state.oidc.inspections.len() > before || !state.oidc.inspections.is_empty()
    });
    assert_eq!(fixture.state().message, "Sign-in completed");
    assert!(!fixture.state().failed);
    assert_eq!(
        fixture.state().active_panel(),
        Some(WorkspacePanel::OidcPlayground)
    );
    fixture.click("workspace-back");
    assert_eq!(fixture.state().active_panel(), None);
}

#[test]
fn oidc_inspector_shows_empty_state_latest_flow_history_sessions_tokens_and_activity() {
    let mut fixture = identity_fixture();
    fixture.click("rail-protocols");
    fixture.click("nav-OIDC Inspector");
    assert!(fixture.has("oidc-empty"));
    assert!(shows(&fixture, "No OIDC flow recorded"));
    assert!(fixture.has("empty-run-oidc"));
    assert!(fixture.has("oidc-discovery-json"));
    assert!(fixture.has("signing-keys"));

    run_oidc_and_close_panel(&mut fixture);

    assert!(fixture.has("oidc-latest-flow"));
    assert!(fixture.has("flow-stage"));
    assert!(fixture.has("latest-jwt-header"));
    assert!(fixture.has("latest-claims"));
    assert!(fixture.has("latest-raw-id-token"));
    assert!(fixture.has("copy-latest-jwt-header"));
    assert!(fixture.has("copy-latest-claims"));
    assert!(fixture.has("copy-latest-raw-id-token"));
    assert!(!fixture.has("oidc-previous-flows"));

    // Run a second sign-in to populate Previous flows.
    run_oidc_and_close_panel(&mut fixture);
    reveal(&mut fixture, "oidc-scroll", "oidc-previous-flows");
    assert!(fixture.has("oidc-previous-flows"));
    assert!(fixture.has("oidc-inspection-1"));
    assert!(!fixture.has("flow-claims-1"));
    reveal(&mut fixture, "oidc-scroll", "oidc-inspection-1");
    fixture.click("oidc-inspection-1");
    assert!(fixture.has("flow-claims-1"));
    assert!(fixture.has("copy-flow-claims-1"));

    // IdP sessions & Active tokens cards.
    reveal(&mut fixture, "oidc-scroll", "oidc-idp-sessions");
    assert!(fixture.has("browser-session-0"));
    assert!(fixture.has("end-session-0"));
    reveal(&mut fixture, "oidc-scroll", "oidc-active-tokens");
    assert!(fixture.has("token-holder-0"));
    assert!(fixture.has("revoke-user-0"));

    // Recent activity expandable row.
    reveal(&mut fixture, "oidc-scroll", "recent-activity");
    assert!(fixture.has("oidc-flow-0"));
    assert!(!fixture.has("oidc-flow-detail-0"));
    reveal(&mut fixture, "oidc-scroll", "oidc-flow-0");
    fixture.click("oidc-flow-0");
    assert!(fixture.has("oidc-flow-detail-0"));

    // Revoke all tokens and end all sessions.
    reveal(&mut fixture, "oidc-scroll", "oidc-revoke-all");
    fixture.click("oidc-revoke-all");
    fixture.wait("the revocation", |state| {
        !state.busy && state.oidc.holders.is_empty() && !state.identity_refreshing
    });
    assert!(fixture.state().message.starts_with("Revoked "));
    assert!(!fixture.has("oidc-active-tokens"));

    reveal(&mut fixture, "oidc-scroll", "oidc-end-all");
    fixture.click("oidc-end-all");
    fixture.wait("sessions ended", |state| {
        !state.busy && state.oidc.sessions.is_empty() && !state.identity_refreshing
    });
    assert!(fixture.state().message.starts_with("Ended "));
    assert!(!fixture.has("oidc-idp-sessions"));
}

#[test]
fn oidc_playground_runs_auth_refresh_with_scope_and_navigates() {
    let mut fixture = playground_fixture();
    fixture.click("rail-protocols");
    fixture.click("nav-OIDC Inspector");
    fixture.click("run-oidc");
    wait_oidc_sign_in(&mut fixture);

    assert!(fixture.has("oidc-playground-panel"));
    assert!(fixture.has("playground-auth-response"));
    assert!(fixture.has("playground-token-response"));
    assert!(fixture.has("playground-id-token"));
    assert!(fixture.has("playground-id-header"));
    assert!(fixture.has("playground-id-claims"));
    assert!(fixture.has("playground-id-raw"));
    assert!(fixture.has("playground-userinfo"));
    assert!(fixture.has("playground-refresh-tokens"));
    assert!(!fixture.has("playground-refresh-request"));

    // Toggle sign-in method button.
    fixture.click("oidc-method");
    assert!(fixture.state().oidc.mfa);
    assert_eq!(
        fixture.text("oidc-method").as_deref(),
        Some("Password + MFA")
    );

    // Narrow scope and click Refresh tokens.
    reveal(
        &mut fixture,
        "oidc-playground-scroll",
        "refresh-scope-input",
    );
    fixture.click("refresh-scope-input");
    fixture.type_text("openid email");
    assert_eq!(fixture.state().oidc.refresh_scope.text, "openid email");
    fixture.click("playground-refresh-tokens-btn");
    wait_oidc_sign_in(&mut fixture);

    let result = fixture.state().oidc.result.clone().expect("refresh result");
    assert_eq!(result["refresh_status"], 200, "{result}");
    assert_eq!(result["refresh_scope"], "openid email", "{result}");
    assert!(fixture.has("playground-refresh-request"));
    assert!(!fixture.has("playground-auth-response"));
    assert!(fixture.has("toggle-previous-claims"));
    assert!(!fixture.has("previous-id-token-claims"));
    reveal(
        &mut fixture,
        "oidc-playground-scroll",
        "toggle-previous-claims",
    );
    fixture.click("toggle-previous-claims");
    assert!(fixture.has("previous-id-token-claims"));

    // Header navigation buttons.
    fixture.click("playground-run-again");
    wait_oidc_sign_in(&mut fixture);
    assert_eq!(
        fixture.state().active_panel(),
        Some(WorkspacePanel::OidcPlayground)
    );

    fixture.click("playground-fault-injection");
    assert_eq!(fixture.state().active_panel(), None);
    assert_eq!(fixture.state().tab, Tab::Resilience);

    fixture.click("rail-protocols");
    fixture.click("nav-OIDC Inspector");
    fixture.click("run-oidc");
    wait_oidc_sign_in(&mut fixture);
    fixture.click("playground-traffic");
    assert_eq!(fixture.state().active_panel(), None);
    assert_eq!(fixture.state().tab, Tab::Traffic);

    fixture.click("rail-protocols");
    fixture.click("nav-OIDC Inspector");
    fixture.click("run-oidc");
    wait_oidc_sign_in(&mut fixture);
    fixture.click("playground-flow-inspector");
    assert_eq!(fixture.state().active_panel(), None);
    assert_eq!(fixture.state().tab, Tab::Oidc);
}

#[test]
fn the_fault_picker_and_account_picker_work_in_playground() {
    let mut fixture = playground_fixture();
    fixture.click("rail-protocols");
    fixture.click("nav-OIDC Inspector");
    fixture.click("run-oidc");
    wait_oidc_sign_in(&mut fixture);

    // Choose Troy Barnes and Missing email fault.
    fixture.click("oidc-account");
    choose(&mut fixture, "Troy Barnes · troy.barnes@greendale.edu");
    assert_eq!(fixture.state().oidc.user, fixture.user_id("tbarnes"));

    fixture.click("oidc-fault");
    choose(&mut fixture, "Missing email");
    assert_eq!(fixture.state().oidc.fault, "Missing email");

    fixture.click("playground-run-sign-in");
    wait_oidc_sign_in(&mut fixture);
    let result = fixture.state().oidc.result.clone().expect("a result");
    assert_eq!(result["userinfo"]["name"], "Troy Barnes", "{result}");
    assert!(result["id_token_claims"].get("email").is_none(), "{result}");

    // Return to inspector and verify fault is shown on Latest flow.
    fixture.click("playground-flow-inspector");
    assert!(fixture.has("oidc-latest-flow/faults"));

    // Re-open playground, reset to Healthy sign-in, and verify email returns.
    fixture.click("run-oidc");
    wait_oidc_sign_in(&mut fixture);
    fixture.click("oidc-fault");
    choose(&mut fixture, "Healthy sign-in");
    assert_eq!(fixture.state().oidc.fault, "");
    fixture.click("playground-run-sign-in");
    wait_oidc_sign_in(&mut fixture);
    let result = fixture.state().oidc.result.clone().expect("a result");
    assert!(result["id_token_claims"].get("email").is_some(), "{result}");
}

#[test]
fn playground_supports_identifier_mode_and_failed_flow_activity() {
    let mut fixture = playground_fixture();
    let id = fixture.state().selected.clone().expect("an environment");
    fixture
        .store
        .update_environment(
            &id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    chooser_mode: Some("identifier".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("enable identifier mode");
    fixture.wait("identifier mode", |state| {
        state
            .directory()
            .is_some_and(|d| d.environment.settings.chooser_mode == "identifier")
    });

    fixture.click("rail-protocols");
    fixture.click("nav-OIDC Inspector");
    fixture.click("run-oidc");
    wait_oidc_sign_in(&mut fixture);

    assert!(fixture.has("oidc-login-identifier"));
    assert!(!fixture.has("oidc-account"));
    fixture.click("oidc-login-identifier");
    fixture.type_text("troy.barnes@greendale.edu");
    fixture.click("playground-run-sign-in");
    wait_oidc_sign_in(&mut fixture);
    let result = fixture.state().oidc.result.clone().expect("a result");
    assert_eq!(result["userinfo"]["name"], "Troy Barnes", "{result}");

    // Trigger token endpoint error and confirm playground error card + Failed row in Recent activity.
    fixture.click("oidc-fault");
    choose(&mut fixture, "Token endpoint error");
    fixture.click("playground-run-sign-in");
    wait_oidc_sign_in(&mut fixture);
    assert!(fixture.has("playground-error"));
    assert!(shows(&fixture, "Flow did not complete"));

    fixture.click("playground-flow-inspector");
    reveal(&mut fixture, "oidc-scroll", "recent-activity");
    assert!(shows(&fixture, "Failed"));
}

#[test]
fn rotating_the_signing_key_keeps_the_old_one_published() {
    let mut fixture = identity_fixture();
    fixture.click("rail-protocols");
    fixture.click("nav-OIDC Inspector");
    fixture.wait("the keys", |state| !state.oidc.keys.is_empty());
    let before = fixture.state().oidc.keys.len();

    reveal(&mut fixture, "oidc-scroll", "rotate-grace");
    fixture.click("rotate-grace");
    choose(&mut fixture, "1 hour");
    fixture.click("rotate-validity");
    choose(&mut fixture, "Expired yesterday");
    fixture.click("rotate-key");

    // generating the new RSA key can outlast `wait` in a debug build
    for _ in 0..3000 {
        fixture.land();
        if !fixture.state().busy {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    fixture.wait("the rotation", |state| {
        !state.busy && state.oidc.keys.len() == before + 1 && !state.identity_refreshing
    });
    assert_eq!(fixture.state().message, "Signing key rotated");
    let keys = &fixture.state().oidc.keys;
    assert!(keys[0].active && !keys[1].active);
    assert!(keys[1].published_until.is_some());
    let retired = keys[1].kid.clone();
    assert!(fixture.has(&format!("{retired}/copy-key-id-1")));
    assert!(fixture.has(&format!("{retired}/copy-certificate-1")));
}
