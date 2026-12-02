use std::net::SocketAddr;

use axum::{
    Json, Router,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use scimtest_core::configuration::SettingsPatch;
use serde_json::{Value, json};

use super::*;

/// Serves the router `build` makes for its address, on a loopback port of the fixture's runtime.
pub(super) fn serve(fixture: &Fixture, build: impl FnOnce(SocketAddr) -> Router) -> SocketAddr {
    let handle = fixture.state().executor.clone();
    let _entered = handle.enter();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
    listener
        .set_nonblocking(true)
        .expect("make the listener non-blocking");
    let address = listener.local_addr().expect("read the bound address");
    let router = build(address);
    let listener = tokio::net::TcpListener::from_std(listener).expect("hand the listener to tokio");
    handle.spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("serve the router");
    });
    address
}

/// A SCIM target that creates whatever it is sent and lists nothing.
async fn remote(request: Request) -> Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_owned();
    let bytes = axum::body::to_bytes(request.into_body(), 1 << 20)
        .await
        .expect("read the request body");
    match method.as_str() {
        "GET" if path == "/ServiceProviderConfig" => {
            Json(json!({"patch":{"supported":true},"filter":{"supported":true}})).into_response()
        }
        "GET" => Json(json!({"totalResults":0,"startIndex":1,"Resources":[]})).into_response(),
        "POST" => {
            let mut resource: Value = serde_json::from_slice(&bytes).expect("a JSON resource");
            resource["id"] = json!(format!(
                "remote-{}",
                resource["externalId"].as_str().unwrap_or_default()
            ));
            (StatusCode::CREATED, Json(resource)).into_response()
        }
        _ => StatusCode::NO_CONTENT.into_response(),
    }
}

/// A fixture whose environment provisions to a fake SCIM target, starting on the Users tab.
fn provisioning() -> Fixture {
    let mut fixture = Fixture::new();
    let address = serve(&fixture, |_| Router::new().fallback(remote));
    let id = fixture.state().selected.clone().expect("an environment");
    fixture
        .store
        .update_environment(
            &id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    scim_enabled: Some(true),
                    scim_base_url: Some(format!("http://{address}")),
                    scim_bearer_token: Some("greendale-scim".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("enable SCIM");
    fixture.wait("SCIM to be enabled", |state| {
        state
            .directory()
            .is_some_and(|directory| directory.environment.settings.scim_enabled)
    });
    fixture.rt.update(|state, _| state.refresh_scim());
    fixture.wait("the pending changes", |state| {
        !state.scim_refreshing && !state.scim_view.plan.is_empty()
    });
    fixture
}

fn job_done(state: &Workspace) -> bool {
    !state.busy
        && !state.scim_refreshing
        && state.scim_view.job.as_ref().is_some_and(|job| job.done)
}

#[test]
fn sync_runs_from_users_actionbar_and_opens_details_and_trace() {
    let mut fixture = provisioning();
    assert!(fixture.has("scim-actionbar"));
    assert_eq!(
        fixture.text("scim-sync").as_deref(),
        Some("Sync pending changes (13)")
    );
    assert!(fixture.has("scim-preview-import"));
    assert!(fixture.has("scim-more"));
    assert!(fixture.has("scim-stats"));

    fixture.click("scim-sync");
    fixture.wait("the sync", job_done);
    let job = fixture.state().scim_view.job.clone().expect("a job");
    assert!(job.success, "{}", job.message);
    assert_eq!(job.percent, 100);
    assert_eq!(fixture.state().message, job.message);
    assert!(!fixture.state().failed);
    assert_eq!(fixture.text("job-message"), Some(job.message.clone()));
    assert!(fixture.state().scim_view.plan.is_empty());
    assert_eq!(
        fixture.text("scim-sync").as_deref(),
        Some("Sync pending changes")
    );

    fixture.click("sync-details-open");
    assert!(fixture.state().scim_view.details_open);
    assert!(fixture.has("sync-details-dialog"));
    assert!(fixture.has("sync-activity-row-0"));
    fixture.click("sync-modal-trace");
    assert!(!fixture.state().scim_view.details_open);
    let Some(Editor::History { name, entries, .. }) = &fixture.state().editor else {
        panic!("the trace opens in a history panel");
    };
    assert_eq!(name, "SCIM trace");
    assert!(entries.iter().any(|entry| entry.method == "POST"));
}

#[test]
fn pushing_one_user_row_leaves_the_others_pending() {
    let mut fixture = provisioning();
    let troy = fixture.user_id("tbarnes");
    fixture.click(&format!("push-{troy}"));
    fixture.wait("the push", job_done);
    assert!(!fixture.state().failed, "{}", fixture.state().message);
    let job = fixture.state().scim_view.job.clone().expect("a job");
    assert_eq!(
        job.message,
        "sync finished: users 1 created, 0 updated, 0 deleted, 0 failed; groups 0 created, 0 updated, 0 deleted, 0 failed"
    );
    let plan = &fixture.state().scim_view.plan;
    assert_eq!(plan.len(), 13);
    assert!(
        plan.iter()
            .all(|entry| (entry.operation == "create") == (entry.resource_id != troy)),
        "only Troy exists remotely now"
    );
    let troy_user = fixture
        .state()
        .directory()
        .unwrap()
        .projected_users()
        .into_iter()
        .find(|u| u.id == troy)
        .unwrap();
    assert_eq!(troy_user.remote_id, format!("remote-{troy}"));
    assert_eq!(troy_user.sync_status(), "pending update");
}

#[test]
fn preview_and_apply_import_show_setup_guide_and_empty_actions() {
    let mut fixture = provisioning();
    fixture.click("scim-preview-import");
    fixture.wait("import preview", |state| {
        !state.busy && !state.scim_refreshing && state.scim_view.preview.is_some()
    });
    assert!(fixture.has("scim-apply-import"));
    fixture.click("scim-apply-import");
    assert!(fixture.has("scim-confirm-dialog"));
    fixture.click("scim-confirm-ok");
    fixture.wait("import applied", |state| {
        !state.busy
            && !state.scim_refreshing
            && state
                .directory()
                .is_some_and(|directory| directory.users.is_empty())
    });
    assert!(fixture.has("setup-guide"));
    assert!(fixture.has("empty-seed-sample"));
    assert!(fixture.has("empty-preview-import"));

    fixture.click("empty-seed-sample");
    fixture.wait("sample seeded", |state| {
        !state.busy && state.visible_users().len() == 10
    });
    assert!(!fixture.has("setup-guide"));
}

#[test]
fn reconcile_and_reset_run_through_more_scim_menu_confirm() {
    let mut fixture = provisioning();
    fixture.click("scim-more");
    let reconcile = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.label.as_deref() == Some("Reconcile") && element.role.starts_with("menuitem")
        })
        .and_then(|element| element.key)
        .expect("Reconcile menuitem");
    fixture.click(&reconcile);
    assert!(fixture.has("scim-confirm-dialog"));
    fixture.click("scim-confirm-ok");
    fixture.wait("reconcile", job_done);
    assert!(fixture.state().scim_view.plan.is_empty());

    fixture.click("scim-more");
    let reset = fixture
        .rt
        .elements()
        .into_iter()
        .find(|element| {
            element.label.as_deref() == Some("Reset sync state")
                && element.role.starts_with("menuitem")
        })
        .and_then(|element| element.key)
        .expect("Reset menuitem");
    fixture.click(&reset);
    assert!(fixture.has("scim-confirm-dialog"));
    fixture.click("scim-confirm-ok");
    fixture.wait("reset", |state| {
        !state.busy && !state.scim_refreshing && !state.scim_view.plan.is_empty()
    });
    assert!(fixture.state().message.starts_with("Reset remote tracking"));
}

#[test]
fn inline_active_toggle_groups_actionbar_and_environment_disclosure_work() {
    let mut fixture = provisioning();
    let abed = fixture.user_id("anadir");
    fixture.click(&format!("toggle-active-{abed}"));
    fixture.wait("toggle inactive", |state| {
        !state.busy
            && state
                .directory()
                .and_then(|d| d.users.iter().find(|u| u.id == abed))
                .is_some_and(|u| !u.fields.active)
    });
    fixture.click(&format!("toggle-active-{abed}"));
    fixture.wait("toggle active", |state| {
        !state.busy
            && state
                .directory()
                .and_then(|d| d.users.iter().find(|u| u.id == abed))
                .is_some_and(|u| u.fields.active)
    });

    fixture.click("nav-Groups");
    assert!(fixture.has("scim-actionbar"));
    assert!(fixture.has("status"));
    assert!(fixture.has("remote-id"));

    let env_id = fixture.state().selected.clone().expect("an environment");
    fixture
        .store
        .update_environment(
            &env_id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    oidc_enabled: Some(true),
                    oidc_client_id: Some("greendale-client".into()),
                    oidc_public_client: Some(true),
                    oidc_redirect_uris: Some(vec!["https://greendale.edu/cb".into()]),
                    saml_enabled: Some(true),
                    saml_acs_url: Some("https://greendale.edu/acs".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("configure OIDC & SAML");
    fixture.wait("OIDC & SAML enabled", |state| {
        state.directory().is_some_and(|d| {
            d.environment.settings.supports_oidc() && d.environment.settings.supports_saml()
        })
    });

    fixture.click("nav-Environments");
    assert!(!fixture.has(&format!("env-details-{env_id}")));
    fixture.click(&format!("env-disclosure-{env_id}"));
    assert!(fixture.has(&format!("env-details-{env_id}")));
    assert!(fixture.has(&format!("env-oidc-discovery-{env_id}")));
    assert!(fixture.has(&format!("env-oidc-rp-{env_id}")));
    assert!(fixture.has(&format!("env-saml-metadata-{env_id}")));
    assert!(fixture.has(&format!("env-faults-{env_id}")));

    fixture.click(&format!("env-oidc-rp-{env_id}"));
    assert_eq!(
        fixture.state().active_panel(),
        Some(WorkspacePanel::OidcPlayground)
    );
}

#[test]
fn refresh_defers_while_busy_and_reruns_once_after_an_overlap() {
    let mut fixture = provisioning();
    fixture.rt.update(|state, _| {
        state.busy = true;
        state.refresh_scim();
    });
    assert!(fixture.state().scim_refresh_pending);
    assert!(!fixture.state().scim_refreshing);
    fixture.rt.update(|state, _| {
        state.busy = false;
        state.refresh_scim();
        state.refresh_scim();
    });
    assert!(fixture.state().scim_refreshing);
    assert!(
        fixture.state().scim_refresh_pending,
        "a refresh asked for mid-flight waits for the one running"
    );
    fixture.wait("both refreshes", |state| {
        !state.scim_refreshing && !state.scim_refresh_pending
    });
    assert_eq!(fixture.state().scim_view.plan.len(), 13);
}

#[test]
fn bulk_clear_and_user_modal_custom_attributes_work() {
    let mut fixture = Fixture::new();
    let abed = fixture.user_id("anadir");
    fixture.click(&format!("select-{abed}"));
    assert!(fixture.has("selection-bar"));
    assert_eq!(
        fixture.text("selection-count").as_deref(),
        Some("1 user selected")
    );
    fixture.click("bulk-clear");
    assert!(!fixture.has("selection-bar"));

    fixture.click("add-entry");
    assert!(fixture.has("user-form"));
    assert!(fixture.has("user-active"));
    fixture.click("user-custom");
    assert!(fixture.has("attributes"));
    fixture.click("cancel");
    assert!(fixture.state().editor.is_none());
}
