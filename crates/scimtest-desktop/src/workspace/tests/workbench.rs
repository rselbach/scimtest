use axum::{
    Json, Router,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use scimtest_core::configuration::SettingsPatch;
use serde_json::json;

use crate::workspace::{Tab, Workspace, WorkspacePanel, lab::LabSubtab};

use super::{EnvironmentPatch, Fixture};

#[test]
fn command_palette_filters_and_navigates_to_lab_and_protocol_documents() {
    let mut fixture = super::oidc::identity_fixture();
    fixture.click("command-palette-trigger");
    fixture.settle();
    assert!(fixture.state().palette_open);
    assert!(fixture.has("palette-search"));

    // Filter in Command Palette for Discovery JSON -> top match becomes visible, zero browser bounce-out
    fixture.type_text("discovery");
    fixture.click("palette-item-action-doc-discovery");
    fixture.wait("discovery protocol document", |s| {
        s.active_panel() == Some(WorkspacePanel::ProtocolDocument) && s.protocol_doc.is_some()
    });
    assert!(!fixture.state().palette_open);
    assert!(fixture.has("protocol-doc-panel"));
    assert!(fixture.has("protocol-doc-editor"));
    assert!(fixture.rt.take_url_requests().is_empty());

    // Jump directly from ProtocolDocument into Air-Gapped Lab
    fixture.click("protocol-doc-open-lab");
    fixture.wait("lab dissection of discovery", |s| {
        s.tab == Tab::Lab && s.lab.report.is_some()
    });
    assert!(fixture.has("lab-status-card"));
}

#[test]
fn inspector_and_lab_decodes_xsw_diffs_mutates_and_manages_pki_keys() {
    let mut fixture = Fixture::new();
    fixture.click("nav-Inspector & Lab");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::Lab);
    assert!(fixture.has("lab-input-card"));

    // Load Sample XSW SAML -> verifies Expert Info findings & XML security tree render
    fixture.click("lab-sample-saml");
    fixture.wait("lab XSW SAML report", |s| s.lab.report.is_some());
    assert!(fixture.has("lab-findings-card"));
    assert!(fixture.has("lab-xml-tree"));
    let report = fixture.state().lab.report.as_ref().expect("lab report");
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "SAML_XSW_MULTIPLE_ASSERTIONS")
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.code == "SAML_NAMEID_COMMENT_INJECTION")
    );

    // Semantic Diff subtab
    fixture.click("lab-tab-diff");
    fixture.settle();
    assert_eq!(fixture.state().lab.subtab, LabSubtab::Diff);
    fixture.rt.state.lab.diff_left =
        rune::TextEdit::new(r#"{"sub":"troy","role":"student","iat":10}"#);
    fixture.rt.state.lab.diff_right =
        rune::TextEdit::new(r#"{"sub":"troy","role":"repairman","iat":20}"#);
    fixture.frame();
    fixture.click("lab-diff-run");
    fixture.settle();
    assert!(fixture.has("lab-semantic-diff-view"));
    assert_eq!(fixture.state().lab.diff_identical, Some(false));

    // Mutate & Re-sign subtab
    fixture.click("lab-tab-mutate");
    fixture.settle();
    assert_eq!(fixture.state().lab.subtab, LabSubtab::Mutate);
    fixture.click("lab-mutate-run");
    fixture.wait("mutated JWT output", |s| s.lab.mutate_result.is_some());
    assert!(fixture.has("lab-mutate-output"));

    // PKI & Keys subtab -> generate key and verify persistence in SQLite v9
    fixture.click("lab-tab-pki");
    fixture.settle();
    assert_eq!(fixture.state().lab.subtab, LabSubtab::Pki);
    fixture.click("lab-pki-generate");
    fixture.wait("lab key persisted", |s| !s.lab.keys.is_empty());
    assert_eq!(fixture.state().lab.keys.len(), 1);
}

#[test]
fn oidc_and_saml_protocol_docs_open_in_app_without_browser_bounce() {
    let mut fixture = super::oidc::identity_fixture();
    fixture.click("nav-OIDC Inspector");
    fixture.settle();
    fixture.click("oidc-jwks-json");
    fixture.wait("OIDC JWKS document", |s| {
        s.active_panel() == Some(WorkspacePanel::ProtocolDocument) && s.protocol_doc.is_some()
    });
    assert!(fixture.rt.take_url_requests().is_empty());

    fixture.click("nav-SAML Inspector");
    fixture.settle();
    fixture.click("saml-download-metadata");
    fixture.wait("SAML Metadata document", |s| {
        s.active_panel() == Some(WorkspacePanel::ProtocolDocument) && s.protocol_doc.is_some()
    });
    assert!(fixture.rt.take_url_requests().is_empty());
}

async fn scim_remote_with_greendale_update(request: Request) -> Response {
    let path = request.uri().path().to_owned();
    match (request.method().as_str(), path.as_str()) {
        ("GET", "/ServiceProviderConfig") => {
            Json(json!({"patch":{"supported":true},"filter":{"supported":true}})).into_response()
        }
        ("GET", "/Users") => Json(json!({
            "totalResults": 1,
            "startIndex": 1,
            "Resources": [{
                "id": "remote-dean",
                "userName": "craig.pelton@greendale.edu",
                "displayName": "Dean Craig Pelton",
                "active": true,
                "name": {"givenName": "Craig", "familyName": "Pelton"},
                "emails": [{"value": "craig.pelton@greendale.edu", "primary": true}]
            }]
        }))
        .into_response(),
        ("GET", "/Groups") => {
            Json(json!({"totalResults": 0, "startIndex": 1, "Resources": []})).into_response()
        }
        _ => StatusCode::NO_CONTENT.into_response(),
    }
}

#[test]
fn scim_import_preview_opens_structured_diff_view() {
    let mut fixture = Fixture::new();
    let address = super::scim::serve(&fixture, |_| {
        Router::new().fallback(scim_remote_with_greendale_update)
    });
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
    fixture.wait("SCIM enabled", |s: &Workspace| {
        s.directory()
            .is_some_and(|d| d.environment.settings.scim_enabled)
    });
    fixture.rt.update(|state, _| state.refresh_scim());
    fixture.wait("SCIM plan ready", |s| !s.scim_refreshing);

    fixture.click("scim-preview-import");
    fixture.wait("import preview ready", |s| {
        !s.busy && s.scim_view.preview.is_some()
    });
    assert!(fixture.has("scim-review-diff"));

    fixture.click("scim-review-diff");
    fixture.wait("SCIM import diff view", |s| {
        s.active_panel() == Some(WorkspacePanel::ScimImportDiff) && s.scim_diff.is_some()
    });
    assert!(fixture.has("scim-import-diff-panel"));
    assert!(fixture.has("scim-import-diff-view"));

    // Discarding preview clears it cleanly and closes the panel
    fixture.click("scim-diff-discard");
    fixture.wait("SCIM preview discarded", |s| {
        s.scim_diff.is_none() && s.scim_view.preview.is_none() && s.active_panel().is_none()
    });
}

#[test]
fn breakpoints_ui_arms_pauses_edits_and_resumes_live_exchange() {
    let mut fixture = Fixture::new();
    fixture.click("nav-Breakpoints");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::Breakpoints);
    assert!(!fixture.state().breakpoints.snapshot.enabled);

    fixture.click("bp-master-switch");
    fixture.settle();
    assert!(fixture.state().breakpoints.snapshot.enabled);

    // Pause a real async OIDC /token exchange in the background
    let gate = fixture.state().identity.intercept();
    let handle = fixture.state().executor.spawn(async move {
        gate.maybe_pause(
            scimtest_core::intercept::BreakpointStage::OidcToken,
            "greendale",
            "POST",
            "/oidc/greendale/token",
            200,
            "application/json",
            r#"{"access_token":"orig_troy"}"#.into(),
            false,
        )
        .await
    });

    fixture.wait("paused exchange to surface in UI", |s| {
        !s.breakpoints.snapshot.paused.is_empty()
    });
    assert!(fixture.has("breakpoint-banner"));
    assert!(fixture.has("bp-editor-card"));
    assert!(fixture.has("bp-resume-edited"));

    // Mutate payload in the live editor and click Resume Edited
    fixture.rt.state.breakpoints.edit_body =
        rune::TextEdit::new(r#"{"access_token":"edited_abed"}"#);
    fixture.frame();
    fixture.click("bp-resume-edited");
    fixture.wait("paused exchange resolved", |s| {
        s.breakpoints.snapshot.paused.is_empty()
    });

    let result = fixture._executor.block_on(handle).unwrap();
    assert_eq!(
        result,
        scimtest_core::intercept::InterceptAction::ResumeEdited {
            status: Some(200),
            body: r#"{"access_token":"edited_abed"}"#.into(),
        }
    );
}

#[test]
fn mock_scim_and_reverse_rp_ui_save_and_clone_local_twin() {
    let mut fixture = super::oidc::identity_fixture();
    let initial_envs = fixture.state().directories.len();

    // Configure Inbound Mock SCIM 2.0 Server
    fixture.click("nav-Mock SCIM Server");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::MockScim);
    fixture.click("mock-scim-enable-switch");
    fixture.wait("mock SCIM enabled persisted", |s| {
        s.mock_scim.config.enabled
    });
    fixture.click("mock-scim-gen-token");
    fixture.wait("mock SCIM bearer token generated", |s| {
        !s.mock_scim.config.bearer_token.is_empty()
    });
    let env_id = fixture.state().selected.clone().unwrap();
    let persisted = fixture.store.scim_server_config(&env_id).unwrap();
    assert!(persisted.enabled);
    assert!(persisted.bearer_token.starts_with("scim_"));

    // Configure Reverse RP/SP by pointing at active local environment -> Save -> 1-click Clone Twin
    fixture.click("nav-Reverse RP / SP");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::ReverseRp);
    fixture.click("rp-point-local");
    fixture.settle();
    fixture.click("rp-save-profile");
    fixture.wait("external IdP saved", |s| !s.reverse_rp.idps.is_empty());
    assert_eq!(fixture.store.external_idps().unwrap().len(), 1);

    fixture.click("rp-clone-twin");
    fixture.wait("local twin environment cloned", |s| {
        s.directories.len() == initial_envs + 1
    });
    assert_eq!(fixture.state().directories.len(), initial_envs + 1);
}

#[test]
fn protocols_2026_and_ldap_ui_drive_device_flow_ssf_and_localhost_ldap() {
    let mut fixture = super::oidc::identity_fixture();

    // Protocols 2026 -> Device Flow Verification Card
    fixture.click("nav-Protocols 2026");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::Protocols);
    assert!(fixture.has("proto-mcp-endpoints"));

    fixture.click("proto-tab-device");
    fixture.settle();
    fixture.click("dev-start-test");
    fixture.settle();
    assert_eq!(fixture.state().protocols.device_grants.len(), 1);
    let user_code = fixture.state().protocols.device_grants[0].user_code.clone();
    fixture.click(&format!("dev-approve-{user_code}"));
    fixture.settle();
    assert!(matches!(
        fixture.state().protocols.device_grants[0].status,
        scimtest_core::protocols::DeviceGrantStatus::Approved { .. }
    ));

    // Protocols 2026 -> SSF / CAEP Emit Signed SET
    fixture.click("proto-tab-ssf");
    fixture.settle();
    fixture.click("ssf-emit-btn");
    fixture.wait("SSF SET emitted", |s| !s.protocols.ssf_events.is_empty());
    assert_eq!(fixture.state().protocols.ssf_events.len(), 1);

    // Localhost Read-Only LDAPv3 Facade -> start on ephemeral port 0 -> verify live DIT & stop cleanly
    fixture.click("nav-LDAP Facade");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::Ldap);
    fixture.rt.state.ldap_ui.port_input = rune::TextEdit::new("0");
    fixture.frame();
    fixture.click("ldap-toggle-btn");
    fixture.settle();
    assert!(fixture.state().ldap_ui.status.running);
    assert!(fixture.state().ldap_ui.status.port > 0);
    assert!(!fixture.state().ldap_ui.dit_entries.is_empty());

    fixture.click("ldap-toggle-btn");
    fixture.settle();
    assert!(!fixture.state().ldap_ui.status.running);
}

#[test]
fn assurance_gauntlet_and_agent_bridge_readonly_lock_work_in_desktop_ui() {
    let mut fixture = super::oidc::identity_fixture();

    // Conformance & Gauntlet -> run 42-Probe Security Gauntlet against local identity server
    fixture.click("nav-Conformance & Gauntlet");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::Assurance);
    fixture.click("assurance-tab-gauntlet");
    fixture.settle();
    fixture.click("gauntlet-run-btn");
    fixture.wait("42-probe security gauntlet scorecard", |s| {
        !s.assurance.running && s.assurance.gauntlet_card.is_some()
    });
    let card = fixture.state().assurance.gauntlet_card.as_ref().unwrap();
    assert_eq!(card.findings.len(), 42);
    assert_eq!(card.grade, "A");
    assert!(fixture.has("gauntlet-scorecard-pdf"));
    assert!(fixture.has("gauntlet-scorecard-sarif"));

    // Agent Bridge -> toggle Read-Only Lock & verify state
    fixture.click("nav-Agent Bridge");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::AgentBridge);
    assert!(!fixture.state().agent_bridge.snapshot.read_only_lock);
    fixture.click("agent-readonly-switch");
    fixture.settle();
    assert!(fixture.state().agent_bridge.snapshot.read_only_lock);
    assert!(
        fixture
            .state()
            .identity
            .agent_bridge()
            .is_read_only_locked()
    );
}
