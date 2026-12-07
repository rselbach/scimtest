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
