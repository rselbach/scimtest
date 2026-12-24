use axum::{
    Json, Router,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use scimtest_core::configuration::SettingsPatch;
use serde_json::json;

use crate::workspace::{Tab, Workspace, WorkspacePanel, lab::LabSubtab, phase4::AssuranceSubtab};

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
    fixture.click("nav-Mock SCIM");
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

    // Modern Auth -> Device Flow Verification Card
    fixture.click("nav-Modern Auth");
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

    // Modern Auth -> SSF / CAEP Emit Signed SET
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
    fixture.click("nav-Conformance");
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

#[test]
fn conformance_non_loopback_error_highlights_authorize_checkbox() {
    let mut fixture = Fixture::new();
    let p = crate::theme::Palette::get(true);
    let checkbox_info = |fixture: &Fixture| {
        fixture
            .rt
            .elements()
            .into_iter()
            .find(|el| el.key.as_deref() == Some("conformance-allow-remote") && !el.exiting)
            .expect("conformance-allow-remote element")
    };

    fixture.click("nav-Conformance");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::Assurance);
    assert!(fixture.has("nav-Conformance"));
    assert!(fixture.has("conformance-allow-remote"));

    let initial = checkbox_info(&fixture);
    assert_eq!(initial.fill, rune::Color::TRANSPARENT);
    assert_eq!(initial.border_color, Some(rune::Color::TRANSPARENT));
    let initial_size = (initial.rect[2], initial.rect[3]);

    fixture.rt.state.assurance.target_url = rune::TextEdit::new("https://203.0.113.10/scim/v2");
    fixture.frame();
    fixture.click("conformance-run-btn");
    fixture.wait("non-loopback guardrail error", |s| {
        !s.assurance.running && s.failed
    });

    assert!(fixture.state().assurance.highlight_non_loopback);
    assert!(matches!(
        fixture.state().visible_flash(),
        Some((msg, true)) if msg.contains("Authorize non-loopback target")
    ));
    let highlighted = checkbox_info(&fixture);
    assert_eq!(highlighted.fill, p.danger_soft);
    assert_eq!(highlighted.border_color, Some(p.danger));
    assert_eq!((highlighted.rect[2], highlighted.rect[3]), initial_size);

    fixture.click("flash-dismiss");
    assert!(fixture.state().visible_flash().is_none());
    assert!(!fixture.state().assurance.highlight_non_loopback);

    fixture.click("conformance-run-btn");
    fixture.wait("non-loopback guardrail error after dismiss", |s| {
        !s.assurance.running && s.failed
    });
    assert!(fixture.state().visible_flash().is_some());
    assert!(fixture.state().assurance.highlight_non_loopback);

    fixture.click("conformance-target-url");
    fixture.type_text("/extra");
    assert!(!fixture.state().assurance.highlight_non_loopback);

    fixture.click("conformance-run-btn");
    fixture.wait("non-loopback guardrail error after url edit", |s| {
        !s.assurance.running && s.failed
    });
    assert!(fixture.state().assurance.highlight_non_loopback);

    fixture.click("conformance-allow-remote");
    assert!(fixture.state().assurance.allow_non_loopback);
    assert!(!fixture.state().assurance.highlight_non_loopback);
    let cleared = checkbox_info(&fixture);
    assert_eq!(cleared.fill, rune::Color::TRANSPARENT);
    assert_eq!(cleared.border_color, Some(rune::Color::TRANSPARENT));

    fixture.rt.state.assurance.allow_non_loopback = false;
    fixture.rt.state.assurance.target_url =
        rune::TextEdit::new("http://169.254.169.254/latest/meta-data");
    fixture.frame();
    fixture.click("conformance-run-btn");
    fixture.wait("SSRF metadata guardrail error", |s| {
        !s.assurance.running && s.failed
    });
    assert!(fixture.state().failed);
    assert!(!fixture.state().assurance.highlight_non_loopback);
    assert!(matches!(
        fixture.state().visible_flash(),
        Some((msg, true)) if msg.contains("SSRF guardrail")
    ));
}

#[test]
fn conformance_bearer_token_is_masked_with_reveal_toggle() {
    let mut fixture = Fixture::new();
    let id = fixture.state().selected.clone().expect("an environment");
    fixture
        .store
        .update_environment(
            &id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    scim_enabled: Some(true),
                    scim_bearer_token: Some("greendale-conformance-secret".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("set SCIM bearer token");
    fixture.wait("SCIM bearer token synced", |s: &Workspace| {
        s.directory().is_some_and(|d| {
            d.environment.settings.scim_bearer_token == "greendale-conformance-secret"
        })
    });

    fixture.click("nav-Conformance");
    fixture.settle();
    assert_eq!(fixture.state().tab, Tab::Assurance);

    assert_eq!(
        fixture.state().assurance.bearer_token.text,
        "greendale-conformance-secret"
    );
    assert!(fixture.state().assurance.bearer_token.is_secure());
    assert!(!fixture.state().assurance.bearer_token_revealed);

    let input_el = fixture
        .rt
        .elements()
        .into_iter()
        .find(|el| el.path.ends_with("conformance-token/value/input") && !el.exiting)
        .expect("conformance-token inner input element");
    assert_eq!(
        input_el.text, None,
        "secure input must suppress plaintext in ElementInfo::text"
    );

    let reveal_label = |fixture: &Fixture| {
        fixture
            .rt
            .elements()
            .into_iter()
            .find(|el| el.path.ends_with("conformance-token/trailing/reveal") && !el.exiting)
            .expect("conformance-token reveal button")
            .label
    };
    assert_eq!(reveal_label(&fixture).as_deref(), Some("Show Bearer token"));

    fixture.click("conformance-token/trailing/reveal");
    assert!(fixture.state().assurance.bearer_token_revealed);
    assert!(fixture.state().assurance.bearer_token.is_secure());
    assert_eq!(reveal_label(&fixture).as_deref(), Some("Hide Bearer token"));

    fixture.click("conformance-token/trailing/reveal");
    assert!(!fixture.state().assurance.bearer_token_revealed);
    assert_eq!(reveal_label(&fixture).as_deref(), Some("Show Bearer token"));

    fixture.click("conformance-token/trailing/reveal");
    assert!(fixture.state().assurance.bearer_token_revealed);
    fixture.click("nav-Users");
    fixture.settle();
    assert!(!fixture.state().assurance.bearer_token_revealed);
}

#[test]
fn sidebar_groups_fold_independently_and_palette_reveals_the_target() {
    let mut fixture = super::oidc::identity_fixture();
    for key in [
        "nav-Users",
        "nav-Groups",
        "nav-Lifecycle",
        "bulk-tools",
        "environment-settings",
        "nav-Modern Auth",
        "nav-Traffic",
        "nav-Breakpoints",
        "nav-Inspector & Lab",
        "nav-Conformance",
    ] {
        assert!(fixture.has(key), "missing {key}");
    }

    fixture.click("nav-Modern Auth");
    fixture.click("sidebar-directory");
    fixture.click("sidebar-protocols");
    assert!(!fixture.has("nav-Users"));
    assert!(!fixture.has("nav-Modern Auth"));
    assert!(fixture.has("nav-Traffic"));
    assert_eq!(fixture.state().tab, Tab::Protocols);

    fixture.click("sidebar-command-palette");
    assert!(fixture.state().palette_open);
    fixture.type_text("SAML Inspector");
    fixture.click("palette-item-page-Saml");
    assert_eq!(fixture.state().tab, Tab::Saml);
    assert!(fixture.has("nav-SAML Inspector"));
    assert!(!fixture.has("nav-Users"));

    fixture.click("sidebar-directory");
    assert!(fixture.has("nav-Users"));
    assert_eq!(fixture.state().tab, Tab::Saml);
}

#[test]
fn sidebar_keeps_status_visible_when_groups_are_folded() {
    let mut fixture = super::oidc::identity_fixture();
    fixture.rt.update(|s, _| {
        s.mock_scim.config.enabled = true;
        s.breakpoints.snapshot.enabled = true;
    });
    fixture.settle();
    fixture.click("sidebar-protocols");
    fixture.click("sidebar-debug");
    assert!(!fixture.has("nav-Mock SCIM"));
    assert!(!fixture.has("nav-Breakpoints"));
    for (group, status) in [("sidebar-protocols", "Live"), ("sidebar-debug", "Armed")] {
        assert!(fixture.rt.elements().iter().any(|el| !el.exiting
            && el.path.contains(group)
            && el.text.as_deref() == Some(status)));
    }
}

#[test]
fn sidebar_scrolls_to_assurance_without_moving_search_or_workspace() {
    let mut fixture = super::oidc::identity_fixture();
    let projects = "nav-.scimtest Projects";
    let ([_, top, _, height], _) = fixture.rt.presented("sidebar-scroll").unwrap();
    let ([_, y, _, row_height], _) = fixture.rt.presented(projects).unwrap();
    assert!(
        y + row_height <= top + height,
        "all groups fit at the default size"
    );

    fixture.rt.set_viewport((960.0, 640.0), 1.0);
    fixture.settle();
    let search = fixture.rt.find("sidebar-command-palette").unwrap();
    let environments = fixture.rt.find("nav-Environments").unwrap();
    assert!(fixture.rt.find(projects).unwrap().1 > environments.1);
    super::oidc::reveal(&mut fixture, "sidebar-scroll", projects);
    assert_eq!(search, fixture.rt.find("sidebar-command-palette").unwrap());
    assert_eq!(environments, fixture.rt.find("nav-Environments").unwrap());
    fixture.click("nav-42-Probe Gauntlet");
    assert_eq!(fixture.state().tab, Tab::Assurance);
    assert_eq!(fixture.state().assurance.subtab, AssuranceSubtab::Gauntlet);
    fixture.click(projects);
    assert_eq!(fixture.state().assurance.subtab, AssuranceSubtab::Projects);
    fixture.click("nav-Environments");
    assert_eq!(fixture.state().tab, Tab::Environments);
    fixture.click("nav-Agent Bridge");
    assert_eq!(fixture.state().tab, Tab::AgentBridge);
}

#[test]
fn sidebar_omits_inspectors_for_disabled_protocols() {
    let fixture = Fixture::new();
    assert!(fixture.has("nav-Modern Auth"));
    assert!(!fixture.has("nav-OIDC Inspector"));
    assert!(!fixture.has("nav-SAML Inspector"));
    assert!(!fixture.has("nav-Fault Injection"));
}

#[test]
fn command_palette_navigates_with_arrow_keys_and_runs_selected_match() {
    let mut fixture = super::oidc::identity_fixture();
    let p = crate::theme::Palette::get(true);
    let item_fill = |fixture: &Fixture, key: &str| {
        fixture
            .rt
            .elements()
            .into_iter()
            .find(|el| el.key.as_deref() == Some(key) && !el.exiting)
            .unwrap_or_else(|| panic!("missing palette item {key}"))
            .fill
    };

    fixture.click("command-palette-trigger");
    fixture.settle();
    assert!(fixture.state().palette_open);
    assert_eq!(fixture.state().palette_selected, 0);

    fixture.press(rune::Key::Down);
    assert_eq!(fixture.state().palette_selected, 1);
    fixture.press(rune::Key::Down);
    assert_eq!(fixture.state().palette_selected, 2);
    fixture.press(rune::Key::Up);
    assert_eq!(fixture.state().palette_selected, 1);
    fixture.press(rune::Key::Up);
    assert_eq!(fixture.state().palette_selected, 0);

    fixture.press(rune::Key::Up);
    assert!(fixture.state().palette_selected > 0);
    fixture.press(rune::Key::Down);
    assert_eq!(fixture.state().palette_selected, 0);

    fixture.type_text("Inspector");
    assert_eq!(fixture.state().palette_selected, 0);
    assert_eq!(
        item_fill(&fixture, "palette-item-page-Oidc"),
        p.accent.alpha(0.12)
    );
    assert_eq!(
        item_fill(&fixture, "palette-item-page-Saml"),
        rune::Color::TRANSPARENT
    );

    fixture.press(rune::Key::Down);
    assert_eq!(fixture.state().palette_selected, 1);
    assert_eq!(
        item_fill(&fixture, "palette-item-page-Oidc"),
        rune::Color::TRANSPARENT
    );
    assert_eq!(
        item_fill(&fixture, "palette-item-page-Saml"),
        p.accent.alpha(0.12)
    );

    fixture.press(rune::Key::Enter);
    assert!(!fixture.state().palette_open);
    assert_eq!(fixture.state().tab, Tab::Saml);
}
