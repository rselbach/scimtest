use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use reqwest::StatusCode;
use scimtest_core::{
    Store,
    api::{public_router, router_with_identity},
    assurance::{
        CheckOutcome, ConformancePack, check_target_safety, check_target_safety_resolved,
        export_markdown, export_pdf, export_sarif, run_42_probe_security_gauntlet,
        run_conformance_pack,
    },
    configuration::SettingsPatch,
    model::{EnvironmentInput, EnvironmentPatch},
    oidc::Identity,
    scim::{
        Service as ScimService,
        server::{ScimServerConfig, ScimServerPreset},
    },
    tunnel::Service as TunnelService,
};
use serde_json::{Value, json};

async fn spawn_local(store: Store, identity: Identity, token: &str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = router_with_identity(store, token.into(), addr.to_string(), identity);
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn oidc_only_gauntlet_checks_saml_audience_even_without_an_entity_id() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale".into(),
            settings: SettingsPatch {
                oidc_enabled: Some(true),
                oidc_client_id: Some("greendale-web".into()),
                oidc_client_secret: Some("greendale-secret".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    assert!(env.settings.saml_entity_id.is_empty());
    let base = spawn_local(store.clone(), Identity::new(store.clone()), "greendale").await;
    let report = run_42_probe_security_gauntlet(&store, &env.id, &base, false)
        .await
        .unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id == "SAML-AUD-01" && f.outcome == CheckOutcome::Pass)
    );
    assert_eq!(
        (report.passed, report.failed, report.grade.as_str()),
        (34, 0, "A")
    );
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.outcome == CheckOutcome::Skipped)
            .count(),
        8
    );
}

#[tokio::test]
async fn phase4_conformance_gauntlet_exports_sanitized_project_and_mcp_bridge() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale Assurance".into(),
            slug: "greendale".into(),
            ..Default::default()
        })
        .unwrap();
    store.seed_sample(&env.id).unwrap();
    store
        .update_environment(
            &env.id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    oidc_enabled: Some(true),
                    oidc_client_id: Some("greendale-web".into()),
                    oidc_client_secret: Some("SUPER_SECRET_OIDC_VALUE_999".into()),
                    saml_enabled: Some(true),
                    saml_entity_id: Some("urn:greendale:sp".into()),
                    saml_acs_url: Some("https://greendale.example/acs".into()),
                    scim_enabled: Some(true),
                    scim_base_url: Some("http://127.0.0.1:9999/scim/v2".into()),
                    scim_bearer_token: Some("SUPER_SECRET_SCIM_TOKEN_888".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    store.active_signing_key(&env.id).unwrap();

    let mut mock_cfg = ScimServerConfig::default_for(&env.id);
    mock_cfg.enabled = true;
    mock_cfg.preset = ScimServerPreset::Entra;
    mock_cfg.bearer_token = "SUPER_SECRET_MOCK_TOKEN_777".into();
    store.save_scim_server_config(&mock_cfg).unwrap();

    let identity = Identity::new(store.clone());
    let base = spawn_local(store.clone(), identity.clone(), "local-mcp-token").await;

    // 1. SSRF & Non-Loopback guardrails
    assert!(matches!(
        check_target_safety("http://169.254.169.254/latest/meta-data", true),
        Err(scimtest_core::Error::Validation(_))
    ));
    assert!(matches!(
        check_target_safety("https://example.com/scim/v2", false),
        Err(scimtest_core::Error::NonLoopbackConfirmationRequired(ref host)) if host == "example.com"
    ));
    assert!(check_target_safety("http://127.0.0.1:8080/scim/v2", false).is_ok());

    for ip in [
        "::",
        "::ffff:169.254.169.254",
        "::ffff:0.0.0.0",
        "fe80::1",
        "fd00:ec2::254",
    ] {
        assert!(check_target_safety(&format!("http://[{ip}]/"), true).is_err());
    }
    for host in ["127.0.0.1", "[::1]", "localhost"] {
        let (_, addrs) =
            check_target_safety_resolved(&format!("http://{host}:8090"), false).unwrap();
        assert!(!addrs.is_empty());
        assert!(
            addrs
                .iter()
                .all(|a| a.ip().is_loopback() && a.port() == 8090)
        );
    }
    // 2. Conformance Packs (Entra SCIM Gallery + OIDC/SAML/MCP) with guaranteed teardown!
    let before_users = store
        .directory(&env.id)
        .unwrap()
        .users
        .iter()
        .filter(|u| !u.deleted)
        .count();
    let scim_card = run_conformance_pack(
        ConformancePack::EntraGallery,
        &format!("{base}/scim/v2/greendale"),
        "SUPER_SECRET_MOCK_TOKEN_777",
        false,
    )
    .await
    .unwrap();
    assert_eq!(
        scim_card.failed, 0,
        "SCIM conformance failures: {:?}",
        scim_card.findings
    );
    let after_users = store
        .directory(&env.id)
        .unwrap()
        .users
        .iter()
        .filter(|u| !u.deleted)
        .count();
    assert_eq!(
        before_users, after_users,
        "conformance teardown left synthetic users behind"
    );

    let oidc_card = run_conformance_pack(
        ConformancePack::OidcSamlMcp,
        &format!("{base}/oidc/greendale"),
        "",
        false,
    )
    .await
    .unwrap();
    assert_eq!(oidc_card.failed, 0);
    assert_eq!(oidc_card.browser_assisted, 1);

    // 3. 42-Probe Auth Security Gauntlet + Ed25519 Attestation + SARIF/MD/PDF Exports!
    let gauntlet = run_42_probe_security_gauntlet(&store, &env.id, &base, false)
        .await
        .unwrap();
    assert_eq!(gauntlet.findings.len(), 42);
    let failed_probes: Vec<_> = gauntlet
        .findings
        .iter()
        .filter(|f| f.outcome != scimtest_core::assurance::CheckOutcome::Pass)
        .collect();
    assert_eq!(gauntlet.grade, "A", "failed probes: {failed_probes:?}");
    assert!(failed_probes.is_empty(), "{failed_probes:?}");
    assert_eq!(gauntlet.passed, 42);
    let second = run_42_probe_security_gauntlet(&store, &env.id, &base, false)
        .await
        .unwrap();
    assert_eq!(
        second.attestation.public_key_b64url,
        gauntlet.attestation.public_key_b64url
    );
    assert_eq!(
        store
            .directory(&env.id)
            .unwrap()
            .users
            .iter()
            .filter(|u| !u.deleted)
            .count(),
        before_users
    );
    let mut open_cfg = mock_cfg.clone();
    open_cfg.bearer_token.clear();
    store.save_scim_server_config(&open_cfg).unwrap();
    let open = run_42_probe_security_gauntlet(&store, &env.id, &base, false)
        .await
        .unwrap();
    assert_eq!(
        open.findings
            .iter()
            .find(|f| f.id == "SCIM-SEC-01")
            .unwrap()
            .outcome,
        CheckOutcome::Fail
    );
    open_cfg.enabled = false;
    store.save_scim_server_config(&open_cfg).unwrap();
    let disabled = run_42_probe_security_gauntlet(&store, &env.id, &base, false)
        .await
        .unwrap();
    assert_eq!(
        (disabled.passed, disabled.failed, disabled.grade.as_str()),
        (34, 0, "A")
    );
    assert_eq!(
        disabled
            .findings
            .iter()
            .filter(|f| f.id.starts_with("SCIM-SEC-") && f.outcome == CheckOutcome::Skipped)
            .count(),
        8
    );
    store.save_scim_server_config(&mock_cfg).unwrap();

    // Verify Ed25519 signature cryptographically
    let pk_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&gauntlet.attestation.public_key_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let sig_bytes: [u8; 64] = URL_SAFE_NO_PAD
        .decode(&gauntlet.attestation.signature_b64url)
        .unwrap()
        .try_into()
        .unwrap();
    let vk = VerifyingKey::from_bytes(&pk_bytes).unwrap();
    let canonical = serde_json::to_vec(&json!({
        "suite_name": gauntlet.suite_name,
        "target": gauntlet.target,
        "generated_at": gauntlet.generated_at,
        "grade": gauntlet.grade,
        "score_percent": gauntlet.score_percent,
        "findings": gauntlet.findings,
    }))
    .unwrap();
    assert!(
        vk.verify(&canonical, &Signature::from_bytes(&sig_bytes))
            .is_ok()
    );

    let sarif: Value = serde_json::from_str(&export_sarif(&gauntlet).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        42
    );

    let md = export_markdown(&gauntlet);
    assert!(md.contains("42-Probe Auth Security Gauntlet"));
    assert!(md.contains("SAML-XSW-01"));

    let pdf = export_pdf(&gauntlet);
    assert!(pdf.starts_with(b"%PDF-1.4\n"));
    assert!(String::from_utf8_lossy(&pdf).ends_with("%%EOF\n"));

    // 4. `.scimtest.json` Sanitized Project Export & Import (ZERO plaintext secrets!)
    let bundle = store.export_sanitized_project(&env.id).unwrap();
    let bundle_json = serde_json::to_string_pretty(&bundle).unwrap();
    assert!(!bundle_json.contains("SUPER_SECRET_OIDC_VALUE_999"));
    assert!(!bundle_json.contains("SUPER_SECRET_SCIM_TOKEN_888"));
    assert!(!bundle_json.contains("SUPER_SECRET_MOCK_TOKEN_777"));
    assert!(bundle_json.contains("${SCIMTEST_OIDC_CLIENT_SECRET}"));

    let imported = store.import_sanitized_project(&bundle).unwrap();
    assert_ne!(imported.id, env.id);
    assert_eq!(store.directory(&imported.id).unwrap().users.len(), 10);
    assert_eq!(store.directory(&imported.id).unwrap().groups.len(), 3);

    // 5. Localhost 14-Tool MCP Server + Desktop Read-Only Lock
    let client = reqwest::Client::new();
    let unauth = client
        .post(format!("{base}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let empty = spawn_local(store.clone(), identity.clone(), "").await;
    for (url, auth, origin, expected) in [
        (&empty, "Bearer greendale", None, 401),
        (&base, "Bearer wrong", None, 401),
        (&base, "Bearer local-mcp-token extra", None, 401),
        (
            &base,
            "Bearer local-mcp-token",
            Some("https://evil.example"),
            403,
        ),
        (&base, "BeArEr local-mcp-token", None, 200),
    ] {
        let mut request = client
            .post(format!("{url}/mcp"))
            .header("Authorization", auth);
        if let Some(origin) = origin {
            request = request.header("Origin", origin);
        }
        let response = request
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    let list_resp: Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("local-mcp-token")
        .json(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 14);

    // Mutating tool works while unlocked
    let create_ok: Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("local-mcp-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "create_user",
                "arguments": {
                    "environment_id": env.id,
                    "given_name": "Magnitude",
                    "family_name": "Pop",
                    "email": "magnitude.mcp@greendale.edu"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(create_ok["result"]["isError"], false);

    // Engage Desktop Read-Only Lock -> mutating tool is blocked (-32001), read tool still allowed!
    identity.agent_bridge().set_read_only_lock(true);
    let create_blocked: Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("local-mcp-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "create_user",
                "arguments": {
                    "environment_id": env.id,
                    "given_name": "Blocked",
                    "family_name": "Agent",
                    "email": "blocked@greendale.edu"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(create_blocked["error"]["code"], -32001);

    let read_still_ok: Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("local-mcp-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "list_environments", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(read_still_ok["result"]["isError"], false);

    let snap = identity.agent_bridge().snapshot();
    assert_eq!(snap.total_calls, 3);
    assert_eq!(snap.blocked_calls, 1);

    // /mcp is NEVER mounted on public_router
    let pub_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = pub_listener.local_addr().unwrap();
    let pub_router = public_router(
        store.clone(),
        pub_addr.to_string(),
        identity.clone(),
        ScimService::new(store.clone()),
        TunnelService::unavailable(store.clone()),
    );
    tokio::spawn(async move {
        axum::serve(pub_listener, pub_router).await.unwrap();
    });
    let pub_mcp = client
        .post(format!("http://{pub_addr}/mcp"))
        .json(&json!({"jsonrpc":"2.0","id":6,"method":"tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_mcp.status(), StatusCode::NOT_FOUND);
}

#[test]
fn import_reads_only_scimtest_secret_references() {
    // Set a known environment on an isolated process, never on parallel tests.
    if std::env::var("SCIMTEST_OIDC_CLIENT_SECRET").as_deref() != Ok("greendale-secret") {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "import_reads_only_scimtest_secret_references"])
            .env("SCIMTEST_OIDC_CLIENT_SECRET", "greendale-secret")
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stdout)
        );
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale".into(),
            settings: SettingsPatch {
                oidc_enabled: Some(true),
                oidc_client_id: Some("greendale".into()),
                scim_enabled: Some(true),
                scim_base_url: Some("https://greendale.example/scim".into()),
                scim_bearer_token: Some("greendale".into()),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
    let mut bundle = store.export_sanitized_project(&env.id).unwrap();
    bundle.oidc_client_secret_ref = "${SCIMTEST_OIDC_CLIENT_SECRET}".into();
    bundle.scim_bearer_token_ref = "${PATH}".into();
    bundle.mock_scim_enabled = true;
    bundle.mock_scim_bearer_token_ref = "${HOME}".into();
    let imported = store.import_sanitized_project(&bundle).unwrap();
    assert_eq!(imported.settings.oidc_client_secret, "greendale-secret");
    assert!(
        imported
            .settings
            .scim_bearer_token
            .starts_with("ephemeral_")
    );
    assert!(
        store
            .scim_server_config(&imported.id)
            .unwrap()
            .bearer_token
            .starts_with("ephemeral_")
    );
}
