use axum::{Router, http::StatusCode as AxumStatus, response::IntoResponse, routing::post};
use reqwest::StatusCode;
use scimtest_core::{
    Store,
    api::router_with_identity,
    configuration::SettingsPatch,
    lab::{TrustContext, VerificationState, inspect},
    ldap::client_wire,
    model::{EnvironmentInput, EnvironmentPatch, UserPatch},
    oidc::Identity,
    protocols::{
        DeviceGrantStatus, GRANT_DEVICE_CODE, GRANT_TOKEN_EXCHANGE, TOKEN_TYPE_ID_JAG,
        decode_jwt_payload, flatten_act_chain, mint_dpop_proof, probe_mcp_server,
    },
    scim::{Service as ScimService, server::ScimServerConfig},
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn spawn_local(store: Store, identity: Identity) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = router_with_identity(store, "api-secret".into(), addr.to_string(), identity);
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn ber_element_len(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let first = buf[1];
    if first < 0x80 {
        let len = first as usize;
        let total = 2 + len;
        (buf.len() >= total).then_some((2, total))
    } else {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > 4 || buf.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &buf[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        let header = 2 + count;
        let total = header + len;
        (buf.len() >= total).then_some((header, total))
    }
}

fn ldap_op_tag(msg: &[u8]) -> Option<u8> {
    let (hdr, _) = ber_element_len(msg)?;
    let body = msg.get(hdr..)?;
    if body.first().copied() != Some(0x02) {
        return None;
    }
    let (_, id_total) = ber_element_len(body)?;
    body.get(id_total).copied()
}

async fn read_ldap_message(tcp: &mut tokio::net::TcpStream, pending: &mut Vec<u8>) -> Vec<u8> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Some((_, total)) = ber_element_len(pending) {
            return pending.drain(..total).collect();
        }
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), tcp.read(&mut chunk))
            .await
            .expect("timed out waiting for LDAP message")
            .unwrap();
        assert!(n > 0, "unexpected EOF waiting for LDAP message");
        pending.extend_from_slice(&chunk[..n]);
    }
}

async fn read_ldap_search(tcp: &mut tokio::net::TcpStream, pending: &mut Vec<u8>) -> Vec<u8> {
    let mut all = Vec::new();
    loop {
        let msg = read_ldap_message(tcp, pending).await;
        let op = ldap_op_tag(&msg);
        all.extend_from_slice(&msg);
        if op == Some(0x65) {
            return all;
        }
    }
}

#[tokio::test]
async fn phase3_mcp_dcr_cimd_par_dpop_token_exchange_device_ssf_scim_bulk_and_ldap() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale NextGen".into(),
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
                    oidc_client_id: Some("greendale-mcp".into()),
                    oidc_client_secret: Some("chang-secret".into()),
                    oidc_redirect_uris: Some(vec!["http://127.0.0.1:4321/cb".into()]),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    let key = store.active_signing_key(&env.id).unwrap();
    let identity = Identity::new(store.clone());
    let base = spawn_local(store.clone(), identity.clone()).await;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. MCP OAuth: RFC 8414 AS Discovery, RFC 9728 PRM, Hosted CIMD, RFC 7591 DCR
    let as_meta: Value = client
        .get(format!(
            "{base}/oidc/greendale/.well-known/oauth-authorization-server"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(as_meta["client_id_metadata_document_supported"], true);
    assert!(
        as_meta["registration_endpoint"]
            .as_str()
            .unwrap()
            .ends_with("/register")
    );

    let cimd: Value = client
        .get(format!("{base}/oidc/greendale/cimd.json"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(cimd["client_id"].as_str().unwrap().ends_with("/cimd.json"));

    let dcr_resp = client
        .post(format!("{base}/oidc/greendale/register"))
        .json(&json!({
            "client_name": "Troy MCP Agent",
            "redirect_uris": ["http://127.0.0.1:7777/callback"],
            "token_endpoint_auth_method": "none"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dcr_resp.status(), StatusCode::CREATED);
    assert_eq!(store.dcr_clients(&env.id).unwrap().len(), 1);

    // Interactive MCP Probe against a protected MCP endpoint pointing at our PRM
    let prm_url = format!("{base}/oidc/greendale/.well-known/oauth-protected-resource");
    let mcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    let prm_for_hdr = prm_url.clone();
    let mcp_router = Router::new().route(
        "/mcp",
        post(move || {
            let hdr = format!("Bearer resource_metadata=\"{prm_for_hdr}\"");
            async move { (AxumStatus::UNAUTHORIZED, [("www-authenticate", hdr)]).into_response() }
        }),
    );
    tokio::spawn(async move {
        axum::serve(mcp_listener, mcp_router).await.unwrap();
    });
    let probe = probe_mcp_server(&format!("http://{mcp_addr}/mcp"))
        .await
        .unwrap();
    assert!(
        probe.checks.iter().all(|c| c.status == "pass"),
        "expected all MCP probe checks to pass: {:?}",
        probe.checks
    );

    // 2. FAPI 2.0 PAR (RFC 9126)
    let par_resp = client
        .post(format!("{base}/oidc/greendale/par"))
        .form(&[
            ("client_id", "greendale-mcp"),
            ("response_type", "code"),
            ("redirect_uri", "http://127.0.0.1:4321/cb"),
            ("scope", "openid email"),
            ("state", "par-state-1"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(par_resp.status(), StatusCode::CREATED);
    let par_json: Value = par_resp.json().await.unwrap();
    let request_uri = par_json["request_uri"].as_str().unwrap();
    assert!(request_uri.starts_with("urn:ietf:params:oauth:request_uri:"));
    let auth_par = client
        .get(format!("{base}/oidc/greendale/authorize"))
        .query(&[("client_id", "greendale-mcp"), ("request_uri", request_uri)])
        .send()
        .await
        .unwrap();
    assert_eq!(auth_par.status(), StatusCode::OK); // chooser rendered using PAR params!

    // 3. RFC 8628 Device Authorization Grant + Desktop Verification Card states
    let dev_resp: Value = client
        .post(format!("{base}/oidc/greendale/device_authorization"))
        .form(&[("client_id", "greendale-mcp"), ("scope", "openid email")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let device_code = dev_resp["device_code"].as_str().unwrap().to_owned();
    let user_code = dev_resp["user_code"].as_str().unwrap().to_owned();

    // Poll while pending -> authorization_pending
    let pending: Value = client
        .post(format!("{base}/oidc/greendale/token"))
        .form(&[
            ("grant_type", GRANT_DEVICE_CODE),
            ("device_code", device_code.as_str()),
            ("client_id", "greendale-mcp"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending["error"], "authorization_pending");

    // Force slow_down from Desktop Verification Card
    assert!(
        identity
            .protocols()
            .set_device_status(&user_code, DeviceGrantStatus::SlowDown)
    );
    let slowed: Value = client
        .post(format!("{base}/oidc/greendale/token"))
        .form(&[
            ("grant_type", GRANT_DEVICE_CODE),
            ("device_code", device_code.as_str()),
            ("client_id", "greendale-mcp"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(slowed["error"], "slow_down");

    // Approve as Troy Barnes from Desktop Verification Card -> token endpoint mints real signed tokens!
    let troy = store
        .directory(&env.id)
        .unwrap()
        .users
        .into_iter()
        .find(|u| u.fields.email.contains("troy"))
        .unwrap();
    assert!(identity.protocols().set_device_status(
        &user_code,
        DeviceGrantStatus::Approved {
            user_id: troy.id.clone(),
            user_label: "Troy Barnes".into(),
        }
    ));
    let approved: Value = client
        .post(format!("{base}/oidc/greendale/token"))
        .form(&[
            ("grant_type", GRANT_DEVICE_CODE),
            ("device_code", device_code.as_str()),
            ("client_id", "greendale-mcp"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let first_at = approved["access_token"].as_str().unwrap().to_owned();

    // 4. RFC 8693 Token Exchange + Recursive Actor Chain + ID-JAG + DPoP (RFC 9449) + Replay Guard
    let token_url = format!("{base}/oidc/greendale/token");
    let dpop_proof = mint_dpop_proof(&key, "POST", &token_url).unwrap();
    let ex1: Value = client
        .post(&token_url)
        .header("DPoP", &dpop_proof)
        .form(&[
            ("grant_type", GRANT_TOKEN_EXCHANGE),
            ("subject_token", first_at.as_str()),
            ("client_id", "service-a"),
            ("resource", "https://api.greendale.edu/mcp"),
            ("requested_token_type", TOKEN_TYPE_ID_JAG),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ex1["token_type"], "DPoP");
    assert_eq!(ex1["issued_token_type"], TOKEN_TYPE_ID_JAG);
    let jag_jwt = ex1["access_token"].as_str().unwrap().to_owned();
    let jag_claims = decode_jwt_payload(&jag_jwt).unwrap();
    assert_eq!(jag_claims["aud"], "https://api.greendale.edu/mcp");
    assert!(jag_claims["cnf"]["jkt"].as_str().is_some());
    assert_eq!(flatten_act_chain(jag_claims.get("act")), vec!["service-a"]);

    // Replaying the same DPoP proof must be rejected with invalid_dpop_proof
    let replay_dpop: Value = client
        .post(&token_url)
        .header("DPoP", &dpop_proof)
        .form(&[
            ("grant_type", GRANT_TOKEN_EXCHANGE),
            ("subject_token", jag_jwt.as_str()),
            ("client_id", "service-b"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replay_dpop["error"], "invalid_dpop_proof");

    // Second delegation hop nests `act` recursively: ["service-b", "service-a"]
    let ex2: Value = client
        .post(&token_url)
        .form(&[
            ("grant_type", GRANT_TOKEN_EXCHANGE),
            ("subject_token", jag_jwt.as_str()),
            ("client_id", "service-b"),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hop2_claims = decode_jwt_payload(ex2["access_token"].as_str().unwrap()).unwrap();
    assert_eq!(
        flatten_act_chain(hop2_claims.get("act")),
        vec!["service-b", "service-a"]
    );

    // 5. SSF/CAEP Continuous Access wired into Lifecycle 2.0 Leaver + RFC 8936 Poll
    let scim = ScimService::new(store.clone());
    identity.start_leaver(&env.id, &troy.id, scim).unwrap();
    let ssf_meta: Value = client
        .get(format!(
            "{base}/oidc/greendale/.well-known/ssf-configuration"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        ssf_meta["poll_endpoint"]
            .as_str()
            .unwrap()
            .ends_with("/ssf/poll")
    );

    let poll1: Value = client
        .post(format!("{base}/oidc/greendale/ssf/poll"))
        .json(&json!({"maxEvents": 10}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sets = poll1["sets"].as_object().unwrap();
    assert_eq!(
        sets.len(),
        2,
        "expected session-revoked + account-disabled SETs"
    );
    let trust = TrustContext::from_store(&store, None);
    for set_jwt in sets.values() {
        let rep = inspect(set_jwt.as_str().unwrap(), &trust);
        assert_eq!(rep.verification.state, VerificationState::VerifiedTrusted);
    }
    let jtis: Vec<String> = sets.keys().cloned().collect();
    let poll2: Value = client
        .post(format!("{base}/oidc/greendale/ssf/poll"))
        .json(&json!({"ack": jtis, "maxEvents": 10}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(poll2["sets"].as_object().unwrap().is_empty());

    // 6. Full SCIM 2.0 /Bulk (with bulkId resolution) + /.search
    let mut scim_cfg = ScimServerConfig::default_for(&env.id);
    scim_cfg.enabled = true;
    store.save_scim_server_config(&scim_cfg).unwrap();

    let bulk_resp: Value = client
        .post(format!("{base}/scim/v2/greendale/Bulk"))
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],
            "Operations": [
                {
                    "method": "POST",
                    "path": "/Users",
                    "bulkId": "b_pierce",
                    "data": {
                        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                        "userName": "pierce@greendale.edu",
                        "name": {"givenName": "Pierce", "familyName": "Hawthorne"},
                        "active": true
                    }
                },
                {
                    "method": "POST",
                    "path": "/Groups",
                    "bulkId": "b_hawthorne",
                    "data": {
                        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                        "displayName": "Hawthorne Wipes",
                        "members": [{"value": "bulkId:b_pierce"}]
                    }
                }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bulk_resp["Operations"][0]["status"], "201");
    assert_eq!(bulk_resp["Operations"][1]["status"], "201");

    let search_resp: Value = client
        .post(format!("{base}/scim/v2/greendale/.search"))
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
            "filter": "userName eq \"pierce@greendale.edu\""
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_resp["totalResults"], 1);

    // 7. Pure-Rust Localhost Read-Only LDAPv3 Facade reflecting live SQLite edits immediately!
    let ldap_status = identity
        .ldap()
        .start(
            store.clone(),
            env.id.clone(),
            0,
            "greendale-ldap-pass".into(),
            &tokio::runtime::Handle::current(),
        )
        .unwrap();
    assert!(ldap_status.running);
    assert!(ldap_status.port > 0);

    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", ldap_status.port))
        .await
        .unwrap();
    let mut pending = Vec::new();
    // Bind with wrong password -> result code 49
    tcp.write_all(&client_wire::bind_request(1, &ldap_status.bind_dn, "wrong"))
        .await
        .unwrap();
    let bind_bad = read_ldap_message(&mut tcp, &mut pending).await;
    assert!(bind_bad.windows(3).any(|w| w == [0x0A, 0x01, 49]));

    // Bind with right password -> result code 0
    tcp.write_all(&client_wire::bind_request(
        2,
        &ldap_status.bind_dn,
        "greendale-ldap-pass",
    ))
    .await
    .unwrap();
    let bind_ok = read_ldap_message(&mut tcp, &mut pending).await;
    assert!(bind_ok.windows(3).any(|w| w == [0x0A, 0x01, 0]));

    // Search for Pierce -> reflects active=true (userAccountControl=512) & memberOf Hawthorne Wipes!
    tcp.write_all(&client_wire::search_eq(
        3,
        &ldap_status.base_dn,
        2,
        "mail",
        "pierce@greendale.edu",
    ))
    .await
    .unwrap();
    let search1 = read_ldap_search(&mut tcp, &mut pending).await;
    let wire_str = String::from_utf8_lossy(&search1);
    assert!(wire_str.contains("pierce@greendale.edu"));
    assert!(wire_str.contains("512"));
    assert!(wire_str.contains("Hawthorne Wipes"));

    // Live SQLite edit: deactivate Pierce -> next LDAP search immediately reflects userAccountControl=514!
    let pierce_id = store
        .directory(&env.id)
        .unwrap()
        .users
        .into_iter()
        .find(|u| u.fields.email == "pierce@greendale.edu")
        .unwrap()
        .id;
    store
        .update_user(
            &env.id,
            &pierce_id,
            UserPatch {
                active: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
    tcp.write_all(&client_wire::search_eq(
        4,
        &ldap_status.base_dn,
        2,
        "mail",
        "pierce@greendale.edu",
    ))
    .await
    .unwrap();
    let search2 = read_ldap_search(&mut tcp, &mut pending).await;
    let wire_str2 = String::from_utf8_lossy(&search2);
    assert!(wire_str2.contains("514"));

    identity.ldap().stop();
    assert!(!identity.ldap().status().running);
}
