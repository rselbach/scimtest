use reqwest::StatusCode;
use scimtest_core::{
    Store,
    api::{public_router, router_with_identity},
    configuration::SettingsPatch,
    model::{EnvironmentInput, EnvironmentPatch, UserPatch},
    oidc::Identity,
    scim::{
        Mode, Service as ScimService,
        server::{ScimServerConfig, ScimServerPreset},
    },
    tunnel::Service as TunnelService,
};
use serde_json::{Value, json};

async fn spawn_local(store: Store, identity: Identity) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = router_with_identity(store, "api-secret".into(), addr.to_string(), identity);
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn self_loop_outbound_scim_syncs_live_into_inbound_mock_scim_server() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();

    // Env A: Source Greendale directory (outbound SCIM client)
    let env_a = store
        .create_environment(EnvironmentInput {
            name: "Greendale Source".into(),
            slug: "greendale-src".into(),
            ..Default::default()
        })
        .unwrap();
    store.seed_sample(&env_a.id).unwrap();

    // Env B: Target empty directory (inbound Mock SCIM 2.0 Server)
    let env_b = store
        .create_environment(EnvironmentInput {
            name: "Greendale Target".into(),
            slug: "greendale-dst".into(),
            ..Default::default()
        })
        .unwrap();

    let identity = Identity::new(store.clone());
    let base = spawn_local(store.clone(), identity.clone()).await;

    // Enable Mock SCIM 2.0 Server on Env B with Bearer token
    let mut server_cfg = ScimServerConfig::default_for(&env_b.id);
    server_cfg.enabled = true;
    server_cfg.bearer_token = "dean-pelton-secret".into();
    server_cfg.preset = ScimServerPreset::Strict;
    store.save_scim_server_config(&server_cfg).unwrap();

    // Point Env A's outbound SCIM client directly at Env B's Mock SCIM Server!
    store
        .update_environment(
            &env_a.id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    scim_enabled: Some(true),
                    scim_base_url: Some(format!("{base}/scim/v2/{}", env_b.slug)),
                    scim_bearer_token: Some("dean-pelton-secret".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

    let scim = ScimService::with_diagnostics(store.clone(), identity.diagnostics());
    scim.start(&env_a.id, Mode::Sync).unwrap();
    loop {
        if let Some(job) = scim.status(&env_a.id, 0).unwrap()
            && job.done
        {
            assert!(job.success, "sync failed: {}", job.message);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // Env B's SQLite directory now holds all 10 Greendale users & 3 groups live!
    let dst_dir = store.directory(&env_b.id).unwrap();
    assert_eq!(dst_dir.users.len(), 10);
    assert_eq!(dst_dir.groups.len(), 3);
    assert!(identity.scim_server().metrics(&env_b.id).request_count >= 13);

    // Edit Troy in Env A and sync PATCH -> Env B reflects the updated department!
    let troy_id = store
        .directory(&env_a.id)
        .unwrap()
        .users
        .into_iter()
        .find(|u| u.fields.email.contains("troy"))
        .unwrap()
        .id;
    store
        .update_user(
            &env_a.id,
            &troy_id,
            UserPatch {
                department: Some("Air Conditioning Repair School".into()),
                ..Default::default()
            },
        )
        .unwrap();

    scim.start(&env_a.id, Mode::Sync).unwrap();
    loop {
        if let Some(job) = scim.status(&env_a.id, 0).unwrap()
            && job.done
        {
            assert!(job.success, "patch sync failed: {}", job.message);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let dst_troy = store
        .directory(&env_b.id)
        .unwrap()
        .users
        .into_iter()
        .find(|u| u.fields.email.contains("troy"))
        .unwrap();
    assert_eq!(dst_troy.fields.department, "Air Conditioning Repair School");
}

#[tokio::test]
async fn mock_scim_enforces_quirk_presets_etags_and_fail_closed_tunnel_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Quirk Lab".into(),
            slug: "quirk-lab".into(),
            ..Default::default()
        })
        .unwrap();
    let identity = Identity::new(store.clone());
    let base = spawn_local(store.clone(), identity.clone()).await;

    // 1. Strict preset rejects Entra string boolean "True"
    let mut cfg = ScimServerConfig::default_for(&env.id);
    cfg.enabled = true;
    cfg.preset = ScimServerPreset::Strict;
    cfg.require_etag = true;
    store.save_scim_server_config(&cfg).unwrap();

    let client = reqwest::Client::new();
    let entra_payload = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "abed@greendale.edu",
        "name": { "givenName": "Abed", "familyName": "Nadir" },
        "active": "True"
    });
    let resp = client
        .post(format!("{base}/scim/v2/quirk-lab/Users"))
        .json(&entra_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 2. Entra preset accepts string boolean "True" and records a non-RFC quirk warning
    cfg.preset = ScimServerPreset::Entra;
    store.save_scim_server_config(&cfg).unwrap();
    let resp = client
        .post(format!("{base}/scim/v2/quirk-lab/Users"))
        .json(&entra_payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let etag = resp
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let created: Value = resp.json().await.unwrap();
    let uid = created["id"].as_str().unwrap().to_owned();
    assert!(
        identity
            .scim_server()
            .metrics(&env.id)
            .warnings
            .iter()
            .any(|w| w.contains("Entra quirk"))
    );

    // 3. ETag If-Match enforcement returns 412 on stale ETag and 200 on matching ETag
    let bad_patch = client
        .patch(format!("{base}/scim/v2/quirk-lab/Users/{uid}"))
        .header("if-match", "W/\"stale\"")
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": false}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_patch.status(), StatusCode::PRECONDITION_FAILED);

    let good_patch = client
        .patch(format!("{base}/scim/v2/quirk-lab/Users/{uid}"))
        .header("if-match", &etag)
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": false}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(good_patch.status(), StatusCode::OK);

    // 4. NoPatch preset returns 501; Bearer token rejects unauthenticated requests with 401
    cfg.preset = ScimServerPreset::NoPatch;
    cfg.bearer_token = "top-secret-scim".into();
    store.save_scim_server_config(&cfg).unwrap();

    let unauth = client
        .get(format!("{base}/scim/v2/quirk-lab/Users"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let no_patch = client
        .patch(format!("{base}/scim/v2/quirk-lab/Users/{uid}"))
        .bearer_auth("top-secret-scim")
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": true}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_patch.status(), StatusCode::NOT_IMPLEMENTED);

    // 5. Public tunnel router fails closed when tunnel is not active / not opted-in
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = listener.local_addr().unwrap();
    let pub_router = public_router(
        store.clone(),
        pub_addr.to_string(),
        identity.clone(),
        ScimService::new(store.clone()),
        TunnelService::unavailable(store.clone()),
    );
    tokio::spawn(async move {
        axum::serve(listener, pub_router).await.unwrap();
    });

    let pub_resp = client
        .get(format!("http://{pub_addr}/scim/v2/quirk-lab/Users"))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_resp.status(), StatusCode::NOT_FOUND);
}
