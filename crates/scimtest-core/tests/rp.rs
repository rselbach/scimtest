use reqwest::StatusCode;
use scimtest_core::{
    Store,
    api::router_with_identity,
    configuration::SettingsPatch,
    lab::VerificationState,
    model::{EnvironmentInput, EnvironmentPatch},
    oidc::Identity,
    rp::{ExternalIdp, apply_saml_metadata_xml, fetch_oidc_discovery_into},
};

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
async fn reverse_rp_self_loops_oidc_and_saml_and_clones_local_twin() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.db")).unwrap();

    // 1. Seed a real local OIDC + SAML IdP ("Greendale Corporate IdP")
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale Corporate IdP".into(),
            slug: "greendale".into(),
            ..Default::default()
        })
        .unwrap();
    store.seed_sample(&env.id).unwrap();
    let identity = Identity::new(store.clone());
    let base = spawn_local(store.clone(), identity.clone()).await;

    let mut ext = ExternalIdp::new_draft("Greendale External");
    ext.slug = "greendale-ext".into();
    ext.oidc_client_id = "rp-greendale".into();
    ext.oidc_client_secret = "rp-secret-chang".into();

    store
        .update_environment(
            &env.id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    oidc_enabled: Some(true),
                    oidc_client_id: Some("rp-greendale".into()),
                    oidc_client_secret: Some("rp-secret-chang".into()),
                    oidc_redirect_uris: Some(vec![ext.oidc_callback_url(&base)]),
                    saml_enabled: Some(true),
                    saml_entity_id: Some(ext.saml_metadata_url(&base)),
                    saml_acs_url: Some(ext.saml_acs_url(&base)),
                    saml_slo_url: Some(ext.saml_slo_url_sp(&base)),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    store.active_signing_key(&env.id).unwrap();

    // 2. Auto-import OIDC Discovery + SAML Metadata into ExternalIdp
    let disc_url = format!("{base}/oidc/greendale");
    fetch_oidc_discovery_into(&mut ext, &disc_url)
        .await
        .unwrap();

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let idp_meta_xml = client
        .get(format!("{base}/saml/greendale/metadata"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    apply_saml_metadata_xml(&mut ext, &idp_meta_xml).unwrap();
    let saved = store.save_external_idp(&ext).unwrap();
    assert_eq!(saved.protocol, "both");

    // 3. Start OIDC login via Reverse RP -> sign in as Troy -> hit /rp/greendale-ext/oidc/callback
    let (auth_url, flow) = identity.rp().start_oidc_login(&saved, &base).unwrap();
    let mut auth_parsed = reqwest::Url::parse(&auth_url).unwrap();
    auth_parsed
        .query_pairs_mut()
        .append_pair("login_hint", "troy@greendale.edu");

    // Get authorize chooser / redirect
    let auth_resp = client.get(auth_parsed).send().await.unwrap();
    let callback_location = if auth_resp.status().is_redirection() {
        auth_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    } else {
        // Submit chooser form directly as Troy Barnes
        let troy_id = store
            .directory(&env.id)
            .unwrap()
            .users
            .into_iter()
            .find(|u| u.fields.email.contains("troy"))
            .unwrap()
            .id;
        let query_pairs: Vec<(String, String)> = reqwest::Url::parse(&auth_url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        let mut form = query_pairs;
        form.push(("user_id".into(), troy_id));
        let post_resp = client
            .post(format!("{base}/oidc/greendale/authorize"))
            .form(&form)
            .send()
            .await
            .unwrap();
        assert!(post_resp.status().is_redirection());
        post_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    };

    // Hit Reverse RP callback!
    let cb_resp = client.get(&callback_location).send().await.unwrap();
    assert_eq!(cb_resp.status(), StatusCode::OK);
    let captures = identity.rp().captures(Some(&saved.id));
    assert_eq!(captures.len(), 1);
    assert_eq!(captures[0].protocol, "OIDC");
    assert!(captures[0].error.is_none(), "err: {:?}", captures[0].error);
    let report = captures[0]
        .dissect
        .as_ref()
        .expect("auto-dissected ID token");
    assert_eq!(
        report.verification.state,
        VerificationState::VerifiedTrusted
    );

    // Replaying the same state must be rejected cleanly
    let replay_resp = client.get(&callback_location).send().await.unwrap();
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);
    assert!(!flow.state.is_empty());

    // 4. Verify SP Metadata endpoint & SAML ACS auto-dissection
    let sp_meta = client
        .get(saved.saml_metadata_url(&base))
        .send()
        .await
        .unwrap();
    assert_eq!(sp_meta.status(), StatusCode::OK);
    let sp_meta_text = sp_meta.text().await.unwrap();
    assert!(sp_meta_text.contains("SPSSODescriptor"));

    let (saml_url, saml_flow) = identity.rp().start_saml_login(&saved, &base).unwrap();
    assert!(saml_url.contains("SAMLRequest="));

    // Mint a real SP-initiated signed SAML Response by submitting the AuthnRequest + Troy to /saml/greendale/sso!
    let troy = store
        .directory(&env.id)
        .unwrap()
        .users
        .into_iter()
        .find(|u| u.fields.email.contains("troy"))
        .unwrap();
    let mut saml_params: std::collections::HashMap<String, String> = reqwest::Url::parse(&saml_url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    saml_params.insert("user_id".into(), troy.id.clone());
    let saml_auth = identity
        .saml_sign_in("greendale", &saml_params, "", &base, "", true)
        .unwrap();
    let scimtest_core::oidc::SamlAuthorization::Response { saml_response, .. } = saml_auth else {
        panic!("expected signed SAML response");
    };
    let acs_resp = client
        .post(saved.saml_acs_url(&base))
        .form(&[("SAMLResponse", saml_response.as_str())])
        .send()
        .await
        .unwrap();
    assert_eq!(acs_resp.status(), StatusCode::OK);
    let captures = identity.rp().captures(Some(&saved.id));
    assert_eq!(captures.len(), 2);
    assert_eq!(captures[0].protocol, "SAML");
    assert!(
        captures[0].flow_note.contains(&saml_flow.request_id),
        "expected verified InResponseTo in flow_note, got: {}",
        captures[0].flow_note
    );
    let saml_report = captures[0].dissect.as_ref().expect("dissected SAML");
    assert_eq!(
        saml_report.verification.state,
        VerificationState::VerifiedTrusted
    );

    // 5. One-click Clone External IdP as Local Twin Environment
    let mut entra_idp = saved.clone();
    entra_idp.id = "idp_entra_clone".into();
    entra_idp.name = "Contoso Entra ID".into();
    entra_idp.slug = "contoso-entra".into();
    entra_idp.oidc_issuer = "https://login.microsoftonline.com/tenant-123/v2.0".into();
    let entra_saved = store.save_external_idp(&entra_idp).unwrap();

    let twin = store
        .clone_external_idp_to_local_env(&entra_saved.id, &base)
        .unwrap();
    assert_eq!(twin.settings.persona, "entra");
    assert!(twin.settings.supports_oidc());
    assert!(twin.settings.supports_saml());
    assert_eq!(store.directory(&twin.id).unwrap().users.len(), 10);
}
