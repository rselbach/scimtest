mod chooser {
    pub(super) async fn submit(
        app: &axum::Router,
        path: &str,
        form: &str,
        session: &str,
    ) -> (axum::http::StatusCode, axum::http::HeaderMap, Vec<u8>) {
        crate::chooser::submit(app, super::HOST, path, form, session).await
    }
}
use super::server;

use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, write::DeflateEncoder};
use http_body_util::BodyExt;
use rsa::Pkcs1v15Sign;
use scimtest_core::{
    Store, api,
    configuration::SettingsPatch,
    diagnostics::parse_traffic_entry,
    model::*,
    oidc::{Faults, Identity, Parameters, PlaygroundInput, playground},
    runtime::{Options, Runtime},
    saml::{self, ResponseContext, build_response, parse_authn_request, resolve_request},
    tunnel::Config,
};
use serde_json::{Value, json};
use server::Server;
use sha2::{Digest, Sha256};
use std::io::Write;
use tower::ServiceExt;

const HOST: &str = "127.0.0.1:19529";
const TOKEN: &str = "greendale-audit-token";
const CALLBACK: &str = "https://rp.greendale.example/callback";

struct Fixture {
    _temporary: tempfile::TempDir,
    store: Store,
    identity: Identity,
    app: Router,
    id: String,
    troy: String,
    abed: String,
    secret: String,
}

impl Fixture {
    fn new(signing_mode: &str) -> Self {
        let temporary = tempfile::tempdir().unwrap();
        let store = Store::open(&temporary.path().join("state.db")).unwrap();
        let environment = store
            .create_environment(EnvironmentInput {
                name: "Greendale".into(),
                slug: "greendale".into(),
                settings: SettingsPatch {
                    oidc_enabled: Some(true),
                    oidc_client_id: Some("greendale-client".into()),
                    oidc_redirect_uris: Some(vec![CALLBACK.into()]),
                    include_groups_claim: Some(true),
                    saml_enabled: Some(true),
                    saml_entity_id: Some("urn:greendale:sp".into()),
                    saml_acs_url: Some("https://sp.greendale.example/acs".into()),
                    saml_slo_url: Some("https://sp.greendale.example/slo".into()),
                    saml_signing_mode: Some(signing_mode.into()),
                    ..Default::default()
                },
            })
            .unwrap();
        let troy = store
            .create_user(
                &environment.id,
                UserInput {
                    given_name: "Troy".into(),
                    family_name: "Barnes".into(),
                    username: "troy".into(),
                    email: "troy@greendale.edu".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let abed = store
            .create_user(
                &environment.id,
                UserInput {
                    given_name: "Abed".into(),
                    family_name: "Nadir".into(),
                    username: "abed".into(),
                    email: "abed@greendale.edu".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let group = store
            .create_group(
                &environment.id,
                GroupInput {
                    display_name: "Study Group".into(),
                    member_ids: vec![troy.id.clone(), abed.id.clone()],
                },
            )
            .unwrap();
        let _ = group;
        let identity = Identity::new(store.clone());
        let app =
            api::router_with_identity(store.clone(), TOKEN.into(), HOST.into(), identity.clone());
        Self {
            _temporary: temporary,
            store,
            identity,
            app,
            id: environment.id,
            troy: troy.id,
            abed: abed.id,
            secret: environment.settings.oidc_client_secret,
        }
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        body: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", HOST);
        if path.starts_with("/api/") {
            request = request
                .header("X-Scimtest-Instance-Token", TOKEN)
                .header("Content-Type", "application/json");
        } else if !body.is_empty()
            && !extra
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case("content-type"))
        {
            request = request.header("Content-Type", "application/x-www-form-urlencoded");
        }
        for (key, value) in extra {
            request = request.header(*key, *value);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::from(body.to_owned())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, headers, bytes)
    }
}

fn hidden_input_value(html: &str, name: &str) -> String {
    for pattern in [
        format!("name=\"{name}\" value=\""),
        format!("name='{name}' value='"),
    ] {
        if let Some(rest) = html.split(&pattern).nth(1) {
            let quote = pattern.chars().last().unwrap();
            return rest.split(quote).next().unwrap_or_default().to_owned();
        }
    }
    String::new()
}

fn encode_deflate_b64(xml: &str) -> String {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(xml.as_bytes()).unwrap();
    STANDARD.encode(encoder.finish().unwrap())
}

#[test]
fn saml_authn_and_logout_reject_comment_truncation_and_child_elements() {
    let req_xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req-troy" Destination="http://127.0.0.1:19529/saml/greendale/sso" AssertionConsumerServiceURL="https://sp.greendale.example/acs"><saml:Issuer>urn:greendale:sp<!---->.evil</saml:Issuer></samlp:AuthnRequest>"#;
    let parsed = parse_authn_request(&STANDARD.encode(req_xml)).unwrap();
    assert_eq!(parsed.issuer, "urn:greendale:sp.evil");

    let env = Environment {
        id: "greendale".into(),
        name: "Greendale".into(),
        slug: "greendale".into(),
        settings: scimtest_core::configuration::EnvironmentSettings {
            protocol: "saml".into(),
            saml_entity_id: "urn:greendale:sp".into(),
            saml_acs_url: "https://sp.greendale.example/acs".into(),
            ..Default::default()
        },
    };
    let values = Parameters::from([("SAMLRequest".into(), STANDARD.encode(req_xml))]);
    let err = resolve_request(&env, "http://127.0.0.1:19529", &values, "").unwrap_err();
    assert!(err.to_string().contains("issuer does not match"), "{err}");

    let nested_issuer = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req-annie"><saml:Issuer>urn:greendale:sp<saml:Evil>x</saml:Evil></saml:Issuer></samlp:AuthnRequest>"#;
    let err = parse_authn_request(&STANDARD.encode(nested_issuer)).unwrap_err();
    assert!(
        err.to_string().contains("unexpected child element"),
        "{err}"
    );

    let slo_xml = r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_slo-abed" Version="2.0" IssueInstant="2026-12-02T15:00:00Z"><saml:Issuer>urn:greendale:sp<!---->.evil</saml:Issuer><saml:NameID>abed@greendale.edu<!---->.evil</saml:NameID><samlp:SessionIndex>idx-1<!---->-evil</samlp:SessionIndex></samlp:LogoutRequest>"#;
    let parsed_slo = saml::read_logout(
        &Parameters::from([("SAMLRequest".into(), STANDARD.encode(slo_xml))]),
        false,
    )
    .unwrap();
    assert_eq!(parsed_slo.name_id, "abed@greendale.edu.evil");
    assert_eq!(parsed_slo.session_indexes, vec!["idx-1-evil"]);
}

#[tokio::test]
async fn unique_raw_query_value_and_saml_endpoints_reject_valueless_duplicate_keys() {
    for (raw_query, name, required) in [
        (
            "RelayState&SAMLRequest=abc&RelayState=real&SigAlg=alg&Signature=sig",
            "RelayState",
            false,
        ),
        (
            "%52elayState&SAMLRequest=abc&RelayState=real",
            "RelayState",
            false,
        ),
        ("SAMLRequest&SAMLRequest=abc", "SAMLRequest", true),
    ] {
        assert!(
            saml::unique_raw_query_value(raw_query, name, required).is_err(),
            "{raw_query}"
        );
    }

    let f = Fixture::new("assertion");
    let valid_xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req-britta" Destination="http://{HOST}/saml/greendale/sso" AssertionConsumerServiceURL="https://sp.greendale.example/acs"><saml:Issuer>urn:greendale:sp</saml:Issuer></samlp:AuthnRequest>"#
    );
    let encoded = encode_deflate_b64(&valid_xml);
    let query = format!(
        "SAMLRequest&SAMLRequest={}&user_id={}",
        url::form_urlencoded::byte_serialize(encoded.as_bytes()).collect::<String>(),
        f.troy
    );
    let (status, _, body) = f
        .send("GET", &format!("/saml/greendale/sso?{query}"), "", &[])
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{}",
        String::from_utf8_lossy(&body)
    );
}

#[test]
fn signed_saml_authn_request_requires_destination() {
    let f = Fixture::new("assertion");
    let key = f.store.shared_signing_key().unwrap();
    let env = f
        .store
        .update_environment(
            &f.id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    saml_request_certificate_pem: Some(key.stored.certificate_pem.clone()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();

    let request_xml = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req-annie" AssertionConsumerServiceURL="https://sp.greendale.example/acs"><saml:Issuer>urn:greendale:sp</saml:Issuer></samlp:AuthnRequest>"#;
    let encoded = encode_deflate_b64(request_xml);
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("SAMLRequest", &encoded);
    ser.append_pair("SigAlg", saml::RSA_SHA256);
    let signed_prefix = ser.finish();
    let sig = key
        .private
        .sign(
            Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(signed_prefix.as_bytes()),
        )
        .unwrap();
    let sig_param = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Signature", &STANDARD.encode(sig))
        .finish();
    let raw_query = format!("{signed_prefix}&{sig_param}");
    let values = Parameters::from([("SAMLRequest".into(), encoded)]);
    let err = resolve_request(&env, &format!("http://{HOST}"), &values, &raw_query).unwrap_err();
    assert!(err.to_string().contains("must carry Destination"), "{err}");
}

#[tokio::test]
async fn saml_sso_does_not_create_session_on_status_fault_or_build_error() {
    let temporary = tempfile::tempdir().unwrap();
    let store = Store::open(&temporary.path().join("state.db")).unwrap();
    let env = store
        .create_environment(EnvironmentInput {
            name: "Greendale".into(),
            slug: "greendale".into(),
            settings: SettingsPatch {
                saml_enabled: Some(true),
                saml_entity_id: Some("urn:greendale:sp".into()),
                saml_acs_url: Some("https://sp.greendale.example/acs".into()),
                ..Default::default()
            },
        })
        .unwrap();
    let troy = store
        .create_user(
            &env.id,
            UserInput {
                given_name: "Troy".into(),
                family_name: "Barnes".into(),
                email: "troy@greendale.edu".into(),
                ..Default::default()
            },
        )
        .unwrap();
    let identity = Identity::new(store.clone());
    let app = api::router_with_identity(store, TOKEN.into(), HOST.into(), identity.clone());

    let (status, headers, _) = chooser::submit(
        &app,
        "/saml/greendale/sso",
        &format!("user_id={}&fault_saml_status=AuthnFailed", troy.id),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!headers.contains_key("set-cookie"));
    assert!(identity.sessions(&env.id).unwrap().is_empty());
    let inspections = identity.saml_inspections(&env.id).unwrap();
    assert_eq!(inspections.len(), 1);
    assert_eq!(inspections[0]["AssertionID"], "");

    let (status, headers, _) = chooser::submit(
        &app,
        "/saml/greendale/sso",
        &format!("user_id={}&fault_tamper=xsw_assertion", troy.id),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!headers.contains_key("set-cookie"));
    assert!(identity.sessions(&env.id).unwrap().is_empty());
}

#[test]
fn wrap_signed_saml_response_strips_stale_assertion_signature_under_both_mode() {
    let f = Fixture::new("both");
    let dir = f.store.directory(&f.id).unwrap();
    let troy = dir.users.iter().find(|u| u.id == f.troy).unwrap();
    let key = f.store.active_signing_key(&f.id).unwrap();
    let ctx = ResponseContext {
        acs_url: "https://sp.greendale.example/acs".into(),
        in_response_to: String::new(),
        assertion_id: "_assert-troy".into(),
        session_index: "_sess-troy".into(),
        authn_time: chrono::Utc::now(),
        authn_context: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport".into(),
    };
    let faults = Faults {
        tamper: vec!["xsw_response".into()],
        ..Default::default()
    };
    let posted =
        build_response(&dir, troy, &key, &format!("http://{HOST}"), &ctx, &faults).unwrap();
    let doc = bergshamra::xml::uppsala::parse(&posted.xml).unwrap();
    let root = doc.document_element().unwrap();
    let forged_assertion = doc
        .children(root)
        .into_iter()
        .find(|n| {
            doc.element(*n)
                .is_some_and(|e| e.name.local_name == "Assertion")
        })
        .unwrap();
    let has_sig = doc.children(forged_assertion).into_iter().any(|n| {
        doc.element(n)
            .is_some_and(|e| e.name.local_name == "Signature")
    });
    assert!(
        !has_sig,
        "forged assertion must not retain a stale signature"
    );
    assert!(posted.xml.contains("abed@greendale.edu"));
}

fn tunnel_html(response: &Value) -> String {
    String::from_utf8(STANDARD.decode(response["body"].as_str().unwrap()).unwrap()).unwrap()
}

async fn approve_browser(
    server: &mut Server,
    runtime: &Runtime,
    environment: &str,
    challenge: Value,
) -> String {
    let html = tunnel_html(&challenge);
    assert!(!html.contains("Troy") && !html.contains("csrf_token"));
    let code = html
        .split_once("Pairing code\">")
        .unwrap()
        .1
        .split('<')
        .next()
        .unwrap();
    let id = html
        .split_once("data-pairing=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let cookie = challenge["header"]["Set-Cookie"][0].as_str().unwrap();
    assert!(
        cookie.contains("Secure")
            && cookie.contains("HttpOnly")
            && cookie.contains("Path=/greendale/")
    );
    let pending = cookie.split(';').next().unwrap();
    let poll = |credential: &str| {
        json!({
            "type":"request","stream_id":10,"method":"POST","path":"/greendale/oidc/greendale/authorize",
            "header":{"X-Forwarded-For":["203.0.113.7"],"Cookie":[credential],"X-Scimtest-Pairing":[id]}
        })
    };
    server.send(poll(pending));
    assert_eq!(server.receive().await["status_code"], 202);
    assert!(runtime.tunnel.pair_browser("city-college", code).is_err());
    runtime.tunnel.pair_browser(environment, code).unwrap();
    assert!(runtime.tunnel.pair_browser(environment, code).is_err());
    server.send(poll(code));
    assert_eq!(server.receive().await["status_code"], 410);
    server.send(poll(pending));
    let grant = server.receive().await;
    assert_eq!(grant["status_code"], 204);
    server.send(poll(pending));
    assert_eq!(server.receive().await["status_code"], 410);
    let cookie = grant["header"]["Set-Cookie"][0].as_str().unwrap();
    assert!(
        cookie.contains("Secure")
            && cookie.contains("HttpOnly")
            && cookie.contains("Path=/greendale/")
    );
    cookie.split(';').next().unwrap().to_owned()
}

#[tokio::test]
async fn tunneled_sign_in_requires_pairing_before_selection_and_session_reuse() {
    let mut server = Server::new(false).await;
    let temporary = tempfile::tempdir().unwrap();
    let state_file = temporary.path().join("state.db");
    let runtime = Runtime::start_with_profile(
        Options {
            state_file: Some(state_file),
            port: 0,
            ..Default::default()
        },
        &tokio::runtime::Handle::current(),
        Some(Config {
            server_base_url: server.shared.base.clone(),
            application_profile_id: "0123456789abcdef0123456789abcdef".into(),
            require_account: false,
        }),
    )
    .unwrap();
    let env = runtime
        .store
        .create_environment(EnvironmentInput {
            name: "Greendale".into(),
            slug: "greendale".into(),
            settings: SettingsPatch {
                oidc_enabled: Some(true),
                oidc_client_id: Some("greendale-client".into()),
                oidc_redirect_uris: Some(vec![CALLBACK.into()]),
                saml_enabled: Some(true),
                saml_entity_id: Some("urn:greendale:sp".into()),
                saml_acs_url: Some("https://sp.greendale.example/acs".into()),
                ..Default::default()
            },
        })
        .unwrap();
    let troy = runtime
        .store
        .create_user(
            &env.id,
            UserInput {
                given_name: "Troy".into(),
                family_name: "Barnes".into(),
                email: "troy@greendale.edu".into(),
                ..Default::default()
            },
        )
        .unwrap();
    runtime.store.active_signing_key(&env.id).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !runtime.tunnel.snapshot().unwrap().connected {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    runtime
        .identity
        .diagnostics()
        .update(None, Some(true), Some(true))
        .unwrap();
    let request = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", "greendale-client"),
        ("redirect_uri", CALLBACK),
        ("scope", "openid"),
        ("state", "study-group"),
    ])
    .unwrap();
    let par = runtime.identity.protocols().store_par(
        &env.id,
        "greendale-client",
        serde_urlencoded::from_str(&request).unwrap(),
    );
    server.send(json!({
        "type":"request","stream_id":6,"method":"GET",
        "path":format!("/greendale/oidc/greendale/authorize?client_id=greendale-client&request_uri={}",par.request_uri),
        "header":{"X-Forwarded-For":["203.0.113.7"]}
    }));
    let challenge = server.receive().await;
    let html = tunnel_html(&challenge);
    assert_eq!(hidden_input_value(&html, "state"), "study-group");
    assert!(!html.contains(&par.request_uri));
    let paired = approve_browser(&mut server, &runtime, &env.id, challenge).await;
    server.send(json!({
        "type":"request","stream_id":6,"method":"POST",
        "path":"/greendale/oidc/greendale/authorize",
        "header":{"X-Forwarded-For":["203.0.113.7"],"Cookie":[paired],"Content-Type":["application/x-www-form-urlencoded"]},
        "body":STANDARD.encode(&request)
    }));
    let page = server.receive().await;
    assert_eq!(page["status_code"], 200);
    let csrf_cookie = page["header"]["Set-Cookie"][0].as_str().unwrap();
    assert!(csrf_cookie.contains("Path=/greendale/") && csrf_cookie.contains("; Secure"));
    let html = String::from_utf8(STANDARD.decode(page["body"].as_str().unwrap()).unwrap()).unwrap();
    let csrf = hidden_input_value(&html, "csrf_token");
    let body = format!("{request}&user_id={}&csrf_token={csrf}", troy.id);
    server.send(json!({
        "type": "request",
        "stream_id": 7,
        "method": "POST",
        "path": "/greendale/oidc/greendale/authorize",
        "header": {
            "X-Forwarded-For": ["203.0.113.7"],
            "Cookie": [format!("{paired}; {}",csrf_cookie.split(';').next().unwrap())],
            "Content-Type": ["application/x-www-form-urlencoded"]
        },
        "body": STANDARD.encode(body.as_bytes())
    }));
    let response = server.receive().await;
    assert_eq!(response["status_code"], 302, "{response}");
    let set_cookie = response["header"]["Set-Cookie"][0].as_str().unwrap();
    assert!(set_cookie.contains("Path=/greendale/"), "{set_cookie}");
    assert!(set_cookie.contains("; Secure"), "{set_cookie}");

    let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();
    // The same browser can use both protocols in this environment. Revoking
    // must reject a previously rendered chooser and a remembered OIDC session.
    let saml = |cookie: &str, form: &str| {
        json!({
            "type":"request","stream_id":11,"method":"POST","path":"/greendale/saml/greendale/sso",
            "header":{"X-Forwarded-For":["203.0.113.7"],"Cookie":[cookie],"Content-Type":["application/x-www-form-urlencoded"]},
            "body":STANDARD.encode(form)
        })
    };
    server.send(saml("", "RelayState=study-group"));
    let challenge = tunnel_html(&server.receive().await);
    assert!(challenge.contains("Pair this browser") && !challenge.contains("Troy"));
    assert_eq!(hidden_input_value(&challenge, "RelayState"), "study-group");
    server.send(saml(&paired, "RelayState=study-group"));
    let chooser = server.receive().await;
    let html = tunnel_html(&chooser);
    assert!(html.contains("Troy Barnes"));
    let csrf = hidden_input_value(&html, "csrf_token");
    let binding = chooser["header"]["Set-Cookie"][0]
        .as_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let silent = |cookie: &str| {
        json!({
            "type":"request","stream_id":12,"method":"GET",
            "path":format!("/greendale/oidc/greendale/authorize?{request}&prompt=none"),
            "header":{"X-Forwarded-For":["203.0.113.7"],"Cookie":[cookie]}
        })
    };
    let cookies = format!("{paired}; {cookie_pair}");
    server.send(silent(&cookies));
    assert!(
        server.receive().await["header"]["Location"][0]
            .as_str()
            .unwrap()
            .contains("code=")
    );
    let traffic =
        serde_json::to_string(&runtime.identity.diagnostics().snapshot().unwrap()).unwrap();
    assert!(traffic.contains(&cookie_pair));
    assert!(!traffic.contains(&paired) && !traffic.contains("Pairing code"));
    let browsers = runtime.tunnel.paired_browsers(&env.id).unwrap();
    assert_eq!(browsers.len(), 1);
    runtime.tunnel.revoke_browser(&browsers[0].id).unwrap();
    server.send(silent(&cookies));
    assert!(
        server.receive().await["header"]["Location"][0]
            .as_str()
            .unwrap()
            .contains("error=login_required")
    );
    server.send(saml(
        &format!("{paired}; {binding}"),
        &format!("csrf_token={csrf}&user_id={}", troy.id),
    ));
    let denied = server.receive().await;
    assert_eq!(denied["status_code"], 403);
    assert!(tunnel_html(&denied).contains("Browser pairing required"));
    let code = url::Url::parse(response["header"]["Location"][0].as_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let token_body = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", CALLBACK),
        ("client_id", "greendale-client"),
        ("client_secret", env.settings.oidc_client_secret.as_str()),
    ])
    .unwrap();
    server.send(json!({
        "type": "request",
        "stream_id": 8,
        "method": "POST",
        "path": "/greendale/oidc/greendale/token",
        "header": {"Content-Type": ["application/x-www-form-urlencoded"]},
        "body": STANDARD.encode(token_body.as_bytes())
    }));
    let token_resp = server.receive().await;
    assert_eq!(token_resp["status_code"], 200, "{token_resp}");
    let id_token = serde_json::from_slice::<Value>(
        &STANDARD
            .decode(token_resp["body"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap()["id_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let logout_query = serde_urlencoded::to_string([("id_token_hint", id_token.as_str())]).unwrap();
    server.send(json!({
        "type": "request",
        "stream_id": 9,
        "method": "GET",
        "path": format!("/greendale/oidc/greendale/logout?{logout_query}"),
        "header": {"Cookie": [cookie_pair]}
    }));
    let logout_resp = server.receive().await;
    assert_eq!(logout_resp["status_code"], 200, "{logout_resp}");
    let cleared_cookie = logout_resp["header"]["Set-Cookie"][0].as_str().unwrap();
    assert!(
        cleared_cookie.contains("Path=/greendale/"),
        "{cleared_cookie}"
    );
    assert!(cleared_cookie.contains("; Secure"), "{cleared_cookie}");

    let _ = server
        .commands
        .send(server::Command::Close(1000, "done".into()));
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn oidc_logout_requires_single_use_confirm_token() {
    let f = Fixture::new("assertion");
    let auth_query = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", "greendale-client"),
        ("redirect_uri", CALLBACK),
        ("scope", "openid"),
        ("user_id", f.troy.as_str()),
    ])
    .unwrap();
    let (status, headers, _) =
        chooser::submit(&f.app, "/oidc/greendale/authorize", &auth_query, "").await;
    assert_eq!(status, StatusCode::FOUND);
    let session_cookie = headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let loc = url::Url::parse(headers["location"].to_str().unwrap()).unwrap();
    let code = loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let token_form = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", CALLBACK),
        ("client_id", "greendale-client"),
        ("client_secret", f.secret.as_str()),
    ])
    .unwrap();
    let (status, _, bytes) = f
        .send("POST", "/oidc/greendale/token", &token_form, &[])
        .await;
    assert_eq!(status, StatusCode::OK);
    let id_token = serde_json::from_slice::<Value>(&bytes).unwrap()["id_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Forged POST without confirm_token must not end the session.
    let forged_form =
        serde_urlencoded::to_string([("id_token_hint", id_token.as_str()), ("confirm", "1")])
            .unwrap();
    let (status, _, bytes) = f
        .send("POST", "/oidc/greendale/logout", &forged_form, &[])
        .await;
    assert_eq!(status, StatusCode::OK);
    let html = String::from_utf8(bytes).unwrap();
    assert!(html.contains("Sign out Troy Barnes?"), "{html}");
    assert_eq!(f.identity.sessions(&f.id).unwrap().len(), 1);
    let confirm_token = hidden_input_value(&html, "confirm_token");
    assert!(!confirm_token.is_empty());

    // Replaying confirm_token from a different browser session (Abed's cookie) must not end Troy's session;
    // using the matching unauthenticated browser succeeds.
    let abed_query = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", "greendale-client"),
        ("redirect_uri", CALLBACK),
        ("scope", "openid"),
        ("user_id", f.abed.as_str()),
    ])
    .unwrap();
    let (_, abed_headers, _) =
        chooser::submit(&f.app, "/oidc/greendale/authorize", &abed_query, "").await;
    let abed_cookie = abed_headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let _ = session_cookie;
    let valid_form = serde_urlencoded::to_string([
        ("id_token_hint", id_token.as_str()),
        ("confirm", "1"),
        ("confirm_token", confirm_token.as_str()),
    ])
    .unwrap();
    let (status, _, _) = f
        .send(
            "POST",
            "/oidc/greendale/logout",
            &valid_form,
            &[("cookie", &abed_cookie)],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.identity.sessions(&f.id).unwrap().len(), 2);

    let (status, _, bytes) = f
        .send("POST", "/oidc/greendale/logout", &valid_form, &[])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        String::from_utf8(bytes)
            .unwrap()
            .contains("Your session has ended")
    );
    assert_eq!(f.identity.sessions(&f.id).unwrap().len(), 1);
}

#[tokio::test]
async fn oidc_client_auth_rejects_empty_secret_and_mismatched_client_id() {
    let f = Fixture::new("assertion");
    // Acquire a token under the initial client ID.
    let auth_query = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", "greendale-client"),
        ("redirect_uri", CALLBACK),
        ("scope", "openid"),
        ("user_id", f.troy.as_str()),
    ])
    .unwrap();
    let (_, headers, _) =
        chooser::submit(&f.app, "/oidc/greendale/authorize", &auth_query, "").await;
    let code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let token_form = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", CALLBACK),
        ("client_id", "greendale-client"),
        ("client_secret", f.secret.as_str()),
    ])
    .unwrap();
    let (_, _, bytes) = f
        .send("POST", "/oidc/greendale/token", &token_form, &[])
        .await;
    let access_token = serde_json::from_slice::<Value>(&bytes).unwrap()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Rotate client_id; previously issued access token must no longer introspect active or serve userinfo.
    f.store
        .update_environment(
            &f.id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    oidc_client_id: Some("new-greendale-client".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap();
    let introspect_form = serde_urlencoded::to_string([
        ("token", access_token.as_str()),
        ("client_id", "new-greendale-client"),
        ("client_secret", f.secret.as_str()),
    ])
    .unwrap();
    let (status, _, bytes) = f
        .send("POST", "/oidc/greendale/introspect", &introspect_form, &[])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["active"],
        false
    );
    let (status, _, _) = f
        .send(
            "GET",
            "/oidc/greendale/userinfo",
            "",
            &[("authorization", &format!("Bearer {access_token}"))],
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn traffic_metadata_filtering_caps_and_redaction_match_audit_and_ui_contracts() {
    let f = Fixture::new("assertion");
    f.app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/api/v1/traffic/settings")
                .header("Host", HOST)
                .header("X-Scimtest-Instance-Token", TOKEN)
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"record":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    // Invalid percent escape in form body must redact fail-closed; whitespace Content-Type must be parsed.
    let (status, _, _) = f
        .send(
            "POST",
            "/oidc/greendale/token",
            "client_secret=supersecret&bad=%ZZ",
            &[(
                "content-type",
                "  application/x-www-form-urlencoded; charset=utf-8",
            )],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let snapshot = f.identity.diagnostics().snapshot().unwrap();
    let parsed = snapshot.parsed_entries();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].protocol, "OIDC");
    assert_eq!(parsed[0].method, "POST");
    assert_eq!(parsed[0].path, "/oidc/greendale/token");
    assert!(parsed[0].is_error);
    assert_eq!(parsed[0].status_class, "error");
    assert!(!parsed[0].key.is_empty());
    assert!(!parsed[0].raw.contains("supersecret"));

    // application/scim+json malformed JSON must also redact.
    let f2 = Fixture::new("assertion");
    f2.identity
        .diagnostics()
        .update(None, Some(true), Some(false))
        .unwrap();
    let (status, _, _) = f2
        .send(
            "POST",
            "/oidc/greendale/token",
            r#"{"access_token":"secret-tok""#,
            &[("content-type", "application/scim+json")],
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let raw = f2.identity.diagnostics().snapshot().unwrap().entries[0].clone();
    assert!(!raw.contains("secret-tok"), "{raw}");

    // Parse helper covers SAML, SCIM, and 200 OK entries cleanly.
    let saml_entry = parse_traffic_entry(
        "===== RP interaction 2026-12-02T15:00:00Z =====\nPOST /saml/greendale/sso HTTP/1.1\nHTTP 200 OK\n",
        0,
    );
    assert_eq!(saml_entry.protocol, "SAML");
    assert!(!saml_entry.is_error);
    assert_eq!(saml_entry.status_class, "synced");

    let scim_entry = parse_traffic_entry(
        "===== SCIM 2026-12-02T15:00:00Z =====\nGET /scim/v2/Users HTTP/1.1\nHTTP 500 Internal Server Error\n",
        1,
    );
    assert_eq!(scim_entry.protocol, "SCIM");
    assert!(scim_entry.is_error);
    assert_eq!(scim_entry.status_class, "error");

    // 4 MiB total byte cap enforced even below 100 entries, and >64 KiB bodies truncate.
    let f3 = Fixture::new("assertion");
    f3.identity
        .diagnostics()
        .update(None, Some(true), Some(false))
        .unwrap();
    let pad = "a".repeat(70 << 10);
    for idx in 0..75 {
        let body = format!(
            "grant_type=client_credentials&client_id=greendale&client_secret=supersecret&note={idx}-{pad}"
        );
        let (status, _, _) = f3.send("POST", "/oidc/greendale/token", &body, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let snap = f3.identity.diagnostics().snapshot().unwrap();
    assert!(
        snap.entries.len() < 75,
        "4 MiB total byte cap must evict entries before reaching 100 (got {})",
        snap.entries.len()
    );
    let total_bytes: usize = snap.entries.iter().map(String::len).sum();
    assert!(total_bytes <= 4 << 20, "total_bytes={total_bytes}");
    assert!(snap.entries[0].contains("... [truncated]"));
    assert!(!snap.entries[0].contains("supersecret"));
}

#[tokio::test]
async fn admin_and_chooser_routes_set_security_and_no_store_headers() {
    let f = Fixture::new("assertion");
    for (method, path) in [
        ("GET", "/"),
        (
            "GET",
            "/oidc/greendale/authorize?response_type=code&client_id=greendale-client&redirect_uri=https://rp.greendale.example/callback&scope=openid",
        ),
        ("GET", "/saml/greendale/sso"),
    ] {
        let (status, headers, _) = f.send(method, path, "", &[]).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(headers["x-frame-options"], "DENY", "{path}");
        assert!(
            headers["content-security-policy"]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'"),
            "{path}"
        );
        assert_eq!(headers["x-content-type-options"], "nosniff", "{path}");
        assert_eq!(headers["cache-control"], "no-store", "{path}");
    }
}

#[tokio::test]
async fn resilience_protocol_scoping_and_armed_fault_banner_and_playground_refresh() {
    let f = Fixture::new("assertion");
    assert!(f.identity.armed_fault_banner(&f.id).unwrap().is_none());

    // Arm SAML-only resilience scenario on dual-protocol environment.
    f.identity
        .arm_resilience(&f.id, "saml-auth-failed", 1)
        .unwrap();
    let banner = f.identity.armed_fault_banner(&f.id).unwrap().unwrap();
    assert_eq!(banner.kind, "resilience");
    assert_eq!(
        banner.summary,
        "SAML authentication failure (0 of 1 injections applied)"
    );

    // Running OIDC flow must NOT consume SAML resilience scenario.
    let oidc_query = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", "greendale-client"),
        ("redirect_uri", CALLBACK),
        ("scope", "openid"),
        ("user_id", f.troy.as_str()),
    ])
    .unwrap();
    let (status, _, _) =
        chooser::submit(&f.app, "/oidc/greendale/authorize", &oidc_query, "").await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(
        f.identity.resilience_run(&f.id).unwrap().unwrap().state,
        "armed"
    );

    // SAML flow consumes the SAML resilience scenario.
    let (status, _, body) = chooser::submit(
        &f.app,
        "/saml/greendale/sso",
        &format!("user_id={}", f.troy),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let saml_b64 = hidden_input_value(&String::from_utf8(body).unwrap(), "SAMLResponse");
    let saml_xml = String::from_utf8(STANDARD.decode(saml_b64).unwrap()).unwrap();
    assert!(saml_xml.contains("AuthnFailed"), "{saml_xml}");
    assert!(f.identity.armed_fault_banner(&f.id).unwrap().is_none());

    // Arm custom faults -> banner reports "Next flow: ..."
    f.identity
        .arm_faults(
            &f.id,
            Faults {
                drop_claims: vec!["email".into()],
                ..Default::default()
            },
        )
        .unwrap();
    let banner = f.identity.armed_fault_banner(&f.id).unwrap().unwrap();
    assert_eq!(banner.kind, "faults");
    assert_eq!(banner.summary, "Next flow: dropped claims email");
    f.identity.disarm_faults(&f.id).unwrap();

    // OIDC Playground scope-narrowed refresh & previous ID token claims via real runtime.
    let temporary = tempfile::tempdir().unwrap();
    let runtime = Runtime::start(
        Options {
            state_file: Some(temporary.path().join("state.db")),
            port: 0,
            ..Default::default()
        },
        &tokio::runtime::Handle::current(),
    )
    .unwrap();
    let env = runtime
        .store
        .create_environment(EnvironmentInput {
            name: "Greendale".into(),
            slug: "greendale".into(),
            settings: SettingsPatch {
                oidc_enabled: Some(true),
                oidc_client_id: Some("greendale-client".into()),
                ..Default::default()
            },
        })
        .unwrap();
    let troy = runtime
        .store
        .create_user(
            &env.id,
            UserInput {
                given_name: "Troy".into(),
                family_name: "Barnes".into(),
                email: "troy@greendale.edu".into(),
                ..Default::default()
            },
        )
        .unwrap();
    let result = playground(
        runtime.store.clone(),
        env.id.clone(),
        runtime.url.clone(),
        PlaygroundInput {
            user_id: troy.id,
            refresh: true,
            refresh_scope: "openid email".into(),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(result["refresh_status"], 200);
    assert_eq!(result["refresh_scope"], "openid email");
    assert_eq!(result["previous_id_token_claims"]["name"], "Troy Barnes");
    assert!(result["refreshed_id_token_claims"].get("name").is_none());
    assert_eq!(
        result["refreshed_id_token_claims"]["email"],
        "troy@greendale.edu"
    );
    runtime.shutdown().await.unwrap();
}

#[tokio::test]
async fn environment_delete_and_slug_rename_purge_runtime_state_and_inspector_tracks_header() {
    let f = Fixture::new("assertion");
    let auth_query = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", "greendale-client"),
        ("redirect_uri", CALLBACK),
        ("scope", "openid"),
        ("user_id", f.troy.as_str()),
    ])
    .unwrap();
    let (_, headers, _) =
        chooser::submit(&f.app, "/oidc/greendale/authorize", &auth_query, "").await;
    let code = url::Url::parse(headers["location"].to_str().unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let token_form = serde_urlencoded::to_string([
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", CALLBACK),
        ("client_id", "greendale-client"),
        ("client_secret", f.secret.as_str()),
    ])
    .unwrap();
    let (status, _, _) = f
        .send("POST", "/oidc/greendale/token", &token_form, &[])
        .await;
    assert_eq!(status, StatusCode::OK);

    let inspections = f.identity.inspections(&f.id).unwrap();
    assert_eq!(inspections.len(), 1);
    assert!(
        inspections[0]["IDTokenHeader"]
            .as_str()
            .unwrap()
            .contains("\"RS256\"")
    );

    // Chooser shows username · email and empty-state cancel form.
    let (status, _, bytes) = f
        .send(
            "GET",
            "/oidc/greendale/authorize?response_type=code&client_id=greendale-client&redirect_uri=https://rp.greendale.example/callback&scope=openid",
            "",
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let chooser_html = String::from_utf8(bytes).unwrap();
    assert!(
        chooser_html.contains("troy · troy@greendale.edu"),
        "{chooser_html}"
    );

    // Renaming slug purges runtime state.
    let (status, _, _) = f
        .send(
            "PATCH",
            &format!("/api/v1/environments/{}", f.id),
            r#"{"slug":"greendale-renamed"}"#,
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(f.identity.sessions(&f.id).unwrap().is_empty());
    assert!(f.identity.inspections(&f.id).unwrap().is_empty());
    assert!(f.identity.token_holders(&f.id).unwrap().is_empty());

    // Delete users to test empty-state chooser cancel button.
    for uid in [&f.troy, &f.abed] {
        let (status, _, _) = f
            .send(
                "DELETE",
                &format!("/api/v1/environments/{}/users/{uid}", f.id),
                "",
                &[],
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _, bytes) = f
        .send(
            "GET",
            "/oidc/greendale-renamed/authorize?response_type=code&client_id=greendale-client&redirect_uri=https://rp.greendale.example/callback&scope=openid",
            "",
            &[],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let empty_html = String::from_utf8(bytes).unwrap();
    assert!(
        empty_html.contains("Cancel and return to app"),
        "{empty_html}"
    );

    // Deleting environment purges runtime state as well.
    let (status, _, _) = f
        .send("DELETE", &format!("/api/v1/environments/{}", f.id), "", &[])
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(f.identity.flows(&f.id).unwrap().is_empty());
}

#[tokio::test]
async fn interactive_choosers_require_same_origin_single_use_browser_credentials() {
    let f = Fixture::new("assertion");
    let auth = serde_urlencoded::to_string([
        ("response_type", "code"),
        ("client_id", "greendale-client"),
        ("scope", "openid"),
        ("redirect_uri", CALLBACK),
    ])
    .unwrap();
    for (path, params, success) in [
        (
            "/oidc/greendale/authorize",
            auth.as_str(),
            StatusCode::FOUND,
        ),
        (
            "/saml/greendale/sso",
            "RelayState=Greendale",
            StatusCode::OK,
        ),
    ] {
        let form = format!("{params}&user_id={}", f.troy);
        let (status, headers, body) = f.send("GET", &format!("{path}?{form}"), "", &[]).await;
        assert_eq!(status, StatusCode::OK);
        let cookie = headers["set-cookie"].to_str().unwrap();
        assert!(cookie.starts_with("scimtest_csrf_greendale="));
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax"));
        let cookie = cookie.split(';').next().unwrap();
        let csrf = hidden_input_value(&String::from_utf8(body).unwrap(), "csrf_token");
        let signed = format!("{form}&csrf_token={csrf}");
        let other = if path.starts_with("/oidc") {
            "/saml/greendale/sso"
        } else {
            "/oidc/greendale/authorize"
        };
        assert_eq!(
            f.send("POST", other, &signed, &[("Cookie", cookie)])
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            f.send("POST", path, &form, &[("Cookie", cookie)]).await.0,
            StatusCode::FORBIDDEN
        );
        for headers in [
            vec![],
            vec![("Cookie", "scimtest_csrf_greendale=Abed")],
            vec![("Cookie", cookie), ("Origin", "https://evil.example")],
            vec![("Cookie", cookie), ("Sec-Fetch-Site", "cross-site")],
        ] {
            assert_eq!(
                f.send("POST", path, &signed, &headers).await.0,
                StatusCode::FORBIDDEN
            );
        }
        let origin = format!("http://{HOST}");
        let headers = [("Cookie", cookie), ("Origin", origin.as_str())];
        assert_eq!(f.send("POST", path, &signed, &headers).await.0, success);
        assert_eq!(
            f.send("POST", path, &signed, &headers).await.0,
            StatusCode::FORBIDDEN
        );
    }
    let request = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_req-abed" Destination="http://{HOST}/saml/greendale/sso" AssertionConsumerServiceURL="https://sp.greendale.example/acs"><saml:Issuer>urn:greendale:sp</saml:Issuer></samlp:AuthnRequest>"#
    );
    let body = serde_urlencoded::to_string([("SAMLRequest", STANDARD.encode(request))]).unwrap();
    let (status, _, page) = f
        .send(
            "POST",
            "/saml/greendale/sso",
            &body,
            &[
                ("Origin", "https://sp.greendale.example"),
                ("Sec-Fetch-Site", "cross-site"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8(page).unwrap().contains("csrf_token"));
}
