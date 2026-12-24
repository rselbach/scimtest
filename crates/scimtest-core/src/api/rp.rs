use std::collections::HashMap;

use axum::{
    Form, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use serde_json::Value;

use super::ApiState;
use crate::{
    Error,
    assurance::guarded_endpoint,
    lab::{ArtifactKind, TrustContext, VerificationState, inspect},
    rp::{ExternalIdp, RpCapture, dissect_captured_artifact, sp_metadata_xml},
};

pub(super) fn router(state: ApiState) -> Router {
    Router::new()
        .route("/rp/{slug}/oidc/callback", get(oidc_callback))
        .route("/rp/{slug}/saml/metadata", get(saml_metadata))
        .route("/rp/{slug}/saml/acs", post(saml_acs))
        .route("/rp/{slug}/saml/slo", get(saml_slo).post(saml_slo))
        .layer(DefaultBodyLimit::max(4 << 20))
        .with_state(state)
}

fn html_receipt(title: &str, subtitle: &str, ok: bool) -> Response {
    let badge = if ok { "#22c55e" } else { "#ef4444" };
    let safe_title = escape_html(title);
    let safe_sub = escape_html(subtitle);
    let body = format!(
        r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{safe_title} · scimtest</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;background:#111215;color:#e5e7eb;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}}
.card{{background:#181a1f;border:1px solid #2b2f38;border-radius:12px;padding:28px 32px;max-width:520px;box-shadow:0 12px 32px rgba(0,0,0,.35);}}
.dot{{display:inline-block;width:10px;height:10px;border-radius:99px;background:{badge};margin-right:8px;}}
h1{{font-size:18px;margin:0 0 10px 0;}}
p{{color:#9ca3af;font-size:14px;line-height:1.5;margin:0;}}
</style></head>
<body><div class="card"><h1><span class="dot"></span>{safe_title}</h1><p>{safe_sub}</p></div></body>
</html>"#
    );
    (
        if ok {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        },
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(body),
    )
        .into_response()
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn load_idp(state: &ApiState, slug: &str) -> Result<ExternalIdp, Response> {
    let store = state.store.clone();
    let slug_owned = slug.to_owned();
    let res = tokio::task::spawn_blocking(move || store.external_idp_by_slug(&slug_owned))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
    let idp = match res {
        Ok(idp) => idp,
        Err(Error::NotFound(_)) => return Err(StatusCode::NOT_FOUND.into_response()),
        Err(_) => return Err(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    };
    if state.tunneled && !idp.tunnel_exposed {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    Ok(idp)
}

async fn oidc_callback(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let idp = match load_idp(&state, &slug).await {
        Ok(i) => i,
        Err(r) => return r,
    };

    if let Some(err_code) = params.get("error") {
        let desc = params.get("error_description").cloned().unwrap_or_default();
        let msg = format!("IdP returned error `{err_code}`: {desc}");
        state.identity.rp().record_capture(RpCapture {
            id: format!("cap_{}", uuid::Uuid::new_v4().simple()),
            idp_id: idp.id.clone(),
            idp_name: idp.name.clone(),
            protocol: "OIDC".into(),
            received_at: Utc::now().to_rfc3339(),
            subject: String::new(),
            flow_note: "Authorization error".into(),
            raw_artifact: String::new(),
            id_token: String::new(),
            access_token: String::new(),
            refresh_token: String::new(),
            userinfo_json: String::new(),
            dissect: None,
            error: Some(msg.clone()),
        });
        return html_receipt("OIDC Sign-In Failed", &msg, false);
    }

    let Some(state_param) = params.get("state").filter(|s| !s.is_empty()) else {
        return html_receipt(
            "Missing OIDC state",
            "Rejected callback without a single-use state parameter.",
            false,
        );
    };
    let Some(flow) = state.identity.rp().take_oidc_flow(state_param) else {
        return html_receipt(
            "Invalid or replayed OIDC state",
            "The state parameter was unknown, expired, or already redeemed.",
            false,
        );
    };
    if flow.idp_id != idp.id {
        return html_receipt(
            "Mismatched External IdP",
            "State token belongs to a different External IdP profile.",
            false,
        );
    }
    let Some(code) = params.get("code").filter(|c| !c.is_empty()) else {
        return html_receipt(
            "Missing authorization code",
            "Callback did not include an authorization code.",
            false,
        );
    };

    // Exchange code at external IdP token endpoint
    let (client, endpoint) = match guarded_endpoint(&idp.oidc_token_endpoint, true).await {
        Ok(endpoint) => endpoint,
        Err(err) => {
            record_error_capture(&state, &idp, "OIDC", &err.to_string());
            return html_receipt("Token Exchange Failed", &err.to_string(), false);
        }
    };

    let mut form: Vec<(&str, String)> = vec![
        ("grant_type", "authorization_code".into()),
        ("code", code.clone()),
        ("redirect_uri", flow.redirect_uri.clone()),
        ("client_id", idp.oidc_client_id.clone()),
    ];
    if !idp.oidc_client_secret.trim().is_empty() {
        form.push(("client_secret", idp.oidc_client_secret.clone()));
    }
    if idp.oidc_use_pkce {
        form.push(("code_verifier", flow.pkce_verifier.clone()));
    }

    let token_resp = match client.post(endpoint).form(&form).send().await {
        Ok(r) => r,
        Err(err) => {
            let msg = format!("Token exchange request failed: {err}");
            record_error_capture(&state, &idp, "OIDC", &msg);
            return html_receipt("Token Exchange Failed", &msg, false);
        }
    };
    let token_status = token_resp.status();
    let token_body = token_resp.text().await.unwrap_or_default();
    if !token_status.is_success() {
        let msg = format!(
            "Token endpoint returned HTTP {}: {}",
            token_status.as_u16(),
            token_body
        );
        record_error_capture(&state, &idp, "OIDC", &msg);
        return html_receipt("Token Exchange Failed", &msg, false);
    }

    let token_json: Value = serde_json::from_str(&token_body).unwrap_or(Value::Null);
    let id_token = token_json
        .get("id_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let access_token = token_json
        .get("access_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let refresh_token = token_json
        .get("refresh_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    // Optionally fetch JWKS for local signature verification
    let fetched_jwks = if !idp.oidc_jwks_uri.trim().is_empty()
        && let Ok((client, url)) = guarded_endpoint(&idp.oidc_jwks_uri, true).await
    {
        client
            .get(url)
            .send()
            .await
            .ok()
            .filter(|r| r.status().is_success())
    } else {
        None
    };
    let jwks = match fetched_jwks {
        Some(r) => r.json::<Value>().await.ok(),
        None => None,
    };

    // Optionally fetch UserInfo
    let userinfo_json = if !idp.oidc_userinfo_endpoint.trim().is_empty()
        && !access_token.is_empty()
        && let Ok((client, url)) = guarded_endpoint(&idp.oidc_userinfo_endpoint, true).await
    {
        match client.get(url).bearer_auth(&access_token).send().await {
            Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(),
            _ => String::new(),
        }
    } else {
        String::new()
    };

    let artifact_to_dissect = if !id_token.is_empty() {
        id_token.clone()
    } else if !access_token.is_empty() {
        access_token.clone()
    } else {
        token_body.clone()
    };

    // Only this provider's JWKS is a trust anchor for its ID tokens.
    let artifact_c = artifact_to_dissect.clone();
    let mut trust = TrustContext {
        expected_issuer: Some(idp.oidc_issuer.clone()),
        expected_audience: Some(idp.oidc_client_id.clone()),
        ..Default::default()
    };
    let dissect = tokio::task::spawn_blocking(move || {
        if let Some(keys) = jwks.as_ref().and_then(|set| set["keys"].as_array()) {
            for key in keys {
                trust.keys.push(crate::lab::TrustedKey {
                    label: "IdP JWKS".into(),
                    kid: key["kid"].as_str().map(str::to_owned),
                    jwk: Some(key.clone()),
                    certificate_pem: None,
                    private_key_pem: None,
                    hmac_secret: None,
                });
            }
        }
        inspect(&artifact_c, &trust)
    })
    .await
    .ok();

    let mut reasons = Vec::new();
    if id_token.is_empty() {
        reasons.push("missing ID token");
    } else if let Some(report) = &dissect
        && let ArtifactKind::JwtJws { claims, raw, .. } = &report.artifact
        && raw == &id_token
    {
        if report.verification.state != VerificationState::VerifiedTrusted {
            reasons.push("untrusted signature");
        }
        let issuer = idp.oidc_issuer.trim();
        if issuer.is_empty() {
            reasons.push("missing configured issuer");
        } else if claims["iss"].as_str() != Some(issuer) {
            reasons.push("issuer mismatch");
        }
        if claims["sub"].as_str().is_none_or(str::is_empty) {
            reasons.push("missing subject");
        }
        let aud = &claims["aud"];
        if idp.oidc_client_id.is_empty()
            || !(aud == &idp.oidc_client_id
                || aud
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == &idp.oidc_client_id)))
        {
            reasons.push("audience mismatch");
        }
        if aud.as_array().is_some_and(|a| a.len() > 1)
            && claims["azp"].as_str() != Some(idp.oidc_client_id.as_str())
        {
            reasons.push("azp mismatch");
        }
        if claims["exp"]
            .as_i64()
            .is_none_or(|exp| exp <= Utc::now().timestamp())
        {
            reasons.push("expired or missing exp");
        }
        if !claims["nonce"]
            .as_str()
            .is_some_and(|n| crate::oidc::constant_equal(n, &flow.nonce))
        {
            reasons.push("nonce mismatch");
        }
    } else {
        reasons.push("invalid ID token");
    }
    let flow_note = if reasons.is_empty() {
        let method = if idp.oidc_use_pkce {
            "Auth Code + PKCE"
        } else {
            "Auth Code"
        };
        format!("{method} verified (signature, iss, aud, nonce)")
    } else {
        format!("UNVERIFIED ID token: {}", reasons.join(", "))
    };

    let subject = dissect
        .as_ref()
        .and_then(|r| {
            r.summary_pairs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("subject") || k.eq_ignore_ascii_case("email"))
                .map(|(_, v)| v.clone())
        })
        .unwrap_or_default();

    state.identity.rp().record_capture(RpCapture {
        id: format!("cap_{}", uuid::Uuid::new_v4().simple()),
        idp_id: idp.id.clone(),
        idp_name: idp.name.clone(),
        protocol: "OIDC".into(),
        received_at: Utc::now().to_rfc3339(),
        subject: subject.clone(),
        flow_note,
        raw_artifact: artifact_to_dissect,
        id_token,
        access_token,
        refresh_token,
        userinfo_json,
        dissect,
        error: None,
    });
    state.identity.notify_changed();

    html_receipt(
        "OIDC Sign-In Captured in scimtest",
        &format!(
            "Captured and dissected token for {} ({}). Return to scimtest Desktop to inspect findings or clone this IdP.",
            idp.name,
            if subject.is_empty() {
                "unknown subject"
            } else {
                &subject
            }
        ),
        true,
    )
}

async fn saml_metadata(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let idp = match load_idp(&state, &slug).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let base = super::keys::effective_base(&state.store, &state.tunnel, &state.host, &headers)
        .unwrap_or_else(|_| format!("http://{}", state.host));
    let xml = sp_metadata_xml(&idp, &base);
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/samlmetadata+xml; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        xml,
    )
        .into_response()
}

async fn saml_acs(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let idp = match load_idp(&state, &slug).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    let Some(saml_response) = form.get("SAMLResponse").filter(|s| !s.is_empty()) else {
        return html_receipt(
            "Missing SAMLResponse",
            "POST to SAML ACS did not include a SAMLResponse form field.",
            false,
        );
    };

    // Decode XML to check InResponseTo correlation
    let decoded_xml = STANDARD
        .decode(saml_response.trim())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| saml_response.clone());
    let in_response_to = bergshamra::xml::uppsala::parse(&decoded_xml)
        .ok()
        .and_then(|doc| {
            doc.document_element()
                .and_then(|root| doc.element(root))
                .and_then(|el| el.get_attribute("InResponseTo").map(str::to_owned))
        });

    let flow_note = match in_response_to.as_deref() {
        Some(irt) if !irt.is_empty() => {
            if state.identity.rp().take_saml_flow(irt).is_some() {
                format!("SP-initiated SAML SSO (InResponseTo={irt} verified)")
            } else {
                format!("Warning: InResponseTo={irt} was unknown or already redeemed")
            }
        }
        _ => "IdP-initiated SAML SSO (no InResponseTo)".into(),
    };

    let store_c = state.store.clone();
    let raw_c = saml_response.clone();
    let cert_c = (!idp.saml_idp_certificate_pem.trim().is_empty())
        .then(|| idp.saml_idp_certificate_pem.clone());
    let dissect = tokio::task::spawn_blocking(move || {
        dissect_captured_artifact(&store_c, &raw_c, cert_c.as_deref())
    })
    .await
    .ok();

    let subject = dissect
        .as_ref()
        .and_then(|r| {
            r.summary_pairs
                .iter()
                .find(|(k, _)| {
                    k.eq_ignore_ascii_case("nameid") || k.eq_ignore_ascii_case("subject")
                })
                .map(|(_, v)| v.clone())
        })
        .unwrap_or_default();

    state.identity.rp().record_capture(RpCapture {
        id: format!("cap_{}", uuid::Uuid::new_v4().simple()),
        idp_id: idp.id.clone(),
        idp_name: idp.name.clone(),
        protocol: "SAML".into(),
        received_at: Utc::now().to_rfc3339(),
        subject: subject.clone(),
        flow_note,
        raw_artifact: decoded_xml,
        id_token: String::new(),
        access_token: String::new(),
        refresh_token: String::new(),
        userinfo_json: String::new(),
        dissect,
        error: None,
    });
    state.identity.notify_changed();

    html_receipt(
        "SAML Assertion Captured in scimtest",
        &format!(
            "Captured and dissected SAML Response for {} ({}). Return to scimtest Desktop to inspect XML security tree and Expert Info findings.",
            idp.name,
            if subject.is_empty() {
                "unknown NameID"
            } else {
                &subject
            }
        ),
        true,
    )
}

async fn saml_slo(State(state): State<ApiState>, Path(slug): Path<String>) -> Response {
    let idp = match load_idp(&state, &slug).await {
        Ok(i) => i,
        Err(r) => return r,
    };
    html_receipt(
        "SAML Single Logout Received",
        &format!("scimtest Reverse SP received SAML SLO for {}.", idp.name),
        true,
    )
}

fn record_error_capture(state: &ApiState, idp: &ExternalIdp, protocol: &str, msg: &str) {
    state.identity.rp().record_capture(RpCapture {
        id: format!("cap_{}", uuid::Uuid::new_v4().simple()),
        idp_id: idp.id.clone(),
        idp_name: idp.name.clone(),
        protocol: protocol.into(),
        received_at: Utc::now().to_rfc3339(),
        subject: String::new(),
        flow_note: "Failed".into(),
        raw_artifact: String::new(),
        id_token: String::new(),
        access_token: String::new(),
        refresh_token: String::new(),
        userinfo_json: String::new(),
        dissect: None,
        error: Some(msg.to_owned()),
    });
    state.identity.notify_changed();
}
