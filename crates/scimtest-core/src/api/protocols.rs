use std::collections::HashMap;

use axum::{
    Form, Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    middleware,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiState, keys, oidc};
use crate::{
    Error,
    oidc::ProtocolError,
    protocols::{
        GRANT_DEVICE_CODE, GRANT_TOKEN_EXCHANGE, cimd_document, protected_resource_metadata,
    },
    ssf::ssf_configuration_document,
};

pub(super) fn router(state: ApiState) -> Router {
    Router::new()
        .route(
            "/oidc/{slug}/.well-known/oauth-authorization-server",
            get(as_metadata),
        )
        .route(
            "/oidc/{slug}/.well-known/oauth-protected-resource",
            get(prm_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/oidc/{slug}",
            get(prm_metadata),
        )
        .route("/oidc/{slug}/register", post(dcr_register))
        .route("/oidc/{slug}/cimd.json", get(cimd_json))
        .route("/oidc/{slug}/par", post(par_endpoint))
        .route(
            "/oidc/{slug}/device_authorization",
            post(device_authorization),
        )
        .route("/oidc/{slug}/device", get(device_verification_page))
        .route(
            "/oidc/{slug}/.well-known/ssf-configuration",
            get(ssf_configuration),
        )
        .route("/oidc/{slug}/ssf/poll", post(ssf_poll))
        .layer(DefaultBodyLimit::max(1 << 20))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            oidc::protocol_boundary,
        ))
        .with_state(state)
}

async fn as_metadata(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ProtocolError> {
    let base = keys::effective_base(&state.store, &state.tunnel, &state.host, &headers)?;
    let store = state.store.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
        let dir = store.directory_by_slug(&slug)?;
        if !dir.environment.settings.supports_oidc() {
            return Err(Error::NotFound("OIDC environment").into());
        }
        let issuer = format!(
            "{}/oidc/{}",
            base.trim_end_matches('/'),
            dir.environment.slug
        );
        let mut doc = crate::oidc::discovery(&dir.environment, &issuer);
        doc["registration_endpoint"] = json!(format!("{issuer}/register"));
        doc["pushed_authorization_request_endpoint"] = json!(format!("{issuer}/par"));
        doc["device_authorization_endpoint"] = json!(format!("{issuer}/device_authorization"));
        doc["dpop_signing_alg_values_supported"] = json!(["RS256", "EdDSA"]);
        doc["client_id_metadata_document_supported"] = json!(true);
        if let Some(grants) = doc
            .get_mut("grant_types_supported")
            .and_then(Value::as_array_mut)
        {
            for extra in [GRANT_DEVICE_CODE, GRANT_TOKEN_EXCHANGE] {
                if !grants.iter().any(|g| g.as_str() == Some(extra)) {
                    grants.push(json!(extra));
                }
            }
        }
        Ok(doc)
    })
    .await
    .map_err(|_| ProtocolError::new("server_error", "task failed"))??;
    Ok(Json(val))
}

async fn prm_metadata(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ProtocolError> {
    let base = keys::effective_base(&state.store, &state.tunnel, &state.host, &headers)?;
    let store = state.store.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
        let dir = store.directory_by_slug(&slug)?;
        if !dir.environment.settings.supports_oidc() {
            return Err(Error::NotFound("OIDC environment").into());
        }
        Ok(protected_resource_metadata(&dir, &base))
    })
    .await
    .map_err(|_| ProtocolError::new("server_error", "task failed"))??;
    Ok(Json(val))
}

#[derive(Default, Deserialize)]
struct DcrRequest {
    #[serde(default)]
    client_name: String,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: String,
}

async fn dcr_register(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Json(req): Json<DcrRequest>,
) -> Result<Response, ProtocolError> {
    let store = state.store.clone();
    let identity = state.identity.clone();
    let created = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
        let dir = store.directory_by_slug(&slug)?;
        if !dir.environment.settings.supports_oidc() {
            return Err(Error::NotFound("OIDC environment").into());
        }
        let client = store.register_dcr_client(
            &dir.environment.id,
            &req.client_name,
            req.redirect_uris,
            req.grant_types,
            &req.token_endpoint_auth_method,
        )?;
        let mut resp = json!({
            "client_id": client.client_id,
            "client_name": client.client_name,
            "redirect_uris": client.redirect_uris,
            "grant_types": client.grant_types,
            "token_endpoint_auth_method": client.token_endpoint_auth_method,
            "client_id_issued_at": chrono::Utc::now().timestamp(),
        });
        if !client.client_secret.is_empty() {
            resp["client_secret"] = json!(client.client_secret);
            resp["client_secret_expires_at"] = json!(0);
        }
        Ok(resp)
    })
    .await
    .map_err(|_| ProtocolError::new("server_error", "task failed"))??;
    identity.notify_changed();
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn cimd_json(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ProtocolError> {
    let base = keys::effective_base(&state.store, &state.tunnel, &state.host, &headers)?;
    let store = state.store.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
        let dir = store.directory_by_slug(&slug)?;
        if !dir.environment.settings.supports_oidc() {
            return Err(Error::NotFound("OIDC environment").into());
        }
        Ok(cimd_document(&dir, &base))
    })
    .await
    .map_err(|_| ProtocolError::new("server_error", "task failed"))??;
    Ok(Json(val))
}

async fn par_endpoint(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Response, ProtocolError> {
    let store = state.store.clone();
    let protocols = state.identity.protocols();
    let resp = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
        let dir = store.directory_by_slug(&slug)?;
        if !dir.environment.settings.supports_oidc() {
            return Err(Error::NotFound("OIDC environment").into());
        }
        let client_id = form
            .get("client_id")
            .cloned()
            .unwrap_or_else(|| dir.environment.settings.oidc_client_id.clone());
        let expected_client = &dir.environment.settings.oidc_client_id;
        let known_dcr = store.find_dcr_client(&dir.environment.id, &client_id)?;
        if client_id != *expected_client && known_dcr.is_none() {
            return Err(ProtocolError::new(
                "invalid_client",
                "Unknown client_id for PAR request",
            ));
        }
        let entry = protocols.store_par(&dir.environment.id, &client_id, form);
        Ok(json!({
            "request_uri": entry.request_uri,
            "expires_in": 90,
        }))
    })
    .await
    .map_err(|_| ProtocolError::new("server_error", "task failed"))??;
    Ok((StatusCode::CREATED, Json(resp)).into_response())
}

async fn device_authorization(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, ProtocolError> {
    let base = keys::effective_base(&state.store, &state.tunnel, &state.host, &headers)?;
    let store = state.store.clone();
    let protocols = state.identity.protocols();
    let identity = state.identity.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
        let dir = store.directory_by_slug(&slug)?;
        if !dir.environment.settings.supports_oidc() {
            return Err(Error::NotFound("OIDC environment").into());
        }
        let client_id = form
            .get("client_id")
            .map(String::as_str)
            .unwrap_or(&dir.environment.settings.oidc_client_id);
        let scope = form.get("scope").map(String::as_str).unwrap_or("");
        let resource = form.get("resource").map(String::as_str).unwrap_or("");
        let grant = protocols.start_device_grant(
            &dir.environment.id,
            &dir.environment.slug,
            client_id,
            scope,
            resource,
        );
        let verify_uri = format!(
            "{}/oidc/{}/device",
            base.trim_end_matches('/'),
            dir.environment.slug
        );
        Ok(json!({
            "device_code": grant.device_code,
            "user_code": grant.user_code,
            "verification_uri": verify_uri,
            "verification_uri_complete": format!("{verify_uri}?user_code={}", grant.user_code),
            "expires_in": 600,
            "interval": 5,
        }))
    })
    .await
    .map_err(|_| ProtocolError::new("server_error", "task failed"))??;
    identity.notify_changed();
    Ok(Json(val))
}

async fn device_verification_page(
    Path(slug): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let code = query.get("user_code").cloned().unwrap_or_default();
    let safe_code = code
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let body = format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>Device Verification · scimtest</title>
<style>body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#111215;color:#e5e7eb;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}}.card{{background:#181a1f;border:1px solid #2b2f38;border-radius:12px;padding:28px 32px;max-width:460px;}}code{{background:#232730;padding:4px 8px;border-radius:6px;font-size:18px;letter-spacing:1.5px;}}</style></head>
<body><div class="card"><h2>Device Verification ({slug})</h2><p>User code: <code>{safe_code}</code></p><p>Approve, deny, or throttle this device request directly from the <strong>Protocols 2026 → Device Flow</strong> card in scimtest Desktop.</p></div></body></html>"#
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        Html(body),
    )
        .into_response()
}

async fn ssf_configuration(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ProtocolError> {
    let base = keys::effective_base(&state.store, &state.tunnel, &state.host, &headers)?;
    let store = state.store.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
        let dir = store.directory_by_slug(&slug)?;
        let issuer = format!(
            "{}/oidc/{}",
            base.trim_end_matches('/'),
            dir.environment.slug
        );
        Ok(ssf_configuration_document(&issuer))
    })
    .await
    .map_err(|_| ProtocolError::new("server_error", "task failed"))??;
    Ok(Json(val))
}

#[derive(Default, Deserialize)]
struct SsfPollRequest {
    #[serde(default)]
    ack: Vec<String>,
    #[serde(default, rename = "maxEvents")]
    max_events: Option<usize>,
}

async fn ssf_poll(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Json(req): Json<SsfPollRequest>,
) -> Result<Json<Value>, ProtocolError> {
    let store = state.store.clone();
    let ssf = state.identity.ssf();
    let identity = state.identity.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
        let dir = store.directory_by_slug(&slug)?;
        let (sets, more) = ssf.poll(&dir.environment.id, &req.ack, req.max_events.unwrap_or(20));
        Ok(json!({
            "sets": sets,
            "moreAvailable": more,
        }))
    })
    .await
    .map_err(|_| ProtocolError::new("server_error", "task failed"))??;
    identity.notify_changed();
    Ok(Json(val))
}
