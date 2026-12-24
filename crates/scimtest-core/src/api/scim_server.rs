use std::time::Duration;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::ApiState;
use crate::{
    Error,
    intercept::{BreakpointStage, InterceptAction},
    scim::server::{
        ScimServerConfig, ScimServerPreset, apply_group_patch_ops, apply_user_patch_ops,
        group_to_scim, parse_group_input_from_scim, parse_scim_filter, parse_user_input_from_scim,
        resource_types_document, schemas_document, scim_error, service_provider_config,
        user_to_scim,
    },
};

const SCIM_CONTENT_TYPE: &str = "application/scim+json; charset=utf-8";

#[derive(Default, Deserialize)]
struct ListQuery {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<usize>,
    count: Option<usize>,
}

pub(super) fn router(state: ApiState) -> Router {
    Router::new()
        .route(
            "/scim/v2/{slug}/ServiceProviderConfig",
            get(get_service_provider_config),
        )
        .route("/scim/v2/{slug}/Schemas", get(get_schemas))
        .route("/scim/v2/{slug}/ResourceTypes", get(get_resource_types))
        .route("/scim/v2/{slug}/Users", get(list_users).post(create_user))
        .route(
            "/scim/v2/{slug}/Users/{id}",
            get(get_user)
                .put(replace_user)
                .patch(patch_user)
                .delete(delete_user),
        )
        .route(
            "/scim/v2/{slug}/Groups",
            get(list_groups).post(create_group),
        )
        .route(
            "/scim/v2/{slug}/Groups/{id}",
            get(get_group)
                .put(replace_group)
                .patch(patch_group)
                .delete(delete_group),
        )
        .route("/scim/v2/{slug}/.search", axum::routing::post(scim_search))
        .route("/scim/v2/{slug}/Bulk", axum::routing::post(scim_bulk))
        .layer(DefaultBodyLimit::max(4 << 20))
        .with_state(state)
}

fn scim_json(status: StatusCode, body: Value, etag: Option<&str>) -> Response {
    let mut response = (status, Json(body)).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(SCIM_CONTENT_TYPE),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(tag) = etag
        && let Ok(hv) = HeaderValue::from_str(tag)
    {
        response.headers_mut().insert(header::ETAG, hv);
    }
    response
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn base_scim_url(state: &ApiState, slug: &str, headers: &HeaderMap) -> String {
    let base = super::keys::effective_base(&state.store, &state.tunnel, &state.host, headers)
        .unwrap_or_else(|_| format!("http://{}", state.host));
    format!("{}/scim/v2/{slug}", base.trim_end_matches('/'))
}

struct GateCheck {
    env_id: String,
    cfg: ScimServerConfig,
}

async fn check_server_access(
    state: &ApiState,
    slug: &str,
    headers: &HeaderMap,
) -> Result<GateCheck, Response> {
    let store = state.store.clone();
    let slug_owned = slug.to_owned();
    let lookup =
        tokio::task::spawn_blocking(move || -> Result<(String, ScimServerConfig), Error> {
            let dir = store.directory_by_slug(&slug_owned)?;
            let cfg = store.scim_server_config(&dir.environment.id)?;
            Ok((dir.environment.id, cfg))
        })
        .await
        .map_err(|_| {
            scim_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                scim_error(500, None, "Internal task failure"),
                None,
            )
        })?;

    let (env_id, cfg) = match lookup {
        Ok(pair) => pair,
        Err(_) => {
            return Err(scim_json(
                StatusCode::NOT_FOUND,
                scim_error(404, None, "SCIM environment not found"),
                None,
            ));
        }
    };

    if !cfg.enabled {
        return Err(scim_json(
            StatusCode::NOT_FOUND,
            scim_error(
                404,
                None,
                "Inbound Mock SCIM 2.0 Server is disabled for this environment",
            ),
            None,
        ));
    }
    if state.tunneled && !cfg.tunnel_exposed {
        return Err(scim_json(
            StatusCode::NOT_FOUND,
            scim_error(
                404,
                None,
                "Inbound Mock SCIM 2.0 Server is loopback-only for this environment",
            ),
            None,
        ));
    }
    if state.tunneled && cfg.bearer_token.trim().is_empty() {
        return Err(scim_json(
            StatusCode::FORBIDDEN,
            scim_error(
                403,
                None,
                "A bearer token is required before exposing Mock SCIM Server over the public tunnel",
            ),
            None,
        ));
    }
    if !cfg.bearer_token.trim().is_empty() {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let provided = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), cfg.bearer_token.trim().as_bytes()) {
            let mut resp = scim_json(
                StatusCode::UNAUTHORIZED,
                scim_error(401, None, "Invalid or missing Bearer token"),
                None,
            );
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"scimtest\""),
            );
            return Err(resp);
        }
    }

    let req_num = state.identity.scim_server().record_request(&env_id);

    if cfg.latency_ms > 0 {
        tokio::time::sleep(Duration::from_millis(u64::from(cfg.latency_ms.min(10_000)))).await;
    }

    // One-shot chaos error
    if cfg.next_error_status > 0 {
        let store_c = state.store.clone();
        let eid = env_id.clone();
        let code =
            tokio::task::spawn_blocking(move || store_c.consume_scim_server_one_shot_error(&eid))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(0);
        if code > 0 {
            return Err(chaos_response(
                code,
                "Injected one-shot Mock SCIM chaos fault",
            ));
        }
    }

    // Periodic chaos error
    let periodic = if cfg.fail_every_n > 0 {
        cfg.fail_every_n
    } else if cfg.preset == ScimServerPreset::Flaky429 {
        3
    } else {
        0
    };
    if periodic > 0 && req_num.is_multiple_of(u64::from(periodic)) {
        return Err(chaos_response(
            429,
            "Injected periodic 429 rate-limit fault (Flaky 429 / fail_every_n)",
        ));
    }

    Ok(GateCheck { env_id, cfg })
}

fn chaos_response(code: u16, detail: &str) -> Response {
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::TOO_MANY_REQUESTS);
    let mut resp = scim_json(status, scim_error(status.as_u16(), None, detail), None);
    if status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::SERVICE_UNAVAILABLE {
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    resp
}

async fn finalize_scim_response(
    state: &ApiState,
    slug: &str,
    method: &str,
    path: &str,
    req_headers: &HeaderMap,
    req_body: &str,
    mut response: Response,
) -> Response {
    let (mut parts, body) = response.into_parts();
    let raw = axum::body::to_bytes(body, 4 << 20)
        .await
        .unwrap_or_default();
    let mut body_text = String::from_utf8_lossy(&raw).into_owned();

    // Pause mutations on breakpoint if armed
    if let Some((stage, _)) = BreakpointStage::from_request_path(method, path) {
        let gate = state.identity.intercept();
        if gate.snapshot().enabled {
            let action = gate
                .maybe_pause(
                    stage,
                    slug,
                    method,
                    path,
                    parts.status.as_u16(),
                    SCIM_CONTENT_TYPE,
                    body_text.clone(),
                    state.tunneled,
                )
                .await;
            match action {
                InterceptAction::ResumeOriginal => {}
                InterceptAction::ResumeEdited { status, body } => {
                    if let Some(code) = status
                        && let Ok(parsed) = StatusCode::from_u16(code)
                    {
                        parts.status = parsed;
                    }
                    parts.headers.remove(header::CONTENT_LENGTH);
                    body_text = body;
                }
                InterceptAction::Abort { status, message } => {
                    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
                    parts.status = code;
                    parts.headers.remove(header::CONTENT_LENGTH);
                    body_text = scim_error(code.as_u16(), None, &message).to_string();
                }
            }
        }
    }

    let _ = req_headers;
    let _ = state.diagnostics.scim(
        &format!("inbound {method} {path}"),
        method,
        path,
        req_body.as_bytes(),
        Some(parts.status),
        &parts.headers,
        body_text.as_bytes(),
    );

    response = Response::from_parts(parts, axum::body::Body::from(body_text));
    response
}

async fn get_service_provider_config(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/scim/v2/{slug}/ServiceProviderConfig");
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "GET", &path, &headers, "", r).await;
        }
    };
    let resp = scim_json(StatusCode::OK, service_provider_config(&gate.cfg), None);
    finalize_scim_response(&state, &slug, "GET", &path, &headers, "", resp).await
}

async fn get_schemas(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/scim/v2/{slug}/Schemas");
    if let Err(r) = check_server_access(&state, &slug, &headers).await {
        return finalize_scim_response(&state, &slug, "GET", &path, &headers, "", r).await;
    }
    let resp = scim_json(StatusCode::OK, schemas_document(), None);
    finalize_scim_response(&state, &slug, "GET", &path, &headers, "", resp).await
}

async fn get_resource_types(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/scim/v2/{slug}/ResourceTypes");
    if let Err(r) = check_server_access(&state, &slug, &headers).await {
        return finalize_scim_response(&state, &slug, "GET", &path, &headers, "", r).await;
    }
    let base = base_scim_url(&state, &slug, &headers);
    let resp = scim_json(StatusCode::OK, resource_types_document(&base), None);
    finalize_scim_response(&state, &slug, "GET", &path, &headers, "", resp).await
}

async fn list_users(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/scim/v2/{slug}/Users");
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "GET", &path, &headers, "", r).await;
        }
    };
    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();
    let filter = match parse_scim_filter(&query.filter.unwrap_or_default()) {
        Ok(filter) => filter,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidFilter"), &err),
                None,
            );
            return finalize_scim_response(&state, &slug, "GET", &path, &headers, "", r).await;
        }
    };
    let start_index = query.start_index.unwrap_or(1).max(1);
    let count = query.count.unwrap_or(100).clamp(1, 200);

    let result = tokio::task::spawn_blocking(move || -> Result<Value, Error> {
        let dir = store.directory(&env_id)?;
        let all: Vec<Value> = dir
            .users
            .iter()
            .filter(|u| !u.deleted)
            .map(|u| user_to_scim(u, &base).0)
            .filter(|v| filter.matches(v))
            .collect();
        let total = all.len();
        let page: Vec<Value> = all.into_iter().skip(start_index - 1).take(count).collect();
        Ok(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": total,
            "startIndex": start_index,
            "itemsPerPage": page.len(),
            "Resources": page,
        }))
    })
    .await;

    let resp = match result {
        Ok(Ok(val)) => scim_json(StatusCode::OK, val, None),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to list users"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "GET", &path, &headers, "", resp).await
}

async fn get_user(
    State(state): State<ApiState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/scim/v2/{slug}/Users/{id}");
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "GET", &path, &headers, "", r).await;
        }
    };
    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<Option<(Value, String)>, Error> {
        let dir = store.directory(&env_id)?;
        Ok(dir
            .users
            .iter()
            .find(|u| !u.deleted && u.id == id)
            .map(|u| user_to_scim(u, &base)))
    })
    .await;

    let resp = match result {
        Ok(Ok(Some((val, etag)))) => scim_json(StatusCode::OK, val, Some(&etag)),
        Ok(Ok(None)) => scim_json(
            StatusCode::NOT_FOUND,
            scim_error(404, None, "User not found"),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to fetch user"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "GET", &path, &headers, "", resp).await
}

async fn create_user(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/scim/v2/{slug}/Users");
    let raw_body = String::from_utf8_lossy(&body).into_owned();
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidSyntax"), &format!("Invalid JSON: {err}")),
                None,
            );
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let mut warnings = Vec::new();
    let input = match parse_user_input_from_scim(&parsed, gate.cfg.preset, &mut warnings) {
        Ok(i) => i,
        Err(msg) => {
            for w in warnings {
                state.identity.scim_server().add_warning(&gate.env_id, w);
            }
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidValue"), &msg),
                None,
            );
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };
    for w in warnings {
        state.identity.scim_server().add_warning(&gate.env_id, w);
    }

    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<(Value, String), Error> {
        let user = store.create_user(&env_id, input)?;
        Ok(user_to_scim(&user, &base))
    })
    .await;

    let resp = match result {
        Ok(Ok((val, etag))) => scim_json(StatusCode::CREATED, val, Some(&etag)),
        Ok(Err(Error::Conflict(msg))) => scim_json(
            StatusCode::CONFLICT,
            scim_error(409, Some("uniqueness"), &msg),
            None,
        ),
        Ok(Err(Error::Validation(msg))) => scim_json(
            StatusCode::BAD_REQUEST,
            scim_error(400, Some("invalidValue"), &msg),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to create user"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, resp).await
}

async fn replace_user(
    State(state): State<ApiState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/scim/v2/{slug}/Users/{id}");
    let raw_body = String::from_utf8_lossy(&body).into_owned();
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "PUT", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidSyntax"), &format!("Invalid JSON: {err}")),
                None,
            );
            return finalize_scim_response(&state, &slug, "PUT", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let mut warnings = Vec::new();
    let input = match parse_user_input_from_scim(&parsed, gate.cfg.preset, &mut warnings) {
        Ok(i) => i,
        Err(msg) => {
            for w in warnings {
                state.identity.scim_server().add_warning(&gate.env_id, w);
            }
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidValue"), &msg),
                None,
            );
            return finalize_scim_response(&state, &slug, "PUT", &path, &headers, &raw_body, r)
                .await;
        }
    };
    for w in warnings {
        state.identity.scim_server().add_warning(&gate.env_id, w);
    }

    let base = base_scim_url(&state, &slug, &headers);
    let if_match = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let require_etag = gate.cfg.require_etag;
    let store = state.store.clone();
    let env_id = gate.env_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<Response, Error> {
        let dir = store.directory(&env_id)?;
        let Some(existing) = dir.users.iter().find(|u| !u.deleted && u.id == id) else {
            return Ok(scim_json(
                StatusCode::NOT_FOUND,
                scim_error(404, None, "User not found"),
                None,
            ));
        };
        if require_etag {
            let (_, current_etag) = user_to_scim(existing, &base);
            if if_match.as_deref() != Some(current_etag.as_str())
                && if_match.as_deref() != Some("*")
            {
                return Ok(scim_json(
                    StatusCode::PRECONDITION_FAILED,
                    scim_error(412, None, "ETag If-Match precondition failed"),
                    Some(&current_etag),
                ));
            }
        }
        let patch = crate::model::UserPatch {
            given_name: Some(input.given_name),
            family_name: Some(input.family_name),
            email: Some(input.email),
            username: Some(input.username),
            active: Some(input.active),
            employee_number: Some(input.employee_number),
            cost_center: Some(input.cost_center),
            organization: Some(input.organization),
            division: Some(input.division),
            department: Some(input.department),
            manager_id: Some(input.manager_id),
            attributes: None,
        };
        let updated = store.update_user(&env_id, &id, patch)?;
        let (val, etag) = user_to_scim(&updated, &base);
        Ok(scim_json(StatusCode::OK, val, Some(&etag)))
    })
    .await;

    let resp = match result {
        Ok(Ok(r)) => r,
        Ok(Err(Error::Conflict(msg))) => scim_json(
            StatusCode::CONFLICT,
            scim_error(409, Some("uniqueness"), &msg),
            None,
        ),
        Ok(Err(Error::Validation(msg))) => scim_json(
            StatusCode::BAD_REQUEST,
            scim_error(400, Some("invalidValue"), &msg),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to update user"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "PUT", &path, &headers, &raw_body, resp).await
}

async fn patch_user(
    State(state): State<ApiState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/scim/v2/{slug}/Users/{id}");
    let raw_body = String::from_utf8_lossy(&body).into_owned();
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "PATCH", &path, &headers, &raw_body, r)
                .await;
        }
    };
    if !gate.cfg.preset.supports_patch() {
        let r = scim_json(
            StatusCode::NOT_IMPLEMENTED,
            scim_error(501, None, "PATCH is disabled under the No PATCH preset"),
            None,
        );
        return finalize_scim_response(&state, &slug, "PATCH", &path, &headers, &raw_body, r).await;
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidSyntax"), &format!("Invalid JSON: {err}")),
                None,
            );
            return finalize_scim_response(&state, &slug, "PATCH", &path, &headers, &raw_body, r)
                .await;
        }
    };

    let base = base_scim_url(&state, &slug, &headers);
    let if_match = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let require_etag = gate.cfg.require_etag;
    let preset = gate.cfg.preset;
    let store = state.store.clone();
    let env_id = gate.env_id.clone();
    let runtime = state.identity.scim_server();

    let result = tokio::task::spawn_blocking(move || -> Result<Response, Error> {
        let dir = store.directory(&env_id)?;
        let Some(existing) = dir.users.iter().find(|u| !u.deleted && u.id == id) else {
            return Ok(scim_json(
                StatusCode::NOT_FOUND,
                scim_error(404, None, "User not found"),
                None,
            ));
        };
        if require_etag {
            let (_, current_etag) = user_to_scim(existing, &base);
            if if_match.as_deref() != Some(current_etag.as_str())
                && if_match.as_deref() != Some("*")
            {
                return Ok(scim_json(
                    StatusCode::PRECONDITION_FAILED,
                    scim_error(412, None, "ETag If-Match precondition failed"),
                    Some(&current_etag),
                ));
            }
        }
        let mut warnings = Vec::new();
        let patch = match apply_user_patch_ops(existing, &parsed, preset, &mut warnings) {
            Ok(p) => p,
            Err(msg) => {
                for w in warnings {
                    runtime.add_warning(&env_id, w);
                }
                return Ok(scim_json(
                    StatusCode::BAD_REQUEST,
                    scim_error(400, Some("invalidValue"), &msg),
                    None,
                ));
            }
        };
        for w in warnings {
            runtime.add_warning(&env_id, w);
        }
        let updated = store.update_user(&env_id, &id, patch)?;
        let (val, etag) = user_to_scim(&updated, &base);
        Ok(scim_json(StatusCode::OK, val, Some(&etag)))
    })
    .await;

    let resp = match result {
        Ok(Ok(r)) => r,
        Ok(Err(Error::Conflict(msg))) => scim_json(
            StatusCode::CONFLICT,
            scim_error(409, Some("uniqueness"), &msg),
            None,
        ),
        Ok(Err(Error::Validation(msg))) => scim_json(
            StatusCode::BAD_REQUEST,
            scim_error(400, Some("invalidValue"), &msg),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to patch user"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "PATCH", &path, &headers, &raw_body, resp).await
}

async fn delete_user(
    State(state): State<ApiState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/scim/v2/{slug}/Users/{id}");
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "DELETE", &path, &headers, "", r).await;
        }
    };
    let store = state.store.clone();
    let env_id = gate.env_id.clone();

    let result = tokio::task::spawn_blocking(move || store.delete_user(&env_id, &id)).await;
    let resp = match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(Error::NotFound(_))) => scim_json(
            StatusCode::NOT_FOUND,
            scim_error(404, None, "User not found"),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to delete user"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "DELETE", &path, &headers, "", resp).await
}

async fn list_groups(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/scim/v2/{slug}/Groups");
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "GET", &path, &headers, "", r).await;
        }
    };
    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();
    let filter = match parse_scim_filter(&query.filter.unwrap_or_default()) {
        Ok(filter) => filter,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidFilter"), &err),
                None,
            );
            return finalize_scim_response(&state, &slug, "GET", &path, &headers, "", r).await;
        }
    };
    let start_index = query.start_index.unwrap_or(1).max(1);
    let count = query.count.unwrap_or(100).clamp(1, 200);

    let result = tokio::task::spawn_blocking(move || -> Result<Value, Error> {
        let dir = store.directory(&env_id)?;
        let all: Vec<Value> = dir
            .groups
            .iter()
            .filter(|g| !g.deleted)
            .map(|g| group_to_scim(g, &dir, &base).0)
            .filter(|v| filter.matches(v))
            .collect();
        let total = all.len();
        let page: Vec<Value> = all.into_iter().skip(start_index - 1).take(count).collect();
        Ok(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": total,
            "startIndex": start_index,
            "itemsPerPage": page.len(),
            "Resources": page,
        }))
    })
    .await;

    let resp = match result {
        Ok(Ok(val)) => scim_json(StatusCode::OK, val, None),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to list groups"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "GET", &path, &headers, "", resp).await
}

async fn get_group(
    State(state): State<ApiState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/scim/v2/{slug}/Groups/{id}");
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "GET", &path, &headers, "", r).await;
        }
    };
    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<Option<(Value, String)>, Error> {
        let dir = store.directory(&env_id)?;
        Ok(dir
            .groups
            .iter()
            .find(|g| !g.deleted && g.id == id)
            .map(|g| group_to_scim(g, &dir, &base)))
    })
    .await;

    let resp = match result {
        Ok(Ok(Some((val, etag)))) => scim_json(StatusCode::OK, val, Some(&etag)),
        Ok(Ok(None)) => scim_json(
            StatusCode::NOT_FOUND,
            scim_error(404, None, "Group not found"),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to fetch group"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "GET", &path, &headers, "", resp).await
}

async fn create_group(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/scim/v2/{slug}/Groups");
    let raw_body = String::from_utf8_lossy(&body).into_owned();
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidSyntax"), &format!("Invalid JSON: {err}")),
                None,
            );
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let input = match parse_group_input_from_scim(&parsed) {
        Ok(i) => i,
        Err(msg) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidValue"), &msg),
                None,
            );
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };

    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<(Value, String), Error> {
        let group = store.create_group(&env_id, input)?;
        let dir = store.directory(&env_id)?;
        Ok(group_to_scim(&group, &dir, &base))
    })
    .await;

    let resp = match result {
        Ok(Ok((val, etag))) => scim_json(StatusCode::CREATED, val, Some(&etag)),
        Ok(Err(Error::Validation(msg))) => scim_json(
            StatusCode::BAD_REQUEST,
            scim_error(400, Some("invalidValue"), &msg),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to create group"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, resp).await
}

async fn replace_group(
    State(state): State<ApiState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/scim/v2/{slug}/Groups/{id}");
    let raw_body = String::from_utf8_lossy(&body).into_owned();
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "PUT", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidSyntax"), &format!("Invalid JSON: {err}")),
                None,
            );
            return finalize_scim_response(&state, &slug, "PUT", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let input = match parse_group_input_from_scim(&parsed) {
        Ok(i) => i,
        Err(msg) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidValue"), &msg),
                None,
            );
            return finalize_scim_response(&state, &slug, "PUT", &path, &headers, &raw_body, r)
                .await;
        }
    };

    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<(Value, String), Error> {
        let updated = store.update_group(
            &env_id,
            &id,
            crate::model::GroupPatch {
                display_name: Some(input.display_name),
                member_ids: Some(input.member_ids),
            },
        )?;
        let dir = store.directory(&env_id)?;
        Ok(group_to_scim(&updated, &dir, &base))
    })
    .await;

    let resp = match result {
        Ok(Ok((val, etag))) => scim_json(StatusCode::OK, val, Some(&etag)),
        Ok(Err(Error::NotFound(_))) => scim_json(
            StatusCode::NOT_FOUND,
            scim_error(404, None, "Group not found"),
            None,
        ),
        Ok(Err(Error::Validation(msg))) => scim_json(
            StatusCode::BAD_REQUEST,
            scim_error(400, Some("invalidValue"), &msg),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to update group"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "PUT", &path, &headers, &raw_body, resp).await
}

async fn patch_group(
    State(state): State<ApiState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/scim/v2/{slug}/Groups/{id}");
    let raw_body = String::from_utf8_lossy(&body).into_owned();
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "PATCH", &path, &headers, &raw_body, r)
                .await;
        }
    };
    if !gate.cfg.preset.supports_patch() {
        let r = scim_json(
            StatusCode::NOT_IMPLEMENTED,
            scim_error(501, None, "PATCH is disabled under the No PATCH preset"),
            None,
        );
        return finalize_scim_response(&state, &slug, "PATCH", &path, &headers, &raw_body, r).await;
    }
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidSyntax"), &format!("Invalid JSON: {err}")),
                None,
            );
            return finalize_scim_response(&state, &slug, "PATCH", &path, &headers, &raw_body, r)
                .await;
        }
    };

    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<Response, Error> {
        let dir = store.directory(&env_id)?;
        let Some(existing) = dir.groups.iter().find(|g| !g.deleted && g.id == id) else {
            return Ok(scim_json(
                StatusCode::NOT_FOUND,
                scim_error(404, None, "Group not found"),
                None,
            ));
        };
        let patch = match apply_group_patch_ops(existing, &parsed) {
            Ok(p) => p,
            Err(msg) => {
                return Ok(scim_json(
                    StatusCode::BAD_REQUEST,
                    scim_error(400, Some("invalidValue"), &msg),
                    None,
                ));
            }
        };
        let updated = store.update_group(&env_id, &id, patch)?;
        let refreshed = store.directory(&env_id)?;
        let (val, etag) = group_to_scim(&updated, &refreshed, &base);
        Ok(scim_json(StatusCode::OK, val, Some(&etag)))
    })
    .await;

    let resp = match result {
        Ok(Ok(r)) => r,
        Ok(Err(Error::Validation(msg))) => scim_json(
            StatusCode::BAD_REQUEST,
            scim_error(400, Some("invalidValue"), &msg),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to patch group"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "PATCH", &path, &headers, &raw_body, resp).await
}

async fn delete_group(
    State(state): State<ApiState>,
    Path((slug, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/scim/v2/{slug}/Groups/{id}");
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "DELETE", &path, &headers, "", r).await;
        }
    };
    let store = state.store.clone();
    let env_id = gate.env_id.clone();

    let result = tokio::task::spawn_blocking(move || store.delete_group(&env_id, &id)).await;
    let resp = match result {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(Error::NotFound(_))) => scim_json(
            StatusCode::NOT_FOUND,
            scim_error(404, None, "Group not found"),
            None,
        ),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "Failed to delete group"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "DELETE", &path, &headers, "", resp).await
}

#[derive(Default, Deserialize)]
struct ScimSearchRequest {
    #[serde(default)]
    filter: String,
    #[serde(default, rename = "startIndex")]
    start_index: Option<usize>,
    #[serde(default)]
    count: Option<usize>,
}

async fn scim_search(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/scim/v2/{slug}/.search");
    let raw_body = String::from_utf8_lossy(&body).into_owned();
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let req: ScimSearchRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidSyntax"), &format!("Invalid JSON: {err}")),
                None,
            );
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();
    let start_index = req.start_index.unwrap_or(1).max(1);
    let count = req.count.unwrap_or(100).clamp(1, 200);
    let filter = match parse_scim_filter(&req.filter) {
        Ok(filter) => filter,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidFilter"), &err),
                None,
            );
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };

    let result = tokio::task::spawn_blocking(move || -> Result<Value, Error> {
        let dir = store.directory(&env_id)?;
        let mut all: Vec<Value> = dir
            .users
            .iter()
            .filter(|u| !u.deleted)
            .map(|u| user_to_scim(u, &base).0)
            .filter(|v| filter.matches(v))
            .collect();
        all.extend(
            dir.groups
                .iter()
                .filter(|g| !g.deleted)
                .map(|g| group_to_scim(g, &dir, &base).0)
                .filter(|v| filter.matches(v)),
        );
        let total = all.len();
        let page: Vec<Value> = all.into_iter().skip(start_index - 1).take(count).collect();
        Ok(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
            "totalResults": total,
            "startIndex": start_index,
            "itemsPerPage": page.len(),
            "Resources": page,
        }))
    })
    .await;

    let resp = match result {
        Ok(Ok(val)) => scim_json(StatusCode::OK, val, None),
        _ => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "SCIM .search failed"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, resp).await
}

async fn scim_bulk(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = format!("/scim/v2/{slug}/Bulk");
    let raw_body = String::from_utf8_lossy(&body).into_owned();
    let gate = match check_server_access(&state, &slug, &headers).await {
        Ok(g) => g,
        Err(r) => {
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let mut parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            let r = scim_json(
                StatusCode::BAD_REQUEST,
                scim_error(400, Some("invalidSyntax"), &format!("Invalid JSON: {err}")),
                None,
            );
            return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r)
                .await;
        }
    };
    let ops = parsed
        .get_mut("Operations")
        .and_then(Value::as_array_mut)
        .map(std::mem::take)
        .unwrap_or_default();
    if ops.len() > 100 {
        let r = scim_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            scim_error(
                413,
                Some("tooMany"),
                "Bulk request exceeds maxOperations (100)",
            ),
            None,
        );
        return finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, r).await;
    }
    let fail_on_errors = parsed
        .get("failOnErrors")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let base = base_scim_url(&state, &slug, &headers);
    let store = state.store.clone();
    let env_id = gate.env_id.clone();
    let preset = gate.cfg.preset;

    let result = tokio::task::spawn_blocking(move || -> Value {
        let mut results = Vec::new();
        let mut errors = 0usize;
        let mut bulk_map: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();

        for op in ops {
            if fail_on_errors > 0 && errors >= fail_on_errors {
                break;
            }
            let method = op
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_uppercase();
            let op_path = op
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            let bulk_id = op.get("bulkId").and_then(Value::as_str).map(str::to_owned);
            let mut data = op.get("data").cloned().unwrap_or(Value::Null);
            // Resolve bulkId: references in data JSON
            if !bulk_map.is_empty()
                && let Ok(mut s) = serde_json::to_string(&data)
            {
                for (bid, rid) in &bulk_map {
                    s = s.replace(&format!("bulkId:{bid}"), rid);
                }
                if let Ok(replaced) = serde_json::from_str::<Value>(&s) {
                    data = replaced;
                }
            }

            let (status, location, resp_err) = match (method.as_str(), op_path.as_str()) {
                ("POST", "/Users") => {
                    let mut warnings = Vec::new();
                    match parse_user_input_from_scim(&data, preset, &mut warnings).and_then(
                        |input| store.create_user(&env_id, input).map_err(|e| e.to_string()),
                    ) {
                        Ok(u) => {
                            if let Some(ref bid) = bulk_id {
                                bulk_map.insert(bid.clone(), u.id.clone());
                            }
                            (201u16, Some(format!("{base}/Users/{}", u.id)), None)
                        }
                        Err(e) => {
                            errors += 1;
                            (400, None, Some(scim_error(400, None, &e)))
                        }
                    }
                }
                ("POST", "/Groups") => {
                    match parse_group_input_from_scim(&data).and_then(|input| {
                        store
                            .create_group(&env_id, input)
                            .map_err(|e| e.to_string())
                    }) {
                        Ok(g) => {
                            if let Some(ref bid) = bulk_id {
                                bulk_map.insert(bid.clone(), g.id.clone());
                            }
                            (201, Some(format!("{base}/Groups/{}", g.id)), None)
                        }
                        Err(e) => {
                            errors += 1;
                            (400, None, Some(scim_error(400, None, &e)))
                        }
                    }
                }
                ("DELETE", p) if p.starts_with("/Users/") => {
                    let id = p.trim_start_matches("/Users/");
                    match store.delete_user(&env_id, id) {
                        Ok(()) => (204, None, None),
                        Err(e) => {
                            errors += 1;
                            (404, None, Some(scim_error(404, None, &e.to_string())))
                        }
                    }
                }
                ("DELETE", p) if p.starts_with("/Groups/") => {
                    let id = p.trim_start_matches("/Groups/");
                    match store.delete_group(&env_id, id) {
                        Ok(()) => (204, None, None),
                        Err(e) => {
                            errors += 1;
                            (404, None, Some(scim_error(404, None, &e.to_string())))
                        }
                    }
                }
                _ => {
                    errors += 1;
                    (
                        400,
                        None,
                        Some(scim_error(
                            400,
                            None,
                            &format!("Unsupported Bulk operation {method} {op_path}"),
                        )),
                    )
                }
            };

            let mut entry = json!({
                "method": method,
                "status": status.to_string(),
            });
            if let Some(bid) = bulk_id {
                entry["bulkId"] = json!(bid);
            }
            if let Some(loc) = location {
                entry["location"] = json!(loc);
            }
            if let Some(err_val) = resp_err {
                entry["response"] = err_val;
            }
            results.push(entry);
        }

        json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:BulkResponse"],
            "Operations": results,
        })
    })
    .await;

    let resp = match result {
        Ok(val) => scim_json(StatusCode::OK, val, None),
        Err(_) => scim_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            scim_error(500, None, "SCIM Bulk failed"),
            None,
        ),
    };
    finalize_scim_response(&state, &slug, "POST", &path, &headers, &raw_body, resp).await
}
