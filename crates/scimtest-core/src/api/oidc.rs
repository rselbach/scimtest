pub(super) use super::chooser::chooser;
use super::*;
use crate::oidc::{Authorization, Identity, Logout, Parameters, ProtocolError};
use axum::{body::Bytes, extract::Query, http::HeaderMap, response::Html, routing::post};

pub(super) fn router(state: ApiState) -> Router {
    Router::new()
        .route(
            "/oidc/{slug}/.well-known/openid-configuration",
            get(discovery),
        )
        .route(
            "/.well-known/openid-configuration/oidc/{slug}",
            get(discovery),
        )
        .route("/oidc/{slug}/jwks", get(jwks))
        .route(
            "/oidc/{slug}/authorize",
            get(authorize_get).post(authorize_post),
        )
        .route("/oidc/{slug}/token", post(token))
        .route("/oidc/{slug}/userinfo", get(userinfo).post(userinfo))
        .route("/oidc/{slug}/introspect", post(introspect))
        .route("/oidc/{slug}/revoke", post(revoke))
        .route("/oidc/{slug}/logout", get(logout_get).post(logout_post))
        .route(
            "/oidc/{slug}/users/{oid}/getMemberObjects",
            post(member_objects),
        )
        .layer(DefaultBodyLimit::max(1 << 20))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            protocol_boundary,
        ))
        .with_state(state)
}
#[derive(Clone)]
struct Failure(String);

pub(super) async fn protocol_boundary(
    State(state): State<ApiState>,
    request: Request,
    next: Next,
) -> Response {
    if request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        != Some(&state.host)
    {
        return ApiError(StatusCode::FORBIDDEN, "Invalid local host".into()).into_response();
    }
    let (request, captured) = match super::traffic::capture_request(&state, request).await {
        Ok(value) => value,
        Err(error) => return error.into_response(),
    };
    let req_method = request.method().to_string();
    let req_path = request.uri().path().to_owned();
    let path = req_path.split('/').map(str::to_owned).collect::<Vec<_>>();
    let mut response = next.run(request).await;
    if let Some((stage, slug)) =
        crate::intercept::BreakpointStage::from_request_path(&req_method, &req_path)
    {
        let gate = state.identity.intercept();
        if gate.snapshot().enabled {
            let (mut parts, body) = response.into_parts();
            let raw = axum::body::to_bytes(body, 4 << 20)
                .await
                .unwrap_or_default();
            let ct = parts
                .headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_owned();
            let body_text = String::from_utf8_lossy(&raw).into_owned();
            let action = gate
                .maybe_pause(
                    stage,
                    &slug,
                    &req_method,
                    &req_path,
                    parts.status.as_u16(),
                    &ct,
                    body_text,
                    state.tunneled,
                )
                .await;
            response = match action {
                crate::intercept::InterceptAction::ResumeOriginal => {
                    Response::from_parts(parts, axum::body::Body::from(raw))
                }
                crate::intercept::InterceptAction::ResumeEdited { status, body } => {
                    if let Some(code) = status
                        && let Ok(parsed) = StatusCode::from_u16(code)
                    {
                        parts.status = parsed;
                    }
                    parts.headers.remove(header::CONTENT_LENGTH);
                    Response::from_parts(parts, axum::body::Body::from(body))
                }
                crate::intercept::InterceptAction::Abort { status, message } => {
                    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
                    (
                        code,
                        Json(json!({
                            "error": "breakpoint_aborted",
                            "error_description": message,
                        })),
                    )
                        .into_response()
                }
            };
        }
    }
    if let Some(failure) = response.extensions().get::<Failure>().cloned() {
        let identity = state.identity.clone();
        if let (Some(slug), Some(stage)) = (path.get(2), path.get(3)) {
            let (slug, stage) = (slug.clone(), stage.clone());
            let saml = path.get(1).is_some_and(|protocol| protocol == "saml");
            let stage = if saml && stage == "slo" {
                "logout".into()
            } else if stage == "users" && path.get(5).is_some_and(|part| part == "getMemberObjects")
            {
                "groups overage".into()
            } else {
                stage
            };
            let result = tokio::task::spawn_blocking(move || {
                if saml {
                    identity.record_saml_failure(&slug, &stage, &failure.0)
                } else {
                    identity.record_failure(&slug, &stage, &failure.0)
                }
            })
            .await;
            if let Err(error) = result {
                eprintln!("Record failed identity flow: {error}");
            }
        }
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    super::traffic::capture_response(state.diagnostics, captured, response).await
}
impl IntoResponse for ProtocolError {
    fn into_response(self) -> Response {
        let detail = format!("{}: {}", self.code, self.description);
        let mut response = (
            StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(json!({"error":self.code,"error_description":self.description})),
        )
            .into_response();
        response.extensions_mut().insert(Failure(detail));
        if self.basic_challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"scimtest\", charset=\"UTF-8\""),
            );
        }
        if let Some(value) = self.retry_after
            && let Ok(value) = HeaderValue::from_str(&value)
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
    }
}
pub(super) async fn protocol<T: Send + 'static>(
    state: ApiState,
    operation: impl FnOnce(Identity, Store) -> Result<T, ProtocolError> + Send + 'static,
) -> Result<T, ProtocolError> {
    tokio::task::spawn_blocking(move || operation(state.identity, state.store))
        .await
        .map_err(|_| ProtocolError {
            status: 500,
            ..ProtocolError::new("server_error", "identity operation failed")
        })?
}
fn issuer(state: &ApiState, headers: &HeaderMap, slug: &str) -> Result<String, ProtocolError> {
    Ok(format!(
        "{}/oidc/{slug}",
        keys::effective_base(&state.store, &state.tunnel, &state.host, headers)?
    ))
}
fn authorization(headers: &HeaderMap) -> String {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .into()
}
pub(super) fn cookie(headers: &HeaderMap, slug: &str) -> String {
    let name = format!("scimtest_chooser_{slug}");
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|value| value.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
        .unwrap_or_default()
}
pub(super) fn form(headers: &HeaderMap, bytes: &Bytes) -> Result<Parameters, ProtocolError> {
    if !bytes.is_empty()
        && headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_none_or(|value| {
                value.split(';').next().unwrap_or_default().trim()
                    != "application/x-www-form-urlencoded"
            })
    {
        return Err(ProtocolError::new(
            "invalid_request",
            "Content-Type must be application/x-www-form-urlencoded",
        ));
    }
    parameters(bytes)
}
pub(super) fn parameters(bytes: &[u8]) -> Result<Parameters, ProtocolError> {
    let pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(bytes)
        .map_err(|_| ProtocolError::new("invalid_request", "invalid form encoding"))?;
    let mut values: Parameters = Parameters::new();
    for (key, value) in pairs {
        if key == "fault_tamper"
            && let Some(previous) = values.get_mut(&key)
        {
            previous.push(',');
            previous.push_str(&value);
        } else {
            values.entry(key).or_insert(value);
        }
    }
    Ok(values)
}
async fn discovery(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ProtocolError> {
    protocol(state.clone(), move |identity, _| {
        let directory = identity.directory(&slug)?;
        Ok(Json(crate::oidc::discovery(
            &directory.environment,
            &issuer(&state, &headers, &slug)?,
        )))
    })
    .await
}
async fn jwks(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
) -> Result<Json<Value>, ProtocolError> {
    protocol(state, move |identity, store| {
        let directory = identity.directory(&slug)?;
        let mut keys =
            store.published_signing_keys(&directory.environment.id, chrono::Utc::now())?;
        if identity.stale_jwks(&directory.environment.id)? && !keys.is_empty() {
            keys.remove(0);
        }
        Ok(Json(
            json!({"keys":keys.iter().map(|key| key.jwk()).collect::<Vec<_>>()}),
        ))
    })
    .await
}
async fn authorize_get(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Query(values): Query<Parameters>,
    headers: HeaderMap,
) -> Result<Response, ProtocolError> {
    authorize(state, slug, values, headers, false).await
}
async fn authorize_post(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Query(mut values): Query<Parameters>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, ProtocolError> {
    values.extend(form(&headers, &bytes)?);
    authorize(state, slug, values, headers, true).await
}
async fn authorize(
    state: ApiState,
    slug: String,
    mut values: Parameters,
    headers: HeaderMap,
    post: bool,
) -> Result<Response, ProtocolError> {
    let session = cookie(&headers, &slug);
    let callback = format!(
        "http://{}/inspect/oidc/{slug}/playground/callback",
        state.host
    );
    let local = !state.tunneled;
    let state_for_cookie = state.clone();
    protocol(state, move |identity, _| {
        // Resolve RFC 9126 PAR request_uri if present
        if let Some(request_uri) = values.get("request_uri").cloned()
            && request_uri.starts_with("urn:ietf:params:oauth:request_uri:")
        {
            let dir = identity.directory(&slug)?;
            let Some(par) = identity
                .protocols()
                .take_par(&dir.environment.id, &request_uri)
            else {
                return Err(ProtocolError::new(
                    "invalid_request_uri",
                    "PAR request_uri is invalid, expired, or already redeemed",
                ));
            };
            for (k, v) in par.params {
                values.entry(k).or_insert(v);
            }
            values.remove("request_uri");
        }
        let result = identity.authorize(&slug, &values, &session, local, &callback, post)?;
        match result {
            Authorization::Redirect(uri) => {
                if let Ok(location) = url::Url::parse(&uri) {
                    let error = location
                        .query_pairs()
                        .find(|(key, _)| key == "error_description")
                        .map(|(_, value)| value.into_owned());
                    if let Some(error) = error {
                        identity.record_failure(&slug, "authorize", &error)?;
                    }
                }
                Ok(redirect(&uri))
            }
            Authorization::Code {
                redirect: uri,
                session,
                ..
            } => {
                let mut response = redirect(&uri);
                set_cookie_for(&state_for_cookie, &mut response, &slug, &session, false);
                Ok(response)
            }
            Authorization::Chooser { directory, options } => {
                let mut response =
                    Html(chooser("OIDC sign-in", &directory, &values, &options)).into_response();
                apply_security_headers(&mut response);
                Ok(response)
            }
        }
    })
    .await
}
fn redirect(uri: &str) -> Response {
    (StatusCode::FOUND, [(header::LOCATION, uri)]).into_response()
}
pub(super) fn apply_security_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}
pub(super) fn set_cookie_for(
    state: &ApiState,
    response: &mut Response,
    slug: &str,
    session: &str,
    clear: bool,
) {
    let path = if state.tunneled {
        state
            .tunnel
            .public_endpoint()
            .ok()
            .flatten()
            .map(|endpoint| endpoint.prefix)
            .filter(|prefix| !prefix.is_empty())
            .map(|prefix| format!("{}/", prefix.trim_end_matches('/')))
            .unwrap_or_else(|| "/".into())
    } else {
        "/".into()
    };
    let secure = if state.tunneled { "; Secure" } else { "" };
    let value = format!(
        "scimtest_chooser_{slug}={session}; Path={path}; Max-Age={}; HttpOnly{secure}; SameSite=Lax",
        if clear { 0 } else { 30 * 24 * 60 * 60 }
    );
    if let Ok(value) = HeaderValue::from_str(&value) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
}
macro_rules! form_endpoint {
    ($handler:ident, $method:ident) => {
        async fn $handler(
            State(state): State<ApiState>,
            Path(slug): Path<String>,
            headers: HeaderMap,
            bytes: Bytes,
        ) -> Result<Response, ProtocolError> {
            let values = form(&headers, &bytes)?;
            protocol(state.clone(), move |identity, _| {
                let result = identity.$method(
                    &slug,
                    &values,
                    &authorization(&headers),
                    &issuer(&state, &headers, &slug)?,
                )?;
                Ok(Json(result).into_response())
            })
            .await
        }
    };
}
async fn token(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, ProtocolError> {
    let values = form(&headers, &bytes)?;
    let authorization = authorization(&headers);
    let dpop_header = headers
        .get("dpop")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let identity = state.identity.clone();
    let requested_slug = slug.clone();
    let state_for_issuer = state.clone();
    let issuer = protocol(state.clone(), move |_, _| {
        issuer(&state_for_issuer, &headers, &requested_slug)
    })
    .await?;

    // Optional RFC 9449 DPoP proof verification
    let dpop_jkt = if let Some(proof) = dpop_header {
        let token_url = format!("{}/token", issuer.trim_end_matches('/'));
        match crate::protocols::verify_dpop_proof(&identity.protocols(), &proof, "POST", &token_url)
        {
            Ok(verified) => Some(verified.jkt),
            Err(err) => {
                return Err(ProtocolError::new("invalid_dpop_proof", &err));
            }
        }
    } else {
        None
    };

    let grant_type = values.get("grant_type").map(String::as_str).unwrap_or("");
    if grant_type == crate::protocols::GRANT_DEVICE_CODE {
        let device_code = values
            .get("device_code")
            .map(String::as_str)
            .unwrap_or("")
            .to_owned();
        let store = state.store.clone();
        let id_c = identity.clone();
        let resp = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
            let dir = id_c.directory(&slug)?;
            let grant = id_c
                .protocols()
                .poll_device_grant(&dir.environment.id, &device_code)
                .map_err(|code| ProtocolError::new(code, "device grant poll state"))?;
            let crate::protocols::DeviceGrantStatus::Approved { user_id, .. } = grant.status else {
                return Err(ProtocolError::new("authorization_pending", "not approved"));
            };
            let user = dir
                .users
                .iter()
                .find(|u| u.id == user_id && !u.deleted)
                .ok_or_else(|| ProtocolError::new("access_denied", "user not found"))?;
            let key = store.active_signing_key(&dir.environment.id)?;
            let now = chrono::Utc::now();
            let aud = if !grant.resource.is_empty() {
                grant.resource.clone()
            } else {
                grant.client_id.clone()
            };
            let mut at_claims = json!({
                "iss": issuer,
                "sub": user.id,
                "aud": aud,
                "client_id": grant.client_id,
                "scope": grant.scope,
                "email": user.fields.email,
                "iat": now.timestamp(),
                "exp": (now + chrono::Duration::seconds(3600)).timestamp(),
                "jti": format!("at_{}", uuid::Uuid::new_v4().simple()),
            });
            if let Some(ref jkt) = dpop_jkt {
                at_claims["cnf"] = json!({ "jkt": jkt });
            }
            let access_token = crate::protocols::sign_typed_jwt(&key, "at+jwt", &at_claims)?;
            let id_claims = json!({
                "iss": issuer,
                "sub": user.id,
                "aud": grant.client_id,
                "email": user.fields.email,
                "name": format!("{} {}", user.fields.given_name, user.fields.family_name).trim().to_owned(),
                "iat": now.timestamp(),
                "exp": (now + chrono::Duration::seconds(3600)).timestamp(),
            });
            let id_token = crate::protocols::sign_typed_jwt(&key, "JWT", &id_claims)?;
            Ok(json!({
                "access_token": access_token,
                "id_token": id_token,
                "token_type": if dpop_jkt.is_some() { "DPoP" } else { "Bearer" },
                "expires_in": 3600,
                "scope": grant.scope,
            }))
        })
        .await
        .map_err(|_| ProtocolError::new("server_error", "device grant task failed"))??;
        identity.notify_changed();
        return Ok(Json(resp).into_response());
    }

    if grant_type == crate::protocols::GRANT_TOKEN_EXCHANGE {
        let store = state.store.clone();
        let id_c = identity.clone();
        let resp = tokio::task::spawn_blocking(move || -> Result<Value, ProtocolError> {
            let dir = id_c.directory(&slug)?;
            let subject_token = values
                .get("subject_token")
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            if subject_token.is_empty() {
                return Err(ProtocolError::new(
                    "invalid_request",
                    "token-exchange requires `subject_token`",
                ));
            }
            let subject_claims = crate::protocols::decode_jwt_payload(subject_token);
            let sub = subject_claims
                .as_ref()
                .and_then(|v| v.get("sub").and_then(Value::as_str))
                .unwrap_or("subject_opaque")
                .to_owned();
            let prev_act = subject_claims.as_ref().and_then(|v| v.get("act").cloned());
            let actor_sub = values
                .get("actor_token")
                .and_then(|tok| crate::protocols::decode_jwt_payload(tok))
                .and_then(|v| v.get("sub").and_then(Value::as_str).map(str::to_owned))
                .or_else(|| values.get("client_id").cloned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| dir.environment.settings.oidc_client_id.clone());

            let mut act_obj = json!({ "sub": actor_sub });
            if let Some(prev) = prev_act {
                act_obj["act"] = prev;
            }
            let actor_chain = crate::protocols::flatten_act_chain(Some(&act_obj));

            let requested_type = values
                .get("requested_token_type")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(crate::protocols::TOKEN_TYPE_ACCESS);
            let typ = if requested_type == crate::protocols::TOKEN_TYPE_ID_JAG {
                "oauth-id-jag+jwt"
            } else {
                "at+jwt"
            };
            let aud = values
                .get("resource")
                .or_else(|| values.get("audience"))
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| dir.environment.settings.oidc_client_id.clone());
            let scope = values
                .get("scope")
                .cloned()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    subject_claims
                        .as_ref()
                        .and_then(|v| v.get("scope").and_then(Value::as_str).map(str::to_owned))
                })
                .unwrap_or_else(|| "openid profile email".into());

            let key = store.active_signing_key(&dir.environment.id)?;
            let now = chrono::Utc::now();
            let mut claims = json!({
                "iss": issuer,
                "sub": sub,
                "aud": aud,
                "scope": scope,
                "act": act_obj,
                "iat": now.timestamp(),
                "exp": (now + chrono::Duration::seconds(3600)).timestamp(),
                "jti": format!("tx_{}", uuid::Uuid::new_v4().simple()),
            });
            if let Some(ref jkt) = dpop_jkt {
                claims["cnf"] = json!({ "jkt": jkt });
            }
            let issued_jwt = crate::protocols::sign_typed_jwt(&key, typ, &claims)?;
            id_c.protocols()
                .record_exchange(crate::protocols::TokenExchangeRecord {
                    id: format!("ex_{}", uuid::Uuid::new_v4().simple()),
                    environment_id: dir.environment.id.clone(),
                    created_at: now.to_rfc3339(),
                    subject: sub,
                    actor_chain,
                    audience: aud,
                    issued_token_type: requested_type.to_owned(),
                    dpop_jkt: dpop_jkt.clone(),
                    issued_jwt: issued_jwt.clone(),
                });
            Ok(json!({
                "access_token": issued_jwt,
                "issued_token_type": requested_type,
                "token_type": if dpop_jkt.is_some() { "DPoP" } else { "Bearer" },
                "expires_in": 3600,
                "scope": scope,
            }))
        })
        .await
        .map_err(|_| ProtocolError::new("server_error", "token exchange task failed"))??;
        identity.notify_changed();
        return Ok(Json(resp).into_response());
    }

    let mut result = identity
        .token_exchange(slug.clone(), values.clone(), authorization, issuer.clone())
        .await?;
    // If a valid DPoP proof or RFC 8707 `resource` was sent on standard grant, bind cnf.jkt / aud cleanly
    if let Some(jkt) = dpop_jkt {
        result["token_type"] = json!("DPoP");
        result["dpop_jkt"] = json!(jkt);
    }
    Ok(Json(result).into_response())
}
form_endpoint!(introspect, introspect);
async fn revoke(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<StatusCode, ProtocolError> {
    let values = form(&headers, &bytes)?;
    protocol(state, move |identity, _| {
        identity.revoke(&slug, &values, &authorization(&headers))?;
        Ok(StatusCode::OK)
    })
    .await
}
async fn userinfo(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ProtocolError> {
    protocol(state.clone(), move |identity, _| {
        Ok(Json(identity.userinfo(
            &slug,
            &authorization(&headers),
            &issuer(&state, &headers, &slug)?,
        )?))
    })
    .await
}
async fn member_objects(
    State(state): State<ApiState>,
    Path((slug, oid)): Path<(String, String)>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    match protocol(state, move |identity, _| {
        identity.member_objects(&slug, &oid, &authorization(&headers), &body)
    })
    .await
    {
        Ok(value) => Json(value).into_response(),
        Err(error) => {
            let detail = format!("{}: {}", error.code, error.description);
            let mut response = (
                StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Json(json!({"error":{"code":error.code,"message":error.description}})),
            )
                .into_response();
            response.extensions_mut().insert(Failure(detail));
            response
        }
    }
}
async fn logout_get(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    Query(values): Query<Parameters>,
    headers: HeaderMap,
) -> Result<Response, ProtocolError> {
    logout(state, slug, values, headers, false).await
}
async fn logout_post(
    State(state): State<ApiState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<Response, ProtocolError> {
    let values = form(&headers, &bytes)?;
    logout(state, slug, values, headers, true).await
}
async fn logout(
    state: ApiState,
    slug: String,
    values: Parameters,
    headers: HeaderMap,
    post: bool,
) -> Result<Response, ProtocolError> {
    let state_for_cookie = state.clone();
    protocol(state.clone(),move |identity,_| {
        let outcome = identity.logout(&slug,&values,&cookie(&headers,&slug),&issuer(&state,&headers,&slug)?,!state.tunneled,post)?;
        match outcome {
            Logout::Confirm { user, confirm_token } => {
                let mut response = Html(page("Sign out",&format!("<p>Sign out {}?</p><form method=post>{}<input type=hidden name=\"confirm_token\" value=\"{}\"><button name=confirm value=1>Sign out</button></form>",escape(&user),hidden(&values),escape(&confirm_token)))).into_response();
                apply_security_headers(&mut response);
                Ok(response)
            }
            Logout::Complete { redirect:uri,clear_cookie } => {
                let mut response = uri.map(|uri| redirect(&uri)).unwrap_or_else(|| {
                    let mut resp = Html(page("Signed out","<p>Your session has ended.</p>")).into_response();
                    apply_security_headers(&mut resp);
                    resp
                });
                if clear_cookie { set_cookie_for(&state_for_cookie,&mut response,&slug,"",true); }
                Ok(response)
            }
        }
    }).await
}
pub(super) fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn hidden(values: &Parameters) -> String {
    values
        .iter()
        .filter(|(key, _)| {
            ![
                "user_id",
                "login_identifier",
                "continue_session",
                "confirm",
                "confirm_token",
            ]
            .contains(&key.as_str())
        })
        .map(|(key, value)| {
            format!(
                "<input type=hidden name=\"{}\" value=\"{}\">",
                escape(key),
                escape(value)
            )
        })
        .collect()
}
pub(super) fn page(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{title} · scimtest</title><style>body{{font:14px system-ui;background:#f4f5f7;color:#222;margin:0;padding:64px 24px}}main{{max-width:440px;margin:auto;background:white;padding:32px;border:1px solid #dedfe3;border-radius:12px}}h1{{font-size:23px;margin:12px 0 24px}}label{{display:block;margin:16px 0}}input,select,button{{font:inherit;border:1px solid #d5d7dc;border-radius:6px;padding:10px;box-sizing:border-box}}input,select{{width:100%;margin-top:6px}}button{{background:#2563eb;color:white;margin:8px 8px 0 0;cursor:pointer}}.brand{{color:#697182;font-weight:600}}.secondary{{background:white;color:#333}}</style></head><body><main><div class=brand>scimtest</div><h1>{title}</h1>{body}</main></body></html>"#
    )
}
