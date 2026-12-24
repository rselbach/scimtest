//! Strictly localhost-only MCP Streamable HTTP endpoint (`POST /mcp`).
//! Never mounted on `public_router` or `PUBLIC_TUNNEL_ROUTES`.

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::ApiState;
use crate::{
    assurance::{ConformancePack, run_42_probe_security_gauntlet, run_conformance_pack},
    lab::{TrustContext, inspect},
    mcp::{is_mutating_tool, mcp_tools_list_json},
    model::{GroupInput, UserInput, UserPatch},
    ssf::SsfEventType,
};

pub(super) fn router(state: ApiState) -> Router {
    Router::new()
        .route("/mcp", post(handle_mcp))
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .with_state(state)
}

#[derive(Deserialize)]
struct RpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

fn rpc_ok(id: Value, result: Value) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })),
    )
        .into_response()
}

fn rpc_err(id: Value, code: i64, message: &str) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": code,
                "message": message,
            }
        })),
    )
        .into_response()
}

async fn authenticate(State(state): State<ApiState>, request: Request, next: Next) -> Response {
    if state.tunneled {
        return StatusCode::NOT_FOUND.into_response();
    }
    if super::request::cross_origin(&request) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut values = request.headers().get_all(header::AUTHORIZATION).iter();
    let authenticated = !state.token.is_empty()
        && values
            .next()
            .filter(|_| values.next().is_none())
            .and_then(|v| v.to_str().ok())
            .and_then(|auth| auth.split_once(' '))
            .is_some_and(|(scheme, token)| {
                scheme.eq_ignore_ascii_case("Bearer")
                    && !token.contains(char::is_whitespace)
                    && crate::oidc::constant_equal(token, &state.token)
            });
    if !authenticated {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Invalid or missing local MCP bearer token"})),
        )
            .into_response();
    }
    next.run(request).await
}

async fn handle_mcp(State(state): State<ApiState>, Json(req): Json<RpcRequest>) -> Response {
    match req.method.as_str() {
        "initialize" => rpc_ok(
            req.id,
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "scimtest-local-mcp", "version": env!("CARGO_PKG_VERSION") }
            }),
        ),
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "tools/list" => rpc_ok(req.id, mcp_tools_list_json()),
        "tools/call" => handle_tool_call(state, req.id, req.params).await,
        other => rpc_err(req.id, -32601, &format!("Unsupported MCP method: {other}")),
    }
}

async fn handle_tool_call(state: ApiState, id: Value, params: Value) -> Response {
    let tool = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let mutating = is_mutating_tool(&tool);
    let bridge = state.identity.agent_bridge();
    if mutating && bridge.is_read_only_locked() {
        bridge.record(
            &tool,
            true,
            false,
            "Blocked by Desktop Read-Only Lock".into(),
        );
        return rpc_err(
            id,
            -32001,
            "Blocked by scimtest Desktop Read-Only Lock: disable the lock to allow agent mutations",
        );
    }

    let outcome = execute_tool(&state, &tool, &args).await;
    match outcome {
        Ok((summary, payload)) => {
            bridge.record(&tool, mutating, true, summary);
            let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
            rpc_ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "structuredContent": payload,
                    "isError": false,
                }),
            )
        }
        Err(msg) => {
            bridge.record(&tool, mutating, false, msg.clone());
            rpc_ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": msg }],
                    "isError": true,
                }),
            )
        }
    }
}

async fn execute_tool(
    state: &ApiState,
    tool: &str,
    args: &Value,
) -> Result<(String, Value), String> {
    let str_arg = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    match tool {
        "list_environments" => {
            let store = state.store.clone();
            let dirs = tokio::task::spawn_blocking(move || store.snapshot())
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            let list: Vec<Value> = dirs
                .iter()
                .map(|d| {
                    json!({
                        "id": d.environment.id,
                        "name": d.environment.name,
                        "slug": d.environment.slug,
                        "oidc": d.environment.settings.supports_oidc(),
                        "saml": d.environment.settings.supports_saml(),
                        "scim": d.environment.settings.scim_enabled,
                        "users": d.users.iter().filter(|u| !u.deleted).count(),
                        "groups": d.groups.iter().filter(|g| !g.deleted).count(),
                    })
                })
                .collect();
            Ok((
                format!("Listed {} environments", list.len()),
                json!({ "environments": list }),
            ))
        }
        "get_directory" => {
            let env_id = str_arg("environment_id");
            let store = state.store.clone();
            let dir = tokio::task::spawn_blocking(move || store.directory(&env_id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            Ok((
                format!(
                    "Read {} ({} users, {} groups)",
                    dir.environment.name,
                    dir.users.len(),
                    dir.groups.len()
                ),
                serde_json::to_value(&dir).unwrap_or(Value::Null),
            ))
        }
        "create_user" => {
            let env_id = str_arg("environment_id");
            let input = UserInput {
                given_name: str_arg("given_name"),
                family_name: str_arg("family_name"),
                email: str_arg("email"),
                username: str_arg("username"),
                active: args.get("active").and_then(Value::as_bool).unwrap_or(true),
                department: str_arg("department"),
                ..Default::default()
            };
            let store = state.store.clone();
            let user = tokio::task::spawn_blocking(move || store.create_user(&env_id, input))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            Ok((
                format!("Created user {}", user.fields.email),
                serde_json::to_value(&user).unwrap_or(Value::Null),
            ))
        }
        "update_user" => {
            let env_id = str_arg("environment_id");
            let user_id = str_arg("user_id");
            let patch = UserPatch {
                given_name: args
                    .get("given_name")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                family_name: args
                    .get("family_name")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                email: args.get("email").and_then(Value::as_str).map(str::to_owned),
                active: args.get("active").and_then(Value::as_bool),
                department: args
                    .get("department")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                ..Default::default()
            };
            let store = state.store.clone();
            let user =
                tokio::task::spawn_blocking(move || store.update_user(&env_id, &user_id, patch))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
            Ok((
                format!("Updated user {}", user.id),
                serde_json::to_value(&user).unwrap_or(Value::Null),
            ))
        }
        "delete_user" => {
            let env_id = str_arg("environment_id");
            let user_id = str_arg("user_id");
            let uid_c = user_id.clone();
            let store = state.store.clone();
            tokio::task::spawn_blocking(move || store.delete_user(&env_id, &user_id))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            Ok((format!("Deleted user {uid_c}"), json!({ "deleted": uid_c })))
        }
        "create_group" => {
            let env_id = str_arg("environment_id");
            let member_ids: Vec<String> = args
                .get("member_ids")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            let input = GroupInput {
                display_name: str_arg("display_name"),
                member_ids,
            };
            let store = state.store.clone();
            let group = tokio::task::spawn_blocking(move || store.create_group(&env_id, input))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            Ok((
                format!("Created group {}", group.fields.display_name),
                serde_json::to_value(&group).unwrap_or(Value::Null),
            ))
        }
        "get_traffic" => {
            let snap = state.diagnostics.snapshot().map_err(|e| e.to_string())?;
            Ok((
                format!("Read {} traffic entries", snap.entries.len()),
                serde_json::to_value(&snap).unwrap_or(Value::Null),
            ))
        }
        "inspect_artifact" => {
            let raw = str_arg("artifact");
            let extra = args.get("key").and_then(Value::as_str).map(str::to_owned);
            let store = state.store.clone();
            let report = tokio::task::spawn_blocking(move || {
                let trust = TrustContext::from_store(&store, extra.as_deref());
                inspect(&raw, &trust)
            })
            .await
            .map_err(|e| e.to_string())?;
            Ok((
                format!(
                    "Dissected {:?} ({} findings)",
                    report.artifact,
                    report.findings.len()
                ),
                serde_json::to_value(&report).unwrap_or(Value::Null),
            ))
        }
        "arm_fault" => {
            let env_id = str_arg("environment_id");
            let preset = str_arg("preset");
            let count = args.get("count").and_then(Value::as_i64).unwrap_or(1) as i32;
            let identity = state.identity.clone();
            let run = tokio::task::spawn_blocking(move || {
                identity.arm_resilience(&env_id, &preset, count)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("{}: {}", e.code, e.description))?;
            Ok((
                format!("Armed fault preset {}", run.name),
                serde_json::to_value(&run).unwrap_or(Value::Null),
            ))
        }
        "disarm_faults" => {
            let env_id = str_arg("environment_id");
            let identity = state.identity.clone();
            tokio::task::spawn_blocking(move || {
                identity.disarm_resilience(&env_id)?;
                identity.disarm_faults(&env_id)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("{}: {}", e.code, e.description))?;
            Ok(("Disarmed all faults".into(), json!({ "disarmed": true })))
        }
        "toggle_breakpoints" => {
            let enabled = args.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            state.identity.intercept().set_enabled(enabled);
            Ok((
                format!("Breakpoints enabled={enabled}"),
                json!({ "enabled": enabled }),
            ))
        }
        "emit_ssf_event" => {
            let env_id = str_arg("environment_id");
            let email = str_arg("email");
            let reason = str_arg("reason");
            let ev = match str_arg("event_type").as_str() {
                "account_disabled" => SsfEventType::AccountDisabled,
                "token_claims_change" => SsfEventType::TokenClaimsChange,
                "credential_change" => SsfEventType::CredentialChange,
                "assurance_level_change" => SsfEventType::AssuranceLevelChange,
                "credential_compromise" => SsfEventType::CredentialCompromise,
                _ => SsfEventType::SessionRevoked,
            };
            let store = state.store.clone();
            let ssf = state.identity.ssf();
            let host = state.host.clone();
            let rec = tokio::task::spawn_blocking(move || {
                let dir = store.directory(&env_id)?;
                let issuer = format!("http://{host}/oidc/{}", dir.environment.slug);
                ssf.emit(&store, &env_id, &issuer, ev, &email, &reason)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            Ok((
                format!(
                    "Emitted {} for {}",
                    rec.event_type.label(),
                    rec.subject_email
                ),
                serde_json::to_value(&rec).unwrap_or(Value::Null),
            ))
        }
        "run_conformance" => {
            let pack = match str_arg("pack").as_str() {
                "entra" | "entra-gallery" => ConformancePack::EntraGallery,
                "okta" | "okta-crud" => ConformancePack::OktaCrud,
                "oidc" | "oidc-saml-mcp" => ConformancePack::OidcSamlMcp,
                _ => ConformancePack::ScimCore,
            };
            let target = str_arg("target_url");
            let token = str_arg("bearer_token");
            let card = run_conformance_pack(pack, &target, &token, false)
                .await
                .map_err(|e| e.to_string())?;
            Ok((
                format!("Conformance {} grade {}", pack.slug(), card.grade),
                serde_json::to_value(&card).unwrap_or(Value::Null),
            ))
        }
        "run_security_gauntlet" => {
            let env_id = str_arg("environment_id");
            let base = format!("http://{}", state.host);
            let card = run_42_probe_security_gauntlet(&state.store, &env_id, &base, false)
                .await
                .map_err(|e| e.to_string())?;
            Ok((
                format!(
                    "42-Probe Security Gauntlet grade {} ({}%)",
                    card.grade, card.score_percent
                ),
                serde_json::to_value(&card).unwrap_or(Value::Null),
            ))
        }
        other => Err(format!("Unknown MCP tool `{other}`")),
    }
}
