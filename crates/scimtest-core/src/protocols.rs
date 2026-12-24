use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use rand::RngCore;
use rsa::{
    BigUint, RsaPublicKey,
    pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey},
    signature::Verifier,
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Error, Store, assurance::guarded_endpoint, model::Directory, signing::SigningKey};

pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const GRANT_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const TOKEN_TYPE_ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const TOKEN_TYPE_ID_JAG: &str = "urn:ietf:params:oauth:token-type:id-jag";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcrClient {
    pub client_id: String,
    pub environment_id: String,
    pub client_name: String,
    pub client_secret: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub origin: String,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct ParEntry {
    pub request_uri: String,
    pub environment_id: String,
    pub client_id: String,
    pub params: HashMap<String, String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceGrantStatus {
    Pending,
    SlowDown,
    Approved { user_id: String, user_label: String },
    Denied,
    Expired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceGrant {
    pub device_code: String,
    pub user_code: String,
    pub environment_id: String,
    pub env_slug: String,
    pub client_id: String,
    pub scope: String,
    pub resource: String,
    pub status: DeviceGrantStatus,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenExchangeRecord {
    pub id: String,
    pub environment_id: String,
    pub created_at: String,
    pub subject: String,
    pub actor_chain: Vec<String>,
    pub audience: String,
    pub issued_token_type: String,
    pub dpop_jkt: Option<String>,
    pub issued_jwt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopProof {
    pub jkt: String,
    pub jti: String,
    pub alg: String,
    pub htm: String,
    pub htu: String,
    pub ath: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpProbeCheck {
    pub name: String,
    pub status: String, // "pass" | "warn" | "fail"
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpProbeReport {
    pub target_url: String,
    pub probed_at: String,
    pub www_authenticate: Option<String>,
    pub protected_resource_metadata_url: Option<String>,
    pub authorization_server: Option<String>,
    pub checks: Vec<McpProbeCheck>,
}

#[derive(Default)]
struct ProtocolMemory {
    pars: HashMap<String, ParEntry>,
    device_grants: HashMap<String, DeviceGrant>, // keyed by device_code
    dpop_jtis: HashMap<String, DateTime<Utc>>,
    exchanges: Vec<TokenExchangeRecord>,
}

#[derive(Clone, Default)]
pub struct ProtocolRuntime(Arc<Mutex<ProtocolMemory>>);

impl ProtocolRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    fn random_b64(bytes: usize) -> String {
        let mut buf = vec![0u8; bytes];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        URL_SAFE_NO_PAD.encode(buf)
    }

    fn random_user_code() -> String {
        const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ23456789";
        let mut raw = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let chars: Vec<char> = raw
            .iter()
            .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
            .collect();
        format!(
            "{}{}{}{}-{}{}{}{}",
            chars[0], chars[1], chars[2], chars[3], chars[4], chars[5], chars[6], chars[7]
        )
    }

    pub fn store_par(
        &self,
        environment_id: &str,
        client_id: &str,
        params: HashMap<String, String>,
    ) -> ParEntry {
        let request_uri = format!("urn:ietf:params:oauth:request_uri:{}", Self::random_b64(24));
        let entry = ParEntry {
            request_uri: request_uri.clone(),
            environment_id: environment_id.to_owned(),
            client_id: client_id.to_owned(),
            params,
            expires_at: Utc::now() + chrono::Duration::seconds(90),
        };
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Utc::now();
        guard.pars.retain(|_, v| v.expires_at > now);
        crate::oidc::Memory::evict_oldest(&mut guard.pars, 1000, |v| v.expires_at);
        guard.pars.insert(request_uri, entry.clone());
        entry
    }

    pub fn take_par(
        &self,
        environment_id: &str,
        request_uri: &str,
        client_id: &str,
    ) -> Result<ParEntry, &'static str> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard
            .pars
            .get(request_uri)
            .filter(|entry| entry.environment_id == environment_id && entry.expires_at > Utc::now())
            .ok_or("invalid_request_uri")?;
        if entry.client_id != client_id {
            return Err("invalid_request");
        }
        guard.pars.remove(request_uri).ok_or("invalid_request_uri")
    }

    pub fn start_device_grant(
        &self,
        environment_id: &str,
        env_slug: &str,
        client_id: &str,
        scope: &str,
        resource: &str,
    ) -> DeviceGrant {
        let device_code = Self::random_b64(32);
        let user_code = Self::random_user_code();
        let now = Utc::now();
        let grant = DeviceGrant {
            device_code: device_code.clone(),
            user_code,
            environment_id: environment_id.to_owned(),
            env_slug: env_slug.to_owned(),
            client_id: client_id.to_owned(),
            scope: if scope.trim().is_empty() {
                "openid profile email".into()
            } else {
                scope.trim().to_owned()
            },
            resource: resource.trim().to_owned(),
            status: DeviceGrantStatus::Pending,
            created_at: now,
            expires_at: now + chrono::Duration::seconds(600),
        };
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.device_grants.retain(|_, v| v.expires_at > now);
        crate::oidc::Memory::evict_oldest(&mut guard.device_grants, 1000, |v| v.expires_at);
        guard.device_grants.insert(device_code, grant.clone());
        grant
    }

    pub fn device_grants(&self, env_id: Option<&str>) -> Vec<DeviceGrant> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<DeviceGrant> = guard
            .device_grants
            .values()
            .filter(|g| env_id.is_none_or(|id| g.environment_id == id))
            .cloned()
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        list
    }

    pub fn set_device_status(&self, user_code: &str, status: DeviceGrantStatus) -> bool {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for grant in guard.device_grants.values_mut() {
            if grant.user_code.eq_ignore_ascii_case(user_code) {
                grant.status = status;
                return true;
            }
        }
        false
    }

    pub fn poll_device_grant(
        &self,
        environment_id: &str,
        device_code: &str,
        client_id: &str,
    ) -> Result<DeviceGrant, &'static str> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(grant) = guard.device_grants.get_mut(device_code) else {
            return Err("invalid_grant");
        };
        if grant.environment_id != environment_id || grant.client_id != client_id {
            return Err("invalid_grant");
        }
        if grant.expires_at <= Utc::now() {
            grant.status = DeviceGrantStatus::Expired;
            return Err("expired_token");
        }
        match grant.status.clone() {
            DeviceGrantStatus::Pending => Err("authorization_pending"),
            DeviceGrantStatus::SlowDown => {
                grant.status = DeviceGrantStatus::Pending;
                Err("slow_down")
            }
            DeviceGrantStatus::Denied => {
                guard.device_grants.remove(device_code);
                Err("access_denied")
            }
            DeviceGrantStatus::Expired => {
                guard.device_grants.remove(device_code);
                Err("expired_token")
            }
            DeviceGrantStatus::Approved { .. } => {
                let consumed = guard.device_grants.remove(device_code).unwrap();
                Ok(consumed)
            }
        }
    }

    pub fn check_and_record_dpop_jti(&self, jti: &str) -> bool {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Utc::now();
        let entries = &mut guard.dpop_jtis;
        entries.retain(|_, expires| *expires > now);
        if entries.contains_key(jti) {
            return false;
        }
        if entries.len() >= 10_000
            && let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, expires)| **expires)
                .map(|(key, _)| key.clone())
        {
            entries.remove(&oldest);
        }
        entries.insert(jti.to_owned(), now + chrono::Duration::seconds(600));
        true
    }

    pub fn record_exchange(&self, rec: TokenExchangeRecord) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.exchanges.insert(0, rec);
        if guard.exchanges.len() > 50 {
            guard.exchanges.truncate(50);
        }
    }

    pub fn exchanges(&self, env_id: Option<&str>) -> Vec<TokenExchangeRecord> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .exchanges
            .iter()
            .filter(|e| env_id.is_none_or(|id| e.environment_id == id))
            .cloned()
            .collect()
    }
}

/// Validates an RFC 9449 DPoP proof JWT (`typ: dpop+jwt`, RS256 or EdDSA, replay-checked).
pub fn verify_dpop_proof(
    runtime: &ProtocolRuntime,
    proof_jwt: &str,
    expected_method: &str,
    expected_htu: &str,
) -> Result<DpopProof, String> {
    let parts: Vec<&str> = proof_jwt.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("DPoP proof must be a 3-segment compact JWS".into());
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| "Invalid base64url in DPoP header".to_owned())?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| "Invalid base64url in DPoP payload".to_owned())?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| "Invalid base64url in DPoP signature".to_owned())?;

    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| "Invalid JSON in DPoP header".to_owned())?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| "Invalid JSON in DPoP payload".to_owned())?;

    let typ = header.get("typ").and_then(Value::as_str).unwrap_or("");
    if !typ.eq_ignore_ascii_case("dpop+jwt") {
        return Err(format!(
            "DPoP header `typ` must be `dpop+jwt` (got `{typ}`)"
        ));
    }
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let jwk = header
        .get("jwk")
        .and_then(Value::as_object)
        .ok_or_else(|| "DPoP header missing embedded public `jwk`".to_owned())?;
    if jwk.contains_key("d") || jwk.contains_key("p") || jwk.contains_key("q") {
        return Err("DPoP header `jwk` MUST NOT contain private key material".into());
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let jkt = match alg.as_str() {
        "RS256" => {
            let n_b64 = jwk
                .get("n")
                .and_then(Value::as_str)
                .ok_or("DPoP RSA JWK missing `n`")?;
            let e_b64 = jwk
                .get("e")
                .and_then(Value::as_str)
                .ok_or("DPoP RSA JWK missing `e`")?;
            let n = BigUint::from_bytes_be(
                &URL_SAFE_NO_PAD
                    .decode(n_b64)
                    .map_err(|_| "Invalid RSA `n`")?,
            );
            let e = BigUint::from_bytes_be(
                &URL_SAFE_NO_PAD
                    .decode(e_b64)
                    .map_err(|_| "Invalid RSA `e`")?,
            );
            let pub_key =
                RsaPublicKey::new(n, e).map_err(|err| format!("Invalid RSA JWK: {err}"))?;
            let verifying = RsaVerifyingKey::<Sha256>::new(pub_key);
            let sig = RsaSignature::try_from(sig_bytes.as_slice())
                .map_err(|_| "Invalid RS256 signature length")?;
            verifying
                .verify(signing_input.as_bytes(), &sig)
                .map_err(|_| "DPoP RS256 signature verification failed")?;
            // RFC 7638 canonical RSA thumbprint: {"e":"...","kty":"RSA","n":"..."}
            let thumb_json = format!(r#"{{"e":"{e_b64}","kty":"RSA","n":"{n_b64}"}}"#);
            URL_SAFE_NO_PAD.encode(Sha256::digest(thumb_json.as_bytes()))
        }
        "EdDSA" => {
            let crv = jwk.get("crv").and_then(Value::as_str).unwrap_or("");
            if crv != "Ed25519" {
                return Err(format!("Unsupported OKP curve `{crv}` in DPoP JWK"));
            }
            let x_b64 = jwk
                .get("x")
                .and_then(Value::as_str)
                .ok_or("DPoP Ed25519 JWK missing `x`")?;
            let x_bytes = URL_SAFE_NO_PAD
                .decode(x_b64)
                .map_err(|_| "Invalid Ed25519 `x`")?;
            let key_arr: [u8; 32] = x_bytes
                .try_into()
                .map_err(|_| "Ed25519 `x` must be 32 bytes")?;
            let verifying =
                EdVerifyingKey::from_bytes(&key_arr).map_err(|_| "Invalid Ed25519 public key")?;
            let sig = EdSignature::from_slice(&sig_bytes)
                .map_err(|_| "Invalid EdDSA signature length")?;
            verifying
                .verify(signing_input.as_bytes(), &sig)
                .map_err(|_| "DPoP EdDSA signature verification failed")?;
            // RFC 7638 canonical OKP thumbprint: {"crv":"Ed25519","kty":"OKP","x":"..."}
            let thumb_json = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64}"}}"#);
            URL_SAFE_NO_PAD.encode(Sha256::digest(thumb_json.as_bytes()))
        }
        other => {
            return Err(format!(
                "Unsupported DPoP signing algorithm `{other}` (use RS256 or EdDSA)"
            ));
        }
    };

    let htm = payload
        .get("htm")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if !htm.eq_ignore_ascii_case(expected_method) {
        return Err(format!(
            "DPoP `htm` mismatch (expected `{expected_method}`, got `{htm}`)"
        ));
    }
    let htu = payload
        .get("htu")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let norm_actual = htu.split('?').next().unwrap_or("").trim_end_matches('/');
    let norm_expected = expected_htu
        .split('?')
        .next()
        .unwrap_or("")
        .trim_end_matches('/');
    if !norm_expected.is_empty() && !norm_actual.eq_ignore_ascii_case(norm_expected) {
        return Err(format!(
            "DPoP `htu` mismatch (expected `{norm_expected}`, got `{norm_actual}`)"
        ));
    }
    let jti = payload
        .get("jti")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("DPoP payload missing `jti`")?
        .to_owned();
    let iat = payload
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or("DPoP payload missing numeric `iat`")?;
    let skew = Utc::now().timestamp().abs_diff(iat);
    if skew > 300 {
        return Err(format!("DPoP `iat` clock skew too large ({skew}s > 300s)"));
    }
    if !runtime.check_and_record_dpop_jti(&jti) {
        return Err("DPoP `jti` replay detected".into());
    }

    Ok(DpopProof {
        jkt,
        jti,
        alg,
        htm,
        htu,
        ath: payload["ath"].as_str().map(str::to_owned),
    })
}

/// Decodes unverified JWT claims (payload JSON) for RFC 8693 subject/actor inspection.
pub fn decode_jwt_payload(jwt: &str) -> Option<Value> {
    let parts: Vec<&str> = jwt.trim().split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(parts[1]).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Flattens a recursive RFC 8693 `act` claim chain into an ordered list of actor subjects.
pub fn flatten_act_chain(act: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = act;
    let mut depth = 0;
    while let Some(Value::Object(map)) = current {
        if depth > 16 {
            break;
        }
        if let Some(sub) = map.get("sub").and_then(Value::as_str) {
            out.push(sub.to_owned());
        }
        current = map.get("act");
        depth += 1;
    }
    out
}

/// Builds a signed RS256 JWT with custom `typ` (e.g. `at+jwt`, `oauth-id-jag+jwt`, `secevent+jwt`).
pub fn sign_typed_jwt(key: &SigningKey, typ: &str, claims: &Value) -> Result<String, Error> {
    key.sign_jwt(claims, typ)
}

/// Builds a client's RFC 9449 DPoP proof JWT using an RSA `SigningKey` (useful for tests & desktop probes).
pub fn mint_dpop_proof(key: &SigningKey, method: &str, url: &str) -> Result<String, Error> {
    mint_dpop_proof_with_ath(key, method, url, None)
}

pub fn mint_dpop_proof_with_ath(
    key: &SigningKey,
    method: &str,
    url: &str,
    access_token: Option<&str>,
) -> Result<String, Error> {
    let jwk = key.jwk();
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "RS256",
        "jwk": {
            "kty": "RSA",
            "n": jwk["n"],
            "e": jwk["e"],
        },
    });
    let mut payload = json!({
        "jti": format!("dpop_{}", uuid::Uuid::new_v4().simple()),
        "htm": method.to_ascii_uppercase(),
        "htu": url.split('?').next().unwrap_or(url),
        "iat": Utc::now().timestamp(),
    });
    if let Some(token) = access_token {
        payload["ath"] = json!(URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes())));
    }
    key.sign_jwt_with_header(&payload, &header)
}

pub fn cimd_document(dir: &Directory, base_url: &str) -> Value {
    let base = base_url.trim_end_matches('/');
    let slug = &dir.environment.slug;
    let client_id = format!("{base}/oidc/{slug}/cimd.json");
    let mut redirects = dir.environment.settings.oidc_redirect_uris.clone();
    if redirects.is_empty() {
        redirects.push(format!("{base}/rp/{slug}/oidc/callback"));
    }
    json!({
        "client_id": client_id,
        "client_name": format!("{} (scimtest CIMD)", dir.environment.name),
        "redirect_uris": redirects,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    })
}

pub fn protected_resource_metadata(dir: &Directory, base_url: &str) -> Value {
    let base = base_url.trim_end_matches('/');
    let slug = &dir.environment.slug;
    let issuer = format!("{base}/oidc/{slug}");
    json!({
        "resource": format!("{issuer}/mcp"),
        "authorization_servers": [issuer],
        "scopes_supported": ["openid", "profile", "email", "mcp:tools", "mcp:resources"],
        "bearer_methods_supported": ["header"],
        "resource_name": format!("{} MCP Resource", dir.environment.name),
    })
}

// Both the challenge and the resource metadata can point to a different host.
async fn fetch_mcp_metadata(url: &str) -> Result<reqwest::Response, String> {
    let (client, endpoint) = guarded_endpoint(url, true)
        .await
        .map_err(|err| err.to_string())?;
    client
        .get(endpoint)
        .send()
        .await
        .map_err(|err| err.to_string())
}

/// Interactive MCP OAuth Server Probe: checks `401 WWW-Authenticate`, RFC 9728 PRM,
/// RFC 8414 / OIDC AS metadata, PKCE S256, DCR, and CIMD support.
pub async fn probe_mcp_server(target_url: &str) -> Result<McpProbeReport, Error> {
    let trimmed = target_url.trim();
    if trimmed.is_empty() {
        return Err(Error::Validation("MCP server URL is required".into()));
    }
    let (client, target) = guarded_endpoint(trimmed, true).await?;

    let mut checks = Vec::new();
    let mut www_authenticate = None;
    let mut prm_url: Option<String> = None;
    let mut auth_server: Option<String> = None;

    // 1. Unauthenticated MCP initialize probe
    let init_resp = client
        .post(target.clone())
        .header("accept", "application/json, text/event-stream")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "scimtest-mcp-probe", "version": "1.0" }
            }
        }))
        .send()
        .await;

    match init_resp {
        Ok(resp) => {
            let status = resp.status().as_u16();
            if status == 401 {
                let hdr = resp
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                www_authenticate = hdr.clone();
                if let Some(ref h) = hdr {
                    if let Some(extracted) = extract_quoted_param(h, "resource_metadata") {
                        prm_url = Some(extracted.clone());
                        checks.push(McpProbeCheck {
                            name: "401 WWW-Authenticate".into(),
                            status: "pass".into(),
                            detail: format!("Returned 401 with resource_metadata={extracted}"),
                        });
                    } else {
                        checks.push(McpProbeCheck {
                            name: "401 WWW-Authenticate".into(),
                            status: "warn".into(),
                            detail: format!(
                                "Returned 401 ({h}), but missing RFC 9728 resource_metadata parameter"
                            ),
                        });
                    }
                } else {
                    checks.push(McpProbeCheck {
                        name: "401 WWW-Authenticate".into(),
                        status: "fail".into(),
                        detail: "Returned 401 without WWW-Authenticate header".into(),
                    });
                }
            } else {
                checks.push(McpProbeCheck {
                    name: "Unauthenticated Access".into(),
                    status: "warn".into(),
                    detail: format!(
                        "Endpoint returned HTTP {status} (expected 401 Unauthorized for OAuth-protected MCP)"
                    ),
                });
            }
        }
        Err(err) => {
            checks.push(McpProbeCheck {
                name: "MCP Connectivity".into(),
                status: "fail".into(),
                detail: format!("Request failed: {err}"),
            });
        }
    }

    // 2. RFC 9728 Protected Resource Metadata discovery
    let url = prm_url.clone().unwrap_or_else(|| {
        format!(
            "{}://{}/.well-known/oauth-protected-resource{}",
            target.scheme(),
            target.authority(),
            if target.path() == "/" {
                ""
            } else {
                target.path()
            }
        )
    });
    match fetch_mcp_metadata(&url).await {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(json_body) = resp.json::<Value>().await {
                prm_url = Some(url);
                let as_list = json_body
                    .get("authorization_servers")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if let Some(first_as) = as_list.first().and_then(Value::as_str) {
                    auth_server = Some(first_as.to_owned());
                    checks.push(McpProbeCheck {
                        name: "RFC 9728 Protected Resource Metadata".into(),
                        status: "pass".into(),
                        detail: format!("Found authorization_servers[0] = {first_as}"),
                    });
                } else {
                    checks.push(McpProbeCheck {
                        name: "RFC 9728 Protected Resource Metadata".into(),
                        status: "fail".into(),
                        detail: "PRM JSON missing `authorization_servers` array".into(),
                    });
                }
            }
        }
        Ok(resp) => {
            checks.push(McpProbeCheck {
                name: "RFC 9728 Protected Resource Metadata".into(),
                status: "fail".into(),
                detail: format!("GET {url} returned HTTP {}", resp.status().as_u16()),
            });
        }
        Err(err) => {
            checks.push(McpProbeCheck {
                name: "RFC 9728 Protected Resource Metadata".into(),
                status: "fail".into(),
                detail: format!("GET {url} failed: {err}"),
            });
        }
    }
    // 3. RFC 8414 / OIDC AS Metadata probe
    if let Some(ref issuer) = auth_server {
        let base = issuer.trim_end_matches('/');
        let mut meta_val = None;
        let mut discovery_error = None;
        for suffix in [
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        ] {
            let meta_url = format!("{base}{suffix}");
            let resp = match fetch_mcp_metadata(&meta_url).await {
                Ok(resp) => resp,
                Err(err) => {
                    discovery_error = Some(err);
                    continue;
                }
            };
            if resp.status().is_success()
                && let Ok(v) = resp.json::<Value>().await
            {
                meta_val = Some((meta_url, v));
                break;
            }
        }
        if let Some((meta_url, meta)) = meta_val {
            checks.push(McpProbeCheck {
                name: "Authorization Server Discovery".into(),
                status: "pass".into(),
                detail: format!("Fetched metadata from {meta_url}"),
            });
            let pkce_s256 = meta
                .get("code_challenge_methods_supported")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("S256")));
            checks.push(McpProbeCheck {
                name: "PKCE S256 Requirement".into(),
                status: if pkce_s256 { "pass" } else { "fail" }.into(),
                detail: if pkce_s256 {
                    "AS advertises code_challenge_methods_supported: S256".into()
                } else {
                    "AS metadata missing S256 PKCE support (required by MCP OAuth 2.1)".into()
                },
            });
            let has_dcr = meta
                .get("registration_endpoint")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            let has_cimd = meta
                .get("client_id_metadata_document_supported")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            checks.push(McpProbeCheck {
                name: "Client Registration (DCR / CIMD)".into(),
                status: if has_dcr || has_cimd { "pass" } else { "warn" }.into(),
                detail: format!("DCR={}, CIMD={}", has_dcr, has_cimd),
            });
        } else {
            checks.push(McpProbeCheck {
                name: "Authorization Server Discovery".into(),
                status: "fail".into(),
                detail: discovery_error.unwrap_or_else(|| {
                    format!("Could not fetch RFC 8414 or OIDC discovery metadata from {base}")
                }),
            });
        }
    }

    Ok(McpProbeReport {
        target_url: trimmed.to_owned(),
        probed_at: Utc::now().to_rfc3339(),
        www_authenticate,
        protected_resource_metadata_url: prm_url,
        authorization_server: auth_server,
        checks,
    })
}

fn extract_quoted_param(header_val: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let start = header_val.find(&needle)? + needle.len();
    let rest = &header_val[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

impl Store {
    pub fn dcr_clients(&self, env_id: &str) -> Result<Vec<DcrClient>, Error> {
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            "SELECT client_id, environment_id, client_name, client_secret, redirect_uris,
                    grant_types, token_endpoint_auth_method, origin, created_at
             FROM dcr_clients WHERE environment_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([env_id], |row| {
                let redirects_raw: String = row.get(4)?;
                let grants_raw: String = row.get(5)?;
                Ok(DcrClient {
                    client_id: row.get(0)?,
                    environment_id: row.get(1)?,
                    client_name: row.get(2)?,
                    client_secret: row.get(3)?,
                    redirect_uris: serde_json::from_str(&redirects_raw).unwrap_or_default(),
                    grant_types: serde_json::from_str(&grants_raw).unwrap_or_default(),
                    token_endpoint_auth_method: row.get(6)?,
                    origin: row.get(7)?,
                    created_at: row.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn find_dcr_client(
        &self,
        env_id: &str,
        client_id: &str,
    ) -> Result<Option<DcrClient>, Error> {
        let conn = self.connection()?;
        let row = conn
            .query_row(
                "SELECT client_id, environment_id, client_name, client_secret, redirect_uris,
                        grant_types, token_endpoint_auth_method, origin, created_at
                 FROM dcr_clients WHERE environment_id = ?1 AND client_id = ?2",
                params![env_id, client_id],
                |row| {
                    let redirects_raw: String = row.get(4)?;
                    let grants_raw: String = row.get(5)?;
                    Ok(DcrClient {
                        client_id: row.get(0)?,
                        environment_id: row.get(1)?,
                        client_name: row.get(2)?,
                        client_secret: row.get(3)?,
                        redirect_uris: serde_json::from_str(&redirects_raw).unwrap_or_default(),
                        grant_types: serde_json::from_str(&grants_raw).unwrap_or_default(),
                        token_endpoint_auth_method: row.get(6)?,
                        origin: row.get(7)?,
                        created_at: row.get(8)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn register_dcr_client(
        &self,
        env_id: &str,
        client_name: &str,
        redirect_uris: Vec<String>,
        grant_types: Vec<String>,
        token_endpoint_auth_method: &str,
    ) -> Result<DcrClient, Error> {
        self.directory(env_id)?;
        let client_id = format!("dcr_{}", uuid::Uuid::new_v4().simple());
        if client_name.len() > 256 || client_name.bytes().any(|b| b.is_ascii_control()) {
            return Err(Error::Validation("invalid client_name".into()));
        }
        if redirect_uris.len() > 20
            || redirect_uris.iter().any(|uri| {
                uri.len() > 2048
                    || uri.bytes().any(|b| b.is_ascii_control())
                    || !url::Url::parse(uri).is_ok_and(|url| {
                        matches!(url.scheme(), "http" | "https")
                            && url.host_str().is_some_and(|host| !host.is_empty())
                            && url.fragment().is_none()
                            && url.username().is_empty()
                            && url.password().is_none()
                    })
            })
        {
            return Err(Error::Validation("invalid redirect_uris".into()));
        }
        if grant_types.iter().any(|grant| {
            !matches!(
                grant.as_str(),
                "authorization_code"
                    | "refresh_token"
                    | "client_credentials"
                    | GRANT_DEVICE_CODE
                    | GRANT_TOKEN_EXCHANGE
            )
        }) {
            return Err(Error::Validation("unsupported grant_types".into()));
        }
        let auth_method = match token_endpoint_auth_method {
            "" => "none",
            "none" | "client_secret_basic" | "client_secret_post" => token_endpoint_auth_method,
            _ => {
                return Err(Error::Validation(
                    "unsupported token_endpoint_auth_method".into(),
                ));
            }
        };
        let client_secret = if auth_method == "none" {
            String::new()
        } else {
            format!("dcr_sec_{}", uuid::Uuid::new_v4().simple())
        };
        let grants = if grant_types.is_empty() {
            vec!["authorization_code".into(), "refresh_token".into()]
        } else {
            grant_types
        };
        let record = DcrClient {
            client_id: client_id.clone(),
            environment_id: env_id.to_owned(),
            client_name: if client_name.trim().is_empty() {
                "Dynamic MCP Client".into()
            } else {
                client_name.trim().to_owned()
            },
            client_secret,
            redirect_uris,
            grant_types: grants,
            token_endpoint_auth_method: auth_method.to_owned(),
            origin: "dcr".into(),
            created_at: Utc::now().to_rfc3339(),
        };
        let conn = self.connection()?;
        let inserted = conn.execute(
            "INSERT INTO dcr_clients (
                client_id, environment_id, client_name, client_secret, redirect_uris,
                grant_types, token_endpoint_auth_method, origin, created_at
            ) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
            WHERE (SELECT count(*) FROM dcr_clients WHERE environment_id = ?2) < 50",
            params![
                record.client_id,
                record.environment_id,
                record.client_name,
                record.client_secret,
                serde_json::to_string(&record.redirect_uris)?,
                serde_json::to_string(&record.grant_types)?,
                record.token_endpoint_auth_method,
                record.origin,
                record.created_at,
            ],
        )?;
        if inserted == 0 {
            return Err(Error::Validation("dynamic client limit reached".into()));
        }
        drop(conn);
        self.changed();
        Ok(record)
    }

    pub fn delete_dcr_client(&self, client_id: &str) -> Result<(), Error> {
        let conn = self.connection()?;
        conn.execute("DELETE FROM dcr_clients WHERE client_id = ?1", [client_id])?;
        drop(conn);
        self.changed();
        Ok(())
    }
}

/// Ensures `STANDARD` base64 import stays cleanly available if needed for PEM helpers.
#[allow(dead_code)]
fn _keep_standard_engine() {
    let _ = STANDARD;
}
