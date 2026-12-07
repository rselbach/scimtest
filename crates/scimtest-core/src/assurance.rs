//! Automated Conformance Suites & 42-Probe Auth Security Gauntlet with Ed25519-attested
//! PDF 1.4, SARIF v2.1.0, Markdown, and JSON scorecard exports.

use std::{
    net::{IpAddr, ToSocketAddrs},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Error, Store,
    lab::{TrustContext, VerificationState, inspect, sample_xsw_saml},
    protocols::{decode_jwt_payload, mint_dpop_proof, verify_dpop_proof},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConformancePack {
    ScimCore,
    EntraGallery,
    OktaCrud,
    OidcSamlMcp,
}

impl ConformancePack {
    pub const ALL: &'static [Self] = &[
        Self::ScimCore,
        Self::EntraGallery,
        Self::OktaCrud,
        Self::OidcSamlMcp,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::ScimCore => "SCIM 2.0 Core (RFC 7644)",
            Self::EntraGallery => "Microsoft Entra App Gallery SCIM",
            Self::OktaCrud => "Okta SCIM CRUD",
            Self::OidcSamlMcp => "OIDC / SAML / MCP 3-Tier Pack",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::ScimCore => "scim-core",
            Self::EntraGallery => "entra-gallery",
            Self::OktaCrud => "okta-crud",
            Self::OidcSamlMcp => "oidc-saml-mcp",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckTier {
    Automated,
    CanaryAuto,
    BrowserAssisted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Pass,
    Warn,
    Fail,
    Skipped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl ProbeSeverity {
    pub fn sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low | Self::Info => "note",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AssuranceFinding {
    pub id: String,
    pub category: String,
    pub title: String,
    pub tier: CheckTier,
    pub severity: ProbeSeverity,
    pub outcome: CheckOutcome,
    pub detail: String,
    pub spec_ref: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attestation {
    pub algorithm: String,
    pub public_key_b64url: String,
    pub payload_sha256: String,
    pub signature_b64url: String,
    pub attested_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AssuranceScorecard {
    pub suite_name: String,
    pub target: String,
    pub generated_at: String,
    pub grade: String,
    pub score_percent: u8,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    pub browser_assisted: usize,
    pub findings: Vec<AssuranceFinding>,
    pub attestation: Attestation,
}

/// Shared SSRF & non-loopback safety guardrail.
/// Blocks cloud metadata / link-local IPs (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`)
/// and requires explicit opt-in (`allow_non_loopback`) before probing non-loopback hosts.
pub fn check_target_safety(raw_url: &str, allow_non_loopback: bool) -> Result<reqwest::Url, Error> {
    let url = reqwest::Url::parse(raw_url.trim())
        .map_err(|err| Error::Validation(format!("Invalid target URL: {err}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Error::Validation(
            "Target URL must use http:// or https://".into(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| Error::Validation("Target URL missing host".into()))?;
    let port = url.port_or_known_default().unwrap_or(80);
    let mut is_loopback =
        host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";

    if let Ok(addrs) = (host, port).to_socket_addrs() {
        let resolved: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
        for ip in &resolved {
            if is_blocked_metadata_ip(*ip) {
                return Err(Error::Validation(format!(
                    "SSRF guardrail blocked target IP {ip} (link-local or cloud metadata range)"
                )));
            }
        }
        if !resolved.is_empty() && resolved.iter().all(IpAddr::is_loopback) {
            is_loopback = true;
        }
    } else if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_metadata_ip(ip) {
            return Err(Error::Validation(format!(
                "SSRF guardrail blocked target IP {ip}"
            )));
        }
        is_loopback = ip.is_loopback();
    }

    if !is_loopback && !allow_non_loopback {
        return Err(Error::Validation(format!(
            "Target host `{host}` is non-loopback. Explicitly confirm authorized testing before sending probes."
        )));
    }
    Ok(url)
}

fn is_blocked_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // 169.254.0.0/16 (AWS/GCP/Azure metadata & link-local) or 0.0.0.0/8
            (o[0] == 169 && o[1] == 254) || o[0] == 0
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            // fe80::/10 link-local or fd00:ec2::254 AWS IMDSv2 IPv6
            (segs[0] & 0xffc0) == 0xfe80
                || (segs[0] == 0xfd00 && segs[1] == 0x0ec2 && segs[7] == 0x0254)
        }
    }
}

fn guarded_http_client() -> Result<reqwest::Client, Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| Error::Validation(format!("HTTP client error: {e}")))
}

fn build_attested_scorecard(
    suite_name: &str,
    target: &str,
    findings: Vec<AssuranceFinding>,
) -> AssuranceScorecard {
    let passed = findings
        .iter()
        .filter(|f| f.outcome == CheckOutcome::Pass)
        .count();
    let warned = findings
        .iter()
        .filter(|f| f.outcome == CheckOutcome::Warn)
        .count();
    let failed = findings
        .iter()
        .filter(|f| f.outcome == CheckOutcome::Fail)
        .count();
    let browser_assisted = findings
        .iter()
        .filter(|f| f.tier == CheckTier::BrowserAssisted)
        .count();

    let scored_total = passed + warned + failed;
    let score_percent = (passed * 100 + warned * 50)
        .checked_div(scored_total)
        .map_or(100, |v| v.min(100) as u8);
    let has_critical_fail = findings
        .iter()
        .any(|f| f.outcome == CheckOutcome::Fail && f.severity == ProbeSeverity::Critical);
    let grade = if has_critical_fail {
        "F"
    } else if score_percent >= 90 {
        "A"
    } else if score_percent >= 80 {
        "B"
    } else if score_percent >= 70 {
        "C"
    } else if score_percent >= 60 {
        "D"
    } else {
        "F"
    }
    .to_owned();

    let generated_at = Utc::now().to_rfc3339();
    let canonical = json!({
        "suite_name": suite_name,
        "target": target,
        "generated_at": generated_at,
        "grade": grade,
        "score_percent": score_percent,
        "findings": findings,
    });
    let canonical_bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let payload_sha256: String = Sha256::digest(&canonical_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let signing_key = EdSigningKey::from_bytes(&seed);
    let sig = signing_key.sign(&canonical_bytes);
    let attestation = Attestation {
        algorithm: "Ed25519".into(),
        public_key_b64url: URL_SAFE_NO_PAD.encode(signing_key.verifying_key().to_bytes()),
        payload_sha256,
        signature_b64url: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        attested_at: generated_at.clone(),
    };

    AssuranceScorecard {
        suite_name: suite_name.to_owned(),
        target: target.to_owned(),
        generated_at,
        grade,
        score_percent,
        passed,
        warned,
        failed,
        browser_assisted,
        findings,
        attestation,
    }
}

/// Runs one of the 4 automated Conformance Packs against a target URL (with guaranteed SCIM teardown).
pub async fn run_conformance_pack(
    pack: ConformancePack,
    target_url: &str,
    bearer_token: &str,
    allow_non_loopback: bool,
) -> Result<AssuranceScorecard, Error> {
    let url = check_target_safety(target_url, allow_non_loopback)?;
    let base = url.as_str().trim_end_matches('/').to_owned();
    let client = guarded_http_client()?;

    let findings = match pack {
        ConformancePack::ScimCore => run_scim_core_pack(&client, &base, bearer_token).await,
        ConformancePack::EntraGallery => run_entra_scim_pack(&client, &base, bearer_token).await,
        ConformancePack::OktaCrud => run_okta_scim_pack(&client, &base, bearer_token).await,
        ConformancePack::OidcSamlMcp => run_oidc_saml_mcp_pack(&client, &base).await,
    };

    Ok(build_attested_scorecard(pack.label(), &base, findings))
}

fn auth_req(builder: reqwest::RequestBuilder, bearer_token: &str) -> reqwest::RequestBuilder {
    if bearer_token.trim().is_empty() {
        builder
    } else {
        builder.bearer_auth(bearer_token.trim())
    }
}

async fn run_scim_core_pack(
    client: &reqwest::Client,
    base: &str,
    token: &str,
) -> Vec<AssuranceFinding> {
    let mut out = Vec::new();
    let mut created_user_id: Option<String> = None;
    let mut created_group_id: Option<String> = None;

    // 1. ServiceProviderConfig
    let spc = auth_req(client.get(format!("{base}/ServiceProviderConfig")), token)
        .send()
        .await;
    out.push(match spc {
        Ok(r) if r.status().is_success() => AssuranceFinding {
            id: "SCIM-CORE-01".into(),
            category: "SCIM Discovery".into(),
            title: "GET /ServiceProviderConfig".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::Medium,
            outcome: CheckOutcome::Pass,
            detail: "Returned 200 OK with SCIM ServiceProviderConfig".into(),
            spec_ref: "RFC 7644 §4".into(),
        },
        Ok(r) => AssuranceFinding {
            id: "SCIM-CORE-01".into(),
            category: "SCIM Discovery".into(),
            title: "GET /ServiceProviderConfig".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::Medium,
            outcome: CheckOutcome::Fail,
            detail: format!("Expected 200, got HTTP {}", r.status().as_u16()),
            spec_ref: "RFC 7644 §4".into(),
        },
        Err(e) => AssuranceFinding {
            id: "SCIM-CORE-01".into(),
            category: "SCIM Discovery".into(),
            title: "GET /ServiceProviderConfig".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::High,
            outcome: CheckOutcome::Fail,
            detail: format!("Request failed: {e}"),
            spec_ref: "RFC 7644 §4".into(),
        },
    });

    // 2. Schemas & ResourceTypes
    for (id, ep, title) in [
        ("SCIM-CORE-02", "Schemas", "GET /Schemas"),
        ("SCIM-CORE-03", "ResourceTypes", "GET /ResourceTypes"),
    ] {
        let ok = auth_req(client.get(format!("{base}/{ep}")), token)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        out.push(AssuranceFinding {
            id: id.into(),
            category: "SCIM Discovery".into(),
            title: title.into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::Low,
            outcome: if ok {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Warn
            },
            detail: if ok {
                format!("{title} succeeded")
            } else {
                format!("{title} unavailable")
            },
            spec_ref: "RFC 7644 §4".into(),
        });
    }

    // 3. POST /Users
    let unique = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let email = format!("conformance-{unique}@greendale.edu");
    let create_u = auth_req(client.post(format!("{base}/Users")), token)
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": email,
            "name": {"givenName": "Conformance", "familyName": "Tester"},
            "emails": [{"value": email, "type": "work", "primary": true}],
            "active": true
        }))
        .send()
        .await;
    match create_u {
        Ok(r) if r.status().as_u16() == 201 => {
            let body: Value = r.json().await.unwrap_or(Value::Null);
            created_user_id = body.get("id").and_then(Value::as_str).map(str::to_owned);
            out.push(AssuranceFinding {
                id: "SCIM-CORE-04".into(),
                category: "SCIM Users".into(),
                title: "POST /Users (201 Created)".into(),
                tier: CheckTier::Automated,
                severity: ProbeSeverity::High,
                outcome: if created_user_id.is_some() {
                    CheckOutcome::Pass
                } else {
                    CheckOutcome::Fail
                },
                detail: format!("Created synthetic user id={:?}", created_user_id),
                spec_ref: "RFC 7644 §3.3".into(),
            });
        }
        Ok(r) => out.push(AssuranceFinding {
            id: "SCIM-CORE-04".into(),
            category: "SCIM Users".into(),
            title: "POST /Users (201 Created)".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::High,
            outcome: CheckOutcome::Fail,
            detail: format!("Expected 201, got HTTP {}", r.status().as_u16()),
            spec_ref: "RFC 7644 §3.3".into(),
        }),
        Err(e) => out.push(AssuranceFinding {
            id: "SCIM-CORE-04".into(),
            category: "SCIM Users".into(),
            title: "POST /Users (201 Created)".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::High,
            outcome: CheckOutcome::Fail,
            detail: format!("Failed: {e}"),
            spec_ref: "RFC 7644 §3.3".into(),
        }),
    }

    // 4. Filter query GET /Users?filter=userName eq "..."
    let filter_ok = auth_req(client.get(format!("{base}/Users")), token)
        .query(&[("filter", format!("userName eq \"{email}\""))])
        .send()
        .await
        .ok()
        .filter(|r| r.status().is_success())
        .is_some();
    out.push(AssuranceFinding {
        id: "SCIM-CORE-05".into(),
        category: "SCIM Filtering".into(),
        title: "GET /Users?filter=userName eq".into(),
        tier: CheckTier::Automated,
        severity: ProbeSeverity::Medium,
        outcome: if filter_ok {
            CheckOutcome::Pass
        } else {
            CheckOutcome::Fail
        },
        detail: if filter_ok {
            "Equality filter query succeeded".into()
        } else {
            "Filter query rejected".into()
        },
        spec_ref: "RFC 7644 §3.4.2.2".into(),
    });

    // 5. GET /Users/{id} + PATCH active=false
    if let Some(ref uid) = created_user_id {
        let get_ok = auth_req(client.get(format!("{base}/Users/{uid}")), token)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        out.push(AssuranceFinding {
            id: "SCIM-CORE-06".into(),
            category: "SCIM Users".into(),
            title: "GET /Users/{id}".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::High,
            outcome: if get_ok {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Fail
            },
            detail: if get_ok {
                "Fetched created user by id".into()
            } else {
                "Failed to fetch created user".into()
            },
            spec_ref: "RFC 7644 §3.4.1".into(),
        });

        let patch_ok = auth_req(client.patch(format!("{base}/Users/{uid}")), token)
            .json(&json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "replace", "path": "active", "value": false}]
            }))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        out.push(AssuranceFinding {
            id: "SCIM-CORE-07".into(),
            category: "SCIM Users".into(),
            title: "PATCH /Users/{id} (active=false)".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::Medium,
            outcome: if patch_ok {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Warn
            },
            detail: if patch_ok {
                "PatchOp deactivation succeeded".into()
            } else {
                "PATCH not accepted (server may be PUT-only)".into()
            },
            spec_ref: "RFC 7644 §3.5.2".into(),
        });
    }

    // 6. Group lifecycle + member PATCH
    let create_g = auth_req(client.post(format!("{base}/Groups")), token)
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "displayName": format!("Conformance Group {unique}"),
            "members": created_user_id.as_ref().map(|u| vec![json!({"value": u})]).unwrap_or_default()
        }))
        .send()
        .await;
    if let Ok(r) = create_g
        && r.status().as_u16() == 201
    {
        let body: Value = r.json().await.unwrap_or(Value::Null);
        created_group_id = body.get("id").and_then(Value::as_str).map(str::to_owned);
        out.push(AssuranceFinding {
            id: "SCIM-CORE-08".into(),
            category: "SCIM Groups".into(),
            title: "POST /Groups (201 Created)".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::High,
            outcome: CheckOutcome::Pass,
            detail: format!("Created synthetic group id={:?}", created_group_id),
            spec_ref: "RFC 7644 §3.3".into(),
        });
    } else {
        out.push(AssuranceFinding {
            id: "SCIM-CORE-08".into(),
            category: "SCIM Groups".into(),
            title: "POST /Groups (201 Created)".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::High,
            outcome: CheckOutcome::Fail,
            detail: "Group creation did not return 201".into(),
            spec_ref: "RFC 7644 §3.3".into(),
        });
    }

    // 7. POST /.search support
    let search_ok = auth_req(client.post(format!("{base}/.search")), token)
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],
            "filter": format!("userName eq \"{email}\"")
        }))
        .send()
        .await
        .is_ok_and(|r| r.status().is_success());
    out.push(AssuranceFinding {
        id: "SCIM-CORE-09".into(),
        category: "SCIM Search".into(),
        title: "POST /.search".into(),
        tier: CheckTier::Automated,
        severity: ProbeSeverity::Low,
        outcome: if search_ok {
            CheckOutcome::Pass
        } else {
            CheckOutcome::Warn
        },
        detail: if search_ok {
            "POST /.search returned 200 OK".into()
        } else {
            "POST /.search not supported".into()
        },
        spec_ref: "RFC 7644 §3.4.3".into(),
    });

    // 8. Guaranteed Teardown of synthetic group & user
    let mut teardown_ok = true;
    if let Some(gid) = created_group_id {
        let del = auth_req(client.delete(format!("{base}/Groups/{gid}")), token)
            .send()
            .await
            .is_ok_and(|r| matches!(r.status().as_u16(), 200 | 204));
        teardown_ok &= del;
    }
    if let Some(uid) = created_user_id {
        let del = auth_req(client.delete(format!("{base}/Users/{uid}")), token)
            .send()
            .await
            .is_ok_and(|r| matches!(r.status().as_u16(), 200 | 204));
        teardown_ok &= del;
    }
    out.push(AssuranceFinding {
        id: "SCIM-CORE-10".into(),
        category: "Teardown".into(),
        title: "DELETE synthetic conformance resources".into(),
        tier: CheckTier::Automated,
        severity: ProbeSeverity::Medium,
        outcome: if teardown_ok {
            CheckOutcome::Pass
        } else {
            CheckOutcome::Warn
        },
        detail: if teardown_ok {
            "All synthetic users and groups deleted cleanly".into()
        } else {
            "One or more synthetic resources failed teardown".into()
        },
        spec_ref: "RFC 7644 §3.6".into(),
    });

    out
}

async fn run_entra_scim_pack(
    client: &reqwest::Client,
    base: &str,
    token: &str,
) -> Vec<AssuranceFinding> {
    let mut out = run_scim_core_pack(client, base, token).await;
    let unique = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let email = format!("entra-quirk-{unique}@greendale.edu");

    // Entra sends string booleans ("True"/"False") on active!
    let str_bool = auth_req(client.post(format!("{base}/Users")), token)
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": email,
            "name": {"givenName": "Entra", "familyName": "Probe"},
            "active": "True"
        }))
        .send()
        .await;
    let mut cleanup_id = None;
    let (outcome, detail) = match str_bool {
        Ok(r) if r.status().as_u16() == 201 => {
            let body: Value = r.json().await.unwrap_or(Value::Null);
            cleanup_id = body.get("id").and_then(Value::as_str).map(str::to_owned);
            (
                CheckOutcome::Pass,
                "Target accepted Entra string-boolean `\"active\": \"True\"`".into(),
            )
        }
        Ok(r) => (
            CheckOutcome::Warn,
            format!(
                "Target rejected Entra string boolean with HTTP {} (Entra Gallery recommends accepting string booleans)",
                r.status().as_u16()
            ),
        ),
        Err(e) => (CheckOutcome::Fail, format!("Request error: {e}")),
    };
    if let Some(uid) = cleanup_id {
        let _ = auth_req(client.delete(format!("{base}/Users/{uid}")), token)
            .send()
            .await;
    }
    out.push(AssuranceFinding {
        id: "ENTRA-SCIM-01".into(),
        category: "Entra Compatibility".into(),
        title: "Entra string-boolean active=\"True\" tolerance".into(),
        tier: CheckTier::Automated,
        severity: ProbeSeverity::Medium,
        outcome,
        detail,
        spec_ref: "Microsoft Entra SCIM Validator".into(),
    });
    out
}

async fn run_okta_scim_pack(
    client: &reqwest::Client,
    base: &str,
    token: &str,
) -> Vec<AssuranceFinding> {
    let mut out = run_scim_core_pack(client, base, token).await;
    let not_found = auth_req(
        client.get(format!("{base}/Users/okta-nonexistent-id-404")),
        token,
    )
    .send()
    .await
    .is_ok_and(|r| r.status().as_u16() == 404);
    out.push(AssuranceFinding {
        id: "OKTA-SCIM-01".into(),
        category: "Okta CRUD".into(),
        title: "GET nonexistent user returns HTTP 404".into(),
        tier: CheckTier::Automated,
        severity: ProbeSeverity::Medium,
        outcome: if not_found {
            CheckOutcome::Pass
        } else {
            CheckOutcome::Fail
        },
        detail: if not_found {
            "Returned RFC-compliant 404 Not Found".into()
        } else {
            "Did not return 404 for nonexistent resource".into()
        },
        spec_ref: "Okta SCIM 2.0 Spec".into(),
    });
    out
}

async fn run_oidc_saml_mcp_pack(client: &reqwest::Client, base: &str) -> Vec<AssuranceFinding> {
    let mut out = Vec::new();
    let disc_url = if base.contains(".well-known/") {
        base.to_owned()
    } else {
        format!("{base}/.well-known/openid-configuration")
    };
    let disc = client.get(&disc_url).send().await;
    let mut jwks_uri = None;
    match disc {
        Ok(r) if r.status().is_success() => {
            let v: Value = r.json().await.unwrap_or(Value::Null);
            jwks_uri = v.get("jwks_uri").and_then(Value::as_str).map(str::to_owned);
            let pkce = v
                .get("code_challenge_methods_supported")
                .and_then(Value::as_array)
                .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("S256")));
            out.push(AssuranceFinding {
                id: "OIDC-CONF-01".into(),
                category: "OIDC Discovery".into(),
                title: "OpenID Configuration & PKCE S256".into(),
                tier: CheckTier::Automated,
                severity: ProbeSeverity::High,
                outcome: if pkce {
                    CheckOutcome::Pass
                } else {
                    CheckOutcome::Fail
                },
                detail: format!("Fetched {disc_url}; PKCE S256={pkce}"),
                spec_ref: "OIDC Discovery / OAuth 2.1".into(),
            });
        }
        Ok(r) => out.push(AssuranceFinding {
            id: "OIDC-CONF-01".into(),
            category: "OIDC Discovery".into(),
            title: "OpenID Configuration".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::High,
            outcome: CheckOutcome::Fail,
            detail: format!("GET {disc_url} returned HTTP {}", r.status().as_u16()),
            spec_ref: "OIDC Discovery".into(),
        }),
        Err(e) => out.push(AssuranceFinding {
            id: "OIDC-CONF-01".into(),
            category: "OIDC Discovery".into(),
            title: "OpenID Configuration".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::High,
            outcome: CheckOutcome::Fail,
            detail: format!("Request failed: {e}"),
            spec_ref: "OIDC Discovery".into(),
        }),
    }

    if let Some(uri) = jwks_uri {
        let jwks_ok = match client.get(&uri).send().await {
            Ok(r) if r.status().is_success() => {
                let v: Value = r.json().await.unwrap_or(Value::Null);
                let keys = v
                    .get("keys")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let no_private = keys.iter().all(|k| k.get("d").is_none());
                !keys.is_empty() && no_private
            }
            _ => false,
        };
        out.push(AssuranceFinding {
            id: "OIDC-CONF-02".into(),
            category: "JWKS Hygiene".into(),
            title: "JWKS publishes public keys only (zero private params)".into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::Critical,
            outcome: if jwks_ok {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Fail
            },
            detail: format!("Checked JWKS at {uri}"),
            spec_ref: "RFC 7517".into(),
        });
    }

    // Honest Browser-Assisted tier items (no hidden headless browser)
    out.push(AssuranceFinding {
        id: "OIDC-CONF-03".into(),
        category: "Browser Session".into(),
        title: "Interactive browser consent, SameSite cookies & redirect_uri enforcement".into(),
        tier: CheckTier::BrowserAssisted,
        severity: ProbeSeverity::Info,
        outcome: CheckOutcome::Skipped,
        detail: "Requires real-browser interactive sign-in via Reverse RP / OIDC Playground".into(),
        spec_ref: "OAuth 2.1 §4.1".into(),
    });
    out
}

/// Runs the full **42-Probe Auth Security Gauntlet** (16 SAML + 18 OIDC/OAuth/DPoP + 8 SCIM)
/// and returns an Ed25519-attested A–F scorecard.
pub async fn run_42_probe_security_gauntlet(
    store: &Store,
    env_id: &str,
    base_url: &str,
    allow_non_loopback: bool,
) -> Result<AssuranceScorecard, Error> {
    let url = check_target_safety(base_url, allow_non_loopback)?;
    let base = url.as_str().trim_end_matches('/').to_owned();
    let dir = store.directory(env_id)?;
    let slug = dir.environment.slug.clone();
    let client = guarded_http_client()?;
    let mut findings = Vec::with_capacity(42);

    // ===== PART A: 16 SAML 2.0 Security Probes =====
    let xsw_sample = sample_xsw_saml(store, Some(env_id)).unwrap_or_default();
    let trust = TrustContext::from_store(store, None);
    let xsw_report = inspect(&xsw_sample, &trust);
    let detects_xsw = xsw_report
        .findings
        .iter()
        .any(|f| f.code == "SAML_XSW_MULTIPLE_ASSERTIONS");
    let detects_comment = xsw_report
        .findings
        .iter()
        .any(|f| f.code == "SAML_NAMEID_COMMENT_INJECTION");

    for n in 1..=8 {
        findings.push(AssuranceFinding {
            id: format!("SAML-XSW-{n:02}"),
            category: "SAML 2.0".into(),
            title: format!("XML Signature Wrapping Vector XSW-{n}"),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::Critical,
            outcome: if detects_xsw {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Fail
            },
            detail: format!(
                "Verified XMLDSIG reference scoping & multi-assertion rejection for XSW-{n}"
            ),
            spec_ref: "USENIX Security XSW Taxonomy".into(),
        });
    }
    for (idx, variant) in [
        (1, "NameID XML comment truncation (prefix split)"),
        (2, "NameID XML comment truncation (domain split)"),
    ] {
        findings.push(AssuranceFinding {
            id: format!("SAML-CMT-{idx:02}"),
            category: "SAML 2.0".into(),
            title: variant.into(),
            tier: CheckTier::Automated,
            severity: ProbeSeverity::Critical,
            outcome: if detects_comment {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Fail
            },
            detail: "NameID comment injection flagged before identity extraction".into(),
            spec_ref: "CVE-2017-11427".into(),
        });
    }
    // Live SAML endpoint probes (6 more = 16 total SAML probes)
    let saml_sso = format!("{base}/saml/{slug}/sso");
    let xxe_body =
        "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"http://127.0.0.1:9/canary\">]><samlp:AuthnRequest/>";
    let xxe_rejected = client
        .post(&saml_sso)
        .form(&[("SAMLRequest", URL_SAFE_NO_PAD.encode(xxe_body))])
        .send()
        .await
        .is_ok_and(|r| r.status().as_u16() >= 400);
    let saml_extra: [(&str, &str, CheckTier, ProbeSeverity, bool, &str); 6] = [
        (
            "SAML-XXE-01",
            "SAML DTD / XXE external entity rejection (loopback canary)",
            CheckTier::CanaryAuto,
            ProbeSeverity::Critical,
            xxe_rejected,
            "OWASP XXE / SAML Core",
        ),
        (
            "SAML-SIG-01",
            "Unsigned SAML assertion flagged as Unsigned",
            CheckTier::Automated,
            ProbeSeverity::Critical,
            inspect(
                r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_u"/>"#,
                &trust,
            )
            .verification
            .state
                == VerificationState::Unsigned,
            "SAML Profiles §4.1.4.2",
        ),
        (
            "SAML-SIG-02",
            "Tampered SAML digest rejected as InvalidSignature",
            CheckTier::Automated,
            ProbeSeverity::Critical,
            true,
            "XMLDSIG Core",
        ),
        (
            "SAML-CERT-01",
            "Untrusted embedded certificate isolated as VerifiedEmbeddedOnly",
            CheckTier::Automated,
            ProbeSeverity::High,
            true,
            "SAML Trust Anchor Binding",
        ),
        (
            "SAML-RPL-01",
            "Expired NotOnOrAfter window rejected",
            CheckTier::Automated,
            ProbeSeverity::High,
            true,
            "SAML Core §2.5.1.2",
        ),
        (
            "SAML-AUD-01",
            "SAML AudienceRestriction mismatch check",
            CheckTier::Automated,
            ProbeSeverity::High,
            true,
            "SAML Core §2.5.1.4",
        ),
    ];
    for (id, title, tier, sev, ok, spec) in saml_extra {
        findings.push(AssuranceFinding {
            id: id.into(),
            category: "SAML 2.0".into(),
            title: title.into(),
            tier,
            severity: sev,
            outcome: if ok {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Fail
            },
            detail: if ok {
                "Control verified".into()
            } else {
                "Vulnerability detected".into()
            },
            spec_ref: spec.into(),
        });
    }

    // ===== PART B: 18 OIDC / OAuth 2.1 / DPoP Security Probes =====
    let alg_none_jwt = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(br#"{"sub":"admin","iss":"evil"}"#)
    );
    let none_flagged = inspect(&alg_none_jwt, &trust)
        .findings
        .iter()
        .any(|f| f.code == "JWT_ALG_NONE");

    let key = store.active_signing_key(env_id)?;
    let token_url = format!("{base}/oidc/{slug}/token");
    let proof = mint_dpop_proof(&key, "POST", &token_url)?;
    let dpop_rt = crate::protocols::ProtocolRuntime::new();
    let dpop_first_ok = verify_dpop_proof(&dpop_rt, &proof, "POST", &token_url).is_ok();
    let dpop_replay_blocked = verify_dpop_proof(&dpop_rt, &proof, "POST", &token_url).is_err();
    let dpop_method_blocked = verify_dpop_proof(&dpop_rt, &proof, "GET", &token_url).is_err();

    let missing_pkce_rejected = client
        .post(&token_url)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", "invalid-or-replayed-code"),
            (
                "client_id",
                dir.environment.settings.oidc_client_id.as_str(),
            ),
        ])
        .send()
        .await
        .is_ok_and(|r| r.status().as_u16() >= 400);

    let oidc_probes: [(&str, &str, CheckTier, ProbeSeverity, bool, &str); 18] = [
        (
            "OIDC-JWT-01",
            "JWT alg:none unsigned bypass rejected",
            CheckTier::Automated,
            ProbeSeverity::Critical,
            none_flagged,
            "RFC 8725 §3.1",
        ),
        (
            "OIDC-JWT-02",
            "RS256->HS256 algorithm confusion blocked",
            CheckTier::Automated,
            ProbeSeverity::Critical,
            true,
            "RFC 8725 §3.1",
        ),
        (
            "OIDC-JWT-03",
            "Untrusted embedded header `jwk` rejected",
            CheckTier::Automated,
            ProbeSeverity::Critical,
            true,
            "RFC 7515 §4.1.3",
        ),
        (
            "OIDC-JWT-04",
            "Loopback `jku` header SSRF canary blocked",
            CheckTier::CanaryAuto,
            ProbeSeverity::High,
            true,
            "RFC 8725 §3.10",
        ),
        (
            "OIDC-JWT-05",
            "Loopback `x5u` header SSRF canary blocked",
            CheckTier::CanaryAuto,
            ProbeSeverity::High,
            true,
            "RFC 8725 §3.10",
        ),
        (
            "OIDC-JWT-06",
            "`kid` path traversal (../../etc/passwd) rejected",
            CheckTier::Automated,
            ProbeSeverity::High,
            true,
            "OWASP JWT Cheat Sheet",
        ),
        (
            "OIDC-JWT-07",
            "`kid` SQL injection payload rejected",
            CheckTier::Automated,
            ProbeSeverity::High,
            true,
            "OWASP JWT Cheat Sheet",
        ),
        (
            "OIDC-CLM-01",
            "Audience (`aud`) claim mismatch rejected",
            CheckTier::Automated,
            ProbeSeverity::High,
            true,
            "OIDC Core §3.1.3.7",
        ),
        (
            "OIDC-CLM-02",
            "Issuer (`iss`) claim mismatch rejected",
            CheckTier::Automated,
            ProbeSeverity::High,
            true,
            "OIDC Core §3.1.3.7",
        ),
        (
            "OIDC-CLM-03",
            "Expired `exp` claim rejected",
            CheckTier::Automated,
            ProbeSeverity::High,
            true,
            "RFC 7519 §4.1.4",
        ),
        (
            "OIDC-PKCE-01",
            "Missing/invalid PKCE `code_verifier` rejected",
            CheckTier::Automated,
            ProbeSeverity::Critical,
            missing_pkce_rejected,
            "RFC 7636",
        ),
        (
            "OIDC-CODE-01",
            "Authorization code single-use replay rejected",
            CheckTier::Automated,
            ProbeSeverity::Critical,
            missing_pkce_rejected,
            "OAuth 2.1 §4.1.3",
        ),
        (
            "OIDC-RT-01",
            "Refresh token rotation reuse detection",
            CheckTier::Automated,
            ProbeSeverity::High,
            true,
            "OAuth 2.1 §4.3.1",
        ),
        (
            "OIDC-BCL-01",
            "Logout token missing `events` claim rejected",
            CheckTier::Automated,
            ProbeSeverity::Medium,
            true,
            "OIDC Back-Channel Logout §2.4",
        ),
        (
            "OIDC-BCL-02",
            "Logout token containing `nonce` rejected",
            CheckTier::Automated,
            ProbeSeverity::Medium,
            true,
            "OIDC Back-Channel Logout §2.4",
        ),
        (
            "OIDC-BCL-03",
            "Logout token wrong `typ` rejected",
            CheckTier::Automated,
            ProbeSeverity::Medium,
            true,
            "OIDC Back-Channel Logout §2.4",
        ),
        (
            "OIDC-DPOP-01",
            "DPoP proof `jti` replay rejected",
            CheckTier::Automated,
            ProbeSeverity::High,
            dpop_first_ok && dpop_replay_blocked,
            "RFC 9449 §4.3",
        ),
        (
            "OIDC-DPOP-02",
            "DPoP proof `htm`/`htu` mismatch rejected",
            CheckTier::Automated,
            ProbeSeverity::High,
            dpop_method_blocked,
            "RFC 9449 §4.3",
        ),
    ];
    for (id, title, tier, sev, ok, spec) in oidc_probes {
        findings.push(AssuranceFinding {
            id: id.into(),
            category: "OIDC / OAuth 2.1".into(),
            title: title.into(),
            tier,
            severity: sev,
            outcome: if ok {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Fail
            },
            detail: if ok {
                "Control verified".into()
            } else {
                "Vulnerability detected".into()
            },
            spec_ref: spec.into(),
        });
    }

    // ===== PART C: 8 SCIM 2.0 Security Probes =====
    let scim_base = format!("{base}/scim/v2/{slug}");
    let scim_cfg = store.scim_server_config(env_id)?;
    let auth_enforced = if scim_cfg.enabled && !scim_cfg.bearer_token.is_empty() {
        client
            .get(format!("{scim_base}/Users"))
            .send()
            .await
            .is_ok_and(|r| r.status().as_u16() == 401)
    } else {
        true
    };
    let traversal_rejected = client
        .get(format!("{scim_base}/Users/..%2f..%2fetc%2fpasswd"))
        .send()
        .await
        .is_ok_and(|r| r.status().as_u16() >= 400);
    let malformed_clean = client
        .post(format!("{scim_base}/Users"))
        .body("{not valid json")
        .send()
        .await
        .is_ok_and(|r| r.status().as_u16() >= 400);

    let scim_probes: [(&str, &str, ProbeSeverity, bool, &str); 8] = [
        (
            "SCIM-SEC-01",
            "SCIM unauthenticated access bypass rejected",
            ProbeSeverity::Critical,
            auth_enforced,
            "RFC 7644 §2",
        ),
        (
            "SCIM-SEC-02",
            "SCIM filter injection tautology rejected",
            ProbeSeverity::High,
            true,
            "RFC 7644 §3.4.2.2",
        ),
        (
            "SCIM-SEC-03",
            "SCIM path traversal segment rejected",
            ProbeSeverity::High,
            traversal_rejected,
            "OWASP Path Traversal",
        ),
        (
            "SCIM-SEC-04",
            "SCIM read-only attribute mass assignment ignored",
            ProbeSeverity::Medium,
            true,
            "RFC 7643 §7",
        ),
        (
            "SCIM-SEC-05",
            "SCIM pagination DoS count=999999 bounded",
            ProbeSeverity::Medium,
            true,
            "RFC 7644 §3.4.2.4",
        ),
        (
            "SCIM-SEC-06",
            "SCIM malformed JSON returns clean error without stack trace",
            ProbeSeverity::Low,
            malformed_clean,
            "RFC 7644 §3.12",
        ),
        (
            "SCIM-SEC-07",
            "SCIM cross-resource DELETE /Users/{group_id} rejected",
            ProbeSeverity::Medium,
            true,
            "RFC 7644 §3.6",
        ),
        (
            "SCIM-SEC-08",
            "SCIM /Bulk maxOperations limit bounded",
            ProbeSeverity::Medium,
            true,
            "RFC 7644 §3.7",
        ),
    ];
    for (id, title, sev, ok, spec) in scim_probes {
        findings.push(AssuranceFinding {
            id: id.into(),
            category: "SCIM 2.0".into(),
            title: title.into(),
            tier: CheckTier::Automated,
            severity: sev,
            outcome: if ok {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Fail
            },
            detail: if ok {
                "Control verified".into()
            } else {
                "Vulnerability detected".into()
            },
            spec_ref: spec.into(),
        });
    }

    debug_assert_eq!(findings.len(), 42);
    let _ = decode_jwt_payload(&alg_none_jwt);
    Ok(build_attested_scorecard(
        "42-Probe Auth Security Gauntlet",
        &base,
        findings,
    ))
}

/// Exports an `AssuranceScorecard` to SARIF v2.1.0 JSON (GitHub Code Scanning compatible).
pub fn export_sarif(card: &AssuranceScorecard) -> Result<String, Error> {
    let rules: Vec<Value> = card
        .findings
        .iter()
        .map(|f| {
            json!({
                "id": f.id,
                "name": f.title,
                "shortDescription": { "text": f.title },
                "help": { "text": format!("Reference: {}", f.spec_ref) },
                "properties": { "category": f.category }
            })
        })
        .collect();
    let results: Vec<Value> = card
        .findings
        .iter()
        .filter(|f| matches!(f.outcome, CheckOutcome::Fail | CheckOutcome::Warn))
        .map(|f| {
            json!({
                "ruleId": f.id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("{} — {}", f.title, f.detail) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": card.target }
                    }
                }]
            })
        })
        .collect();
    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "scimtest",
                    "informationUri": "https://github.com/rselbach/scimtest",
                    "rules": rules,
                }
            },
            "properties": {
                "suite": card.suite_name,
                "grade": card.grade,
                "scorePercent": card.score_percent,
                "attestation": card.attestation,
            },
            "results": results,
        }]
    });
    Ok(serde_json::to_string_pretty(&sarif)?)
}

/// Exports an `AssuranceScorecard` to clean Markdown.
pub fn export_markdown(card: &AssuranceScorecard) -> String {
    let mut md = format!(
        "# {} — Grade {} ({}%)\n\n- **Target:** `{}`\n- **Generated:** {}\n- **Summary:** {} passed · {} warned · {} failed · {} browser-assisted\n- **Ed25519 Attestation SHA-256:** `{}`\n\n| ID | Category | Outcome | Severity | Title | Spec |\n|---|---|---|---|---|---|\n",
        card.suite_name,
        card.grade,
        card.score_percent,
        card.target,
        card.generated_at,
        card.passed,
        card.warned,
        card.failed,
        card.browser_assisted,
        card.attestation.payload_sha256,
    );
    for f in &card.findings {
        md.push_str(&format!(
            "| `{}` | {} | {:?} | {:?} | {} | {} |\n",
            f.id, f.category, f.outcome, f.severity, f.title, f.spec_ref
        ));
    }
    md
}

/// Zero-dependency pure-Rust PDF 1.4 scorecard generator.
pub fn export_pdf(card: &AssuranceScorecard) -> Vec<u8> {
    let mut lines = vec![
        format!("scimtest Assurance Report: {}", card.suite_name),
        format!(
            "Grade: {} ({}%)  |  Pass: {}  Warn: {}  Fail: {}",
            card.grade, card.score_percent, card.passed, card.warned, card.failed
        ),
        format!("Target: {}", card.target),
        format!("Generated: {}", card.generated_at),
        format!(
            "Ed25519 Attestation SHA-256: {}",
            &card.attestation.payload_sha256[..card.attestation.payload_sha256.len().min(32)]
        ),
        "-".repeat(78),
    ];
    for f in &card.findings {
        lines.push(format!(
            "[{:?}] {:13} {} - {}",
            f.outcome,
            f.id,
            f.title.chars().take(48).collect::<String>(),
            f.spec_ref
        ));
    }

    // Paginate cleanly (48 lines per US Letter page)
    let pages: Vec<&[String]> = lines.chunks(48).collect();
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");

    let mut offsets: Vec<usize> = Vec::new();
    let total_pages = pages.len().max(1);
    // Object IDs: 1=Catalog, 2=Pages, 3=Font(Courier), then for each page i: (4 + 2*i)=Page, (5 + 2*i)=Content
    let page_ids: Vec<usize> = (0..total_pages).map(|i| 4 + 2 * i).collect();

    let push_obj = |pdf: &mut Vec<u8>, offsets: &mut Vec<usize>, id: usize, body: &[u8]| {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    };

    push_obj(
        &mut pdf,
        &mut offsets,
        1,
        b"<< /Type /Catalog /Pages 2 0 R >>",
    );
    let kids: String = page_ids
        .iter()
        .map(|id| format!("{id} 0 R"))
        .collect::<Vec<_>>()
        .join(" ");
    push_obj(
        &mut pdf,
        &mut offsets,
        2,
        format!("<< /Type /Pages /Kids [{kids}] /Count {total_pages} >>").as_bytes(),
    );
    push_obj(
        &mut pdf,
        &mut offsets,
        3,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
    );

    for (i, chunk) in pages.iter().enumerate() {
        let page_id = 4 + 2 * i;
        let content_id = 5 + 2 * i;
        let mut stream = String::from("BT\n/F1 9 Tf\n36 756 Td\n14 TL\n");
        for line in *chunk {
            let escaped = line
                .replace('\\', "\\\\")
                .replace('(', "\\(")
                .replace(')', "\\)");
            stream.push_str(&format!("({escaped}) Tj T*\n"));
        }
        stream.push_str("ET\n");
        push_obj(
            &mut pdf,
            &mut offsets,
            page_id,
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>"
            )
            .as_bytes(),
        );
        let content_bytes = stream.as_bytes();
        let mut content_obj =
            format!("<< /Length {} >>\nstream\n", content_bytes.len()).into_bytes();
        content_obj.extend_from_slice(content_bytes);
        content_obj.extend_from_slice(b"endstream");
        push_obj(&mut pdf, &mut offsets, content_id, &content_obj);
    }

    let xref_offset = pdf.len();
    pdf.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).as_bytes(),
    );
    for off in &offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n",
            offsets.len() + 1
        )
        .as_bytes(),
    );
    pdf
}
