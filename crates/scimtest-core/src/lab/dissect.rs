use std::collections::{HashMap, HashSet};

use aes_gcm::{
    Aes128Gcm, Aes256Gcm, AesGcm,
    aead::{Aead, KeyInit, consts::U12},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use bergshamra::{
    DsigContext, KeysManager,
    xml::{Document, NodeId, uppsala},
};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use rsa::{
    BigUint, Oaep, RsaPrivateKey, RsaPublicKey,
    pkcs1::DecodeRsaPrivateKey,
    pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey},
    pkcs8::{DecodePrivateKey, DecodePublicKey},
    pss::{Signature as PssSignature, VerifyingKey as PssVerifyingKey},
    signature::Verifier,
};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};

use super::{
    ArtifactKind, CertInfo, DissectionReport, ExpertFinding, Severity, TimeClaim,
    VerificationState, VerificationSummary, XmlNodeSummary, XmlSignBadge,
    classify::{classify, classify_bytes, decode_b64url},
    pki::LabKey,
};
use crate::{Store, signing::SigningKey};

const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XMLENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";

#[derive(Clone, Debug)]
pub struct TrustedKey {
    pub label: String,
    pub kid: Option<String>,
    pub certificate_pem: Option<String>,
    pub jwk: Option<Value>,
    pub hmac_secret: Option<String>,
    pub private_key_pem: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct TrustContext {
    pub keys: Vec<TrustedKey>,
    pub expected_audience: Option<String>,
    pub expected_issuer: Option<String>,
}

impl TrustContext {
    pub fn from_store(store: &Store, extra_material: Option<&str>) -> Self {
        let mut ctx = Self::default();
        if let Ok(directories) = store.snapshot() {
            for dir in directories {
                if let Ok(keys) = store.published_signing_keys(&dir.environment.id, Utc::now()) {
                    for key in keys {
                        ctx.keys.push(TrustedKey {
                            label: format!("Env {} ({})", dir.environment.name, key.stored.kid),
                            kid: Some(key.stored.kid.clone()),
                            certificate_pem: Some(key.stored.certificate_pem.clone()),
                            jwk: Some(key.jwk()),
                            hmac_secret: None,
                            private_key_pem: Some(key.stored.private_key_pem.clone()),
                        });
                    }
                }
            }
        }
        if let Ok(lab_keys) = store.lab_keys() {
            for key in lab_keys {
                ctx.push_lab_key(&key);
            }
        }
        if let Some(extra) = extra_material {
            ctx.push_material("Pasted Verification Key", extra);
        }
        ctx
    }

    pub fn push_lab_key(&mut self, key: &LabKey) {
        self.keys.push(TrustedKey {
            label: format!("Lab Key: {}", key.label),
            kid: Some(key.id.clone()),
            certificate_pem: Some(key.certificate_pem.clone()),
            jwk: key.jwk().ok(),
            hmac_secret: None,
            private_key_pem: Some(key.private_key_pem.clone()),
        });
    }

    pub fn push_material(&mut self, label: &str, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed.contains("-----BEGIN CERTIFICATE-----") {
            self.keys.push(TrustedKey {
                label: label.into(),
                kid: None,
                certificate_pem: Some(trimmed.into()),
                jwk: None,
                hmac_secret: None,
                private_key_pem: None,
            });
            return;
        }
        if trimmed.contains("PRIVATE KEY-----") {
            self.keys.push(TrustedKey {
                label: label.into(),
                kid: None,
                certificate_pem: None,
                jwk: None,
                hmac_secret: None,
                private_key_pem: Some(trimmed.into()),
            });
            return;
        }
        if trimmed.starts_with('{')
            && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        {
            if let Some(arr) = val.get("keys").and_then(|k| k.as_array()) {
                for key in arr {
                    let kid = key.get("kid").and_then(|v| v.as_str()).map(str::to_owned);
                    self.keys.push(TrustedKey {
                        label: format!("{label} ({})", kid.as_deref().unwrap_or("jwk")),
                        kid,
                        certificate_pem: None,
                        jwk: Some(key.clone()),
                        hmac_secret: None,
                        private_key_pem: None,
                    });
                }
                return;
            }
            if val.get("kty").is_some() {
                let kid = val.get("kid").and_then(|v| v.as_str()).map(str::to_owned);
                self.keys.push(TrustedKey {
                    label: label.into(),
                    kid,
                    certificate_pem: None,
                    jwk: Some(val),
                    hmac_secret: None,
                    private_key_pem: None,
                });
                return;
            }
        }
        // Fallback: treat as HMAC shared secret
        self.keys.push(TrustedKey {
            label: format!("{label} (HMAC)"),
            kid: None,
            certificate_pem: None,
            jwk: None,
            hmac_secret: Some(trimmed.into()),
            private_key_pem: None,
        });
    }
}

pub fn inspect(input: &str, trust: &TrustContext) -> DissectionReport {
    dissect(classify(input), trust)
}

pub fn inspect_bytes(bytes: &[u8], trust: &TrustContext) -> DissectionReport {
    dissect(classify_bytes(bytes), trust)
}

pub fn dissect(artifact: ArtifactKind, trust: &TrustContext) -> DissectionReport {
    match &artifact {
        ArtifactKind::UrlEnvelope {
            url,
            extracted_label,
            inner,
        } => {
            let mut report = dissect((**inner).clone(), trust);
            report.summary_pairs.insert(
                0,
                (
                    "Extracted from URL".into(),
                    format!("{extracted_label} ({url})"),
                ),
            );
            report.artifact = artifact;
            report
        }
        ArtifactKind::JwtJws {
            header,
            claims,
            signing_input,
            signature_b64,
            raw,
        } => dissect_jwt(
            artifact.clone(),
            header,
            claims,
            signing_input,
            signature_b64,
            raw,
            trust,
        ),
        ArtifactKind::JwtJwe { header, raw } => dissect_jwe(artifact.clone(), header, raw),
        ArtifactKind::SamlMessage {
            xml,
            sig_alg,
            signature_b64,
            raw_signed_query,
            relay_state,
            ..
        } => dissect_saml(
            artifact.clone(),
            xml,
            relay_state.as_deref(),
            sig_alg.as_deref(),
            signature_b64.as_deref(),
            raw_signed_query.as_deref(),
            trust,
        ),
        ArtifactKind::SamlMetadata {
            entity_id,
            roles,
            xml,
        } => dissect_saml_metadata(artifact.clone(), entity_id, roles, xml),
        ArtifactKind::OidcDiscovery { issuer, json } => {
            dissect_oidc_discovery(artifact.clone(), issuer, json)
        }
        ArtifactKind::Jwks { key_count, json } => dissect_jwks(artifact.clone(), *key_count, json),
        ArtifactKind::X509Chain { certs, pem } => dissect_x509(artifact.clone(), certs, pem),
        ArtifactKind::ScimResource { schemas, json } => {
            dissect_scim(artifact.clone(), schemas, json)
        }
        ArtifactKind::HarCapture {
            total_entries,
            items,
        } => dissect_har(artifact.clone(), *total_entries, items),
        ArtifactKind::Unknown { preview } => {
            let preview = preview.clone();
            DissectionReport {
                artifact,
                pretty_primary: preview,
                pretty_secondary: None,
                language: "text",
                verification: VerificationSummary {
                    state: VerificationState::NotApplicable,
                    algorithm: String::new(),
                    key_source: String::new(),
                    summary: "Paste a JWT, SAML message/metadata, X.509 cert, JWKS, OIDC discovery JSON, SCIM resource, or HAR export.".into(),
                },
                findings: Vec::new(),
                timeline: Vec::new(),
                xml_nodes: Vec::new(),
                decrypted_xml: None,
                summary_pairs: Vec::new(),
            }
        }
    }
}

fn dissect_jwt(
    artifact: ArtifactKind,
    header: &Value,
    claims: &Value,
    signing_input: &str,
    signature_b64: &str,
    raw: &str,
    trust: &TrustContext,
) -> DissectionReport {
    let mut findings = Vec::new();
    let mut timeline = Vec::new();
    let alg = header["alg"].as_str().unwrap_or_default().to_owned();
    let kid = header["kid"].as_str().map(str::to_owned);
    let typ = header["typ"].as_str().unwrap_or("JWT").to_owned();
    let now = Utc::now();

    if raw.len() > 8192 {
        findings.push(ExpertFinding {
            severity: Severity::Warning,
            code: "JWT_OVERSIZED".into(),
            title: format!("Oversized JWT ({} bytes)", raw.len()),
            detail: "Tokens over 8 KiB risk HTTP header / cookie truncation in reverse proxies and browsers.".into(),
            spec_ref: "RFC 7519".into(),
        });
    }

    if alg.eq_ignore_ascii_case("none") {
        findings.push(ExpertFinding {
            severity: Severity::Critical,
            code: "JWT_ALG_NONE".into(),
            title: "Unsigned token (alg: none)".into(),
            detail: "An unsecured JWT carries no cryptographic integrity. Relying parties MUST reject alg=none.".into(),
            spec_ref: "RFC 8725 §3.1".into(),
        });
    } else if alg.starts_with("HS") {
        findings.push(ExpertFinding {
            severity: Severity::Warning,
            code: "JWT_SYMMETRIC_HMAC".into(),
            title: format!("Symmetric MAC algorithm ({alg})"),
            detail: "Verify that the relying party does not accept HS256 when expecting an asymmetric RS256/ES256 key (key-confusion attack).".into(),
            spec_ref: "RFC 8725 §3.1".into(),
        });
    }

    if header.get("jwk").is_some() {
        findings.push(ExpertFinding {
            severity: Severity::Warning,
            code: "JWT_EMBEDDED_JWK".into(),
            title: "Embedded JWK header present".into(),
            detail: "Self-supplied jwk headers must never be blindly trusted for signature verification (CVE-2018-0114).".into(),
            spec_ref: "RFC 7515 §4.1.3".into(),
        });
    }
    if header.get("jku").is_some() || header.get("x5u").is_some() {
        findings.push(ExpertFinding {
            severity: Severity::Warning,
            code: "JWT_REMOTE_KEY_URI".into(),
            title: "Remote jku/x5u header present".into(),
            detail:
                "Never fetch unvalidated remote jku/x5u URLs (SSRF & attacker-key injection risk)."
                    .into(),
            spec_ref: "RFC 8725 §3.10".into(),
        });
    }

    // Time claims
    for claim_name in ["iat", "auth_time", "nbf", "exp"] {
        if let Some(secs) = claims.get(claim_name).and_then(|v| v.as_i64())
            && let Some(ts) = DateTime::from_timestamp(secs, 0)
        {
            let ok = match claim_name {
                "exp" => ts > now,
                "nbf" => ts <= now,
                _ => true,
            };
            let delta = human_delta(ts, now);
            if claim_name == "exp" && !ok {
                findings.push(ExpertFinding {
                    severity: Severity::Error,
                    code: "JWT_EXPIRED".into(),
                    title: format!("Token expired ({delta})"),
                    detail: format!("exp = {} ({secs})", ts.to_rfc3339()),
                    spec_ref: "RFC 7519 §4.1.4".into(),
                });
            }
            if claim_name == "nbf" && !ok {
                findings.push(ExpertFinding {
                    severity: Severity::Error,
                    code: "JWT_NOT_YET_VALID".into(),
                    title: format!("Token not yet valid ({delta})"),
                    detail: format!("nbf = {} ({secs})", ts.to_rfc3339()),
                    spec_ref: "RFC 7519 §4.1.5".into(),
                });
            }
            timeline.push(TimeClaim {
                name: claim_name.into(),
                timestamp: ts,
                delta,
                ok,
            });
        }
    }

    if let Some(expected_iss) = &trust.expected_issuer
        && !expected_iss.is_empty()
        && claims["iss"].as_str() != Some(expected_iss.as_str())
    {
        findings.push(ExpertFinding {
            severity: Severity::Error,
            code: "JWT_ISS_MISMATCH".into(),
            title: "Issuer mismatch".into(),
            detail: format!(
                "Expected iss={expected_iss:?}, found {:?}",
                claims["iss"].as_str().unwrap_or("<missing>")
            ),
            spec_ref: "OIDC Core §3.1.3.7".into(),
        });
    }
    if let Some(expected_aud) = &trust.expected_audience
        && !expected_aud.is_empty()
    {
        let aud_match = match &claims["aud"] {
            Value::String(s) => s == expected_aud,
            Value::Array(arr) => arr
                .iter()
                .any(|v| v.as_str() == Some(expected_aud.as_str())),
            _ => false,
        };
        if !aud_match {
            findings.push(ExpertFinding {
                severity: Severity::Error,
                code: "JWT_AUD_MISMATCH".into(),
                title: "Audience mismatch".into(),
                detail: format!(
                    "Expected aud containing {expected_aud:?}, found {}",
                    claims["aud"]
                ),
                spec_ref: "RFC 7519 §4.1.3".into(),
            });
        }
    }

    if claims.get("_claim_names").is_some() && claims.get("_claim_sources").is_some() {
        findings.push(ExpertFinding {
            severity: Severity::Info,
            code: "JWT_ENTRA_OVERAGE".into(),
            title: "Entra ID groups overage link detected".into(),
            detail: "Token omits inline groups and uses _claim_names / _claim_sources distributed claims.".into(),
            spec_ref: "OIDC Core §5.6.2".into(),
        });
    }

    // Cryptographic signature verification
    let verification =
        verify_jwt_signature(&alg, kid.as_deref(), signing_input, signature_b64, trust);
    if verification.state == VerificationState::InvalidSignature {
        findings.push(ExpertFinding {
            severity: Severity::Critical,
            code: "JWT_SIGNATURE_INVALID".into(),
            title: "Signature verification failed".into(),
            detail: verification.summary.clone(),
            spec_ref: "RFC 7515 §5.2".into(),
        });
    }

    findings.sort_by_key(|f| f.severity);

    let mut summary_pairs = vec![
        ("Type".into(), typ),
        (
            "Algorithm".into(),
            if alg.is_empty() {
                "<missing>".into()
            } else {
                alg
            },
        ),
    ];
    if let Some(kid) = kid {
        summary_pairs.push(("Key ID (kid)".into(), kid));
    }
    for (label, key) in [
        ("Issuer (iss)", "iss"),
        ("Subject (sub)", "sub"),
        ("Audience (aud)", "aud"),
        ("Email", "email"),
        ("Scope", "scope"),
        ("Session (sid)", "sid"),
    ] {
        if let Some(val) = claims.get(key) {
            let text = match val {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            if !text.is_empty() && text != "null" {
                summary_pairs.push((label.into(), text));
            }
        }
    }

    let pretty_primary = serde_json::to_string_pretty(claims).unwrap_or_default();
    let pretty_secondary = Some(serde_json::to_string_pretty(header).unwrap_or_default());

    DissectionReport {
        artifact,
        pretty_primary,
        pretty_secondary,
        language: "json",
        verification,
        findings,
        timeline,
        xml_nodes: Vec::new(),
        decrypted_xml: None,
        summary_pairs,
    }
}

fn verify_jwt_signature(
    alg: &str,
    kid: Option<&str>,
    signing_input: &str,
    signature_b64: &str,
    trust: &TrustContext,
) -> VerificationSummary {
    if alg.eq_ignore_ascii_case("none") {
        return VerificationSummary {
            state: VerificationState::Unsigned,
            algorithm: "none".into(),
            key_source: String::new(),
            summary: "Token uses alg=none (unsigned)".into(),
        };
    }
    let Some(sig_bytes) = decode_b64url(signature_b64) else {
        return VerificationSummary {
            state: VerificationState::InvalidSignature,
            algorithm: alg.into(),
            key_source: String::new(),
            summary: "Signature segment is not valid base64url".into(),
        };
    };

    // Prioritize keys matching kid, then all other keys
    let mut candidates: Vec<&TrustedKey> = trust.keys.iter().collect();
    candidates.sort_by_key(|k| match (kid, k.kid.as_deref()) {
        (Some(a), Some(b)) if a == b => 0,
        _ => 1,
    });

    let mut tried = 0usize;
    let mut matched_kid_failed = false;

    for candidate in candidates {
        let verified = match alg {
            "HS256" => candidate.hmac_secret.as_deref().map(|secret| {
                let expected = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
                constant_time_eq(&expected, &sig_bytes)
            }),
            "RS256" | "RS384" | "RS512" | "PS256" => extract_rsa_public_key(candidate)
                .map(|pub_key| verify_rsa_jwt(alg, &pub_key, signing_input.as_bytes(), &sig_bytes)),
            "EdDSA" => extract_ed25519_public_key(candidate).map(|pub_key| {
                EdSignature::from_slice(&sig_bytes)
                    .map(|sig| {
                        pub_key
                            .verify_strict(signing_input.as_bytes(), &sig)
                            .is_ok()
                    })
                    .unwrap_or(false)
            }),
            _ => None,
        };
        if let Some(ok) = verified {
            tried += 1;
            if ok {
                return VerificationSummary {
                    state: VerificationState::VerifiedTrusted,
                    algorithm: alg.into(),
                    key_source: candidate.label.clone(),
                    summary: format!("Valid {alg} signature verified by {}", candidate.label),
                };
            }
            if kid.is_some() && candidate.kid.as_deref() == kid {
                matched_kid_failed = true;
            }
        }
    }

    if matched_kid_failed {
        return VerificationSummary {
            state: VerificationState::InvalidSignature,
            algorithm: alg.into(),
            key_source: kid.unwrap_or_default().into(),
            summary: format!(
                "Key matching kid={} rejected this {alg} signature",
                kid.unwrap_or_default()
            ),
        };
    }

    if tried > 0 {
        VerificationSummary {
            state: VerificationState::InvalidSignature,
            algorithm: alg.into(),
            key_source: format!("{tried} key(s) checked"),
            summary: format!("None of {tried} available key(s) verified this {alg} signature"),
        }
    } else {
        VerificationSummary {
            state: VerificationState::UnverifiedNoKey,
            algorithm: alg.into(),
            key_source: String::new(),
            summary: format!(
                "No {alg} verification key loaded — paste a JWKS, X.509 PEM, or HMAC secret to verify."
            ),
        }
    }
}

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut o_key_pad = [0x5cu8; 64];
    let mut i_key_pad = [0x36u8; 64];
    for i in 0..64 {
        o_key_pad[i] ^= k_block[i];
        i_key_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_key_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(o_key_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn extract_rsa_public_key(key: &TrustedKey) -> Option<RsaPublicKey> {
    if let Some(pem) = &key.certificate_pem
        && let Ok((_, parsed_pem)) = x509_parser::pem::parse_x509_pem(pem.trim().as_bytes())
        && let Ok((_, cert)) = x509_parser::parse_x509_certificate(&parsed_pem.contents)
        && let Ok(pub_key) = RsaPublicKey::from_public_key_der(cert.public_key().raw)
    {
        return Some(pub_key);
    }
    if let Some(jwk) = &key.jwk
        && jwk["kty"].as_str() == Some("RSA")
        && let (Some(n), Some(e)) = (jwk["n"].as_str(), jwk["e"].as_str())
        && let (Some(n_bytes), Some(e_bytes)) = (decode_b64url(n), decode_b64url(e))
        && let Ok(pub_key) = RsaPublicKey::new(
            BigUint::from_bytes_be(&n_bytes),
            BigUint::from_bytes_be(&e_bytes),
        )
    {
        return Some(pub_key);
    }
    None
}

fn extract_ed25519_public_key(key: &TrustedKey) -> Option<EdVerifyingKey> {
    if let Some(jwk) = &key.jwk
        && jwk["kty"].as_str() == Some("OKP")
        && jwk["crv"].as_str() == Some("Ed25519")
        && let Some(x) = jwk["x"].as_str()
        && let Some(x_bytes) = decode_b64url(x)
        && let Ok(bytes) = <[u8; 32]>::try_from(x_bytes.as_slice())
        && let Ok(vk) = EdVerifyingKey::from_bytes(&bytes)
    {
        return Some(vk);
    }
    if let Some(pem) = &key.certificate_pem
        && let Ok((_, parsed_pem)) = x509_parser::pem::parse_x509_pem(pem.trim().as_bytes())
        && let Ok((_, cert)) = x509_parser::parse_x509_certificate(&parsed_pem.contents)
    {
        let bit_str = cert.public_key().subject_public_key.as_ref();
        if let Ok(bytes) = <[u8; 32]>::try_from(bit_str)
            && let Ok(vk) = EdVerifyingKey::from_bytes(&bytes)
        {
            return Some(vk);
        }
    }
    None
}

fn verify_rsa_jwt(alg: &str, pub_key: &RsaPublicKey, input: &[u8], sig: &[u8]) -> bool {
    match alg {
        "RS256" => RsaSignature::try_from(sig)
            .map(|s| {
                RsaVerifyingKey::<Sha256>::new(pub_key.clone())
                    .verify(input, &s)
                    .is_ok()
            })
            .unwrap_or(false),
        "RS384" => RsaSignature::try_from(sig)
            .map(|s| {
                RsaVerifyingKey::<Sha384>::new(pub_key.clone())
                    .verify(input, &s)
                    .is_ok()
            })
            .unwrap_or(false),
        "RS512" => RsaSignature::try_from(sig)
            .map(|s| {
                RsaVerifyingKey::<Sha512>::new(pub_key.clone())
                    .verify(input, &s)
                    .is_ok()
            })
            .unwrap_or(false),
        "PS256" => PssSignature::try_from(sig)
            .map(|s| {
                PssVerifyingKey::<Sha256>::new(pub_key.clone())
                    .verify(input, &s)
                    .is_ok()
            })
            .unwrap_or(false),
        _ => false,
    }
}

fn dissect_jwe(artifact: ArtifactKind, header: &Value, raw: &str) -> DissectionReport {
    let alg = header["alg"].as_str().unwrap_or("<unknown>").to_owned();
    let enc = header["enc"].as_str().unwrap_or("<unknown>").to_owned();
    DissectionReport {
        artifact,
        pretty_primary: serde_json::to_string_pretty(header).unwrap_or_default(),
        pretty_secondary: Some(raw.to_owned()),
        language: "json",
        verification: VerificationSummary {
            state: VerificationState::UnverifiedNoKey,
            algorithm: format!("{alg} / {enc}"),
            key_source: String::new(),
            summary: format!("Encrypted JWE ({alg} + {enc}). Protected header decoded locally."),
        },
        findings: vec![ExpertFinding {
            severity: Severity::Info,
            code: "JWE_ENCRYPTED".into(),
            title: format!("JWE encrypted payload ({alg} / {enc})"),
            detail: "Payload ciphertext is encrypted; header claims were parsed offline.".into(),
            spec_ref: "RFC 7516".into(),
        }],
        timeline: Vec::new(),
        xml_nodes: Vec::new(),
        decrypted_xml: None,
        summary_pairs: vec![
            ("Key Alg (alg)".into(), alg),
            ("Content Enc (enc)".into(), enc),
            ("Length".into(), format!("{} bytes", raw.len())),
        ],
    }
}

fn dissect_saml(
    artifact: ArtifactKind,
    xml: &str,
    relay_state: Option<&str>,
    sig_alg: Option<&str>,
    signature_b64: Option<&str>,
    raw_signed_query: Option<&str>,
    trust: &TrustContext,
) -> DissectionReport {
    let mut findings = Vec::new();
    let mut timeline = Vec::new();
    let mut summary_pairs = Vec::new();
    let now = Utc::now();

    let Ok(doc) = uppsala::parse(xml) else {
        return DissectionReport {
            artifact,
            pretty_primary: xml.to_owned(),
            pretty_secondary: None,
            language: "xml",
            verification: VerificationSummary {
                state: VerificationState::InvalidSignature,
                algorithm: String::new(),
                key_source: String::new(),
                summary: "Malformed XML document".into(),
            },
            findings: vec![ExpertFinding {
                severity: Severity::Critical,
                code: "SAML_XML_PARSE_ERROR".into(),
                title: "Malformed XML".into(),
                detail: "XML parser rejected this SAML payload.".into(),
                spec_ref: "XML 1.0".into(),
            }],
            timeline,
            xml_nodes: Vec::new(),
            decrypted_xml: None,
            summary_pairs,
        };
    };

    let root = doc.document_element();
    if let Some(root_id) = root
        && let Some(el) = doc.element(root_id)
    {
        if let Some(id) = el.get_attribute("ID") {
            summary_pairs.push(("ID".into(), id.into()));
        }
        if let Some(dest) = el.get_attribute("Destination") {
            summary_pairs.push(("Destination".into(), dest.into()));
        }
        if let Some(irt) = el.get_attribute("InResponseTo") {
            summary_pairs.push(("InResponseTo".into(), irt.into()));
        }
    }
    if let Some(rs) = relay_state {
        summary_pairs.push(("RelayState".into(), rs.into()));
    }

    // Collect IDs, check duplicates, count assertions, detect NameID comment injection
    let mut id_counts: HashMap<String, usize> = HashMap::new();
    let mut assertion_nodes = Vec::new();
    let mut signature_nodes = Vec::new();
    let mut issuer_text = None;
    let mut name_id_text = None;
    let mut audience_text = None;
    let mut has_encrypted_assertion = false;

    if let Some(root_id) = root {
        let mut stack = vec![root_id];
        while let Some(node) = stack.pop() {
            if let Some(el) = doc.element(node) {
                if let Some(id) = el.get_attribute("ID")
                    && !id.is_empty()
                {
                    *id_counts.entry(id.to_owned()).or_default() += 1;
                }
                let local: &str = el.name.local_name.as_ref();
                if local == "Assertion" {
                    assertion_nodes.push(node);
                } else if local == "EncryptedAssertion" {
                    has_encrypted_assertion = true;
                } else if local == "Signature" && el.name.namespace_uri.as_deref() == Some(DSIG_NS)
                {
                    signature_nodes.push(node);
                } else if local == "Issuer" && issuer_text.is_none() {
                    issuer_text = Some(collect_text(&doc, node));
                } else if local == "NameID" {
                    if name_id_text.is_none() {
                        name_id_text = Some(collect_text(&doc, node));
                    }
                    // Detect XML comment injection inside <NameID>!
                    let has_comment = doc.children(node).into_iter().any(|child| {
                        matches!(doc.node_kind(child), Some(uppsala::NodeKind::Comment(_)))
                    });
                    if has_comment {
                        findings.push(ExpertFinding {
                            severity: Severity::Critical,
                            code: "SAML_NAMEID_COMMENT_INJECTION".into(),
                            title: "XML comment inside <NameID> (comment-truncation attack)".into(),
                            detail: "An XML comment splits the NameID text node while keeping Exc-C14N signatures valid. Vulnerable SPs read only the first text child.".into(),
                            spec_ref: "CVE-2017-11427 / SAML Security".into(),
                        });
                    }
                } else if local == "AudienceRestriction"
                    && let Some(expected) =
                        trust.expected_audience.as_deref().filter(|s| !s.is_empty())
                    && !doc.children(node).into_iter().any(|child| {
                        doc.element(child).is_some_and(|el| {
                            el.name.local_name == "Audience"
                                && el.name.namespace_uri.as_deref()
                                    == Some(crate::saml::ASSERTION_NS)
                                && collect_text(&doc, child) == expected
                        })
                    })
                {
                    findings.push(ExpertFinding {
                        severity: Severity::Error,
                        code: "SAML_AUD_MISMATCH".into(),
                        title: "Audience restriction mismatch".into(),
                        detail: format!("AudienceRestriction does not include {expected:?}"),
                        spec_ref: "SAML Core §2.5.1.4".into(),
                    });
                } else if local == "Audience" && audience_text.is_none() {
                    audience_text = Some(collect_text(&doc, node));
                } else if local == "Conditions" {
                    for attr in ["NotBefore", "NotOnOrAfter"] {
                        if let Some(raw_ts) = el.get_attribute(attr)
                            && let Ok(ts) = DateTime::parse_from_rfc3339(raw_ts)
                        {
                            let utc = ts.with_timezone(&Utc);
                            let ok = if attr == "NotOnOrAfter" {
                                utc > now
                            } else {
                                utc <= now
                            };
                            let delta = human_delta(utc, now);
                            if !ok {
                                findings.push(ExpertFinding {
                                    severity: Severity::Error,
                                    code: if attr == "NotOnOrAfter" {
                                        "SAML_ASSERTION_EXPIRED".into()
                                    } else {
                                        "SAML_NOT_YET_VALID".into()
                                    },
                                    title: format!("SAML {attr} violation ({delta})"),
                                    detail: format!("{attr}={raw_ts}"),
                                    spec_ref: "SAML 2.0 Core §2.5.1".into(),
                                });
                            }
                            timeline.push(TimeClaim {
                                name: attr.into(),
                                timestamp: utc,
                                delta,
                                ok,
                            });
                        }
                    }
                }
            }
            for child in doc.children(node).into_iter().rev() {
                stack.push(child);
            }
        }
    }

    if let Some(iss) = issuer_text {
        summary_pairs.push(("Issuer".into(), iss));
    }
    if let Some(nid) = name_id_text {
        summary_pairs.push(("NameID".into(), nid));
    }
    if let Some(aud) = audience_text {
        summary_pairs.push(("Audience".into(), aud));
    }

    // Duplicate IDs check
    for (id, count) in &id_counts {
        if *count > 1 {
            findings.push(ExpertFinding {
                severity: Severity::Critical,
                code: "SAML_DUPLICATE_ID".into(),
                title: format!("Duplicate XML ID attribute ({id} appears {count} times)"),
                detail: "Duplicate ID attributes enable XML Signature Wrapping (XSW) reference ambiguity.".into(),
                spec_ref: "XMLDSIG §4.3.3.2".into(),
            });
        }
    }

    // Inspect XMLDSIG references & algorithms
    let mut referenced_ids: HashSet<String> = HashSet::new();
    let mut embedded_certs_der: Vec<Vec<u8>> = Vec::new();
    let mut sig_alg_found = String::new();
    for sig_node in &signature_nodes {
        for child in doc.children(*sig_node) {
            if let Some(el) = doc.element(child) {
                if el.name.local_name == "SignedInfo" {
                    for si_child in doc.children(child) {
                        if let Some(si_el) = doc.element(si_child) {
                            if si_el.name.local_name == "SignatureMethod"
                                && let Some(alg) = si_el.get_attribute("Algorithm")
                            {
                                sig_alg_found = alg.to_owned();
                                if alg.contains("sha1") {
                                    findings.push(ExpertFinding {
                                        severity: Severity::Warning,
                                        code: "SAML_WEAK_SHA1_SIG".into(),
                                        title: "Weak SHA-1 XML SignatureMethod".into(),
                                        detail: format!("SignatureMethod uses deprecated SHA-1 ({alg}). Prefer RSA-SHA256."),
                                        spec_ref: "NIST SP 800-131A".into(),
                                    });
                                }
                            }
                            if si_el.name.local_name == "Reference" {
                                if let Some(uri) = si_el.get_attribute("URI")
                                    && let Some(target_id) = uri.strip_prefix('#')
                                {
                                    referenced_ids.insert(target_id.to_owned());
                                }
                                for ref_child in doc.children(si_child) {
                                    if let Some(ref_el) = doc.element(ref_child)
                                        && ref_el.name.local_name == "DigestMethod"
                                        && let Some(alg) = ref_el.get_attribute("Algorithm")
                                        && alg.contains("sha1")
                                    {
                                        findings.push(ExpertFinding {
                                            severity: Severity::Warning,
                                            code: "SAML_WEAK_SHA1_DIGEST".into(),
                                            title: "Weak SHA-1 XML DigestMethod".into(),
                                            detail: format!(
                                                "DigestMethod uses deprecated SHA-1 ({alg})."
                                            ),
                                            spec_ref: "NIST SP 800-131A".into(),
                                        });
                                    }
                                }
                            }
                        }
                    }
                } else if el.name.local_name == "KeyInfo" {
                    let mut kstack = vec![child];
                    while let Some(kn) = kstack.pop() {
                        if let Some(kel) = doc.element(kn)
                            && kel.name.local_name == "X509Certificate"
                        {
                            let b64: String = collect_text(&doc, kn)
                                .chars()
                                .filter(|c| !c.is_whitespace())
                                .collect();
                            if let Ok(der) = STANDARD.decode(b64) {
                                embedded_certs_der.push(der);
                            }
                        }
                        for kc in doc.children(kn) {
                            kstack.push(kc);
                        }
                    }
                }
            }
        }
    }

    // XSW structural checks
    if assertion_nodes.len() > 1 {
        findings.push(ExpertFinding {
            severity: Severity::Critical,
            code: "SAML_XSW_MULTIPLE_ASSERTIONS".into(),
            title: format!(
                "Multiple <Assertion> elements ({}) — XML Signature Wrapping indicator",
                assertion_nodes.len()
            ),
            detail: "A standard SAML Response carries one Assertion. Multiple Assertions strongly indicate an XSW forgery attempt.".into(),
            spec_ref: "Somorovsky XSW Taxonomy".into(),
        });
    }

    // Build [SIGNED] / [UNSIGNED] / [SIGNATURE] XML node tree
    let mut xml_nodes = Vec::new();
    if let Some(root_id) = root {
        build_xml_tree(&doc, root_id, 0, false, &referenced_ids, &mut xml_nodes);
    }

    // Flag any unsigned <Assertion> when signatures exist
    let has_unsigned_assertion = xml_nodes
        .iter()
        .any(|n| n.name == "Assertion" && n.badge == XmlSignBadge::Unsigned);
    if has_unsigned_assertion && !signature_nodes.is_empty() {
        findings.push(ExpertFinding {
            severity: Severity::Critical,
            code: "SAML_XSW_UNSIGNED_ASSERTION".into(),
            title: "Unsigned <Assertion> present alongside XML signature".into(),
            detail: "An <Assertion> node is NOT covered by any <ds:Reference> URI. Vulnerable SPs may extract claims from this unsigned assertion.".into(),
            spec_ref: "SAML 2.0 Security Considerations".into(),
        });
    }

    // Verify XMLDSIG or HTTP-Redirect signature
    let verification =
        if let (Some(alg), Some(sig), Some(query)) = (sig_alg, signature_b64, raw_signed_query) {
            verify_saml_redirect_signature(query, alg, sig, trust)
        } else if signature_nodes.is_empty() {
            VerificationSummary {
                state: VerificationState::Unsigned,
                algorithm: String::new(),
                key_source: String::new(),
                summary: "No <ds:Signature> present in SAML XML".into(),
            }
        } else {
            verify_saml_xml_signatures(xml, &sig_alg_found, &embedded_certs_der, trust)
        };

    if verification.state == VerificationState::InvalidSignature {
        findings.push(ExpertFinding {
            severity: Severity::Critical,
            code: "SAML_SIGNATURE_INVALID".into(),
            title: "XMLDSIG signature verification failed".into(),
            detail: verification.summary.clone(),
            spec_ref: "SAML 2.0 Core §5".into(),
        });
    } else if verification.state == VerificationState::VerifiedEmbeddedOnly {
        findings.push(ExpertFinding {
            severity: Severity::Warning,
            code: "SAML_EMBEDDED_CERT_ONLY".into(),
            title: "Signature self-consistent with embedded cert, but NOT verified against a trusted IdP key".into(),
            detail: "Always pin the IdP's X.509 certificate from trusted metadata; embedded KeyInfo certificates are attacker-controlled.".into(),
            spec_ref: "SAML 2.0 Core §5.4".into(),
        });
    }

    // Attempt local decryption of <EncryptedAssertion> if a private key is available
    let mut decrypted_xml = None;
    if has_encrypted_assertion {
        if let Some(plain) = try_decrypt_saml_assertion(&doc, trust) {
            findings.push(ExpertFinding {
                severity: Severity::Info,
                code: "SAML_DECRYPTED_LOCALLY".into(),
                title: "EncryptedAssertion decrypted locally".into(),
                detail: "Matched a private key in the local keyring and decrypted the inner <Assertion>.".into(),
                spec_ref: "XML Encryption 1.1".into(),
            });
            decrypted_xml = Some(pretty_xml(&plain));
        } else {
            findings.push(ExpertFinding {
                severity: Severity::Info,
                code: "SAML_ENCRYPTED_ASSERTION".into(),
                title: "Contains <EncryptedAssertion>".into(),
                detail: "Paste or generate the SP's RSA private key in PKI & Keys to decrypt the assertion offline.".into(),
                spec_ref: "XML Encryption 1.1".into(),
            });
        }
    }

    findings.sort_by_key(|f| f.severity);

    DissectionReport {
        artifact,
        pretty_primary: pretty_xml(xml),
        pretty_secondary: decrypted_xml.clone(),
        language: "xml",
        verification,
        findings,
        timeline,
        xml_nodes,
        decrypted_xml,
        summary_pairs,
    }
}

fn build_xml_tree(
    doc: &Document<'_>,
    node: NodeId,
    depth: usize,
    parent_signed: bool,
    referenced_ids: &HashSet<String>,
    out: &mut Vec<XmlNodeSummary>,
) {
    if out.len() >= 250 {
        return;
    }
    let Some(el) = doc.element(node) else {
        return;
    };
    let is_sig =
        el.name.local_name == "Signature" && el.name.namespace_uri.as_deref() == Some(DSIG_NS);
    let id_attr = el.get_attribute("ID").map(str::to_owned);
    let signed_here = parent_signed
        || id_attr
            .as_deref()
            .is_some_and(|id| referenced_ids.contains(id));
    let badge = if is_sig {
        XmlSignBadge::Signature
    } else if signed_here {
        XmlSignBadge::Signed
    } else {
        XmlSignBadge::Unsigned
    };
    let text_preview: String = doc
        .children(node)
        .into_iter()
        .filter_map(|c| match doc.node_kind(c) {
            Some(uppsala::NodeKind::Text(t)) => Some(t.as_ref()),
            _ => None,
        })
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect();
    out.push(XmlNodeSummary {
        depth,
        name: el.name.local_name.to_string(),
        id_attr,
        badge,
        preview: text_preview,
    });
    if !is_sig {
        for child in doc.children(node) {
            if doc.element(child).is_some() {
                build_xml_tree(doc, child, depth + 1, signed_here, referenced_ids, out);
            }
        }
    }
}

fn verify_saml_xml_signatures(
    xml: &str,
    alg: &str,
    embedded_certs: &[Vec<u8>],
    trust: &TrustContext,
) -> VerificationSummary {
    let mut trusted_tried = 0usize;
    for candidate in &trust.keys {
        if let Some(pem) = &candidate.certificate_pem
            && let Ok(key) = bergshamra::keys::loader::load_x509_cert_pem(pem.as_bytes())
        {
            trusted_tried += 1;
            let mut keys = KeysManager::new();
            keys.add_key(key);
            if matches!(
                bergshamra::verify(&DsigContext::new(keys), xml),
                Ok(bergshamra::VerifyResult::Valid { .. })
            ) {
                return VerificationSummary {
                    state: VerificationState::VerifiedTrusted,
                    algorithm: alg.into(),
                    key_source: candidate.label.clone(),
                    summary: format!("Valid XMLDSIG signature verified by {}", candidate.label),
                };
            }
        }
    }

    // Try embedded certificate so user can distinguish "tampered bytes" vs "untrusted signer"
    for der in embedded_certs {
        if let Ok(key) = bergshamra::keys::loader::load_x509_cert_der(der) {
            let mut keys = KeysManager::new();
            keys.add_key(key);
            if matches!(
                bergshamra::verify(&DsigContext::new(keys), xml),
                Ok(bergshamra::VerifyResult::Valid { .. })
            ) {
                return VerificationSummary {
                    state: VerificationState::VerifiedEmbeddedOnly,
                    algorithm: alg.into(),
                    key_source: "Embedded X509Certificate (untrusted)".into(),
                    summary: "Signature is mathematically valid for its embedded cert, but no trusted key matched.".into(),
                };
            }
        }
    }

    if trusted_tried > 0 || !embedded_certs.is_empty() {
        VerificationSummary {
            state: VerificationState::InvalidSignature,
            algorithm: alg.into(),
            key_source: String::new(),
            summary: "XMLDSIG signature verification failed (digest or signature mismatch).".into(),
        }
    } else {
        VerificationSummary {
            state: VerificationState::UnverifiedNoKey,
            algorithm: alg.into(),
            key_source: String::new(),
            summary: "No verification certificate available.".into(),
        }
    }
}

fn verify_saml_redirect_signature(
    signed_query: &str,
    sig_alg: &str,
    signature_b64: &str,
    trust: &TrustContext,
) -> VerificationSummary {
    let cleaned: String = signature_b64
        .chars()
        .map(|c| if c == ' ' { '+' } else { c })
        .filter(|c| !c.is_whitespace())
        .collect();
    let Ok(sig_bytes) = STANDARD.decode(&cleaned) else {
        return VerificationSummary {
            state: VerificationState::InvalidSignature,
            algorithm: sig_alg.into(),
            key_source: String::new(),
            summary: "HTTP-Redirect Signature is not valid base64".into(),
        };
    };
    let rsa_alg = match sig_alg {
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => "RS256",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => "RS384",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => "RS512",
        _ => "",
    };
    let mut tried = 0usize;
    for candidate in &trust.keys {
        if let Some(pub_key) = extract_rsa_public_key(candidate)
            && !rsa_alg.is_empty()
        {
            tried += 1;
            if verify_rsa_jwt(rsa_alg, &pub_key, signed_query.as_bytes(), &sig_bytes) {
                return VerificationSummary {
                    state: VerificationState::VerifiedTrusted,
                    algorithm: sig_alg.into(),
                    key_source: candidate.label.clone(),
                    summary: format!(
                        "Valid HTTP-Redirect query signature verified by {}",
                        candidate.label
                    ),
                };
            }
        }
    }
    VerificationSummary {
        state: if tried > 0 {
            VerificationState::InvalidSignature
        } else {
            VerificationState::UnverifiedNoKey
        },
        algorithm: sig_alg.into(),
        key_source: String::new(),
        summary: if tried > 0 {
            format!("HTTP-Redirect signature rejected by {tried} key(s)")
        } else {
            "No trusted RSA certificate available to verify HTTP-Redirect query signature.".into()
        },
    }
}

fn try_decrypt_saml_assertion(doc: &Document<'_>, trust: &TrustContext) -> Option<String> {
    let root = doc.document_element()?;
    let mut enc_alg = String::new();
    let mut enc_key_b64 = String::new();
    let mut cipher_val_b64 = String::new();

    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if let Some(el) = doc.element(node)
            && el.name.namespace_uri.as_deref() == Some(XMLENC_NS)
        {
            if el.name.local_name == "EncryptedData" {
                for child in doc.children(node) {
                    if let Some(cel) = doc.element(child) {
                        if cel.name.local_name == "EncryptionMethod"
                            && let Some(alg) = cel.get_attribute("Algorithm")
                        {
                            enc_alg = alg.to_owned();
                        } else if cel.name.local_name == "CipherData" {
                            for cc in doc.children(child) {
                                if let Some(ccel) = doc.element(cc)
                                    && ccel.name.local_name == "CipherValue"
                                {
                                    cipher_val_b64 = collect_text(doc, cc);
                                }
                            }
                        }
                    }
                }
            } else if el.name.local_name == "EncryptedKey" {
                for child in doc.children(node) {
                    if let Some(cel) = doc.element(child)
                        && cel.name.local_name == "CipherData"
                    {
                        for cc in doc.children(child) {
                            if let Some(ccel) = doc.element(cc)
                                && ccel.name.local_name == "CipherValue"
                            {
                                enc_key_b64 = collect_text(doc, cc);
                            }
                        }
                    }
                }
            }
        }
        for c in doc.children(node) {
            stack.push(c);
        }
    }

    let enc_key = STANDARD
        .decode(
            enc_key_b64
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>(),
        )
        .ok()?;
    let cipher_bytes = STANDARD
        .decode(
            cipher_val_b64
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>(),
        )
        .ok()?;
    if cipher_bytes.len() <= 12 {
        return None;
    }
    let (nonce, ct) = cipher_bytes.split_at(12);

    for candidate in &trust.keys {
        let Some(pem) = &candidate.private_key_pem else {
            continue;
        };
        let Ok(priv_key) =
            RsaPrivateKey::from_pkcs1_pem(pem).or_else(|_| RsaPrivateKey::from_pkcs8_pem(pem))
        else {
            continue;
        };
        let Ok(sym_key) = priv_key
            .decrypt(Oaep::new::<Sha1>(), &enc_key)
            .or_else(|_| priv_key.decrypt(Oaep::new::<Sha256>(), &enc_key))
        else {
            continue;
        };
        let plain = match (enc_alg.as_str(), sym_key.len()) {
            (a, 16) if a.contains("aes128-gcm") => Aes128Gcm::new_from_slice(&sym_key)
                .ok()?
                .decrypt(nonce.into(), ct)
                .ok(),
            (a, 24) if a.contains("aes192-gcm") => {
                AesGcm::<aes::Aes192, U12>::new_from_slice(&sym_key)
                    .ok()?
                    .decrypt(nonce.into(), ct)
                    .ok()
            }
            (_, 32) => Aes256Gcm::new_from_slice(&sym_key)
                .ok()?
                .decrypt(nonce.into(), ct)
                .ok(),
            _ => None,
        };
        if let Some(bytes) = plain
            && let Ok(xml) = String::from_utf8(bytes)
        {
            return Some(xml);
        }
    }
    None
}

fn dissect_saml_metadata(
    artifact: ArtifactKind,
    entity_id: &str,
    roles: &[String],
    xml: &str,
) -> DissectionReport {
    DissectionReport {
        artifact,
        pretty_primary: pretty_xml(xml),
        pretty_secondary: None,
        language: "xml",
        verification: VerificationSummary {
            state: VerificationState::NotApplicable,
            algorithm: String::new(),
            key_source: String::new(),
            summary: format!("SAML Metadata for {entity_id}"),
        },
        findings: Vec::new(),
        timeline: Vec::new(),
        xml_nodes: Vec::new(),
        decrypted_xml: None,
        summary_pairs: vec![
            ("Entity ID".into(), entity_id.into()),
            ("Descriptors".into(), roles.join(", ")),
        ],
    }
}

fn dissect_oidc_discovery(artifact: ArtifactKind, issuer: &str, json: &Value) -> DissectionReport {
    let mut findings = Vec::new();
    for required in ["authorization_endpoint", "token_endpoint", "jwks_uri"] {
        if json
            .get(required)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .is_empty()
        {
            findings.push(ExpertFinding {
                severity: Severity::Warning,
                code: "OIDC_DISCOVERY_MISSING_FIELD".into(),
                title: format!("Missing {required}"),
                detail: format!("Standard OIDC Discovery metadata usually advertises {required}."),
                spec_ref: "OIDC Discovery §3".into(),
            });
        }
    }
    if json["id_token_signing_alg_values_supported"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("none")))
    {
        findings.push(ExpertFinding {
            severity: Severity::Warning,
            code: "OIDC_DISCOVERY_ALG_NONE".into(),
            title: "Discovery advertises alg=none".into(),
            detail: "Advertising 'none' in id_token_signing_alg_values_supported is discouraged."
                .into(),
            spec_ref: "RFC 8725".into(),
        });
    }
    let mut summary_pairs = vec![("Issuer".into(), issuer.into())];
    for (label, key) in [
        ("Authorize", "authorization_endpoint"),
        ("Token", "token_endpoint"),
        ("JWKS", "jwks_uri"),
        ("End Session", "end_session_endpoint"),
    ] {
        if let Some(val) = json.get(key).and_then(|v| v.as_str()) {
            summary_pairs.push((label.into(), val.into()));
        }
    }
    DissectionReport {
        artifact,
        pretty_primary: serde_json::to_string_pretty(json).unwrap_or_default(),
        pretty_secondary: None,
        language: "json",
        verification: VerificationSummary {
            state: VerificationState::NotApplicable,
            algorithm: String::new(),
            key_source: String::new(),
            summary: format!("OIDC Discovery document ({issuer})"),
        },
        findings,
        timeline: Vec::new(),
        xml_nodes: Vec::new(),
        decrypted_xml: None,
        summary_pairs,
    }
}

fn dissect_jwks(artifact: ArtifactKind, key_count: usize, json: &Value) -> DissectionReport {
    let mut findings = Vec::new();
    if key_count == 0 {
        findings.push(ExpertFinding {
            severity: Severity::Warning,
            code: "JWKS_EMPTY".into(),
            title: "JWKS contains zero keys".into(),
            detail: "Relying parties will fail to verify signatures against an empty key set."
                .into(),
            spec_ref: "RFC 7517".into(),
        });
    }
    if let Some(arr) = json.get("keys").and_then(|k| k.as_array()) {
        for key in arr {
            if key.get("d").is_some() {
                findings.push(ExpertFinding {
                    severity: Severity::Critical,
                    code: "JWKS_PRIVATE_KEY_LEAK".into(),
                    title: "Private key material ('d') found in JWKS!".into(),
                    detail: "Never publish private JWK parameters in a public JWKS endpoint."
                        .into(),
                    spec_ref: "RFC 7517 §9.2".into(),
                });
            }
        }
    }
    DissectionReport {
        artifact,
        pretty_primary: serde_json::to_string_pretty(json).unwrap_or_default(),
        pretty_secondary: None,
        language: "json",
        verification: VerificationSummary {
            state: VerificationState::NotApplicable,
            algorithm: String::new(),
            key_source: String::new(),
            summary: format!("JSON Web Key Set ({key_count} key(s))"),
        },
        findings,
        timeline: Vec::new(),
        xml_nodes: Vec::new(),
        decrypted_xml: None,
        summary_pairs: vec![("Key Count".into(), key_count.to_string())],
    }
}

fn dissect_x509(artifact: ArtifactKind, certs: &[CertInfo], pem: &str) -> DissectionReport {
    let mut findings = Vec::new();
    let mut summary_pairs = Vec::new();
    for (idx, cert) in certs.iter().enumerate() {
        let prefix = if certs.len() > 1 {
            format!("#{idx} ")
        } else {
            String::new()
        };
        if cert.expired {
            findings.push(ExpertFinding {
                severity: Severity::Error,
                code: "X509_EXPIRED".into(),
                title: format!("{prefix}Certificate expired"),
                detail: format!("NotAfter: {}", cert.not_after),
                spec_ref: "RFC 5280 §4.1.2.5".into(),
            });
        }
        if cert.not_yet_valid {
            findings.push(ExpertFinding {
                severity: Severity::Error,
                code: "X509_NOT_YET_VALID".into(),
                title: format!("{prefix}Certificate not yet valid"),
                detail: format!("NotBefore: {}", cert.not_before),
                spec_ref: "RFC 5280 §4.1.2.5".into(),
            });
        }
        if cert.algorithm.contains("1.2.840.113549.1.1.5") {
            findings.push(ExpertFinding {
                severity: Severity::Warning,
                code: "X509_SHA1_SIG".into(),
                title: format!("{prefix}SHA-1 certificate signature"),
                detail:
                    "SHA-1 X.509 signatures are deprecated and rejected by modern TLS/SAML stacks."
                        .into(),
                spec_ref: "RFC 5280".into(),
            });
        }
        if let Some(bits) = cert.key_bits
            && bits > 512
            && bits < 2048
        {
            findings.push(ExpertFinding {
                severity: Severity::Warning,
                code: "X509_WEAK_RSA".into(),
                title: format!("{prefix}Weak RSA key size ({bits} bits)"),
                detail: "Use at least 2048-bit RSA or ECDSA/Ed25519 keys.".into(),
                spec_ref: "NIST SP 800-131A".into(),
            });
        }
    }
    if let Some(first) = certs.first() {
        summary_pairs.push(("Subject".into(), first.subject.clone()));
        summary_pairs.push(("Issuer".into(), first.issuer.clone()));
        summary_pairs.push(("Valid From".into(), first.not_before.clone()));
        summary_pairs.push(("Valid Until".into(), first.not_after.clone()));
        summary_pairs.push(("SHA-256".into(), first.sha256_fingerprint.clone()));
        summary_pairs.push(("JWK x5t#S256".into(), first.x5t_s256.clone()));
        if !first.sans.is_empty() {
            summary_pairs.push(("SANs".into(), first.sans.join(", ")));
        }
    }
    let details_json = serde_json::to_string_pretty(certs).unwrap_or_default();
    DissectionReport {
        artifact,
        pretty_primary: details_json,
        pretty_secondary: Some(pem.to_owned()),
        language: "json",
        verification: VerificationSummary {
            state: VerificationState::NotApplicable,
            algorithm: certs
                .first()
                .map(|c| c.algorithm.clone())
                .unwrap_or_default(),
            key_source: String::new(),
            summary: format!("Parsed {} X.509 certificate(s) locally", certs.len()),
        },
        findings,
        timeline: Vec::new(),
        xml_nodes: Vec::new(),
        decrypted_xml: None,
        summary_pairs,
    }
}

fn dissect_scim(artifact: ArtifactKind, schemas: &[String], json: &Value) -> DissectionReport {
    DissectionReport {
        artifact,
        pretty_primary: serde_json::to_string_pretty(json).unwrap_or_default(),
        pretty_secondary: None,
        language: "json",
        verification: VerificationSummary {
            state: VerificationState::NotApplicable,
            algorithm: String::new(),
            key_source: String::new(),
            summary: format!("SCIM 2.0 resource ({} schema(s))", schemas.len()),
        },
        findings: Vec::new(),
        timeline: Vec::new(),
        xml_nodes: Vec::new(),
        decrypted_xml: None,
        summary_pairs: vec![("Schemas".into(), schemas.join(", "))],
    }
}

fn dissect_har(
    artifact: ArtifactKind,
    total_entries: usize,
    items: &[super::HarIdentityItem],
) -> DissectionReport {
    let summary_json = serde_json::to_string_pretty(items).unwrap_or_default();
    DissectionReport {
        artifact,
        pretty_primary: summary_json,
        pretty_secondary: None,
        language: "json",
        verification: VerificationSummary {
            state: VerificationState::NotApplicable,
            algorithm: String::new(),
            key_source: String::new(),
            summary: format!(
                "Extracted {} identity artifact(s) from {total_entries} HAR entries locally",
                items.len()
            ),
        },
        findings: Vec::new(),
        timeline: Vec::new(),
        xml_nodes: Vec::new(),
        decrypted_xml: None,
        summary_pairs: vec![
            ("Total HAR Entries".into(), total_entries.to_string()),
            ("Identity Artifacts".into(), items.len().to_string()),
        ],
    }
}

fn collect_text(doc: &Document<'_>, node: NodeId) -> String {
    let mut out = String::new();
    for child in doc.children(node) {
        if let Some(uppsala::NodeKind::Text(t)) = doc.node_kind(child) {
            out.push_str(t.as_ref());
        }
    }
    out.trim().to_owned()
}

fn human_delta(ts: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let diff = ts.signed_duration_since(now);
    let secs = diff.num_seconds();
    let abs = secs.unsigned_abs();
    let label = if abs >= 86400 {
        format!("{}d {}h", abs / 86400, (abs % 86400) / 3600)
    } else if abs >= 3600 {
        format!("{}h {}m", abs / 3600, (abs % 3600) / 60)
    } else if abs >= 60 {
        format!("{}m {}s", abs / 60, abs % 60)
    } else {
        format!("{abs}s")
    };
    if secs < 0 {
        format!("{label} ago")
    } else {
        format!("in {label}")
    }
}

pub(crate) fn pretty_xml(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len() + xml.len() / 8);
    let mut depth = 0usize;
    let mut rest = xml.trim();
    while !rest.is_empty() {
        if let Some(gt) = rest.find('>') {
            let token = &rest[..=gt];
            rest = &rest[gt + 1..];
            let trimmed = token.trim();
            if trimmed.starts_with("</") {
                depth = depth.saturating_sub(1);
            }
            if !out.is_empty() && trimmed.starts_with('<') {
                out.push('\n');
                for _ in 0..depth {
                    out.push_str("  ");
                }
            }
            out.push_str(trimmed);
            let is_self_closing = trimmed.ends_with("/>")
                || trimmed.starts_with("<?")
                || trimmed.starts_with("<!")
                || trimmed.starts_with("</");
            if trimmed.starts_with('<') && !is_self_closing {
                depth += 1;
            }
            if let Some(next_lt) = rest.find('<') {
                let text = rest[..next_lt].trim();
                if !text.is_empty() {
                    out.push_str(text);
                }
                rest = &rest[next_lt..];
            } else {
                let text = rest.trim();
                if !text.is_empty() {
                    out.push_str(text);
                }
                break;
            }
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

#[allow(dead_code)]
fn _assert_signing_key_type(_: &SigningKey) {}
