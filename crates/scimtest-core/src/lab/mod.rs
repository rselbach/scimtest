//! Air-gapped Identity Inspector & Crypto Lab.
//!
//! Hard invariant: this module never imports `reqwest` or performs network I/O.
//! Every classifier, verifier, dissector, differ, mutator, and PKI generator runs
//! 100% locally in-process.

mod classify;
mod diff;
mod dissect;
mod mutate;
mod pki;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use classify::{classify, classify_bytes};
pub use diff::{DiffOptions, SemanticDiff, semantic_diff};
pub use dissect::{TrustContext, TrustedKey, dissect, inspect, inspect_bytes};
pub use mutate::{MutationMode, MutationRequest, MutationResult, mutate};
pub use pki::{CertPreset, KeyAlgorithm, LabKey, LabKeyKind, LabKeyView};

/// Generates a signed SAML Response carrying an unsigned forged sibling Assertion
/// plus a NameID XML comment injection, useful for testing/demoing the XSW dissector.
pub fn sample_xsw_saml(store: &crate::Store, env_id: Option<&str>) -> Result<String, crate::Error> {
    let key = match env_id {
        Some(id) => store.active_signing_key(id)?,
        None => crate::signing::SigningKey::generate(
            "sample-lab".into(),
            crate::signing::CertificateValidity::Standard,
            Utc::now(),
        )?,
    };
    let valid = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_signed_troy" IssueInstant="2026-01-01T00:00:00Z" Version="2.0"><saml:Issuer>http://127.0.0.1:8080/saml/greendale/metadata</saml:Issuer><saml:Subject><saml:NameID>troy@greendale.edu</saml:NameID></saml:Subject></saml:Assertion>"#;
    let signed = crate::saml::sign_xml(valid, &key)?;
    Ok(format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp_xsw" IssueInstant="2026-01-01T00:00:00Z" Version="2.0"><saml:Issuer>http://127.0.0.1:8080/saml/greendale/metadata</saml:Issuer><saml:Assertion ID="_forged_jeff" IssueInstant="2026-01-01T00:00:00Z" Version="2.0"><saml:Issuer>http://127.0.0.1:8080/saml/greendale/metadata</saml:Issuer><saml:Subject><saml:NameID>jeff<!---->@greendale.edu</saml:NameID></saml:Subject></saml:Assertion>{signed}</samlp:Response>"#
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectedBinding {
    RawXml,
    Base64Post,
    DeflateBase64Redirect,
    UrlQuery,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamlMessageKind {
    AuthnRequest,
    Response,
    Assertion,
    EncryptedAssertion,
    LogoutRequest,
    LogoutResponse,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HarIdentityItem {
    pub index: usize,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub protocol: String,
    pub label: String,
    pub raw_artifact: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ArtifactKind {
    JwtJws {
        header: Value,
        claims: Value,
        signing_input: String,
        signature_b64: String,
        raw: String,
    },
    JwtJwe {
        header: Value,
        raw: String,
    },
    SamlMessage {
        binding: DetectedBinding,
        kind: SamlMessageKind,
        xml: String,
        relay_state: Option<String>,
        sig_alg: Option<String>,
        signature_b64: Option<String>,
        raw_signed_query: Option<String>,
    },
    SamlMetadata {
        entity_id: String,
        roles: Vec<String>,
        xml: String,
    },
    OidcDiscovery {
        issuer: String,
        json: Value,
    },
    Jwks {
        key_count: usize,
        json: Value,
    },
    X509Chain {
        certs: Vec<CertInfo>,
        pem: String,
    },
    ScimResource {
        schemas: Vec<String>,
        json: Value,
    },
    HarCapture {
        total_entries: usize,
        items: Vec<HarIdentityItem>,
    },
    UrlEnvelope {
        url: String,
        extracted_label: String,
        inner: Box<ArtifactKind>,
    },
    Unknown {
        preview: String,
    },
}

impl ArtifactKind {
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::JwtJws { .. } => "JWT / JWS",
            Self::JwtJwe { .. } => "JWT / JWE",
            Self::SamlMessage { kind, .. } => match kind {
                SamlMessageKind::AuthnRequest => "SAML AuthnRequest",
                SamlMessageKind::Response => "SAML Response",
                SamlMessageKind::Assertion => "SAML Assertion",
                SamlMessageKind::EncryptedAssertion => "SAML EncryptedAssertion",
                SamlMessageKind::LogoutRequest => "SAML LogoutRequest",
                SamlMessageKind::LogoutResponse => "SAML LogoutResponse",
                SamlMessageKind::Unknown => "SAML XML",
            },
            Self::SamlMetadata { .. } => "SAML Metadata",
            Self::OidcDiscovery { .. } => "OIDC Discovery",
            Self::Jwks { .. } => "JWKS",
            Self::X509Chain { .. } => "X.509 Certificate",
            Self::ScimResource { .. } => "SCIM Resource",
            Self::HarCapture { .. } => "HAR Capture",
            Self::UrlEnvelope { .. } => "Auth URL Envelope",
            Self::Unknown { .. } => "Unrecognized Payload",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    Error,
    Warning,
    Info,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpertFinding {
    pub severity: Severity,
    pub code: String,
    pub title: String,
    pub detail: String,
    pub spec_ref: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationState {
    VerifiedTrusted,
    VerifiedEmbeddedOnly,
    InvalidSignature,
    Unsigned,
    UnverifiedNoKey,
    NotApplicable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationSummary {
    pub state: VerificationState,
    pub algorithm: String,
    pub key_source: String,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeClaim {
    pub name: String,
    pub timestamp: DateTime<Utc>,
    pub delta: String,
    pub ok: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XmlSignBadge {
    Signed,
    Unsigned,
    Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct XmlNodeSummary {
    pub depth: usize,
    pub name: String,
    pub id_attr: Option<String>,
    pub badge: XmlSignBadge,
    pub preview: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub is_ca: bool,
    pub algorithm: String,
    pub key_bits: Option<usize>,
    pub sans: Vec<String>,
    pub sha1_fingerprint: String,
    pub sha256_fingerprint: String,
    pub x5t_s256: String,
    pub expired: bool,
    pub not_yet_valid: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DissectionReport {
    pub artifact: ArtifactKind,
    pub pretty_primary: String,
    pub pretty_secondary: Option<String>,
    pub language: &'static str,
    pub verification: VerificationSummary,
    pub findings: Vec<ExpertFinding>,
    pub timeline: Vec<TimeClaim>,
    pub xml_nodes: Vec<XmlNodeSummary>,
    pub decrypted_xml: Option<String>,
    pub summary_pairs: Vec<(String, String)>,
}

#[cfg(test)]
mod tests;
