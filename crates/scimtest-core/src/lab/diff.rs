use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::LazyLock;

use super::{ArtifactKind, classify::classify, dissect::pretty_xml};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffOptions {
    pub ignore_timestamps_and_ids: bool,
    pub ignore_signatures: bool,
    pub canonicalize_order: bool,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            ignore_timestamps_and_ids: true,
            ignore_signatures: true,
            canonicalize_order: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticDiff {
    pub left_kind: String,
    pub right_kind: String,
    pub left_normalized: String,
    pub right_normalized: String,
    pub identical: bool,
}

pub fn semantic_diff(left: &str, right: &str, options: DiffOptions) -> SemanticDiff {
    let left_art = classify(left);
    let right_art = classify(right);
    let left_normalized = normalize_artifact(&left_art, left, options);
    let right_normalized = normalize_artifact(&right_art, right, options);
    let identical = left_normalized == right_normalized;
    SemanticDiff {
        left_kind: left_art.kind_label().into(),
        right_kind: right_art.kind_label().into(),
        left_normalized,
        right_normalized,
        identical,
    }
}

fn normalize_artifact(artifact: &ArtifactKind, raw: &str, options: DiffOptions) -> String {
    match artifact {
        ArtifactKind::UrlEnvelope { inner, .. } => normalize_artifact(inner, raw, options),
        ArtifactKind::JwtJws {
            header,
            claims,
            signature_b64,
            ..
        } => {
            let mut combined = Map::new();
            combined.insert("header".into(), normalize_json(header, options));
            combined.insert("claims".into(), normalize_json(claims, options));
            if !options.ignore_signatures {
                combined.insert("signature".into(), Value::String(signature_b64.clone()));
            }
            serde_json::to_string_pretty(&Value::Object(combined)).unwrap_or_default()
        }
        ArtifactKind::OidcDiscovery { json, .. }
        | ArtifactKind::Jwks { json, .. }
        | ArtifactKind::ScimResource { json, .. } => {
            serde_json::to_string_pretty(&normalize_json(json, options)).unwrap_or_default()
        }
        ArtifactKind::SamlMessage { xml, .. } | ArtifactKind::SamlMetadata { xml, .. } => {
            normalize_xml(xml, options)
        }
        ArtifactKind::X509Chain { certs, .. } => {
            let val = serde_json::to_value(certs).unwrap_or(Value::Null);
            serde_json::to_string_pretty(&normalize_json(&val, options)).unwrap_or_default()
        }
        _ => {
            if let Ok(json) = serde_json::from_str::<Value>(raw.trim()) {
                serde_json::to_string_pretty(&normalize_json(&json, options)).unwrap_or_default()
            } else {
                raw.trim().to_owned()
            }
        }
    }
}

fn normalize_json(value: &Value, options: DiffOptions) -> Value {
    const VOLATILE_KEYS: &[&str] = &[
        "iat",
        "exp",
        "nbf",
        "auth_time",
        "jti",
        "sid",
        "nonce",
        "at_hash",
        "c_hash",
        "created_at",
        "updated_at",
    ];
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            if options.canonicalize_order {
                entries.sort_by(|a, b| a.0.cmp(b.0));
            }
            let mut out = Map::new();
            for (k, v) in entries {
                if options.ignore_timestamps_and_ids && VOLATILE_KEYS.contains(&k.as_str()) {
                    out.insert(k.clone(), Value::String("<normalized>".into()));
                } else {
                    out.insert(k.clone(), normalize_json(v, options));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|v| normalize_json(v, options)).collect()),
        other => other.clone(),
    }
}

static XML_SIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<(?:ds:)?SignatureValue[^>]*>.*?</(?:ds:)?SignatureValue>").unwrap()
});
static XML_DIGEST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)<(?:ds:)?DigestValue[^>]*>.*?</(?:ds:)?DigestValue>").unwrap()
});
static XML_VOLATILE_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(ID|InResponseTo|IssueInstant|NotBefore|NotOnOrAfter|AuthnInstant|SessionIndex|SessionNotOnOrAfter)="[^"]*""#).unwrap()
});

fn normalize_xml(xml: &str, options: DiffOptions) -> String {
    let mut text = pretty_xml(xml);
    if options.ignore_signatures {
        text = XML_SIG_RE
            .replace_all(&text, "<ds:SignatureValue><normalized></ds:SignatureValue>")
            .into_owned();
        text = XML_DIGEST_RE
            .replace_all(&text, "<ds:DigestValue><normalized></ds:DigestValue>")
            .into_owned();
    }
    if options.ignore_timestamps_and_ids {
        text = XML_VOLATILE_ATTR_RE
            .replace_all(&text, r#"$1="<normalized>""#)
            .into_owned();
    }
    text
}
