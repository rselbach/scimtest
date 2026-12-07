use std::io::Read;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use bergshamra::xml::uppsala;
use flate2::read::DeflateDecoder;
use serde_json::Value;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use url::Url;

use super::{ArtifactKind, CertInfo, DetectedBinding, HarIdentityItem, SamlMessageKind};

const MAX_INFLATE_BYTES: u64 = 2 << 20;

pub fn classify(raw: &str) -> ArtifactKind {
    let trimmed = strip_common_wrappers(raw);
    if trimmed.is_empty() {
        return ArtifactKind::Unknown {
            preview: String::new(),
        };
    }

    // 1. URL envelopes (?SAMLRequest=, ?SAMLResponse=, #id_token=, ?code=, etc.)
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && let Ok(url) = Url::parse(trimmed)
        && let Some(envelope) = classify_url(&url)
    {
        return envelope;
    }

    // 2. Compact JOSE (JWT / JWS = 3 parts, JWE = 5 parts)
    if let Some(jwt) = try_parse_jose(trimmed) {
        return jwt;
    }

    // 3. PEM blocks (X.509 certificates)
    if trimmed.contains("-----BEGIN CERTIFICATE-----")
        && let Some(chain) = parse_pem_chain(trimmed)
    {
        return chain;
    }

    // 4. JSON (HAR, SAML-tracer, OIDC Discovery, JWKS, SCIM Resource)
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(value) = serde_json::from_str::<Value>(trimmed)
        && let Some(artifact) = classify_json(value)
    {
        return artifact;
    }

    // 5. Raw XML (SAML messages or SAML Metadata)
    if trimmed.starts_with('<')
        && let Some(artifact) =
            classify_xml(trimmed, DetectedBinding::RawXml, None, None, None, None)
    {
        return artifact;
    }

    // 6. Query-string fragment (e.g. "SAMLRequest=...&RelayState=...&SigAlg=...&Signature=...")
    if trimmed.contains("SAMLRequest=") || trimmed.contains("SAMLResponse=") {
        let synthetic = format!("https://scimtest.local/inspect?{trimmed}");
        if let Ok(url) = Url::parse(&synthetic)
            && let Some(envelope) = classify_url(&url)
        {
            return envelope;
        }
    }

    // 7. Base64 or Deflate+Base64 encoded SAML / DER X.509
    if let Some(decoded) = try_decode_saml_blob(trimmed) {
        return decoded;
    }

    ArtifactKind::Unknown {
        preview: trimmed.chars().take(240).collect(),
    }
}

pub fn classify_bytes(bytes: &[u8]) -> ArtifactKind {
    // Check ASN.1 DER certificate magic (SEQUENCE 0x30 0x82 / 0x81)
    if bytes.len() > 32
        && bytes[0] == 0x30
        && let Ok((_, cert)) = x509_parser::parse_x509_certificate(bytes)
    {
        let info = cert_info_from_der(bytes, &cert);
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
            STANDARD
                .encode(bytes)
                .as_bytes()
                .chunks(64)
                .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
                .collect::<Vec<_>>()
                .join("\n")
        );
        return ArtifactKind::X509Chain {
            certs: vec![info],
            pem,
        };
    }

    match std::str::from_utf8(bytes) {
        Ok(text) => classify(text),
        Err(_) => ArtifactKind::Unknown {
            preview: format!("Binary payload ({} bytes)", bytes.len()),
        },
    }
}

fn strip_common_wrappers(raw: &str) -> &str {
    let mut s = raw.trim();
    if let Some(rest) = s
        .strip_prefix("Authorization:")
        .or_else(|| s.strip_prefix("authorization:"))
    {
        s = rest.trim();
    }
    if let Some(rest) = s
        .strip_prefix("Bearer ")
        .or_else(|| s.strip_prefix("bearer "))
        .or_else(|| s.strip_prefix("DPoP "))
    {
        s = rest.trim();
    }
    for prefix in ["id_token=", "access_token=", "logout_token=", "token="] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
            break;
        }
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = &s[1..s.len() - 1];
    }
    s.trim()
}

fn classify_url(url: &Url) -> Option<ArtifactKind> {
    let raw_query = url.query().unwrap_or_default();
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let find_param = |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };

    for saml_key in ["SAMLRequest", "SAMLResponse"] {
        if let Some(val) = find_param(saml_key) {
            let relay_state = find_param("RelayState");
            let sig_alg = find_param("SigAlg");
            let signature_b64 = find_param("Signature");
            let signed_query = extract_signed_redirect_query(raw_query, saml_key);
            if let Some(xml) = decode_saml_string(&val)
                && let Some(inner) = classify_xml(
                    &xml,
                    DetectedBinding::UrlQuery,
                    relay_state,
                    sig_alg,
                    signature_b64,
                    signed_query,
                )
            {
                return Some(ArtifactKind::UrlEnvelope {
                    url: url.to_string(),
                    extracted_label: saml_key.into(),
                    inner: Box::new(inner),
                });
            }
        }
    }

    for jwt_key in ["id_token", "access_token", "id_token_hint", "request"] {
        if let Some(val) = find_param(jwt_key)
            && let Some(inner) = try_parse_jose(&val)
        {
            return Some(ArtifactKind::UrlEnvelope {
                url: url.to_string(),
                extracted_label: jwt_key.into(),
                inner: Box::new(inner),
            });
        }
    }

    if let Some(fragment) = url.fragment() {
        for (k, v) in url::form_urlencoded::parse(fragment.as_bytes()) {
            if matches!(k.as_ref(), "id_token" | "access_token")
                && let Some(inner) = try_parse_jose(&v)
            {
                return Some(ArtifactKind::UrlEnvelope {
                    url: url.to_string(),
                    extracted_label: format!("#{k}"),
                    inner: Box::new(inner),
                });
            }
        }
    }

    None
}

fn extract_signed_redirect_query(raw_query: &str, primary_key: &str) -> Option<String> {
    let mut primary = None;
    let mut relay = None;
    let mut sig_alg = None;
    for part in raw_query.split('&') {
        if let Some((k, _)) = part.split_once('=') {
            if k == primary_key {
                primary = Some(part);
            } else if k == "RelayState" {
                relay = Some(part);
            } else if k == "SigAlg" {
                sig_alg = Some(part);
            }
        }
    }
    let primary = primary?;
    let sig_alg = sig_alg?;
    let mut parts = vec![primary];
    if let Some(relay) = relay {
        parts.push(relay);
    }
    parts.push(sig_alg);
    Some(parts.join("&"))
}

pub(crate) fn decode_b64url(input: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| URL_SAFE.decode(input))
        .ok()
}

fn try_parse_jose(input: &str) -> Option<ArtifactKind> {
    if input.contains(char::is_whitespace) {
        return None;
    }
    let parts: Vec<&str> = input.split('.').collect();
    match parts.len() {
        3 => {
            let header_bytes = decode_b64url(parts[0])?;
            let claims_bytes = decode_b64url(parts[1])?;
            let header: Value = serde_json::from_slice(&header_bytes).ok()?;
            let claims: Value = serde_json::from_slice(&claims_bytes).ok()?;
            if !header.is_object() {
                return None;
            }
            Some(ArtifactKind::JwtJws {
                header,
                claims,
                signing_input: format!("{}.{}", parts[0], parts[1]),
                signature_b64: parts[2].to_owned(),
                raw: input.to_owned(),
            })
        }
        5 => {
            let header_bytes = decode_b64url(parts[0])?;
            let header: Value = serde_json::from_slice(&header_bytes).ok()?;
            if !header.is_object() || header.get("enc").is_none() {
                return None;
            }
            Some(ArtifactKind::JwtJwe {
                header,
                raw: input.to_owned(),
            })
        }
        _ => None,
    }
}

pub(crate) fn parse_pem_chain(input: &str) -> Option<ArtifactKind> {
    let mut certs = Vec::new();
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let slice = &rest[start..];
        let Some(end_idx) = slice.find("-----END CERTIFICATE-----") else {
            break;
        };
        let block = &slice[..end_idx + "-----END CERTIFICATE-----".len()];
        if let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(block.as_bytes())
            && pem.label == "CERTIFICATE"
            && let Ok((_, cert)) = x509_parser::parse_x509_certificate(&pem.contents)
        {
            certs.push(cert_info_from_der(&pem.contents, &cert));
        }
        rest = &slice[end_idx + "-----END CERTIFICATE-----".len()..];
    }
    if certs.is_empty() {
        return None;
    }
    Some(ArtifactKind::X509Chain {
        certs,
        pem: input.to_owned(),
    })
}

pub(crate) fn cert_info_from_der(
    der: &[u8],
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> CertInfo {
    let sha1_bytes = Sha1::digest(der);
    let sha256_bytes = Sha256::digest(der);
    let hex_colon = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            sans.push(format!("{name:?}"));
        }
    }
    let key_bits = cert.public_key().parsed().ok().map(|pk| pk.key_size());
    let now_ts = chrono::Utc::now().timestamp();
    let not_before_ts = cert.validity().not_before.timestamp();
    let not_after_ts = cert.validity().not_after.timestamp();
    CertInfo {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial_hex: cert.raw_serial_as_string(),
        not_before: cert
            .validity()
            .not_before
            .to_rfc2822()
            .unwrap_or_else(|_| cert.validity().not_before.to_string()),
        not_after: cert
            .validity()
            .not_after
            .to_rfc2822()
            .unwrap_or_else(|_| cert.validity().not_after.to_string()),
        is_ca: cert.is_ca(),
        algorithm: cert.signature_algorithm.algorithm.to_id_string(),
        key_bits,
        sans,
        sha1_fingerprint: hex_colon(&sha1_bytes),
        sha256_fingerprint: hex_colon(&sha256_bytes),
        x5t_s256: URL_SAFE_NO_PAD.encode(sha256_bytes),
        expired: now_ts > not_after_ts,
        not_yet_valid: now_ts < not_before_ts,
    }
}

fn classify_json(value: Value) -> Option<ArtifactKind> {
    // HAR capture (`log.entries`)
    if let Some(entries) = value
        .get("log")
        .and_then(|l| l.get("entries"))
        .and_then(|e| e.as_array())
    {
        let items = extract_har_items(entries);
        return Some(ArtifactKind::HarCapture {
            total_entries: entries.len(),
            items,
        });
    }

    // JWKS (`keys: [...]`)
    if let Some(keys) = value.get("keys").and_then(|k| k.as_array()) {
        return Some(ArtifactKind::Jwks {
            key_count: keys.len(),
            json: value,
        });
    }

    // OIDC Discovery
    if let Some(issuer) = value.get("issuer").and_then(|i| i.as_str())
        && (value.get("authorization_endpoint").is_some()
            || value.get("jwks_uri").is_some()
            || value.get("token_endpoint").is_some())
    {
        return Some(ArtifactKind::OidcDiscovery {
            issuer: issuer.to_owned(),
            json: value,
        });
    }

    // SCIM Resource
    if let Some(schemas) = value.get("schemas").and_then(|s| s.as_array()) {
        let names: Vec<String> = schemas
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        if names.iter().any(|s| s.contains(":scim:")) {
            return Some(ArtifactKind::ScimResource {
                schemas: names,
                json: value,
            });
        }
    }

    None
}

fn extract_har_items(entries: &[Value]) -> Vec<HarIdentityItem> {
    let mut items = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let req = &entry["request"];
        let resp = &entry["response"];
        let method = req["method"].as_str().unwrap_or("GET").to_owned();
        let url = req["url"].as_str().unwrap_or_default().to_owned();
        let status = resp["status"].as_u64().unwrap_or(0) as u16;
        let lower_url = url.to_ascii_lowercase();

        // Check URL query/fragment for SAML or JWT
        if let Ok(parsed) = Url::parse(&url)
            && classify_url(&parsed).is_some()
        {
            items.push(HarIdentityItem {
                index,
                method: method.clone(),
                url: url.clone(),
                status,
                protocol: if lower_url.contains("saml") {
                    "SAML".into()
                } else {
                    "OIDC".into()
                },
                label: "URL Artifact".into(),
                raw_artifact: url.clone(),
            });
            continue;
        }

        // Check POST params for SAMLResponse / SAMLRequest
        if let Some(params) = req["postData"]["params"].as_array() {
            for param in params {
                let name = param["name"].as_str().unwrap_or_default();
                let val = param["value"].as_str().unwrap_or_default();
                if matches!(name, "SAMLResponse" | "SAMLRequest") && !val.is_empty() {
                    items.push(HarIdentityItem {
                        index,
                        method: method.clone(),
                        url: url.clone(),
                        status,
                        protocol: "SAML".into(),
                        label: name.into(),
                        raw_artifact: val.to_owned(),
                    });
                }
            }
        }

        // Check response JSON for id_token / access_token / discovery / jwks / scim
        if let Some(text) = resp["content"]["text"].as_str()
            && let Ok(body) = serde_json::from_str::<Value>(text)
        {
            for tok in ["id_token", "access_token"] {
                if let Some(jwt) = body.get(tok).and_then(|v| v.as_str())
                    && try_parse_jose(jwt).is_some()
                {
                    items.push(HarIdentityItem {
                        index,
                        method: method.clone(),
                        url: url.clone(),
                        status,
                        protocol: "OIDC".into(),
                        label: tok.into(),
                        raw_artifact: jwt.to_owned(),
                    });
                }
            }
            if body
                .get("schemas")
                .and_then(|s| s.as_array())
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|v| v.as_str().is_some_and(|s| s.contains(":scim:")))
                })
            {
                items.push(HarIdentityItem {
                    index,
                    method: method.clone(),
                    url: url.clone(),
                    status,
                    protocol: "SCIM".into(),
                    label: "SCIM Payload".into(),
                    raw_artifact: text.to_owned(),
                });
            }
        }
    }
    items
}

fn try_decode_saml_blob(input: &str) -> Option<ArtifactKind> {
    // Handle URL-encoded base64 (common when copied straight from browser URL bar)
    let percent_decoded = percent_encoding::percent_decode_str(input)
        .decode_utf8()
        .ok();
    let candidate = percent_decoded.as_deref().unwrap_or(input);
    let cleaned: String = candidate
        .chars()
        .map(|c| if c == ' ' { '+' } else { c })
        .filter(|c| !c.is_whitespace())
        .collect();
    let raw_bytes = STANDARD
        .decode(&cleaned)
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .ok()?;

    // Try raw Deflate first (HTTP-Redirect SAML binding)
    let mut inflated = Vec::new();
    let mut decoder = DeflateDecoder::new(&raw_bytes[..]).take(MAX_INFLATE_BYTES + 1);
    if decoder.read_to_end(&mut inflated).is_ok()
        && !inflated.is_empty()
        && (inflated.len() as u64) <= MAX_INFLATE_BYTES
        && let Ok(xml) = std::str::from_utf8(&inflated)
        && xml.trim_start().starts_with('<')
        && let Some(artifact) = classify_xml(
            xml.trim(),
            DetectedBinding::DeflateBase64Redirect,
            None,
            None,
            None,
            None,
        )
    {
        return Some(artifact);
    }

    // Try plain Base64 (HTTP-POST SAML binding)
    if let Ok(xml) = std::str::from_utf8(&raw_bytes)
        && xml.trim_start().starts_with('<')
        && let Some(artifact) = classify_xml(
            xml.trim(),
            DetectedBinding::Base64Post,
            None,
            None,
            None,
            None,
        )
    {
        return Some(artifact);
    }

    None
}

fn decode_saml_string(val: &str) -> Option<String> {
    let cleaned: String = val
        .chars()
        .map(|c| if c == ' ' { '+' } else { c })
        .filter(|c| !c.is_whitespace())
        .collect();
    let raw_bytes = STANDARD
        .decode(&cleaned)
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
        .ok()?;
    let mut inflated = Vec::new();
    let mut decoder = DeflateDecoder::new(&raw_bytes[..]).take(MAX_INFLATE_BYTES + 1);
    if decoder.read_to_end(&mut inflated).is_ok()
        && !inflated.is_empty()
        && (inflated.len() as u64) <= MAX_INFLATE_BYTES
        && let Ok(xml) = String::from_utf8(inflated)
        && xml.trim_start().starts_with('<')
    {
        return Some(xml);
    }
    String::from_utf8(raw_bytes)
        .ok()
        .filter(|xml| xml.trim_start().starts_with('<'))
}

fn classify_xml(
    xml: &str,
    binding: DetectedBinding,
    relay_state: Option<String>,
    sig_alg: Option<String>,
    signature_b64: Option<String>,
    raw_signed_query: Option<String>,
) -> Option<ArtifactKind> {
    let doc = uppsala::parse(xml).ok()?;
    let root = doc.document_element()?;
    let element = doc.element(root)?;
    let local: &str = element.name.local_name.as_ref();

    if local == "EntityDescriptor" || local == "EntitiesDescriptor" {
        let entity_id = element
            .get_attribute("entityID")
            .unwrap_or_default()
            .to_owned();
        let mut roles = Vec::new();
        for child in doc.children(root) {
            if let Some(el) = doc.element(child)
                && el.name.local_name.ends_with("Descriptor")
            {
                roles.push(el.name.local_name.to_string());
            }
        }
        return Some(ArtifactKind::SamlMetadata {
            entity_id,
            roles,
            xml: xml.to_owned(),
        });
    }

    let kind = match local {
        "AuthnRequest" => SamlMessageKind::AuthnRequest,
        "Response" => SamlMessageKind::Response,
        "Assertion" => SamlMessageKind::Assertion,
        "EncryptedAssertion" => SamlMessageKind::EncryptedAssertion,
        "LogoutRequest" => SamlMessageKind::LogoutRequest,
        "LogoutResponse" => SamlMessageKind::LogoutResponse,
        _ => return None,
    };

    Some(ArtifactKind::SamlMessage {
        binding,
        kind,
        xml: xml.to_owned(),
        relay_state,
        sig_alg,
        signature_b64,
        raw_signed_query,
    })
}
