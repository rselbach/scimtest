use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Utc};
use flate2::{Compression, write::DeflateEncoder};
use rand::RngCore;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    Error, Store,
    configuration::SettingsPatch,
    lab::{DissectionReport, TrustContext, inspect},
    model::{Environment, EnvironmentInput, EnvironmentPatch},
    slugify,
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalIdp {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub protocol: String,
    pub tunnel_exposed: bool,
    pub oidc_issuer: String,
    pub oidc_authorization_endpoint: String,
    pub oidc_token_endpoint: String,
    pub oidc_userinfo_endpoint: String,
    pub oidc_jwks_uri: String,
    pub oidc_end_session_endpoint: String,
    pub oidc_client_id: String,
    pub oidc_client_secret: String,
    pub oidc_scopes: String,
    pub oidc_use_pkce: bool,
    pub saml_idp_entity_id: String,
    pub saml_sso_url: String,
    pub saml_slo_url: String,
    pub saml_idp_certificate_pem: String,
    pub created_at: String,
}

impl ExternalIdp {
    pub fn new_draft(name: &str) -> Self {
        Self {
            id: format!("idp_{}", uuid::Uuid::new_v4().simple()),
            name: name.to_owned(),
            slug: slugify(name),
            protocol: "oidc".into(),
            tunnel_exposed: false,
            oidc_scopes: "openid profile email".into(),
            oidc_use_pkce: true,
            created_at: Utc::now().to_rfc3339(),
            ..Default::default()
        }
    }

    pub fn supports_oidc(&self) -> bool {
        matches!(self.protocol.as_str(), "oidc" | "both")
            || !self.oidc_authorization_endpoint.trim().is_empty()
    }

    pub fn supports_saml(&self) -> bool {
        matches!(self.protocol.as_str(), "saml" | "both") || !self.saml_sso_url.trim().is_empty()
    }

    pub fn oidc_callback_url(&self, base_url: &str) -> String {
        format!(
            "{}/rp/{}/oidc/callback",
            base_url.trim_end_matches('/'),
            self.slug
        )
    }

    pub fn saml_metadata_url(&self, base_url: &str) -> String {
        format!(
            "{}/rp/{}/saml/metadata",
            base_url.trim_end_matches('/'),
            self.slug
        )
    }

    pub fn saml_acs_url(&self, base_url: &str) -> String {
        format!(
            "{}/rp/{}/saml/acs",
            base_url.trim_end_matches('/'),
            self.slug
        )
    }

    pub fn saml_slo_url_sp(&self, base_url: &str) -> String {
        format!(
            "{}/rp/{}/saml/slo",
            base_url.trim_end_matches('/'),
            self.slug
        )
    }
}

#[derive(Clone, Debug)]
pub struct PendingOidcFlow {
    pub state: String,
    pub idp_id: String,
    pub pkce_verifier: String,
    pub nonce: String,
    pub redirect_uri: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct PendingSamlFlow {
    pub request_id: String,
    pub idp_id: String,
    pub acs_url: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RpCapture {
    pub id: String,
    pub idp_id: String,
    pub idp_name: String,
    pub protocol: String,
    pub received_at: String,
    pub subject: String,
    pub flow_note: String,
    pub raw_artifact: String,
    pub id_token: String,
    pub access_token: String,
    pub refresh_token: String,
    pub userinfo_json: String,
    pub dissect: Option<DissectionReport>,
    pub error: Option<String>,
}

#[derive(Default)]
struct RpMemory {
    pending_oidc: HashMap<String, PendingOidcFlow>,
    pending_saml: HashMap<String, PendingSamlFlow>,
    captures: Vec<RpCapture>,
}

#[derive(Clone, Default)]
pub struct RpRuntime(Arc<Mutex<RpMemory>>);

impl RpRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    fn random_token(bytes: usize) -> String {
        let mut buf = vec![0u8; bytes];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        URL_SAFE_NO_PAD.encode(buf)
    }

    pub fn start_oidc_login(
        &self,
        idp: &ExternalIdp,
        base_url: &str,
    ) -> Result<(String, PendingOidcFlow), Error> {
        let auth_ep = idp.oidc_authorization_endpoint.trim();
        if auth_ep.is_empty() {
            return Err(Error::Validation(
                "External IdP is missing `oidc_authorization_endpoint`".into(),
            ));
        }
        if idp.oidc_client_id.trim().is_empty() {
            return Err(Error::Validation(
                "External IdP is missing `oidc_client_id`".into(),
            ));
        }
        let state = Self::random_token(24);
        let nonce = Self::random_token(18);
        let pkce_verifier = Self::random_token(32);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes()));
        let redirect_uri = idp.oidc_callback_url(base_url);
        let scopes = if idp.oidc_scopes.trim().is_empty() {
            "openid profile email"
        } else {
            idp.oidc_scopes.trim()
        };

        let mut url = reqwest::Url::parse(auth_ep).map_err(|err| {
            Error::Validation(format!("Invalid authorization endpoint URL: {err}"))
        })?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code");
            q.append_pair("client_id", idp.oidc_client_id.trim());
            q.append_pair("redirect_uri", &redirect_uri);
            q.append_pair("scope", scopes);
            q.append_pair("state", &state);
            q.append_pair("nonce", &nonce);
            if idp.oidc_use_pkce {
                q.append_pair("code_challenge", &challenge);
                q.append_pair("code_challenge_method", "S256");
            }
        }

        let flow = PendingOidcFlow {
            state: state.clone(),
            idp_id: idp.id.clone(),
            pkce_verifier,
            nonce,
            redirect_uri,
            created_at: Utc::now(),
        };
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_oidc.insert(state, flow.clone());
        Ok((url.to_string(), flow))
    }

    pub fn take_oidc_flow(&self, state: &str) -> Option<PendingOidcFlow> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let flow = guard.pending_oidc.remove(state)?;
        if Utc::now()
            .signed_duration_since(flow.created_at)
            .num_minutes()
            > 15
        {
            return None;
        }
        Some(flow)
    }

    pub fn start_saml_login(
        &self,
        idp: &ExternalIdp,
        base_url: &str,
    ) -> Result<(String, PendingSamlFlow), Error> {
        let sso_url = idp.saml_sso_url.trim();
        if sso_url.is_empty() {
            return Err(Error::Validation(
                "External IdP is missing `saml_sso_url`".into(),
            ));
        }
        let request_id = format!("_rp_{}", uuid::Uuid::new_v4().simple());
        let issue_instant = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let issuer = idp.saml_metadata_url(base_url);
        let acs_url = idp.saml_acs_url(base_url);
        let xml = format!(
            r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{request_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{sso_url}" AssertionConsumerServiceURL="{acs_url}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>{issuer}</saml:Issuer></samlp:AuthnRequest>"#
        );
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(xml.as_bytes())
            .map_err(|err| Error::Validation(format!("Deflate AuthnRequest failed: {err}")))?;
        let deflated = encoder
            .finish()
            .map_err(|err| Error::Validation(format!("Deflate finish failed: {err}")))?;
        let encoded = STANDARD.encode(deflated);

        let mut url = reqwest::Url::parse(sso_url)
            .map_err(|err| Error::Validation(format!("Invalid SAML SSO URL: {err}")))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("SAMLRequest", &encoded);
            q.append_pair("RelayState", &request_id);
        }

        let flow = PendingSamlFlow {
            request_id: request_id.clone(),
            idp_id: idp.id.clone(),
            acs_url,
            created_at: Utc::now(),
        };
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_saml.insert(request_id, flow.clone());
        Ok((url.to_string(), flow))
    }

    pub fn take_saml_flow(&self, in_response_to: &str) -> Option<PendingSamlFlow> {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let flow = guard.pending_saml.remove(in_response_to)?;
        if Utc::now()
            .signed_duration_since(flow.created_at)
            .num_minutes()
            > 15
        {
            return None;
        }
        Some(flow)
    }

    pub fn record_capture(&self, capture: RpCapture) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        guard.captures.insert(0, capture);
        if guard.captures.len() > 50 {
            guard.captures.truncate(50);
        }
    }

    pub fn captures(&self, idp_id: Option<&str>) -> Vec<RpCapture> {
        let guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match idp_id {
            Some(id) => guard
                .captures
                .iter()
                .filter(|c| c.idp_id == id)
                .cloned()
                .collect(),
            None => guard.captures.clone(),
        }
    }

    pub fn clear_captures(&self, idp_id: Option<&str>) {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match idp_id {
            Some(id) => guard.captures.retain(|c| c.idp_id != id),
            None => guard.captures.clear(),
        }
    }
}

pub fn sp_metadata_xml(idp: &ExternalIdp, base_url: &str) -> String {
    let entity_id = idp.saml_metadata_url(base_url);
    let acs = idp.saml_acs_url(base_url);
    let slo = idp.saml_slo_url_sp(base_url);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{slo}"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{slo}"/>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#
    )
}

pub fn apply_oidc_discovery_json(idp: &mut ExternalIdp, raw_json: &str) -> Result<(), Error> {
    let val: Value = serde_json::from_str(raw_json)
        .map_err(|err| Error::Validation(format!("Invalid OIDC Discovery JSON: {err}")))?;
    let get = |k: &str| {
        val.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned()
    };
    let issuer = get("issuer");
    if issuer.is_empty() {
        return Err(Error::Validation(
            "OIDC Discovery JSON is missing `issuer`".into(),
        ));
    }
    idp.oidc_issuer = issuer;
    if let Some(v) = val.get("authorization_endpoint").and_then(Value::as_str) {
        idp.oidc_authorization_endpoint = v.trim().to_owned();
    }
    if let Some(v) = val.get("token_endpoint").and_then(Value::as_str) {
        idp.oidc_token_endpoint = v.trim().to_owned();
    }
    if let Some(v) = val.get("userinfo_endpoint").and_then(Value::as_str) {
        idp.oidc_userinfo_endpoint = v.trim().to_owned();
    }
    if let Some(v) = val.get("jwks_uri").and_then(Value::as_str) {
        idp.oidc_jwks_uri = v.trim().to_owned();
    }
    if let Some(v) = val.get("end_session_endpoint").and_then(Value::as_str) {
        idp.oidc_end_session_endpoint = v.trim().to_owned();
    }
    if idp.protocol == "saml" {
        idp.protocol = "both".into();
    } else if idp.protocol.is_empty() {
        idp.protocol = "oidc".into();
    }
    Ok(())
}

pub async fn fetch_oidc_discovery_into(
    idp: &mut ExternalIdp,
    input_url: &str,
) -> Result<(), Error> {
    let trimmed = input_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(Error::Validation("Discovery URL is required".into()));
    }
    let url = if trimmed.contains(".well-known/openid-configuration") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/.well-known/openid-configuration")
    };
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|err| Error::Validation(format!("HTTP client error: {err}")))?;
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|err| Error::Validation(format!("Fetch discovery failed: {err}")))?;
    if !resp.status().is_success() {
        return Err(Error::Validation(format!(
            "Discovery endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let body = resp
        .text()
        .await
        .map_err(|err| Error::Validation(format!("Read discovery body failed: {err}")))?;
    apply_oidc_discovery_json(idp, &body)
}

pub fn apply_saml_metadata_xml(idp: &mut ExternalIdp, raw_xml: &str) -> Result<(), Error> {
    let doc = bergshamra::xml::uppsala::parse(raw_xml)
        .map_err(|err| Error::Validation(format!("Invalid SAML Metadata XML: {err}")))?;
    if let Some(root) = doc.document_element()
        && let Some(el) = doc.element(root)
        && let Some(entity_id) = el.get_attribute("entityID")
    {
        idp.saml_idp_entity_id = entity_id.trim().to_owned();
    }
    let mut stack: Vec<bergshamra::xml::NodeId> = doc.document_element().into_iter().collect();
    while let Some(node) = stack.pop() {
        if let Some(elem) = doc.element(node) {
            let local = elem.name.local_name.as_ref();
            if local == "SingleSignOnService" {
                let binding = elem.get_attribute("Binding").unwrap_or("");
                let loc = elem.get_attribute("Location").unwrap_or("").trim();
                if !loc.is_empty()
                    && (idp.saml_sso_url.is_empty() || binding.contains("HTTP-Redirect"))
                {
                    idp.saml_sso_url = loc.to_owned();
                }
            } else if local == "SingleLogoutService" {
                let loc = elem.get_attribute("Location").unwrap_or("").trim();
                if !loc.is_empty() && idp.saml_slo_url.is_empty() {
                    idp.saml_slo_url = loc.to_owned();
                }
            } else if local == "X509Certificate" && idp.saml_idp_certificate_pem.is_empty() {
                let text = doc.text_content_deep(node);
                let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                if !clean.is_empty() {
                    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
                    for chunk in clean.as_bytes().chunks(64) {
                        if let Ok(line) = std::str::from_utf8(chunk) {
                            pem.push_str(line);
                            pem.push('\n');
                        }
                    }
                    pem.push_str("-----END CERTIFICATE-----\n");
                    idp.saml_idp_certificate_pem = pem;
                }
            }
        }
        let mut children = doc.children(node);
        children.reverse();
        stack.extend(children);
    }
    if idp.saml_idp_entity_id.is_empty() && idp.saml_sso_url.is_empty() {
        return Err(Error::Validation(
            "No SAML EntityDescriptor / SingleSignOnService found in XML".into(),
        ));
    }
    if idp.protocol == "oidc" {
        idp.protocol = "both".into();
    } else if idp.protocol.is_empty() {
        idp.protocol = "saml".into();
    }
    Ok(())
}

pub fn infer_persona(idp: &ExternalIdp) -> &'static str {
    let haystack = format!(
        "{} {} {}",
        idp.oidc_issuer.to_ascii_lowercase(),
        idp.saml_idp_entity_id.to_ascii_lowercase(),
        idp.name.to_ascii_lowercase()
    );
    if haystack.contains("microsoftonline")
        || haystack.contains("windows.net")
        || haystack.contains("entra")
        || haystack.contains("azure")
    {
        "entra"
    } else if haystack.contains("okta") {
        "okta"
    } else if haystack.contains("accounts.google.com") || haystack.contains("google") {
        "google"
    } else {
        "generic"
    }
}

/// Runs Pillar 2's Expert Info dissector against a captured artifact using optional fetched JWKS or SAML cert.
pub fn dissect_captured_artifact(
    store: &Store,
    raw: &str,
    extra_key: Option<&str>,
) -> DissectionReport {
    let trust = TrustContext::from_store(store, extra_key);
    inspect(raw, &trust)
}

impl Store {
    pub fn external_idps(&self) -> Result<Vec<ExternalIdp>, Error> {
        let connection = self.connection()?;
        let mut stmt = connection.prepare(
            "SELECT id, name, slug, protocol, tunnel_exposed,
                    oidc_issuer, oidc_authorization_endpoint, oidc_token_endpoint,
                    oidc_userinfo_endpoint, oidc_jwks_uri, oidc_end_session_endpoint,
                    oidc_client_id, oidc_client_secret, oidc_scopes, oidc_use_pkce,
                    saml_idp_entity_id, saml_sso_url, saml_slo_url, saml_idp_certificate_pem,
                    created_at
             FROM external_idps ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([], map_external_idp)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn external_idp(&self, id: &str) -> Result<ExternalIdp, Error> {
        let connection = self.connection()?;
        connection
            .query_row(
                "SELECT id, name, slug, protocol, tunnel_exposed,
                        oidc_issuer, oidc_authorization_endpoint, oidc_token_endpoint,
                        oidc_userinfo_endpoint, oidc_jwks_uri, oidc_end_session_endpoint,
                        oidc_client_id, oidc_client_secret, oidc_scopes, oidc_use_pkce,
                        saml_idp_entity_id, saml_sso_url, saml_slo_url, saml_idp_certificate_pem,
                        created_at
                 FROM external_idps WHERE id = ?1",
                [id],
                map_external_idp,
            )
            .optional()?
            .ok_or(Error::NotFound("external IdP"))
    }

    pub fn external_idp_by_slug(&self, slug: &str) -> Result<ExternalIdp, Error> {
        let connection = self.connection()?;
        connection
            .query_row(
                "SELECT id, name, slug, protocol, tunnel_exposed,
                        oidc_issuer, oidc_authorization_endpoint, oidc_token_endpoint,
                        oidc_userinfo_endpoint, oidc_jwks_uri, oidc_end_session_endpoint,
                        oidc_client_id, oidc_client_secret, oidc_scopes, oidc_use_pkce,
                        saml_idp_entity_id, saml_sso_url, saml_slo_url, saml_idp_certificate_pem,
                        created_at
                 FROM external_idps WHERE slug = ?1",
                [slug],
                map_external_idp,
            )
            .optional()?
            .ok_or(Error::NotFound("external IdP"))
    }

    pub fn save_external_idp(&self, idp: &ExternalIdp) -> Result<ExternalIdp, Error> {
        let name = idp.name.trim();
        if name.is_empty() {
            return Err(Error::Validation("External IdP name is required".into()));
        }
        let mut saved = idp.clone();
        saved.name = name.to_owned();
        if saved.id.trim().is_empty() {
            saved.id = format!("idp_{}", uuid::Uuid::new_v4().simple());
        }
        let slug = slugify(if saved.slug.trim().is_empty() {
            &saved.name
        } else {
            &saved.slug
        });
        if slug.is_empty() {
            return Err(Error::Validation("External IdP slug is invalid".into()));
        }
        saved.slug = slug;
        if saved.created_at.trim().is_empty() {
            saved.created_at = Utc::now().to_rfc3339();
        }
        if saved.protocol.trim().is_empty() {
            saved.protocol = "oidc".into();
        }

        let connection = self.connection()?;
        connection.execute(
            "INSERT INTO external_idps (
                id, name, slug, protocol, tunnel_exposed,
                oidc_issuer, oidc_authorization_endpoint, oidc_token_endpoint,
                oidc_userinfo_endpoint, oidc_jwks_uri, oidc_end_session_endpoint,
                oidc_client_id, oidc_client_secret, oidc_scopes, oidc_use_pkce,
                saml_idp_entity_id, saml_sso_url, saml_slo_url, saml_idp_certificate_pem,
                created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                slug = excluded.slug,
                protocol = excluded.protocol,
                tunnel_exposed = excluded.tunnel_exposed,
                oidc_issuer = excluded.oidc_issuer,
                oidc_authorization_endpoint = excluded.oidc_authorization_endpoint,
                oidc_token_endpoint = excluded.oidc_token_endpoint,
                oidc_userinfo_endpoint = excluded.oidc_userinfo_endpoint,
                oidc_jwks_uri = excluded.oidc_jwks_uri,
                oidc_end_session_endpoint = excluded.oidc_end_session_endpoint,
                oidc_client_id = excluded.oidc_client_id,
                oidc_client_secret = excluded.oidc_client_secret,
                oidc_scopes = excluded.oidc_scopes,
                oidc_use_pkce = excluded.oidc_use_pkce,
                saml_idp_entity_id = excluded.saml_idp_entity_id,
                saml_sso_url = excluded.saml_sso_url,
                saml_slo_url = excluded.saml_slo_url,
                saml_idp_certificate_pem = excluded.saml_idp_certificate_pem",
            params![
                saved.id,
                saved.name,
                saved.slug,
                saved.protocol,
                i64::from(saved.tunnel_exposed),
                saved.oidc_issuer,
                saved.oidc_authorization_endpoint,
                saved.oidc_token_endpoint,
                saved.oidc_userinfo_endpoint,
                saved.oidc_jwks_uri,
                saved.oidc_end_session_endpoint,
                saved.oidc_client_id,
                saved.oidc_client_secret,
                saved.oidc_scopes,
                i64::from(saved.oidc_use_pkce),
                saved.saml_idp_entity_id,
                saved.saml_sso_url,
                saved.saml_slo_url,
                saved.saml_idp_certificate_pem,
                saved.created_at,
            ],
        )?;
        drop(connection);
        self.changed();
        Ok(saved)
    }

    pub fn delete_external_idp(&self, id: &str) -> Result<(), Error> {
        let connection = self.connection()?;
        let affected = connection.execute("DELETE FROM external_idps WHERE id = ?1", [id])?;
        drop(connection);
        if affected == 0 {
            return Err(Error::NotFound("external IdP"));
        }
        self.changed();
        Ok(())
    }

    /// One-click "Clone External IdP as Local Environment": infers persona & protocol
    /// settings and seeds an anonymized Greendale Community College sample directory.
    pub fn clone_external_idp_to_local_env(
        &self,
        idp_id: &str,
        base_url: &str,
    ) -> Result<Environment, Error> {
        let idp = self.external_idp(idp_id)?;
        let persona = infer_persona(&idp);
        let twin_name = format!("{} (Local Twin)", idp.name);
        let mut slug = format!("{}-twin", idp.slug);
        if self.directory_by_slug(&slug).is_ok() {
            let suffix = &uuid::Uuid::new_v4().simple().to_string()[..6];
            slug = format!("{}-twin-{suffix}", idp.slug);
        }

        let created = self.create_environment(EnvironmentInput {
            name: twin_name,
            slug,
            ..Default::default()
        })?;
        self.seed_sample(&created.id)?;

        let base_client_id = if idp.oidc_client_id.trim().is_empty() {
            format!("twin-{}", idp.slug)
        } else {
            idp.oidc_client_id.clone()
        };
        let client_id_taken: bool = {
            let conn = self.connection()?;
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM apps WHERE oidc_client_id = ?1)",
                [&base_client_id],
                |row| row.get(0),
            )?
        };
        let client_id = if client_id_taken {
            let suffix = &uuid::Uuid::new_v4().simple().to_string()[..6];
            format!("{base_client_id}-twin-{suffix}")
        } else {
            base_client_id
        };
        let client_secret = if idp.oidc_client_secret.trim().is_empty() {
            "greendale-local-twin-secret".into()
        } else {
            idp.oidc_client_secret.clone()
        };

        let updated = self.update_environment(
            &created.id,
            EnvironmentPatch {
                settings: SettingsPatch {
                    persona: Some(persona.into()),
                    oidc_enabled: Some(idp.supports_oidc()),
                    oidc_client_id: Some(client_id),
                    oidc_client_secret: Some(client_secret),
                    oidc_redirect_uris: Some(vec![idp.oidc_callback_url(base_url)]),
                    include_groups_claim: Some(true),
                    saml_enabled: Some(idp.supports_saml()),
                    saml_entity_id: Some(idp.saml_metadata_url(base_url)),
                    saml_acs_url: Some(idp.saml_acs_url(base_url)),
                    saml_slo_url: Some(idp.saml_slo_url_sp(base_url)),
                    ..Default::default()
                },
                ..Default::default()
            },
        )?;
        Ok(updated)
    }
}

fn map_external_idp(row: &rusqlite::Row<'_>) -> rusqlite::Result<ExternalIdp> {
    Ok(ExternalIdp {
        id: row.get(0)?,
        name: row.get(1)?,
        slug: row.get(2)?,
        protocol: row.get(3)?,
        tunnel_exposed: row.get::<_, i64>(4)? != 0,
        oidc_issuer: row.get(5)?,
        oidc_authorization_endpoint: row.get(6)?,
        oidc_token_endpoint: row.get(7)?,
        oidc_userinfo_endpoint: row.get(8)?,
        oidc_jwks_uri: row.get(9)?,
        oidc_end_session_endpoint: row.get(10)?,
        oidc_client_id: row.get(11)?,
        oidc_client_secret: row.get(12)?,
        oidc_scopes: row.get(13)?,
        oidc_use_pkce: row.get::<_, i64>(14)? != 0,
        saml_idp_entity_id: row.get(15)?,
        saml_sso_url: row.get(16)?,
        saml_slo_url: row.get(17)?,
        saml_idp_certificate_pem: row.get(18)?,
        created_at: row.get(19)?,
    })
}
