use crate::Error;
use axum::http::{HeaderMap, StatusCode, Version};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    sync::{Arc, LazyLock, Mutex},
};

pub(crate) const MAX_TRAFFIC_ENTRIES: usize = 100;
pub(crate) const MAX_TRAFFIC_TOTAL_BYTES: usize = 4 << 20;
pub(crate) const MAX_CAPTURED_TRAFFIC_BODY_BYTES: usize = 64 << 10;

#[derive(Clone, Copy, Default)]
pub struct Settings {
    pub debug: bool,
    pub record: bool,
    pub record_secrets: bool,
}
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct TrafficEntry {
    pub key: String,
    pub time: String,
    pub method: String,
    pub path: String,
    pub status: String,
    pub status_class: String,
    pub is_error: bool,
    pub protocol: String,
    pub raw: String,
}
#[derive(Clone, Default, Serialize)]
pub struct Snapshot {
    pub record: bool,
    pub record_secrets: bool,
    pub entries: Vec<String>,
}
impl Snapshot {
    pub fn parsed_entries(&self) -> Vec<TrafficEntry> {
        self.entries
            .iter()
            .enumerate()
            .map(|(index, raw)| parse_traffic_entry(raw, index))
            .collect()
    }
}
#[derive(Default)]
struct State {
    settings: Settings,
    entries: VecDeque<String>,
    total_bytes: usize,
}
struct Inner {
    state: Mutex<State>,
    revision: tokio::sync::watch::Sender<u64>,
}
#[derive(Clone)]
pub struct Diagnostics(Arc<Inner>);
impl Default for Diagnostics {
    fn default() -> Self {
        let (revision, _) = tokio::sync::watch::channel(0);
        Self(Arc::new(Inner {
            state: Mutex::new(State::default()),
            revision,
        }))
    }
}
impl Diagnostics {
    pub(crate) fn saml_logout(
        &self,
        outcome: &str,
        messages: &[(&str, &str)],
    ) -> Result<(), Error> {
        let settings = self.settings()?;
        if !settings.debug && !settings.record {
            return Ok(());
        }
        let mut text = format!(
            "===== SAML Single Logout {} =====\n",
            chrono::Utc::now().to_rfc3339()
        );
        for (heading, xml) in messages {
            text.push_str(&format!("----- {heading} -----\n{xml}\n"));
        }
        text.push_str(&format!(
            "----- outcome -----\n{outcome}\n===== end SAML Single Logout ====="
        ));
        self.record(text, settings)
    }
    pub(crate) fn backchannel(
        &self,
        uri: &str,
        token: &str,
        status: Option<StatusCode>,
        headers: &HeaderMap,
        response: &[u8],
    ) -> Result<(), Error> {
        let settings = self.settings()?;
        if !settings.debug && !settings.record {
            return Ok(());
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("logout_token", token)
            .finish();
        let mut request_headers = HeaderMap::new();
        request_headers.insert(
            "content-type",
            axum::http::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        self.record(
            transcript(
                Exchange {
                    title: "Back-channel logout",
                    method: "POST",
                    uri,
                    version: Version::HTTP_11,
                    request_headers: &request_headers,
                    request_body: body.as_bytes(),
                    status,
                    response_headers: headers,
                    response_body: response,
                },
                settings,
            ),
            settings,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scim(
        &self,
        method: &str,
        uri: &str,
        bearer_token: &str,
        request_body: &[u8],
        status: Option<StatusCode>,
        response_headers: &HeaderMap,
        response_body: &[u8],
    ) -> Result<(), Error> {
        let settings = self.settings()?;
        if !settings.debug && !settings.record {
            return Ok(());
        }
        let mut request_headers = HeaderMap::new();
        request_headers.insert(
            "accept",
            axum::http::HeaderValue::from_static("application/scim+json"),
        );
        if !request_body.is_empty() {
            request_headers.insert(
                "content-type",
                axum::http::HeaderValue::from_static("application/scim+json"),
            );
        }
        if !bearer_token.is_empty()
            && let Ok(value) = axum::http::HeaderValue::from_str(&format!("Bearer {bearer_token}"))
        {
            request_headers.insert("authorization", value);
        }
        self.record(
            transcript(
                Exchange {
                    title: "SCIM",
                    method,
                    uri,
                    version: Version::HTTP_11,
                    request_headers: &request_headers,
                    request_body,
                    status,
                    response_headers,
                    response_body,
                },
                settings,
            ),
            settings,
        )
    }
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.0.revision.subscribe()
    }
    pub fn settings(&self) -> Result<Settings, Error> {
        Ok(self.0.state.lock().map_err(|_| Error::Lock)?.settings)
    }
    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        let state = self.0.state.lock().map_err(|_| Error::Lock)?;
        Ok(Snapshot {
            record: state.settings.record,
            record_secrets: state.settings.record_secrets,
            entries: state.entries.iter().cloned().collect(),
        })
    }
    pub fn parsed_entries(&self) -> Result<Vec<TrafficEntry>, Error> {
        Ok(self.snapshot()?.parsed_entries())
    }
    pub fn update(
        &self,
        debug: Option<bool>,
        record: Option<bool>,
        secrets: Option<bool>,
    ) -> Result<(), Error> {
        let mut state = self.0.state.lock().map_err(|_| Error::Lock)?;
        if let Some(debug) = debug {
            state.settings.debug = debug;
        }
        if let Some(record) = record {
            state.settings.record = record;
        }
        if let Some(secrets) = secrets {
            state.settings.record_secrets = secrets;
        }
        state.settings.record_secrets &= state.settings.record;
        drop(state);
        self.changed();
        Ok(())
    }
    pub fn clear(&self) -> Result<(), Error> {
        let mut state = self.0.state.lock().map_err(|_| Error::Lock)?;
        state.entries.clear();
        state.total_bytes = 0;
        drop(state);
        self.changed();
        Ok(())
    }
    pub(crate) fn record(&self, mut text: String, settings: Settings) -> Result<(), Error> {
        if settings.debug {
            use std::io::Write;
            let mut output = std::io::stdout().lock();
            writeln!(output, "\n{text}")?;
        }
        if settings.record {
            if text.len() > MAX_TRAFFIC_TOTAL_BYTES {
                text = truncate_to(&text, MAX_TRAFFIC_TOTAL_BYTES);
            }
            let mut state = self.0.state.lock().map_err(|_| Error::Lock)?;
            state.total_bytes += text.len();
            state.entries.push_front(text);
            while state.entries.len() > MAX_TRAFFIC_ENTRIES
                || (state.entries.len() > 1 && state.total_bytes > MAX_TRAFFIC_TOTAL_BYTES)
            {
                if let Some(removed) = state.entries.pop_back() {
                    state.total_bytes = state.total_bytes.saturating_sub(removed.len());
                }
            }
            drop(state);
            self.changed();
        }
        Ok(())
    }
    fn changed(&self) {
        self.0
            .revision
            .send_modify(|value| *value = value.wrapping_add(1));
    }
}

pub(crate) struct Exchange<'a> {
    pub title: &'a str,
    pub method: &'a str,
    pub uri: &'a str,
    pub version: Version,
    pub request_headers: &'a HeaderMap,
    pub request_body: &'a [u8],
    pub status: Option<StatusCode>,
    pub response_headers: &'a HeaderMap,
    pub response_body: &'a [u8],
}
pub(crate) fn transcript(exchange: Exchange<'_>, settings: Settings) -> String {
    let secrets = settings.record_secrets;
    let uri = if secrets {
        exchange.uri.into()
    } else {
        redact_url(exchange.uri)
    };
    let request_heading = if exchange.title == "Back-channel logout" {
        "request to app"
    } else {
        "request from RP"
    };
    let response_heading = if exchange.title == "Back-channel logout" {
        "response from app"
    } else {
        "response to RP"
    };
    let mut output = format!(
        "===== {} {} =====\n----- {request_heading} -----\n{} {} {:?}\n",
        exchange.title,
        chrono::Utc::now().to_rfc3339(),
        exchange.method,
        uri,
        exchange.version
    );
    write_headers(&mut output, exchange.request_headers, secrets);
    if !exchange.request_body.is_empty() {
        output.push('\n');
        output.push_str(&body(
            content_type(exchange.request_headers),
            exchange.request_body,
            secrets,
        ));
        output.push('\n');
    }
    if let Some((_, query)) = exchange.uri.split_once('?') {
        decoded_form(&mut output, query, secrets);
    }
    if content_type_is_form(content_type(exchange.request_headers)) {
        decoded_form(
            &mut output,
            &String::from_utf8_lossy(exchange.request_body),
            secrets,
        );
    }
    if let Some(status) = exchange.status {
        output.push_str(&format!(
            "----- {response_heading} -----\nHTTP {} {}\n",
            status.as_u16(),
            status.canonical_reason().unwrap_or_default()
        ));
    } else {
        output.push_str("----- no response -----\n");
    }
    write_headers(&mut output, exchange.response_headers, secrets);
    if !exchange.response_body.is_empty() {
        output.push('\n');
        output.push_str(&body(
            content_type(exchange.response_headers),
            exchange.response_body,
            secrets,
        ));
        output.push('\n');
    }
    let response = String::from_utf8_lossy(exchange.response_body);
    for (name, value) in hidden_values(&response) {
        if name.eq_ignore_ascii_case("SAMLRequest")
            || secrets && name.eq_ignore_ascii_case("SAMLResponse")
        {
            decoded_saml(&mut output, &name, &value);
        }
    }
    if let Some(location) = exchange
        .response_headers
        .get("location")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once('?').map(|(_, query)| query))
    {
        decoded_form(&mut output, location, secrets);
    }
    if secrets
        && let Ok(Value::Object(values)) = serde_json::from_slice::<Value>(exchange.response_body)
    {
        for name in ["id_token", "access_token"] {
            if let Some(token) = values.get(name).and_then(Value::as_str) {
                decoded_jwt(&mut output, name, token);
            }
        }
    }
    output.push_str(&format!("===== end {} =====", exchange.title));
    output
}
fn content_type(headers: &HeaderMap) -> &str {
    headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}
fn write_headers(output: &mut String, headers: &HeaderMap, secrets: bool) {
    let mut names = headers.keys().map(|name| name.as_str()).collect::<Vec<_>>();
    names.sort_unstable();
    for name in names {
        for value in headers.get_all(name) {
            let value = value.to_str().unwrap_or("[binary header]");
            // Desktop pairing credentials are independent of the protocol under test.
            let value = if secrets && name == "cookie" {
                value
                    .split(';')
                    .map(str::trim)
                    .filter(|part| {
                        !part.starts_with("scimtest_pair_")
                            && !part.starts_with("scimtest_pending_")
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            } else if !secrets
                && [
                    "authorization",
                    "proxy-authorization",
                    "cookie",
                    "set-cookie",
                    "x-scimtest-instance-token",
                ]
                .contains(&name)
            {
                "[REDACTED]".into()
            } else if !secrets && name == "location" {
                redact_url(value)
            } else {
                value.into()
            };
            output.push_str(&format!("{name}: {value}\n"));
        }
    }
}
fn sensitive(name: &str) -> bool {
    [
        "client_secret",
        "code",
        "code_verifier",
        "access_token",
        "id_token",
        "id_token_hint",
        "refresh_token",
        "logout_token",
        "token",
        "assertion",
        "samlresponse",
    ]
    .contains(&name.to_ascii_lowercase().as_str())
}
fn redact_form(value: &str) -> String {
    let mut output = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in url::form_urlencoded::parse(value.as_bytes()) {
        output.append_pair(
            &key,
            if sensitive(&key) {
                "[REDACTED]"
            } else {
                &value
            },
        );
    }
    output.finish()
}
fn redact_url(value: &str) -> String {
    let Some((path, query)) = value.split_once('?') else {
        return value.into();
    };
    if !url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| sensitive(&name)) {
        return value.into();
    }
    format!("{path}?{}", redact_form(query))
}
fn content_type_is_form(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
}
fn content_type_is_json(content_type: &str) -> bool {
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    media_type == "application/json" || media_type.ends_with("+json")
}
fn valid_form_encoding(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}
fn truncate_to(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut end = limit;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n... [truncated]", &text[..end])
}
fn body(content_type: &str, bytes: &[u8], secrets: bool) -> String {
    let text = String::from_utf8_lossy(bytes);
    if secrets {
        return truncate_to(&text, MAX_CAPTURED_TRAFFIC_BODY_BYTES);
    }
    if content_type_is_form(content_type) {
        if !valid_form_encoding(&text) {
            return "[REDACTED]".into();
        }
        return truncate_to(&redact_form(&text), MAX_CAPTURED_TRAFFIC_BODY_BYTES);
    }
    if content_type_is_json(content_type) {
        let Ok(mut value) = serde_json::from_slice::<Value>(bytes) else {
            return "[malformed JSON omitted while secrets are hidden]".into();
        };
        redact_json(&mut value);
        let rendered =
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| "[unavailable JSON]".into());
        return truncate_to(&rendered, MAX_CAPTURED_TRAFFIC_BODY_BYTES);
    }
    let redacted = INPUT.replace_all(&text, |captures: &regex::Captures<'_>| {
        let tag = &captures[0];
        let name = attributes(tag)
            .into_iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("name"))
            .map(|(_, value)| value);
        if !name.as_ref().is_some_and(|name| sensitive(name)) {
            return tag.to_owned();
        }
        ATTRIBUTE
            .replace_all(tag, |attribute: &regex::Captures<'_>| {
                if attribute[1].eq_ignore_ascii_case("value") {
                    "value=\"[REDACTED]\"".into()
                } else {
                    attribute[0].to_owned()
                }
            })
            .into_owned()
    });
    let redacted = TRUNCATED_HIDDEN_INPUT.replace_all(&redacted, "${1}[REDACTED]");
    truncate_to(&redacted, MAX_CAPTURED_TRAFFIC_BODY_BYTES)
}
fn redact_json(value: &mut Value) {
    match value {
        Value::Object(values) => {
            for (key, value) in values {
                if sensitive(key) {
                    *value = Value::String("[REDACTED]".into());
                } else {
                    redact_json(value);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                redact_json(value);
            }
        }
        _ => {}
    }
}
static INPUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<input\b[^>]*>").expect("valid input pattern"));
static TRUNCATED_HIDDEN_INPUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)(<input\b[^>]*\bname\s*=\s*"(?:SAMLResponse|code|access_token|id_token|client_secret)"[^>]*\bvalue\s*=\s*")[^"]*$"#,
    )
    .expect("valid truncated input pattern")
});
static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\b(name|value)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#)
        .expect("valid attribute pattern")
});
fn attributes(tag: &str) -> Vec<(String, String)> {
    ATTRIBUTE
        .captures_iter(tag)
        .map(|attribute| {
            (
                attribute[1].into(),
                attribute
                    .get(2)
                    .or_else(|| attribute.get(3))
                    .or_else(|| attribute.get(4))
                    .map(|value| value.as_str())
                    .unwrap_or_default()
                    .into(),
            )
        })
        .collect()
}
fn hidden_values(html: &str) -> Vec<(String, String)> {
    INPUT
        .find_iter(html)
        .filter_map(|tag| {
            let attributes = attributes(tag.as_str());
            let name = attributes
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("name"))?
                .1
                .clone();
            let value = attributes
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("value"))?
                .1
                .clone();
            Some((name, value))
        })
        .collect()
}
fn decoded_form(output: &mut String, query: &str, secrets: bool) {
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key == "SAMLRequest" || key == "SAMLResponse" && secrets {
            decoded_saml(output, &key, &value);
        }
        if key == "logout_token" {
            decoded_jwt(output, &key, &value);
        }
    }
}
fn decoded_saml(output: &mut String, name: &str, value: &str) {
    if let Ok(xml) = crate::saml::decode_message(value) {
        output.push_str(&format!("\n----- decoded {name} -----\n{xml}\n"));
    }
}
fn decoded_jwt(output: &mut String, name: &str, value: &str) {
    let parts = value.split('.').collect::<Vec<_>>();
    if parts.len() != 3 {
        return;
    }
    let decoded = parts[..2]
        .iter()
        .map(|part| {
            URL_SAFE_NO_PAD
                .decode(part)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        })
        .collect::<Option<Vec<_>>>();
    if let Some(decoded) = decoded {
        output.push_str(&format!(
            "\n----- decoded {name} -----\n{}\n{}\n",
            decoded[0], decoded[1]
        ));
    }
}

pub fn parse_traffic_entry(raw: &str, index: usize) -> TrafficEntry {
    let sum = Sha256::digest(raw.as_bytes());
    let key_prefix = sum[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut entry = TrafficEntry {
        key: format!("{key_prefix}-{index}"),
        protocol: "HTTP".into(),
        status_class: "synced".into(),
        raw: raw.into(),
        ..Default::default()
    };
    let lines = raw.lines().collect::<Vec<_>>();
    if let Some(first) = lines.first().filter(|line| line.starts_with("=====")) {
        let header = first.trim().trim_matches(&['=', ' '][..]);
        if let Some(last) = header.split_whitespace().last()
            && let Ok(ts) = chrono::DateTime::parse_from_rfc3339(last)
        {
            entry.time = ts
                .with_timezone(&chrono::Local)
                .format("%H:%M:%S")
                .to_string();
        }
    }
    for line in &lines {
        let trimmed = line.trim();
        if entry.method.is_empty()
            && ["GET ", "POST ", "PUT ", "PATCH ", "DELETE "]
                .iter()
                .any(|method| trimmed.starts_with(method))
        {
            let mut parts = trimmed.split_whitespace();
            if let (Some(method), Some(path)) = (parts.next(), parts.next()) {
                entry.method = method.into();
                entry.path = path.into();
            }
        }
        if entry.status.is_empty()
            && let Some(rest) = trimmed.strip_prefix("HTTP ")
        {
            entry.status = rest.into();
            if let Some(code) = rest
                .split_whitespace()
                .next()
                .and_then(|part| part.parse::<u16>().ok())
                && code >= 400
            {
                entry.is_error = true;
                entry.status_class = "error".into();
            }
        }
    }
    let lower_path = entry.path.to_ascii_lowercase();
    let lower_raw = raw.to_ascii_lowercase();
    if lower_path.contains("/oidc/")
        || lower_path.contains("openid-configuration")
        || lower_raw.contains("back-channel logout")
    {
        entry.protocol = "OIDC".into();
    } else if lower_path.contains("/saml/")
        || lower_raw.contains("saml single logout")
        || lower_raw.contains("saml logout")
    {
        entry.protocol = "SAML".into();
    } else if lower_path.contains("/scim/") || lower_raw.starts_with("===== scim ") {
        entry.protocol = "SCIM".into();
    }
    if entry.method.is_empty() {
        entry.method = "FLOW".into();
    }
    if entry.path.is_empty()
        && let Some(first) = lines.first()
    {
        entry.path = first.trim().trim_matches(&['=', ' '][..]).into();
    }
    entry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_truncated_html_hidden_inputs_and_enforces_byte_cap() {
        let truncated_saml =
            r#"<form><input type="hidden" name="SAMLResponse" value="PHNhbWw6UmVzcG9uc2U+secret"#;
        let redacted = body("text/html; charset=utf-8", truncated_saml.as_bytes(), false);
        assert!(
            !redacted.contains("PHNhbWw6UmVzcG9uc2U+secret"),
            "{redacted}"
        );
        assert!(redacted.contains("[REDACTED]"), "{redacted}");

        let diag = Diagnostics::default();
        diag.update(None, Some(true), Some(false)).unwrap();
        let big = "a".repeat(512 << 10);
        for _ in 0..20 {
            diag.record(big.clone(), diag.settings().unwrap()).unwrap();
        }
        let state = diag.0.state.lock().unwrap();
        assert!(state.total_bytes <= MAX_TRAFFIC_TOTAL_BYTES);
        assert!(state.entries.len() < 20);
    }
}
