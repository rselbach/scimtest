mod entra;
mod import;
mod jobs;
pub use import::{PreviewChangeKind, PreviewDiff, PreviewItemDiff, PreviewView};
mod persistence;
pub use jobs::{Job, JobEvent, Service};
pub mod server;
mod sync;
pub use sync::{Mode, Progress, ProgressCallback, SyncResult};
mod resources;
mod transport;
mod validation;

use crate::{Error, configuration::EnvironmentSettings, model::Directory};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

pub use persistence::append_traces;
pub use resources::{group_resource, user_resource};
pub use transport::human_retry_after;

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const ENTERPRISE_SCHEMA: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

pub const MAX_SCIM_LIST_PAGES: usize = 1000;
pub const MAX_SCIM_LIST_RESOURCES: usize = 100_000;
pub const MAX_SCIM_TRACE_BODY_BYTES: usize = 1 << 20;
pub const MAX_SCIM_TRACE_ENTRIES: usize = 2000;
pub const MAX_SCIM_TOTAL_TRACE_BYTES: usize = 16 << 20;

#[derive(Clone, Default, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Trace {
    pub resource_type: String,
    #[serde(rename = "ResourceID")]
    pub resource_id: String,
    pub label: String,
    pub operation: String,
    pub method: String,
    pub path: String,
    pub request_body: String,
    pub status: String,
    pub response_retry_after: String,
    pub response_body: String,
    pub err: String,
    pub created_at: String,
}
#[derive(Clone, Default, Debug)]
pub struct Target {
    pub resource_type: String,
    pub resource_id: String,
    pub label: String,
    pub operation: String,
}
#[derive(Clone, Debug, thiserror::Error)]
#[error("{message}")]
pub struct Failure {
    pub message: String,
    pub status: u16,
    pub retry_after: String,
    pub cancelled: bool,
}
impl Failure {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status: 0,
            retry_after: String::new(),
            cancelled: false,
        }
    }
    pub fn stops_sync(&self) -> bool {
        self.cancelled || self.status == 429
    }
    pub fn not_found(&self) -> bool {
        [404, 410].contains(&self.status)
    }
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::new(error.to_string())
    }
}
impl From<reqwest::Error> for Failure {
    fn from(error: reqwest::Error) -> Self {
        Self::new(error.to_string())
    }
}
type Result<T> = std::result::Result<T, Failure>;

#[derive(Clone)]
pub struct Cancellation(Arc<tokio::sync::watch::Sender<bool>>);
impl Default for Cancellation {
    fn default() -> Self {
        let (sender, _) = tokio::sync::watch::channel(false);
        Self(Arc::new(sender))
    }
}
impl Cancellation {
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }
    async fn wait(&self) {
        let mut receiver = self.0.subscribe();
        if let Err(error) = receiver.wait_for(|value| *value).await {
            eprintln!("Wait for SCIM cancellation: {error}");
        }
    }
}

type RateLimitCallback = Arc<dyn Fn(&Target, std::time::Duration, &str, usize) + Send + Sync>;
pub struct Client {
    settings: EnvironmentSettings,
    http: reqwest::Client,
    cancellation: Cancellation,
    pub traces: Vec<Trace>,
    trace_bytes: usize,
    pub on_rate_limit: Option<RateLimitCallback>,
    diagnostics: Option<crate::diagnostics::Diagnostics>,
}
impl Client {
    pub fn new(
        settings: EnvironmentSettings,
        cancellation: Cancellation,
    ) -> std::result::Result<Self, Error> {
        Self::with_diagnostics(settings, cancellation, None)
    }

    pub fn with_diagnostics(
        settings: EnvironmentSettings,
        cancellation: Cancellation,
        diagnostics: Option<crate::diagnostics::Diagnostics>,
    ) -> std::result::Result<Self, Error> {
        if !settings.scim_enabled {
            return Err(Error::Validation("SCIM is disabled".into()));
        }
        if settings.scim_base_url.trim().is_empty() || settings.scim_bearer_token.trim().is_empty()
        {
            return Err(Error::Validation(
                "SCIM base URL and bearer token are required".into(),
            ));
        }
        crate::backup::validate_http_base_url("SCIM base URL", &settings.scim_base_url, true)?;
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| Error::Validation(error.to_string()))?;
        Ok(Self {
            settings,
            http,
            cancellation,
            traces: Vec::new(),
            trace_bytes: 0,
            on_rate_limit: None,
            diagnostics,
        })
    }

    pub fn trace_bytes(&self) -> usize {
        self.trace_bytes
    }

    /// Appends a SCIM trace while bounding per-entry and total buffered body bytes.
    pub fn append_trace(&mut self, mut trace: Trace) {
        if trace.response_body.len() > MAX_SCIM_TRACE_BODY_BYTES {
            let mut end = MAX_SCIM_TRACE_BODY_BYTES;
            while !trace.response_body.is_char_boundary(end) {
                end -= 1;
            }
            trace.response_body.truncate(end);
            trace.response_body.push_str("\n... [truncated]");
        }
        if self.traces.len() >= MAX_SCIM_TRACE_ENTRIES {
            let evicted = self.traces.remove(0);
            self.trace_bytes = self.trace_bytes.saturating_sub(evicted.response_body.len());
        }
        if self.trace_bytes + trace.response_body.len() > MAX_SCIM_TOTAL_TRACE_BYTES
            && !trace.response_body.is_empty()
        {
            trace.response_body = "[omitted: trace buffer limit reached]".into();
        }
        self.trace_bytes += trace.response_body.len();
        self.traces.push(trace);
    }
    pub async fn discover(&mut self) -> Result<(bool, bool)> {
        let config = self
            .request(
                reqwest::Method::GET,
                "/ServiceProviderConfig",
                None,
                true,
                Target {
                    label: "SCIM ServiceProviderConfig".into(),
                    operation: "discover".into(),
                    ..Default::default()
                },
            )
            .await?;
        self.validate(validation::capabilities(&config))?;
        Ok((
            config["patch"]["supported"] == true,
            config["filter"]["supported"] == true,
        ))
    }
}
#[derive(Clone, Debug, Serialize)]
pub struct PlanEntry {
    pub resource_type: String,
    pub resource_id: String,
    pub label: String,
    pub operation: String,
}
pub fn plan(directory: &Directory) -> Vec<PlanEntry> {
    let mut entries = Vec::new();
    for user in directory
        .projected_users()
        .into_iter()
        .filter(|user| user.dirty)
    {
        let operation = user.sync_state().operation().as_str();
        entries.push(PlanEntry {
            resource_type: "user".into(),
            resource_id: user.id.clone(),
            label: user_label(&user),
            operation: operation.into(),
        });
    }
    for group in directory
        .projected_groups()
        .into_iter()
        .filter(|group| group.dirty)
    {
        let operation = group.sync_state().operation().as_str();
        entries.push(PlanEntry {
            resource_type: "group".into(),
            resource_id: group.id,
            label: group.fields.display_name,
            operation: operation.into(),
        });
    }
    entries
}
fn user_label(user: &crate::model::User) -> String {
    let name = format!("{} {}", user.fields.given_name, user.fields.family_name)
        .trim()
        .to_owned();
    if name.is_empty() {
        user.fields.username.clone()
    } else {
        name
    }
}
/// Validates a SCIM remote resource identifier against dot-segments, separators, and control characters.
pub fn validate_scim_remote_id(raw: &str) -> Result<String> {
    let id = raw.trim();
    if id.is_empty() {
        return Err(Failure::new("SCIM resource id is empty"));
    }
    if id == "." || id == ".." {
        return Err(Failure::new(format!(
            "SCIM resource id {id:?} is not allowed"
        )));
    }
    if id
        .chars()
        .any(|ch| ch == '/' || ch == '\\' || (ch as u32) < 0x20 || ch as u32 == 0x7f)
    {
        return Err(Failure::new(format!(
            "SCIM resource id {id:?} contains invalid characters"
        )));
    }
    Ok(id.to_owned())
}
/// Builds an escaped single-segment SCIM resource path after validating `remote_id`.
pub fn scim_resource_path(collection: &str, remote_id: &str) -> Result<String> {
    let id = validate_scim_remote_id(remote_id)?;
    Ok(format!(
        "{collection}/{}",
        url::form_urlencoded::byte_serialize(id.as_bytes())
            .collect::<String>()
            .replace('+', "%20")
    ))
}
fn string<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap_or_default().trim()
}
