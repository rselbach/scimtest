#[cfg(target_os = "macos")]
mod macos;
mod service;
mod transport;

#[cfg(target_os = "macos")]
pub use macos::MacInstaller;
pub(super) use scimtest_protocol::update_feed::MAX_FEED_BYTES;
pub use scimtest_protocol::update_feed::{
    Artifact, BUNDLE_ID, FEED_URL, PUBLIC_KEY, Release, parse_version, sign_feed, verify_feed,
};
pub use service::{Config, Install, Installer, Platform, Snapshot, Staged, Status, Updater};
pub use transport::{download, http_client, read_feed};

pub const CODE_REQUIREMENT: &str = include_str!("../../../packaging/macos/update-requirement.txt");

#[derive(Debug, thiserror::Error)]
#[error(
    "the update is installed, but scimtest could not restart; quit and reopen it. The previous app is at {previous}: {source}"
)]
pub struct Stranded {
    pub previous: std::path::PathBuf,
    pub source: anyhow::Error,
}
