//! Storage abstraction shared by the XDrive backends.

use async_trait::async_trait;
use std::time::SystemTime;
use tokio_util::sync::CancellationToken;

use crate::xdrive::Result;

/// An object returned by [`Storage::List`].
#[derive(Debug, Clone, Default)]
pub(crate) struct Entry {
    pub Name: String,
    /// Backend-supplied creation time on the local clock (Drive only).
    pub created: Option<SystemTime>,
    pub drive_id: String,
    pub drive_description: String,
    pub drive_parent_id: String,
}

/// Google Drive file metadata exchanged over the wire.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct DriveFile {
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub properties: std::collections::BTreeMap<String, String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mime_type: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub trashed: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub created_time: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<String>,
}

impl DriveFile {
    pub fn regular(&self) -> bool {
        !self.mime_type.is_empty() && !self.mime_type.starts_with("application/vnd.google-apps.")
    }
}

/// Named-object interface used by the WAL and session announcements.
#[async_trait]
pub(crate) trait Storage: Send + Sync {
    async fn Put(&self, ctx: &CancellationToken, name: &str, data: &[u8]) -> Result<()>;
    async fn Get(&self, ctx: &CancellationToken, name: &str) -> Result<Vec<u8>>;
    async fn Delete(&self, ctx: &CancellationToken, name: &str) -> Result<()>;
    async fn List(&self, ctx: &CancellationToken, prefix: &str) -> Result<Vec<Entry>>;
    fn Close(&self) -> Result<()>;
    /// Template backends require a separate commit marker for each WAL segment.
    fn requires_commit(&self) -> bool {
        false
    }
}

/// Root storage with an optional concrete Drive handle for the slot transport.
pub(crate) struct RootStorage {
    pub generic: std::sync::Arc<dyn Storage>,
    pub drive: Option<std::sync::Arc<crate::xdrive::drive::DriveStorage>>,
}
