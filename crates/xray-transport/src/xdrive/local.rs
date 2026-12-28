//! Local filesystem backend with atomic rename commits.

use async_trait::async_trait;
use std::path::{Path, PathBuf};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

use super::storage::{Entry, Storage};
use super::{Error, Result};

const TEMP_PREFIX: &str = ".xdrive-tmp-";

#[derive(Debug)]
pub(crate) struct LocalStorage {
    root: PathBuf,
}

impl LocalStorage {
    pub async fn new(root: &str) -> Result<Self> {
        if root.is_empty() {
            return Err(Error::Message("empty \"remoteFolder\"".into()));
        }
        fs::create_dir_all(root)
            .await
            .map_err(|e| Error::Message(format!("failed to create remote folder: {e}")))?;
        Ok(Self {
            root: PathBuf::from(root),
        })
    }

    /// Validate a request. Mutations are checked when the backend is built so
    /// `validate_stream_dialer` does not touch the filesystem.
    pub fn validate_root(root: &str) -> Result<()> {
        if root.is_empty() {
            return Err(Error::Message("empty \"remoteFolder\"".into()));
        }
        Ok(())
    }

    fn resolve(&self, name: &str) -> Result<PathBuf> {
        let mut parts: Vec<&str> = Vec::new();
        for part in name.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    if !parts.is_empty() {
                        parts.pop();
                    }
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            return Err(Error::Message(format!("invalid object name: {name}")));
        }
        let local = parts.join("/");
        if Path::new(&local)
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with(TEMP_PREFIX))
        {
            return Err(Error::Message(format!("reserved object name: {name}")));
        }
        Ok(self.root.join(local))
    }
}

#[async_trait]
impl Storage for LocalStorage {
    async fn Put(&self, _ctx: &CancellationToken, name: &str, data: &[u8]) -> Result<()> {
        let full = self.resolve(name)?;
        let dir = full
            .parent()
            .ok_or_else(|| Error::Message(format!("invalid object name: {name}")))?
            .to_path_buf();
        fs::create_dir_all(&dir).await.map_err(|e| {
            Error::Message(format!("failed to create folder {}: {e}", dir.display()))
        })?;
        let unique = format!("{TEMP_PREFIX}{}", rand::random::<u64>());
        let tmp_name = dir.join(unique);
        let write_result: Result<()> = async {
            let mut file = fs::File::create(&tmp_name).await.map_err(|e| {
                Error::Message(format!(
                    "failed to create temp file in {}: {e}",
                    dir.display()
                ))
            })?;
            file.write_all(data)
                .await
                .map_err(|e| Error::Message(format!("failed to write {name}: {e}")))?;
            file.flush()
                .await
                .map_err(|e| Error::Message(format!("failed to write {name}: {e}")))?;
            file.sync_all().await.ok();
            drop(file);
            fs::rename(&tmp_name, &full)
                .await
                .map_err(|e| Error::Message(format!("failed to commit {name}: {e}")))
        }
        .await;
        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_name).await;
        }
        write_result
    }

    async fn Get(&self, _ctx: &CancellationToken, name: &str) -> Result<Vec<u8>> {
        let full = self.resolve(name)?;
        match fs::read(&full).await {
            Ok(data) => Ok(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::NotFound),
            Err(e) => Err(Error::Message(format!("failed to read {name}: {e}"))),
        }
    }

    async fn Delete(&self, _ctx: &CancellationToken, name: &str) -> Result<()> {
        let full = self.resolve(name)?;
        match fs::metadata(&full).await {
            Ok(meta) if meta.is_dir() => fs::remove_dir_all(&full)
                .await
                .map_err(|e| Error::Message(format!("failed to delete {name}: {e}"))),
            Ok(_) => match fs::remove_file(&full).await {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(Error::Message(format!("failed to delete {name}: {e}"))),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Message(format!("failed to delete {name}: {e}"))),
        }
    }

    async fn List(&self, _ctx: &CancellationToken, prefix: &str) -> Result<Vec<Entry>> {
        let full = self.resolve(prefix)?;
        let mut entries = match fs::read_dir(&full).await {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => {
                return Err(Error::Message(format!("failed to list {prefix}: {e}")));
            }
        };
        let mut found = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| Error::Message(format!("failed to list {prefix}: {e}")))?
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(TEMP_PREFIX) {
                continue;
            }
            found.push(Entry {
                Name: name,
                ..Entry::default()
            });
        }
        Ok(found)
    }

    fn Close(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn put_get_list_delete_and_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_string_lossy().into_owned();
        let storage = LocalStorage::new(&root).await.unwrap();
        let ctx = CancellationToken::new();
        storage.Put(&ctx, "sessions/one", b"a").await.unwrap();
        storage.Put(&ctx, "sessions/two", b"bc").await.unwrap();
        assert_eq!(storage.Get(&ctx, "sessions/one").await.unwrap(), b"a");
        let mut names: Vec<_> = storage
            .List(&ctx, "sessions")
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.Name)
            .collect();
        names.sort();
        assert_eq!(names, vec!["one".to_string(), "two".to_string()]);
        storage.Delete(&ctx, "sessions").await.unwrap();
        assert!(storage.List(&ctx, "sessions").await.unwrap().is_empty());
        assert!(matches!(
            storage.Get(&ctx, "sessions/one").await,
            Err(Error::NotFound)
        ));
        assert!(storage.resolve("../etc/passwd").is_ok());
        assert!(storage.resolve("..").is_err());
        assert!(storage.resolve("a/.xdrive-tmp-x").is_err());
    }
}
