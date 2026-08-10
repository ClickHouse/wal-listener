//! Test-only `Storage` double with create-if-absent. wal-rus 0.2.2's `FsStorage`
//! no longer implements `put_if_absent` (production uses S3, which does), so the
//! fallback-archival tests wrap it with this override.

use std::path::PathBuf;

use async_trait::async_trait;
use tokio::fs;
use tokio::io::AsyncWriteExt as _;
use walrus::storage::fs::FsStorage;
use walrus::storage::{AsyncReader, ObjectStream, PutIfAbsentOutcome, Result, Storage};

pub(crate) struct CreateIfAbsentFs {
    inner: FsStorage,
    root: PathBuf,
}

impl CreateIfAbsentFs {
    pub(crate) fn new(root: PathBuf) -> Self {
        let inner = FsStorage::new(root.clone()).expect("FsStorage::new");
        Self { inner, root }
    }
}

#[async_trait]
impl Storage for CreateIfAbsentFs {
    fn describe(&self) -> String {
        self.inner.describe()
    }

    async fn put(&self, key: &str, body: AsyncReader, size_hint: Option<u64>) -> Result<()> {
        self.inner.put(key, body, size_hint).await
    }

    async fn put_if_absent(
        &self,
        key: &str,
        mut body: AsyncReader,
        _size_hint: Option<u64>,
    ) -> Result<PutIfAbsentOutcome> {
        let path = self.root.join(key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).await?;
        }
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await
        {
            Ok(mut f) => {
                tokio::io::copy(&mut body, &mut f).await?;
                f.flush().await?;
                f.sync_all().await?;
                Ok(PutIfAbsentOutcome::Created)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                Ok(PutIfAbsentOutcome::AlreadyExists)
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn get(&self, key: &str) -> Result<AsyncReader> {
        self.inner.get(key).await
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key).await
    }

    async fn list(&self, prefix: &str) -> Result<ObjectStream> {
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key).await
    }
}

/// `put` succeeds, `put_if_absent` always fails. Lets a test drive the dr-tail lane
/// (overwrite) to success while the main-archive lane (create-if-absent) errors, which
/// is how we assert that a recoverability failure never degrades the RPO-critical
/// dr-tail result.
pub(crate) struct PutIfAbsentFails {
    inner: FsStorage,
}

impl PutIfAbsentFails {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self {
            inner: FsStorage::new(root).expect("FsStorage::new"),
        }
    }
}

#[async_trait]
impl Storage for PutIfAbsentFails {
    fn describe(&self) -> String {
        self.inner.describe()
    }

    async fn put(&self, key: &str, body: AsyncReader, size_hint: Option<u64>) -> Result<()> {
        self.inner.put(key, body, size_hint).await
    }

    async fn put_if_absent(
        &self,
        key: &str,
        _body: AsyncReader,
        _size_hint: Option<u64>,
    ) -> Result<PutIfAbsentOutcome> {
        Err(std::io::Error::other(format!("put_if_absent refused for {key}")).into())
    }

    async fn get(&self, key: &str) -> Result<AsyncReader> {
        self.inner.get(key).await
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key).await
    }

    async fn list(&self, prefix: &str) -> Result<ObjectStream> {
        self.inner.list(prefix).await
    }

    async fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key).await
    }
}
