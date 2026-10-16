//! Test-only `Storage` double with create-if-absent. wal-rus's `FsStorage`
//! does not implement `put_if_absent` (production uses S3, which does), so the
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
    /// A complete segment file to drop the first time `put_if_absent` succeeds — emulating
    /// the receiver finishing a segment WHILE an archive pass uploads, so it is absent from
    /// that pass's candidate scan but present for the prune after it.
    spawn: Option<(PathBuf, u64)>,
    spawned: std::sync::atomic::AtomicBool,
    /// Make every `put` / `put_if_absent` fail while set, to model an object-store outage.
    pub(crate) fail_puts: std::sync::atomic::AtomicBool,
    pub(crate) fail_creates: std::sync::atomic::AtomicBool,
    /// A key left out of `list`, to model a writer that lands between a list and a create.
    pub(crate) hidden: std::sync::Mutex<Option<String>>,
}

impl CreateIfAbsentFs {
    pub(crate) fn new(root: PathBuf) -> Self {
        let inner = FsStorage::new(root.clone()).expect("FsStorage::new");
        Self {
            inner,
            root,
            spawn: None,
            spawned: std::sync::atomic::AtomicBool::new(false),
            fail_puts: std::sync::atomic::AtomicBool::new(false),
            fail_creates: std::sync::atomic::AtomicBool::new(false),
            hidden: std::sync::Mutex::new(None),
        }
    }

    /// Drop a `size`-byte file at `retained_dir/name` on the first successful
    /// `put_if_absent`.
    pub(crate) fn spawning_segment(mut self, retained_dir: PathBuf, name: &str, size: u64) -> Self {
        self.spawn = Some((retained_dir.join(name), size));
        self
    }

    async fn maybe_spawn(&self) {
        let Some((path, size)) = &self.spawn else {
            return;
        };
        if self.spawned.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }
        fs::write(path, vec![0u8; *size as usize])
            .await
            .expect("spawn segment");
    }
}

#[async_trait]
impl Storage for CreateIfAbsentFs {
    fn describe(&self) -> String {
        self.inner.describe()
    }

    async fn put(&self, key: &str, body: AsyncReader, size_hint: Option<u64>) -> Result<()> {
        if self.fail_puts.load(std::sync::atomic::Ordering::Acquire) {
            return Err(std::io::Error::other(format!("put refused for {key}")).into());
        }
        self.inner.put(key, body, size_hint).await
    }

    async fn put_if_absent(
        &self,
        key: &str,
        mut body: AsyncReader,
        _size_hint: Option<u64>,
    ) -> Result<PutIfAbsentOutcome> {
        if self.fail_creates.load(std::sync::atomic::Ordering::Acquire) {
            return Err(std::io::Error::other(format!("put_if_absent refused for {key}")).into());
        }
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
                self.maybe_spawn().await;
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
        let hidden = self.hidden.lock().unwrap().clone();
        let inner = self.inner.list(prefix).await?;
        Ok(Box::pin(futures::StreamExt::filter(inner, move |o| {
            let keep = !matches!((o, &hidden), (Ok(o), Some(h)) if &o.key == h);
            std::future::ready(keep)
        })))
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
