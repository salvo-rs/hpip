//! Select and open a resource before server-owned namespace mutations can rebind it.

use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use salvo::prelude::*;

use crate::config::AppConfig;

pub(super) fn request(req: &Request) -> Request {
    let mut snapshot = Request::new();
    *snapshot.uri_mut() = req.uri().clone();
    *snapshot.method_mut() = req.method().clone();
    *snapshot.headers_mut() = req.headers().clone();
    *snapshot.remote_addr_mut() = req.remote_addr().clone();
    snapshot
}

#[cfg(test)]
pub(super) async fn run<R: Send + 'static>(
    req: &Request,
    config: &Arc<AppConfig>,
    work: impl FnOnce(&mut Request, &Arc<AppConfig>) -> R + Send + 'static,
) -> Result<R, StatusCode> {
    run_in_pool(
        req,
        config,
        move |req, config, _guard| work(req, config),
        std::time::Duration::from_secs(30),
        SnapshotPool::Read,
    )
    .await
}

/// Run namespace selection and file open while holding the namespace lock, then
/// release that lock before finalizing the opened snapshot (such as hashing content
/// and probing warm compressed cache entries) on the same `read_snapshot_jobs` worker.
pub(super) async fn run_then<T, R: Send + 'static>(
    req: &Request,
    config: &Arc<AppConfig>,
    locked: impl FnOnce(&mut Request, &Arc<AppConfig>) -> T + Send + 'static,
    unlocked: impl FnOnce(&Request, &Arc<AppConfig>, T) -> R + Send + 'static,
) -> Result<R, StatusCode> {
    run_in_pool(
        req,
        config,
        move |req, config, guard| {
            let selected = locked(req, config);
            drop(guard);
            unlocked(req, config, selected)
        },
        std::time::Duration::from_secs(30),
        SnapshotPool::Read,
    )
    .await
}

/// Metadata keeps its existing general-worker admission. The collector owns the
/// namespace guard so it can release it before rendering or compression.
pub(super) async fn run_metadata<R: Send + 'static>(
    req: &Request,
    config: &Arc<AppConfig>,
    work: impl FnOnce(&mut Request, &Arc<AppConfig>, tokio::sync::OwnedMutexGuard<()>) -> R
    + Send
    + 'static,
) -> Result<R, StatusCode> {
    run_in_pool(
        req,
        config,
        work,
        std::time::Duration::from_secs(30),
        SnapshotPool::Metadata,
    )
    .await
}

enum SnapshotPool {
    Read,
    Metadata,
}

async fn run_in_pool<R: Send + 'static>(
    req: &Request,
    config: &Arc<AppConfig>,
    work: impl FnOnce(&mut Request, &Arc<AppConfig>, tokio::sync::OwnedMutexGuard<()>) -> R
    + Send
    + 'static,
    timeout: std::time::Duration,
    pool: SnapshotPool,
) -> Result<R, StatusCode> {
    if timeout.is_zero() {
        config.metrics.record_service_unavailable();
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let result = tokio::time::timeout_at(deadline, async {
        let mut req = request(req);
        let work_config = config.clone();
        // Dropping the request future closes this channel, including while the
        // blocking worker is waiting for an unrelated namespace transaction.
        let (cancel_on_drop, mut cancelled) = tokio::sync::oneshot::channel::<()>();
        let runtime = tokio::runtime::Handle::current();
        let worker = move || {
            let guard = runtime.block_on(snapshot_guard(
                &work_config,
                &mut cancelled,
                deadline,
                work_config.mutation_lock.clone().lock_owned(),
            ));
            let Some(guard) = guard else {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            };
            Ok(work(&mut req, &work_config, guard))
        };
        let queue_timeout = timeout.min(crate::config::BLOCKING_QUEUE_TIMEOUT);
        let job = match pool {
            SnapshotPool::Read => config.spawn_read_snapshot(worker).await,
            SnapshotPool::Metadata => {
                config
                    .spawn_blocking_with_timeout(worker, queue_timeout)
                    .await
            }
        }
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let result = job.await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        drop(cancel_on_drop);
        result
    })
    .await
    .unwrap_or(Err(StatusCode::SERVICE_UNAVAILABLE));
    if matches!(result, Err(StatusCode::SERVICE_UNAVAILABLE)) {
        config.metrics.record_service_unavailable();
    }
    result
}

async fn snapshot_guard(
    config: &AppConfig,
    cancelled: &mut tokio::sync::oneshot::Receiver<()>,
    deadline: tokio::time::Instant,
    lock: impl std::future::Future<Output = tokio::sync::OwnedMutexGuard<()>>,
) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    let guard = tokio::select! {
        biased;
        _ = &mut *cancelled => return None,
        _ = config.wait_for_shutdown() => return None,
        _ = tokio::time::sleep_until(deadline) => return None,
        guard = lock => guard,
    };
    // Cancellation can arrive after select polled its first branch but before
    // the namespace lock was granted. Treat the grant as admission only after
    // rechecking all stop conditions, before starting synchronous source work.
    if !matches!(
        cancelled.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ) || config.is_shutting_down()
        || tokio::time::Instant::now() >= deadline
    {
        return None;
    }
    Some(guard)
}

#[cfg(test)]
pub(super) mod test_hooks {
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, OnceLock};

    type HookFn = Arc<dyn Fn(&Path) + Send + Sync>;

    fn pre_sniff_registry() -> &'static Mutex<HashMap<PathBuf, HookFn>> {
        static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, HookFn>>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn post_digest_registry() -> &'static Mutex<HashMap<PathBuf, HookFn>> {
        static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, HookFn>>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn snapshot_fail_registry() -> &'static Mutex<HashSet<PathBuf>> {
        static REGISTRY: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashSet::new()))
    }

    fn snapshot_copy_registry()
    -> &'static Mutex<HashMap<PathBuf, Arc<std::sync::atomic::AtomicUsize>>> {
        static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Arc<std::sync::atomic::AtomicUsize>>>> =
            OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn hook_key(path: &Path) -> PathBuf {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
            && let Ok(canon_parent) = std::fs::canonicalize(parent)
        {
            return canon_parent.join(name);
        }
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }

    pub struct PreSniffHookGuard {
        path: PathBuf,
    }

    impl PreSniffHookGuard {
        pub fn install(path: &Path, hook: impl Fn(&Path) + Send + Sync + 'static) -> Self {
            let key = hook_key(path);
            pre_sniff_registry()
                .lock()
                .unwrap()
                .insert(key.clone(), Arc::new(hook));
            Self { path: key }
        }
    }

    impl Drop for PreSniffHookGuard {
        fn drop(&mut self) {
            pre_sniff_registry().lock().unwrap().remove(&self.path);
        }
    }

    pub struct PostDigestHookGuard {
        path: PathBuf,
    }

    impl PostDigestHookGuard {
        pub fn install(path: &Path, hook: impl Fn(&Path) + Send + Sync + 'static) -> Self {
            let key = hook_key(path);
            post_digest_registry()
                .lock()
                .unwrap()
                .insert(key.clone(), Arc::new(hook));
            Self { path: key }
        }
    }

    impl Drop for PostDigestHookGuard {
        fn drop(&mut self) {
            post_digest_registry().lock().unwrap().remove(&self.path);
        }
    }

    pub struct SnapshotFailHookGuard {
        path: PathBuf,
    }

    impl SnapshotFailHookGuard {
        pub fn install(path: &Path) -> Self {
            let key = hook_key(path);
            snapshot_fail_registry().lock().unwrap().insert(key.clone());
            Self { path: key }
        }
    }

    impl Drop for SnapshotFailHookGuard {
        fn drop(&mut self) {
            snapshot_fail_registry().lock().unwrap().remove(&self.path);
        }
    }

    pub struct SnapshotCopyCounterGuard {
        path: PathBuf,
        count: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl SnapshotCopyCounterGuard {
        pub fn install(path: &Path) -> Self {
            let key = hook_key(path);
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            snapshot_copy_registry()
                .lock()
                .unwrap()
                .insert(key.clone(), count.clone());
            Self { path: key, count }
        }

        pub fn copies(&self) -> usize {
            self.count.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Drop for SnapshotCopyCounterGuard {
        fn drop(&mut self) {
            snapshot_copy_registry().lock().unwrap().remove(&self.path);
        }
    }

    pub fn record_temp_snapshot_copy(path: &Path) {
        let key = hook_key(path);
        if let Some(counter) = snapshot_copy_registry().lock().unwrap().get(&key) {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    pub fn run_pre_sniff(path: &Path) {
        let key = hook_key(path);
        let hook = pre_sniff_registry().lock().unwrap().get(&key).cloned();
        if let Some(hook) = hook {
            hook(path);
        }
    }

    pub fn run_post_digest(path: &Path) {
        let key = hook_key(path);
        let hook = post_digest_registry().lock().unwrap().get(&key).cloned();
        if let Some(hook) = hook {
            hook(path);
        }
    }

    pub fn should_fail_snapshot(path: &Path) -> bool {
        let key = hook_key(path);
        snapshot_fail_registry().lock().unwrap().contains(&key)
    }
}

pub(super) struct OpenedFile {
    pub path: PathBuf,
    pub source: File,
    pub metadata: Metadata,
    pub mime: String,
    pub version: crate::util::ContentVersion,
    pub body_snapshot: Option<crate::util::VerifiedBodySnapshot>,
    pub mutated_mid_request: bool,
    pub encoding_candidate: Option<(crate::config::EncodingType, super::get::EncodedLookup)>,
}

impl OpenedFile {
    /// Call only while holding the namespace lock. NONBLOCK prevents a FIFO
    /// without a writer from holding that lock indefinitely during open.
    pub fn open(config: &AppConfig, path: &Path) -> std::io::Result<Self> {
        let mut source = crate::util::open_read_nonblocking(path)?;
        let metadata = source.metadata()?;
        #[cfg(test)]
        test_hooks::run_pre_sniff(path);
        let mime = crate::util::guess_mime_type_open_file(
            path,
            &mut source,
            &metadata,
            &config.mime_type_overrides,
        )?;
        Ok(Self {
            path: path.to_owned(),
            source,
            metadata,
            mime,
            version: crate::util::ContentVersion::Unverified,
            body_snapshot: None,
            mutated_mid_request: false,
            encoding_candidate: None,
        })
    }

    /// Compute a verified content snapshot digest (plus an immutable body snapshot
    /// for `GET` responses that will stream an identity or `Range` body) and resolve
    /// any warm compressed cache entry on the `read_snapshot_jobs` blocking worker
    /// after releasing `mutation_lock`.
    pub fn finalize_unlocked(&mut self, req: &Request, config: &AppConfig, for_get_body: bool) {
        let Ok(fresh_meta) = self.source.metadata() else {
            self.version = crate::util::ContentVersion::Unverified;
            self.body_snapshot = None;
            return;
        };
        #[cfg(test)]
        let force_snap_fail = test_hooks::should_fail_snapshot(&self.path);
        #[cfg(not(test))]
        let force_snap_fail = false;
        let snap_base = (!force_snap_fail).then(|| config.snapshot_temp_base_dir());

        let enc_candidate =
            super::get::file_encoding_candidate(req, config, &self.path, fresh_meta.len());
        let has_cond_headers = req
            .headers()
            .contains_key(salvo::http::header::IF_NONE_MATCH)
            || req.headers().contains_key(salvo::http::header::IF_MATCH)
            || req
                .headers()
                .contains_key(salvo::http::header::IF_UNMODIFIED_SINCE)
            || req
                .headers()
                .contains_key(salvo::http::header::IF_MODIFIED_SINCE);

        // Resolve If-Range and preconditions before allocating a range snapshot.
        let has_range = req.headers().contains_key(salvo::http::header::RANGE);
        if for_get_body && enc_candidate.is_none() && !has_cond_headers && !has_range {
            if force_snap_fail && fresh_meta.len() > crate::util::INLINE_VERIFIED_LIMIT {
                self.version = crate::util::ContentVersion::Unverified;
                self.body_snapshot = None;
            } else {
                let (version, body_snapshot) =
                    crate::util::ContentVersion::from_open_file_with_snapshot(
                        &mut self.source,
                        &fresh_meta,
                        snap_base
                            .as_deref()
                            .map(|base| (base, &config.snapshot_mib)),
                    )
                    .unwrap_or((crate::util::ContentVersion::Unverified, None));
                #[cfg(test)]
                if matches!(
                    body_snapshot,
                    Some(crate::util::VerifiedBodySnapshot::TempFile(_))
                ) {
                    test_hooks::record_temp_snapshot_copy(&self.path);
                }
                self.version = version;
                self.body_snapshot = body_snapshot;
            }
            self.metadata = self.source.metadata().unwrap_or(fresh_meta);
            #[cfg(test)]
            test_hooks::run_post_digest(&self.path);
            return;
        }

        self.version = crate::util::ContentVersion::from_open_file(&mut self.source, &fresh_meta)
            .unwrap_or(crate::util::ContentVersion::Unverified);
        self.metadata = self.source.metadata().unwrap_or(fresh_meta);
        if for_get_body {
            self.body_snapshot = self
                .version
                .verified()
                .and_then(|v| v.inline_bytes.clone())
                .map(crate::util::VerifiedBodySnapshot::Inline);
        }
        #[cfg(test)]
        test_hooks::run_post_digest(&self.path);

        if let Some(verified) = self.version.verified().cloned()
            && let Some(encoding) =
                super::get::file_encoding_candidate(req, config, &self.path, verified.len)
        {
            let lookup = super::get::warm_cached_file_encoding(
                config,
                &mut self.source,
                &verified,
                encoding,
            );
            self.encoding_candidate = Some((encoding, lookup));
        }

        if !for_get_body || has_range {
            return;
        }

        // If `GET` will serve an identity body (`enc_candidate` absent or cached
        // negative) and preconditions do not short-circuit with `304`/`412`,
        // materialize the immutable body snapshot now before leaving the worker.
        let needs_identity_body = enc_candidate.is_none()
            || matches!(
                self.encoding_candidate,
                Some((_, super::get::EncodedLookup::Negative))
            );
        if needs_identity_body
            && self.body_snapshot.is_none()
            && let Some(verified) = self.version.verified().cloned()
        {
            let modified = crate::util::file_time_modified(&self.metadata);
            let quoted = verified.quoted_strong_etag();
            if crate::http_cache::would_block_preconditions(req, Some(&quoted), modified) {
                // Verify temporary snapshot directory availability without creating a file.
                let can_open_snapshot = snap_base
                    .as_deref()
                    .is_some_and(|base| base.is_dir() || std::fs::create_dir_all(base).is_ok());
                if !can_open_snapshot {
                    self.version = crate::util::ContentVersion::Unverified;
                }
            } else {
                match snap_base.as_deref() {
                    Some(base) => {
                        match verified.materialize_temp_snapshot(
                            &mut self.source,
                            base,
                            &config.snapshot_mib,
                            0..verified.len,
                        ) {
                            crate::util::BodySnapshotOutcome::Ready(snap) => {
                                #[cfg(test)]
                                if matches!(snap, crate::util::VerifiedBodySnapshot::TempFile(_)) {
                                    test_hooks::record_temp_snapshot_copy(&self.path);
                                }
                                self.body_snapshot = Some(snap);
                            }
                            crate::util::BodySnapshotOutcome::Unavailable => {
                                self.version = crate::util::ContentVersion::Unverified;
                            }
                            crate::util::BodySnapshotOutcome::SourceMutated => {
                                self.version = crate::util::ContentVersion::Unverified;
                                self.mutated_mid_request = true;
                                if let Ok(updated) = self.source.metadata() {
                                    self.metadata = updated;
                                }
                            }
                        }
                    }
                    None => {
                        self.version = crate::util::ContentVersion::Unverified;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use salvo::test::{RequestBuilder, ResponseExt, TestClient};

    use super::*;

    #[tokio::test]
    async fn cancellation_during_lock_grant_does_not_start_a_snapshot() {
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let (cancel_on_drop, mut cancelled) = tokio::sync::oneshot::channel::<()>();
        let mut cancellation = Some(cancel_on_drop);
        let mut granted = Some(lock.clone().lock_owned().await);
        // Model cancellation after the biased select polls its cancellation
        // branch but before the ready lock future grants the namespace lock.
        let lock_fut = std::future::poll_fn(move |_| {
            drop(cancellation.take());
            std::task::Poll::Ready(granted.take().unwrap())
        });
        let guard = snapshot_guard(
            &config,
            &mut cancelled,
            tokio::time::Instant::now() + std::time::Duration::from_secs(2),
            lock_fut,
        )
        .await;
        assert!(
            guard.is_none(),
            "cancelled snapshot received a namespace guard"
        );
        assert!(lock.try_lock().is_ok());
    }

    #[tokio::test]
    async fn published_source_and_mime_stay_pinned_without_holding_the_namespace_lock() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.path().join("data");
        let replacement = dir.path().join("replacement");
        let content = b"published text fixture\n".repeat(20_000);
        std::fs::write(&path, b"initial").unwrap();
        std::fs::write(&replacement, &content).unwrap();
        let config = crate::test_support::config(dir.path(), &["-e"]);
        let service = Service::new(crate::build_router(config.clone()));
        let guard = config.mutation_lock.lock().await;
        let request = tokio::spawn(async move {
            TestClient::get("http://localhost/data")
                .send(&service)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while config.read_snapshot_jobs.available_permits() == 4 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!request.is_finished());
        std::fs::rename(&replacement, &path).unwrap();
        drop(guard);
        let mut response = request.await.unwrap();
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert_eq!(response.headers()["content-type"], "text/plain");
        // A large response is still waiting for its body consumer. Publication
        // can proceed and must not change either the source bytes or MIME.
        let _guard = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            config.mutation_lock.lock(),
        )
        .await
        .unwrap();
        std::fs::write(&replacement, [0_u8; 100]).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        assert_eq!(response.take_bytes(None).await.unwrap().as_ref(), content);
        assert_eq!(config.read_snapshot_jobs.available_permits(), 4);
    }

    #[tokio::test]
    async fn snapshot_capacity_is_bounded_and_independent_of_other_work() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("data.txt"), "fixture").unwrap();
        let config = crate::test_support::config(dir.path(), &["-e"]);
        let service = Service::new(crate::build_router(config.clone()));
        let _general = config
            .blocking_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let _archives = config
            .archive_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        for request in [
            TestClient::get("http://localhost/data.txt"),
            TestClient::head("http://localhost/data.txt"),
        ] {
            assert_eq!(
                request.send(&service).await.status_code,
                Some(StatusCode::OK)
            );
        }
        let snapshots = config
            .read_snapshot_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let mut pending = Vec::new();
        for head in [false, true] {
            let request_config = config.clone();
            pending.push(tokio::spawn(async move {
                let service = Service::new(crate::build_router(request_config));
                let request = if head {
                    TestClient::head("http://localhost/data.txt")
                } else {
                    TestClient::get("http://localhost/data.txt")
                };
                request.send(&service).await
            }));
        }
        for request in &mut pending {
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(10), request)
                    .await
                    .is_err()
            );
        }
        drop(snapshots);
        for request in pending {
            assert_eq!(request.await.unwrap().status_code, Some(StatusCode::OK));
        }
        assert_eq!(
            TestClient::head("http://localhost/data.txt")
                .send(&service)
                .await
                .status_code,
            Some(StatusCode::OK)
        );
    }

    #[tokio::test]
    async fn cancelling_a_waiting_snapshot_releases_its_worker_without_the_namespace_lock() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let _guard = config.mutation_lock.lock().await;
        let request_config = config.clone();
        let request = tokio::spawn(async move {
            let req = Request::new();
            run(&req, &request_config, |_, _| {
                panic!("cancelled work must not run")
            })
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while config.read_snapshot_jobs.available_permits() == 4 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        let _permits = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            config.read_snapshot_jobs.clone().acquire_many_owned(4),
        )
        .await
        .unwrap()
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn opening_a_fifo_without_a_writer_does_not_stall_the_namespace_lock() {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;
        let dir = crate::test_support::TestDir::new();
        let path = dir.path().join("fifo");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // The NUL-terminated path is owned throughout the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let config = crate::test_support::config(dir.path(), &[]);
        let req = Request::new();
        let opened = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            run(&req, &config, move |_, config| {
                OpenedFile::open(config, &path)
            }),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(
            unsafe { libc::fcntl(opened.source.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK,
            0
        );
        let _guard = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            config.mutation_lock.lock(),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_releases_an_admitted_snapshot_waiting_for_the_namespace() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let guard = config.mutation_lock.lock().await;
        let request_config = config.clone();
        let mut request = tokio::spawn(async move {
            let req = Request::new();
            run(&req, &request_config, |_, _| ()).await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while config.read_snapshot_jobs.available_permits() == 4 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let drain_config = config.clone();
        let drain = tokio::spawn(async move { drain_config.drain_blocking_jobs().await });
        let result =
            tokio::time::timeout(std::time::Duration::from_millis(200), &mut request).await;
        let stopped_without_namespace = result.is_ok();
        if let Ok(result) = result {
            assert_eq!(result.unwrap(), Err(StatusCode::SERVICE_UNAVAILABLE));
        }
        // Always release the writer and join admitted work, including when this
        // regression is run against a version without shutdown cancellation.
        drop(guard);
        if !stopped_without_namespace {
            request.await.unwrap().unwrap();
        }
        drain.await.unwrap();
        assert!(
            stopped_without_namespace,
            "shutdown waited for an unrelated namespace writer"
        );
    }

    #[tokio::test]
    async fn snapshot_deadline_covers_the_admitted_namespace_wait() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let _guard = config.mutation_lock.lock().await;
        let request = Request::new();
        for pool in [SnapshotPool::Read, SnapshotPool::Metadata] {
            let semaphore = match pool {
                SnapshotPool::Read => config.read_snapshot_jobs.clone(),
                SnapshotPool::Metadata => config.blocking_jobs.clone(),
            };
            let result = run_in_pool(
                &request,
                &config,
                |_, _, _| panic!("expired snapshot must not start"),
                std::time::Duration::from_millis(20),
                pool,
            )
            .await;
            assert_eq!(result, Err(StatusCode::SERVICE_UNAVAILABLE));
            let _permits = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                semaphore.acquire_many_owned(4),
            )
            .await
            .unwrap()
            .unwrap();
        }
    }

    #[tokio::test]
    async fn cancelled_running_snapshots_remain_owned_until_the_worker_exits() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let request_config = config.clone();
        let request = tokio::spawn(async move {
            let request = Request::new();
            run(&request, &request_config, move |_, _| {
                started.send(()).unwrap();
                waiting.recv().unwrap();
            })
            .await
        });
        ready.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(config.read_snapshot_jobs.available_permits(), 3);
        let drain_config = config.clone();
        let drain = tokio::spawn(async move { drain_config.drain_blocking_jobs().await });
        while !config.is_shutting_down() {
            tokio::task::yield_now().await;
        }
        assert!(!drain.is_finished());
        release.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), drain)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn delayed_json_and_propfind_waiters_release_capacity_on_cancel_or_shutdown() {
        for propfind in [false, true] {
            for shutdown in [false, true] {
                let dir = crate::test_support::TestDir::new();
                std::fs::write(dir.path().join("file.txt"), "fixture").unwrap();
                let config = crate::test_support::config(dir.path(), &["-d"]);
                let guard = config.mutation_lock.lock().await;
                let request_config = config.clone();
                let mut request = tokio::spawn(async move {
                    if propfind {
                        let service = Service::new(crate::build_router(request_config));
                        RequestBuilder::new(
                            "http://localhost/file.txt",
                            "PROPFIND".parse().unwrap(),
                        )
                        .add_header("Depth", "0", true)
                        .send(&service)
                        .await
                    } else {
                        let mut request = TestClient::get("http://localhost/file.txt").build();
                        let mut response = Response::new();
                        crate::handler::rfsapi::handle_rfsapi_inner(
                            &mut request,
                            &mut response,
                            &request_config,
                        )
                        .await;
                        response
                    }
                });
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while config.blocking_jobs.available_permits() == 4 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                if shutdown {
                    config.close_admission();
                    let response =
                        tokio::time::timeout(std::time::Duration::from_secs(2), &mut request)
                            .await
                            .unwrap()
                            .unwrap();
                    assert_eq!(response.status_code, Some(StatusCode::SERVICE_UNAVAILABLE));
                } else {
                    request.abort();
                    assert!(request.await.unwrap_err().is_cancelled());
                }
                let _permits = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    config.blocking_jobs.clone().acquire_many_owned(4),
                )
                .await
                .unwrap()
                .unwrap();
                drop(guard);
            }
        }
    }

    #[tokio::test]
    async fn already_expired_snapshots_never_start_namespace_work() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        for pool in [SnapshotPool::Read, SnapshotPool::Metadata] {
            let started = Arc::new(AtomicBool::new(false));
            let marker = started.clone();
            let request = Request::new();
            let result = run_in_pool(
                &request,
                &config,
                move |_, _, _| marker.store(true, Ordering::SeqCst),
                std::time::Duration::ZERO,
                pool,
            )
            .await;
            assert_eq!(result, Err(StatusCode::SERVICE_UNAVAILABLE));
            // Join all admitted work even if the response deadline fired first.
            let _reads = config
                .read_snapshot_jobs
                .clone()
                .acquire_many_owned(4)
                .await
                .unwrap();
            let _metadata = config
                .blocking_jobs
                .clone()
                .acquire_many_owned(4)
                .await
                .unwrap();
            assert!(!started.load(Ordering::SeqCst));
        }
    }
}
