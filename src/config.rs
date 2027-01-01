use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Mutex, RwLock};

use cidr::IpCidr;

use crate::options::{LogLevel, Options, WebDavLevel};

pub const MAX_CACHE_ENTRIES: usize = 4096;
pub const NEGATIVE_CACHE_TTL_NS: u64 = 300 * 1_000_000_000;
pub const BLOCKING_QUEUE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(50);

pub type CacheKey = (blake3::Hash, EncodingSpec);
pub type CacheT<Cnt> = HashMap<CacheKey, (Cnt, AtomicU64)>;

/// Point-in-time snapshot of [`ServerMetrics`] counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerMetricsSnapshot {
    pub service_unavailable_total: u64,
    pub encoded_cache_fs_hits: u64,
    pub encoded_cache_fs_negative_hits: u64,
    pub encoded_cache_fs_misses: u64,
    pub encoded_cache_gen_hits: u64,
    pub encoded_cache_gen_misses: u64,
}

/// Zero-contention atomic counters tracking overload rejections and encoded-cache efficacy.
#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub service_unavailable_total: AtomicU64,
    pub encoded_cache_fs_hits: AtomicU64,
    pub encoded_cache_fs_negative_hits: AtomicU64,
    pub encoded_cache_fs_misses: AtomicU64,
    pub encoded_cache_gen_hits: AtomicU64,
    pub encoded_cache_gen_misses: AtomicU64,
}

impl ServerMetrics {
    pub fn snapshot(&self) -> ServerMetricsSnapshot {
        ServerMetricsSnapshot {
            service_unavailable_total: self.service_unavailable_total(),
            encoded_cache_fs_hits: self.encoded_cache_fs_hits(),
            encoded_cache_fs_negative_hits: self.encoded_cache_fs_negative_hits(),
            encoded_cache_fs_misses: self.encoded_cache_fs_misses(),
            encoded_cache_gen_hits: self.encoded_cache_gen_hits(),
            encoded_cache_gen_misses: self.encoded_cache_gen_misses(),
        }
    }

    pub fn service_unavailable_total(&self) -> u64 {
        self.service_unavailable_total.load(AtomicOrdering::Relaxed)
    }

    pub fn encoded_cache_fs_hits(&self) -> u64 {
        self.encoded_cache_fs_hits.load(AtomicOrdering::Relaxed)
    }

    pub fn encoded_cache_fs_negative_hits(&self) -> u64 {
        self.encoded_cache_fs_negative_hits
            .load(AtomicOrdering::Relaxed)
    }

    pub fn encoded_cache_fs_misses(&self) -> u64 {
        self.encoded_cache_fs_misses.load(AtomicOrdering::Relaxed)
    }

    pub fn encoded_cache_gen_hits(&self) -> u64 {
        self.encoded_cache_gen_hits.load(AtomicOrdering::Relaxed)
    }

    pub fn encoded_cache_gen_misses(&self) -> u64 {
        self.encoded_cache_gen_misses.load(AtomicOrdering::Relaxed)
    }

    pub(crate) fn record_service_unavailable(&self) {
        self.service_unavailable_total
            .fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub(crate) fn record_encoded_cache_fs_hit(&self) {
        self.encoded_cache_fs_hits
            .fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub(crate) fn record_encoded_cache_fs_negative_hit(&self) {
        self.encoded_cache_fs_negative_hits
            .fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub(crate) fn record_encoded_cache_fs_miss(&self) {
        self.encoded_cache_fs_misses
            .fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub(crate) fn record_encoded_cache_gen_hit(&self) {
        self.encoded_cache_gen_hits
            .fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub(crate) fn record_encoded_cache_gen_miss(&self) {
        self.encoded_cache_gen_misses
            .fetch_add(1, AtomicOrdering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub enum EncodingType {
    Gzip,
    Deflate,
    Brotli,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct EncodingParams {
    pub gzip_level: u32,
    pub deflate_level: u32,
    pub brotli_quality: i32,
    pub brotli_lgwin: i32,
}

impl Default for EncodingParams {
    fn default() -> Self {
        Self {
            gzip_level: flate2::Compression::default().level(),
            deflate_level: flate2::Compression::default().level(),
            brotli_quality: 5,
            brotli_lgwin: brotli::enc::backward_references::BrotliEncoderParams::default().lgwin,
        }
    }
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub enum EncodingSpec {
    Gzip { level: u32 },
    Deflate { level: u32 },
    Brotli { quality: i32, lgwin: i32 },
}

impl EncodingSpec {
    pub fn from_type(encoding: EncodingType, params: &EncodingParams) -> Self {
        match encoding {
            EncodingType::Gzip => Self::Gzip {
                level: params.gzip_level,
            },
            EncodingType::Deflate => Self::Deflate {
                level: params.deflate_level,
            },
            EncodingType::Brotli => Self::Brotli {
                quality: params.brotli_quality,
                lgwin: params.brotli_lgwin,
            },
        }
    }

    pub fn encoding_type(self) -> EncodingType {
        match self {
            Self::Gzip { .. } => EncodingType::Gzip,
            Self::Deflate { .. } => EncodingType::Deflate,
            Self::Brotli { .. } => EncodingType::Brotli,
        }
    }

    pub fn cache_tag(self) -> String {
        match self {
            Self::Gzip { level } => format!("gzip-l{level}"),
            Self::Deflate { level } => format!("deflate-l{level}"),
            Self::Brotli { quality, lgwin } => format!("br-q{quality}-w{lgwin}"),
        }
    }
}

impl From<EncodingType> for EncodingSpec {
    fn from(encoding: EncodingType) -> Self {
        Self::from_type(encoding, &EncodingParams::default())
    }
}

pub trait IntoCacheKey {
    fn into_cache_key(self) -> CacheKey;
}

impl IntoCacheKey for CacheKey {
    fn into_cache_key(self) -> CacheKey {
        self
    }
}

impl IntoCacheKey for (blake3::Hash, EncodingType) {
    fn into_cache_key(self) -> CacheKey {
        (self.0, EncodingSpec::from(self.1))
    }
}

pub struct AppConfig {
    pub hosted_directory: (String, PathBuf),
    pub follow_symlinks: bool,
    pub sandbox_symlinks: bool,
    pub generate_listings: bool,
    pub check_indices: bool,
    pub strip_extensions: bool,
    pub try_404: Option<PathBuf>,
    /// (at all, log_time, log_colour)
    pub log: (bool, bool, bool),
    pub webdav: WebDavLevel,
    pub archives: bool,
    pub global_auth_data: Option<(String, Option<String>)>,
    pub path_auth_data: BTreeMap<String, Option<(String, Option<String>)>>,
    pub temp_directory: PathBuf,
    pub writes_temp_dir: Option<(String, PathBuf)>,
    pub upload_limit: u64,
    pub encoded_temp_dir: Option<(String, PathBuf)>,
    #[allow(dead_code)]
    pub proxies: BTreeMap<IpCidr, String>,
    #[allow(dead_code)]
    pub proxy_redirs: BTreeMap<IpCidr, String>,
    pub mime_type_overrides: BTreeMap<OsString, String>,
    pub additional_headers: Vec<(String, Vec<u8>)>,
    #[allow(dead_code)]
    pub request_bandwidth: Option<NonZeroU64>,

    pub blocking_jobs: std::sync::Arc<tokio::sync::Semaphore>,
    pub encode_jobs: std::sync::Arc<tokio::sync::Semaphore>,
    pub archive_jobs: std::sync::Arc<tokio::sync::Semaphore>,
    /// One permit per MiB (rounded up), held until the snapshot stream closes.
    pub(crate) snapshot_mib: std::sync::Arc<tokio::sync::Semaphore>,
    pub read_snapshot_jobs: std::sync::Arc<tokio::sync::Semaphore>,
    pub mutation_lock: std::sync::Arc<tokio::sync::Mutex<()>>,
    pub metrics: std::sync::Arc<ServerMetrics>,
    pub requests: std::sync::Arc<crate::request_lifecycle::RequestTracker>,
    accepting_blocking_jobs: AtomicBool,
    stopped_read_snapshots: tokio::sync::Notify,
    pub(crate) in_flight_deletes: crate::util::write_conditions::InFlightDeletes,
    pub encoding_params: EncodingParams,
    pub encoding_gates: [Mutex<()>; 64],
    pub cache_gen: RwLock<CacheT<Vec<u8>>>,
    pub cache_fs_files: RwLock<HashMap<String, blake3::Hash>>,
    pub cache_fs: RwLock<CacheT<(PathBuf, bool, u64, String)>>,
    pub cache_gen_size: AtomicU64,
    pub cache_fs_size: AtomicU64,
    pub encoded_filesystem_limit: u64,
    pub encoded_generated_limit: u64,

    pub encoded_prune: Option<u64>,
    pub prune_interval: u64,
    pub last_prune: AtomicU64,
}

impl AppConfig {
    /// Returns the atomic observability metrics associated with this server instance.
    pub fn metrics(&self) -> &ServerMetrics {
        &self.metrics
    }

    /// Returns true if the user configured a custom response header with the given name.
    pub fn has_additional_header(&self, name: &str) -> bool {
        self.additional_headers
            .iter()
            .any(|(configured, _)| configured.eq_ignore_ascii_case(name))
    }

    /// Returns true if a symlink should be denied access based on follow/sandbox settings.
    pub fn is_symlink_denied(&self, symlink: bool, path: &Path) -> bool {
        symlink
            && (!self.follow_symlinks
                || (self.sandbox_symlinks
                    && !crate::util::path::is_descendant_of(path, &self.hosted_directory.1)))
    }

    /// Like `is_symlink_denied` but uses nonexistent-descendant check (for PUT/create).
    pub fn is_symlink_denied_nonexistent(&self, symlink: bool, path: &Path) -> bool {
        symlink
            && (!self.follow_symlinks
                || (self.sandbox_symlinks
                    && !crate::util::path::is_nonexistent_descendant_of(
                        path,
                        &self.hosted_directory.1,
                    )))
    }

    pub fn new(opts: &Options) -> AppConfig {
        let mut path_auth_data = BTreeMap::new();
        let mut global_auth_data = None;

        for (path, creds) in &opts.path_auth_data {
            let creds = creds.as_ref().map(|auth| {
                let mut itr = auth.split_terminator(':');
                (
                    itr.next().unwrap().to_string(),
                    itr.next().map(str::to_string),
                )
            });

            if path.is_empty() {
                global_auth_data = creds;
            } else {
                path_auth_data.insert(path.to_string(), creds);
            }
        }

        AppConfig {
            hosted_directory: opts.hosted_directory.clone(),
            follow_symlinks: opts.follow_symlinks,
            sandbox_symlinks: opts.sandbox_symlinks,
            generate_listings: opts.generate_listings,
            check_indices: opts.check_indices,
            strip_extensions: opts.strip_extensions,
            try_404: opts.try_404.clone(),
            log: (
                opts.loglevel < LogLevel::NoServeStatus,
                opts.log_time,
                opts.log_colour,
            ),
            webdav: opts.webdav,
            archives: opts.archives,
            global_auth_data,
            path_auth_data,
            temp_directory: opts.temp_directory.1.clone(),
            writes_temp_dir: AppConfig::temp_subdir(
                &opts.temp_directory,
                opts.allow_writes,
                "writes",
            ),
            upload_limit: opts.upload_limit,
            encoded_temp_dir: AppConfig::temp_subdir(
                &opts.temp_directory,
                opts.encode_fs,
                "encoded",
            ),
            blocking_jobs: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            encode_jobs: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            archive_jobs: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            snapshot_mib: std::sync::Arc::new(tokio::sync::Semaphore::new(256)),
            read_snapshot_jobs: std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            mutation_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            metrics: Default::default(),
            requests: Default::default(),
            accepting_blocking_jobs: AtomicBool::new(true),
            stopped_read_snapshots: tokio::sync::Notify::new(),
            in_flight_deletes: Default::default(),
            encoding_params: EncodingParams::default(),
            encoding_gates: std::array::from_fn(|_| Mutex::new(())),
            cache_gen: Default::default(),
            cache_fs: Default::default(),
            cache_fs_files: Default::default(),
            cache_gen_size: Default::default(),
            cache_fs_size: Default::default(),
            encoded_filesystem_limit: opts.encoded_filesystem_limit.unwrap_or(256 * 1024 * 1024),
            encoded_generated_limit: opts.encoded_generated_limit.unwrap_or(16 * 1024 * 1024),
            encoded_prune: opts.encoded_prune,
            prune_interval: (opts.encoded_prune.unwrap_or(0) / 6).max(10),
            last_prune: AtomicU64::new(0),
            proxies: opts.proxies.clone(),
            proxy_redirs: opts.proxy_redirs.clone(),
            mime_type_overrides: opts.mime_type_overrides.clone(),
            additional_headers: opts.additional_headers.clone(),
            request_bandwidth: opts.request_bandwidth,
        }
    }

    /// Admit before spawning so overload cannot create an unbounded work queue.
    pub fn spawn_blocking<F, R>(&self, work: F) -> Option<tokio::task::JoinHandle<R>>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.spawn_in_pool(&self.blocking_jobs, work)
    }

    /// Queue short metadata and mutation operations briefly before rejecting bursts.
    pub async fn spawn_blocking_queued<F, R>(&self, work: F) -> Option<tokio::task::JoinHandle<R>>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.spawn_blocking_with_timeout(work, BLOCKING_QUEUE_TIMEOUT)
            .await
    }

    pub async fn spawn_blocking_with_timeout<F, R>(
        &self,
        work: F,
        timeout: std::time::Duration,
    ) -> Option<tokio::task::JoinHandle<R>>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.spawn_in_pool_with_timeout(&self.blocking_jobs, work, timeout)
            .await
    }

    /// Isolate expensive cold file compression from short metadata and mutation workers.
    pub async fn spawn_encode<F, R>(&self, work: F) -> Option<tokio::task::JoinHandle<R>>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.spawn_in_pool_with_timeout(&self.encode_jobs, work, BLOCKING_QUEUE_TIMEOUT)
            .await
    }

    /// Short namespace snapshots must stay available when encoders or archives are busy.
    pub async fn spawn_read_snapshot<F, R>(&self, work: F) -> Option<tokio::task::JoinHandle<R>>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.spawn_read_snapshot_with_timeout(work, std::time::Duration::from_secs(30))
            .await
    }

    async fn spawn_read_snapshot_with_timeout<F, R>(
        &self,
        work: F,
        timeout: std::time::Duration,
    ) -> Option<tokio::task::JoinHandle<R>>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.spawn_in_pool_with_timeout(&self.read_snapshot_jobs, work, timeout)
            .await
    }

    async fn spawn_in_pool_with_timeout<F, R>(
        &self,
        pool: &std::sync::Arc<tokio::sync::Semaphore>,
        work: F,
        timeout: std::time::Duration,
    ) -> Option<tokio::task::JoinHandle<R>>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        // Wait before spawning, so ordinary bursts queue asynchronously rather
        // than creating unbounded blocking jobs or immediately failing with 503.
        let stopped = self.stopped_read_snapshots.notified();
        tokio::pin!(stopped);
        stopped.as_mut().enable();
        if !self.accepting_blocking_jobs.load(AtomicOrdering::SeqCst) {
            return None;
        }
        let permit = tokio::select! {
            biased;
            _ = stopped => return None,
            permit = tokio::time::timeout(timeout, pool.clone().acquire_owned()) => permit.ok()?.ok()?,
        };
        if !self.accepting_blocking_jobs.load(AtomicOrdering::SeqCst) {
            return None;
        }
        Some(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        }))
    }

    /// Long response streams must not consume the short metadata/mutation pool.
    #[cfg(test)]
    pub fn spawn_archive<F, R>(&self, work: F) -> Option<tokio::task::JoinHandle<R>>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.spawn_in_pool(&self.archive_jobs, work)
    }

    /// Reserve the same bounded archive capacity before deciding a conditional response.
    pub fn reserve_archive_job(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.admit_in_pool(&self.archive_jobs)
    }

    fn spawn_in_pool<F, R>(
        &self,
        pool: &std::sync::Arc<tokio::sync::Semaphore>,
        work: F,
    ) -> Option<tokio::task::JoinHandle<R>>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let permit = self.admit_in_pool(pool)?;
        Some(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        }))
    }

    fn admit_in_pool(
        &self,
        pool: &std::sync::Arc<tokio::sync::Semaphore>,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        if !self.accepting_blocking_jobs.load(AtomicOrdering::SeqCst) {
            return None;
        }
        let permit = pool.clone().try_acquire_owned().ok()?;
        if !self.accepting_blocking_jobs.load(AtomicOrdering::SeqCst) {
            return None;
        }
        Some(permit)
    }

    /// Close admission and wake queued requests and cancellable lock waiters.
    pub fn close_admission(&self) {
        self.requests.close();
        self.accepting_blocking_jobs
            .store(false, AtomicOrdering::SeqCst);
        self.stopped_read_snapshots.notify_waiters();
        self.in_flight_deletes.notify_shutdown();
    }

    pub fn is_shutting_down(&self) -> bool {
        !self.accepting_blocking_jobs.load(AtomicOrdering::SeqCst)
    }

    /// Subscribe before inspecting the monotonic flag, including when shutdown
    /// started before this future was created. All waiters observe closure.
    pub async fn wait_for_shutdown(&self) {
        let stopped = self.stopped_read_snapshots.notified();
        tokio::pin!(stopped);
        stopped.as_mut().enable();
        if !self.is_shutting_down() {
            stopped.await;
        }
    }

    /// Stop admission and wait for already admitted work before deleting its files.
    pub async fn drain_blocking_jobs(&self) {
        self.close_admission();
        // Force-stopped connection tasks may still be dropping their request
        // futures after try_serve returned. They must not outlive temp cleanup.
        self.requests.wait_idle().await;
        let _all_jobs = self.blocking_jobs.clone().acquire_many_owned(4).await;
        let _all_encodes = self.encode_jobs.clone().acquire_many_owned(4).await;
        let _all_archives = self.archive_jobs.clone().acquire_many_owned(4).await;
        let _all_snapshots = self.read_snapshot_jobs.clone().acquire_many_owned(4).await;
    }

    pub fn encoding_spec(&self, encoding: EncodingType) -> EncodingSpec {
        EncodingSpec::from_type(encoding, &self.encoding_params)
    }

    pub fn cache_key(&self, hash: blake3::Hash, encoding: EncodingType) -> CacheKey {
        (hash, self.encoding_spec(encoding))
    }

    #[cfg(test)]
    pub fn remember_hash(&self, key: String, hash: blake3::Hash) {
        let mut index = self.cache_fs_files.write().unwrap();
        if index.len() >= MAX_CACHE_ENTRIES && !index.contains_key(&key) {
            // Metadata tags are only an optimization; dropping them is always safe.
            index.clear();
        }
        index.insert(key, hash);
    }

    pub fn cache_negative(&self, key: impl IntoCacheKey) {
        let key = key.into_cache_key();
        let mut cache = self.cache_fs.write().unwrap();
        if cache.len() >= MAX_CACHE_ENTRIES {
            let oldest_negative = cache
                .iter()
                .filter(|(_, ((_, present, ..), _))| !present)
                .min_by_key(|(_, (_, atime))| atime.load(AtomicOrdering::Relaxed))
                .map(|(key, _)| *key);
            if let Some(key) = oldest_negative {
                cache.remove(&key);
            } else {
                return;
            }
        }
        cache.insert(
            key,
            (
                (PathBuf::new(), false, 0, String::new()),
                AtomicU64::new(crate::util::precise_time_ns()),
            ),
        );
    }

    fn expire_negative_at(&self, now: u64) {
        let mut indices = self.cache_fs_files.write().unwrap();
        let mut cache = self.cache_fs.write().unwrap();
        let ttl = self
            .encoded_prune
            .map(|seconds| seconds.saturating_mul(1_000_000_000))
            .unwrap_or(NEGATIVE_CACHE_TTL_NS)
            .min(NEGATIVE_CACHE_TTL_NS);
        let mut removed = std::collections::HashSet::new();
        cache.retain(|(hash, _), ((_, present, ..), atime)| {
            let retain = *present || now.saturating_sub(atime.load(AtomicOrdering::Relaxed)) <= ttl;
            if !retain {
                removed.insert(*hash);
            }
            retain
        });
        indices.retain(|_, hash| !removed.contains(hash));
    }

    /// Admit one completed cache file while holding the same lock as eviction.
    #[cfg(test)]
    pub fn cache_file(&self, key: impl IntoCacheKey, path: PathBuf, size: u64) -> bool {
        self.cache_file_with_etag(key, path, size, String::new())
    }

    /// Admit one completed cache file and its strong output validator under the eviction lock.
    pub fn cache_file_with_etag(
        &self,
        key: impl IntoCacheKey,
        path: PathBuf,
        size: u64,
        etag: String,
    ) -> bool {
        let key = key.into_cache_key();
        if size > self.encoded_filesystem_limit {
            return false;
        }
        let mut indices = self.cache_fs_files.write().unwrap();
        let mut cache = self.cache_fs.write().unwrap();
        if let Some(((old_path, true, ..), _)) = cache.get(&key)
            && *old_path != path
            && let Err(error) = fs::remove_file(old_path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return false;
        }
        cache.remove(&key);
        let mut used = cache.values().map(|((_, _, size, _), _)| size).sum::<u64>();
        while used > self.encoded_filesystem_limit - size || cache.len() >= MAX_CACHE_ENTRIES {
            let Some(key) = cache
                .iter()
                .min_by_key(|(_, (_, time))| time.load(AtomicOrdering::Relaxed))
                .map(|(key, _)| *key)
            else {
                return false;
            };
            let entry = cache.remove(&key).unwrap();
            let ((old_path, present, old_size, _), _) = &entry;
            if *present
                && let Err(error) = fs::remove_file(old_path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                cache.insert(key, entry);
                self.cache_fs_size.store(used, AtomicOrdering::Relaxed);
                return false;
            }
            used -= old_size;
            indices.retain(|_, hash| *hash != key.0);
        }
        cache.insert(
            key,
            (
                (path, true, size, etag),
                AtomicU64::new(crate::util::precise_time_ns()),
            ),
        );
        self.cache_fs_size
            .store(used + size, AtomicOrdering::Relaxed);
        true
    }

    pub fn cache_generated(&self, key: impl IntoCacheKey, data: &[u8]) {
        let key = key.into_cache_key();
        let size = data.len() as u64;
        if size > self.encoded_generated_limit {
            return;
        }
        let mut cache = self.cache_gen.write().unwrap();
        cache.remove(&key);
        let mut used = cache
            .values()
            .map(|(data, _)| data.len() as u64)
            .sum::<u64>();
        while used > self.encoded_generated_limit - size || cache.len() >= MAX_CACHE_ENTRIES {
            let Some(key) = cache
                .iter()
                .min_by_key(|(_, (_, time))| time.load(AtomicOrdering::Relaxed))
                .map(|(key, _)| *key)
            else {
                return;
            };
            used -= cache.remove(&key).unwrap().0.len() as u64;
        }
        cache.insert(
            key,
            (
                data.to_vec(),
                AtomicU64::new(crate::util::precise_time_ns()),
            ),
        );
        self.cache_gen_size
            .store(used + size, AtomicOrdering::Relaxed);
    }

    pub fn create_temp_dir(&self, td: &Option<(String, PathBuf)>) {
        if let Some((temp_name, temp_dir)) = td
            && !temp_dir.exists()
            && fs::create_dir_all(temp_dir).is_ok()
        {
            log_msg(self.log, &format!("Created temp dir {}", temp_name));
        }
    }

    /// Directory used for short-lived anonymous/delete-on-close body snapshots.
    /// Reuses the instance's configured `temp_directory` whenever it already exists
    /// (such as under `InstanceTemp` or active temp subdirs), falling back to
    /// `HPIP_TEST_ROOT` / `std::env::temp_dir()` so read-only hosted directories are
    /// never polluted when `-t` points inside a test fixture without `InstanceTemp`.
    pub fn snapshot_temp_base_dir(&self) -> PathBuf {
        if self.temp_directory.is_dir() {
            self.temp_directory.clone()
        } else {
            std::env::var_os("HPIP_TEST_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir)
        }
    }

    pub fn clean_temp_dirs(&self, temp_directory: &(String, PathBuf), generate_tls: bool) {
        let tls = AppConfig::temp_subdir(temp_directory, generate_tls, "tls");
        for (temp_name, temp_dir) in [
            self.writes_temp_dir.as_ref(),
            self.encoded_temp_dir.as_ref(),
            tls.as_ref(),
        ]
        .iter()
        .flatten()
        {
            if fs::remove_dir_all(temp_dir).is_ok() {
                log_msg(self.log, &format!("Deleted temp dir {}", temp_name));
            }
        }
        if fs::remove_dir(&temp_directory.1).is_ok() {
            log_msg(self.log, &format!("Deleted temp dir {}", temp_directory.0));
        }
    }

    pub fn prune(&self) {
        self.expire_negative_at(crate::util::precise_time_ns());
        use std::collections::HashSet;

        use crate::util::precise_time_ns;

        let mut start = 0u64;
        let mut freed_fs = 0u64;
        let mut freed_gen = 0u64;

        if let Some(limit) = self.encoded_filesystem_limit.checked_sub(0)
            && limit < u64::MAX
            && self.cache_fs_size.load(AtomicOrdering::Relaxed) > limit
        {
            start = precise_time_ns();

            let mut cache_files = self
                .cache_fs_files
                .write()
                .expect("Filesystem files cache write lock poisoned");
            let mut removed_file_hashes = HashSet::new();
            let mut cache = self
                .cache_fs
                .write()
                .expect("Filesystem cache write lock poisoned");
            let size = self.cache_fs_size.load(AtomicOrdering::Relaxed);
            while size - freed_fs > limit {
                let key = match cache
                    .iter()
                    .min_by_key(|i| (i.1).1.load(AtomicOrdering::Relaxed))
                {
                    Some((key, ((path, ..), _))) => match fs::remove_file(path) {
                        Ok(()) => *key,
                        Err(_) => break,
                    },
                    None => break,
                };
                let ((_, _, sz, _), _) = cache.remove(&key).unwrap();
                freed_fs += sz;
                removed_file_hashes.insert(key.0);
            }
            self.cache_fs_size
                .fetch_sub(freed_fs, AtomicOrdering::Relaxed);
            cache_files.retain(|_, v| !removed_file_hashes.contains(v));
        }

        if let Some(limit) = self.encoded_generated_limit.checked_sub(0)
            && limit < u64::MAX
            && self.cache_gen_size.load(AtomicOrdering::Relaxed) > limit
        {
            if start == 0 {
                start = precise_time_ns();
            }

            let mut cache = self
                .cache_gen
                .write()
                .expect("Generated file cache write lock poisoned");
            let size = self.cache_gen_size.load(AtomicOrdering::Relaxed);
            while size - freed_gen > limit {
                let key = match cache
                    .iter()
                    .min_by_key(|i| (i.1).1.load(AtomicOrdering::Relaxed))
                {
                    Some((key, _)) => *key,
                    None => break,
                };
                let (data, _) = cache.remove(&key).unwrap();
                freed_gen += data.len() as u64;
            }
            self.cache_gen_size
                .fetch_sub(freed_gen, AtomicOrdering::Relaxed);
        }

        if let Some(limit) = self.encoded_prune {
            if start == 0 {
                start = precise_time_ns();
            }

            let last = self.last_prune.swap(start, AtomicOrdering::Relaxed);
            if last < start && (start - last) / 1_000_000_000 >= self.prune_interval {
                {
                    let mut cache_files = self
                        .cache_fs_files
                        .write()
                        .expect("Filesystem files cache write lock poisoned");
                    let mut removed_file_hashes = HashSet::new();
                    let mut cache = self
                        .cache_fs
                        .write()
                        .expect("Filesystem cache write lock poisoned");
                    cache.retain(|(hash, _), ((path, _, sz, _), atime)| {
                        let atime = atime.load(AtomicOrdering::Relaxed);
                        if atime > start || (start - atime) / 1_000_000_000 <= limit {
                            return true;
                        }

                        if fs::remove_file(path).is_err() {
                            return true;
                        }
                        freed_fs += *sz;
                        self.cache_fs_size.fetch_sub(*sz, AtomicOrdering::Relaxed);
                        removed_file_hashes.insert(*hash);
                        false
                    });
                    cache_files.retain(|_, v| !removed_file_hashes.contains(v));
                }
                {
                    let mut cache = self
                        .cache_gen
                        .write()
                        .expect("Generated file cache write lock poisoned");
                    cache.retain(|_, (data, atime)| {
                        let atime = atime.load(AtomicOrdering::Relaxed);
                        if atime > start || (start - atime) / 1_000_000_000 <= limit {
                            return true;
                        }

                        freed_gen += data.len() as u64;
                        self.cache_gen_size
                            .fetch_sub(data.len() as u64, AtomicOrdering::Relaxed);
                        false
                    });
                }
            }
        }

        if freed_fs != 0 || freed_gen != 0 {
            use crate::util::HumanReadableSize;
            let end = precise_time_ns();
            log_msg(
                self.log,
                &format!(
                    "Pruned {} + {} in {}ns; used: {} + {}",
                    HumanReadableSize(freed_fs),
                    HumanReadableSize(freed_gen),
                    end - start,
                    HumanReadableSize(self.cache_fs_size.load(AtomicOrdering::Relaxed)),
                    HumanReadableSize(self.cache_gen_size.load(AtomicOrdering::Relaxed))
                ),
            );
        }
    }

    fn temp_subdir(
        (temp_name, temp_dir): &(String, PathBuf),
        flag: bool,
        name: &str,
    ) -> Option<(String, PathBuf)> {
        if flag {
            Some((
                format!(
                    "{}{}{}",
                    temp_name,
                    if temp_name.ends_with('/') || temp_name.ends_with('\\') {
                        ""
                    } else {
                        "/"
                    },
                    name
                ),
                temp_dir.join(name),
            ))
        } else {
            None
        }
    }
}

pub(crate) fn sanitize_log_message(msg: &str) -> std::borrow::Cow<'_, str> {
    if !msg.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(msg);
    }
    use std::fmt::Write as _;
    let mut sanitized = String::with_capacity(msg.len() + 8);
    for ch in msg.chars() {
        match ch {
            '\n' => sanitized.push_str("\\n"),
            '\r' => sanitized.push_str("\\r"),
            '\t' => sanitized.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(sanitized, "\\u{{{:04x}}}", c as u32);
            }
            c => sanitized.push(c),
        }
    }
    std::borrow::Cow::Owned(sanitized)
}

pub fn log_msg(log: (bool, bool, bool), msg: &str) {
    if !log.0 {
        return;
    }
    use std::io::Write;
    let msg = sanitize_log_message(msg);
    let mut stdout = std::io::stdout().lock();
    let _ = match (log.1, log.2) {
        (true, true) => {
            use colored::Colorize;
            writeln!(
                stdout,
                "{} {msg}",
                format!("[{}]", crate::util::time::now_local_formatted()).cyan()
            )
        }
        (true, false) => {
            writeln!(
                stdout,
                "[{}] {msg}",
                crate::util::time::now_local_formatted()
            )
        }
        (false, _) => writeln!(stdout, "{msg}"),
    };
}

#[cfg(test)]
mod log_sanitization_tests {
    use std::borrow::Cow;

    use super::sanitize_log_message;

    #[test]
    fn clean_messages_borrow_without_allocation() {
        let input = "127.0.0.1:8080 requested /docs/报告.txt";
        let sanitized = sanitize_log_message(input);
        assert!(matches!(sanitized, Cow::Borrowed(_)));
        assert_eq!(sanitized, input);
    }

    #[test]
    fn escapes_crlf_ansi_escapes_and_unicode_control_characters() {
        let forged = "127.0.0.1 deleted /a\r\n[2027-01-01 00:00:00] forged\t\x1b[31mRED\x07\x7f\u{0085}\u{009b}2J";
        let sanitized = sanitize_log_message(forged);
        assert!(matches!(sanitized, Cow::Owned(_)));
        assert!(!sanitized.chars().any(char::is_control));
        assert_eq!(
            sanitized,
            "127.0.0.1 deleted /a\\r\\n[2027-01-01 00:00:00] forged\\t\\u{001b}[31mRED\\u{0007}\\u{007f}\\u{0085}\\u{009b}2J"
        );
    }
}

#[cfg(test)]
mod cache_budget_tests {
    use super::*;

    #[test]
    fn file_admission_enforces_total_without_a_prune_timer() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &["--encoded-filesystem", "150"]);
        for number in 0..4u8 {
            let path = dir.path().join(format!("cache-{number}"));
            fs::write(&path, [number; 65]).unwrap();
            assert!(config.cache_file((blake3::hash(&[number]), EncodingType::Gzip), path, 65));
            assert!(config.cache_fs_size.load(AtomicOrdering::Relaxed) <= 150);
            let actual = config
                .cache_fs
                .read()
                .unwrap()
                .values()
                .map(|((path, ..), _)| fs::metadata(path).unwrap().len())
                .sum::<u64>();
            assert_eq!(actual, config.cache_fs_size.load(AtomicOrdering::Relaxed));
        }
        assert_eq!(config.cache_fs.read().unwrap().len(), 2);
    }

    #[test]
    fn generated_admission_counts_replacements_once_and_evicts() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &["--encoded-generated", "150"]);
        let key = (blake3::hash(b"same"), EncodingType::Gzip);
        config.cache_generated(key, &[1; 60]);
        config.cache_generated(key, &[2; 65]);
        assert_eq!(config.cache_gen_size.load(AtomicOrdering::Relaxed), 65);
        for number in 0..4u8 {
            config.cache_generated((blake3::hash(&[number]), EncodingType::Gzip), &[number; 65]);
            assert!(config.cache_gen_size.load(AtomicOrdering::Relaxed) <= 150);
        }
        assert_eq!(config.cache_gen.read().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn busy_blocking_pool_rejects_work_without_queuing_it() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let permits = config
            .blocking_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let invoked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marker = invoked.clone();
        assert!(
            config
                .spawn_blocking(move || marker.store(true, AtomicOrdering::SeqCst))
                .is_none()
        );
        assert!(!invoked.load(AtomicOrdering::SeqCst));
        drop(permits);
        assert_eq!(config.spawn_blocking(|| 7).unwrap().await.unwrap(), 7);
    }

    #[test]
    fn negative_entries_and_hash_indices_have_a_count_limit_and_expire() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        for number in 0..MAX_CACHE_ENTRIES + 32 {
            let hash = blake3::hash(&number.to_le_bytes());
            config.remember_hash(number.to_string(), hash);
            config.cache_negative((hash, EncodingType::Gzip));
        }
        assert!(config.cache_fs_files.read().unwrap().len() <= MAX_CACHE_ENTRIES);
        assert_eq!(config.cache_fs.read().unwrap().len(), MAX_CACHE_ENTRIES);
        let latest = config
            .cache_fs
            .read()
            .unwrap()
            .values()
            .map(|(_, atime)| atime.load(AtomicOrdering::Relaxed))
            .max()
            .unwrap();
        config.expire_negative_at(latest + NEGATIVE_CACHE_TTL_NS + 1);
        assert!(config.cache_fs.read().unwrap().is_empty());
        assert!(config.cache_fs_files.read().unwrap().is_empty());
    }

    #[test]
    fn failed_eviction_keeps_the_entry_and_its_accounting() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &["--encoded-filesystem", "150"]);
        let unremovable = dir.path().join("directory-cannot-be-unlinked-as-file");
        fs::create_dir(&unremovable).unwrap();
        assert!(config.cache_file(
            (blake3::hash(b"first"), EncodingType::Gzip),
            unremovable,
            100
        ));
        let candidate = dir.path().join("candidate");
        fs::write(&candidate, [1; 100]).unwrap();
        assert!(!config.cache_file(
            (blake3::hash(b"second"), EncodingType::Gzip),
            candidate,
            100
        ));
        assert_eq!(config.cache_fs.read().unwrap().len(), 1);
        assert_eq!(config.cache_fs_size.load(AtomicOrdering::Relaxed), 100);
    }

    #[tokio::test]
    async fn shutdown_waits_for_existing_jobs_and_closes_admission() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let (release, wait_release) = std::sync::mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let job = config
            .spawn_blocking(move || {
                started.send(()).unwrap();
                wait_release.recv().unwrap();
            })
            .unwrap();
        ready.await.unwrap();
        let drain_config = config.clone();
        let drain = tokio::spawn(async move { drain_config.drain_blocking_jobs().await });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while config.accepting_blocking_jobs.load(AtomicOrdering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(config.spawn_blocking(|| ()).is_none());
        assert!(!drain.is_finished());
        release.send(()).unwrap();
        job.await.unwrap();
        drain.await.unwrap();
        assert!(config.spawn_blocking(|| ()).is_none());
    }

    #[tokio::test]
    async fn shutdown_also_drains_archive_jobs_and_closes_both_pools() {
        let directory = crate::test_support::TestDir::new();
        let config = crate::test_support::config(directory.path(), &[]);
        let (release, wait_release) = std::sync::mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let job = config
            .spawn_archive(move || {
                started.send(()).unwrap();
                wait_release.recv().unwrap();
            })
            .unwrap();
        ready.await.unwrap();
        let drain_config = config.clone();
        let drain = tokio::spawn(async move { drain_config.drain_blocking_jobs().await });
        while config.accepting_blocking_jobs.load(AtomicOrdering::SeqCst) {
            tokio::task::yield_now().await;
        }
        assert!(config.spawn_blocking(|| ()).is_none());
        assert!(config.spawn_archive(|| ()).is_none());
        assert!(!drain.is_finished());
        release.send(()).unwrap();
        job.await.unwrap();
        drain.await.unwrap();
        assert!(config.spawn_archive(|| ()).is_none());
    }

    #[tokio::test]
    async fn shutdown_drains_read_snapshots_and_closes_their_admission() {
        let directory = crate::test_support::TestDir::new();
        let config = crate::test_support::config(directory.path(), &[]);
        let (release, wait_release) = std::sync::mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let job = config
            .spawn_read_snapshot(move || {
                started.send(()).unwrap();
                wait_release.recv().unwrap();
            })
            .await
            .unwrap();
        ready.await.unwrap();
        let drain_config = config.clone();
        let drain = tokio::spawn(async move { drain_config.drain_blocking_jobs().await });
        while config.accepting_blocking_jobs.load(AtomicOrdering::SeqCst) {
            tokio::task::yield_now().await;
        }
        assert!(config.spawn_read_snapshot(|| ()).await.is_none());
        assert!(!drain.is_finished());
        release.send(()).unwrap();
        job.await.unwrap();
        drain.await.unwrap();
        assert!(config.spawn_read_snapshot(|| ()).await.is_none());
    }

    #[tokio::test]
    async fn snapshot_admission_waits_without_spawning_and_has_a_deadline() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let permits = config
            .read_snapshot_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let ran = std::sync::Arc::new(AtomicBool::new(false));
        let marker = ran.clone();
        assert!(
            config
                .spawn_read_snapshot_with_timeout(
                    move || marker.store(true, AtomicOrdering::SeqCst),
                    std::time::Duration::from_millis(10)
                )
                .await
                .is_none()
        );
        assert!(!ran.load(AtomicOrdering::SeqCst));
        drop(permits);
        assert_eq!(
            config
                .spawn_read_snapshot(|| 7)
                .await
                .unwrap()
                .await
                .unwrap(),
            7
        );
    }

    #[tokio::test]
    async fn shutdown_wakes_queued_snapshot_admission_without_waiting_for_a_permit() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let permits = config
            .read_snapshot_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let request_config = config.clone();
        let mut request =
            tokio::spawn(async move { request_config.spawn_read_snapshot(|| ()).await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), &mut request)
                .await
                .is_err()
        );
        let drain_config = config.clone();
        let drain = tokio::spawn(async move { drain_config.drain_blocking_jobs().await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(2), request)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
        assert!(!drain.is_finished());
        drop(permits);
        drain.await.unwrap();
    }

    #[tokio::test]
    async fn shutdown_notification_reaches_every_waiter_and_late_subscribers() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let mut waiters = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let config = config.clone();
            waiters.spawn(async move { config.wait_for_shutdown().await });
        }
        tokio::task::yield_now().await;
        config.close_admission();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while let Some(waiter) = waiters.join_next().await {
                waiter.unwrap();
            }
            config.wait_for_shutdown().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn short_blocking_queue_absorbs_transient_bursts_and_drains_encode_pool() {
        let dir = crate::test_support::TestDir::new();
        let config = crate::test_support::config(dir.path(), &[]);
        let permits = config
            .blocking_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let waiter_config = config.clone();
        let queued = tokio::spawn(async move {
            waiter_config
                .spawn_blocking_queued(|| 42)
                .await
                .unwrap()
                .await
                .unwrap()
        });
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        drop(permits);
        assert_eq!(queued.await.unwrap(), 42);

        let (release, wait_release) = std::sync::mpsc::channel();
        let (started, ready) = tokio::sync::oneshot::channel();
        let encode = config
            .spawn_encode(move || {
                started.send(()).unwrap();
                wait_release.recv().unwrap();
            })
            .await
            .unwrap();
        ready.await.unwrap();
        let drain_config = config.clone();
        let drain = tokio::spawn(async move { drain_config.drain_blocking_jobs().await });
        while !config.is_shutting_down() {
            tokio::task::yield_now().await;
        }
        assert!(!drain.is_finished());
        release.send(()).unwrap();
        encode.await.unwrap();
        drain.await.unwrap();
    }
}
