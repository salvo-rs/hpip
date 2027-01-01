use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering as AtomicOrdering;
use std::sync::{Arc, Mutex, OnceLock};

use salvo::prelude::*;
use salvo::test::{ResponseExt, TestClient};

use super::{
    AppConfig, EncodedFinalizeOps, EncodingType, PendingEncoding, finalize_encoded_file_with,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FailureMode {
    Rename,
    OpenAfterRename,
    MetadataAfterOpen,
    CacheAdmit,
}

#[derive(Default, Debug, Clone)]
struct FaultObservation {
    invocations: usize,
    partial_path: Option<PathBuf>,
    final_path: Option<PathBuf>,
    partial_existed_at_fault: bool,
    final_existed_at_fault: bool,
    opened_handle_len_at_fault: Option<u64>,
}

struct RegisteredFault {
    mode: FailureMode,
    observation: Arc<Mutex<FaultObservation>>,
}

pub(super) struct ScopedFaultOps {
    mode: FailureMode,
    observation: Arc<Mutex<FaultObservation>>,
}

fn fault_registry() -> &'static Mutex<HashMap<PathBuf, RegisteredFault>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, RegisteredFault>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn fault_ops_for(config: &AppConfig) -> Option<ScopedFaultOps> {
    let temp_dir = &config.encoded_temp_dir.as_ref()?.1;
    let registry = fault_registry().lock().unwrap();
    let entry = registry.get(temp_dir)?;
    Some(ScopedFaultOps {
        mode: entry.mode,
        observation: entry.observation.clone(),
    })
}

struct FaultGuard {
    temp_dir: PathBuf,
    observation: Arc<Mutex<FaultObservation>>,
}

impl FaultGuard {
    fn install(config: &AppConfig, mode: FailureMode) -> Self {
        let temp_dir = config
            .encoded_temp_dir
            .as_ref()
            .expect("encoded_temp_dir enabled")
            .1
            .clone();
        let observation = Arc::new(Mutex::new(FaultObservation::default()));
        fault_registry().lock().unwrap().insert(
            temp_dir.clone(),
            RegisteredFault {
                mode,
                observation: observation.clone(),
            },
        );
        Self {
            temp_dir,
            observation,
        }
    }

    fn snapshot(&self) -> FaultObservation {
        self.observation.lock().unwrap().clone()
    }
}

impl Drop for FaultGuard {
    fn drop(&mut self) {
        fault_registry().lock().unwrap().remove(&self.temp_dir);
    }
}

impl EncodedFinalizeOps for ScopedFaultOps {
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        {
            let mut obs = self.observation.lock().unwrap();
            obs.partial_path = Some(from.to_path_buf());
            obs.final_path = Some(to.to_path_buf());
            if self.mode == FailureMode::Rename {
                obs.invocations += 1;
                obs.partial_existed_at_fault = from.exists();
                obs.final_existed_at_fault = to.exists();
                return Err(std::io::Error::other("injected rename failure"));
            }
        }
        std::fs::rename(from, to)
    }

    fn open(&self, path: &Path) -> std::io::Result<std::fs::File> {
        if self.mode == FailureMode::OpenAfterRename {
            let mut obs = self.observation.lock().unwrap();
            obs.invocations += 1;
            obs.partial_existed_at_fault = obs
                .partial_path
                .as_deref()
                .is_some_and(|partial| partial.exists());
            obs.final_existed_at_fault = path.exists();
            return Err(std::io::Error::other("injected post-rename open failure"));
        }
        std::fs::File::open(path)
    }

    fn metadata_len(&self, file: &std::fs::File) -> std::io::Result<u64> {
        let real_len = file.metadata()?.len();
        if self.mode == FailureMode::MetadataAfterOpen {
            let mut obs = self.observation.lock().unwrap();
            obs.invocations += 1;
            obs.partial_existed_at_fault = obs
                .partial_path
                .as_deref()
                .is_some_and(|partial| partial.exists());
            obs.final_existed_at_fault = obs
                .final_path
                .as_deref()
                .is_some_and(|final_path| final_path.exists());
            obs.opened_handle_len_at_fault = Some(real_len);
            return Err(std::io::Error::other(
                "injected post-open metadata read failure",
            ));
        }
        Ok(real_len)
    }

    fn admit_cache(
        &self,
        config: &AppConfig,
        cache_key: crate::config::CacheKey,
        path: PathBuf,
        length: u64,
        etag: String,
    ) -> bool {
        if self.mode == FailureMode::CacheAdmit {
            let mut obs = self.observation.lock().unwrap();
            obs.invocations += 1;
            obs.partial_existed_at_fault = obs
                .partial_path
                .as_deref()
                .is_some_and(|partial| partial.exists());
            obs.final_existed_at_fault = path.exists();
            obs.opened_handle_len_at_fault = Some(length);
            return false;
        }
        config.cache_file_with_etag(cache_key, path, length, etag)
    }
}

fn encoded_dir_entries(config: &AppConfig) -> Vec<PathBuf> {
    let dir = &config.encoded_temp_dir.as_ref().unwrap().1;
    if !dir.exists() {
        return Vec::new();
    }
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    paths
}

/// Produce a compressible body whose gzip representation exceeds 128 KiB so
/// `stream_file` spans multiple 64 KiB chunks while keeping >2x compression gain.
fn multi_chunk_compressible_body(seed: u64) -> String {
    let mut state = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = String::with_capacity(640 * 1024);
    for line in 0..10_000u32 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        use std::fmt::Write as _;
        writeln!(
            &mut out,
            "record-{line:05}: {:016x}-{:016x} compressible payload segment",
            state,
            state.rotate_left(29) ^ u64::from(line)
        )
        .unwrap();
    }
    out
}

#[tokio::test]
async fn rename_failure_cleans_up_partial_and_serves_identity() {
    let dir = crate::test_support::TestDir::new();
    let payload = "rename failure fixture line\n".repeat(1_000);
    std::fs::write(dir.path().join("data.txt"), &payload).unwrap();
    let config = crate::test_support::config(dir.path(), &[]);
    let service = Service::new(crate::build_router(config.clone()));

    let fault = FaultGuard::install(&config, FailureMode::Rename);
    let mut response = TestClient::get("http://localhost/data.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service)
        .await;

    assert_eq!(response.status_code, Some(StatusCode::OK));
    assert!(!response.headers().contains_key("content-encoding"));
    assert_eq!(response.take_string().await.unwrap(), payload);

    let obs = fault.snapshot();
    assert_eq!(obs.invocations, 1);
    assert!(obs.partial_existed_at_fault);
    assert!(!obs.final_existed_at_fault);
    assert!(!obs.partial_path.as_ref().unwrap().exists());
    assert!(!obs.final_path.as_ref().unwrap().exists());
    assert!(encoded_dir_entries(&config).is_empty());
    assert!(config.cache_fs.read().unwrap().is_empty());
    assert_eq!(config.cache_fs_size.load(AtomicOrdering::Relaxed), 0);
}

#[tokio::test]
async fn post_rename_open_failure_cleans_up_renamed_file_and_recovers() {
    let dir = crate::test_support::TestDir::new();
    let payload = "post-rename open failure fixture line\n".repeat(1_000);
    std::fs::write(dir.path().join("data.txt"), &payload).unwrap();
    let config = crate::test_support::config(dir.path(), &[]);
    let service = Service::new(crate::build_router(config.clone()));

    {
        let fault = FaultGuard::install(&config, FailureMode::OpenAfterRename);
        let mut response = TestClient::get("http://localhost/data.txt")
            .add_header("Accept-Encoding", "gzip", true)
            .send(&service)
            .await;

        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert!(!response.headers().contains_key("content-encoding"));
        assert_eq!(response.take_string().await.unwrap(), payload);

        let obs = fault.snapshot();
        assert_eq!(obs.invocations, 1);
        assert!(!obs.partial_existed_at_fault);
        assert!(obs.final_existed_at_fault);
        assert!(!obs.partial_path.as_ref().unwrap().exists());
        assert!(!obs.final_path.as_ref().unwrap().exists());
        assert!(encoded_dir_entries(&config).is_empty());
        assert!(config.cache_fs.read().unwrap().is_empty());
        assert_eq!(config.cache_fs_size.load(AtomicOrdering::Relaxed), 0);
    }

    // Subsequent request without fault must compress, admit to cache, and serve gzip.
    let mut recovered = TestClient::get("http://localhost/data.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service)
        .await;
    assert_eq!(recovered.status_code, Some(StatusCode::OK));
    assert_eq!(recovered.headers()["content-encoding"], "gzip");
    assert_eq!(recovered.take_string().await.unwrap(), payload);
    assert_eq!(encoded_dir_entries(&config).len(), 1);
    assert_eq!(config.cache_fs.read().unwrap().len(), 1);
}

#[tokio::test]
async fn post_rename_metadata_failure_closes_handle_before_unlinking_final_file() {
    let dir = crate::test_support::TestDir::new();
    let payload = "post-rename metadata failure fixture line\n".repeat(1_000);
    std::fs::write(dir.path().join("data.txt"), &payload).unwrap();
    let config = crate::test_support::config(dir.path(), &[]);
    let service = Service::new(crate::build_router(config.clone()));

    let fault = FaultGuard::install(&config, FailureMode::MetadataAfterOpen);
    let mut response = TestClient::get("http://localhost/data.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service)
        .await;

    assert_eq!(response.status_code, Some(StatusCode::OK));
    assert!(!response.headers().contains_key("content-encoding"));
    assert_eq!(response.take_string().await.unwrap(), payload);

    let obs = fault.snapshot();
    assert_eq!(obs.invocations, 1);
    assert!(!obs.partial_existed_at_fault);
    assert!(obs.final_existed_at_fault);
    assert!(obs.opened_handle_len_at_fault.unwrap() > 0);
    assert!(!obs.partial_path.as_ref().unwrap().exists());
    assert!(!obs.final_path.as_ref().unwrap().exists());
    assert!(encoded_dir_entries(&config).is_empty());
    assert!(config.cache_fs.read().unwrap().is_empty());
    assert_eq!(config.cache_fs_size.load(AtomicOrdering::Relaxed), 0);
}

#[tokio::test]
async fn cache_rejection_unlinks_final_file_without_disturbing_open_encoded_stream() {
    let dir = crate::test_support::TestDir::new();
    let active_body = multi_chunk_compressible_body(1);
    let rejected_body = multi_chunk_compressible_body(2);
    std::fs::write(dir.path().join("active.txt"), &active_body).unwrap();
    std::fs::write(dir.path().join("rejected.txt"), &rejected_body).unwrap();

    // Part 1: Fault-injected cache rejection while an already-opened gzip response is mid-stream.
    let config = crate::test_support::config(dir.path(), &[]);
    let service = Service::new(crate::build_router(config.clone()));

    let mut active_response = TestClient::get("http://localhost/active.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service)
        .await;
    assert_eq!(active_response.status_code, Some(StatusCode::OK));
    assert_eq!(active_response.headers()["content-encoding"], "gzip");
    assert!(active_response.body.is_channel());

    let cached_entries_before = encoded_dir_entries(&config);
    assert_eq!(cached_entries_before.len(), 1);
    let active_cached_size = config.cache_fs_size.load(AtomicOrdering::Relaxed);
    assert!(
        active_cached_size > 128 * 1024,
        "expected multi-chunk gzip file, got {active_cached_size} bytes"
    );

    {
        let fault = FaultGuard::install(&config, FailureMode::CacheAdmit);
        let mut rejected_response = TestClient::get("http://localhost/rejected.txt")
            .add_header("Accept-Encoding", "gzip", true)
            .send(&service)
            .await;
        assert_eq!(rejected_response.status_code, Some(StatusCode::OK));
        assert!(!rejected_response.headers().contains_key("content-encoding"));
        assert_eq!(
            rejected_response.take_string().await.unwrap(),
            rejected_body
        );

        let obs = fault.snapshot();
        assert_eq!(obs.invocations, 1);
        assert!(obs.final_existed_at_fault);
        assert!(obs.opened_handle_len_at_fault.unwrap() > 128 * 1024);
        assert!(!obs.final_path.as_ref().unwrap().exists());
    }

    assert_eq!(encoded_dir_entries(&config), cached_entries_before);
    assert_eq!(config.cache_fs.read().unwrap().len(), 1);
    assert!(!config.cache_fs.read().unwrap().contains_key(
        &config.cache_key(blake3::hash(rejected_body.as_bytes()), EncodingType::Gzip)
    ));
    assert_eq!(
        config.cache_fs_size.load(AtomicOrdering::Relaxed),
        active_cached_size
    );
    assert_eq!(active_response.take_string().await.unwrap(), active_body);

    // Part 2: Real `config.cache_file(...) == false` due to capacity/eviction rejection
    // while another response has an open streaming handle to `/active.txt`'s cached file.
    let tight_limit = active_cached_size + 1024;
    let tight_limit_str = tight_limit.to_string();
    let dir2 = crate::test_support::TestDir::new();
    std::fs::write(dir2.path().join("active.txt"), &active_body).unwrap();
    std::fs::write(dir2.path().join("rejected.txt"), &rejected_body).unwrap();
    let config2 =
        crate::test_support::config(dir2.path(), &["--encoded-filesystem", &tight_limit_str]);
    let service2 = Service::new(crate::build_router(config2.clone()));

    // Pin an oldest entry of 512 bytes that cannot be unlinked as a file so eviction fails
    // when `/rejected.txt` (whose compressed size fits under `tight_limit` on its own) tries
    // to evict to free budget.
    let pinned_dir = dir2.path().join("pinned-entry");
    std::fs::create_dir(&pinned_dir).unwrap();
    let pinned_key = config2.cache_key(blake3::hash(b"pinned"), EncodingType::Gzip);
    assert!(config2.cache_file(pinned_key, pinned_dir, 512));
    config2.cache_fs.read().unwrap()[&pinned_key]
        .1
        .store(0, AtomicOrdering::Relaxed);

    let mut active_response2 = TestClient::get("http://localhost/active.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service2)
        .await;
    assert_eq!(active_response2.status_code, Some(StatusCode::OK));
    assert_eq!(active_response2.headers()["content-encoding"], "gzip");
    assert!(active_response2.body.is_channel());
    let active_entries2 = encoded_dir_entries(&config2);
    assert_eq!(active_entries2.len(), 1);

    let mut rejected_response2 = TestClient::get("http://localhost/rejected.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service2)
        .await;
    assert_eq!(rejected_response2.status_code, Some(StatusCode::OK));
    assert!(
        !rejected_response2
            .headers()
            .contains_key("content-encoding")
    );
    assert_eq!(
        rejected_response2.take_string().await.unwrap(),
        rejected_body
    );

    // Zero orphan files in `encoded_temp_dir` and zero dangling `cache_fs` entry for rejected.txt.
    assert_eq!(encoded_dir_entries(&config2), active_entries2);
    assert_eq!(config2.cache_fs.read().unwrap().len(), 2);
    assert!(!config2.cache_fs.read().unwrap().contains_key(
        &config2.cache_key(blake3::hash(rejected_body.as_bytes()), EncodingType::Gzip)
    ));
    assert_eq!(
        config2.cache_fs_size.load(AtomicOrdering::Relaxed),
        512 + active_cached_size
    );
    assert_eq!(active_response2.take_string().await.unwrap(), active_body);
}

#[test]
fn finalize_passes_opened_handle_metadata_length_to_cache_admission() {
    struct OverriddenMetadataOps;

    impl EncodedFinalizeOps for OverriddenMetadataOps {
        fn metadata_len(&self, _file: &std::fs::File) -> std::io::Result<u64> {
            Ok(777)
        }
    }

    let dir = crate::test_support::TestDir::new();
    let config = crate::test_support::config(dir.path(), &[]);
    config.create_temp_dir(&config.encoded_temp_dir);
    let temp_dir = &config.encoded_temp_dir.as_ref().unwrap().1;
    let partial = temp_dir.join("sample.txt.gz.partial");
    let final_path = temp_dir.join("sample.txt.gz");
    std::fs::write(&partial, [0x1f, 0x8b, 0x08, 0x00]).unwrap();

    let key = config.cache_key(blake3::hash(b"sample"), EncodingType::Gzip);
    let encoded = finalize_encoded_file_with(
        &config,
        key,
        PendingEncoding::new(partial.clone()),
        final_path.clone(),
        "v1-gzip-sample".to_owned(),
        &OverriddenMetadataOps,
    )
    .unwrap();

    assert_eq!(encoded.length, 777);
    assert_eq!(encoded.etag, "v1-gzip-sample");
    assert!(!partial.exists());
    assert!(final_path.exists());
    assert_eq!(config.cache_fs_size.load(AtomicOrdering::Relaxed), 777);
    let cache = config.cache_fs.read().unwrap();
    let ((cached_path, present, cached_size, cached_etag), _) = &cache[&key];
    assert_eq!(cached_path, &final_path);
    assert!(*present);
    assert_eq!(*cached_size, 777);
    assert_eq!(cached_etag, "v1-gzip-sample");
}
