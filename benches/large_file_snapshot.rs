//! Zero-dependency latency and throughput benchmark for large-file `HEAD`,
//! conditional `GET` (`304`), warm `gzip` `GET`, `Range` `GET`, and verified
//! immutable-snapshot identity `GET`.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use hpip::config::AppConfig;
use hpip::options::Options;
use salvo::prelude::*;
use salvo::test::{ResponseExt, TestClient};

static NEXT_BENCH_DIR: AtomicU64 = AtomicU64::new(0);

struct BenchDir(PathBuf);

impl BenchDir {
    fn new() -> Self {
        let base = std::env::var_os("HPIP_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("hpip-benches");
        fs::create_dir_all(&base).unwrap();
        let path = base.join(format!(
            "{}-{}",
            std::process::id(),
            NEXT_BENCH_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for BenchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_payload(size: usize) -> Vec<u8> {
    let line = b"hpip-verified-snapshot-benchmark-record-0123456789abcdef\n";
    let mut out = Vec::with_capacity(size);
    while out.len() < size {
        let take = (size - out.len()).min(line.len());
        out.extend_from_slice(&line[..take]);
    }
    out
}

async fn bench_case<F, Fut>(name: &str, size_bytes: usize, iterations: usize, mut op: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    // Warm-up iteration
    op().await;

    let start = Instant::now();
    for _ in 0..iterations {
        op().await;
    }
    let elapsed = start.elapsed();
    let avg_us = elapsed.as_secs_f64() * 1_000_000.0 / iterations as f64;
    let total_mib = (size_bytes as f64 * iterations as f64) / (1024.0 * 1024.0);
    let mib_per_sec = total_mib / elapsed.as_secs_f64().max(1e-9);
    println!(
        "{name:<38} | {iters:>4} iters | {avg_us:>9.1} us/req | {mib_per_sec:>8.1} MiB/s",
        iters = iterations
    );
}

fn main() {
    let is_bench = std::env::args().any(|arg| arg == "--bench");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        let dir = BenchDir::new();
        let dir_str = dir.0.to_str().unwrap();
        let opts = Options::parse_from(["hpip", dir_str, "-t", dir_str, "-q", "-q", "-q"]).unwrap();
        let config = Arc::new(AppConfig::new(&opts));
        let service = Service::new(hpip::build_router(config));

        let sizes: &[(usize, &str, usize)] = if is_bench {
            &[(1024 * 1024, "1 MiB", 20), (8 * 1024 * 1024, "8 MiB", 8)]
        } else {
            // Fast smoke mode when executed via `cargo test --all-targets`.
            &[(256 * 1024, "256 KiB", 1)]
        };

        if is_bench {
            println!(
                "{:<38} | {:>10} | {:>16} | {:>14}",
                "Scenario", "Runs", "Avg Latency", "Effective Rate"
            );
            println!("{}", "-".repeat(87));
        }

        for &(size, label, iters) in sizes {
            let file_name = format!("bench_{size}.txt");
            let file_path = dir.0.join(&file_name);
            fs::write(&file_path, make_payload(size)).unwrap();
            if is_bench {
                // Step past the 100 ms coarse status-change tick window so every
                // scenario measures steady-state hosted files on an equal footing.
                std::thread::sleep(std::time::Duration::from_millis(110));
            }
            let url = format!("http://localhost/{file_name}");

            // Prime identity ETag and warm gzip cache.
            let mut prime_id = TestClient::get(&url)
                .add_header("Accept-Encoding", "identity", true)
                .send(&service)
                .await;
            assert_eq!(prime_id.status_code, Some(StatusCode::OK));
            let id_etag = prime_id.headers()["etag"].to_str().unwrap().to_owned();
            assert_eq!(prime_id.take_bytes(None).await.unwrap().len(), size);

            let mut prime_gz = TestClient::get(&url)
                .add_header("Accept-Encoding", "gzip", true)
                .send(&service)
                .await;
            assert_eq!(prime_gz.status_code, Some(StatusCode::OK));
            assert_eq!(prime_gz.headers()["content-encoding"], "gzip");
            let _ = prime_gz.take_bytes(None).await.unwrap();

            if !is_bench {
                continue;
            }

            bench_case(
                &format!("{label} HEAD (no temp snapshot)"),
                size,
                iters,
                || async {
                    let res = TestClient::head(&url)
                        .add_header("Accept-Encoding", "identity", true)
                        .send(&service)
                        .await;
                    assert_eq!(res.status_code, Some(StatusCode::OK));
                },
            )
            .await;

            bench_case(
                &format!("{label} GET 304 If-None-Match"),
                size,
                iters,
                || async {
                    let res = TestClient::get(&url)
                        .add_header("Accept-Encoding", "identity", true)
                        .add_header("If-None-Match", &id_etag, true)
                        .send(&service)
                        .await;
                    assert_eq!(res.status_code, Some(StatusCode::NOT_MODIFIED));
                },
            )
            .await;

            bench_case(&format!("{label} GET warm gzip"), size, iters, || async {
                let mut res = TestClient::get(&url)
                    .add_header("Accept-Encoding", "gzip", true)
                    .send(&service)
                    .await;
                assert_eq!(res.status_code, Some(StatusCode::OK));
                let _ = res.take_bytes(None).await.unwrap();
            })
            .await;

            bench_case(
                &format!("{label} GET Range 0-4095 (snapshot)"),
                size,
                iters,
                || async {
                    let mut res = TestClient::get(&url)
                        .add_header("Accept-Encoding", "identity", true)
                        .add_header("Range", "bytes=0-4095", true)
                        .add_header("If-Range", &id_etag, true)
                        .send(&service)
                        .await;
                    assert_eq!(res.status_code, Some(StatusCode::PARTIAL_CONTENT));
                    assert_eq!(res.take_bytes(None).await.unwrap().len(), 4096);
                },
            )
            .await;

            bench_case(
                &format!("{label} GET full identity (snapshot)"),
                size,
                iters,
                || async {
                    let mut res = TestClient::get(&url)
                        .add_header("Accept-Encoding", "identity", true)
                        .send(&service)
                        .await;
                    assert_eq!(res.status_code, Some(StatusCode::OK));
                    assert_eq!(res.take_bytes(None).await.unwrap().len(), size);
                },
            )
            .await;
        }
    });
}
