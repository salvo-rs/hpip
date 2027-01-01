use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use salvo::prelude::*;
use salvo::test::{RequestBuilder, ResponseExt, TestClient};

use super::read_snapshot::test_hooks::{
    PostDigestHookGuard, PreSniffHookGuard, SnapshotCopyCounterGuard, SnapshotFailHookGuard,
};
use crate::config::{AppConfig, EncodingParams};
use crate::encoding::MidCompressHookGuard;
use crate::options::Options;
use crate::test_support::{TestDir, config};
use crate::util::HandleStamp;
#[cfg(not(windows))]
use crate::util::set_mtime;
#[cfg(windows)]
use crate::util::set_times;

fn decode_body(coding: &str, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match coding {
        "identity" => out.extend_from_slice(bytes),
        "gzip" => {
            flate2::read::GzDecoder::new(bytes)
                .read_to_end(&mut out)
                .unwrap();
        }
        "deflate" => {
            flate2::read::ZlibDecoder::new(bytes)
                .read_to_end(&mut out)
                .unwrap();
        }
        "br" => {
            brotli::Decompressor::new(bytes, 4096)
                .read_to_end(&mut out)
                .unwrap();
        }
        other => panic!("unexpected coding: {other}"),
    }
    out
}

/// Overwrite `path` in-place without unlinking, renaming, or truncating so the
/// underlying inode / 128-bit Windows FileId and byte length remain identical,
/// then restore the supplied timestamps.
fn overwrite_in_place_and_restore_times(
    path: &Path,
    new_bytes: &[u8],
    mtime_ms: u64,
    #[cfg_attr(not(windows), allow(unused_variables))] ctime_ms: u64,
) {
    let mut file = OpenOptions::new().write(true).open(path).unwrap();
    file.rewind().unwrap();
    file.write_all(new_bytes).unwrap();
    file.flush().unwrap();
    drop(file);
    #[cfg(windows)]
    set_times(path, Some(mtime_ms), None, Some(ctime_ms)).unwrap();
    #[cfg(not(windows))]
    set_mtime(path, mtime_ms).unwrap();
}

fn replace_path_atomically(dir: &Path, target: &Path, new_bytes: &[u8], tag: &str) {
    let staging = dir.join(format!(".test-staging-{tag}"));
    fs::write(&staging, new_bytes).unwrap();
    #[cfg(windows)]
    let _ = fs::remove_file(target);
    fs::rename(&staging, target).unwrap();
}

fn extract_propfind_etag(xml: &str) -> Option<String> {
    use xml::reader::{EventReader, XmlEvent};
    let mut in_etag = false;
    for event in EventReader::from_str(xml) {
        match event.unwrap() {
            XmlEvent::StartElement { name, .. } if name.local_name == "getetag" => {
                in_etag = true;
            }
            XmlEvent::EndElement { name } if name.local_name == "getetag" => {
                in_etag = false;
            }
            XmlEvent::Characters(value) if in_etag => return Some(value),
            _ => {}
        }
    }
    None
}

#[tokio::test]
async fn same_length_in_place_overwrite_with_restored_timestamps_updates_all_representations_and_methods()
 {
    let dir = TestDir::new();
    let path = dir.path().join("doc.txt");
    let content_a = "version-A compressible record payload 0123456789\n".repeat(700);
    let content_b = "version-B compressible record payload 9876543210\n".repeat(700);
    assert_eq!(content_a.len(), content_b.len());

    let fixed_mtime_ms = 1_600_000_000_123_u64;
    let fixed_ctime_ms = 1_590_000_000_456_u64;
    fs::write(&path, &content_a).unwrap();
    #[cfg(windows)]
    set_times(&path, Some(fixed_mtime_ms), None, Some(fixed_ctime_ms)).unwrap();
    #[cfg(not(windows))]
    set_mtime(&path, fixed_mtime_ms).unwrap();

    let meta_before = fs::metadata(&path).unwrap();
    let stamp_before = HandleStamp::from_open_file(&fs::File::open(&path).unwrap()).unwrap();

    let cfg = config(dir.path(), &["-w", "-d"]);
    let service = Service::new(crate::build_router(cfg));

    let codings = ["identity", "gzip", "deflate", "br"];
    let mut tags_a = Vec::new();
    for coding in codings {
        let mut get = TestClient::get("http://localhost/doc.txt")
            .add_header("Accept-Encoding", coding, true)
            .send(&service)
            .await;
        assert_eq!(get.status_code, Some(StatusCode::OK), "GET A {coding}");
        if coding == "identity" {
            assert!(!get.headers().contains_key("content-encoding"));
        } else {
            assert_eq!(get.headers()["content-encoding"], coding);
        }
        let etag = get.headers()["etag"].to_str().unwrap().to_owned();
        assert!(etag.starts_with('"') && !etag.starts_with("W/"), "{etag}");
        let body = get.take_bytes(None).await.unwrap();
        assert_eq!(decode_body(coding, &body), content_a.as_bytes());

        // Warm HEAD and If-None-Match match the representation's strong ETag.
        let head = TestClient::head("http://localhost/doc.txt")
            .add_header("Accept-Encoding", coding, true)
            .send(&service)
            .await;
        assert_eq!(head.status_code, Some(StatusCode::OK));
        assert_eq!(head.headers()["etag"], etag);

        let not_modified = TestClient::get("http://localhost/doc.txt")
            .add_header("Accept-Encoding", coding, true)
            .add_header("If-None-Match", &etag, true)
            .send(&service)
            .await;
        assert_eq!(not_modified.status_code, Some(StatusCode::NOT_MODIFIED));
        tags_a.push(etag);
    }

    // Identity and every compressed representation have distinct strong validators.
    for i in 0..tags_a.len() {
        for j in (i + 1)..tags_a.len() {
            assert_ne!(tags_a[i], tags_a[j], "validators collided: {i} vs {j}");
        }
    }
    // Identity ETag must not trigger 304 on a compressed representation.
    let cross = TestClient::get("http://localhost/doc.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .add_header("If-None-Match", &tags_a[0], true)
        .send(&service)
        .await;
    assert_eq!(cross.status_code, Some(StatusCode::OK));

    // Overwrite in-place with identical length and restore timestamps.
    overwrite_in_place_and_restore_times(
        &path,
        content_b.as_bytes(),
        fixed_mtime_ms,
        fixed_ctime_ms,
    );

    let meta_after = fs::metadata(&path).unwrap();
    let stamp_after = HandleStamp::from_open_file(&fs::File::open(&path).unwrap()).unwrap();
    assert_eq!(meta_before.len(), meta_after.len());
    assert_eq!(
        meta_before.modified().unwrap(),
        meta_after.modified().unwrap()
    );
    #[cfg(unix)]
    {
        assert_eq!(stamp_before.dev, stamp_after.dev);
        assert_eq!(stamp_before.ino, stamp_after.ino);
    }
    #[cfg(windows)]
    {
        assert_eq!(stamp_before.identity, stamp_after.identity);
        assert_eq!(stamp_before.creation_time, stamp_after.creation_time);
        assert_eq!(stamp_before.last_write_time, stamp_after.last_write_time);
    }

    // Old tags must never trigger 304 or return stale bytes on GET or HEAD.
    let mut tags_b = Vec::new();
    for (coding, old_tag) in codings.into_iter().zip(&tags_a) {
        let mut head_cond = TestClient::head("http://localhost/doc.txt")
            .add_header("Accept-Encoding", coding, true)
            .add_header("If-None-Match", old_tag, true)
            .send(&service)
            .await;
        assert_eq!(
            head_cond.status_code,
            Some(StatusCode::OK),
            "HEAD with old tag returned 304 for {coding}"
        );
        assert!(head_cond.take_bytes(None).await.unwrap().is_empty());

        let mut get_cond = TestClient::get("http://localhost/doc.txt")
            .add_header("Accept-Encoding", coding, true)
            .add_header("If-None-Match", old_tag, true)
            .send(&service)
            .await;
        assert_eq!(
            get_cond.status_code,
            Some(StatusCode::OK),
            "GET with old tag returned 304 for {coding}"
        );
        let new_tag = get_cond.headers()["etag"].to_str().unwrap().to_owned();
        assert_ne!(&new_tag, old_tag, "ETag did not change for {coding}");
        let body = get_cond.take_bytes(None).await.unwrap();
        assert_eq!(
            decode_body(coding, &body),
            content_b.as_bytes(),
            "stale bytes returned for {coding}"
        );

        let warm_head = TestClient::head("http://localhost/doc.txt")
            .add_header("Accept-Encoding", coding, true)
            .send(&service)
            .await;
        assert_eq!(warm_head.status_code, Some(StatusCode::OK));
        assert_eq!(warm_head.headers()["etag"], new_tag);

        let stale_match = TestClient::get("http://localhost/doc.txt")
            .add_header("Accept-Encoding", coding, true)
            .add_header("If-Match", old_tag, true)
            .send(&service)
            .await;
        assert_eq!(
            stale_match.status_code,
            Some(StatusCode::PRECONDITION_FAILED)
        );
        tags_b.push(new_tag);
    }

    // Range + If-Range: old tag falls back to full 200 OK B; new tag serves 206 B slice.
    let mut stale_range = TestClient::get("http://localhost/doc.txt")
        .add_header("Accept-Encoding", "identity", true)
        .add_header("Range", "bytes=0-15", true)
        .add_header("If-Range", &tags_a[0], true)
        .send(&service)
        .await;
    assert_eq!(stale_range.status_code, Some(StatusCode::OK));
    assert_eq!(stale_range.headers()["etag"], tags_b[0]);
    assert_eq!(
        stale_range.take_bytes(None).await.unwrap().as_ref(),
        content_b.as_bytes()
    );

    let mut fresh_range = TestClient::get("http://localhost/doc.txt")
        .add_header("Accept-Encoding", "identity", true)
        .add_header("Range", "bytes=0-15", true)
        .add_header("If-Range", &tags_b[0], true)
        .send(&service)
        .await;
    assert_eq!(fresh_range.status_code, Some(StatusCode::PARTIAL_CONTENT));
    assert_eq!(fresh_range.headers()["etag"], tags_b[0]);
    assert_eq!(
        fresh_range.take_bytes(None).await.unwrap().as_ref(),
        &content_b.as_bytes()[..16]
    );

    // WebDAV PROPFIND getetag matches new identity strong ETag.
    let mut propfind = RequestBuilder::new("http://localhost/doc.txt", "PROPFIND".parse().unwrap())
        .add_header("Depth", "0", true)
        .body(r#"<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#)
        .send(&service)
        .await;
    assert_eq!(propfind.status_code, Some(StatusCode::MULTI_STATUS));
    let propfind_xml = propfind.take_string().await.unwrap();
    assert_eq!(
        extract_propfind_etag(&propfind_xml).as_deref(),
        Some(tags_b[0].as_str())
    );

    // WebDAV mutations and HTTP write methods reject old identity ETag with 412.
    let proppatch_xml = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:"><D:set><D:prop><Z:Win32LastModifiedTime>2021-01-01T00:00:00Z</Z:Win32LastModifiedTime></D:prop></D:set></D:propertyupdate>"#;
    for method in ["PROPPATCH", "COPY", "MOVE", "PUT", "DELETE"] {
        let mut req = RequestBuilder::new("http://localhost/doc.txt", method.parse().unwrap())
            .add_header("If-Match", &tags_a[0], true);
        if matches!(method, "COPY" | "MOVE") {
            req = req.add_header("Destination", "http://localhost/copied.txt", true);
        } else if method == "PROPPATCH" {
            req = req
                .add_header("Content-Type", "application/xml", true)
                .body(proppatch_xml);
        } else if method == "PUT" {
            req = req.body("must not overwrite");
        }
        let resp = req.send(&service).await;
        assert_eq!(
            resp.status_code,
            Some(StatusCode::PRECONDITION_FAILED),
            "{method} accepted stale ETag"
        );
    }
    assert_eq!(fs::read(&path).unwrap(), content_b.as_bytes());
    assert!(!dir.path().join("copied.txt").exists());

    // Matching current identity ETag succeeds on WebDAV PROPPATCH and COPY.
    let ok_patch = RequestBuilder::new("http://localhost/doc.txt", "PROPPATCH".parse().unwrap())
        .add_header("If-Match", &tags_b[0], true)
        .add_header("Content-Type", "application/xml", true)
        .body(proppatch_xml)
        .send(&service)
        .await;
    assert_eq!(ok_patch.status_code, Some(StatusCode::MULTI_STATUS));

    let ok_copy = RequestBuilder::new("http://localhost/doc.txt", "COPY".parse().unwrap())
        .add_header("If-Match", &tags_b[0], true)
        .add_header("Destination", "http://localhost/copied.txt", true)
        .send(&service)
        .await;
    assert_eq!(ok_copy.status_code, Some(StatusCode::CREATED));
    assert_eq!(
        fs::read(dir.path().join("copied.txt")).unwrap(),
        content_b.as_bytes()
    );
}

#[tokio::test]
async fn encoder_parameter_changes_produce_distinct_cached_files_and_strong_validators() {
    let dir = TestDir::new();
    let shared_temp = TestDir::new();
    let path = dir.path().join("structured.txt");

    // Structured text with medium/long-distance repetitions so fast (level 1)
    // and max-compression (level 9) encoders emit distinct byte streams.
    let mut text = String::with_capacity(96 * 1024);
    let mut state = 0x1234_5678_9abc_def0_u64;
    for i in 0..1_600_u32 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        use std::fmt::Write as _;
        writeln!(
            &mut text,
            "section-{:02} entry-{i:04} token-{:04x} shared-phrase-alpha-beta-gamma-delta",
            i % 37,
            (state >> 48) as u16,
        )
        .unwrap();
    }
    fs::write(&path, &text).unwrap();

    let make_config = |params: EncodingParams| {
        let temp_arg = shared_temp.path().to_string_lossy().into_owned();
        let opts = Options::parse_test(dir.path(), &["--temp-dir", &temp_arg]).unwrap();
        let mut cfg = AppConfig::new(&opts);
        cfg.log = (false, false, false);
        cfg.encoding_params = params;
        Arc::new(cfg)
    };

    let cfg_fast = make_config(EncodingParams {
        gzip_level: 1,
        deflate_level: 1,
        brotli_quality: 1,
        brotli_lgwin: 20,
    });
    let cfg_best = make_config(EncodingParams {
        gzip_level: 9,
        deflate_level: 9,
        brotli_quality: 9,
        brotli_lgwin: 22,
    });
    let svc_fast = Service::new(crate::build_router(cfg_fast.clone()));
    let svc_best = Service::new(crate::build_router(cfg_best.clone()));

    // Identity ETag depends only on source bytes and stays identical.
    let id_fast = TestClient::get("http://localhost/structured.txt")
        .add_header("Accept-Encoding", "identity", true)
        .send(&svc_fast)
        .await;
    let id_best = TestClient::get("http://localhost/structured.txt")
        .add_header("Accept-Encoding", "identity", true)
        .send(&svc_best)
        .await;
    assert_eq!(id_fast.headers()["etag"], id_best.headers()["etag"]);

    for coding in ["gzip", "deflate", "br"] {
        let mut resp_fast = TestClient::get("http://localhost/structured.txt")
            .add_header("Accept-Encoding", coding, true)
            .send(&svc_fast)
            .await;
        assert_eq!(resp_fast.status_code, Some(StatusCode::OK));
        let tag_fast = resp_fast.headers()["etag"].to_str().unwrap().to_owned();
        let bytes_fast = resp_fast.take_bytes(None).await.unwrap();
        assert_eq!(decode_body(coding, &bytes_fast), text.as_bytes());

        let mut resp_best = TestClient::get("http://localhost/structured.txt")
            .add_header("Accept-Encoding", coding, true)
            .add_header("If-None-Match", &tag_fast, true)
            .send(&svc_best)
            .await;
        assert_eq!(
            resp_best.status_code,
            Some(StatusCode::OK),
            "old parameter ETag falsely matched new compressed bytes for {coding}"
        );
        let tag_best = resp_best.headers()["etag"].to_str().unwrap().to_owned();
        let bytes_best = resp_best.take_bytes(None).await.unwrap();
        assert_eq!(decode_body(coding, &bytes_best), text.as_bytes());
        assert_ne!(
            bytes_fast.as_ref(),
            bytes_best.as_ref(),
            "expected distinct compressed output bytes for {coding}"
        );
        assert_ne!(
            tag_fast, tag_best,
            "distinct compressed output bytes must have distinct strong ETags for {coding}"
        );

        // HEAD with the fast ETag against the best-compression service must also return 200 OK.
        let head_best = TestClient::head("http://localhost/structured.txt")
            .add_header("Accept-Encoding", coding, true)
            .add_header("If-None-Match", &tag_fast, true)
            .send(&svc_best)
            .await;
        assert_eq!(head_best.status_code, Some(StatusCode::OK));
        assert_eq!(head_best.headers()["etag"], tag_best);
        assert_eq!(
            head_best.headers()["content-length"],
            bytes_best.len().to_string()
        );

        // Both services still serve their own distinct cached representations intact
        // from the shared encoded temp directory without clobbering each other.
        let mut again_fast = TestClient::get("http://localhost/structured.txt")
            .add_header("Accept-Encoding", coding, true)
            .send(&svc_fast)
            .await;
        assert_eq!(again_fast.headers()["etag"], tag_fast);
        assert_eq!(again_fast.take_bytes(None).await.unwrap(), bytes_fast);

        // Directory listing (generated cache) also honors encoding parameters cleanly.
        let mut listing_fast = TestClient::get("http://localhost/")
            .add_header("Accept-Encoding", coding, true)
            .send(&svc_fast)
            .await;
        let mut listing_best = TestClient::get("http://localhost/")
            .add_header("Accept-Encoding", coding, true)
            .send(&svc_best)
            .await;
        assert_eq!(listing_fast.headers()["content-encoding"], coding);
        assert_eq!(listing_best.headers()["content-encoding"], coding);
        let html_fast = decode_body(coding, &listing_fast.take_bytes(None).await.unwrap());
        let html_best = decode_body(coding, &listing_best.take_bytes(None).await.unwrap());
        assert_eq!(html_fast, html_best);
        assert!(String::from_utf8_lossy(&html_fast).contains("structured.txt"));
    }
}

#[tokio::test]
async fn in_place_write_between_digest_and_compression_skips_stale_cache_and_omits_strong_etag() {
    // 1. Cold cache + in-place overwrite right after snapshot digest and before compression.
    let dir = TestDir::new();
    let path = dir.path().join("race.txt");
    let content_a = "alpha-snapshot-compressible-line-00000000\n".repeat(4_800);
    let content_b = "bravo-mutated--compressible-line-99999999\n".repeat(4_800);
    assert_eq!(content_a.len(), content_b.len());
    assert!(content_a.len() > 192 * 1024);

    let mtime_ms = 1_600_000_000_000_u64;
    let ctime_ms = 1_595_000_000_000_u64;
    fs::write(&path, &content_a).unwrap();
    #[cfg(windows)]
    set_times(&path, Some(mtime_ms), None, Some(ctime_ms)).unwrap();
    #[cfg(not(windows))]
    set_mtime(&path, mtime_ms).unwrap();

    let cfg = config(dir.path(), &[]);
    let service = Service::new(crate::build_router(cfg.clone()));

    {
        let fired = Arc::new(AtomicBool::new(false));
        let fired_flag = fired.clone();
        let body_b = content_b.clone();
        let _hook = PostDigestHookGuard::install(&path, move |target| {
            if !fired_flag.swap(true, Ordering::SeqCst) {
                overwrite_in_place_and_restore_times(target, body_b.as_bytes(), mtime_ms, ctime_ms);
            }
        });

        let mut raced = TestClient::get("http://localhost/race.txt")
            .add_header("Accept-Encoding", "gzip", true)
            .add_header("If-Modified-Since", "Wed, 01 Jan 2031 00:00:00 GMT", true)
            .send(&service)
            .await;
        assert!(fired.load(Ordering::SeqCst));
        assert_eq!(raced.status_code, Some(StatusCode::OK));
        assert!(
            !raced.headers().contains_key("etag"),
            "mutated response must not emit an unverified strong ETag"
        );
        assert!(!raced.headers().contains_key("content-encoding"));
        assert_eq!(raced.take_bytes(None).await.unwrap(), content_b.as_bytes());
        assert!(
            cfg.cache_fs.read().unwrap().is_empty(),
            "raced compression must not poison cache_fs"
        );
    }

    // Subsequent clean request compresses B and caches it under hash(B).
    let mut clean_b = TestClient::get("http://localhost/race.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service)
        .await;
    assert_eq!(clean_b.status_code, Some(StatusCode::OK));
    assert_eq!(clean_b.headers()["content-encoding"], "gzip");
    let etag_gz_b = clean_b.headers()["etag"].to_str().unwrap().to_owned();
    let decoded_b = decode_body("gzip", &clean_b.take_bytes(None).await.unwrap());
    assert_eq!(decoded_b, content_b.as_bytes());

    // Restore A in-place: proves hash(A) was never poisoned with B in cache_fs.
    overwrite_in_place_and_restore_times(&path, content_a.as_bytes(), mtime_ms, ctime_ms);
    let mut clean_a = TestClient::get("http://localhost/race.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .add_header("If-None-Match", &etag_gz_b, true)
        .send(&service)
        .await;
    assert_eq!(clean_a.status_code, Some(StatusCode::OK));
    assert_eq!(clean_a.headers()["content-encoding"], "gzip");
    let etag_gz_a = clean_a.headers()["etag"].to_str().unwrap().to_owned();
    assert_ne!(etag_gz_a, etag_gz_b);
    let decoded_a = decode_body("gzip", &clean_a.take_bytes(None).await.unwrap());
    assert_eq!(decoded_a, content_a.as_bytes());

    // 2. Warm cache for A + in-place overwrite to B right after digest(A) and before cache reuse.
    {
        let fired = Arc::new(AtomicBool::new(false));
        let fired_flag = fired.clone();
        let body_b = content_b.clone();
        let _hook = PostDigestHookGuard::install(&path, move |target| {
            if !fired_flag.swap(true, Ordering::SeqCst) {
                overwrite_in_place_and_restore_times(target, body_b.as_bytes(), mtime_ms, ctime_ms);
            }
        });

        let mut warm_raced = TestClient::get("http://localhost/race.txt")
            .add_header("Accept-Encoding", "gzip", true)
            .add_header("If-None-Match", &etag_gz_a, true)
            .send(&service)
            .await;
        assert!(fired.load(Ordering::SeqCst));
        assert_eq!(
            warm_raced.status_code,
            Some(StatusCode::OK),
            "old gzip ETag must not trigger 304 after post-digest overwrite"
        );
        assert!(!warm_raced.headers().contains_key("etag"));
        assert!(!warm_raced.headers().contains_key("content-encoding"));
        assert_eq!(
            warm_raced.take_bytes(None).await.unwrap(),
            content_b.as_bytes()
        );
    }

    // 3. Mid-stream in-place overwrite during multi-chunk compression (`MidCompressHookGuard`).
    let dir2 = TestDir::new();
    let path2 = dir2.path().join("midstream.txt");
    fs::write(&path2, &content_a).unwrap();
    #[cfg(windows)]
    set_times(&path2, Some(mtime_ms), None, Some(ctime_ms)).unwrap();
    #[cfg(not(windows))]
    set_mtime(&path2, mtime_ms).unwrap();

    let cfg2 = config(dir2.path(), &[]);
    let service2 = Service::new(crate::build_router(cfg2.clone()));

    {
        let fired = Arc::new(AtomicBool::new(false));
        let fired_flag = fired.clone();
        let body_b = content_b.clone();
        let _mid_hook = MidCompressHookGuard::install(&path2, move |target| {
            if !fired_flag.swap(true, Ordering::SeqCst) {
                overwrite_in_place_and_restore_times(target, body_b.as_bytes(), mtime_ms, ctime_ms);
            }
        });

        let mut torn = TestClient::get("http://localhost/midstream.txt")
            .add_header("Accept-Encoding", "gzip", true)
            .send(&service2)
            .await;
        assert!(fired.load(Ordering::SeqCst));
        assert_eq!(torn.status_code, Some(StatusCode::OK));
        assert!(!torn.headers().contains_key("etag"));
        assert!(!torn.headers().contains_key("content-encoding"));
        assert_eq!(torn.take_bytes(None).await.unwrap(), content_b.as_bytes());
        assert!(cfg2.cache_fs.read().unwrap().is_empty());
        if let Some((_, temp_dir)) = &cfg2.encoded_temp_dir
            && temp_dir.exists()
        {
            assert_eq!(
                fs::read_dir(temp_dir).unwrap().count(),
                0,
                "aborted mid-stream partial encoding must be unlinked"
            );
        }
    }

    // Verify `hash(A)` was not poisoned after the mid-stream abort either.
    overwrite_in_place_and_restore_times(&path2, content_a.as_bytes(), mtime_ms, ctime_ms);
    let mut after_mid = TestClient::get("http://localhost/midstream.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service2)
        .await;
    assert_eq!(after_mid.status_code, Some(StatusCode::OK));
    assert_eq!(after_mid.headers()["content-encoding"], "gzip");
    assert_eq!(after_mid.headers()["etag"], etag_gz_a);
    assert_eq!(
        decode_body("gzip", &after_mid.take_bytes(None).await.unwrap()),
        content_a.as_bytes()
    );
}

#[tokio::test]
async fn handle_based_mime_sniffing_stays_pinned_across_pre_sniff_path_replacement() {
    let dir = TestDir::new();
    let cfg = config(dir.path(), &["-e"]);
    let service = Service::new(crate::build_router(cfg));

    // Case 1: Opened handle is extensionless UTF-8 text (> 2048 sample boundary with multibyte
    // UTF-8), path on disk is replaced with binary bytes BEFORE MIME sniffing runs.
    let text_path = dir.path().join("extensionless_text");
    let mut original_text = "a".repeat(2047);
    original_text.push_str("中文😀 tail beyond 2048-byte sniff window\n");
    fs::write(&text_path, original_text.as_bytes()).unwrap();

    {
        let dir_root = dir.path().to_path_buf();
        let replaced = Arc::new(AtomicBool::new(false));
        let replaced_flag = replaced.clone();
        let _guard = PreSniffHookGuard::install(&text_path, move |target| {
            if !replaced_flag.swap(true, Ordering::SeqCst) {
                replace_path_atomically(
                    &dir_root,
                    target,
                    b"\x00\xff\xfe\xfdbinary replacement payload",
                    "to-bin",
                );
            }
        });

        let mut response = TestClient::get("http://localhost/extensionless_text")
            .add_header("Accept", "text/plain", true)
            .send(&service)
            .await;
        assert!(replaced.load(Ordering::SeqCst));
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert_eq!(response.headers()["content-type"], "text/plain");
        // Must start at byte 0 of the opened text file, unaffected by the 2048+ byte sniff read.
        assert_eq!(
            response.take_bytes(None).await.unwrap().as_ref(),
            original_text.as_bytes()
        );
    }

    // Subsequent request sees the binary replacement now at `extensionless_text`.
    let after_replace = TestClient::get("http://localhost/extensionless_text")
        .add_header("Accept", "text/plain", true)
        .send(&service)
        .await;
    assert_eq!(after_replace.status_code, Some(StatusCode::NOT_ACCEPTABLE));

    // Case 2: Opened handle is extensionless binary (> 2048 bytes),
    // path on disk is replaced with plain UTF-8 text BEFORE MIME sniffing runs.
    let bin_path = dir.path().join("extensionless_bin");
    let mut original_bin = b"\x89PNG\r\n\x1a\n\x00\x01\x02\xff".to_vec();
    original_bin.extend(vec![b'Z'; 3000]);
    fs::write(&bin_path, &original_bin).unwrap();

    {
        let dir_root = dir.path().to_path_buf();
        let replaced = Arc::new(AtomicBool::new(false));
        let replaced_flag = replaced.clone();
        let _guard = PreSniffHookGuard::install(&bin_path, move |target| {
            if !replaced_flag.swap(true, Ordering::SeqCst) {
                replace_path_atomically(
                    &dir_root,
                    target,
                    b"plain utf-8 text replacement after open",
                    "to-text",
                );
            }
        });

        let mut response = TestClient::get("http://localhost/extensionless_bin")
            .send(&service)
            .await;
        assert!(replaced.load(Ordering::SeqCst));
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert_eq!(
            response.headers()["content-type"],
            "application/octet-stream"
        );
        assert_eq!(
            response.take_bytes(None).await.unwrap().as_ref(),
            original_bin.as_slice()
        );
    }

    // HEAD also sniffs the opened handle rather than reopening the replaced path.
    let head_path = dir.path().join("extensionless_head");
    fs::write(&head_path, b"head text payload").unwrap();
    {
        let dir_root = dir.path().to_path_buf();
        let _guard = PreSniffHookGuard::install(&head_path, move |target| {
            replace_path_atomically(&dir_root, target, b"\x00\xffbinary", "head-bin");
        });
        let head = TestClient::head("http://localhost/extensionless_head")
            .send(&service)
            .await;
        assert_eq!(head.status_code, Some(StatusCode::OK));
        assert_eq!(head.headers()["content-type"], "text/plain");
        assert_eq!(head.headers()["content-length"], "17");
    }
}

#[tokio::test]
async fn collections_omit_strong_getetag_and_preserve_existence_preconditions() {
    let dir = TestDir::new();
    fs::create_dir(dir.path().join("sub")).unwrap();
    fs::write(dir.path().join("sub/item.txt"), b"hello").unwrap();
    let service = Service::new(crate::build_router(config(dir.path(), &["-w", "-d"])));

    // AllProp on a collection omits getetag without generating a 404 propstat.
    let mut allprop = RequestBuilder::new("http://localhost/sub/", "PROPFIND".parse().unwrap())
        .add_header("Depth", "0", true)
        .send(&service)
        .await;
    assert_eq!(allprop.status_code, Some(StatusCode::MULTI_STATUS));
    let allprop_xml = allprop.take_string().await.unwrap();
    assert!(
        extract_propfind_etag(&allprop_xml).is_none(),
        "{allprop_xml}"
    );
    assert!(!allprop_xml.contains("404 Not Found"), "{allprop_xml}");

    // Explicit getetag query on a collection reports 404 Not Found in propstat.
    let mut explicit = RequestBuilder::new("http://localhost/sub/", "PROPFIND".parse().unwrap())
        .add_header("Depth", "0", true)
        .body(r#"<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#)
        .send(&service)
        .await;
    assert_eq!(explicit.status_code, Some(StatusCode::MULTI_STATUS));
    let explicit_xml = explicit.take_string().await.unwrap();
    assert!(explicit_xml.contains("404 Not Found"), "{explicit_xml}");

    // Existence preconditions on an existing collection still treat the collection as present,
    // while specific strong tag preconditions fail with 412.
    let patch_xml = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:"><D:set><D:prop><Z:Win32LastModifiedTime>2020-09-13T12:26:40Z</Z:Win32LastModifiedTime></D:prop></D:set></D:propertyupdate>"#;
    let specific_match = RequestBuilder::new("http://localhost/sub", "PROPPATCH".parse().unwrap())
        .add_header("If-Match", "\"v1-nonexistent\"", true)
        .add_header("Content-Type", "application/xml", true)
        .body(patch_xml)
        .send(&service)
        .await;
    assert_eq!(
        specific_match.status_code,
        Some(StatusCode::PRECONDITION_FAILED)
    );

    let wildcard_none = RequestBuilder::new("http://localhost/sub", "MKCOL".parse().unwrap())
        .add_header("If-None-Match", "*", true)
        .send(&service)
        .await;
    assert_eq!(
        wildcard_none.status_code,
        Some(StatusCode::PRECONDITION_FAILED)
    );

    let wildcard_match = RequestBuilder::new("http://localhost/sub", "PROPPATCH".parse().unwrap())
        .add_header("If-Match", "*", true)
        .add_header("Content-Type", "application/xml", true)
        .body(patch_xml)
        .send(&service)
        .await;
    assert_eq!(wildcard_match.status_code, Some(StatusCode::MULTI_STATUS));
}

#[tokio::test]
async fn link_count_and_path_replacement_ctime_updates_preserve_open_snapshot_etag_and_compression()
{
    let dir = TestDir::new();
    let path = dir.path().join("large.txt");
    // Exceed INLINE_VERIFIED_LIMIT (64 KiB) so post-snapshot handle stamp and
    // content verification paths are exercised for identity, Range, HEAD, and gzip.
    let original = "open-snapshot-compressible-record-0123456789\n".repeat(3_000);
    let replacement = "replacement-file-at-same-path-abcdefghij\n".repeat(3_500);
    assert!(original.len() > 128 * 1024);

    let cfg = config(dir.path(), &[]);
    let service = Service::new(crate::build_router(cfg.clone()));

    // Baseline strong validators before any link/rename activity.
    fs::write(&path, &original).unwrap();
    let base_id = TestClient::get("http://localhost/large.txt")
        .add_header("Accept-Encoding", "identity", true)
        .send(&service)
        .await;
    let expected_id_etag = base_id.headers()["etag"].to_str().unwrap().to_owned();

    let base_gz = TestClient::get("http://localhost/large.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service)
        .await;
    let expected_gz_etag = base_gz.headers()["etag"].to_str().unwrap().to_owned();

    // Case 1: Hard-link creation + unlink after snapshot digest updates `st_ctime` / MFT
    // `ChangeTime` on the open inode without changing a single byte of file content.
    let fresh_cfg = config(dir.path(), &[]);
    let fresh_service = Service::new(crate::build_router(fresh_cfg));
    for mode in ["gzip", "identity", "range", "head-identity", "head-gzip"] {
        let extra_link = dir.path().join(format!("extra-hardlink-{mode}.txt"));
        fs::hard_link(&path, &extra_link).unwrap();
        let unlinked = Arc::new(AtomicBool::new(false));
        let unlinked_flag = unlinked.clone();
        let link_to_remove = extra_link.clone();
        let _hook = PostDigestHookGuard::install(&path, move |_| {
            if !unlinked_flag.swap(true, Ordering::SeqCst) {
                fs::remove_file(&link_to_remove).unwrap();
            }
        });

        match mode {
            "gzip" => {
                let mut res = TestClient::get("http://localhost/large.txt")
                    .add_header("Accept-Encoding", "gzip", true)
                    .send(&fresh_service)
                    .await;
                assert!(unlinked.load(Ordering::SeqCst));
                assert_eq!(res.status_code, Some(StatusCode::OK));
                assert_eq!(res.headers()["content-encoding"], "gzip");
                assert_eq!(res.headers()["etag"], expected_gz_etag);
                assert_eq!(
                    decode_body("gzip", &res.take_bytes(None).await.unwrap()),
                    original.as_bytes()
                );
            }
            "identity" => {
                let mut res = TestClient::get("http://localhost/large.txt")
                    .add_header("Accept-Encoding", "identity", true)
                    .send(&fresh_service)
                    .await;
                assert!(unlinked.load(Ordering::SeqCst));
                assert_eq!(res.status_code, Some(StatusCode::OK));
                assert_eq!(res.headers()["etag"], expected_id_etag);
                assert_eq!(res.take_bytes(None).await.unwrap(), original.as_bytes());
            }
            "range" => {
                let mut res = TestClient::get("http://localhost/large.txt")
                    .add_header("Accept-Encoding", "identity", true)
                    .add_header("Range", "bytes=0-31", true)
                    .add_header("If-Range", &expected_id_etag, true)
                    .send(&fresh_service)
                    .await;
                assert!(unlinked.load(Ordering::SeqCst));
                assert_eq!(res.status_code, Some(StatusCode::PARTIAL_CONTENT));
                assert_eq!(res.headers()["etag"], expected_id_etag);
                assert_eq!(
                    res.take_bytes(None).await.unwrap().as_ref(),
                    &original.as_bytes()[..32]
                );
            }
            "head-identity" => {
                let res = TestClient::head("http://localhost/large.txt")
                    .add_header("Accept-Encoding", "identity", true)
                    .send(&fresh_service)
                    .await;
                assert!(unlinked.load(Ordering::SeqCst));
                assert_eq!(res.status_code, Some(StatusCode::OK));
                assert_eq!(res.headers()["etag"], expected_id_etag);
            }
            "head-gzip" => {
                let res = TestClient::head("http://localhost/large.txt")
                    .add_header("Accept-Encoding", "gzip", true)
                    .send(&fresh_service)
                    .await;
                assert!(unlinked.load(Ordering::SeqCst));
                assert_eq!(res.status_code, Some(StatusCode::OK));
                assert_eq!(res.headers()["content-encoding"], "gzip");
                assert_eq!(res.headers()["etag"], expected_gz_etag);
            }
            _ => unreachable!(),
        }
    }

    // Case 2: Path replacement after snapshot digest (`rename` / `unlink` over open handle)
    // still compresses and serves the pinned original handle with its verified strong ETag.
    let replace_cfg = config(dir.path(), &[]);
    let replace_service = Service::new(crate::build_router(replace_cfg));
    {
        let dir_root = dir.path().to_path_buf();
        let replaced = Arc::new(AtomicBool::new(false));
        let replaced_flag = replaced.clone();
        let repl_bytes = replacement.clone().into_bytes();
        let _hook = PostDigestHookGuard::install(&path, move |target| {
            if !replaced_flag.swap(true, Ordering::SeqCst) {
                replace_path_atomically(&dir_root, target, &repl_bytes, "post-digest-replace");
            }
        });

        let mut res = TestClient::get("http://localhost/large.txt")
            .add_header("Accept-Encoding", "gzip", true)
            .send(&replace_service)
            .await;
        assert!(replaced.load(Ordering::SeqCst));
        assert_eq!(res.status_code, Some(StatusCode::OK));
        assert_eq!(res.headers()["content-encoding"], "gzip");
        assert_eq!(res.headers()["etag"], expected_gz_etag);
        assert_eq!(
            decode_body("gzip", &res.take_bytes(None).await.unwrap()),
            original.as_bytes()
        );
    }
}

#[tokio::test]
async fn unverified_files_enforce_if_unmodified_since_without_emitting_false_304() {
    let dir = TestDir::new();
    let path = dir.path().join("unverified.bin");
    let payload = b"unverified large-file stand-in payload";
    fs::write(&path, payload).unwrap();
    // Set mtime to 2025-01-01T00:00:00Z (1_735_689_600_000 ms).
    let mtime_2025_ms = 1_735_689_600_000_u64;
    #[cfg(windows)]
    set_times(&path, Some(mtime_2025_ms), None, None).unwrap();
    #[cfg(not(windows))]
    set_mtime(&path, mtime_2025_ms).unwrap();

    let cfg = config(dir.path(), &["-e"]);
    let open_unverified = || {
        let source = fs::File::open(&path).unwrap();
        let metadata = source.metadata().unwrap();
        super::read_snapshot::OpenedFile {
            path: path.clone(),
            source,
            metadata,
            mime: "application/octet-stream".into(),
            version: crate::util::ContentVersion::Unverified,
            body_snapshot: None,
            mutated_mid_request: false,
            encoding_candidate: None,
        }
    };

    // 1. Stale `If-Unmodified-Since` (2020 < 2025) must fail closed with 412 on both full and Range
    //    GET.
    for range in [None, Some("bytes=0-9")] {
        let mut req = TestClient::get("http://localhost/unverified.bin")
            .add_header("If-Unmodified-Since", "Wed, 01 Jan 2020 00:00:00 GMT", true)
            .build();
        if let Some(r) = range {
            req.headers_mut().insert("Range", r.parse().unwrap());
        }
        let mut res = Response::new();
        super::get::serve_open_file(&mut req, &mut res, &cfg, open_unverified()).await;
        assert_eq!(
            res.status_code,
            Some(StatusCode::PRECONDITION_FAILED),
            "range={range:?}"
        );
        assert!(!res.headers().contains_key("etag"));
        assert!(!res.headers().contains_key("content-range"));
    }

    // 2. Satisfied `If-Unmodified-Since` (2031 >= 2025) allows 200 OK and 206 Partial Content
    //    without ETag.
    let mut ok_full_req = TestClient::get("http://localhost/unverified.bin")
        .add_header("If-Unmodified-Since", "Wed, 01 Jan 2031 00:00:00 GMT", true)
        .build();
    let mut ok_full_res = Response::new();
    super::get::serve_open_file(&mut ok_full_req, &mut ok_full_res, &cfg, open_unverified()).await;
    assert_eq!(ok_full_res.status_code, Some(StatusCode::OK));
    assert!(!ok_full_res.headers().contains_key("etag"));
    assert_eq!(
        ok_full_res.take_bytes(None).await.unwrap().as_ref(),
        payload
    );

    let mut ok_range_req = TestClient::get("http://localhost/unverified.bin")
        .add_header("If-Unmodified-Since", "Wed, 01 Jan 2031 00:00:00 GMT", true)
        .add_header("Range", "bytes=0-9", true)
        .build();
    let mut ok_range_res = Response::new();
    super::get::serve_open_file(
        &mut ok_range_req,
        &mut ok_range_res,
        &cfg,
        open_unverified(),
    )
    .await;
    assert_eq!(ok_range_res.status_code, Some(StatusCode::PARTIAL_CONTENT));
    assert!(!ok_range_res.headers().contains_key("etag"));
    assert_eq!(
        ok_range_res.take_bytes(None).await.unwrap().as_ref(),
        &payload[..10]
    );

    // 3. `If-Modified-Since` on an unverified file never emits a false date-based 304.
    let mut ims_req = TestClient::get("http://localhost/unverified.bin")
        .add_header("If-Modified-Since", "Wed, 01 Jan 2031 00:00:00 GMT", true)
        .build();
    let mut ims_res = Response::new();
    super::get::serve_open_file(&mut ims_req, &mut ims_res, &cfg, open_unverified()).await;
    assert_eq!(ims_res.status_code, Some(StatusCode::OK));

    // 4. Mid-request mutation with restored ancient mtime + `If-Unmodified-Since` fails closed
    //    (412).
    let race_path = dir.path().join("mutated_ius.txt");
    let body_a = "mutated-ius-alpha-0123456789\n".repeat(400);
    let body_b = "mutated-ius-bravo-9876543210\n".repeat(400);
    let ancient_ms = 1_577_836_800_000_u64; // 2020-01-01
    fs::write(&race_path, &body_a).unwrap();
    #[cfg(windows)]
    set_times(&race_path, Some(ancient_ms), None, Some(ancient_ms)).unwrap();
    #[cfg(not(windows))]
    set_mtime(&race_path, ancient_ms).unwrap();

    let service = Service::new(crate::build_router(config(dir.path(), &[])));
    let _hook = PostDigestHookGuard::install(&race_path, move |target| {
        overwrite_in_place_and_restore_times(target, body_b.as_bytes(), ancient_ms, ancient_ms);
    });
    let raced_ius = TestClient::get("http://localhost/mutated_ius.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .add_header("If-Unmodified-Since", "Wed, 01 Jan 2025 00:00:00 GMT", true)
        .send(&service)
        .await;
    assert_eq!(raced_ius.status_code, Some(StatusCode::PRECONDITION_FAILED));
}

#[tokio::test]
async fn propfind_releases_mutation_lock_before_hashing_and_write_conditions_skip_unneeded_etags() {
    use crate::util::write_conditions::WriteConditions;

    // 1. `WriteConditions::needs_entity_tag` is true only for specific entity-tag lists.
    assert!(!WriteConditions::default().needs_entity_tag());
    assert!(
        !WriteConditions {
            if_match: Some("*".into()),
            if_none_match: Some(" * ".into()),
            if_unmodified_since: Some(time::OffsetDateTime::UNIX_EPOCH),
        }
        .needs_entity_tag()
    );
    assert!(
        WriteConditions {
            if_match: Some("\"v1-abc\"".into()),
            ..Default::default()
        }
        .needs_entity_tag()
    );
    assert!(
        WriteConditions {
            if_none_match: Some("W/\"v1-abc\"".into()),
            ..Default::default()
        }
        .needs_entity_tag()
    );

    // 2. WebDAV PROPFIND pins file handles under `mutation_lock`, then releases
    // `mutation_lock` BEFORE MIME sniffing and BLAKE3 `<D:getetag>` hashing.
    let dir = TestDir::new();
    let file_path = dir.path().join("extensionless_dav");
    let original_text = "propfind unlocked digest & sniff fixture\n".repeat(100);
    fs::write(&file_path, &original_text).unwrap();

    let cfg = config(dir.path(), &["-w", "-d"]);
    let service = Service::new(crate::build_router(cfg.clone()));

    let get = TestClient::get("http://localhost/extensionless_dav")
        .add_header("Accept-Encoding", "identity", true)
        .send(&service)
        .await;
    let expected_etag = get.headers()["etag"].to_str().unwrap().to_owned();

    let lock_was_free = Arc::new(AtomicBool::new(false));
    let lock_flag = lock_was_free.clone();
    let lock_ref = cfg.mutation_lock.clone();
    let dir_root = dir.path().to_path_buf();
    let _guard = PreSniffHookGuard::install(&file_path, move |target| {
        if lock_ref.try_lock().is_ok() {
            lock_flag.store(true, Ordering::SeqCst);
        }
        replace_path_atomically(
            &dir_root,
            target,
            b"\x00\xffbinary-replacement-after-propfind-open",
            "propfind-open",
        );
    });

    let mut propfind = RequestBuilder::new(
        "http://localhost/extensionless_dav",
        "PROPFIND".parse().unwrap(),
    )
    .add_header("Depth", "0", true)
    .send(&service)
    .await;
    assert_eq!(propfind.status_code, Some(StatusCode::MULTI_STATUS));
    assert!(
        lock_was_free.load(Ordering::SeqCst),
        "PROPFIND held mutation_lock during MIME sniffing / getetag hashing"
    );
    let xml = propfind.take_string().await.unwrap();
    assert_eq!(
        extract_propfind_etag(&xml).as_deref(),
        Some(expected_etag.as_str())
    );
    assert!(xml.contains("text/plain"), "{xml}");
}

#[tokio::test]
async fn propfind_depth_one_with_320_files_emits_all_strong_etags_and_sniffed_mimes_without_fd_exhaustion()
 {
    let dir = TestDir::new();
    let total_files = 320_usize;
    let mut expected = std::collections::BTreeMap::new();
    for idx in 0..total_files {
        let name = if idx % 2 == 0 {
            format!("item_{idx:03}")
        } else {
            format!("item_{idx:03}.txt")
        };
        let content = format!("propfind-depth-one-entry-{idx:03}-utf8-content\n");
        fs::write(dir.path().join(&name), &content).unwrap();
        let expected_etag = format!("\"v1-{}\"", blake3::hash(content.as_bytes()).to_hex());
        expected.insert(format!("/{name}"), expected_etag);
    }

    let service = Service::new(crate::build_router(config(dir.path(), &["-w", "-d"])));

    let parse_responses = |xml: &str| {
        use xml::reader::{EventReader, XmlEvent};
        let mut map = std::collections::BTreeMap::new();
        let mut active_tag: Option<String> = None;
        let mut href: Option<String> = None;
        let mut etag: Option<String> = None;
        let mut mime: Option<String> = None;
        let mut has_404 = false;
        for event in EventReader::from_str(xml) {
            match event.unwrap() {
                XmlEvent::StartElement { name, .. } => {
                    if name.local_name == "response" {
                        href = None;
                        etag = None;
                        mime = None;
                        has_404 = false;
                    }
                    active_tag = Some(name.local_name);
                }
                XmlEvent::Characters(value) => match active_tag.as_deref() {
                    Some("href") => href = Some(value),
                    Some("getetag") => etag = Some(value),
                    Some("getcontenttype") => mime = Some(value),
                    Some("status") if value.contains("404") => has_404 = true,
                    _ => {}
                },
                XmlEvent::EndElement { name } => {
                    active_tag = None;
                    if name.local_name == "response"
                        && let Some(h) = href.take()
                    {
                        map.insert(h, (etag.take(), mime.take(), has_404));
                    }
                }
                _ => {}
            }
        }
        map
    };

    // 1. AllProp Depth: 1 across 320 files (> macOS default RLIMIT_NOFILE = 256).
    let mut allprop = RequestBuilder::new("http://localhost/", "PROPFIND".parse().unwrap())
        .add_header("Depth", "1", true)
        .send(&service)
        .await;
    assert_eq!(allprop.status_code, Some(StatusCode::MULTI_STATUS));
    let allprop_xml = allprop.take_string().await.unwrap();
    let allprop_entries = parse_responses(&allprop_xml);
    assert_eq!(allprop_entries.len(), total_files + 1);
    for (href, expected_etag) in &expected {
        let (etag, mime, has_404) = allprop_entries
            .get(href)
            .unwrap_or_else(|| panic!("missing {href} in AllProp response"));
        assert!(!has_404, "unexpected 404 propstat for {href}");
        assert_eq!(etag.as_deref(), Some(expected_etag.as_str()), "href={href}");
        assert_eq!(mime.as_deref(), Some("text/plain"), "href={href}");
    }

    // 2. Explicit `<D:getetag/>` + `<D:getcontenttype/>` Depth: 1 across all 320 files.
    let mut explicit = RequestBuilder::new("http://localhost/", "PROPFIND".parse().unwrap())
        .add_header("Depth", "1", true)
        .body(
            r#"<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/><D:getcontenttype/></D:prop></D:propfind>"#,
        )
        .send(&service)
        .await;
    assert_eq!(explicit.status_code, Some(StatusCode::MULTI_STATUS));
    let explicit_xml = explicit.take_string().await.unwrap();
    let explicit_entries = parse_responses(&explicit_xml);
    assert_eq!(explicit_entries.len(), total_files + 1);
    for (href, expected_etag) in &expected {
        let (etag, mime, has_404) = explicit_entries
            .get(href)
            .unwrap_or_else(|| panic!("missing {href} in explicit PROPFIND response"));
        assert!(!has_404, "unexpected 404 propstat for {href}");
        assert_eq!(etag.as_deref(), Some(expected_etag.as_str()), "href={href}");
        assert_eq!(mime.as_deref(), Some("text/plain"), "href={href}");
    }

    // 3. If a deferred entry (>= MAX_PINNED_PROPFIND_FILES) is overwritten in-place with restored
    //    mtime after `mutation_lock` is released, PROPFIND detects the stamp mismatch and omits its
    //    `getetag` rather than mixing new bytes with old metadata.
    let ordered = crate::util::metadata::directory_entries(dir.path()).unwrap();
    assert_eq!(ordered.len(), total_files);
    let hook_trigger = ordered[0].path();
    let deferred_target = ordered[total_files - 1].path();
    let deferred_href = format!(
        "/{}",
        deferred_target.file_name().unwrap().to_str().unwrap()
    );
    let untouched_deferred_href = format!(
        "/{}",
        ordered[total_files - 2].file_name().to_str().unwrap()
    );
    let fixed_ms = 1_700_000_000_000_u64;
    #[cfg(windows)]
    set_times(&deferred_target, Some(fixed_ms), None, Some(fixed_ms)).unwrap();
    #[cfg(not(windows))]
    set_mtime(&deferred_target, fixed_ms).unwrap();

    let mutated_deferred = deferred_target.clone();
    let _hook = PreSniffHookGuard::install(&hook_trigger, move |_| {
        // Ensure a distinct status-change tick before in-place overwrite + timestamp restore.
        std::thread::sleep(std::time::Duration::from_millis(20));
        overwrite_in_place_and_restore_times(
            &mutated_deferred,
            b"propfind-depth-one-entry-999-mutated-bytes\n",
            fixed_ms,
            fixed_ms,
        );
    });
    let mut raced = RequestBuilder::new("http://localhost/", "PROPFIND".parse().unwrap())
        .add_header("Depth", "1", true)
        .send(&service)
        .await;
    assert_eq!(raced.status_code, Some(StatusCode::MULTI_STATUS));
    let raced_entries = parse_responses(&raced.take_string().await.unwrap());
    let (mutated_etag, ..) = &raced_entries[&deferred_href];
    assert!(
        mutated_etag.is_none(),
        "deferred entry mutated after unlock must omit getetag, got {mutated_etag:?}"
    );
    assert_eq!(
        raced_entries[&untouched_deferred_href].0.as_deref(),
        Some(expected[&untouched_deferred_href].as_str())
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unix_unreadable_and_fifo_extensionless_targets_negotiate_accept_via_single_nonblocking_open()
 {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new();
    let fifo = dir.path().join("pipe_no_ext");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);

    let cfg = config(dir.path(), &[]);
    let service = Service::new(crate::build_router(cfg.clone()));

    // Writerless extensionless FIFO with `Accept: text/plain` must not block on open
    // and must reject as 406 (device -> application/octet-stream).
    for method in ["GET", "HEAD"] {
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            RequestBuilder::new("http://localhost/pipe_no_ext", method.parse().unwrap())
                .add_header("Accept", "text/plain", true)
                .send(&service),
        )
        .await
        .expect("FIFO open stalled under Accept negotiation");
        assert_eq!(res.status_code, Some(StatusCode::NOT_ACCEPTABLE));
    }

    if unsafe { libc::geteuid() } != 0 {
        let secret = dir.path().join("unreadable_no_ext");
        fs::write(&secret, b"secret plain text").unwrap();
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
        let res = TestClient::get("http://localhost/unreadable_no_ext")
            .add_header("Accept", "text/plain", true)
            .send(&service)
            .await;
        let _ = fs::set_permissions(&secret, fs::Permissions::from_mode(0o600));
        assert_eq!(res.status_code, Some(StatusCode::FORBIDDEN));
    }
}

#[tokio::test]
async fn review_stream_version() {
    let dir = TestDir::new();
    let path = dir.path().join("doc.txt");
    fs::write(&path, vec![b'a'; 131072]).unwrap();
    let service = Service::new(crate::build_router(config(dir.path(), &[])));
    let mut res = TestClient::get("http://localhost/doc.txt")
        .add_header("Accept-Encoding", "identity", true)
        .send(&service)
        .await;
    let tag = res.headers()["etag"].to_str().unwrap().to_owned();
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(&vec![b'b'; 131072])
        .unwrap();
    let bytes = res.take_bytes(None).await.unwrap();
    assert_eq!(tag, format!("\"v1-{}\"", blake3::hash(&bytes).to_hex()));
}

#[tokio::test]
async fn review_stream_range_version() {
    let dir = TestDir::new();
    let path = dir.path().join("doc.txt");
    let original = vec![b'a'; 262144];
    fs::write(&path, &original).unwrap();
    let service = Service::new(crate::build_router(config(dir.path(), &[])));
    let tag = format!("\"v1-{}\"", blake3::hash(&original).to_hex());
    let mut res = TestClient::get("http://localhost/doc.txt")
        .add_header("Accept-Encoding", "identity", true)
        .add_header("Range", "bytes=65536-196607", true)
        .add_header("If-Range", tag.clone(), true)
        .send(&service)
        .await;
    assert_eq!(res.status_code, Some(StatusCode::PARTIAL_CONTENT));
    assert_eq!(res.headers()["etag"], tag);
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(&vec![b'b'; original.len()])
        .unwrap();
    let bytes = res.take_bytes(None).await.unwrap();
    assert_eq!(bytes.len(), 131072);
    assert_eq!(bytes.iter().filter(|&&b| b != b'a').count(), 0);
}

#[tokio::test]
async fn large_range_and_conditional_get_stream_immutable_snapshot_across_post_header_overwrite() {
    let dir = TestDir::new();
    let path = dir.path().join("large_range.bin");
    let mut original = vec![b'a'; 65_536];
    original.extend(std::iter::repeat_n(b'c', 65_536));
    assert_eq!(original.len(), 131_072);
    fs::write(&path, &original).unwrap();
    let expected_etag = format!("\"v1-{}\"", blake3::hash(&original).to_hex());

    let service = Service::new(crate::build_router(config(dir.path(), &[])));

    // 1. 96 KiB (> 64 KiB) Range GET with matching `If-Range`: overwrite in-place after response
    //    headers are established and before consuming the body stream.
    let mut range_res = TestClient::get("http://localhost/large_range.bin")
        .add_header("Accept-Encoding", "identity", true)
        .add_header("Range", "bytes=16384-114687", true)
        .add_header("If-Range", &expected_etag, true)
        .send(&service)
        .await;
    assert_eq!(range_res.status_code, Some(StatusCode::PARTIAL_CONTENT));
    assert_eq!(range_res.headers()["etag"], expected_etag);

    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(&vec![b'z'; 131_072])
        .unwrap();

    let range_bytes = range_res.take_bytes(None).await.unwrap();
    assert_eq!(range_bytes.as_ref(), &original[16_384..=114_687]);

    // 2. Restore `original`, test mismatched `If-Range` fallback to full 200 OK (> 64 KiB) and
    //    conditional `If-None-Match` miss when overwritten after headers are sent.
    fs::write(&path, &original).unwrap();
    let mut fallback_res = TestClient::get("http://localhost/large_range.bin")
        .add_header("Accept-Encoding", "identity", true)
        .add_header("Range", "bytes=0-31", true)
        .add_header("If-Range", "\"v1-stale\"", true)
        .add_header("If-None-Match", "\"v1-stale\"", true)
        .send(&service)
        .await;
    assert_eq!(fallback_res.status_code, Some(StatusCode::OK));
    assert_eq!(fallback_res.headers()["etag"], expected_etag);

    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(&vec![b'y'; 131_072])
        .unwrap();

    let full_bytes = fallback_res.take_bytes(None).await.unwrap();
    assert_eq!(full_bytes.as_ref(), original.as_slice());
}

#[tokio::test]
async fn snapshot_temp_file_failure_omits_strong_etag_and_evaluates_unverified_preconditions() {
    let dir = TestDir::new();
    let path = dir.path().join("degraded.bin");
    let payload = vec![b'x'; 131_072];
    fs::write(&path, &payload).unwrap();
    let mtime_2025_ms = 1_735_689_600_000_u64;
    #[cfg(windows)]
    set_times(&path, Some(mtime_2025_ms), None, None).unwrap();
    #[cfg(not(windows))]
    set_mtime(&path, mtime_2025_ms).unwrap();

    let would_be_etag = format!("\"v1-{}\"", blake3::hash(&payload).to_hex());
    let _fail_guard = SnapshotFailHookGuard::install(&path);
    let service = Service::new(crate::build_router(config(dir.path(), &["-e"])));

    // 1. Plain >64 KiB GET degrades to Unverified: 200 OK without strong ETag.
    let mut plain = TestClient::get("http://localhost/degraded.bin")
        .send(&service)
        .await;
    assert_eq!(plain.status_code, Some(StatusCode::OK));
    assert!(!plain.headers().contains_key("etag"));
    assert_eq!(
        plain.take_bytes(None).await.unwrap().as_ref(),
        payload.as_slice()
    );

    // 2. Conditional `If-None-Match` with the hash ETag must NOT emit a false 304, while `If-Match`
    //    with a specific strong ETag fails closed with 412.
    let none_match_res = TestClient::get("http://localhost/degraded.bin")
        .add_header("If-None-Match", &would_be_etag, true)
        .send(&service)
        .await;
    assert_eq!(none_match_res.status_code, Some(StatusCode::OK));
    assert!(!none_match_res.headers().contains_key("etag"));

    let match_res = TestClient::get("http://localhost/degraded.bin")
        .add_header("If-Match", &would_be_etag, true)
        .send(&service)
        .await;
    assert_eq!(match_res.status_code, Some(StatusCode::PRECONDITION_FAILED));

    // 3. `If-Range` with a strong tag on an unverified response falls back to 200 OK without ETag,
    //    while plain `Range` serves 206 without ETag and enforces `If-Unmodified-Since`.
    let if_range = TestClient::get("http://localhost/degraded.bin")
        .add_header("Range", "bytes=0-63", true)
        .add_header("If-Range", &would_be_etag, true)
        .send(&service)
        .await;
    assert_eq!(if_range.status_code, Some(StatusCode::OK));
    assert!(!if_range.headers().contains_key("etag"));

    let mut range_ok = TestClient::get("http://localhost/degraded.bin")
        .add_header("Range", "bytes=0-63", true)
        .add_header("If-Unmodified-Since", "Wed, 01 Jan 2031 00:00:00 GMT", true)
        .send(&service)
        .await;
    assert_eq!(range_ok.status_code, Some(StatusCode::PARTIAL_CONTENT));
    assert!(!range_ok.headers().contains_key("etag"));
    assert_eq!(
        range_ok.take_bytes(None).await.unwrap().as_ref(),
        &payload[..64]
    );

    let range_stale_ius = TestClient::get("http://localhost/degraded.bin")
        .add_header("Range", "bytes=0-63", true)
        .add_header("If-Unmodified-Since", "Wed, 01 Jan 2020 00:00:00 GMT", true)
        .send(&service)
        .await;
    assert_eq!(
        range_stale_ius.status_code,
        Some(StatusCode::PRECONDITION_FAILED)
    );
}

#[tokio::test]
async fn conditional_304_412_and_warm_encoding_with_range_skip_temp_snapshot_copies() {
    let dir = TestDir::new();
    let path = dir.path().join("large_cond.txt");
    let payload = "conditional-and-warm-encoding-precedence-record-0123456789\n".repeat(3_000);
    assert!(payload.len() > 128 * 1024);
    fs::write(&path, &payload).unwrap();

    let cfg = config(dir.path(), &[]);
    let service = Service::new(crate::build_router(cfg.clone()));
    let copy_counter = SnapshotCopyCounterGuard::install(&path);

    // 1. Unconditional identity GET copies payload once into an immutable temp snapshot.
    let mut ok_id = TestClient::get("http://localhost/large_cond.txt")
        .add_header("Accept-Encoding", "identity", true)
        .send(&service)
        .await;
    assert_eq!(ok_id.status_code, Some(StatusCode::OK));
    let id_etag = ok_id.headers()["etag"].to_str().unwrap().to_owned();
    assert_eq!(ok_id.take_bytes(None).await.unwrap(), payload.as_bytes());
    assert_eq!(copy_counter.copies(), 1);

    // 2. Conditional 304 (`If-None-Match`), 412 (`If-Match`), conditional Range 304, and `HEAD`
    //    must perform ZERO temp snapshot payload copies.
    let not_modified = TestClient::get("http://localhost/large_cond.txt")
        .add_header("Accept-Encoding", "identity", true)
        .add_header("If-None-Match", &id_etag, true)
        .send(&service)
        .await;
    assert_eq!(not_modified.status_code, Some(StatusCode::NOT_MODIFIED));
    assert_eq!(not_modified.headers()["etag"], id_etag);
    assert_eq!(copy_counter.copies(), 1);

    let precond_failed = TestClient::get("http://localhost/large_cond.txt")
        .add_header("Accept-Encoding", "identity", true)
        .add_header("If-Match", "\"v1-nonmatching\"", true)
        .send(&service)
        .await;
    assert_eq!(
        precond_failed.status_code,
        Some(StatusCode::PRECONDITION_FAILED)
    );
    assert_eq!(copy_counter.copies(), 1);

    let range_not_modified = TestClient::get("http://localhost/large_cond.txt")
        .add_header("Accept-Encoding", "identity", true)
        .add_header("Range", "bytes=0-63", true)
        .add_header("If-Range", &id_etag, true)
        .add_header("If-None-Match", &id_etag, true)
        .send(&service)
        .await;
    assert_eq!(
        range_not_modified.status_code,
        Some(StatusCode::NOT_MODIFIED)
    );
    assert_eq!(copy_counter.copies(), 1);

    let head = TestClient::head("http://localhost/large_cond.txt")
        .add_header("Accept-Encoding", "identity", true)
        .send(&service)
        .await;
    assert_eq!(head.status_code, Some(StatusCode::OK));
    assert_eq!(head.headers()["etag"], id_etag);
    assert_eq!(copy_counter.copies(), 1);

    // 3. Populate warm gzip cache, then hold all 4 `encode_jobs` permits and send `Accept-Encoding:
    //    gzip, identity;q=0` + `Range: bytes=0-9`: `Accept-Encoding` takes precedence over `Range`,
    //    hits the warm cache inside `finalize_unlocked` without needing `encode_jobs`, and writes
    //    zero temp snapshots.
    let mut cold_gz = TestClient::get("http://localhost/large_cond.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service)
        .await;
    assert_eq!(cold_gz.status_code, Some(StatusCode::OK));
    assert_eq!(cold_gz.headers()["content-encoding"], "gzip");
    let gz_etag = cold_gz.headers()["etag"].to_str().unwrap().to_owned();
    assert_eq!(
        decode_body("gzip", &cold_gz.take_bytes(None).await.unwrap()),
        payload.as_bytes()
    );
    assert_eq!(copy_counter.copies(), 1);

    let _held_encode_permits = cfg.encode_jobs.clone().acquire_many_owned(4).await.unwrap();
    let mut warm_gz_with_range = TestClient::get("http://localhost/large_cond.txt")
        .add_header("Accept-Encoding", "gzip, identity;q=0", true)
        .add_header("Range", "bytes=0-9", true)
        .send(&service)
        .await;
    assert_eq!(warm_gz_with_range.status_code, Some(StatusCode::OK));
    assert_eq!(warm_gz_with_range.headers()["content-encoding"], "gzip");
    assert_eq!(warm_gz_with_range.headers()["etag"], gz_etag);
    assert_eq!(
        decode_body("gzip", &warm_gz_with_range.take_bytes(None).await.unwrap()),
        payload.as_bytes()
    );
    assert_eq!(copy_counter.copies(), 1);
}

#[tokio::test]
async fn snapshot_budget_follows_stream_and_releases_on_cancel() {
    let dir = TestDir::new();
    let payload = vec![b'x'; 1024 * 1024 + 1];
    fs::write(dir.path().join("budget.bin"), &payload).unwrap();
    let cfg = config(dir.path(), &[]);
    let budget = cfg.snapshot_mib.clone();
    let _reserved = budget.try_acquire_many(254).unwrap();
    let service = Service::new(crate::build_router(cfg));
    let get = || {
        TestClient::get("http://localhost/budget.bin").add_header(
            "Accept-Encoding",
            "identity",
            true,
        )
    };
    let held = get().send(&service).await;
    let tag = held.headers()["etag"].to_str().unwrap().to_owned();
    assert_eq!(budget.available_permits(), 0);

    let mut fallback = get()
        .add_header("Range", "bytes=1-10", true)
        .add_header("If-Range", &tag, true)
        .send(&service)
        .await;
    assert_eq!(fallback.status_code, Some(StatusCode::OK));
    assert!(!fallback.headers().contains_key("etag"));
    assert_eq!(
        fallback.take_bytes(None).await.unwrap().as_ref(),
        payload.as_slice()
    );
    let plain = get().send(&service).await;
    assert!(!plain.headers().contains_key("etag"));
    drop(plain);
    drop(held);
    let restored = tokio::time::timeout(std::time::Duration::from_secs(5), budget.acquire_many(2))
        .await
        .unwrap()
        .unwrap();
    drop(restored);
    let mut again = get().send(&service).await;
    assert_eq!(again.headers()["etag"], tag);
    assert_eq!(
        again.take_bytes(None).await.unwrap().as_ref(),
        payload.as_slice()
    );
    assert_eq!(budget.available_permits(), 2);
}

#[tokio::test]
async fn range_spools_only_requested_span_after_preconditions() {
    let dir = TestDir::new();
    let path = dir.path().join("span.bin");
    let mut payload = vec![b'a'; 2 * 1024 * 1024];
    payload[65535..65538].copy_from_slice(b"xyz");
    fs::write(&path, &payload).unwrap();
    let cfg = config(dir.path(), &[]);
    let budget = cfg.snapshot_mib.clone();
    let _reserved = budget.try_acquire_many(255).unwrap();
    let service = Service::new(crate::build_router(cfg));
    let counter = SnapshotCopyCounterGuard::install(&path);
    let tag = format!("\"v1-{}\"", blake3::hash(&payload).to_hex());
    let get = |span: &'static str| {
        TestClient::get("http://localhost/span.bin")
            .add_header("Accept-Encoding", "identity", true)
            .add_header("Range", span, true)
    };
    let invalid = get("bytes=2097152-").send(&service).await;
    assert_eq!(invalid.status_code, Some(StatusCode::RANGE_NOT_SATISFIABLE));
    assert_eq!(invalid.headers()["content-range"], "bytes */2097152");
    let cached = get("bytes=2097152-")
        .add_header("If-None-Match", &tag, true)
        .send(&service)
        .await;
    assert_eq!(cached.status_code, Some(StatusCode::NOT_MODIFIED));
    assert_eq!(counter.copies(), 0);
    let mut range = get("bytes=65535-65537")
        .add_header("If-Range", &tag, true)
        .send(&service)
        .await;
    assert_eq!(range.status_code, Some(StatusCode::PARTIAL_CONTENT));
    assert_eq!(range.headers()["etag"], tag);
    assert_eq!(range.take_bytes(None).await.unwrap().as_ref(), b"xyz");
    assert_eq!(counter.copies(), 1);
    assert_eq!(budget.available_permits(), 1);
}
