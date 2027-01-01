use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use hpip::config::AppConfig;
use hpip::options::Options;
use hpip::util::file::apply_hosted_file_security_headers;
use salvo::prelude::*;
use salvo::test::{ResponseExt, TestClient};

static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

struct TempFixture {
    path: PathBuf,
}

impl TempFixture {
    fn new() -> Self {
        let base = std::env::temp_dir().join("hpip-security-it");
        std::fs::create_dir_all(&base).unwrap();
        loop {
            let candidate = base.join(format!(
                "{}-{}",
                std::process::id(),
                NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&candidate) {
                Ok(()) => return Self { path: candidate },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create test directory: {err}"),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn build_config(root: &Path, flags: &[&str]) -> Arc<AppConfig> {
    let mut args = vec![OsString::from("hpip"), root.as_os_str().to_owned()];
    args.extend(flags.iter().map(OsString::from));
    args.extend(
        ["-t", root.to_str().unwrap(), "-q", "-q", "-q"]
            .into_iter()
            .map(OsString::from),
    );
    Arc::new(AppConfig::new(&Options::parse_from(args).unwrap()))
}

#[tokio::test]
async fn directory_listing_escapes_html_special_chars_and_computes_safe_parent_href() {
    let fixture = TempFixture::new();
    let outer = fixture.path().join("dir&'test");
    let inner = outer.join("child&'sub");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::write(outer.join("hello.txt"), b"hello").unwrap();
    std::fs::write(inner.join("nested.txt"), b"nested").unwrap();

    let service = Service::new(hpip::build_router(build_config(fixture.path(), &["-e"])));

    let mut outer_resp = TestClient::get("http://localhost/dir%26%27test/")
        .send(&service)
        .await;
    assert_eq!(outer_resp.status_code, Some(StatusCode::OK));
    let outer_html = outer_resp.take_string().await.unwrap();
    assert!(
        outer_html.contains(
            "<meta name=\"description\" content=\"Directory listing of dir&amp;&#x27;test/\">"
        ),
        "{outer_html}"
    );
    assert!(
        outer_html.contains("<title>Directory listing — dir&amp;&#x27;test/</title>"),
        "{outer_html}"
    );
    assert!(
        outer_html
            .contains("The requested directory dir&amp;&#x27;test/ contains the following files:"),
        "{outer_html}"
    );
    assert!(outer_html.contains("<tr id=\"..\"><td><a href=\"/\""));
    assert!(outer_html.contains("href=\"/dir&'test/hello.txt\""));

    let mut inner_resp = TestClient::get("http://localhost/dir%26%27test/child%26%27sub/")
        .send(&service)
        .await;
    assert_eq!(inner_resp.status_code, Some(StatusCode::OK));
    let inner_html = inner_resp.take_string().await.unwrap();
    assert!(
        inner_html
            .contains("<title>Directory listing — dir&amp;&#x27;test/child&amp;&#x27;sub/</title>")
    );
    assert!(inner_html.contains("<tr id=\"..\"><td><a href=\"/dir&'test/\""));
    assert!(inner_html.contains("href=\"/dir&'test/child&'sub/nested.txt\""));
}

#[cfg(unix)]
#[tokio::test]
async fn directory_listing_escapes_angle_brackets_and_quotes_on_unix_filesystems() {
    let fixture = TempFixture::new();
    let xss_dir = fixture.path().join("<img src=x onerror=\"alert(1)\">");
    std::fs::create_dir(&xss_dir).unwrap();
    std::fs::write(xss_dir.join("note.txt"), b"ok").unwrap();
    std::fs::write(xss_dir.join("<img src=y onerror=\"alert(2)\">.txt"), b"ok").unwrap();

    let service = Service::new(hpip::build_router(build_config(fixture.path(), &["-e"])));
    let mut resp = TestClient::get("http://localhost/%3Cimg%20src=x%20onerror=%22alert(1)%22%3E/")
        .send(&service)
        .await;
    assert_eq!(resp.status_code, Some(StatusCode::OK));
    let html = resp.take_string().await.unwrap();
    assert!(!html.contains("<img"), "{html}");
    assert!(html.contains(
        "<meta name=\"description\" content=\"Directory listing of &lt;img src=x onerror=&quot;alert(1)&quot;&gt;/\">"
    ));
    assert!(html.contains(
        "<title>Directory listing — &lt;img src=x onerror=&quot;alert(1)&quot;&gt;/</title>"
    ));
    assert!(html.contains("href=\"/%3Cimg src=x onerror=%22alert(1)%22%3E/note.txt\""));
}

#[tokio::test]
async fn index_redirect_neutralizes_protocol_relative_open_redirects_for_get_and_head() {
    let fixture = TempFixture::new();
    let target = fixture.path().join("evil.com");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("index.html"), b"hosted index").unwrap();

    let service = Service::new(hpip::build_router(build_config(fixture.path(), &[])));

    for (raw_uri, expected_location) in [
        ("//evil.com?x=1", "/.//evil.com/?x=1"),
        ("//evil.com", "/.//evil.com/"),
        ("///evil.com?next=2", "/.///evil.com/?next=2"),
        ("/evil.com?x=1", "/evil.com/?x=1"),
    ] {
        for method in ["GET", "HEAD"] {
            let mut req = TestClient::get("http://localhost/").build();
            *req.method_mut() = method.parse().unwrap();
            *req.uri_mut() = raw_uri.parse().unwrap();
            let resp = service.handle(req).await;
            assert_eq!(
                resp.status_code,
                Some(StatusCode::SEE_OTHER),
                "{method} {raw_uri}"
            );
            let location = resp.headers()["location"].to_str().unwrap();
            assert_eq!(location, expected_location, "{method} {raw_uri}");
            assert!(
                !location.starts_with("//") && !location.starts_with("/\\"),
                "protocol-relative redirect leaked for {method} {raw_uri}: {location}"
            );
        }
    }
}

#[tokio::test]
async fn served_files_always_carry_nosniff_and_preserve_custom_overrides() {
    let fixture = TempFixture::new();
    let compressible = "compressible text line\n".repeat(1000);
    std::fs::write(fixture.path().join("doc.txt"), &compressible).unwrap();
    std::fs::write(fixture.path().join("page.html"), b"<h1>hello</h1>").unwrap();

    let config = build_config(fixture.path(), &["-w"]);

    // Direct helper check without AdditionalHeadersHoop.
    let mut bare_res = Response::new();
    apply_hosted_file_security_headers(&mut bare_res, &config, "text/plain");
    assert_eq!(bare_res.headers()["x-content-type-options"], "nosniff");
    assert!(!bare_res.headers().contains_key("content-security-policy"));

    let mut scriptable_res = Response::new();
    apply_hosted_file_security_headers(&mut scriptable_res, &config, "text/html");
    assert_eq!(
        scriptable_res.headers()["x-content-type-options"],
        "nosniff"
    );
    assert_eq!(
        scriptable_res.headers()["content-security-policy"],
        "sandbox"
    );

    let service = Service::new(hpip::build_router(config));

    // Plain GET, compressed GET, Range GET, and HEAD all include single nosniff header.
    let plain = TestClient::get("http://localhost/doc.txt")
        .add_header("Accept-Encoding", "identity", true)
        .send(&service)
        .await;
    assert_eq!(plain.status_code, Some(StatusCode::OK));
    assert_eq!(plain.headers()["x-content-type-options"], "nosniff");

    let compressed = TestClient::get("http://localhost/doc.txt")
        .add_header("Accept-Encoding", "gzip", true)
        .send(&service)
        .await;
    assert_eq!(compressed.status_code, Some(StatusCode::OK));
    assert_eq!(compressed.headers()["content-encoding"], "gzip");
    assert_eq!(compressed.headers()["x-content-type-options"], "nosniff");

    let ranged = TestClient::get("http://localhost/doc.txt")
        .add_header("Accept-Encoding", "identity", true)
        .add_header("Range", "bytes=0-15", true)
        .send(&service)
        .await;
    assert_eq!(ranged.status_code, Some(StatusCode::PARTIAL_CONTENT));
    assert_eq!(ranged.headers()["x-content-type-options"], "nosniff");

    let head = TestClient::head("http://localhost/page.html")
        .send(&service)
        .await;
    assert_eq!(head.status_code, Some(StatusCode::OK));
    assert_eq!(head.headers()["x-content-type-options"], "nosniff");
    assert_eq!(head.headers()["content-security-policy"], "sandbox");

    // Custom -H override must not be duplicated.
    let custom_cfg = build_config(fixture.path(), &["-H", "X-Content-Type-Options: custom"]);
    let custom_service = Service::new(hpip::build_router(custom_cfg));
    let custom_resp = TestClient::get("http://localhost/doc.txt")
        .send(&custom_service)
        .await;
    let values: Vec<_> = custom_resp
        .headers()
        .get_all("x-content-type-options")
        .iter()
        .collect();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0], "custom");
}
