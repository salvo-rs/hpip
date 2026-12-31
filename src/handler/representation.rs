use std::path::Path;

use salvo::prelude::*;

use super::archive::ArchiveType;
use crate::config::AppConfig;
use crate::util::{INDEX_EXTENSIONS, guess_mime_type, is_symlink};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Representation {
    File,
    Json,
    Archive(ArchiveType, &'static str),
    NotAcceptable,
}

struct Preference {
    media: mime::Mime,
    quality: u16,
    order: usize,
}

/// Parse HTTP qvalues without accepting NaN, excessive precision or out-of-range values.
fn quality(value: &str) -> u16 {
    let Some((integer, fraction)) = value.split_once('.') else {
        return match value {
            "0" => 0,
            "1" => 1000,
            _ => 0,
        };
    };
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return 0;
    }
    match integer {
        "0" => fraction.parse::<u16>().unwrap_or(0) * 10_u16.pow(3 - fraction.len() as u32),
        "1" if fraction.bytes().all(|byte| byte == b'0') => 1000,
        _ => 0,
    }
}

fn preferences(req: &Request) -> Vec<Preference> {
    req.headers()
        .get_all("accept")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .enumerate()
        .filter_map(|(order, value)| {
            let mut fields = value.split(';');
            let mut media = fields.next()?.trim().to_owned();
            let mut q = None;
            for field in fields {
                let (name, value) = field.trim().split_once('=')?;
                if name.trim().eq_ignore_ascii_case("q") {
                    if q.is_some() {
                        return None;
                    }
                    q = Some(quality(value.trim()));
                } else if q.is_none() {
                    media.push(';');
                    media.push_str(field.trim());
                }
            }
            Some(Preference {
                media: media.parse().ok()?,
                quality: q.unwrap_or(1000),
                order,
            })
        })
        .collect()
}

fn match_specificity(range: &mime::Mime, offered: &mime::Mime) -> Option<usize> {
    if !range
        .params()
        .all(|(name, value)| offered.get_param(name) == Some(value))
    {
        return None;
    }
    if range.essence_str() == "*/*" {
        Some(0)
    } else if range.type_() == offered.type_()
        && range.subtype() == mime::STAR
        && range.suffix().is_none()
    {
        Some(1)
    } else if range
        .essence_str()
        .eq_ignore_ascii_case(offered.essence_str())
    {
        Some(2)
    } else {
        None
    }
}

// The most specific matching media range controls an offered representation's qvalue.
// In particular, an explicit q=0 must beat an otherwise acceptable wildcard.
fn score(preferences: &[Preference], offered: &mime::Mime) -> Option<(u16, usize, usize)> {
    preferences
        .iter()
        .filter_map(|preference| {
            let range = &preference.media;
            let specificity = match_specificity(range, offered)?;
            let specificity = specificity * 100 + range.params().count();
            Some((
                specificity,
                preference.quality,
                usize::MAX - preference.order,
            ))
        })
        .max()
        .map(|(specificity, quality, order)| (quality, specificity, order))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreOpenRepresentation {
    Resolved(Representation),
    NeedsOpenFile,
}

/// Negotiate `Accept` before opening the target file whenever possible without
/// reopening an existing extensionless target by path. Returns `NeedsOpenFile`
/// when content sniffing on the opened file handle is needed to decide.
pub(super) fn select_pre_open(
    req: &Request,
    config: &AppConfig,
    path: &Path,
    symlink: bool,
) -> PreOpenRepresentation {
    if !req.headers().contains_key("accept") {
        return PreOpenRepresentation::Resolved(Representation::File);
    }
    if path.is_dir() {
        let normal = super::get::index_file(config, path)
            .map(|index| guess_mime_type(&index, &config.mime_type_overrides))
            .unwrap_or_else(|| "text/html; charset=utf-8".to_owned());
        return PreOpenRepresentation::Resolved(select_with_normal_mime(
            req, config, &normal, false,
        ));
    }
    let allowed_existing = path.exists() && !config.is_symlink_denied(symlink, path);
    let extension_candidate = (config.strip_extensions
        && !path.exists()
        && path.extension().is_none())
    .then(|| {
        INDEX_EXTENSIONS
            .iter()
            .map(|extension| path.with_extension(extension))
            .find(|candidate| {
                candidate.is_file() && !config.is_symlink_denied(is_symlink(candidate), candidate)
            })
    })
    .flatten();
    let missing = !allowed_existing && extension_candidate.is_none();
    if missing {
        let normal = config
            .try_404
            .as_ref()
            .filter(|fallback| fallback.is_file())
            .map(|fallback| guess_mime_type(fallback, &config.mime_type_overrides))
            .unwrap_or_else(|| "text/html; charset=utf-8".to_owned());
        return PreOpenRepresentation::Resolved(select_with_normal_mime(
            req, config, &normal, true,
        ));
    }
    let target = extension_candidate.as_deref().unwrap_or(path);
    if let Some(known_mime) =
        crate::util::guess_mime_type_from_extension(target, &config.mime_type_overrides)
    {
        return PreOpenRepresentation::Resolved(select_with_normal_mime(
            req,
            config,
            &known_mime,
            false,
        ));
    }
    let as_text = select_with_normal_mime(req, config, "text/plain", false);
    let as_binary = select_with_normal_mime(req, config, "application/octet-stream", false);
    if as_text == as_binary
        && !matches!(
            as_text,
            Representation::File | Representation::NotAcceptable
        )
    {
        PreOpenRepresentation::Resolved(as_text)
    } else {
        PreOpenRepresentation::NeedsOpenFile
    }
}

/// Re-evaluate `Accept` negotiation against the MIME type sniffed from an
/// already-opened file handle so path replacement cannot desynchronize
/// `Accept` checks from `Content-Type` and response bytes.
pub(super) fn select_with_normal_mime(
    req: &Request,
    config: &AppConfig,
    normal: &str,
    missing: bool,
) -> Representation {
    if !req.headers().contains_key("accept") {
        return Representation::File;
    }
    let preferences = preferences(req);
    let normal: mime::Mime = normal.parse().unwrap_or(mime::APPLICATION_OCTET_STREAM);
    let mut candidates = vec![(Representation::File, normal, false)];
    candidates.push((Representation::Json, mime::APPLICATION_JSON, true));
    if config.archives {
        for (kind, media) in [
            (ArchiveType::Tar, "application/x-tar"),
            (ArchiveType::Tar, "application/tar"),
            (ArchiveType::Zip, "application/zip"),
            (ArchiveType::Zip, "application/x-zip-compressed"),
        ] {
            candidates.push((
                Representation::Archive(kind, media),
                media.parse().unwrap(),
                true,
            ));
        }
    }
    let mut selected = Representation::NotAcceptable;
    let mut best = None;
    for (candidate, media, explicit) in candidates {
        // Wildcards alone must not turn ordinary navigation into metadata or an archive.
        if explicit
            && !preferences
                .iter()
                .any(|p| match_specificity(&p.media, &media) == Some(2))
        {
            continue;
        }
        if let Some(score) = score(&preferences, &media)
            && score.0 > 0
            && best.is_none_or(|best| score >= best)
        {
            selected = candidate;
            best = Some(score);
        }
    }
    // Representation negotiation must not replace an otherwise applicable 404.
    if missing && selected == Representation::NotAcceptable {
        Representation::File
    } else {
        selected
    }
}

#[cfg(test)]
mod tests {
    use salvo::test::{ResponseExt, TestClient};

    use super::*;

    #[tokio::test]
    async fn accept_preferences_select_the_same_get_and_head_representation() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("file.txt"), "fixture").unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &["-A"],
        )));
        for (accept, expected) in [
            ("application/json;q=0,text/plain;q=1", "text/plain"),
            ("application/json;q=0,*/*;q=1", "text/plain"),
            ("application/json;q=0.1,text/plain;q=1", "text/plain"),
            ("application/json;q=1,text/plain;q=0.1", "application/json"),
            ("APPLICATION/JSON; q=0.8,text/*;q=0.2", "application/json"),
            ("*/*", "text/plain"),
        ] {
            for request in [
                TestClient::get("http://localhost/file.txt"),
                TestClient::head("http://localhost/file.txt"),
            ] {
                let mut response = request
                    .add_header("Accept", accept, true)
                    .send(&service)
                    .await;
                assert_eq!(response.status_code, Some(StatusCode::OK), "{accept}");
                assert_eq!(response.headers()["content-type"], expected, "{accept}");
                response.take_bytes(None).await.unwrap();
            }
        }
        let mut ordinary = TestClient::get("http://localhost/file.txt")
            .add_header("Accept", "application/json;q=0,text/plain", true)
            .send(&service)
            .await;
        assert_eq!(ordinary.take_string().await.unwrap(), "fixture");
    }

    #[tokio::test]
    async fn archives_require_an_acceptable_preferred_explicit_media_type() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("file.txt"), "fixture").unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &["-A"],
        )));
        for (accept, expected) in [
            (
                "application/zip;q=0,text/html;q=1",
                "text/html; charset=utf-8",
            ),
            (
                "application/zip;q=0.1,text/html;q=1",
                "text/html; charset=utf-8",
            ),
            ("application/zip;q=0,*/*;q=1", "text/html; charset=utf-8"),
            ("application/zip;q=1,text/html;q=0.1", "application/zip"),
            (
                "application/json;q=0.1,application/x-tar;q=1",
                "application/x-tar",
            ),
            ("*/*", "text/html; charset=utf-8"),
        ] {
            for request in [
                TestClient::get("http://localhost/"),
                TestClient::head("http://localhost/"),
            ] {
                let mut response = request
                    .add_header("Accept", accept, true)
                    .send(&service)
                    .await;
                assert_eq!(response.status_code, Some(StatusCode::OK), "{accept}");
                assert_eq!(response.headers()["content-type"], expected, "{accept}");
                response.take_bytes(None).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn suffixes_and_exclusions_apply_to_explicit_and_normal_candidates() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("file.txt"), "fixture").unwrap();
        std::fs::write(dir.path().join("demo.svg"), "<svg/>").unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &["-A"],
        )));
        for (path, accept, expected) in [
            ("demo.svg", "image/svg+test", None),
            ("demo.svg", "image/svg", None),
            (
                "demo.svg",
                "image/svg+xml, image/svg;q=0",
                Some("image/svg+xml"),
            ),
            (
                "demo.svg",
                "image/svg+test;q=0, image/*",
                Some("image/svg+xml"),
            ),
            (
                "file.txt",
                "application/json+test, application/json;q=0",
                None,
            ),
            (
                "file.txt",
                "application/json;q=0, application/json+test",
                None,
            ),
            ("file.txt", "application/json+test, application/*", None),
            ("file.txt", "application/json;q=0", None),
            ("file.txt", "application/problem+json", None),
            ("", "application/tar;q=0, application/x-tar;q=0", None),
            (
                "",
                "application/zip;q=0, application/x-zip-compressed;q=0",
                None,
            ),
        ] {
            let url = format!("http://localhost/{path}");
            for req in [TestClient::get(&url), TestClient::head(&url)] {
                let response = req.add_header("Accept", accept, true).send(&service).await;
                if let Some(media) = expected {
                    assert_eq!(response.status_code, Some(StatusCode::OK), "{accept}");
                    assert_eq!(response.headers()["content-type"], media, "{accept}");
                } else {
                    assert_eq!(
                        response.status_code,
                        Some(StatusCode::NOT_ACCEPTABLE),
                        "{accept}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn archive_headers_keep_the_selected_alias_for_get_and_head() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("file.txt"), "fixture").unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &["-A"],
        )));
        for (media, excluded, zip) in [
            ("application/tar", "application/x-tar", false),
            ("application/x-tar", "application/tar", false),
            ("application/zip", "application/x-zip-compressed", true),
            ("application/x-zip-compressed", "application/zip", true),
        ] {
            for accept in [media.to_owned(), format!("{media}, {excluded};q=0")] {
                let mut head = TestClient::head("http://localhost/")
                    .add_header("Accept", accept.clone(), true)
                    .send(&service)
                    .await;
                assert_eq!(head.status_code, Some(StatusCode::OK));
                assert_eq!(head.headers()["content-type"], media);
                assert!(head.take_bytes(None).await.unwrap().is_empty());
                let mut get = TestClient::get("http://localhost/")
                    .add_header("Accept", accept, true)
                    .send(&service)
                    .await;
                assert_eq!(get.headers()["content-type"], media);
                let bytes = get.take_bytes(None).await.unwrap();
                if zip {
                    let archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
                    assert!(
                        archive
                            .file_names()
                            .any(|name| name.unwrap().ends_with("file.txt"))
                    );
                } else {
                    let mut archive = tar::Archive::new(bytes.as_ref());
                    assert!(
                        archive.entries().unwrap().any(|e| e
                            .unwrap()
                            .path()
                            .unwrap()
                            .ends_with("file.txt"))
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn extension_aliases_negotiate_the_selected_files_media_type() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("asset.html"), "<p>fixture</p>").unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &["-x"],
        )));
        for request in [
            TestClient::get("http://localhost/asset"),
            TestClient::head("http://localhost/asset"),
        ] {
            let mut response = request
                .add_header("Accept", "text/html", true)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::OK));
            assert_eq!(response.headers()["content-type"], "text/html");
            response.take_bytes(None).await.unwrap();
        }
    }

    #[tokio::test]
    async fn missing_resources_keep_their_404_and_configured_fallback() {
        let dir = crate::test_support::TestDir::new();
        let fallback = dir.path().join("fallback.html");
        std::fs::write(&fallback, "<p>fallback fixture</p>").unwrap();
        for flags in [vec![], vec!["--404", fallback.to_str().unwrap()]] {
            let service = Service::new(crate::build_router(crate::test_support::config(
                dir.path(),
                &flags,
            )));
            for accept in ["text/html", "text/plain", "*/*;q=0"] {
                for request in [
                    TestClient::get("http://localhost/client-route"),
                    TestClient::head("http://localhost/client-route"),
                ] {
                    let response = request
                        .add_header("Accept", accept, true)
                        .send(&service)
                        .await;
                    assert_eq!(
                        response.status_code,
                        Some(StatusCode::NOT_FOUND),
                        "{flags:?} {accept}"
                    );
                }
            }
            let mut response = TestClient::get("http://localhost/client-route")
                .add_header("Accept", "text/html", true)
                .send(&service)
                .await;
            let body = response.take_string().await.unwrap();
            if flags.is_empty() {
                assert!(body.contains("client-route"));
            } else {
                assert_eq!(body, "<p>fallback fixture</p>");
            }
        }
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &["--404", fallback.to_str().unwrap()],
        )));
        let mut response = TestClient::get("http://localhost/client-route")
            .add_header("Accept", "text/html;q=1,application/json;q=0.1", true)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        assert_eq!(
            response.take_string().await.unwrap(),
            "<p>fallback fixture</p>"
        );
        let response = TestClient::get("http://localhost/client-route")
            .add_header("Accept", "application/json", true)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        assert!(
            response.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
    }

    #[test]
    fn quality_and_specificity_do_not_resurrect_excluded_media_ranges() {
        for value in ["NaN", "-1", "1.1", "0.1234"] {
            assert_eq!(quality(value), 0);
        }
        assert_eq!(quality("0.5"), 500);
        let mut request = Request::new();
        request
            .headers_mut()
            .insert("accept", "text/*;q=1,text/plain;q=0".parse().unwrap());
        assert_eq!(
            score(&preferences(&request), &mime::TEXT_PLAIN).unwrap().0,
            0
        );
    }
}
