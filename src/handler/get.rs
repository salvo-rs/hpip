use std::io::Write as IoWrite;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use salvo::prelude::*;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::config::{AppConfig, EncodingType, log_msg};
use crate::encoding::*;
use crate::options::WebDavLevel;
use crate::util::*;

enum GetSnapshot {
    Response(Box<Response>),
    Json,
    Archive(super::archive::ArchiveType, &'static str),
    File(Box<super::read_snapshot::OpenedFile>),
    Directory,
}

#[handler]
pub async fn handle_get(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let config = depot.get_typed::<Arc<AppConfig>>().unwrap().clone();
    let snapshot = match super::read_snapshot::run_then(
        req,
        &config,
        select_get_snapshot,
        |work_req, work_config, mut snapshot| {
            if let GetSnapshot::File(opened) = &mut snapshot {
                opened.finalize_unlocked(work_req, work_config, true);
            }
            snapshot
        },
    )
    .await
    {
        Ok(snapshot) => snapshot,
        Err(status) => {
            res.status_code(status);
            return;
        }
    };
    match snapshot {
        GetSnapshot::Response(response) => *res = *response,
        GetSnapshot::Json => {
            super::rfsapi::handle_rfsapi_inner(req, res, &config).await;
            crate::http_cache::unversioned_preconditions(req, res);
        }
        GetSnapshot::Archive(kind, media) => {
            super::archive::serve_archive(req, res, &config, kind, media).await;
        }
        GetSnapshot::File(opened) => {
            serve_open_file(req, res, &config, *opened).await;
        }
        GetSnapshot::Directory => {
            match super::read_snapshot::run_metadata(
                req,
                &config,
                move |work_request, work_config, guard| {
                    let mut response = Response::new();
                    handle_get_dir(work_request, &mut response, work_config, guard);
                    response
                },
            )
            .await
            {
                Ok(response) => *res = response,
                Err(status) => {
                    res.status_code(status);
                }
            }
            crate::http_cache::unversioned_preconditions(req, res);
        }
    }
}

/// Called within the namespace transaction, before any owned source escapes.
fn select_get_snapshot(req: &mut Request, config: &Arc<AppConfig>) -> GetSnapshot {
    let mut res = Response::new();
    if let Some(response) = crate::hoops::auth::check_auth(req, config) {
        return GetSnapshot::Response(Box::new(response));
    }
    let url = req.uri().path().to_owned();
    let Ok(decoded) = percent_encoding::percent_decode_str(&url).decode_utf8() else {
        handle_invalid_url(req, &mut res, config);
        return GetSnapshot::Response(Box::new(res));
    };
    let segments: Vec<_> = url.split('/').filter(|s| !s.is_empty()).collect();
    let (mut path, mut symlink, invalid) = resolve_path(
        &config.hosted_directory.1,
        &segments,
        config.follow_symlinks,
    );
    if invalid {
        handle_invalid_url(req, &mut res, config);
        return GetSnapshot::Response(Box::new(res));
    }
    match super::representation::select_pre_open(req, config, &path, symlink) {
        super::representation::PreOpenRepresentation::Resolved(
            super::representation::Representation::Json,
        ) => return GetSnapshot::Json,
        super::representation::PreOpenRepresentation::Resolved(
            super::representation::Representation::Archive(kind, media),
        ) => return GetSnapshot::Archive(kind, media),
        super::representation::PreOpenRepresentation::Resolved(
            super::representation::Representation::NotAcceptable,
        ) => {
            res.status_code(StatusCode::NOT_ACCEPTABLE);
            return GetSnapshot::Response(Box::new(res));
        }
        super::representation::PreOpenRepresentation::Resolved(
            super::representation::Representation::File,
        )
        | super::representation::PreOpenRepresentation::NeedsOpenFile => {}
    }
    if !path.exists()
        && path.extension().is_none()
        && config.strip_extensions
        && let Some(candidate) = INDEX_EXTENSIONS
            .iter()
            .map(|extension| path.with_extension(extension))
            .find(|p| p.is_file())
    {
        symlink |= is_symlink(&candidate);
        let logical = crate::util::path::decoded_url_path(&url).unwrap();
        let logical = Path::new(&logical).with_extension(candidate.extension().unwrap_or_default());
        if let Some(response) = crate::hoops::auth::check_decoded_auth(
            req,
            config,
            &logical.to_string_lossy().replace('\\', "/"),
        ) {
            return GetSnapshot::Response(Box::new(response));
        }
        path = candidate;
    }
    if !path.exists() || config.is_symlink_denied(symlink, &path) {
        handle_nonexistent_get(req, &mut res, config, &path, &decoded);
        return GetSnapshot::Response(Box::new(res));
    }
    let Ok(metadata) = path.metadata() else {
        handle_nonexistent_get(req, &mut res, config, &path, &decoded);
        return GetSnapshot::Response(Box::new(res));
    };
    if !is_actually_file(&metadata.file_type(), &path) {
        let Some(index) = index_file(config, &path) else {
            return GetSnapshot::Directory;
        };
        let index_url = format!(
            "{}/index.{}",
            url.trim_end_matches('/'),
            index
                .extension()
                .and_then(|extension| extension.to_str())
                .unwrap_or("")
        );
        if let Some(response) = crate::hoops::auth::check_auth_path(req, config, &index_url) {
            return GetSnapshot::Response(Box::new(response));
        }
        if !url.ends_with('/') {
            redirect_index(req, &mut res);
            return GetSnapshot::Response(Box::new(res));
        }
        path = index;
    }
    match super::read_snapshot::OpenedFile::open(config, &path) {
        Ok(opened) => {
            if req.headers().contains_key("accept") {
                match super::representation::select_with_normal_mime(
                    req,
                    config,
                    &opened.mime,
                    false,
                ) {
                    super::representation::Representation::File => {}
                    super::representation::Representation::Json => return GetSnapshot::Json,
                    super::representation::Representation::Archive(kind, media) => {
                        return GetSnapshot::Archive(kind, media);
                    }
                    super::representation::Representation::NotAcceptable => {
                        res.status_code(StatusCode::NOT_ACCEPTABLE);
                        return GetSnapshot::Response(Box::new(res));
                    }
                }
            }
            GetSnapshot::File(Box::new(opened))
        }
        Err(error) => {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                res.status_code(StatusCode::FORBIDDEN);
                res.render(Text::Html(error_html_text(
                    "403 Forbidden",
                    format!("Can't access {}.", path.display()),
                    "",
                )));
            } else {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            }
            GetSnapshot::Response(Box::new(res))
        }
    }
}

/// Append a slash to the path without decoding or reserializing the query.
pub(super) fn redirect_index(req: &Request, res: &mut Response) {
    let uri = req.uri();
    let mut location = format!("{}/", uri.path());
    if location.starts_with("//") || location.starts_with("/\\") {
        location.insert_str(0, "/.");
    }
    if let Some(query) = uri.query() {
        location.push('?');
        location.push_str(query);
    }
    let Ok(header_value) = salvo::http::HeaderValue::from_str(&location) else {
        res.status_code(StatusCode::BAD_REQUEST);
        return;
    };
    res.status_code(StatusCode::SEE_OTHER);
    res.headers_mut()
        .insert(salvo::http::header::LOCATION, header_value);
}

/// GET and HEAD select the same authorized default-index candidate.
pub(super) fn index_file(config: &AppConfig, directory: &Path) -> Option<PathBuf> {
    config
        .check_indices
        .then(|| {
            INDEX_EXTENSIONS
                .iter()
                .map(|extension| directory.join("index").with_extension(extension))
                .find(|candidate| {
                    candidate.is_file()
                        && !config.is_symlink_denied(is_symlink(candidate), candidate)
                })
        })
        .flatten()
}

fn handle_invalid_url(_req: &mut Request, res: &mut Response, config: &AppConfig) {
    let remote = ""; // simplified for now
    log_msg(config.log, &format!("{} invalid URL request", remote));

    let body = error_html(
        "400 Bad Request",
        "The request URL was invalid.",
        "<p>Percent-encoding decoded to invalid UTF-8.</p>",
    );
    res.status_code(StatusCode::BAD_REQUEST);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse().unwrap(),
    );
    res.headers_mut()
        .insert(salvo::http::header::SERVER, USER_AGENT.parse().unwrap());
    res.render(Text::Html(body));
}

fn handle_nonexistent_get(
    req: &mut Request,
    res: &mut Response,
    config: &AppConfig,
    req_p: &Path,
    url_path: &str,
) {
    let remote = req.remote_addr().to_string();
    log_msg(
        config.log,
        &format!(
            "{} requested nonexistent entity {}",
            remote,
            req_p.display()
        ),
    );

    // Try 404 fallback file
    if let Some(ref try_404) = config.try_404
        && try_404.metadata().map(|m| !m.is_dir()).unwrap_or(false)
        && let Ok(opened) = super::read_snapshot::OpenedFile::open(config, try_404)
    {
        res.status_code(StatusCode::NOT_FOUND);
        res.headers_mut().insert(
            salvo::http::header::CONTENT_TYPE,
            opened.mime.parse().unwrap(),
        );
        apply_hosted_file_security_headers(res, config, &opened.mime);
        res.headers_mut()
            .insert(salvo::http::header::SERVER, USER_AGENT.parse().unwrap());
        let length = opened.metadata.len();
        res.headers_mut().insert(
            salvo::http::header::CONTENT_LENGTH,
            length.to_string().parse().unwrap(),
        );
        stream_file(res, tokio::fs::File::from_std(opened.source), length, None);
        return;
    }

    let body = error_html(
        "404 Not Found",
        format!(
            "The requested entity \"{}\" doesn't exist.",
            NoHtmlLiteral(url_path)
        ),
        "",
    );
    res.status_code(StatusCode::NOT_FOUND);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse().unwrap(),
    );
    res.headers_mut()
        .insert(salvo::http::header::SERVER, USER_AGENT.parse().unwrap());
    res.render(Text::Html(body));
}

const INLINE_IDENTITY_LIMIT: u64 = 64 * 1024;

pub(super) async fn serve_open_file(
    req: &mut Request,
    res: &mut Response,
    config: &Arc<AppConfig>,
    opened: super::read_snapshot::OpenedFile,
) {
    let req_p = opened.path.as_path();
    let mut metadata = opened.metadata;
    let mut file = tokio::fs::File::from_std(opened.source);
    let mime_type = opened.mime;
    let mut version = opened.version;
    let mut body_snapshot = opened.body_snapshot.or_else(|| {
        version
            .verified()
            .and_then(|v| v.inline_bytes.clone())
            .map(VerifiedBodySnapshot::Inline)
    });
    let precomputed_encoding = opened.encoding_candidate;
    let mut mutated_mid_request = opened.mutated_mid_request;
    let remote = req.remote_addr().to_string();

    let mut modified = file_time_modified(&metadata);
    let mut flen = match &version {
        ContentVersion::Verified(verified) => verified.len,
        ContentVersion::Unverified => file_length(&metadata, &req_p),
    };
    let encoding = match &version {
        ContentVersion::Verified(_) => precomputed_encoding
            .as_ref()
            .map(|(enc, _)| *enc)
            .or_else(|| file_encoding_candidate(req, config, req_p, flen)),
        ContentVersion::Unverified => None,
    };
    let identity_allowed =
        request_accept_encoding(req).is_none_or(|accept| identity_acceptable(&accept));
    if encoding.is_none() && !identity_allowed {
        res.status_code(StatusCode::NOT_ACCEPTABLE);
        return;
    }

    // Byte ranges currently cover identity files only. Ignore Range when a
    // coding was selected instead of changing the representation or its validator.
    if encoding.is_none()
        && let Some(range) = req
            .headers()
            .get(salvo::http::header::RANGE)
            .and_then(|header| header.to_str().ok())
            // Ignore unsupported units and multipart ranges rather than claiming
            // that the current representation cannot satisfy them.
            .filter(|range| range.starts_with("bytes=") && !range.contains(','))
            .map(str::to_owned)
    {
        if let ContentVersion::Verified(verified) = &version
            && body_snapshot.is_none()
        {
            let candidate_tag = verified.quoted_strong_etag();
            if crate::http_cache::range_matches(req, &candidate_tag, modified) {
                if crate::http_cache::would_block_preconditions(req, Some(&candidate_tag), modified)
                {
                    if verify_tokio_file_still_matches(config, &file, verified).await {
                        let blocked = crate::http_cache::preconditions(
                            req,
                            res,
                            Some(&candidate_tag),
                            modified,
                        );
                        debug_assert!(blocked);
                        if blocked {
                            return;
                        }
                    } else {
                        version = ContentVersion::Unverified;
                        mutated_mid_request = true;
                        if let Ok(fresh) = file.metadata().await {
                            metadata = fresh;
                            modified = file_time_modified(&metadata);
                            flen = file_length(&metadata, &req_p);
                        }
                    }
                }
                if let ContentVersion::Verified(verified) = &version
                    && body_snapshot.is_none()
                {
                    let Some((from, to)) = parse_byte_range(&range, flen) else {
                        range_not_satisfiable(res, flen);
                        return;
                    };
                    match materialize_tokio_file_snapshot(
                        config,
                        &file,
                        req_p,
                        verified,
                        from..to + 1,
                    )
                    .await
                    {
                        BodySnapshotOutcome::Ready(snap) => body_snapshot = Some(snap),
                        BodySnapshotOutcome::Unavailable => version = ContentVersion::Unverified,
                        BodySnapshotOutcome::SourceMutated => {
                            version = ContentVersion::Unverified;
                            mutated_mid_request = true;
                            if let Ok(fresh) = file.metadata().await {
                                metadata = fresh;
                                modified = file_time_modified(&metadata);
                                flen = file_length(&metadata, &req_p);
                            }
                        }
                    }
                }
            }
        }
        let range_ok = match &version {
            ContentVersion::Verified(verified) => {
                body_snapshot.is_some()
                    && crate::http_cache::range_matches(
                        req,
                        &verified.quoted_strong_etag(),
                        modified,
                    )
            }
            ContentVersion::Unverified => crate::http_cache::range_matches_unverified(req),
        };
        let quoted_etag = version
            .quoted_strong_etag()
            .filter(|_| body_snapshot.is_some());
        if range_ok {
            let blocked = if mutated_mid_request || quoted_etag.is_none() {
                crate::http_cache::unverified_file_preconditions(
                    req,
                    res,
                    Some(modified),
                    mutated_mid_request,
                )
            } else {
                crate::http_cache::preconditions(req, res, quoted_etag.as_deref(), modified)
            };
            if blocked {
                return;
            }
            let range_source = match body_snapshot.take() {
                Some(snapshot) => RangeBodySource::Snapshot(snapshot),
                None => RangeBodySource::MutableFile(file),
            };
            handle_get_file_range(
                req,
                res,
                config,
                range_source,
                RangeRepresentation {
                    path: req_p,
                    mime_type: &mime_type,
                    flen,
                    modified,
                    quoted_etag: quoted_etag.as_deref(),
                },
                &range,
            )
            .await;
            return;
        }
    }

    log_msg(
        config.log,
        &format!(
            "{} was served file {} as {}",
            remote,
            req_p.display(),
            mime_type
        ),
    );

    // Check if we should try encoding
    if let (Some(encoding), Some(verified)) = (encoding, version.verified().cloned()) {
        let outcome = match precomputed_encoding {
            Some((cand_enc, EncodedLookup::Hit(encoded))) if cand_enc == encoding => {
                config.metrics.record_encoded_cache_fs_hit();
                EncodedOutcome::Encoded(encoded)
            }
            Some((cand_enc, EncodedLookup::Negative)) if cand_enc == encoding => {
                config.metrics.record_encoded_cache_fs_negative_hit();
                EncodedOutcome::NotEncoded
            }
            Some((cand_enc, EncodedLookup::SourceMutated)) if cand_enc == encoding => {
                config.metrics.record_encoded_cache_fs_miss();
                EncodedOutcome::SourceMutated
            }
            Some((_, EncodedLookup::Miss)) | Some(_) | None => {
                cold_encoded_file_job(config, &file, req_p, &verified, encoding, &remote).await
            }
        };
        match outcome {
            EncodedOutcome::Encoded(encoded) => {
                let response_etag = format!("\"{}\"", encoded.etag);
                if crate::http_cache::preconditions(req, res, Some(&response_etag), modified) {
                    return;
                }
                res.status_code(StatusCode::OK);
                res.headers_mut().insert(
                    salvo::http::header::CONTENT_TYPE,
                    mime_type.parse().unwrap(),
                );
                apply_hosted_file_security_headers(res, config, &mime_type);
                res.headers_mut().insert(
                    salvo::http::header::CONTENT_ENCODING,
                    encoding_name(encoding).parse().unwrap(),
                );
                res.headers_mut()
                    .insert(salvo::http::header::ETAG, response_etag.parse().unwrap());
                res.headers_mut().insert(
                    salvo::http::header::LAST_MODIFIED,
                    format_http_date(modified).parse().unwrap(),
                );
                res.headers_mut()
                    .insert(salvo::http::header::ACCEPT_RANGES, "bytes".parse().unwrap());
                res.headers_mut()
                    .insert(salvo::http::header::SERVER, USER_AGENT.parse().unwrap());
                res.headers_mut().insert(
                    salvo::http::header::CONTENT_LENGTH,
                    encoded.length.to_string().parse().unwrap(),
                );
                stream_file(
                    res,
                    tokio::fs::File::from_std(encoded.file),
                    encoded.length,
                    None,
                );
                return;
            }
            EncodedOutcome::NotEncoded => {}
            EncodedOutcome::SourceMutated => {
                version = ContentVersion::Unverified;
                body_snapshot = None;
                mutated_mid_request = true;
                if let Ok(fresh) = file.metadata().await {
                    metadata = fresh;
                    modified = file_time_modified(&metadata);
                    flen = file_length(&metadata, &req_p);
                }
            }
        }
    }

    // Serve file without encoding
    // Negotiation failure takes precedence over both validators and Range.
    // A rejected/failed compression job can also leave identity as the only result.
    if !identity_allowed {
        res.status_code(StatusCode::NOT_ACCEPTABLE);
        return;
    }
    if let ContentVersion::Verified(verified) = &version
        && body_snapshot.is_none()
    {
        let candidate_tag = verified.quoted_strong_etag();
        if crate::http_cache::would_block_preconditions(req, Some(&candidate_tag), modified) {
            if verify_tokio_file_still_matches(config, &file, verified).await {
                let blocked =
                    crate::http_cache::preconditions(req, res, Some(&candidate_tag), modified);
                debug_assert!(blocked);
                if blocked {
                    return;
                }
            } else {
                version = ContentVersion::Unverified;
                mutated_mid_request = true;
                if let Ok(fresh) = file.metadata().await {
                    metadata = fresh;
                    modified = file_time_modified(&metadata);
                    flen = file_length(&metadata, &req_p);
                }
            }
        }
        if let ContentVersion::Verified(verified) = &version
            && body_snapshot.is_none()
        {
            match materialize_tokio_file_snapshot(config, &file, req_p, verified, 0..verified.len)
                .await
            {
                BodySnapshotOutcome::Ready(snap) => body_snapshot = Some(snap),
                BodySnapshotOutcome::Unavailable => version = ContentVersion::Unverified,
                BodySnapshotOutcome::SourceMutated => {
                    version = ContentVersion::Unverified;
                    mutated_mid_request = true;
                    if let Ok(fresh) = file.metadata().await {
                        metadata = fresh;
                        modified = file_time_modified(&metadata);
                        flen = file_length(&metadata, &req_p);
                    }
                }
            }
        }
    }

    // Never emit a strong ETag unless the response body is backed by an immutable
    // `VerifiedBodySnapshot` (`Inline` bytes or anonymous/delete-on-close `TempFile`).
    let quoted_etag = version
        .quoted_strong_etag()
        .filter(|_| body_snapshot.is_some());
    let blocked = if mutated_mid_request || quoted_etag.is_none() {
        crate::http_cache::unverified_file_preconditions(
            req,
            res,
            Some(modified),
            mutated_mid_request,
        )
    } else {
        crate::http_cache::preconditions(req, res, quoted_etag.as_deref(), modified)
    };
    if blocked {
        return;
    }

    let mut reservation = None;
    enum PreparedBody {
        Inline(salvo::hyper::body::Bytes),
        Stream(tokio::fs::File),
    }

    let prepared_body = match body_snapshot.take() {
        Some(VerifiedBodySnapshot::Inline(bytes)) => {
            flen = bytes.len() as u64;
            PreparedBody::Inline(bytes)
        }
        Some(VerifiedBodySnapshot::TempFile(snap_file)) => {
            reservation = Some(snap_file.reservation);
            let mut snap = tokio::fs::File::from_std(snap_file.file);
            if snap.seek(std::io::SeekFrom::Start(0)).await.is_err() {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                return;
            }
            PreparedBody::Stream(snap)
        }
        None => {
            debug_assert!(quoted_etag.is_none());
            if !is_device(&metadata.file_type())
                && file.seek(std::io::SeekFrom::Start(0)).await.is_err()
            {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                return;
            }
            if !is_device(&metadata.file_type()) && flen <= INLINE_IDENTITY_LIMIT {
                let mut buf = Vec::with_capacity(flen as usize);
                if (&mut file)
                    .take(INLINE_IDENTITY_LIMIT + 1)
                    .read_to_end(&mut buf)
                    .await
                    .is_err()
                {
                    res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                    return;
                }
                if (buf.len() as u64) <= INLINE_IDENTITY_LIMIT {
                    flen = buf.len() as u64;
                    PreparedBody::Inline(salvo::hyper::body::Bytes::from(buf))
                } else {
                    if file.seek(std::io::SeekFrom::Start(0)).await.is_err() {
                        res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                        return;
                    }
                    if let Ok(fresh) = file.metadata().await {
                        flen = file_length(&fresh, &req_p);
                    }
                    PreparedBody::Stream(file)
                }
            } else {
                PreparedBody::Stream(file)
            }
        }
    };

    res.status_code(StatusCode::OK);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_TYPE,
        mime_type.parse().unwrap(),
    );
    apply_hosted_file_security_headers(res, config, &mime_type);
    if let Some(tag) = quoted_etag {
        res.headers_mut()
            .insert(salvo::http::header::ETAG, tag.parse().unwrap());
    }
    res.headers_mut().insert(
        salvo::http::header::LAST_MODIFIED,
        format_http_date(modified).parse().unwrap(),
    );
    res.headers_mut()
        .insert(salvo::http::header::ACCEPT_RANGES, "bytes".parse().unwrap());
    res.headers_mut().insert(
        salvo::http::header::CONTENT_LENGTH,
        flen.to_string().parse().unwrap(),
    );
    res.headers_mut()
        .insert(salvo::http::header::SERVER, USER_AGENT.parse().unwrap());
    match prepared_body {
        PreparedBody::Inline(bytes) => {
            res.body(salvo::http::ResBody::Once(bytes));
        }
        PreparedBody::Stream(stream_source) => stream_file(res, stream_source, flen, reservation),
    }
}

pub(super) fn file_encoding_candidate(
    req: &Request,
    config: &AppConfig,
    path: &Path,
    length: u64,
) -> Option<EncodingType> {
    if config.encoded_temp_dir.is_none()
        || length <= MIN_ENCODING_SIZE
        || length >= MAX_ENCODING_SIZE
        || path.extension().is_some_and(extension_is_blacklisted)
    {
        return None;
    }
    response_encoding(&request_accept_encoding(req)?)
}

pub(super) enum EncodedLookup {
    Hit(EncodedFile),
    Negative,
    Miss,
    SourceMutated,
}

pub(super) enum EncodedOutcome {
    Encoded(EncodedFile),
    NotEncoded,
    SourceMutated,
}

/// Confirm that an open async file handle still corresponds to `verified`.
/// Link-count / permission `st_ctime` changes (such as `unlink` or `rename`
/// replacing the path while `file` is open) re-verify content bytes on the
/// bounded `read_snapshot_jobs` pool instead of running blocking I/O on Tokio's
/// async executor or falsely invalidating an unchanged open snapshot.
pub(super) async fn verify_tokio_file_still_matches(
    config: &Arc<AppConfig>,
    file: &tokio::fs::File,
    verified: &VerifiedContent,
) -> bool {
    let Ok(current) = HandleStamp::from_tokio_file(file).await else {
        return false;
    };
    if !current.same_data_metadata(&verified.stamp) {
        return false;
    }
    if current == verified.stamp && !verified.stamp.is_within_coarse_window() {
        return true;
    }
    let Ok(cloned) = file.try_clone().await else {
        return false;
    };
    let mut std_file = cloned.into_std().await;
    let verified_clone = verified.clone();
    let Some(job) = config
        .spawn_read_snapshot(move || verified_clone.matches_open_file(&mut std_file))
        .await
    else {
        return false;
    };
    job.await.unwrap_or(false)
}

async fn materialize_tokio_file_snapshot(
    config: &Arc<AppConfig>,
    file: &tokio::fs::File,
    path: &Path,
    verified: &VerifiedContent,
    span: std::ops::Range<u64>,
) -> BodySnapshotOutcome {
    if let Some(bytes) = &verified.inline_bytes {
        return BodySnapshotOutcome::Ready(VerifiedBodySnapshot::Inline(bytes.clone()));
    }
    #[cfg(test)]
    if super::read_snapshot::test_hooks::should_fail_snapshot(path) {
        return BodySnapshotOutcome::Unavailable;
    }
    #[cfg(not(test))]
    let _ = path;
    let Ok(cloned) = file.try_clone().await else {
        return BodySnapshotOutcome::Unavailable;
    };
    let mut std_file = cloned.into_std().await;
    let verified_clone = verified.clone();
    let base_dir = config.snapshot_temp_base_dir();
    let budget = config.snapshot_mib.clone();
    #[cfg(test)]
    let path_buf = path.to_path_buf();
    let Some(job) = config
        .spawn_read_snapshot(move || {
            let outcome =
                verified_clone.materialize_temp_snapshot(&mut std_file, &base_dir, &budget, span);
            #[cfg(test)]
            if matches!(
                outcome,
                BodySnapshotOutcome::Ready(VerifiedBodySnapshot::TempFile(_))
            ) {
                super::read_snapshot::test_hooks::record_temp_snapshot_copy(&path_buf);
            }
            outcome
        })
        .await
    else {
        return BodySnapshotOutcome::Unavailable;
    };
    job.await.unwrap_or(BodySnapshotOutcome::Unavailable)
}

/// Inspect the verified content-digest cache on the `read_snapshot_jobs` worker
/// immediately after `OpenedFile::finalize_unlocked` computed `verified`.
/// Skips re-hashing `source` when the handle stamp is unchanged outside the
/// coarse clock tick window, avoiding a redundant full-file read on warm hits.
pub(super) fn warm_cached_file_encoding(
    config: &AppConfig,
    source: &mut std::fs::File,
    verified: &VerifiedContent,
    encoding: EncodingType,
) -> EncodedLookup {
    let Ok(current) = HandleStamp::from_open_file(source) else {
        return EncodedLookup::SourceMutated;
    };
    if !current.same_data_metadata(&verified.stamp) {
        return EncodedLookup::SourceMutated;
    }
    let cache_key = config.cache_key(verified.hash, encoding);
    let entry = {
        let Ok(cache) = config.cache_fs.read() else {
            return EncodedLookup::Miss;
        };
        match cache.get(&cache_key) {
            Some(((path, true, expected_size, etag), atime)) => {
                atime.store(precise_time_ns(), AtomicOrdering::Relaxed);
                Some(Some((path.clone(), *expected_size, etag.clone())))
            }
            Some(((_, false, ..), atime))
                if precise_time_ns().saturating_sub(atime.load(AtomicOrdering::Relaxed))
                    <= crate::config::NEGATIVE_CACHE_TTL_NS =>
            {
                Some(None)
            }
            Some(((_, false, ..), _)) | None => None,
        }
    };
    let Some(entry) = entry else {
        return EncodedLookup::Miss;
    };
    if (current != verified.stamp || verified.stamp.is_within_coarse_window())
        && !verified.matches_open_file(source)
    {
        return EncodedLookup::SourceMutated;
    }
    match entry {
        Some((path, expected_size, etag)) => {
            if let Some(encoded) = EncodedFile::open_cached(&path, expected_size, etag) {
                EncodedLookup::Hit(encoded)
            } else {
                EncodedLookup::Miss
            }
        }
        None => EncodedLookup::Negative,
    }
}

/// Run cold file compression exclusively on the bounded, shutdown-drained `encode_jobs` pool.
pub(super) async fn cold_encoded_file_job(
    config: &Arc<AppConfig>,
    source: &tokio::fs::File,
    path: &Path,
    verified: &VerifiedContent,
    encoding: EncodingType,
    remote: &str,
) -> EncodedOutcome {
    let Ok(cloned) = source.try_clone().await else {
        config.metrics.record_encoded_cache_fs_miss();
        return EncodedOutcome::NotEncoded;
    };
    let mut std_source = cloned.into_std().await;
    let work_config = config.clone();
    let path = path.to_path_buf();
    let verified = verified.clone();
    let remote = remote.to_owned();
    let Some(job) = config
        .spawn_encode(move || {
            try_encoded_file(
                &work_config,
                &mut std_source,
                &path,
                &verified,
                encoding,
                &remote,
            )
        })
        .await
    else {
        config.metrics.record_encoded_cache_fs_miss();
        return EncodedOutcome::NotEncoded;
    };
    job.await.unwrap_or(EncodedOutcome::NotEncoded)
}

fn try_encoded_file(
    config: &AppConfig,
    source: &mut std::fs::File,
    req_p: &Path,
    verified: &VerifiedContent,
    encoding: EncodingType,
    remote: &str,
) -> EncodedOutcome {
    let Ok(entry_stamp) = HandleStamp::from_open_file(source) else {
        config.metrics.record_encoded_cache_fs_miss();
        return EncodedOutcome::NotEncoded;
    };
    if !entry_stamp.same_data_metadata(&verified.stamp) {
        config.metrics.record_encoded_cache_fs_miss();
        return EncodedOutcome::SourceMutated;
    }

    let spec = config.encoding_spec(encoding);
    let cache_key = (verified.hash, spec);
    // Fixed stripes bound coordination metadata while coalescing identical work.
    let Ok(_generation) = config.encoding_gates[verified.hash.as_bytes()[0] as usize % 64].lock()
    else {
        config.metrics.record_encoded_cache_fs_miss();
        return EncodedOutcome::NotEncoded;
    };

    let Ok(gated_stamp) = HandleStamp::from_open_file(source) else {
        config.metrics.record_encoded_cache_fs_miss();
        return EncodedOutcome::NotEncoded;
    };
    if !gated_stamp.same_data_metadata(&verified.stamp) {
        config.metrics.record_encoded_cache_fs_miss();
        return EncodedOutcome::SourceMutated;
    }

    let cached_entry = {
        let Ok(cache) = config.cache_fs.read() else {
            config.metrics.record_encoded_cache_fs_miss();
            return EncodedOutcome::NotEncoded;
        };
        match cache.get(&cache_key) {
            Some(((path, true, expected_size, etag), atime)) => {
                atime.store(precise_time_ns(), AtomicOrdering::Relaxed);
                Some(Some((path.clone(), *expected_size, etag.clone())))
            }
            Some(((_, false, ..), atime))
                if precise_time_ns().saturating_sub(atime.load(AtomicOrdering::Relaxed))
                    <= crate::config::NEGATIVE_CACHE_TTL_NS =>
            {
                Some(None)
            }
            Some(((_, false, ..), _)) | None => None,
        }
    };
    if let Some(entry) = cached_entry {
        if !verified.matches_open_file(source) {
            config.metrics.record_encoded_cache_fs_miss();
            return EncodedOutcome::SourceMutated;
        }
        match entry {
            Some((path, expected_size, etag)) => {
                if let Some(encoded) = EncodedFile::open_cached(&path, expected_size, etag) {
                    config.metrics.record_encoded_cache_fs_hit();
                    return EncodedOutcome::Encoded(encoded);
                }
            }
            None => {
                config.metrics.record_encoded_cache_fs_negative_hit();
                return EncodedOutcome::NotEncoded;
            }
        }
    }

    config.metrics.record_encoded_cache_fs_miss();

    // Encode the file
    config.create_temp_dir(&config.encoded_temp_dir);
    let Some((_, temp_dir)) = config.encoded_temp_dir.as_ref() else {
        return EncodedOutcome::NotEncoded;
    };
    static NEXT_ENCODING: AtomicU64 = AtomicU64::new(0);
    let sequence = NEXT_ENCODING.fetch_add(1, AtomicOrdering::Relaxed);
    let mut resp_p = temp_dir.join(format!(
        "{}-{}-{}-{sequence}",
        cache_key.0.to_hex(),
        spec.cache_tag(),
        std::process::id()
    ));

    let ext_str = req_p.extension().and_then(|e| e.to_str()).unwrap_or("");
    let enc_ext = encoding_extension(encoding);
    if ext_str.is_empty() {
        resp_p.set_extension(enc_ext);
    } else {
        resp_p.set_extension(format!("{}.{}", ext_str, enc_ext));
    }

    let pending = PendingEncoding::new(resp_p.with_extension(format!("{}.partial", enc_ext)));
    let Ok(pre_stamp) = HandleStamp::from_open_file(source) else {
        return EncodedOutcome::NotEncoded;
    };
    if !pre_stamp.same_data_metadata(&verified.stamp) {
        return EncodedOutcome::SourceMutated;
    }

    if let Ok(stats) = encode_verified_open_file(source, req_p, pending.path(), spec) {
        let Ok(post_stamp) = HandleStamp::from_open_file(source) else {
            return EncodedOutcome::SourceMutated;
        };
        if stats.source_len != verified.len
            || stats.source_hash != verified.hash
            || !pre_stamp.same_file_identity(&verified.stamp)
            || !post_stamp.same_file_identity(&verified.stamp)
            || !pre_stamp.same_data_metadata(&post_stamp)
        {
            return EncodedOutcome::SourceMutated;
        }
        if stats.encoded_len == 0 {
            return EncodedOutcome::NotEncoded;
        }

        let gain = (stats.source_len as f64) / (stats.encoded_len as f64);
        if gain < MIN_ENCODING_GAIN || stats.encoded_len > config.encoded_filesystem_limit {
            // Not worth keeping
            config.cache_negative(cache_key);
            return EncodedOutcome::NotEncoded;
        }

        let encoded_etag = format!(
            "v1-{}-{}",
            encoding_name(encoding),
            stats.encoded_hash.to_hex()
        );
        if let Some(encoded) =
            finalize_encoded_file(config, cache_key, pending, resp_p, encoded_etag)
        {
            log_msg(
                config.log,
                &format!(
                    "{} encoded as {} for {:.1}% ratio",
                    remote,
                    encoding_name(encoding),
                    gain * 100.0
                ),
            );
            return EncodedOutcome::Encoded(encoded);
        }
    }

    log_msg(
        config.log,
        &format!(
            "{} failed to encode as {}, sending identity",
            remote,
            encoding_name(encoding)
        ),
    );
    EncodedOutcome::NotEncoded
}

trait EncodedFinalizeOps {
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::rename(from, to)
    }

    fn open(&self, path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::File::open(path)
    }

    fn metadata_len(&self, file: &std::fs::File) -> std::io::Result<u64> {
        Ok(file.metadata()?.len())
    }

    fn admit_cache(
        &self,
        config: &AppConfig,
        cache_key: crate::config::CacheKey,
        path: PathBuf,
        length: u64,
        etag: String,
    ) -> bool {
        config.cache_file_with_etag(cache_key, path, length, etag)
    }
}

struct RealEncodedFinalizeOps;

impl EncodedFinalizeOps for RealEncodedFinalizeOps {}

fn finalize_encoded_file(
    config: &AppConfig,
    cache_key: crate::config::CacheKey,
    pending: PendingEncoding,
    final_path: PathBuf,
    etag: String,
) -> Option<EncodedFile> {
    #[cfg(test)]
    if let Some(ops) = encoding_cleanup_tests::fault_ops_for(config) {
        return finalize_encoded_file_with(config, cache_key, pending, final_path, etag, &ops);
    }
    finalize_encoded_file_with(
        config,
        cache_key,
        pending,
        final_path,
        etag,
        &RealEncodedFinalizeOps,
    )
}

fn finalize_encoded_file_with<O: EncodedFinalizeOps>(
    config: &AppConfig,
    cache_key: crate::config::CacheKey,
    pending: PendingEncoding,
    final_path: PathBuf,
    etag: String,
    ops: &O,
) -> Option<EncodedFile> {
    // Declare `pending` before `encoded` so reverse local drop order always closes
    // the opened file handle before `PendingEncoding::drop` unlinks `final_path`.
    let mut pending = pending;
    pending.promote_to(&final_path, ops).ok()?;
    let encoded = EncodedFile::open_with(&final_path, etag, ops)?;
    if !ops.admit_cache(
        config,
        cache_key,
        final_path,
        encoded.length,
        encoded.etag.clone(),
    ) {
        drop(encoded);
        return None;
    }
    pending.disarm();
    Some(encoded)
}

/// Opening before releasing the job keeps the representation alive across eviction.
pub(super) struct EncodedFile {
    file: std::fs::File,
    pub(super) length: u64,
    pub(super) etag: String,
}

impl EncodedFile {
    fn open_cached(path: &Path, expected_length: u64, etag: String) -> Option<Self> {
        let encoded = Self::open_with(path, etag, &RealEncodedFinalizeOps)?;
        (encoded.length == expected_length).then_some(encoded)
    }

    fn open_with<O: EncodedFinalizeOps>(path: &Path, etag: String, ops: &O) -> Option<Self> {
        let file = ops.open(path).ok()?;
        let length = ops.metadata_len(&file).ok()?;
        Some(Self { file, length, etag })
    }
}

struct PendingEncoding(Option<PathBuf>);

impl PendingEncoding {
    fn new(partial_path: PathBuf) -> Self {
        Self(Some(partial_path))
    }

    fn path(&self) -> &Path {
        self.0
            .as_deref()
            .expect("pending encoding path remains armed until cache admission")
    }

    fn promote_to<O: EncodedFinalizeOps>(
        &mut self,
        final_path: &Path,
        ops: &O,
    ) -> std::io::Result<()> {
        ops.rename(self.path(), final_path)?;
        self.0 = Some(final_path.to_path_buf());
        Ok(())
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for PendingEncoding {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
#[path = "encoding_cleanup_tests.rs"]
mod encoding_cleanup_tests;

enum RangeBodySource {
    Snapshot(VerifiedBodySnapshot),
    MutableFile(tokio::fs::File),
}

struct RangeRepresentation<'a> {
    path: &'a Path,
    mime_type: &'a str,
    flen: u64,
    modified: ::time::OffsetDateTime,
    quoted_etag: Option<&'a str>,
}

fn range_not_satisfiable(res: &mut Response, flen: u64) {
    res.status_code(StatusCode::RANGE_NOT_SATISFIABLE);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_RANGE,
        format!("bytes */{flen}").parse().unwrap(),
    );
}

async fn handle_get_file_range(
    req: &mut Request,
    res: &mut Response,
    config: &AppConfig,
    source: RangeBodySource,
    representation: RangeRepresentation<'_>,
    range_str: &str,
) {
    let RangeRepresentation {
        path: req_p,
        mime_type,
        flen,
        modified,
        quoted_etag,
    } = representation;
    let remote = req.remote_addr().to_string();

    let Some((from, to)) = parse_byte_range(range_str, flen) else {
        range_not_satisfiable(res, flen);
        return;
    };

    log_msg(
        config.log,
        &format!(
            "{} was served byte range {}-{} of file {} as {}",
            remote,
            from,
            to,
            req_p.display(),
            mime_type
        ),
    );

    let content_len = to - from + 1;
    let mut reservation = None;
    let positioned_stream = match source {
        RangeBodySource::Snapshot(VerifiedBodySnapshot::Inline(bytes)) => {
            Err(bytes.slice(from as usize..=to as usize))
        }
        RangeBodySource::Snapshot(VerifiedBodySnapshot::TempFile(snap_file)) => {
            // Only the requested span was written, starting at offset zero.
            reservation = Some(snap_file.reservation);
            Ok(tokio::fs::File::from_std(snap_file.file))
        }
        RangeBodySource::MutableFile(mut file) => {
            debug_assert!(quoted_etag.is_none());
            if file.seek(std::io::SeekFrom::Start(from)).await.is_err() {
                res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
                return;
            }
            Ok(file)
        }
    };

    res.status_code(StatusCode::PARTIAL_CONTENT);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_TYPE,
        mime_type.parse().unwrap(),
    );
    apply_hosted_file_security_headers(res, config, mime_type);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_RANGE,
        format!("bytes {}-{}/{}", from, to, flen).parse().unwrap(),
    );
    res.headers_mut().insert(
        salvo::http::header::CONTENT_LENGTH,
        content_len.to_string().parse().unwrap(),
    );
    if let Some(tag) = quoted_etag {
        res.headers_mut()
            .insert(salvo::http::header::ETAG, tag.parse().unwrap());
    }
    res.headers_mut().insert(
        salvo::http::header::LAST_MODIFIED,
        format_http_date(modified).parse().unwrap(),
    );
    res.headers_mut()
        .insert(salvo::http::header::ACCEPT_RANGES, "bytes".parse().unwrap());
    res.headers_mut()
        .insert(salvo::http::header::SERVER, USER_AGENT.parse().unwrap());
    match positioned_stream {
        Err(slice) => {
            let mut sender = res.channel();
            tokio::spawn(async move {
                let _ = sender.send_data(slice).await;
            });
        }
        Ok(stream_source) => {
            stream_file(res, stream_source, content_len, reservation);
        }
    }
}

/// Normalize one byte range before doing arithmetic or allocating buffers.
pub(crate) fn parse_byte_range(header: &str, length: u64) -> Option<(u64, u64)> {
    if length == 0 {
        return None;
    }
    let spec = header.strip_prefix("bytes=")?;
    let (first, last) = spec.split_once('-')?;
    if first.is_empty() {
        let suffix = last.parse::<u64>().ok()?;
        (suffix != 0).then(|| (length.saturating_sub(suffix), length - 1))
    } else {
        let start = first.parse::<u64>().ok()?;
        let end = if last.is_empty() {
            length - 1
        } else {
            last.parse::<u64>().ok()?.min(length - 1)
        };
        (start < length && start <= end).then_some((start, end))
    }
}

/// The channel has backpressure; a request retains at most a small file chunk.
fn stream_file(
    res: &mut Response,
    mut file: tokio::fs::File,
    mut remaining: u64,
    reservation: Option<tokio::sync::OwnedSemaphorePermit>,
) {
    let mut sender = res.channel();
    tokio::spawn(async move {
        let _reservation = reservation;
        while remaining != 0 && !sender.is_closed() {
            let mut chunk = vec![0; remaining.min(64 * 1024) as usize];
            match file.read(&mut chunk).await {
                Ok(0) => {
                    sender.send_error(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "file shortened during transfer",
                    ));
                    break;
                }
                Ok(count) => {
                    chunk.truncate(count);
                    remaining -= count as u64;
                    if sender.send_data(chunk).await.is_err() {
                        break;
                    }
                }
                Err(error) => {
                    sender.send_error(error);
                    break;
                }
            }
        }
    });
}

fn handle_get_dir(
    req: &mut Request,
    res: &mut Response,
    config: &AppConfig,
    guard: tokio::sync::OwnedMutexGuard<()>,
) {
    if let Some(response) = crate::hoops::auth::check_auth_path(req, config, req.uri().path()) {
        *res = response;
        return;
    }
    let url = req.uri().path().to_owned();
    let Ok(decoded) = percent_encoding::percent_decode_str(&url).decode_utf8() else {
        handle_invalid_url(req, res, config);
        return;
    };
    let segments: Vec<_> = url.split('/').filter(|s| !s.is_empty()).collect();
    let (path, symlink, invalid) = resolve_path(
        &config.hosted_directory.1,
        &segments,
        config.follow_symlinks,
    );
    if invalid {
        handle_invalid_url(req, res, config);
        return;
    }
    if !path.is_dir() || config.is_symlink_denied(symlink, &path) || !config.generate_listings {
        handle_nonexistent_get(req, res, config, &path, &decoded);
        return;
    }
    handle_dir_listing(req, res, config, &path, &decoded, guard);
}

fn handle_dir_listing(
    req: &mut Request,
    res: &mut Response,
    config: &AppConfig,
    req_p: &Path,
    url_path: &str,
    guard: tokio::sync::OwnedMutexGuard<()>,
) {
    let remote = req.remote_addr().to_string();
    // Empty URL segments are ignored during filesystem resolution. Use that
    // same hierarchy for navigation, without decoding filesystem names again.
    let normalized = format!(
        "/{}",
        url_path
            .split('/')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("/")
    );
    let is_root = normalized == "/";
    let mut relpath_escaped = escape_listing_href(&normalized);
    if relpath_escaped.as_bytes().last() != Some(&b'/') {
        relpath_escaped.to_mut().push('/');
    }
    let show_file_management_controls = config.writes_temp_dir.is_some();

    log_msg(
        config.log,
        &format!(
            "{} was served directory listing for {}",
            remote,
            req_p.display()
        ),
    );

    let parent_modified = (!is_root).then(|| file_time_modified_p(req_p.parent().unwrap_or(req_p)));
    let parent_f = |out: &mut Vec<u8>| {
        if !is_root {
            let parent_href = parent_directory_href(&relpath_escaped);
            let modified = parent_modified.unwrap();
            let _ = write!(
                out,
                "<tr id=\"..\"><td><a href=\"{parent_href}\" tabindex=\"-1\" class=\"back_arrow_icon\"></a></td> <td><a \
                 href=\"{parent_href}\">Parent directory</a></td> <td><a href=\"{parent_href}\" tabindex=\"-1\"><time ms={}>{}</time></a></td> \
                 <td><a href=\"{parent_href}\" tabindex=\"-1\">&nbsp;</a></td> <td><a href=\"{parent_href}\" tabindex=\"-1\">&nbsp;</a></td></tr>",
                timestamp_millis(modified),
                format_datetime(modified),
            );
        }
    };

    let entries = match crate::util::metadata::directory_entries(req_p) {
        Ok(entries) => entries,
        Err(error) => {
            res.status_code(if error.kind() == std::io::ErrorKind::FileTooLarge {
                StatusCode::INSUFFICIENT_STORAGE
            } else {
                StatusCode::FORBIDDEN
            });
            return;
        }
    };
    let entries = snapshot_listing(config, entries);
    // No filesystem access during sorting, rendering or compression.
    drop(guard);
    let rows = match directory_listing_rows(
        config,
        entries,
        &relpath_escaped,
        show_file_management_controls,
        crate::util::metadata::MAX_METADATA_BYTES,
    ) {
        Ok(rows) => rows,
        Err(_) => {
            res.status_code(StatusCode::INSUFFICIENT_STORAGE);
            return;
        }
    };
    let list_f = |out: &mut Vec<u8>| out.extend_from_slice(&rows);
    let display_path = format_listing_display_path(&normalized, is_root);

    let body = directory_listing_html(
        display_path.as_str(),
        if show_file_management_controls {
            concat!(
                r#"<style>"#,
                include_str!(concat!(env!("OUT_DIR"), "/assets/upload.css")),
                r#"</style>"#,
                r#"<script>"#,
                include_str!(concat!(env!("OUT_DIR"), "/assets/upload.js"))
            )
        } else {
            ""
        },
        if show_file_management_controls {
            include_str!(concat!(env!("OUT_DIR"), "/assets/manage_desktop.js"))
        } else {
            ""
        },
        if show_file_management_controls {
            concat!(
                include_str!(concat!(env!("OUT_DIR"), "/assets/manage.js")),
                r#"</script>"#
            )
        } else {
            ""
        },
        parent_f,
        list_f,
        if show_file_management_controls {
            "<hr /><p>Upload via drag&drop, paste, or <input type=\"file\" multiple />.</p>"
        } else {
            ""
        },
        if show_file_management_controls {
            "<th>Manage</th>"
        } else {
            ""
        },
        if show_file_management_controls && config.webdav >= WebDavLevel::MkColMoveOnly {
            "<tr id='new\"directory'><td><a tabindex=\"-1\" href class=\"new_dir_icon\"></a></td><td colspan=3><a href>Create directory</a></td><td><a tabindex=\"-1\" href>&nbsp;</a></td></tr>"
        } else {
            ""
        },
        if config.archives {
            concat!(
                "<hr /><form method=post enctype=text/plain><p>Archive as ",
                include_str!(concat!(
                    env!("OUT_DIR"),
                    "/assets/directory_listing_achive_inputs.html"
                )),
                ".</p></form>"
            )
        } else {
            ""
        },
    );

    // Include the template and controls in the same complete-response budget.
    if body.len() > crate::util::metadata::MAX_METADATA_BYTES {
        res.status_code(StatusCode::INSUFFICIENT_STORAGE);
        return;
    }

    // Try encoding the generated response
    let encoded_body = try_encode_generated_response(req, config, &body);

    res.status_code(StatusCode::OK);
    res.headers_mut().insert(
        salvo::http::header::CONTENT_TYPE,
        "text/html; charset=utf-8".parse().unwrap(),
    );
    res.headers_mut()
        .insert(salvo::http::header::SERVER, USER_AGENT.parse().unwrap());

    if let Some((enc_data, enc_type)) = encoded_body {
        res.headers_mut().insert(
            salvo::http::header::CONTENT_ENCODING,
            encoding_name(enc_type).parse().unwrap(),
        );
        res.write_body(enc_data).ok();
    } else {
        res.write_body(body.into_bytes()).ok();
    }
}

fn escape_listing_href(s: &str) -> std::borrow::Cow<'_, str> {
    let needs_escape = |b: u8| {
        matches!(
            b,
            b'%' | b'&' | b'#' | b'?' | b'[' | b']' | b'"' | b'<' | b'>' | 0x00..=0x1f | 0x7f
        )
    };
    let replacements = s.bytes().filter(|&b| needs_escape(b)).count();
    if replacements == 0 {
        return std::borrow::Cow::Borrowed(s);
    }
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len() + replacements * 2);
    for ch in s.chars() {
        if ch.is_ascii() && needs_escape(ch as u8) {
            let _ = write!(out, "%{:02X}", ch as u8);
        } else {
            out.push(ch);
        }
    }
    std::borrow::Cow::Owned(out)
}

fn escape_listing_row_id(fname: &str) -> String {
    let mut out = String::with_capacity(fname.len());
    for ch in fname.chars() {
        match ch {
            '"' => out.push('_'),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn parent_directory_href(relpath_escaped: &str) -> &str {
    let trimmed = relpath_escaped.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[..=idx],
        None => "/",
    }
}

fn format_listing_display_path(normalized: &str, is_root: bool) -> String {
    let raw = &normalized[!is_root as usize..];
    let mut escaped = String::with_capacity(raw.len() + usize::from(!is_root) + 8);
    for ch in raw.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            _ => escaped.push(ch),
        }
    }
    if !is_root {
        escaped.push('/');
    }
    escaped
}

struct ListingEntry {
    is_file: bool,
    name: String,
    len: u64,
    modified: ::time::OffsetDateTime,
    icon: &'static str,
}

// Icon and length detection can read file contents or device metadata.
// Capture both while the namespace guard still protects the paths.
fn snapshot_listing(config: &AppConfig, entries: Vec<std::fs::DirEntry>) -> Vec<ListingEntry> {
    entries
        .into_iter()
        .filter_map(|entry| {
            let name = entry.file_name();
            if is_internal_name(&name) {
                return None;
            }
            let path = entry.path();
            let symlink = entry
                .file_type()
                .map(|ft| ft.is_symlink())
                .unwrap_or_else(|_| is_symlink(&path));
            if config.is_symlink_denied(symlink, &path) {
                return None;
            }
            let metadata = path.metadata().ok()?;
            let is_file = is_actually_file(&metadata.file_type(), &path);
            Some(ListingEntry {
                is_file,
                name: name.to_string_lossy().into_owned(),
                len: file_length(&metadata, &path),
                modified: file_time_modified(&metadata),
                icon: file_icon_suffix_with_metadata(&path, &metadata, is_file),
            })
        })
        .collect()
}

fn directory_listing_rows(
    config: &AppConfig,
    mut entries: Vec<ListingEntry>,
    relpath_escaped: &str,
    show_file_management_controls: bool,
    maximum: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = crate::util::metadata::MetadataBuffer::new(maximum);
    entries.sort_by_cached_key(|entry| (entry.is_file, entry.name.to_lowercase()));
    for ListingEntry {
        is_file,
        name: fname,
        len,
        modified,
        icon,
    } in entries
    {
        let size_display = if is_file {
            format!(
                "<abbr title=\"{} B\">{}</abbr>",
                len,
                HumanReadableSize(len)
            )
        } else {
            "&nbsp;".to_string()
        };

        let manage_col = if show_file_management_controls {
            let mut s = String::from(
                "<td><a href class=\"delete_file_icon\" onclick=\"delete_onclick(arguments[0])\">Delete</a>",
            );
            if config.webdav >= WebDavLevel::MkColMoveOnly {
                s.push_str(" <a href class=\"rename_icon\" onclick=\"rename_onclick(arguments[0])\">Rename</a>");
            }
            s.push_str("</td>");
            s
        } else {
            String::new()
        };

        let escaped_fname = encode_tail_if_trimmed(escape_listing_href(&fname));
        let escaped_row_id = escape_listing_row_id(&fname);

        writeln!(
            &mut out,
            "<tr id=\"{}\"><td><a href=\"{}{}\" tabindex=\"-1\" class=\"{}{}_icon\"></a></td> <td><a \
             href=\"{}{}\">{}{}</a></td> <td><a href=\"{}{}\" tabindex=\"-1\"><time ms={}>{}</time></a></td> \
             <td><a href=\"{}{}\" tabindex=\"-1\">{}</a></td> {}</tr>",
            escaped_row_id,
            relpath_escaped,
            escaped_fname,
            if is_file { "file" } else { "dir" },
            icon,
            relpath_escaped,
            escaped_fname,
            NoHtmlLiteral(&fname),
            if is_file { "" } else { "/" },
            relpath_escaped,
            escaped_fname,
            timestamp_millis(modified),
            format_datetime(modified),
            relpath_escaped,
            escaped_fname,
            size_display,
            manage_col,
        )?;
    }
    Ok(out.into_bytes())
}

#[cfg(test)]
mod listing_budget_tests {
    use salvo::test::{ResponseExt, TestClient};

    use super::*;
    use crate::test_support::{TestDir, config};

    #[test]
    fn listing_display_path_escapes_html_and_parent_href_slices_safely() {
        assert_eq!(format_listing_display_path("/", true), "/");
        assert_eq!(format_listing_display_path("/folder", false), "folder/");
        assert_eq!(format_listing_display_path("/a/b", false), "a/b/");
        assert_eq!(
            format_listing_display_path(
                "/<script>alert('xss')</script>/\" onload=\"alert(1)&foo",
                false,
            ),
            "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;/&quot; onload=&quot;alert(1)&amp;foo/"
        );

        assert_eq!(parent_directory_href("/"), "/");
        assert_eq!(parent_directory_href("/a/"), "/");
        assert_eq!(parent_directory_href("/a/b/"), "/a/");
        assert_eq!(parent_directory_href("/a/b/c/"), "/a/b/");
        assert_eq!(parent_directory_href("/a%2520b/child/"), "/a%2520b/");

        let relpath = escape_listing_href("/<img src=x onerror=\"alert(1)\">/\x07");
        assert_eq!(relpath, "/%3Cimg src=x onerror=%22alert(1)%22%3E/%07");
        assert!(!relpath.contains('<') && !relpath.contains('>'));

        let dir = TestDir::new();
        let cfg = config(dir.path(), &[]);
        let entries = vec![ListingEntry {
            is_file: true,
            name: "<img src=x onerror=\"alert(1)\">&'file.txt".to_string(),
            len: 2,
            modified: ::time::OffsetDateTime::UNIX_EPOCH,
            icon: "_text",
        }];
        let rendered_rows = String::from_utf8(
            directory_listing_rows(&cfg, entries, &format!("{relpath}/"), false, 8192).unwrap(),
        )
        .unwrap();
        assert!(!rendered_rows.contains("<img"), "{rendered_rows}");
        assert!(
            rendered_rows
                .contains("id=\"&lt;img src=x onerror=_alert(1)_&gt;&amp;&#x27;file.txt\"")
        );
        assert!(rendered_rows.contains("%3Cimg src=x onerror=%22alert(1)%22%3E%26'file.txt"));
        assert_eq!(
            escape_listing_href("/dir&amp;sub/a&amp;b&copy;c.txt"),
            "/dir%26amp;sub/a%26amp;b%26copy;c.txt"
        );
    }

    #[test]
    fn listing_rows_use_only_snapshot_data_after_namespace_changes() {
        let dir = TestDir::new();
        let path = dir.path().join("file.unknownext");
        std::fs::write(&path, b"plain").unwrap();
        let config = config(dir.path(), &[]);
        let entries = snapshot_listing(
            &config,
            crate::util::metadata::directory_entries(dir.path()).unwrap(),
        );
        std::fs::remove_file(path).unwrap();
        let rows =
            String::from_utf8(directory_listing_rows(&config, entries, "/", false, 4096).unwrap())
                .unwrap();
        assert!(rows.contains("file_text_icon"));
        assert!(rows.contains("file.unknownext"));
        assert!(rows.contains("5 B"));
    }

    #[test]
    fn html_rows_stop_at_the_output_budget_without_losing_escaping() {
        let directory = TestDir::new();
        std::fs::write(directory.path().join("a&b.txt"), b"content").unwrap();
        let config = config(directory.path(), &[]);
        let rows = directory_listing_rows(
            &config,
            snapshot_listing(
                &config,
                crate::util::metadata::directory_entries(directory.path()).unwrap(),
            ),
            "/",
            false,
            4096,
        )
        .unwrap();
        assert!(std::str::from_utf8(&rows).unwrap().contains("a&amp;b.txt"));
        assert_eq!(
            directory_listing_rows(
                &config,
                snapshot_listing(
                    &config,
                    crate::util::metadata::directory_entries(directory.path()).unwrap()
                ),
                "/",
                false,
                rows.len() - 1,
            )
            .unwrap_err()
            .kind(),
            std::io::ErrorKind::FileTooLarge
        );
    }

    #[tokio::test]
    async fn wide_html_listings_reject_before_encoding_or_rendering_partial_rows() {
        let directory = TestDir::new();
        for index in 0..=crate::util::metadata::MAX_METADATA_ENTRIES {
            std::fs::File::create(directory.path().join(format!("entry-{index}.txt"))).unwrap();
        }
        let service = Service::new(crate::build_router(config(directory.path(), &[])));
        let mut response = TestClient::get("http://localhost/")
            .add_header("Accept", "text/html", true)
            .add_header("Accept-Encoding", "gzip", true)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::INSUFFICIENT_STORAGE));
        assert!(!response.headers().contains_key("content-encoding"));
        let body = response.take_bytes(None).await.unwrap();
        assert!(body.len() < 4096);
        assert!(!String::from_utf8_lossy(&body).contains("entry-0.txt"));
    }
}

fn try_encode_generated_response(
    req: &mut Request,
    config: &AppConfig,
    body: &str,
) -> Option<(Vec<u8>, EncodingType)> {
    let accept_enc = request_accept_encoding(req)?;

    let encoding = response_encoding(&accept_enc)?;
    let spec = config.encoding_spec(encoding);
    let hash = blake3::hash(body.as_bytes());
    let cache_key = (hash, spec);
    // Fixed stripes bound coordination metadata while coalescing identical work.
    let _generation = config.encoding_gates[hash.as_bytes()[0] as usize % 64]
        .lock()
        .ok()?;

    // Check gen cache
    {
        if let Ok(cache) = config.cache_gen.read()
            && let Some((enc_resp, atime)) = cache.get(&cache_key)
        {
            atime.store(precise_time_ns(), AtomicOrdering::Relaxed);
            config.metrics.record_encoded_cache_gen_hit();
            return Some((enc_resp.clone(), encoding));
        }
    }

    config.metrics.record_encoded_cache_gen_miss();
    // Encode
    let enc_resp = encode_str_with_spec(body, spec)?;

    config.cache_generated(cache_key, &enc_resp);

    Some((enc_resp, encoding))
}

#[cfg(test)]
mod range_tests {
    use salvo::prelude::*;
    use salvo::test::{ResponseExt, TestClient};

    use super::parse_byte_range;

    #[test]
    fn normalizes_ranges_without_overflow() {
        for (header, expected) in [
            ("bytes=0-8", Some((0, 5))),
            ("bytes=-20", Some((0, 5))),
            ("bytes=1-", Some((1, 5))),
            ("bytes=0-18446744073709551615", Some((0, 5))),
            ("bytes=18446744073709551615-", None),
            ("bytes=5-1", None),
            ("bytes=10-", None),
            ("bytes=-0", None),
            ("bytes=0-1,2-3", None),
            ("bytes=0-18446744073709551616", None),
        ] {
            assert_eq!(parse_byte_range(header, 6), expected, "{header}");
        }
        assert_eq!(parse_byte_range("bytes=0-", 0), None);
    }

    #[tokio::test]
    async fn range_responses_match_normalized_file_bytes() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("data.txt"), b"abcdef").unwrap();
        std::fs::write(dir.path().join("empty.txt"), b"").unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &[],
        )));
        for header in ["bytes=0-8", "bytes=-20", "bytes=0-18446744073709551615"] {
            let mut response = TestClient::get("http://localhost/data.txt")
                .add_header("Range", header, true)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::PARTIAL_CONTENT));
            assert_eq!(response.headers()["content-range"], "bytes 0-5/6");
            assert_eq!(response.headers()["content-length"], "6");
            assert!(response.body.is_channel());
            assert_eq!(response.take_bytes(None).await.unwrap(), "abcdef");
        }
        for path in ["data.txt", "empty.txt"] {
            let response = TestClient::get(format!("http://localhost/{path}"))
                .add_header("Range", "bytes=10-", true)
                .send(&service)
                .await;
            assert_eq!(
                response.status_code,
                Some(StatusCode::RANGE_NOT_SATISFIABLE)
            );
            assert!(response.headers().contains_key("content-range"));
        }
    }

    #[tokio::test]
    async fn large_download_uses_a_channel_and_preserves_contents() {
        let dir = crate::test_support::TestDir::new();
        let data = vec![42; 3 * 1024 * 1024 + 7];
        std::fs::write(dir.path().join("data.bin"), &data).unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &["-e"],
        )));
        let mut response = TestClient::get("http://localhost/data.bin")
            .send(&service)
            .await;
        assert!(response.body.is_channel());
        assert_eq!(response.take_bytes(None).await.unwrap().as_ref(), data);
    }

    #[test]
    fn concurrent_cold_encodings_publish_one_complete_file() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.path().join("data.txt");
        let data = b"compressible fixture\n".repeat(20_000);
        std::fs::write(&path, &data).unwrap();
        let config = crate::test_support::config(dir.path(), &[]);
        let barrier = std::sync::Barrier::new(12);
        std::thread::scope(|scope| {
            let mut tasks = Vec::new();
            for _ in 0..12 {
                tasks.push(scope.spawn(|| {
                    barrier.wait();
                    let mut file = std::fs::File::open(&path).unwrap();
                    let meta = file.metadata().unwrap();
                    let crate::util::ContentVersion::Verified(verified) =
                        crate::util::ContentVersion::from_open_file(&mut file, &meta).unwrap()
                    else {
                        panic!("expected verified file");
                    };
                    let super::EncodedOutcome::Encoded(encoded) = super::try_encoded_file(
                        &config,
                        &mut file,
                        &path,
                        &verified,
                        crate::config::EncodingType::Gzip,
                        "test",
                    ) else {
                        panic!("expected encoded file");
                    };
                    encoded
                }));
            }
            for task in tasks {
                let compressed = task.join().unwrap();
                let mut decoded = Vec::new();
                std::io::Read::read_to_end(
                    &mut flate2::read::GzDecoder::new(compressed.file),
                    &mut decoded,
                )
                .unwrap();
                assert_eq!(decoded, data);
            }
        });
        let cache = config.cache_fs.read().unwrap();
        assert_eq!(cache.len(), 1);
        let ((cached_path, _, size, _), _) = cache.values().next().unwrap();
        assert_eq!(
            config
                .cache_fs_size
                .load(std::sync::atomic::Ordering::Relaxed),
            *size
        );
        assert_eq!(std::fs::metadata(cached_path).unwrap().len(), *size);
        assert_eq!(
            std::fs::read_dir(&config.encoded_temp_dir.as_ref().unwrap().1)
                .unwrap()
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn plain_files_stay_available_when_expensive_jobs_are_busy() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("data.txt"), b"available").unwrap();
        let config = crate::test_support::config(dir.path(), &["-A"]);
        let permits = config
            .blocking_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let service = Service::new(crate::build_router(config.clone()));
        let mut response = TestClient::get("http://localhost/data.txt")
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert_eq!(response.take_string().await.unwrap(), "available");
        let response = TestClient::get("http://localhost/").send(&service).await;
        assert_eq!(response.status_code, Some(StatusCode::SERVICE_UNAVAILABLE));
        let mut response = TestClient::get("http://localhost/")
            .add_header("Accept", "application/x-tar", true)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert!(!response.take_bytes(None).await.unwrap().is_empty());
        let archive_permits = config
            .archive_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let response = TestClient::get("http://localhost/")
            .add_header("Accept", "application/x-tar", true)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::SERVICE_UNAVAILABLE));
        drop(archive_permits);
        drop(permits);
    }

    #[tokio::test]
    async fn listing_sorts_snapshots_and_hides_private_staging_names() {
        let dir = crate::test_support::TestDir::new();
        std::fs::create_dir(dir.path().join("Zdirectory")).unwrap();
        std::fs::write(dir.path().join("afile.txt"), b"visible").unwrap();
        std::fs::write(dir.path().join(".HPIP-UPLOAD-secret"), b"private").unwrap();
        std::fs::create_dir(dir.path().join(".hpip-internal-secret")).unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &[],
        )));
        let mut response = TestClient::get("http://localhost/").send(&service).await;
        let body = response.take_string().await.unwrap();
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert!(body.find("Zdirectory").unwrap() < body.find("afile.txt").unwrap());
        assert!(!body.contains(".HPIP-UPLOAD-secret"));
        assert!(!body.contains(".hpip-internal-secret"));
    }

    #[tokio::test]
    async fn cold_and_cached_compressed_responses_stream() {
        let dir = crate::test_support::TestDir::new();
        let data = "payload ".repeat(10_000);
        std::fs::write(dir.path().join("data.txt"), &data).unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &[],
        )));
        for _ in 0..2 {
            let mut response = TestClient::get("http://localhost/data.txt")
                .add_header("Accept-Encoding", "gzip", true)
                .send(&service)
                .await;
            assert_eq!(response.headers()["content-encoding"], "gzip");
            assert!(response.body.is_channel());
            assert_eq!(response.take_string().await.unwrap(), data);
        }
    }

    #[test]
    fn opened_encoding_survives_cache_eviction() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.path().join("data.txt");
        let data = b"payload ".repeat(10_000);
        std::fs::write(&path, &data).unwrap();
        let config = crate::test_support::config(dir.path(), &["--encoded-filesystem", "4096"]);
        let mut file = std::fs::File::open(&path).unwrap();
        let meta = file.metadata().unwrap();
        let crate::util::ContentVersion::Verified(verified) =
            crate::util::ContentVersion::from_open_file(&mut file, &meta).unwrap()
        else {
            panic!("expected verified file");
        };
        let super::EncodedOutcome::Encoded(encoded) = super::try_encoded_file(
            &config,
            &mut file,
            &path,
            &verified,
            crate::config::EncodingType::Gzip,
            "test",
        ) else {
            panic!("expected encoded file");
        };
        let cached_path = config
            .cache_fs
            .read()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .0
            .0
            .clone();
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, [0; 4096]).unwrap();
        assert!(config.cache_file(
            (
                blake3::hash(b"replacement"),
                crate::config::EncodingType::Gzip
            ),
            replacement,
            4096
        ));
        assert!(!cached_path.exists());
        let mut decoded = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::GzDecoder::new(encoded.file),
            &mut decoded,
        )
        .unwrap();
        assert_eq!(decoded, data);
    }

    #[tokio::test]
    async fn index_and_custom_error_files_also_stream() {
        let dir = crate::test_support::TestDir::new();
        let data = vec![31; 3 * 1024 * 1024];
        std::fs::write(dir.path().join("index.html"), &data).unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &[],
        )));
        let mut response = TestClient::get("http://localhost/").send(&service).await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert!(response.body.is_channel());
        assert_eq!(response.take_bytes(None).await.unwrap().as_ref(), data);

        let fallback = dir.path().join("error.html");
        std::fs::write(&fallback, &data).unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &["--404", fallback.to_str().unwrap()],
        )));
        let mut response = TestClient::get("http://localhost/missing")
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        assert!(response.body.is_channel());
        assert_eq!(response.take_bytes(None).await.unwrap().as_ref(), data);
    }

    #[tokio::test]
    async fn small_identity_files_use_once_bodies_and_encode_saturation_keeps_listings_alive() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("empty.txt"), b"").unwrap();
        std::fs::write(dir.path().join("small.txt"), b"inline payload").unwrap();
        std::fs::write(
            dir.path().join("compressible.txt"),
            "compressible line\n".repeat(400),
        )
        .unwrap();
        let config = crate::test_support::config(dir.path(), &["-w", "-d"]);
        let service = Service::new(crate::build_router(config.clone()));

        for (name, expected) in [
            ("empty.txt", &b""[..]),
            ("small.txt", &b"inline payload"[..]),
        ] {
            let mut response = TestClient::get(format!("http://localhost/{name}"))
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::OK));
            assert!(
                !response.body.is_channel(),
                "{name} should use ResBody::Once"
            );
            assert_eq!(
                response.headers()["content-length"],
                expected.len().to_string()
            );
            assert_eq!(response.take_bytes(None).await.unwrap().as_ref(), expected);
        }

        // Saturating all encode_jobs slots must not starve directory listings, JSON metadata,
        // WebDAV PROPFIND, mutations, or identity fallback GETs.
        let _encodes = config
            .encode_jobs
            .clone()
            .acquire_many_owned(4)
            .await
            .unwrap();
        let listing = TestClient::get("http://localhost/").send(&service).await;
        assert_eq!(listing.status_code, Some(StatusCode::OK));
        let json = TestClient::get("http://localhost/")
            .add_header("Accept", "application/json", true)
            .send(&service)
            .await;
        assert_eq!(json.status_code, Some(StatusCode::OK));
        let propfind =
            salvo::test::RequestBuilder::new("http://localhost/", "PROPFIND".parse().unwrap())
                .add_header("Depth", "1", true)
                .send(&service)
                .await;
        assert_eq!(propfind.status_code, Some(StatusCode::MULTI_STATUS));
        let mkcol = salvo::test::RequestBuilder::new(
            "http://localhost/created-under-encode-load",
            "MKCOL".parse().unwrap(),
        )
        .send(&service)
        .await;
        assert_eq!(mkcol.status_code, Some(StatusCode::CREATED));
        let mut fallback = TestClient::get("http://localhost/compressible.txt")
            .add_header("Accept-Encoding", "br, gzip", true)
            .send(&service)
            .await;
        assert_eq!(fallback.status_code, Some(StatusCode::OK));
        assert!(!fallback.headers().contains_key("content-encoding"));
        assert!(!fallback.body.is_channel());
        assert!(
            fallback
                .take_string()
                .await
                .unwrap()
                .starts_with("compressible line\n")
        );
    }
}

#[cfg(test)]
mod selected_resource_tests {
    #[cfg(unix)]
    use salvo::test::ResponseExt;
    use salvo::test::TestClient;

    use super::*;
    use crate::test_support::{TestDir, config};

    #[tokio::test]
    async fn extension_candidates_cannot_turn_into_unprotected_directory_indexes() {
        let dir = TestDir::new();
        std::fs::create_dir(dir.path().join("asset.html")).unwrap();
        std::fs::write(dir.path().join("asset.html/index.html"), "protected index").unwrap();
        let service = Service::new(crate::build_router(config(
            dir.path(),
            &["-x", "--path-auth", "asset.html/index.html=user:pass"],
        )));
        let response = TestClient::get("http://localhost/asset.html/index.html")
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
        for path in ["/asset/", "/asset"] {
            let response = TestClient::get(format!("http://localhost{path}"))
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND), "{path}");
        }
    }

    #[tokio::test]
    async fn implicit_file_selection_preserves_the_selected_files_authentication() {
        let dir = TestDir::new();
        std::fs::write(dir.path().join("index.html"), "index contents").unwrap();
        std::fs::write(dir.path().join("asset.html"), "asset contents").unwrap();
        let service = Service::new(crate::build_router(config(
            dir.path(),
            &[
                "-x",
                "--path-auth",
                "index.html=user:pass",
                "--path-auth",
                "asset.html=user:pass",
            ],
        )));
        for path in ["/", "/asset"] {
            let response = TestClient::get(format!("http://localhost{path}"))
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
            let response = TestClient::get(format!("http://localhost{path}"))
                .basic_auth("user", Some("pass"))
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::OK));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn default_indexes_and_extension_candidates_obey_symlink_policy() {
        let fixture = TestDir::new();
        let hosted = fixture.path().join("served");
        std::fs::create_dir(&hosted).unwrap();
        std::fs::write(fixture.path().join("outside.txt"), "outside").unwrap();
        for name in ["index.html", "asset.html"] {
            std::os::unix::fs::symlink("../outside.txt", hosted.join(name)).unwrap();
        }
        for flags in [&["-l", "-x"][..], &["-l", "-x", "-s"], &["-l", "-x", "-r"]] {
            let service = Service::new(crate::build_router(config(&hosted, flags)));
            for path in ["/", "/asset"] {
                let mut response = TestClient::get(format!("http://localhost{path}"))
                    .send(&service)
                    .await;
                if flags.len() == 2 {
                    assert_eq!(response.status_code, Some(StatusCode::OK));
                    assert_eq!(response.take_string().await.unwrap(), "outside");
                } else {
                    assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
                }
            }
        }
    }
}

#[cfg(test)]
mod snapshot_tests {
    use salvo::test::{ResponseExt, TestClient};

    use super::*;

    #[tokio::test]
    async fn root_and_nested_listing_navigation_use_resolved_components() {
        let dir = crate::test_support::TestDir::new();
        std::fs::write(dir.path().join("root.txt"), "root fixture").unwrap();
        std::fs::create_dir(dir.path().join("folder")).unwrap();
        std::fs::write(dir.path().join("folder/member.txt"), "member fixture").unwrap();
        std::fs::create_dir(dir.path().join("a%20b")).unwrap();
        std::fs::write(dir.path().join("a%20b/member.txt"), "literal percent").unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            dir.path(),
            &["-e"],
        )));
        for (path, root, member_href) in [
            ("/folder/", false, Some("/folder/member.txt")),
            ("/", true, None),
            ("//", true, None),
            ("////", true, None),
            ("/folder", false, Some("/folder/member.txt")),
            ("//folder///", false, Some("/folder/member.txt")),
            ("/a%2520b///", false, Some("/a%2520b/member.txt")),
        ] {
            let mut request = TestClient::get("http://localhost/").build();
            *request.uri_mut() = path.parse().unwrap();
            let mut response = service.handle(request).await;
            assert_eq!(response.status_code, Some(StatusCode::OK), "HTML {path}");
            let html = response.take_string().await.unwrap();
            assert_eq!(html.contains("Parent directory"), !root, "HTML {path}");
            if let Some(href) = member_href {
                assert!(html.contains(&format!("href=\"{href}\"")), "{path}");
            }
            let mut request = TestClient::head("http://localhost/").build();
            *request.uri_mut() = path.parse().unwrap();
            let response = service.handle(request).await;
            assert_eq!(response.status_code, Some(StatusCode::OK), "HEAD {path}");
            let mut request = TestClient::get("http://localhost/")
                .add_header("Accept", "application/json", true)
                .build();
            *request.uri_mut() = path.parse().unwrap();
            let mut response = service.handle(request).await;
            assert_eq!(response.status_code, Some(StatusCode::OK), "JSON {path}");
            let json: serde_json::Value =
                serde_json::from_slice(&response.take_bytes(None).await.unwrap()).unwrap();
            assert_eq!(json["is_root"], root, "JSON {path}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delayed_listing_snapshot_rechecks_the_current_directory_authority() {
        let dir = crate::test_support::TestDir::new();
        for name in ["public", "private"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        std::fs::write(dir.path().join("private/member.txt"), "fixture").unwrap();
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink("public", &alias).unwrap();
        let config =
            crate::test_support::config(dir.path(), &["-l", "--path-auth", "private=user:pass"]);
        let mut request = TestClient::get("http://localhost/alias/").build();
        {
            let _guard = config.mutation_lock.lock().await;
            assert!(matches!(
                select_get_snapshot(&mut request, &config),
                GetSnapshot::Directory
            ));
            std::fs::remove_file(&alias).unwrap();
            std::os::unix::fs::symlink("private", &alias).unwrap();
        }
        let response = tokio::task::spawn_blocking(move || {
            let mut response = Response::new();
            let guard = config.mutation_lock.clone().blocking_lock_owned();
            handle_get_dir(&mut request, &mut response, &config, guard);
            response
        })
        .await
        .unwrap();
        assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
    }

    #[tokio::test]
    async fn full_and_range_headers_and_bytes_use_the_opened_version() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.path().join("data.txt");
        let replacement = dir.path().join("replacement");
        let config = crate::test_support::config(dir.path(), &["-e"]);
        for range in [None, Some("bytes=1-4")] {
            std::fs::write(&path, b"original snapshot").unwrap();
            std::fs::write(
                &replacement,
                b"a longer replacement that must not be mixed into the response",
            )
            .unwrap();
            let mut opened = std::fs::File::open(&path).unwrap();
            let metadata = opened.metadata().unwrap();
            let version = ContentVersion::from_open_file(&mut opened, &metadata).unwrap();
            let tag = version.quoted_strong_etag().unwrap();
            std::fs::rename(&replacement, &path).unwrap();
            let mut request = TestClient::get("http://localhost/data.txt").build();
            if let Some(range) = range {
                request
                    .headers_mut()
                    .insert("range", range.parse().unwrap());
                request
                    .headers_mut()
                    .insert("if-range", tag.parse().unwrap());
            }
            let mut response = Response::new();
            serve_open_file(
                &mut request,
                &mut response,
                &config,
                super::super::read_snapshot::OpenedFile {
                    path: path.clone(),
                    source: opened,
                    metadata,
                    mime: "text/plain".into(),
                    version,
                    body_snapshot: None,
                    mutated_mid_request: false,
                    encoding_candidate: None,
                },
            )
            .await;
            assert_eq!(response.headers()["etag"], tag);
            let expected: &[u8] = if range.is_some() {
                b"rigi"
            } else {
                b"original snapshot"
            };
            assert_eq!(
                response.headers()["content-length"],
                expected.len().to_string()
            );
            assert_eq!(response.take_bytes(None).await.unwrap().as_ref(), expected);
        }
    }

    #[test]
    fn hash_and_compression_share_the_opened_version_after_path_replacement() {
        let dir = crate::test_support::TestDir::new();
        let path = dir.path().join("data.txt");
        let replacement = dir.path().join("replacement");
        let original = b"original fixture ".repeat(10_000);
        std::fs::write(&path, &original).unwrap();
        std::fs::write(&replacement, b"different replacement ".repeat(12_000)).unwrap();
        let mut opened = std::fs::File::open(&path).unwrap();
        let meta = opened.metadata().unwrap();
        let ContentVersion::Verified(verified) =
            ContentVersion::from_open_file(&mut opened, &meta).unwrap()
        else {
            panic!("expected verified file");
        };
        std::fs::rename(&replacement, &path).unwrap();
        let config = crate::test_support::config(dir.path(), &[]);
        let EncodedOutcome::Encoded(encoded) = try_encoded_file(
            &config,
            &mut opened,
            &path,
            &verified,
            EncodingType::Gzip,
            "test",
        ) else {
            panic!("expected encoded file");
        };
        let mut contents = Vec::new();
        std::io::Read::read_to_end(
            &mut flate2::read::GzDecoder::new(encoded.file),
            &mut contents,
        )
        .unwrap();
        assert_eq!(contents, original);
        assert!(
            config
                .cache_fs
                .read()
                .unwrap()
                .contains_key(&config.cache_key(blake3::hash(&original), EncodingType::Gzip))
        );
    }
}
