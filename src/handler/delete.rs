use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use salvo::prelude::*;

use crate::config::AppConfig;
use crate::util::write_conditions::{
    MutationGuard, WriteConditions, entry_is_case_insensitive, expand_path_keys,
    lock_mutation_blocking, mutation_transaction, paths_are_case_insensitive,
};
use crate::util::*;

#[cfg(test)]
fn commit_delete(
    req: &Request,
    config: &Arc<AppConfig>,
    conditions: &WriteConditions,
) -> std::io::Result<Response> {
    commit_delete_with_guard(req, config, conditions, MutationGuard::blocking(config))
}

fn stage_directory_trash_in(
    directory: &std::path::Path,
    path: &std::path::Path,
) -> std::io::Result<PathBuf> {
    static NEXT_DELETE: AtomicU64 = AtomicU64::new(0);
    loop {
        let trash = directory.join(format!(
            ".hpip-internal-delete-{}-{}",
            std::process::id(),
            NEXT_DELETE.fetch_add(1, Ordering::Relaxed)
        ));
        match crate::util::namespace::rename_no_replace(path, &trash) {
            Ok(()) => return Ok(trash),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Stage detached directories at the immovable hosted root whenever possible so
/// no parent rename can move the trash location; fall back to the immediate
/// parent only across mount boundaries or when the hosted root itself is read-only.
fn stage_directory_trash(
    hosted_root: &std::path::Path,
    path: &std::path::Path,
) -> std::io::Result<PathBuf> {
    match stage_directory_trash_in(hosted_root, path) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::CrossesDevices | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            let parent = path
                .parent()
                .ok_or_else(|| std::io::Error::other("directory has no parent"))?;
            if parent == hosted_root {
                return Err(error);
            }
            stage_directory_trash_in(parent, path)
        }
        result => result,
    }
}

fn commit_delete_with_guard(
    req: &Request,
    config: &Arc<AppConfig>,
    conditions: &WriteConditions,
    guard: MutationGuard<'_>,
) -> std::io::Result<Response> {
    commit_delete_with_remover(req, config, conditions, guard, |path| {
        std::fs::remove_dir_all(path)
    })
}

fn commit_delete_with_remover(
    req: &Request,
    config: &Arc<AppConfig>,
    conditions: &WriteConditions,
    mut guard: MutationGuard<'_>,
    remove_dir: impl FnOnce(&std::path::Path) -> std::io::Result<()>,
) -> std::io::Result<Response> {
    let mut response = Response::new();
    let (segments, path, symlink) = loop {
        if let Some(response) = crate::hoops::auth::check_auth(req, config) {
            return Ok(response);
        }
        let segments: Vec<_> = req
            .uri()
            .path()
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        // Resolve the current entry, keeping DELETE's policy of removing links.
        let (path, symlink, invalid) = resolve_path(&config.hosted_directory.1, &segments, false);
        if invalid {
            response.status_code(StatusCode::BAD_REQUEST);
            return Ok(response);
        }
        match guard.wait_if_deleting(&[&path]) {
            Ok(true) => continue,
            Ok(false) => break (segments, path, symlink),
            Err(_) => {
                config.metrics.record_service_unavailable();
                response.status_code(StatusCode::SERVICE_UNAVAILABLE);
                return Ok(response);
            }
        }
    };
    if !path.exists() || config.is_symlink_denied(symlink, &path) {
        response.status_code(StatusCode::NOT_FOUND);
        return Ok(response);
    }
    let symlink_meta = std::fs::symlink_metadata(&path)?;
    let metadata = path.metadata()?;
    let is_file = is_actually_file(&metadata.file_type(), &path);
    if !is_file
        && let Some(response) = crate::hoops::auth::check_tree_auth(req, config, req.uri().path())
    {
        return Ok(response);
    }
    if !conditions.allows_path(&path)? {
        response.status_code(StatusCode::PRECONDITION_FAILED);
        return Ok(response);
    }
    if is_file {
        std::fs::remove_file(&path)?;
    } else if !segments.is_empty() && !symlink_meta.file_type().is_symlink() {
        let delete_keys = expand_path_keys(&path);
        let path_case_insensitive =
            paths_are_case_insensitive(&config.hosted_directory.1, &delete_keys);
        match stage_directory_trash(&config.hosted_directory.1, &path) {
            Ok(trash) => {
                let case_insensitive = path_case_insensitive || entry_is_case_insensitive(&trash);
                let in_flight = config
                    .in_flight_deletes
                    .register_with_case(delete_keys, case_insensitive);
                // The target is already atomically detached under a hidden internal
                // name; release the namespace lock before unlinking its tree.
                drop(guard);
                if let Err(error) = remove_dir(&trash) {
                    let restore_guard = lock_mutation_blocking(config);
                    let restore_result = if std::fs::symlink_metadata(&trash).is_ok() {
                        crate::util::namespace::rename_no_replace(&trash, &path)
                    } else {
                        Ok(())
                    };
                    drop(in_flight);
                    drop(restore_guard);
                    if let Err(restore_error) = restore_result {
                        return Err(std::io::Error::other(format!(
                            "failed to delete directory ({error}); failed to restore staged directory from {} ({restore_error})",
                            trash.display()
                        )));
                    }
                    return Err(error);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {
                remove_dir(&path)?;
            }
            Err(error) => return Err(error),
        }
    } else {
        remove_dir(&path)?;
    }
    response.status_code(StatusCode::NO_CONTENT);
    Ok(response)
}

#[handler]
pub async fn handle_delete(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let config = depot.get_typed::<Arc<AppConfig>>().unwrap().clone();

    if let Some(resp) = crate::hoops::auth::check_auth(req, &config) {
        *res = resp;
        return;
    }

    if config.writes_temp_dir.is_none() {
        res.status_code(StatusCode::FORBIDDEN);
        res.headers_mut()
            .insert(salvo::http::header::SERVER, USER_AGENT.parse().unwrap());
        let body = error_html(
            "403 Forbidden",
            "This feature is currently disabled.",
            "<p>Ask the server administrator to pass <samp>-w</samp> to the executable to enable support for write requests.</p>",
        );
        res.headers_mut().insert(
            salvo::http::header::CONTENT_TYPE,
            "text/html; charset=utf-8".parse().unwrap(),
        );
        res.render(Text::Html(body));
        return;
    }

    let url_path_raw = req.uri().path().to_string();
    let decoded_path = percent_encoding::percent_decode_str(&url_path_raw)
        .decode_utf8()
        .map(|s| s.to_string());

    let segments: Vec<&str> = url_path_raw.split('/').filter(|s| !s.is_empty()).collect();

    // Don't follow symlinks for delete, just resolve to get the actual entry
    let (req_p, symlink, url_err) = resolve_path(&config.hosted_directory.1, &segments, false);

    if url_err || decoded_path.is_err() {
        res.status_code(StatusCode::BAD_REQUEST);
        res.render(Text::Html(error_html(
            "400 Bad Request",
            "The request URL was invalid.",
            "<p>Percent-encoding decoded to invalid UTF-8.</p>",
        )));
        return;
    }
    let url_path_str = decoded_path.unwrap();

    if (!req_p.exists() && !config.in_flight_deletes.overlaps_path(&req_p))
        || config.is_symlink_denied(symlink, &req_p)
    {
        res.status_code(StatusCode::NOT_FOUND);
        res.render(Text::Html(error_html_text(
            "404 Not Found",
            format!("The requested entity \"{}\" doesn't exist.", url_path_str),
            "",
        )));
        return;
    }

    let remote = req.remote_addr().to_string();
    let is_file = req_p
        .metadata()
        .map(|m| is_actually_file(&m.file_type(), &req_p))
        .unwrap_or(false);

    if !is_file
        && let Some(response) =
            crate::hoops::auth::check_tree_auth_async(req, &config, req.uri().path()).await
    {
        *res = response;
        return;
    }

    let conditions = match WriteConditions::from_request(req) {
        Ok(conditions) => conditions,
        Err(status) => {
            res.status_code(status);
            return;
        }
    };
    let mut snapshot = Request::new();
    *snapshot.uri_mut() = req.uri().clone();
    *snapshot.method_mut() = req.method().clone();
    *snapshot.headers_mut() = req.headers().clone();
    *snapshot.remote_addr_mut() = req.remote_addr().clone();
    let work_config = config.clone();
    let Some(result) = mutation_transaction(&config, move |guard| {
        commit_delete_with_guard(&snapshot, &work_config, &conditions, guard)
    })
    .await
    else {
        config.metrics.record_service_unavailable();
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
        return;
    };
    let result = result.unwrap_or_else(|error| Err(std::io::Error::other(error)));

    match result {
        Ok(response) => {
            if response.status_code == Some(StatusCode::NO_CONTENT) {
                crate::config::log_msg(config.log, &format!("{} deleted {}", remote, url_path_str));
            }
            *res = response;
            res.headers_mut()
                .insert(salvo::http::header::SERVER, USER_AGENT.parse().unwrap());
        }
        Err(e) => {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
            res.render(Text::Html(error_html_text(
                "500 Internal Server Error",
                "Failed to delete the entity.",
                format!("{}", e),
            )));
        }
    }
}

#[cfg(test)]
mod error_text_tests {
    use salvo::test::{RequestBuilder, ResponseExt};

    use super::*;
    use crate::test_support::{TestDir, config};

    #[tokio::test]
    async fn delete_not_found_keeps_markup_in_the_path_as_text() {
        let directory = TestDir::new();
        let service = Service::new(crate::build_router(config(directory.path(), &["-w"])));
        let mut response = RequestBuilder::new(
            "http://localhost/%3Cimg%20data-review%3Dhpip%3E",
            salvo::http::Method::DELETE,
        )
        .send(&service)
        .await;
        assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        let html = response.take_string().await.unwrap();
        assert!(html.contains("&lt;img data-review=hpip&gt;"));
        assert!(!html.contains("<img data-review=hpip>"));
    }
}

#[cfg(test)]
mod commit_tests {
    use salvo::test::RequestBuilder;

    use super::*;
    use crate::test_support::{TestDir, config};

    #[test]
    fn commit_rechecks_collection_authority_and_current_type_after_publication() {
        for protected in [true, false] {
            let fixture = TestDir::new();
            let active = fixture.path().join("active");
            std::fs::write(&active, b"initial file").unwrap();
            let flags = if protected {
                vec!["-w", "--path-auth", "active/private=user:pass"]
            } else {
                vec!["-w"]
            };
            let config = config(fixture.path(), &flags);
            let snapshot =
                RequestBuilder::new("http://localhost/active", salvo::http::Method::DELETE).build();
            assert!(crate::hoops::auth::check_auth(&snapshot, &config).is_none());
            assert!(active.is_file());
            let prepared = fixture.path().join("prepared");
            std::fs::create_dir(&prepared).unwrap();
            std::fs::write(prepared.join("private"), b"collection member").unwrap();
            {
                let _guard = config.mutation_lock.blocking_lock();
                crate::util::namespace::rename_no_replace(&active, &fixture.path().join("retired"))
                    .unwrap();
                crate::util::namespace::rename_no_replace(&prepared, &active).unwrap();
            }
            let response = commit_delete(&snapshot, &config, &WriteConditions::default()).unwrap();
            assert_eq!(
                response.status_code,
                Some(if protected {
                    StatusCode::UNAUTHORIZED
                } else {
                    StatusCode::NO_CONTENT
                })
            );
            assert_eq!(active.exists(), protected);
            assert_eq!(
                std::fs::read(fixture.path().join("retired")).unwrap(),
                b"initial file"
            );
            if protected {
                assert_eq!(
                    std::fs::read(active.join("private")).unwrap(),
                    b"collection member"
                );
            } else {
                assert!(
                    std::fs::read_dir(fixture.path())
                        .unwrap()
                        .all(|entry| !is_internal_name(&entry.unwrap().file_name()))
                );
            }
        }
    }

    #[test]
    fn directory_delete_detaches_to_internal_trash_and_unlinks_outside_mutation_lock() {
        let fixture = TestDir::new();
        let target = fixture.path().join("tree");
        std::fs::create_dir_all(target.join("nested")).unwrap();
        std::fs::write(target.join("nested/file.txt"), b"payload").unwrap();
        let config = config(fixture.path(), &["-w"]);
        let snapshot =
            RequestBuilder::new("http://localhost/tree", salvo::http::Method::DELETE).build();

        let response = commit_delete_with_remover(
            &snapshot,
            &config,
            &WriteConditions::default(),
            MutationGuard::blocking(&config),
            |trash| {
                assert!(!target.exists());
                assert_eq!(trash.parent(), Some(config.hosted_directory.1.as_path()));
                assert!(is_internal_name(trash.file_name().unwrap()));
                // Reacquiring `mutation_lock` on the same thread proves `guard` was
                // already dropped before the recursive directory removal runs.
                let _reacquired = config.mutation_lock.blocking_lock();
                std::fs::remove_dir_all(trash)
            },
        )
        .unwrap();
        assert_eq!(response.status_code, Some(StatusCode::NO_CONTENT));
        assert_eq!(std::fs::read_dir(fixture.path()).unwrap().count(), 0);
    }

    fn assert_no_internal_entries(root: &std::path::Path) {
        for entry in crate::util::path::walk_dir(root) {
            let entry = entry.unwrap();
            assert!(
                !is_internal_name(entry.file_name()),
                "orphaned internal entry: {}",
                entry.path().display()
            );
        }
    }

    #[test]
    fn failed_directory_delete_restores_staged_tree_to_original_path() {
        let fixture = TestDir::new();
        let parent = fixture.path().join("sub");
        let target = parent.join("locked_dir");
        std::fs::create_dir_all(target.join("nested")).unwrap();
        std::fs::write(target.join("removable.txt"), b"gone").unwrap();
        std::fs::write(target.join("nested/surviving.txt"), b"still here").unwrap();
        let config = config(fixture.path(), &["-w"]);
        let snapshot = RequestBuilder::new(
            "http://localhost/sub/locked_dir",
            salvo::http::Method::DELETE,
        )
        .build();

        let err = commit_delete_with_remover(
            &snapshot,
            &config,
            &WriteConditions::default(),
            MutationGuard::blocking(&config),
            |trash| {
                assert!(!target.exists());
                assert_eq!(trash.parent(), Some(config.hosted_directory.1.as_path()));
                std::fs::remove_file(trash.join("removable.txt")).unwrap();
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "simulated unremovable child",
                ))
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(
            target.is_dir(),
            "staged directory must be restored on failure"
        );
        assert_eq!(
            std::fs::read(target.join("nested/surviving.txt")).unwrap(),
            b"still here"
        );
        assert_no_internal_entries(fixture.path());
    }

    #[tokio::test]
    async fn http_delete_restores_unremovable_directory_and_succeeds_after_unlock() {
        use salvo::test::{ResponseExt, TestClient};

        #[cfg(unix)]
        if unsafe { libc::geteuid() } == 0 {
            return;
        }

        let fixture = TestDir::new();
        let target = fixture.path().join("sub/locked_dir");
        let inner = target.join("inner");
        let protected = inner.join("file.txt");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(&protected, b"important payload").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        #[cfg(windows)]
        let mut locked_handle = {
            use std::os::windows::fs::OpenOptionsExt;
            // Allow concurrent GET reads (`FILE_SHARE_READ = 1`) while denying delete.
            Some(
                std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(1)
                    .open(&protected)
                    .unwrap(),
            )
        };

        let cfg = config(fixture.path(), &["-w", "-d"]);
        let service = Service::new(crate::build_router(cfg));

        let response = TestClient::delete("http://localhost/sub/locked_dir")
            .send(&service)
            .await;
        assert_eq!(
            response.status_code,
            Some(StatusCode::INTERNAL_SERVER_ERROR)
        );

        // Ensure locks/permissions are released before assertions can panic.
        #[cfg(unix)]
        let unlock = || {
            use std::os::unix::fs::PermissionsExt;
            if inner.exists() {
                let _ = std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700));
            }
        };
        #[cfg(windows)]
        let mut unlock = || {
            drop(locked_handle.take());
        };

        let visible_on_disk = protected.is_file();
        let mut listing = TestClient::get("http://localhost/sub/")
            .add_header("Accept", "application/json", true)
            .send(&service)
            .await;
        let listing_body = listing.take_string().await.unwrap();
        let mut get_file = TestClient::get("http://localhost/sub/locked_dir/inner/file.txt")
            .send(&service)
            .await;
        let file_body = get_file.take_string().await.unwrap();

        unlock();

        assert!(visible_on_disk, "failed DELETE hid surviving directory");
        assert_eq!(listing.status_code, Some(StatusCode::OK));
        assert!(
            listing_body.contains("locked_dir"),
            "listing: {listing_body}"
        );
        assert_eq!(get_file.status_code, Some(StatusCode::OK));
        assert_eq!(file_body, "important payload");
        assert_no_internal_entries(fixture.path());

        let retry = TestClient::delete("http://localhost/sub/locked_dir")
            .send(&service)
            .await;
        assert_eq!(retry.status_code, Some(StatusCode::NO_CONTENT));
        assert!(!target.exists());
        assert_no_internal_entries(fixture.path());
    }

    #[tokio::test]
    async fn concurrent_parent_move_during_nested_delete_leaves_no_orphans_and_preserves_restoration()
     {
        use std::time::Duration;

        use salvo::test::TestClient;

        for delete_succeeds in [true, false] {
            let fixture = TestDir::new();
            let parent = fixture.path().join("parent");
            let tree = parent.join("tree");
            std::fs::create_dir_all(&tree).unwrap();
            std::fs::write(parent.join("sibling.txt"), b"sibling").unwrap();
            std::fs::write(tree.join("leaf.txt"), b"leaf").unwrap();
            let cfg = config(fixture.path(), &["-w", "-d"]);

            let (detached_tx, detached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();

            let delete_cfg = cfg.clone();
            let delete_task = tokio::task::spawn_blocking(move || {
                let snapshot = RequestBuilder::new(
                    "http://localhost/parent/tree",
                    salvo::http::Method::DELETE,
                )
                .build();
                let guard = tokio::runtime::Handle::current()
                    .block_on(delete_cfg.mutation_lock.clone().lock_owned());
                commit_delete_with_remover(
                    &snapshot,
                    &delete_cfg,
                    &WriteConditions::default(),
                    MutationGuard::from_guard(&delete_cfg, guard),
                    move |trash| {
                        detached_tx.send(()).unwrap();
                        resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        if delete_succeeds {
                            std::fs::remove_dir_all(trash)
                        } else {
                            Err(std::io::Error::new(
                                std::io::ErrorKind::PermissionDenied,
                                "simulated delete failure",
                            ))
                        }
                    },
                )
            });

            tokio::time::timeout(Duration::from_secs(2), detached_rx)
                .await
                .unwrap()
                .unwrap();

            // Unrelated mutations on disjoint paths proceed concurrently without
            // waiting for `/parent/tree`'s recursive removal!
            let service = Arc::new(Service::new(crate::build_router(cfg.clone())));
            let unrelated = tokio::time::timeout(
                Duration::from_secs(2),
                TestClient::put("http://localhost/unrelated.txt")
                    .body("concurrent ok")
                    .send(&*service),
            )
            .await
            .unwrap();
            assert_eq!(unrelated.status_code, Some(StatusCode::CREATED));

            // Start concurrent WebDAV MOVE `/parent -> /moved` while `remove_dir` is running.
            let move_service = service.clone();
            let move_task = tokio::spawn(async move {
                let mut req = TestClient::get("http://localhost/parent").build();
                *req.method_mut() = "MOVE".parse().unwrap();
                req.headers_mut()
                    .insert("Destination", "http://localhost/moved".parse().unwrap());
                move_service.handle(req).await
            });

            // Give MOVE time to enter `wait_if_deleting` and confirm it waits for `/parent/tree`.
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(!move_task.is_finished());

            resume_tx.send(()).unwrap();

            let delete_res = tokio::time::timeout(Duration::from_secs(2), delete_task)
                .await
                .unwrap()
                .unwrap();
            let move_res = tokio::time::timeout(Duration::from_secs(2), move_task)
                .await
                .unwrap()
                .unwrap();

            assert_eq!(move_res.status_code, Some(StatusCode::CREATED));
            assert!(!parent.exists());
            let moved = fixture.path().join("moved");
            assert_eq!(
                std::fs::read(moved.join("sibling.txt")).unwrap(),
                b"sibling"
            );
            if delete_succeeds {
                assert_eq!(
                    delete_res.unwrap().status_code,
                    Some(StatusCode::NO_CONTENT)
                );
                assert!(!moved.join("tree").exists());
            } else {
                assert_eq!(
                    delete_res.unwrap_err().kind(),
                    std::io::ErrorKind::PermissionDenied
                );
                assert_eq!(std::fs::read(moved.join("tree/leaf.txt")).unwrap(), b"leaf");
            }
            assert_no_internal_entries(fixture.path());
        }
    }

    #[tokio::test]
    async fn case_insensitive_delete_blocks_differently_cased_put_from_clobbering_restoration() {
        use std::time::Duration;

        use salvo::test::TestClient;

        let fixture = TestDir::new();
        let tree = fixture.path().join("Tree");
        std::fs::create_dir_all(tree.join("nested")).unwrap();
        std::fs::write(tree.join("nested/surviving.txt"), b"surviving").unwrap();
        let fs_is_case_insensitive = entry_is_case_insensitive(&tree);

        if fs_is_case_insensitive {
            let cfg = config(fixture.path(), &["-w", "-d"]);
            let (detached_tx, detached_rx) = tokio::sync::oneshot::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();

            let delete_cfg = cfg.clone();
            let delete_task = tokio::task::spawn_blocking(move || {
                let snapshot =
                    RequestBuilder::new("http://localhost/Tree", salvo::http::Method::DELETE)
                        .build();
                let guard = tokio::runtime::Handle::current()
                    .block_on(delete_cfg.mutation_lock.clone().lock_owned());
                commit_delete_with_remover(
                    &snapshot,
                    &delete_cfg,
                    &WriteConditions::default(),
                    MutationGuard::from_guard(&delete_cfg, guard),
                    move |_trash| {
                        detached_tx.send(()).unwrap();
                        resume_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "simulated delete failure",
                        ))
                    },
                )
            });

            tokio::time::timeout(Duration::from_secs(2), detached_rx)
                .await
                .unwrap()
                .unwrap();

            let service = Arc::new(Service::new(crate::build_router(cfg.clone())));
            let put_service = service.clone();
            let put_task = tokio::spawn(async move {
                TestClient::put("http://localhost/tree/new.txt")
                    .body("after restore")
                    .send(&*put_service)
                    .await
            });

            // PUT to `/tree/new.txt` must wait while `/Tree` is staged on a
            // case-insensitive filesystem rather than recreating `/tree`.
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert!(!put_task.is_finished());
            assert!(!fixture.path().join("tree").exists());

            resume_tx.send(()).unwrap();

            let delete_err = tokio::time::timeout(Duration::from_secs(2), delete_task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(delete_err.kind(), std::io::ErrorKind::PermissionDenied);

            let put_res = tokio::time::timeout(Duration::from_secs(2), put_task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(put_res.status_code, Some(StatusCode::CREATED));
            assert_eq!(
                std::fs::read(tree.join("nested/surviving.txt")).unwrap(),
                b"surviving"
            );
            assert_eq!(
                std::fs::read(tree.join("new.txt")).unwrap(),
                b"after restore"
            );
            assert_no_internal_entries(fixture.path());
        }

        // Also deterministically verify the case-insensitive overlap wait path on
        // every platform (including case-sensitive Linux filesystems).
        let sim_fixture = TestDir::new();
        let sim_cfg = config(sim_fixture.path(), &["-w", "-d"]);
        let delete_keys = expand_path_keys(&sim_fixture.path().join("Tree"));
        let in_flight = sim_cfg
            .in_flight_deletes
            .register_with_case(delete_keys, true);
        let sim_service = Arc::new(Service::new(crate::build_router(sim_cfg.clone())));
        let put_service = sim_service.clone();
        let put_task = tokio::spawn(async move {
            TestClient::put("http://localhost/tree/new.txt")
                .body("waited for case-folded delete")
                .send(&*put_service)
                .await
        });

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!put_task.is_finished());
        assert!(!sim_fixture.path().join("tree").exists());

        // Sibling `/tree2/ok.txt` must not false-match `/Tree`.
        let sibling_res = tokio::time::timeout(
            Duration::from_secs(2),
            TestClient::put("http://localhost/tree2/ok.txt")
                .body("disjoint")
                .send(&*sim_service),
        )
        .await
        .unwrap();
        assert_eq!(sibling_res.status_code, Some(StatusCode::CREATED));

        drop(in_flight);
        let put_res = tokio::time::timeout(Duration::from_secs(2), put_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(put_res.status_code, Some(StatusCode::CREATED));
        assert_eq!(
            std::fs::read(sim_fixture.path().join("tree/new.txt")).unwrap(),
            b"waited for case-folded delete"
        );
    }
}
