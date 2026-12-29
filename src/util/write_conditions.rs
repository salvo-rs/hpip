use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use salvo::prelude::*;
use time::OffsetDateTime;

use super::entity_tag::{EntityTagList, request_tag_field};
use super::http_date::request_date;

/// Coordinate conditional checks and namespace mutations made by this server.
/// Filesystem changes by other processes remain outside this process lock.
pub static MUTATION_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Acquire `MUTATION_LOCK` unconditionally from a blocking worker or sync test,
/// such as when restoring a staged directory after an unlinking error.
pub(crate) fn lock_mutation_blocking() -> tokio::sync::MutexGuard<'static, ()> {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => runtime.block_on(MUTATION_LOCK.lock()),
        Err(_) => MUTATION_LOCK.blocking_lock(),
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MutationAborted;

fn canonical_ancestor_path(path: &Path) -> Option<PathBuf> {
    let mut suffix = Vec::new();
    let mut cursor = path;
    loop {
        if let Ok(canonical) = std::fs::canonicalize(cursor) {
            let mut out = canonical;
            for part in suffix.into_iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        suffix.push(cursor.file_name()?);
        cursor = cursor.parent()?;
    }
}

fn normalize_key_for_platform(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(path.to_string_lossy().to_lowercase())
    }
    #[cfg(not(windows))]
    {
        path
    }
}

pub(crate) fn expand_path_keys(path: &Path) -> Vec<PathBuf> {
    let mut keys = vec![normalize_key_for_platform(path.to_path_buf())];
    if let Some(canonical) = canonical_ancestor_path(path) {
        let canonical = normalize_key_for_platform(canonical);
        if !keys.contains(&canonical) {
            keys.push(canonical);
        }
    }
    keys
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn overlaps_locked(active: &[(u64, Vec<PathBuf>)], keys: &[PathBuf]) -> bool {
    active.iter().any(|(_, entry_keys)| {
        entry_keys
            .iter()
            .any(|active_key| keys.iter().any(|key| paths_overlap(active_key, key)))
    })
}

/// Tracks directories currently being recursively unlinked outside `MUTATION_LOCK`
/// so overlapping mutations wait until either deletion finishes or a failed
/// deletion restores the directory at its original path.
#[derive(Default)]
pub(crate) struct InFlightDeletes {
    active: std::sync::Mutex<Vec<(u64, Vec<PathBuf>)>>,
    next_id: AtomicU64,
    cvar: std::sync::Condvar,
    notify: tokio::sync::Notify,
}

impl InFlightDeletes {
    pub(crate) fn overlaps_path(&self, path: &Path) -> bool {
        if self.active.lock().unwrap().is_empty() {
            return false;
        }
        let keys = expand_path_keys(path);
        self.overlaps_keys(&keys)
    }

    pub(crate) fn overlaps_keys(&self, keys: &[PathBuf]) -> bool {
        let active = self.active.lock().unwrap();
        !active.is_empty() && overlaps_locked(&active, keys)
    }

    pub(crate) fn register(&self, keys: Vec<PathBuf>) -> InFlightDeleteGuard<'_> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.active.lock().unwrap().push((id, keys));
        InFlightDeleteGuard { tracker: self, id }
    }

    pub(crate) fn notify_shutdown(&self) {
        self.cvar.notify_all();
        self.notify.notify_waiters();
    }
}

pub(crate) struct InFlightDeleteGuard<'a> {
    tracker: &'a InFlightDeletes,
    id: u64,
}

impl Drop for InFlightDeleteGuard<'_> {
    fn drop(&mut self) {
        {
            let mut active = self.tracker.active.lock().unwrap();
            active.retain(|(id, _)| *id != self.id);
        }
        self.tracker.cvar.notify_all();
        self.tracker.notify.notify_waiters();
    }
}

pub(crate) struct MutationGuard<'a> {
    guard: Option<tokio::sync::MutexGuard<'static, ()>>,
    config: &'a crate::config::AppConfig,
    cancelled: Option<&'a mut tokio::sync::oneshot::Receiver<()>>,
}

impl<'a> MutationGuard<'a> {
    fn new(
        config: &'a crate::config::AppConfig,
        guard: tokio::sync::MutexGuard<'static, ()>,
        cancelled: &'a mut tokio::sync::oneshot::Receiver<()>,
    ) -> Self {
        Self {
            guard: Some(guard),
            config,
            cancelled: Some(cancelled),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_guard(
        config: &'a crate::config::AppConfig,
        guard: tokio::sync::MutexGuard<'static, ()>,
    ) -> Self {
        Self {
            guard: Some(guard),
            config,
            cancelled: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn blocking(config: &'a crate::config::AppConfig) -> Self {
        Self::from_guard(config, MUTATION_LOCK.blocking_lock())
    }

    /// If any path in `paths` overlaps an active unlocked directory deletion,
    /// release `MUTATION_LOCK`, wait for that deletion (and any rollback) to
    /// finish, and reacquire `MUTATION_LOCK`. Returns `Ok(true)` when the lock
    /// was temporarily released so the caller must re-authorize and re-resolve.
    pub(crate) fn wait_if_deleting(&mut self, paths: &[&Path]) -> Result<bool, MutationAborted> {
        if self
            .config
            .in_flight_deletes
            .active
            .lock()
            .unwrap()
            .is_empty()
        {
            return Ok(false);
        }
        let candidate_keys: Vec<PathBuf> = paths
            .iter()
            .flat_map(|path| expand_path_keys(path))
            .collect();
        if !self.config.in_flight_deletes.overlaps_keys(&candidate_keys) {
            return Ok(false);
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let config = self.config;
                let notified = config.in_flight_deletes.notify.notified();
                tokio::pin!(notified);
                // Register before rechecking under the mutex so completion
                // between check and wait cannot miss this waiter.
                notified.as_mut().enable();
                if !config.in_flight_deletes.overlaps_keys(&candidate_keys) {
                    return Ok(false);
                }
                drop(self.guard.take());
                let woke = runtime.block_on(async {
                    match self.cancelled.as_deref_mut() {
                        Some(cancelled) => {
                            tokio::select! {
                                biased;
                                _ = &mut *cancelled => false,
                                _ = config.wait_for_shutdown() => false,
                                _ = notified => true,
                            }
                        }
                        None => {
                            tokio::select! {
                                biased;
                                _ = config.wait_for_shutdown() => false,
                                _ = notified => true,
                            }
                        }
                    }
                });
                if !woke {
                    return Err(MutationAborted);
                }
                let reacquired = match self.cancelled.as_deref_mut() {
                    Some(cancelled) => {
                        runtime.block_on(mutation_guard(config, cancelled, MUTATION_LOCK.lock()))
                    }
                    None => {
                        (!config.is_shutting_down()).then(|| runtime.block_on(MUTATION_LOCK.lock()))
                    }
                }
                .ok_or(MutationAborted)?;
                self.guard = Some(reacquired);
                Ok(true)
            }
            Err(_) => {
                let mut active = self.config.in_flight_deletes.active.lock().unwrap();
                if !overlaps_locked(&active, &candidate_keys) {
                    return Ok(false);
                }
                drop(self.guard.take());
                while overlaps_locked(&active, &candidate_keys) {
                    if self.config.is_shutting_down() {
                        return Err(MutationAborted);
                    }
                    active = self.config.in_flight_deletes.cvar.wait(active).unwrap();
                }
                drop(active);
                self.guard = Some(MUTATION_LOCK.blocking_lock());
                Ok(true)
            }
        }
    }
}

/// Queue a namespace transaction without keeping abandoned requests behind a
/// writer. Once started, the worker owns the guard and pool permit to completion.
pub(crate) async fn mutation_transaction<R: Send + 'static>(
    config: &std::sync::Arc<crate::config::AppConfig>,
    work: impl FnOnce(MutationGuard<'_>) -> R + Send + 'static,
) -> Option<Result<R, tokio::task::JoinError>> {
    let (cancel_on_drop, mut cancelled) = tokio::sync::oneshot::channel::<()>();
    let runtime = tokio::runtime::Handle::current();
    let work_config = config.clone();
    let job = config
        .spawn_blocking_queued(move || {
            let guard = runtime.block_on(mutation_guard(
                &work_config,
                &mut cancelled,
                MUTATION_LOCK.lock(),
            ))?;
            Some(work(MutationGuard::new(
                &work_config,
                guard,
                &mut cancelled,
            )))
        })
        .await?;
    let result = job.await;
    drop(cancel_on_drop);
    match result {
        Ok(Some(result)) => Some(Ok(result)),
        Ok(None) => None,
        Err(error) => Some(Err(error)),
    }
}

async fn mutation_guard(
    config: &crate::config::AppConfig,
    cancelled: &mut tokio::sync::oneshot::Receiver<()>,
    acquire: impl std::future::Future<Output = tokio::sync::MutexGuard<'static, ()>>,
) -> Option<tokio::sync::MutexGuard<'static, ()>> {
    let guard = tokio::select! {
        biased;
        _ = &mut *cancelled => return None,
        _ = config.wait_for_shutdown() => return None,
        guard = acquire => guard,
    };
    // Cancellation or closure can become ready during the lock branch's poll.
    // Only Empty proves that the request still owns its cancellation sender.
    if !matches!(
        cancelled.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ) || config.is_shutting_down()
    {
        return None;
    }
    Some(guard)
}

#[cfg(test)]
mod mutation_grant_tests {
    use super::*;
    use crate::test_support::{TestDir, config};

    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn cancellation_and_shutdown_during_the_lock_poll_discard_the_grant() {
        for shutdown in [false, true] {
            let fixture = TestDir::new();
            let config = config(fixture.path(), &[]);
            let (sender, mut cancelled) = tokio::sync::oneshot::channel::<()>();
            let guard = LOCK.lock().await;
            let mut grant = Some(guard);
            let mut sender = Some(sender);
            // The cancellation branch is polled first and is still Pending.
            // Make it ready from the lock poll that returns the same grant.
            let acquire = std::future::poll_fn(|_| {
                if shutdown {
                    config.close_admission();
                } else {
                    drop(sender.take());
                }
                std::task::Poll::Ready(grant.take().unwrap())
            });
            assert!(
                mutation_guard(&config, &mut cancelled, acquire)
                    .await
                    .is_none()
            );
            assert!(LOCK.try_lock().is_ok());
        }
    }
}

#[derive(Default, Clone)]
pub(crate) struct WriteConditions {
    pub(crate) if_match: Option<String>,
    pub(crate) if_none_match: Option<String>,
    pub(crate) if_unmodified_since: Option<OffsetDateTime>,
}

impl WriteConditions {
    pub(crate) fn from_request(req: &Request) -> Result<Self, StatusCode> {
        let conditions = Self {
            if_match: request_tag_field(req, "if-match")?,
            if_none_match: request_tag_field(req, "if-none-match")?,
            // Invalid dates are ignored, as required for this conditional header.
            if_unmodified_since: request_date(req, "if-unmodified-since"),
        };
        for value in [&conditions.if_match, &conditions.if_none_match]
            .into_iter()
            .flatten()
        {
            if EntityTagList::parse(value).is_none() {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        Ok(conditions)
    }

    pub(crate) fn allows(&self, current: Option<&str>) -> bool {
        let current = current.map(|tag| format!("\"{tag}\""));
        let matches = |value: &str, weak: bool| {
            EntityTagList::parse(value).is_some_and(|tags| tags.matches(current.as_deref(), weak))
        };
        self.if_match
            .as_deref()
            .is_none_or(|value| matches(value, false))
            && self
                .if_none_match
                .as_deref()
                .is_none_or(|value| !matches(value, true))
    }

    pub(crate) fn allows_snapshot(&self, current: Option<&(Metadata, String)>) -> io::Result<bool> {
        if !self.allows(current.map(|(_, etag)| etag.as_str())) {
            return Ok(false);
        }
        // If-Match takes precedence over If-Unmodified-Since.
        if self.if_match.is_none()
            && let (Some(date), Some((metadata, _))) = (&self.if_unmodified_since, current)
        {
            let modified = OffsetDateTime::from(metadata.modified()?);
            return Ok(modified.unix_timestamp() <= date.unix_timestamp());
        }
        Ok(true)
    }

    pub(crate) fn allows_path(&self, path: &Path) -> io::Result<bool> {
        let snapshot = match super::path_metadata_and_etag(path) {
            Ok(snapshot) => Some(snapshot),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        self.allows_snapshot(snapshot.as_ref())
    }

    pub(crate) fn create_only(&self) -> bool {
        self.if_none_match
            .as_deref()
            .is_some_and(|value| value.trim() == "*")
    }
}
