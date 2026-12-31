use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use salvo::prelude::*;
use time::OffsetDateTime;

use super::content_version::PathValidatorSnapshot;
use super::entity_tag::{EntityTagList, request_tag_field};
use super::http_date::request_date;

/// Acquire this instance's `mutation_lock` unconditionally from a blocking worker
/// or sync test, such as when restoring a staged directory after an unlinking error.
pub(crate) fn lock_mutation_blocking(
    config: &crate::config::AppConfig,
) -> tokio::sync::OwnedMutexGuard<()> {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => runtime.block_on(config.mutation_lock.clone().lock_owned()),
        Err(_) => config.mutation_lock.clone().blocking_lock_owned(),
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

fn fold_os_str_case(value: &std::ffi::OsStr) -> std::ffi::OsString {
    if let Some(text) = value.to_str() {
        return std::ffi::OsString::from(text.to_lowercase());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let bytes = value
            .as_bytes()
            .iter()
            .map(u8::to_ascii_lowercase)
            .collect();
        std::ffi::OsString::from_vec(bytes)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let wide: Vec<u16> = value
            .encode_wide()
            .map(|unit| {
                if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
                    unit + 32
                } else {
                    unit
                }
            })
            .collect();
        std::ffi::OsString::from_wide(&wide)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::ffi::OsString::from(value.to_string_lossy().to_lowercase())
    }
}

pub(crate) fn fold_path_case(path: &Path) -> PathBuf {
    let mut folded = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => {
                folded.push(fold_os_str_case(prefix.as_os_str()));
            }
            std::path::Component::RootDir
            | std::path::Component::CurDir
            | std::path::Component::ParentDir => {
                folded.push(component.as_os_str());
            }
            std::path::Component::Normal(segment) => {
                folded.push(fold_os_str_case(segment));
            }
        }
    }
    folded
}

fn fold_keys(keys: &[PathBuf]) -> Vec<PathBuf> {
    let mut folded = Vec::with_capacity(keys.len());
    for key in keys {
        let candidate = fold_path_case(key);
        if !folded.contains(&candidate) {
            folded.push(candidate);
        }
    }
    folded
}

fn single_char_case_toggle(ch: char) -> char {
    let mut upper = ch.to_uppercase();
    if let (Some(u), None) = (upper.next(), upper.next())
        && u != ch
    {
        return u;
    }
    let mut lower = ch.to_lowercase();
    if let (Some(l), None) = (lower.next(), lower.next())
        && l != ch
    {
        return l;
    }
    ch
}

fn alternate_case_name(name: &std::ffi::OsStr) -> Option<std::ffi::OsString> {
    if let Some(text) = name.to_str() {
        if text.bytes().any(|byte| byte.is_ascii_alphabetic()) {
            let toggled: String = text
                .chars()
                .map(|ch| {
                    if ch.is_ascii_lowercase() {
                        ch.to_ascii_uppercase()
                    } else if ch.is_ascii_uppercase() {
                        ch.to_ascii_lowercase()
                    } else {
                        ch
                    }
                })
                .collect();
            return Some(std::ffi::OsString::from(toggled));
        }
        let toggled: String = text.chars().map(single_char_case_toggle).collect();
        return (toggled != text).then(|| std::ffi::OsString::from(toggled));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let mut changed = false;
        let bytes: Vec<u8> = name
            .as_bytes()
            .iter()
            .map(|&byte| {
                if byte.is_ascii_lowercase() {
                    changed = true;
                    byte.to_ascii_uppercase()
                } else if byte.is_ascii_uppercase() {
                    changed = true;
                    byte.to_ascii_lowercase()
                } else {
                    byte
                }
            })
            .collect();
        changed.then(|| std::ffi::OsString::from_vec(bytes))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let mut changed = false;
        let wide: Vec<u16> = name
            .encode_wide()
            .map(|unit| {
                if (u16::from(b'a')..=u16::from(b'z')).contains(&unit) {
                    changed = true;
                    unit - 32
                } else if (u16::from(b'A')..=u16::from(b'Z')).contains(&unit) {
                    changed = true;
                    unit + 32
                } else {
                    unit
                }
            })
            .collect();
        changed.then(|| std::ffi::OsString::from_wide(&wide))
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

fn same_entry_no_follow(existing: &Path, probe: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(probe_meta) = std::fs::symlink_metadata(probe) else {
            return false;
        };
        let Ok(existing_meta) = std::fs::symlink_metadata(existing) else {
            return false;
        };
        existing_meta.dev() == probe_meta.dev() && existing_meta.ino() == probe_meta.ino()
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;

        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_ID_INFO, FILE_READ_ATTRIBUTES, FileIdInfo, GetFileInformationByHandle,
            GetFileInformationByHandleEx,
        };

        let open = |path: &Path| {
            std::fs::File::options()
                .access_mode(FILE_READ_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
        };
        let Ok(probe_file) = open(probe) else {
            return false;
        };
        let Ok(existing_file) = open(existing) else {
            return false;
        };
        let query_id = |file: &std::fs::File| -> Option<FILE_ID_INFO> {
            let mut id = FILE_ID_INFO::default();
            let ok = unsafe {
                GetFileInformationByHandleEx(
                    file.as_raw_handle() as _,
                    FileIdInfo,
                    (&mut id as *mut FILE_ID_INFO).cast(),
                    std::mem::size_of::<FILE_ID_INFO>() as u32,
                )
            } != 0;
            (ok && id.FileId.Identifier != [0; 16] && id.FileId.Identifier != [0xff; 16])
                .then_some(id)
        };
        if let (Some(existing_id), Some(probe_id)) =
            (query_id(&existing_file), query_id(&probe_file))
        {
            return existing_id.VolumeSerialNumber == probe_id.VolumeSerialNumber
                && existing_id.FileId.Identifier == probe_id.FileId.Identifier;
        }
        let mut existing_info = BY_HANDLE_FILE_INFORMATION::default();
        let mut probe_info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe {
            GetFileInformationByHandle(existing_file.as_raw_handle() as _, &mut existing_info)
        } != 0
            && unsafe {
                GetFileInformationByHandle(probe_file.as_raw_handle() as _, &mut probe_info)
            } != 0
        {
            return existing_info.dwVolumeSerialNumber == probe_info.dwVolumeSerialNumber
                && existing_info.nFileIndexHigh == probe_info.nFileIndexHigh
                && existing_info.nFileIndexLow == probe_info.nFileIndexLow;
        }
        true
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = existing;
        std::fs::symlink_metadata(probe).is_ok()
    }
}

/// Probe whether `existing_entry`'s parent directory resolves alternate-case
/// spellings to that same filesystem object.
pub(crate) fn entry_is_case_insensitive(existing_entry: &Path) -> bool {
    let Some(parent) = existing_entry.parent() else {
        return false;
    };
    let Some(name) = existing_entry.file_name() else {
        return false;
    };
    let Some(alt_name) = alternate_case_name(name) else {
        return false;
    };
    same_entry_no_follow(existing_entry, &parent.join(alt_name))
}

/// Check whether any existing component of `keys` below `hosted_root` lives in
/// a directory that performs case-insensitive lookups.
pub(crate) fn paths_are_case_insensitive(hosted_root: &Path, keys: &[PathBuf]) -> bool {
    let stop_roots = expand_path_keys(hosted_root);
    keys.iter().any(|key| {
        let mut cursor = key.as_path();
        while !stop_roots.iter().any(|root| cursor == root) {
            if entry_is_case_insensitive(cursor) {
                return true;
            }
            let Some(parent) = cursor.parent() else {
                break;
            };
            cursor = parent;
        }
        false
    })
}

pub(crate) fn expand_path_keys(path: &Path) -> Vec<PathBuf> {
    let mut keys = vec![path.to_path_buf()];
    if let Some(canonical) = canonical_ancestor_path(path)
        && !keys.contains(&canonical)
    {
        keys.push(canonical);
    }
    keys
}

fn paths_overlap(left: &Path, right: &Path) -> bool {
    left.starts_with(right) || right.starts_with(left)
}

fn key_sets_overlap(left: &[PathBuf], right: &[PathBuf]) -> bool {
    left.iter().any(|left_key| {
        right
            .iter()
            .any(|right_key| paths_overlap(left_key, right_key))
    })
}

struct InFlightDeleteEntry {
    id: u64,
    exact_keys: Vec<PathBuf>,
    folded_keys: Vec<PathBuf>,
    case_insensitive: bool,
}

struct CandidateKeys {
    exact: Vec<PathBuf>,
    folded: Vec<PathBuf>,
}

impl CandidateKeys {
    fn from_path(path: &Path) -> Self {
        Self::from_exact(expand_path_keys(path))
    }

    fn from_paths(paths: &[&Path]) -> Self {
        let exact = paths
            .iter()
            .flat_map(|path| expand_path_keys(path))
            .collect();
        Self::from_exact(exact)
    }

    fn from_exact(exact: Vec<PathBuf>) -> Self {
        let folded = fold_keys(&exact);
        Self { exact, folded }
    }
}

fn overlaps_locked(active: &[InFlightDeleteEntry], candidates: &CandidateKeys) -> bool {
    active.iter().any(|entry| {
        if entry.case_insensitive {
            key_sets_overlap(&entry.folded_keys, &candidates.folded)
        } else {
            key_sets_overlap(&entry.exact_keys, &candidates.exact)
        }
    })
}

/// Tracks directories currently being recursively unlinked outside `MUTATION_LOCK`
/// so overlapping mutations wait until either deletion finishes or a failed
/// deletion restores the directory at its original path.
#[derive(Default)]
pub(crate) struct InFlightDeletes {
    active: std::sync::Mutex<Vec<InFlightDeleteEntry>>,
    next_id: AtomicU64,
    cvar: std::sync::Condvar,
    notify: tokio::sync::Notify,
}

impl InFlightDeletes {
    pub(crate) fn overlaps_path(&self, path: &Path) -> bool {
        if self.active.lock().unwrap().is_empty() {
            return false;
        }
        let candidates = CandidateKeys::from_path(path);
        self.overlaps_candidates(&candidates)
    }

    fn overlaps_candidates(&self, candidates: &CandidateKeys) -> bool {
        let active = self.active.lock().unwrap();
        !active.is_empty() && overlaps_locked(&active, candidates)
    }

    pub(crate) fn register_with_case(
        &self,
        keys: Vec<PathBuf>,
        case_insensitive: bool,
    ) -> InFlightDeleteGuard<'_> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let folded_keys = if case_insensitive {
            fold_keys(&keys)
        } else {
            Vec::new()
        };
        self.active.lock().unwrap().push(InFlightDeleteEntry {
            id,
            exact_keys: keys,
            folded_keys,
            case_insensitive,
        });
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
            active.retain(|entry| entry.id != self.id);
        }
        self.tracker.cvar.notify_all();
        self.tracker.notify.notify_waiters();
    }
}

pub(crate) struct MutationGuard<'a> {
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    config: &'a crate::config::AppConfig,
    cancelled: Option<&'a mut tokio::sync::oneshot::Receiver<()>>,
}

impl<'a> MutationGuard<'a> {
    fn new(
        config: &'a crate::config::AppConfig,
        guard: tokio::sync::OwnedMutexGuard<()>,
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
        guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> Self {
        Self {
            guard: Some(guard),
            config,
            cancelled: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn blocking(config: &'a crate::config::AppConfig) -> Self {
        Self::from_guard(config, lock_mutation_blocking(config))
    }

    fn reacquire(&mut self) -> Result<(), MutationAborted> {
        let config = self.config;
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let reacquired = match self.cancelled.as_deref_mut() {
                    Some(cancelled) => runtime.block_on(mutation_guard(
                        config,
                        cancelled,
                        config.mutation_lock.clone().lock_owned(),
                    )),
                    None => (!config.is_shutting_down())
                        .then(|| runtime.block_on(config.mutation_lock.clone().lock_owned())),
                }
                .ok_or(MutationAborted)?;
                self.guard = Some(reacquired);
                Ok(())
            }
            Err(_) => {
                if config.is_shutting_down() {
                    return Err(MutationAborted);
                }
                self.guard = Some(config.mutation_lock.clone().blocking_lock_owned());
                Ok(())
            }
        }
    }

    /// Release `mutation_lock` while executing `work`, then reacquire `mutation_lock`
    /// unless the request was cancelled or shutdown started.
    pub(crate) fn unlocked<R>(&mut self, work: impl FnOnce() -> R) -> Result<R, MutationAborted> {
        drop(self.guard.take());
        let result = work();
        self.reacquire()?;
        Ok(result)
    }

    /// If any path in `paths` overlaps an active unlocked directory deletion or copy,
    /// release `mutation_lock`, wait for that operation (and any rollback) to
    /// finish, and reacquire `mutation_lock`. Returns `Ok(true)` when the lock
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
        let candidates = CandidateKeys::from_paths(paths);
        if !self
            .config
            .in_flight_deletes
            .overlaps_candidates(&candidates)
        {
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
                if !config.in_flight_deletes.overlaps_candidates(&candidates) {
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
                self.reacquire()?;
                Ok(true)
            }
            Err(_) => {
                let mut active = self.config.in_flight_deletes.active.lock().unwrap();
                if !overlaps_locked(&active, &candidates) {
                    return Ok(false);
                }
                drop(self.guard.take());
                while overlaps_locked(&active, &candidates) {
                    if self.config.is_shutting_down() {
                        return Err(MutationAborted);
                    }
                    active = self.config.in_flight_deletes.cvar.wait(active).unwrap();
                }
                drop(active);
                self.reacquire()?;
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
                work_config.mutation_lock.clone().lock_owned(),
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
    acquire: impl std::future::Future<Output = tokio::sync::OwnedMutexGuard<()>>,
) -> Option<tokio::sync::OwnedMutexGuard<()>> {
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

    #[tokio::test]
    async fn cancellation_and_shutdown_during_the_lock_poll_discard_the_grant() {
        for shutdown in [false, true] {
            let fixture = TestDir::new();
            let config = config(fixture.path(), &[]);
            let (sender, mut cancelled) = tokio::sync::oneshot::channel::<()>();
            let lock = std::sync::Arc::new(tokio::sync::Mutex::new(()));
            let guard = lock.clone().lock_owned().await;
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
            assert!(lock.try_lock().is_ok());
        }
    }

    #[test]
    fn in_flight_deletes_respect_registered_case_semantics_and_component_boundaries() {
        let fixture = TestDir::new();
        let root = fixture.path();
        let tracker = InFlightDeletes::default();

        {
            let _guard = tracker.register_with_case(expand_path_keys(&root.join("Tree")), true);
            assert!(tracker.overlaps_path(&root.join("Tree")));
            assert!(tracker.overlaps_path(&root.join("tree")));
            assert!(tracker.overlaps_path(&root.join("tree/new.txt")));
            assert!(tracker.overlaps_path(&root.join("TREE/sub/a")));
            assert!(tracker.overlaps_path(root));
            assert!(!tracker.overlaps_path(&root.join("tree2")));
            assert!(!tracker.overlaps_path(&root.join("tree2/new.txt")));
            assert!(!tracker.overlaps_path(&root.join("other")));
        }
        assert!(!tracker.overlaps_path(&root.join("tree")));

        {
            let _guard = tracker.register_with_case(expand_path_keys(&root.join("Ümlaut")), true);
            assert!(tracker.overlaps_path(&root.join("ümlaut/new.txt")));
            assert!(!tracker.overlaps_path(&root.join("ümlaut2/new.txt")));
        }

        {
            let _guard = tracker.register_with_case(expand_path_keys(&root.join("Tree")), false);
            assert!(tracker.overlaps_path(&root.join("Tree")));
            assert!(tracker.overlaps_path(&root.join("Tree/new.txt")));
            assert!(tracker.overlaps_path(root));
            assert!(!tracker.overlaps_path(&root.join("tree")));
            assert!(!tracker.overlaps_path(&root.join("tree/new.txt")));
            assert!(!tracker.overlaps_path(&root.join("TREE/sub/a")));
            assert!(!tracker.overlaps_path(&root.join("Tree2")));
        }
    }

    #[test]
    fn filesystem_case_probe_handles_uppercase_digits_and_distinct_siblings() {
        let fixture = TestDir::new();
        let upper = fixture.path().join("UPPER_DIR");
        let digits = fixture.path().join("12345");
        let trash = fixture.path().join(".hpip-internal-delete-42-0");
        std::fs::create_dir(&upper).unwrap();
        std::fs::create_dir(&digits).unwrap();
        std::fs::create_dir(&trash).unwrap();

        let fs_ci = entry_is_case_insensitive(&trash);
        assert_eq!(entry_is_case_insensitive(&upper), fs_ci);
        assert!(!entry_is_case_insensitive(&digits));
        assert_eq!(
            paths_are_case_insensitive(fixture.path(), &expand_path_keys(&upper)),
            fs_ci
        );

        if !fs_ci {
            let mixed = fixture.path().join("Tree");
            let all_caps = fixture.path().join("TREE");
            std::fs::create_dir(&mixed).unwrap();
            std::fs::create_dir(&all_caps).unwrap();
            // Distinct case-sensitive siblings with different inodes/file IDs must not alias.
            assert!(!entry_is_case_insensitive(&mixed));
            assert!(!entry_is_case_insensitive(&all_caps));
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

    #[cfg(test)]
    pub(crate) fn allows(&self, current: Option<&str>) -> bool {
        self.allows_resource(current.is_some(), current)
    }

    pub(crate) fn allows_resource(&self, exists: bool, current_etag: Option<&str>) -> bool {
        let current = current_etag.map(|tag| format!("\"{tag}\""));
        let matches = |value: &str, weak: bool| match EntityTagList::parse(value) {
            Some(EntityTagList::Any) => exists,
            Some(tags) => tags.matches(current.as_deref(), weak),
            None => false,
        };
        self.if_match
            .as_deref()
            .is_none_or(|value| matches(value, false))
            && self
                .if_none_match
                .as_deref()
                .is_none_or(|value| !matches(value, true))
    }

    pub(crate) fn allows_snapshot(
        &self,
        current: Option<&PathValidatorSnapshot>,
    ) -> io::Result<bool> {
        if !self.allows_resource(
            current.is_some(),
            current.and_then(|snapshot| snapshot.etag.as_deref()),
        ) {
            return Ok(false);
        }
        // If-Match takes precedence over If-Unmodified-Since.
        if self.if_match.is_none()
            && let (Some(date), Some(snapshot)) = (&self.if_unmodified_since, current)
        {
            let modified = OffsetDateTime::from(snapshot.metadata.modified()?);
            return Ok(modified.unix_timestamp() <= date.unix_timestamp());
        }
        Ok(true)
    }

    /// Returns true only when evaluating these conditions requires a specific
    /// entity-tag comparison rather than existence (`*`) or modification timestamp.
    pub(crate) fn needs_entity_tag(&self) -> bool {
        [&self.if_match, &self.if_none_match]
            .into_iter()
            .flatten()
            .any(|value| {
                matches!(
                    EntityTagList::parse(value),
                    Some(EntityTagList::Tags(tags)) if !tags.is_empty()
                )
            })
    }

    pub(crate) fn allows_path(&self, path: &Path) -> io::Result<bool> {
        let snapshot = match super::path_metadata_for_conditions(path, self.needs_entity_tag()) {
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
