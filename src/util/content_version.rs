use std::fs::{File, Metadata};
use std::io::{self, Read, Seek, Write};
use std::path::Path;

use salvo::hyper::body::Bytes;

use super::file::is_device;
use super::os::{HandleStamp, open_anonymous_temp_file};
use crate::encoding::MAX_ENCODING_SIZE;

/// Maximum regular-file size eligible for snapshot digest verification.
pub const MAX_VERIFIED_FILE_SIZE: u64 = MAX_ENCODING_SIZE;

/// Small verified files retain their exact hashed snapshot bytes in memory so
/// identity `GET` and `Range` serve the exact bytes covered by the strong `ETag`.
pub const INLINE_VERIFIED_LIMIT: u64 = 64 * 1024;

/// Outcome of materializing an immutable body snapshot against a prior `VerifiedContent`.
#[derive(Debug)]
pub enum BodySnapshotOutcome {
    Ready(VerifiedBodySnapshot),
    Unavailable,
    SourceMutated,
}
/// Identity `GET` and `206 Partial Content` responses only emit a strong `ETag`
/// when their body stream reads from an immutable `VerifiedBodySnapshot`.
#[derive(Debug)]
pub enum VerifiedBodySnapshot {
    Inline(Bytes),
    TempFile(TempSnapshot),
}

/// The file and its reservation travel together from creation through streaming.
#[derive(Debug)]
pub struct TempSnapshot {
    pub(crate) file: File,
    pub(crate) reservation: tokio::sync::OwnedSemaphorePermit,
}

impl TempSnapshot {
    fn create(
        base: &Path,
        budget: &std::sync::Arc<tokio::sync::Semaphore>,
        len: u64,
    ) -> io::Result<Self> {
        // Verified files are smaller than MAX_VERIFIED_FILE_SIZE. Round up to
        // bound both total bytes and the number of simultaneous open files.
        let units = len.div_ceil(1024 * 1024).max(1) as u32;
        let reservation = budget
            .clone()
            .try_acquire_many_owned(units)
            .map_err(|_| io::Error::other("snapshot budget exhausted"))?;
        let file = open_anonymous_temp_file(base)?;
        Ok(Self { file, reservation })
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedContent {
    pub hash: blake3::Hash,
    pub len: u64,
    pub stamp: HandleStamp,
    pub inline_bytes: Option<Bytes>,
}

impl VerifiedContent {
    pub fn strong_etag(&self) -> String {
        format!("v1-{}", self.hash.to_hex())
    }

    pub fn quoted_strong_etag(&self) -> String {
        format!("\"{}\"", self.strong_etag())
    }

    /// Re-verify that `file` still refers to the same underlying file object and
    /// holds the exact byte length and BLAKE3 digest captured by this snapshot.
    /// Link-count / permission `st_ctime` changes (such as `rename` or `unlink`
    /// over an open descriptor) are allowed when content bytes match identically.
    pub fn matches_open_file(&self, file: &mut File) -> bool {
        let Ok(before) = HandleStamp::from_open_file(file) else {
            return false;
        };
        if !before.same_file_identity(&self.stamp) || before.len != self.len {
            return false;
        }
        let Ok((hash, bytes_read)) = hash_open_file_bounded(file, self.len) else {
            return false;
        };
        let Ok(after) = HandleStamp::from_open_file(file) else {
            return false;
        };
        bytes_read == self.len
            && after.same_file_identity(&self.stamp)
            && before.same_data_metadata(&after)
            && hash == self.hash
    }

    /// Materialize an immutable body snapshot (`Inline` for `<= 64 KiB` or an
    /// anonymous/delete-on-close `TempFile` for `> 64 KiB`) while confirming that
    /// the copied bytes hash to `self.hash`.
    pub(crate) fn materialize_temp_snapshot(
        &self,
        file: &mut File,
        snapshot_base_dir: &Path,
        budget: &std::sync::Arc<tokio::sync::Semaphore>,
        span: std::ops::Range<u64>,
    ) -> BodySnapshotOutcome {
        if let Some(bytes) = &self.inline_bytes {
            return BodySnapshotOutcome::Ready(VerifiedBodySnapshot::Inline(bytes.clone()));
        }
        let Ok(before) = HandleStamp::from_open_file(file) else {
            return BodySnapshotOutcome::SourceMutated;
        };
        if !before.same_file_identity(&self.stamp) || before.len != self.len {
            return BodySnapshotOutcome::SourceMutated;
        }
        let Ok(mut snap) = TempSnapshot::create(snapshot_base_dir, budget, span.end - span.start)
        else {
            return BodySnapshotOutcome::Unavailable;
        };
        if file.rewind().is_err() {
            return BodySnapshotOutcome::Unavailable;
        }
        let mut hasher = blake3::Hasher::new();
        let mut total = 0_u64;
        let mut chunk = [0_u8; 64 * 1024];
        loop {
            match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    total += read as u64;
                    if total > self.len {
                        let _ = file.rewind();
                        return BodySnapshotOutcome::SourceMutated;
                    }
                    hasher.update(&chunk[..read]);
                    // Verify the complete representation but only spool the requested bytes.
                    let offset = total - read as u64;
                    let start = span.start.max(offset);
                    let end = span.end.min(total);
                    if start < end
                        && snap
                            .file
                            .write_all(&chunk[(start - offset) as usize..(end - offset) as usize])
                            .is_err()
                    {
                        let _ = file.rewind();
                        return BodySnapshotOutcome::Unavailable;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let _ = file.rewind();
                    return BodySnapshotOutcome::Unavailable;
                }
            }
        }
        let _ = file.rewind();
        let Ok(after) = HandleStamp::from_open_file(file) else {
            return BodySnapshotOutcome::SourceMutated;
        };
        if total != self.len
            || !after.same_file_identity(&self.stamp)
            || !before.same_data_metadata(&after)
            || hasher.finalize() != self.hash
        {
            return BodySnapshotOutcome::SourceMutated;
        }
        if snap.file.flush().is_err() || snap.file.rewind().is_err() {
            return BodySnapshotOutcome::Unavailable;
        }
        BodySnapshotOutcome::Ready(VerifiedBodySnapshot::TempFile(snap))
    }
}

#[derive(Debug, Clone, Default)]
pub enum ContentVersion {
    #[default]
    Unverified,
    Verified(VerifiedContent),
}

impl ContentVersion {
    pub fn verified(&self) -> Option<&VerifiedContent> {
        match self {
            Self::Verified(verified) => Some(verified),
            Self::Unverified => None,
        }
    }

    pub fn strong_etag(&self) -> Option<String> {
        self.verified().map(VerifiedContent::strong_etag)
    }

    pub fn quoted_strong_etag(&self) -> Option<String> {
        self.verified().map(VerifiedContent::quoted_strong_etag)
    }

    /// Compute a verified content version from an already-opened file handle
    /// without allocating a temporary body snapshot file (`HEAD`, `PROPFIND`,
    /// `WriteConditions`, and conditional/compressed short-circuits).
    pub fn from_open_file(file: &mut File, metadata: &Metadata) -> io::Result<Self> {
        Self::from_open_file_with_snapshot(file, metadata, None).map(|(version, _)| version)
    }

    /// Compute a verified content version and, when `snapshot_base_dir` is `Some`,
    /// capture an immutable body snapshot (`Inline` for `<= 64 KiB` or an anonymous /
    /// delete-on-close `TempFile` for `> 64 KiB`) in the same read pass.
    /// If `snapshot_base_dir` is `Some` on a `> 64 KiB` file and the temporary
    /// snapshot file cannot be created or written, degrades cleanly to `Unverified`.
    pub(crate) fn from_open_file_with_snapshot(
        file: &mut File,
        metadata: &Metadata,
        snapshot_base_dir: Option<(&Path, &std::sync::Arc<tokio::sync::Semaphore>)>,
    ) -> io::Result<(Self, Option<VerifiedBodySnapshot>)> {
        if !metadata.is_file()
            || is_device(&metadata.file_type())
            || metadata.len() >= MAX_VERIFIED_FILE_SIZE
        {
            return Ok((Self::Unverified, None));
        }

        for _ in 0..2 {
            let stamp_before = HandleStamp::from_open_file(file)?;
            if stamp_before.len >= MAX_VERIFIED_FILE_SIZE {
                file.rewind()?;
                return Ok((Self::Unverified, None));
            }
            let within_coarse_window = stamp_before.is_within_coarse_window();
            file.rewind()?;

            let (hash, bytes_read, inline_bytes, mut snap_file) =
                if stamp_before.len <= INLINE_VERIFIED_LIMIT {
                    let cap = (stamp_before.len as usize).min(INLINE_VERIFIED_LIMIT as usize);
                    let mut buf = Vec::with_capacity(cap);
                    let read_result = (&mut *file)
                        .take(INLINE_VERIFIED_LIMIT + 1)
                        .read_to_end(&mut buf);
                    if let Err(err) = read_result {
                        let _ = file.rewind();
                        return Err(err);
                    }
                    let len = buf.len() as u64;
                    let hash = blake3::hash(&buf);
                    let inline = (len <= INLINE_VERIFIED_LIMIT).then(|| Bytes::from(buf));
                    (hash, len, inline, None)
                } else {
                    let mut snap = match snapshot_base_dir {
                        Some((base_dir, budget)) => {
                            match TempSnapshot::create(base_dir, budget, stamp_before.len) {
                                Ok(temp) => Some(temp),
                                Err(_) => {
                                    let _ = file.rewind();
                                    return Ok((Self::Unverified, None));
                                }
                            }
                        }
                        None => None,
                    };
                    let mut hasher = blake3::Hasher::new();
                    let mut total = 0_u64;
                    let mut chunk = vec![0_u8; 64 * 1024];
                    loop {
                        match file.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(read) => {
                                hasher.update(&chunk[..read]);
                                total += read as u64;
                                if total > stamp_before.len {
                                    break;
                                }
                                if let Some(temp) = snap.as_mut()
                                    && temp.file.write_all(&chunk[..read]).is_err()
                                {
                                    let _ = file.rewind();
                                    return Ok((Self::Unverified, None));
                                }
                            }
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Err(err) => {
                                let _ = file.rewind();
                                return Err(err);
                            }
                        }
                    }
                    (hasher.finalize(), total, None, snap)
                };

            file.rewind()?;
            let stamp_mid = HandleStamp::from_open_file(file)?;
            if bytes_read != stamp_before.len || stamp_before != stamp_mid {
                continue;
            }
            if let Some(temp) = snap_file.as_mut()
                && (temp.file.flush().is_err() || temp.file.rewind().is_err())
            {
                return Ok((Self::Unverified, None));
            }
            let make_body_snapshot = |inline: &Option<Bytes>, snap: Option<TempSnapshot>| {
                if let Some(temp) = snap {
                    Some(VerifiedBodySnapshot::TempFile(temp))
                } else {
                    snapshot_base_dir.and_then(|_| inline.clone().map(VerifiedBodySnapshot::Inline))
                }
            };
            // Static files already outside the coarse clock tick window before Pass 1
            // started need only one read pass once `stamp_before == stamp_mid`; freshly
            // modified files run Pass 2 even if Pass 1 itself took longer than 100 ms.
            if !within_coarse_window {
                let body_snapshot = make_body_snapshot(&inline_bytes, snap_file);
                return Ok((
                    Self::Verified(VerifiedContent {
                        hash,
                        len: bytes_read,
                        stamp: stamp_mid,
                        inline_bytes,
                    }),
                    body_snapshot,
                ));
            }
            let (confirm_hash, confirm_len) = hash_open_file_bounded(file, bytes_read)?;
            let stamp_after = HandleStamp::from_open_file(file)?;
            if confirm_len == bytes_read
                && confirm_hash == hash
                && stamp_after.same_file_identity(&stamp_before)
                && stamp_after.same_data_metadata(&stamp_before)
            {
                let body_snapshot = make_body_snapshot(&inline_bytes, snap_file);
                return Ok((
                    Self::Verified(VerifiedContent {
                        hash,
                        len: bytes_read,
                        stamp: stamp_after,
                        inline_bytes,
                    }),
                    body_snapshot,
                ));
            }
        }

        file.rewind()?;
        Ok((Self::Unverified, None))
    }
}

fn hash_open_file_bounded(file: &mut File, expected_len: u64) -> io::Result<(blake3::Hash, u64)> {
    file.rewind()?;
    let mut hasher = blake3::Hasher::new();
    let mut total = 0_u64;
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                hasher.update(&chunk[..read]);
                total += read as u64;
                if total > expected_len {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                let _ = file.rewind();
                return Err(err);
            }
        }
    }
    file.rewind()?;
    Ok((hasher.finalize(), total))
}

/// Metadata and optional verified strong validator for an existing filesystem entry.
pub struct PathValidatorSnapshot {
    pub metadata: Metadata,
    pub etag: Option<String>,
}

/// Query path metadata and only open/hash the file when `compute_etag` is requested.
pub fn path_metadata_for_conditions(
    path: &Path,
    compute_etag: bool,
) -> io::Result<PathValidatorSnapshot> {
    if !compute_etag {
        let metadata = std::fs::metadata(path)?;
        return Ok(PathValidatorSnapshot {
            metadata,
            etag: None,
        });
    }
    path_metadata_and_validator(path)
}

/// Inspect an existing path's metadata and compute its strong validator when it is
/// a readable regular file whose snapshot can be verified. Degrades to `etag: None`
/// if handle identity or content reading is unavailable.
pub fn path_metadata_and_validator(path: &Path) -> io::Result<PathValidatorSnapshot> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file()
        || is_device(&metadata.file_type())
        || metadata.len() >= MAX_VERIFIED_FILE_SIZE
    {
        return Ok(PathValidatorSnapshot {
            metadata,
            etag: None,
        });
    }
    match File::open(path) {
        Ok(mut file) => {
            let Ok(file_meta) = file.metadata() else {
                return Ok(PathValidatorSnapshot {
                    metadata,
                    etag: None,
                });
            };
            let etag = ContentVersion::from_open_file(&mut file, &file_meta)
                .ok()
                .and_then(|version| version.strong_etag());
            Ok(PathValidatorSnapshot {
                metadata: file_meta,
                etag,
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(error),
        Err(_) => Ok(PathValidatorSnapshot {
            metadata,
            etag: None,
        }),
    }
}

#[cfg(test)]
pub fn path_metadata_and_etag(path: &Path) -> io::Result<(Metadata, String)> {
    let snapshot = path_metadata_and_validator(path)?;
    let etag = snapshot.etag.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "resource does not have a verified strong entity tag",
        )
    })?;
    Ok((snapshot.metadata, etag))
}
