use std::fs::{File, Metadata};
use std::io::{self, Read, Seek};
use std::path::Path;

use salvo::hyper::body::Bytes;

use super::file::is_device;
use super::os::HandleStamp;
use crate::encoding::MAX_ENCODING_SIZE;

/// Maximum regular-file size eligible for snapshot digest verification.
pub const MAX_VERIFIED_FILE_SIZE: u64 = MAX_ENCODING_SIZE;

/// Small verified files retain their exact hashed snapshot bytes in memory so
/// identity `GET` and `Range` serve the exact bytes covered by the strong `ETag`.
pub const INLINE_VERIFIED_LIMIT: u64 = 64 * 1024;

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

    /// Re-verify that `file` still has the exact handle stamp, byte length, and
    /// BLAKE3 digest captured by this snapshot, catching in-place writes even when
    /// timestamps were restored within a single coarse kernel clock tick.
    pub fn matches_open_file(&self, file: &mut File) -> bool {
        let Ok(before) = HandleStamp::from_open_file(file) else {
            return false;
        };
        if before != self.stamp || before.len != self.len {
            return false;
        }
        let Ok((hash, bytes_read)) = hash_open_file_bounded(file, self.len) else {
            return false;
        };
        let Ok(after) = HandleStamp::from_open_file(file) else {
            return false;
        };
        bytes_read == self.len && after == self.stamp && hash == self.hash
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

    /// Compute a verified content version from an already-opened file handle.
    /// Never reads or seeks special/device files or directories.
    pub fn from_open_file(file: &mut File, metadata: &Metadata) -> io::Result<Self> {
        if !metadata.is_file()
            || is_device(&metadata.file_type())
            || metadata.len() >= MAX_VERIFIED_FILE_SIZE
        {
            return Ok(Self::Unverified);
        }

        for _ in 0..2 {
            let stamp_before = HandleStamp::from_open_file(file)?;
            if stamp_before.len >= MAX_VERIFIED_FILE_SIZE {
                file.rewind()?;
                return Ok(Self::Unverified);
            }
            file.rewind()?;

            let (hash, bytes_read, inline_bytes) = if stamp_before.len <= INLINE_VERIFIED_LIMIT {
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
                (hash, len, inline)
            } else {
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
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => {
                            let _ = file.rewind();
                            return Err(err);
                        }
                    }
                }
                (hasher.finalize(), total, None)
            };

            file.rewind()?;
            let stamp_mid = HandleStamp::from_open_file(file)?;
            if bytes_read != stamp_before.len || stamp_before != stamp_mid {
                continue;
            }
            let (confirm_hash, confirm_len) = hash_open_file_bounded(file, bytes_read)?;
            let stamp_after = HandleStamp::from_open_file(file)?;
            if confirm_len == bytes_read && confirm_hash == hash && stamp_after == stamp_before {
                return Ok(Self::Verified(VerifiedContent {
                    hash,
                    len: bytes_read,
                    stamp: stamp_after,
                    inline_bytes,
                }));
            }
        }

        file.rewind()?;
        Ok(Self::Unverified)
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

/// Inspect an existing path's metadata and compute its strong validator when it is
/// a readable regular file whose snapshot can be verified.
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
            let file_meta = file.metadata()?;
            let etag = ContentVersion::from_open_file(&mut file, &file_meta)?.strong_etag();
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
