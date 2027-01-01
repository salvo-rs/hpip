use std::fs::{File, Metadata};
use std::io;
#[cfg(test)]
use std::os::windows::fs::MetadataExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_NOT_SUPPORTED, FILETIME,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_TEMPORARY, FILE_BASIC_INFO,
    FILE_FLAG_DELETE_ON_CLOSE, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FileBasicInfo, FileIdInfo, GetFileAttributesW, GetFileInformationByHandle,
    GetFileInformationByHandleEx, SetFileTime,
};

/// Get windows-style attributes for the specified file
pub fn win32_file_attributes(_: &Metadata, path: &Path) -> u32 {
    use std::os::windows::ffi::OsStrExt;
    let mut buf: Vec<u16> = path.as_os_str().encode_wide().collect();
    if buf.contains(&0) {
        return 0;
    }
    buf.push(0);
    unsafe { GetFileAttributesW(buf.as_ptr()) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsFileIdentity {
    Basic { volume: u32, index: u64 },
    Full { volume: u64, file_id: u128 },
}

/// Point-in-time identity and MFT change stamp queried from an open file handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleStamp {
    pub identity: WindowsFileIdentity,
    pub len: u64,
    pub creation_time: u64,
    pub last_write_time: u64,
    pub change_time: Option<i64>,
}

impl HandleStamp {
    pub fn from_raw_file(file: &impl AsRawHandle) -> io::Result<Self> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // The borrowed file keeps this handle alive for the complete query.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut identity = FILE_ID_INFO::default();
        // ReFS requires the full 128-bit ID; the basic 64-bit index is not unique.
        let identity = if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle() as _,
                FileIdInfo,
                (&mut identity as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        } != 0
        {
            Ok(identity)
        } else {
            Err(io::Error::last_os_error())
        };
        let resolved_identity = resolve_windows_identity(&info, identity)?;

        let mut basic = FILE_BASIC_INFO::default();
        let change_time = if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle() as _,
                FileBasicInfo,
                (&mut basic as *mut FILE_BASIC_INFO).cast(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        } != 0
        {
            Some(basic.ChangeTime)
        } else {
            let error = io::Error::last_os_error();
            if is_legacy_unsupported_query(&error) {
                None
            } else {
                return Err(error);
            }
        };

        let combine = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
        Ok(Self {
            identity: resolved_identity,
            len: combine(info.nFileSizeHigh, info.nFileSizeLow),
            creation_time: combine(
                info.ftCreationTime.dwHighDateTime,
                info.ftCreationTime.dwLowDateTime,
            ),
            last_write_time: combine(
                info.ftLastWriteTime.dwHighDateTime,
                info.ftLastWriteTime.dwLowDateTime,
            ),
            change_time,
        })
    }

    pub fn from_open_file(file: &File) -> io::Result<Self> {
        Self::from_raw_file(file)
    }

    pub async fn from_tokio_file(file: &tokio::fs::File) -> io::Result<Self> {
        Self::from_raw_file(file)
    }

    /// Capture a handle stamp via a short-lived attribute-only handle (closed immediately)
    /// so large `PROPFIND Depth: 1` walks do not hold hundreds of open handles simultaneously.
    pub fn capture_for_deferred_open(path: &Path, _metadata: &Metadata) -> Option<Self> {
        let attr_file = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .open(path)
            .ok()?;
        Self::from_raw_file(&attr_file).ok()
    }

    pub fn same_file_identity(&self, other: &Self) -> bool {
        self.identity == other.identity
    }

    /// Compare identity, size, creation time, and modification time while ignoring
    /// MFT `ChangeTime` updates caused by link/attribute operations on an open handle.
    pub fn same_data_metadata(&self, other: &Self) -> bool {
        self.same_file_identity(other)
            && self.len == other.len
            && self.creation_time == other.creation_time
            && self.last_write_time == other.last_write_time
    }

    /// Returns true when `ChangeTime` is unavailable or recent enough that a subsequent
    /// write and timestamp restore could share the same filesystem clock tick.
    pub fn is_within_coarse_window(&self) -> bool {
        let Some(change_time) = self.change_time else {
            return true;
        };
        if change_time <= 0 {
            return true;
        }
        let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
            return true;
        };
        // Win32 FILETIME epoch (1601-01-01) is 11644473600 seconds before UNIX_EPOCH, in 100ns
        // units.
        let now_ticks = (now.as_nanos() / 100).saturating_add(116_444_736_000_000_000);
        let stamp_ticks = change_time as u128;
        now_ticks <= stamp_ticks.saturating_add(1_000_000)
    }
}

/// Create a short-lived read/write temporary file inside `base_dir` backed by
/// `FILE_ATTRIBUTE_TEMPORARY` (RAM cache preference) and `FILE_FLAG_DELETE_ON_CLOSE`
/// (automatic kernel deletion when the handle closes).
pub fn open_anonymous_temp_file(base_dir: &Path) -> io::Result<File> {
    std::fs::create_dir_all(base_dir)?;
    for _ in 0..4 {
        let mut rnd = [0_u8; 16];
        getrandom::fill(&mut rnd)
            .map_err(|err| io::Error::other(format!("getrandom failed: {err}")))?;
        let candidate = base_dir.join(format!(".hpip-snap-{:032x}.tmp", u128::from_le_bytes(rnd)));
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_DELETE)
            .attributes(FILE_ATTRIBUTE_TEMPORARY)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(&candidate)
        {
            Ok(file) => return Ok(file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique snapshot temporary file",
    ))
}

fn is_legacy_unsupported_query(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(
            ERROR_INVALID_FUNCTION
                | ERROR_NOT_SUPPORTED
                | ERROR_INVALID_PARAMETER
                | ERROR_CALL_NOT_IMPLEMENTED
        )
    )
}

fn resolve_windows_identity(
    info: &BY_HANDLE_FILE_INFORMATION,
    identity: io::Result<FILE_ID_INFO>,
) -> io::Result<WindowsFileIdentity> {
    let combine = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
    let basic_identity = || WindowsFileIdentity::Basic {
        volume: info.dwVolumeSerialNumber,
        index: combine(info.nFileIndexHigh, info.nFileIndexLow),
    };
    match identity {
        // MS-FSCC specifies zero for file systems without 128-bit IDs.
        Ok(identity) if identity.FileId.Identifier == [0; 16] => Ok(basic_identity()),
        Ok(identity) if identity.FileId.Identifier == [0xff; 16] => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file identity is unavailable",
        )),
        Ok(identity) => Ok(WindowsFileIdentity::Full {
            volume: identity.VolumeSerialNumber,
            file_id: u128::from_le_bytes(identity.FileId.Identifier),
        }),
        // With a fixed valid class and buffer, legacy implementations can reject
        // FileIdInfo as an invalid parameter. Other query errors remain errors.
        Err(error) if is_legacy_unsupported_query(&error) => Ok(basic_identity()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
fn etag_with_identity(
    info: &BY_HANDLE_FILE_INFORMATION,
    identity: io::Result<FILE_ID_INFO>,
) -> io::Result<String> {
    let combine = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
    let identity = match resolve_windows_identity(info, identity)? {
        WindowsFileIdentity::Basic { volume, index } => format!("{volume:x}-{index:x}"),
        WindowsFileIdentity::Full { volume, file_id } => format!("{volume:x}-{file_id:032x}"),
    };
    Ok(format!(
        "{}-{:x}-{}-{}",
        identity,
        combine(info.nFileSizeHigh, info.nFileSizeLow),
        combine(
            info.ftCreationTime.dwHighDateTime,
            info.ftCreationTime.dwLowDateTime
        ),
        combine(
            info.ftLastWriteTime.dwHighDateTime,
            info.ftLastWriteTime.dwLowDateTime
        ),
    ))
}

/// Check if file is marked executable
#[inline(always)]
pub fn file_executable(_: &Metadata) -> bool {
    true
}

pub fn set_executable(_: &Path, _: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "executable attributes are not writable on Windows",
    ))
}

pub fn set_mtime(f: &Path, ms: u64) -> io::Result<()> {
    set_times(f, Some(ms), None, None)
}

pub fn set_mtime_f(f: &File, ms: u64) -> io::Result<()> {
    set_times_f(f, Some(ms), None, None)
}

pub fn set_times_f(
    f: &File,
    mtime_ms: Option<u64>,
    atime_ms: Option<u64>,
    ctime_ms: Option<u64>,
) -> io::Result<()> {
    if mtime_ms.is_some() || atime_ms.is_some() || ctime_ms.is_some() {
        let ctime = ctime_ms.map(ms_to_filetime).transpose()?;
        let atime = atime_ms.map(ms_to_filetime).transpose()?;
        let mtime = mtime_ms.map(ms_to_filetime).transpose()?;
        let result = unsafe {
            SetFileTime(
                f.as_raw_handle() as _,
                ctime.as_ref().map_or(std::ptr::null(), |value| value),
                atime.as_ref().map_or(std::ptr::null(), |value| value),
                mtime.as_ref().map_or(std::ptr::null(), |value| value),
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn set_times(
    f: &Path,
    mtime_ms: Option<u64>,
    atime_ms: Option<u64>,
    ctime_ms: Option<u64>,
) -> io::Result<()> {
    if mtime_ms.is_some() || atime_ms.is_some() || ctime_ms.is_some() {
        let file = File::options().write(true).open(f)?;
        set_times_f(&file, mtime_ms, atime_ms, ctime_ms)?;
    }
    Ok(())
}

/// FILETIME is in increments of 100ns, and in the Win32 epoch
fn ms_to_filetime(ms: u64) -> io::Result<FILETIME> {
    let ft = ms
        .checked_mul(10_000)
        .and_then(|value| value.checked_add(116444736000000000))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "timestamp is out of range"))?;
    Ok(FILETIME {
        dwLowDateTime: (ft & 0xFFFFFFFF) as u32,
        dwHighDateTime: (ft >> 32) as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestDir;

    #[test]
    fn full_file_ids_distinguish_identical_basic_indexes_and_preserve_volume_bits() {
        let basic = BY_HANDLE_FILE_INFORMATION {
            dwVolumeSerialNumber: 7,
            nFileIndexLow: 9,
            ..Default::default()
        };
        let mut first = FILE_ID_INFO {
            VolumeSerialNumber: 0x1122_3344_0000_0007,
            ..Default::default()
        };
        first.FileId.Identifier[0] = 9;
        let mut second = first;
        second.FileId.Identifier[15] = 1;
        let first_tag = etag_with_identity(&basic, Ok(first)).unwrap();
        let second_tag = etag_with_identity(&basic, Ok(second)).unwrap();
        assert_ne!(first_tag, second_tag);
        assert!(first_tag.starts_with("1122334400000007-00000000000000000000000000000009-"));
        second.VolumeSerialNumber ^= 1_u64 << 63;
        assert_ne!(second_tag, etag_with_identity(&basic, Ok(second)).unwrap());
    }

    #[test]
    fn legacy_id_queries_fall_back_without_hiding_unrelated_errors() {
        let basic = BY_HANDLE_FILE_INFORMATION {
            dwVolumeSerialNumber: 7,
            nFileIndexLow: 9,
            ..Default::default()
        };
        for code in [
            ERROR_INVALID_FUNCTION,
            ERROR_NOT_SUPPORTED,
            ERROR_INVALID_PARAMETER,
            ERROR_CALL_NOT_IMPLEMENTED,
        ] {
            assert_eq!(
                etag_with_identity(&basic, Err(io::Error::from_raw_os_error(code as i32))).unwrap(),
                "7-9-0-0-0"
            );
        }
        for code in [5, 6, 32, 1117] {
            assert_eq!(
                etag_with_identity(&basic, Err(io::Error::from_raw_os_error(code)))
                    .unwrap_err()
                    .raw_os_error(),
                Some(code)
            );
        }
        assert_eq!(
            etag_with_identity(&basic, Ok(FILE_ID_INFO::default())).unwrap(),
            "7-9-0-0-0"
        );
        let mut unknown = FILE_ID_INFO::default();
        unknown.FileId.Identifier = [0xff; 16];
        assert_eq!(
            etag_with_identity(&basic, Ok(unknown)).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn restored_times_do_not_reuse_replaced_file_tags_or_encoded_content() {
        use std::io::Read;

        use salvo::prelude::*;
        use salvo::test::{ResponseExt, TestClient};

        let directory = TestDir::new();
        let path = directory.path().join("file.txt");
        let original = "original document content\n".repeat(2000);
        let replacement = "replaced document content\n".repeat(2000);
        assert_eq!(original.len(), replacement.len());
        std::fs::write(&path, &original).unwrap();
        let service = Service::new(crate::build_router(crate::test_support::config(
            directory.path(),
            &["-w", "-d"],
        )));
        let update = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:"><D:set><D:prop><Z:Win32CreationTime>2020-09-13T12:26:40Z</Z:Win32CreationTime><Z:Win32LastModifiedTime>2020-09-13T12:26:40Z</Z:Win32LastModifiedTime></D:prop></D:set></D:propertyupdate>"#;
        let patch = || {
            salvo::test::RequestBuilder::new(
                "http://localhost/file.txt",
                "PROPPATCH".parse().unwrap(),
            )
            .add_header("Content-Type", "application/xml", true)
            .body(update)
        };
        assert_eq!(
            patch().send(&service).await.status_code,
            Some(StatusCode::MULTI_STATUS)
        );
        let before = path.metadata().unwrap();
        let mut old_tags = Vec::new();
        for coding in ["identity", "gzip"] {
            let mut response = TestClient::get("http://localhost/file.txt")
                .add_header("Accept-Encoding", coding, true)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::OK));
            old_tags.push(response.headers()["etag"].to_str().unwrap().to_owned());
            let bytes = response.take_bytes(None).await.unwrap();
            let decoded = if coding == "gzip" {
                let mut decoded = String::new();
                flate2::read::GzDecoder::new(bytes.as_ref())
                    .read_to_string(&mut decoded)
                    .unwrap();
                decoded
            } else {
                String::from_utf8(bytes.to_vec()).unwrap()
            };
            assert_eq!(decoded, original);
        }
        assert_eq!(
            TestClient::put("http://localhost/file.txt")
                .body(replacement.clone())
                .send(&service)
                .await
                .status_code,
            Some(StatusCode::NO_CONTENT)
        );
        assert_eq!(
            patch().send(&service).await.status_code,
            Some(StatusCode::MULTI_STATUS)
        );
        let after = path.metadata().unwrap();
        assert_eq!(before.creation_time(), after.creation_time());
        assert_eq!(before.last_write_time(), after.last_write_time());
        assert_eq!(before.file_size(), after.file_size());
        let mut new_tags = Vec::new();
        for (coding, old_tag) in ["identity", "gzip"].into_iter().zip(&old_tags) {
            let mut response = TestClient::get("http://localhost/file.txt")
                .add_header("Accept-Encoding", coding, true)
                .add_header("If-None-Match", old_tag, true)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::OK));
            let new_tag = response.headers()["etag"].to_str().unwrap().to_owned();
            assert_ne!(&new_tag, old_tag);
            let bytes = response.take_bytes(None).await.unwrap();
            let decoded = if coding == "gzip" {
                let mut decoded = String::new();
                flate2::read::GzDecoder::new(bytes.as_ref())
                    .read_to_string(&mut decoded)
                    .unwrap();
                decoded
            } else {
                String::from_utf8(bytes.to_vec()).unwrap()
            };
            assert_eq!(decoded, replacement);
            let mut head = TestClient::head("http://localhost/file.txt")
                .add_header("Accept-Encoding", coding, true)
                .send(&service)
                .await;
            assert_eq!(head.status_code, Some(StatusCode::OK));
            assert_eq!(head.headers()["etag"], new_tag);
            assert!(head.take_bytes(None).await.unwrap().is_empty());
            let response = TestClient::get("http://localhost/file.txt")
                .add_header("Accept-Encoding", coding, true)
                .add_header("If-None-Match", &new_tag, true)
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::NOT_MODIFIED));
            new_tags.push(new_tag);
        }
        let mut range = TestClient::get("http://localhost/file.txt")
            .add_header("Accept-Encoding", "identity", true)
            .add_header("Range", "bytes=0-7", true)
            .add_header("If-Range", &new_tags[0], true)
            .send(&service)
            .await;
        assert_eq!(range.status_code, Some(StatusCode::PARTIAL_CONTENT));
        assert_eq!(range.headers()["etag"], new_tags[0]);
        assert_eq!(
            range.take_bytes(None).await.unwrap().as_ref(),
            &replacement.as_bytes()[..8]
        );
        let stale = TestClient::put("http://localhost/file.txt")
            .add_header("If-Match", &old_tags[0], true)
            .body(original)
            .send(&service)
            .await;
        assert_eq!(stale.status_code, Some(StatusCode::PRECONDITION_FAILED));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), replacement);
        let updated = TestClient::put("http://localhost/file.txt")
            .add_header("If-Match", &new_tags[0], true)
            .body(replacement.clone())
            .send(&service)
            .await;
        assert_eq!(updated.status_code, Some(StatusCode::NO_CONTENT));
        let current_tag = format!(
            "\"{}\"",
            crate::util::path_metadata_and_etag(&path).unwrap().1
        );
        let response = patch()
            .add_header("If-Match", &current_tag, true)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::MULTI_STATUS));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), replacement);
    }

    #[test]
    fn timestamps_propagate_errors_and_reject_overflow() {
        let directory = TestDir::new();
        let path = directory.path().join("file");
        std::fs::write(&path, b"fixture").unwrap();
        set_mtime(&path, 1_600_000_000_123).unwrap();
        let expected = ms_to_filetime(1_600_000_000_123).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().last_write_time(),
            u64::from(expected.dwLowDateTime) | (u64::from(expected.dwHighDateTime) << 32)
        );
        assert!(set_mtime(&directory.path().join("missing"), 1).is_err());
        assert!(set_mtime(&path, u64::MAX).is_err());
    }

    #[test]
    fn win32_file_attributes_rejects_interior_nul_without_querying_prefix() {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let directory = TestDir::new();
        let real_path = directory.path().join("prefix.txt");
        std::fs::write(&real_path, b"fixture").unwrap();
        let metadata = std::fs::metadata(&real_path).unwrap();
        assert_ne!(win32_file_attributes(&metadata, &real_path), 0);

        let mut wide: Vec<u16> = real_path.as_os_str().encode_wide().collect();
        wide.push(0);
        wide.extend("ignored_suffix".encode_utf16());
        let nul_path = std::path::PathBuf::from(OsString::from_wide(&wide));
        assert_eq!(win32_file_attributes(&metadata, &nul_path), 0);
    }
}
