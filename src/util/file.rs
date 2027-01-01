use std::ffi::OsStr;
use std::fs::{File, FileType, Metadata, OpenOptions};
use std::io::{self, Read, Seek};
use std::path::Path;
use std::str;

/// Open a path for reading without stalling on a writerless Unix FIFO, clearing
/// `O_NONBLOCK` once opened so regular file reads remain blocking.
pub fn open_read_nonblocking(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let source = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // The owned descriptor is valid for both fcntl calls. No other
        // descriptor or thread can change its flags during construction.
        let flags = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(source.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK) }
                < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(source)
}

/// Check if a path refers to a file (including Unix devices and Windows symlinks).
pub fn is_actually_file<P: AsRef<Path>>(tp: &FileType, p: P) -> bool {
    tp.is_file()
        || (tp.is_symlink()
            && std::fs::metadata(p)
                .map(|m| is_actually_file(&m.file_type(), ""))
                .unwrap_or(false))
        || is_device(tp)
}

/// Detect NUL or invalid UTF-8 in a bounded sample, completing a trailing character.
pub fn file_binary<P: AsRef<Path>>(path: P) -> bool {
    let path = path.as_ref();
    let Ok(metadata) = path.metadata() else {
        return true;
    };
    file_binary_with_metadata(path, &metadata)
}

pub fn file_binary_with_metadata(path: &Path, metadata: &Metadata) -> bool {
    // Do not open special files just to sniff their content: opening a FIFO can block.
    if !metadata.is_file() || is_device(&metadata.file_type()) {
        return true;
    }
    if metadata.len() == 0 {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return true;
    };
    read_sample_is_binary(&mut file).unwrap_or(true)
}

/// Classify whether an already-opened file handle is binary without reopening its path,
/// leaving regular files rewound to byte 0 and never reading or seeking special files.
pub fn file_binary_open_file(file: &mut File, metadata: &Metadata) -> io::Result<bool> {
    if !metadata.is_file() || is_device(&metadata.file_type()) {
        return Ok(true);
    }
    if metadata.len() == 0 {
        return Ok(false);
    }
    file.rewind()?;
    let result = read_sample_is_binary(file);
    let rewind_result = file.rewind();
    let is_binary = result?;
    rewind_result?;
    Ok(is_binary)
}

fn read_sample_is_binary(file: &mut File) -> io::Result<bool> {
    const SAMPLE: usize = 2048;
    let mut buffer = [0_u8; SAMPLE + 3];
    let mut length = 0;
    while length < SAMPLE {
        match file.read(&mut buffer[length..SAMPLE]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    if buffer[..length].contains(&0) {
        return Ok(true);
    }
    match str::from_utf8(&buffer[..length]) {
        Ok(_) => Ok(false),
        Err(error) if error.error_len().is_none() && length == SAMPLE => {
            // The sample may end inside one UTF-8 scalar. Read only its missing
            // continuation bytes, never the rest of an arbitrarily large file.
            let start = error.valid_up_to();
            let width = match buffer[start] {
                0xc2..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf4 => 4,
                _ => return Ok(true),
            };
            let end = start + width;
            match file.read_exact(&mut buffer[length..end]) {
                Ok(()) => Ok(str::from_utf8(&buffer[..end]).is_err()),
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(true),
                Err(err) => Err(err),
            }
        }
        Err(_) => Ok(true),
    }
}

/// Get the suffix for the icon to use to represent the given file.
pub fn file_icon_suffix<P: AsRef<Path>>(f: P, is_file: bool) -> &'static str {
    let path = f.as_ref();
    if !is_file {
        return "";
    }
    match mime_infer::from_last_extension(path).first_raw() {
        Some(m) if m.starts_with("image/") || m.starts_with("video/") => "_image",
        Some(m) if m.starts_with("text/") => "_text",
        Some(m) if m.starts_with("application/") => "_binary",
        None => {
            if file_binary(path) {
                ""
            } else {
                "_text"
            }
        }
        _ => "",
    }
}

/// Like `file_icon_suffix`, reusing already-queried file metadata when sniffing is needed.
pub fn file_icon_suffix_with_metadata(
    path: &Path,
    metadata: &Metadata,
    is_file: bool,
) -> &'static str {
    if !is_file {
        return "";
    }
    match mime_infer::from_last_extension(path).first_raw() {
        Some(m) if m.starts_with("image/") || m.starts_with("video/") => "_image",
        Some(m) if m.starts_with("text/") => "_text",
        Some(m) if m.starts_with("application/") => "_binary",
        None => {
            if file_binary_with_metadata(path, metadata) {
                ""
            } else {
                "_text"
            }
        }
        _ => "",
    }
}

/// Return the configured override or extension-inferred MIME type without touching disk,
/// or `None` when content sniffing is required.
pub fn guess_mime_type_from_extension(
    req_p: &Path,
    overrides: &std::collections::BTreeMap<std::ffi::OsString, String>,
) -> Option<String> {
    let ext = req_p.extension().unwrap_or(OsStr::new(""));
    if let Some(override_mime) = overrides.get(ext) {
        return Some(override_mime.clone());
    }
    mime_infer::from_last_extension(req_p)
        .first_raw()
        .map(str::to_owned)
}

/// Guess MIME type for a file, with override support.
pub fn guess_mime_type(
    req_p: &Path,
    overrides: &std::collections::BTreeMap<std::ffi::OsString, String>,
) -> String {
    guess_mime_type_from_extension(req_p, overrides).unwrap_or_else(|| {
        if file_binary(req_p) {
            "application/octet-stream".to_string()
        } else {
            "text/plain".to_string()
        }
    })
}

/// Like `guess_mime_type`, reusing already-queried file metadata when sniffing is needed.
pub fn guess_mime_type_with_metadata(
    req_p: &Path,
    metadata: &Metadata,
    overrides: &std::collections::BTreeMap<std::ffi::OsString, String>,
) -> String {
    guess_mime_type_from_extension(req_p, overrides).unwrap_or_else(|| {
        if file_binary_with_metadata(req_p, metadata) {
            "application/octet-stream".to_string()
        } else {
            "text/plain".to_string()
        }
    })
}

/// Like `guess_mime_type_with_metadata`, sampling directly from an already-opened
/// file handle when the extension is unknown and rewinding regular files to byte 0.
pub fn guess_mime_type_open_file(
    req_p: &Path,
    file: &mut File,
    metadata: &Metadata,
    overrides: &std::collections::BTreeMap<std::ffi::OsString, String>,
) -> io::Result<String> {
    if let Some(known) = guess_mime_type_from_extension(req_p, overrides) {
        return Ok(known);
    }

    Ok(if file_binary_open_file(file, metadata)? {
        "application/octet-stream".to_string()
    } else {
        "text/plain".to_string()
    })
}

/// Returns true when a served media type can execute active content in browsers.
pub fn is_scriptable_mime(mime_type: &str) -> bool {
    let Ok(parsed) = mime_type.parse::<mime::Mime>() else {
        return false;
    };
    let essence = parsed.essence_str();
    essence.eq_ignore_ascii_case("text/html")
        || essence.eq_ignore_ascii_case("text/xml")
        || essence.eq_ignore_ascii_case("application/xml")
        || essence.eq_ignore_ascii_case("text/xsl")
        || essence.eq_ignore_ascii_case("multipart/related")
        || essence.eq_ignore_ascii_case("message/rfc822")
        || parsed
            .suffix()
            .is_some_and(|suffix| suffix.as_str().eq_ignore_ascii_case("xml"))
}

/// Set baseline `X-Content-Type-Options: nosniff` on served files and sandbox active
/// document types when write mode is enabled, preventing uploaded HTML/SVG/XML documents
/// from running scripts in the server origin.
pub fn apply_hosted_file_security_headers(
    res: &mut salvo::Response,
    config: &crate::config::AppConfig,
    mime_type: &str,
) {
    if !config.has_additional_header("x-content-type-options")
        && !res
            .headers()
            .contains_key(salvo::http::header::X_CONTENT_TYPE_OPTIONS)
    {
        res.headers_mut().insert(
            salvo::http::header::X_CONTENT_TYPE_OPTIONS,
            salvo::http::HeaderValue::from_static("nosniff"),
        );
    }
    if config.writes_temp_dir.is_some()
        && is_scriptable_mime(mime_type)
        && !config.has_additional_header("content-security-policy")
    {
        res.headers_mut().insert(
            salvo::http::header::CONTENT_SECURITY_POLICY,
            salvo::http::HeaderValue::from_static("sandbox"),
        );
    }
}

// OS-specific implementations
#[cfg(target_os = "windows")]
pub fn is_device(_: &FileType) -> bool {
    false
}

#[cfg(not(target_os = "windows"))]
pub fn is_device(tp: &FileType) -> bool {
    use std::os::unix::fs::FileTypeExt;
    tp.is_block_device() || tp.is_char_device() || tp.is_fifo() || tp.is_socket()
}

/// Check file length. On most platforms this is just meta.len().
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub fn file_length<P: AsRef<Path> + ?Sized>(meta: &Metadata, _: &P) -> u64 {
    meta.len()
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn file_length<P: AsRef<Path> + ?Sized>(meta: &Metadata, _path: &P) -> u64 {
    use std::os::unix::fs::FileTypeExt;
    if meta.file_type().is_block_device() || meta.file_type().is_char_device() {
        // For block devices, try ioctl to get size; fallback to meta.len()
        meta.len()
    } else {
        meta.len()
    }
}

#[cfg(test)]
mod mime_sample_tests {
    use salvo::prelude::*;
    use salvo::test::{RequestBuilder, ResponseExt, TestClient};

    use super::*;
    use crate::test_support::{TestDir, config};

    #[test]
    fn valid_utf8_without_a_newline_is_text_and_invalid_bytes_stay_binary() {
        let directory = TestDir::new();
        let path = directory.path().join("sample");
        for content in [b"".as_slice(), b"hello", "中文".as_bytes(), b"hello\n"] {
            std::fs::write(&path, content).unwrap();
            assert!(!file_binary(&path), "{content:?}");
        }
        for content in [
            b"hello\0".as_slice(),
            b"hello\xff",
            b"hello\n\xff",
            b"\xe4\xb8",
        ] {
            std::fs::write(&path, content).unwrap();
            assert!(file_binary(&path), "{content:?}");
        }
    }

    #[test]
    fn a_sample_boundary_completes_one_utf8_scalar_but_rejects_incomplete_files() {
        let directory = TestDir::new();
        let path = directory.path().join("sample");
        for (padding, character) in [(2047, "é"), (2047, "中"), (2045, "😀")] {
            let mut content = vec![b'a'; padding];
            content.extend(character.as_bytes());
            content.extend(b"tail beyond sample");
            std::fs::write(&path, content).unwrap();
            assert!(!file_binary(&path));
        }
        for tail in [b"\xe4".as_slice(), b"\xe4xy"] {
            let mut content = vec![b'a'; 2047];
            content.extend(tail);
            std::fs::write(&path, content).unwrap();
            assert!(file_binary(&path));
        }
    }

    #[tokio::test]
    async fn extensionless_text_negotiates_for_get_and_head_without_changing_known_types() {
        let directory = TestDir::new();
        std::fs::write(directory.path().join("plain"), "hello").unwrap();
        std::fs::write(directory.path().join("unicode"), "中文").unwrap();
        std::fs::write(
            directory.path().join("known.png"),
            "text does not override the suffix",
        )
        .unwrap();
        let service = Service::new(crate::build_router(config(directory.path(), &[])));
        for path in ["plain", "unicode"] {
            for method in ["GET", "HEAD"] {
                let mut response = RequestBuilder::new(
                    format!("http://localhost/{path}"),
                    method.parse().unwrap(),
                )
                .add_header("Accept", "text/plain", true)
                .send(&service)
                .await;
                assert_eq!(response.status_code, Some(StatusCode::OK));
                assert_eq!(response.headers()["content-type"], "text/plain");
                if method == "GET" {
                    assert_eq!(
                        response.take_string().await.unwrap(),
                        std::fs::read_to_string(directory.path().join(path)).unwrap()
                    );
                }
            }
        }
        let response = TestClient::get("http://localhost/known.png")
            .add_header("Accept", "image/png", true)
            .send(&service)
            .await;
        assert_eq!(response.status_code, Some(StatusCode::OK));
        assert_eq!(response.headers()["content-type"], "image/png");
    }
}
