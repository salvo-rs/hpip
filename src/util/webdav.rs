use std::io::{Error as IoError, Result as IoResult};
use std::path::Path;
use std::{fmt, fs};

use xml::name::Name as XmlName;

use super::path::walk_dir;

macro_rules! xml_name {
    ($ns:expr, $ln:expr) => {
        XmlName {
            local_name: $ln,
            namespace: Some($ns.1),
            prefix: Some($ns.0),
        }
    };
}

/// Prefix and namespace URI for generic WebDAV elements
pub const WEBDAV_XML_NAMESPACE_DAV: (&str, &str) = ("D", "DAV:");

/// Prefix and namespace URI for elements specific to Windows clients
pub const WEBDAV_XML_NAMESPACE_MICROSOFT: (&str, &str) = ("Z", "urn:schemas-microsoft-com:");

/// Prefix and namespace URI for elements for Apache emulation
pub const WEBDAV_XML_NAMESPACE_APACHE: (&str, &str) = ("A", "http://apache.org/dav/props/");

/// All first-class-recognised prefix/namespace pairs.
/// `WEBDAV_XML_NAMESPACE_DAV` needs to be the first here.
pub const WEBDAV_XML_NAMESPACES: &[(&str, &str)] = &[
    WEBDAV_XML_NAMESPACE_DAV,
    WEBDAV_XML_NAMESPACE_MICROSOFT,
    WEBDAV_XML_NAMESPACE_APACHE,
];

/// Properties to return on empty body or `<allprop />` for non-Windows clients
pub const WEBDAV_ALLPROP_PROPERTIES_NON_WINDOWS: &[&[XmlName<'_>]] = &[&[
    xml_name!(WEBDAV_XML_NAMESPACE_DAV, "creationdate"),
    xml_name!(WEBDAV_XML_NAMESPACE_DAV, "getcontentlength"),
    xml_name!(WEBDAV_XML_NAMESPACE_DAV, "getcontenttype"),
    xml_name!(WEBDAV_XML_NAMESPACE_DAV, "getetag"),
    xml_name!(WEBDAV_XML_NAMESPACE_DAV, "getlastmodified"),
    xml_name!(WEBDAV_XML_NAMESPACE_DAV, "resourcetype"),
]];

/// Properties to return on empty body or `<allprop />` for Windows clients
pub const WEBDAV_ALLPROP_PROPERTIES_WINDOWS: &[&[XmlName<'_>]] = &[
    WEBDAV_ALLPROP_PROPERTIES_NON_WINDOWS[0],
    &[
        xml_name!(WEBDAV_XML_NAMESPACE_MICROSOFT, "Win32CreationTime"),
        xml_name!(WEBDAV_XML_NAMESPACE_MICROSOFT, "Win32FileAttributes"),
        xml_name!(WEBDAV_XML_NAMESPACE_MICROSOFT, "Win32LastAccessTime"),
        xml_name!(WEBDAV_XML_NAMESPACE_MICROSOFT, "Win32LastModifiedTime"),
    ],
];

/// Properties listed for a `<propname />` request
pub const WEBDAV_PROPNAME_PROPERTIES: &[&[XmlName<'_>]] = &[
    WEBDAV_ALLPROP_PROPERTIES_NON_WINDOWS[0],
    &[
        xml_name!(WEBDAV_XML_NAMESPACE_APACHE, "executable"),
        xml_name!(WEBDAV_XML_NAMESPACE_MICROSOFT, "Win32LastAccessTime"),
    ],
];

/// The WebDAV Depth header
#[derive(Debug, Copy, Clone, Hash, PartialOrd, Ord, PartialEq, Eq)]
pub enum Depth {
    Zero,
    One,
    Infinity,
}

impl Depth {
    /// Parse from a header value string
    pub fn parse(s: &str) -> Option<Depth> {
        match s.trim() {
            "0" => Some(Depth::Zero),
            "1" => Some(Depth::One),
            "infinity" | "Infinity" => Some(Depth::Infinity),
            _ => None,
        }
    }
}

impl fmt::Display for Depth {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Depth::Zero => f.write_str("0"),
            Depth::One => f.write_str("1"),
            Depth::Infinity => f.write_str("infinity"),
        }
    }
}

/// The WebDAV Overwrite header
#[derive(Debug, Copy, Clone, Hash, PartialOrd, Ord, PartialEq, Eq)]
pub struct Overwrite(pub bool);

impl Default for Overwrite {
    fn default() -> Overwrite {
        Overwrite(true)
    }
}

impl Overwrite {
    pub fn parse(s: &str) -> Option<Overwrite> {
        match s.trim() {
            "T" => Some(Overwrite(true)),
            "F" => Some(Overwrite(false)),
            _ => None,
        }
    }
}

/// Check if a User-Agent header indicates a Microsoft client
pub fn client_microsoft(user_agent: Option<&str>) -> bool {
    user_agent
        .map(|s| s.contains("Microsoft") || s.contains("microsoft"))
        .unwrap_or(false)
}

/// Symlink handling policy for recursive collection copies.
#[derive(Debug, Copy, Clone)]
pub enum SymlinkCopyPolicy<'a> {
    AllowAll,
    DenyAll,
    Sandbox(&'a Path),
}

/// Copy a directory recursively from `from` to `to`.
pub fn copy_dir(from: &Path, to: &Path) -> IoResult<Vec<(IoError, String)>> {
    copy_dir_with_policy(from, to, to, SymlinkCopyPolicy::AllowAll)
}

/// Copy a directory recursively from `from` to `to`, validating symlinks against
/// `policy` as resolved from their final `published_to` location.
pub fn copy_dir_with_policy(
    from: &Path,
    to: &Path,
    published_to: &Path,
    policy: SymlinkCopyPolicy<'_>,
) -> IoResult<Vec<(IoError, String)>> {
    // Disallow copying a directory into itself
    let source = from.canonicalize()?;
    let target = to
        .parent()
        .ok_or_else(|| IoError::other("destination has no parent"))?
        .canonicalize()?
        .join(
            to.file_name()
                .ok_or_else(|| IoError::other("destination has no name"))?,
        );
    if target.starts_with(&source) {
        return Err(IoError::other(
            "cannot copy to a path prefixed by the source path",
        ));
    }
    fs::create_dir(to)?;

    let canonical_sandbox = match policy {
        SymlinkCopyPolicy::Sandbox(root) => Some(root.canonicalize()?),
        SymlinkCopyPolicy::AllowAll | SymlinkCopyPolicy::DenyAll => None,
    };

    let mut errors = Vec::new();
    let mut copied_symlinks = Vec::new();
    for entry in walk_dir(from)
        .min_depth(1)
        .into_iter()
        .filter_entry(|entry| !super::path::is_internal_name(entry.file_name()))
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                let path = error
                    .path()
                    .unwrap_or(from)
                    .strip_prefix(from)
                    .unwrap_or(from)
                    .to_string_lossy()
                    .into_owned();
                errors.push((error.into(), path));
                continue;
            }
        };
        let source_metadata = match fs::symlink_metadata(entry.path()) {
            Ok(md) => md,
            Err(err) => {
                errors.push((err, entry.path().to_string_lossy().into_owned()));
                continue;
            }
        };

        let relative_path = entry
            .path()
            .strip_prefix(from)
            .expect("strip_prefix failed");
        let target_path = to.join(relative_path);

        if source_metadata.file_type().is_symlink() {
            match policy {
                SymlinkCopyPolicy::DenyAll => {
                    errors.push((
                        IoError::new(
                            std::io::ErrorKind::PermissionDenied,
                            "copying symbolic links is disabled",
                        ),
                        relative_path.to_string_lossy().into_owned(),
                    ));
                    continue;
                }
                SymlinkCopyPolicy::Sandbox(_) => {
                    let sandbox = canonical_sandbox.as_deref().unwrap();
                    if !super::path::is_descendant_of(entry.path(), sandbox) {
                        errors.push((
                            IoError::new(
                                std::io::ErrorKind::PermissionDenied,
                                "symbolic link target escapes hosted directory",
                            ),
                            relative_path.to_string_lossy().into_owned(),
                        ));
                        continue;
                    }
                    copied_symlinks.push(relative_path.to_path_buf());
                }
                SymlinkCopyPolicy::AllowAll => {}
            }
            if let Err(error) = copy_symlink(entry.path(), &target_path) {
                errors.push((error, relative_path.to_string_lossy().into_owned()));
            }
        } else if source_metadata.is_dir() {
            if let Err(e) = fs::create_dir(&target_path)
                .and_then(|()| fs::set_permissions(&target_path, source_metadata.permissions()))
            {
                errors.push((e, relative_path.to_string_lossy().into_owned()));
            }
        } else if source_metadata.is_file() {
            if let Err(error) = fs::copy(entry.path(), &target_path) {
                errors.push((error, relative_path.to_string_lossy().into_owned()));
            }
        } else {
            errors.push((
                IoError::new(std::io::ErrorKind::Unsupported, "cannot copy special file"),
                relative_path.to_string_lossy().into_owned(),
            ));
        }
    }

    if let Some(sandbox) = canonical_sandbox.as_deref()
        && !copied_symlinks.is_empty()
    {
        let dest_root = published_to
            .parent()
            .ok_or_else(|| IoError::other("destination has no parent"))?
            .canonicalize()?
            .join(
                published_to
                    .file_name()
                    .ok_or_else(|| IoError::other("destination has no name"))?,
            );
        for rel in copied_symlinks {
            match resolve_staged_symlink_in_sandbox(to, &dest_root, sandbox, &rel) {
                Ok(true) => {}
                Ok(false) => {
                    errors.push((
                        IoError::new(
                            std::io::ErrorKind::PermissionDenied,
                            "copied symbolic link target escapes hosted directory",
                        ),
                        rel.to_string_lossy().into_owned(),
                    ));
                }
                Err(error) => {
                    errors.push((error, rel.to_string_lossy().into_owned()));
                }
            }
        }
    }

    Ok(errors)
}

fn resolve_staged_symlink_in_sandbox(
    staging_root: &Path,
    dest_root: &Path,
    canonical_sandbox: &Path,
    relative_link: &Path,
) -> IoResult<bool> {
    let mut current = dest_root.to_path_buf();
    let mut remaining: std::collections::VecDeque<_> = relative_link
        .components()
        .map(|component| component.as_os_str().to_owned())
        .collect();
    let mut links_left = super::MAX_SYMLINKS;
    while let Some(part) = remaining.pop_front() {
        match Path::new(&part).components().next() {
            Some(std::path::Component::Prefix(_)) => current = std::path::PathBuf::from(part),
            Some(std::path::Component::RootDir) => {
                current.push(std::path::MAIN_SEPARATOR_STR);
            }
            Some(std::path::Component::CurDir) | None => {}
            Some(std::path::Component::ParentDir) => {
                current.pop();
            }
            Some(std::path::Component::Normal(_)) => {
                current.push(part);
                let inspect = match current.strip_prefix(dest_root) {
                    Ok(sub) => staging_root.join(sub),
                    Err(_) => current.clone(),
                };
                let metadata = match fs::symlink_metadata(&inspect) {
                    Ok(metadata) => metadata,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(false);
                    }
                    Err(error) => return Err(error),
                };
                if metadata.file_type().is_symlink() {
                    if links_left == 0 {
                        return Ok(false);
                    }
                    links_left -= 1;
                    let target = fs::read_link(&inspect)?;
                    #[cfg(windows)]
                    let target = if target.is_absolute()
                        && !target.to_string_lossy().starts_with(r"\\?\")
                        && let Ok(canon_parent) = target
                            .parent()
                            .ok_or_else(|| IoError::other("no parent"))
                            .and_then(fs::canonicalize)
                        && let Some(name) = target.file_name()
                    {
                        canon_parent.join(name)
                    } else {
                        target
                    };
                    current.pop();
                    for component in target.components().rev() {
                        remaining.push_front(component.as_os_str().to_owned());
                    }
                }
            }
        }
    }
    if current.strip_prefix(dest_root).is_ok() {
        Ok(super::path::is_nonexistent_descendant_of(
            &current,
            canonical_sandbox,
        ))
    } else {
        Ok(super::path::is_descendant_of(&current, canonical_sandbox))
    }
}

#[cfg(unix)]
fn copy_symlink(from: &Path, to: &Path) -> IoResult<()> {
    std::os::unix::fs::symlink(fs::read_link(from)?, to)
}

#[cfg(windows)]
fn copy_symlink(from: &Path, to: &Path) -> IoResult<()> {
    use std::os::windows::fs::{FileTypeExt, symlink_dir, symlink_file};
    let target = fs::read_link(from)?;
    if fs::symlink_metadata(from)?.file_type().is_symlink_dir() {
        symlink_dir(target, to)
    } else {
        symlink_file(target, to)
    }
}

/// Parse a Win32 time string to ms since epoch
pub fn win32time(t: &str) -> Option<u64> {
    use time::OffsetDateTime;
    use time::format_description::well_known::{Rfc2822, Rfc3339};

    let tm = OffsetDateTime::parse(t, &Rfc2822)
        .or_else(|_| OffsetDateTime::parse(t, &Rfc3339))
        .ok()?;
    let millis = tm.unix_timestamp_nanos() / 1_000_000;
    u64::try_from(millis).ok()
}

#[cfg(test)]
mod copy_tests {
    use super::*;
    use crate::test_support::TestDir;

    #[test]
    fn copies_nested_content_and_rejects_descendant_destination_without_side_effects() {
        let directory = TestDir::new();
        let from = directory.path().join("source");
        let to = directory.path().join("copy");
        fs::create_dir_all(from.join("nested")).unwrap();
        fs::write(from.join("nested/file"), b"fixture").unwrap();
        assert!(copy_dir(&from, &to).unwrap().is_empty());
        assert_eq!(fs::read(to.join("nested/file")).unwrap(), b"fixture");
        assert!(copy_dir(&from, &from.join("child")).is_err());
        assert!(!from.join("child").exists());
    }

    #[test]
    fn copying_a_collection_omits_private_uploads_and_instance_state() {
        let directory = TestDir::new();
        let from = directory.path().join("source");
        let to = directory.path().join("copy");
        fs::create_dir_all(from.join("nested/.hpip-internal-instance")).unwrap();
        fs::write(from.join("nested/file"), b"visible").unwrap();
        fs::write(from.join("nested/.HPIP-UPLOAD-active"), b"unfinished").unwrap();
        fs::write(from.join("nested/.hpip-internal-instance/key"), b"private").unwrap();
        assert!(copy_dir(&from, &to).unwrap().is_empty());
        assert_eq!(fs::read(to.join("nested/file")).unwrap(), b"visible");
        assert_eq!(fs::read_dir(to.join("nested")).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn preserves_nested_directory_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDir::new();
        let from = directory.path().join("source");
        let to = directory.path().join("copy");
        let nested = from.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::set_permissions(&nested, fs::Permissions::from_mode(0o710)).unwrap();

        assert!(copy_dir(&from, &to).unwrap().is_empty());
        let copied = fs::metadata(to.join("nested")).unwrap();
        assert_eq!(copied.permissions().mode() & 0o777, 0o710);
    }

    #[cfg(unix)]
    #[test]
    fn preserves_directory_and_dangling_symbolic_links() {
        let directory = TestDir::new();
        let from = directory.path().join("source");
        let to = directory.path().join("copy");
        fs::create_dir_all(from.join("nested")).unwrap();
        fs::write(from.join("nested/file"), b"fixture").unwrap();
        std::os::unix::fs::symlink("nested", from.join("link")).unwrap();
        std::os::unix::fs::symlink("missing", from.join("dangling")).unwrap();
        assert!(copy_dir(&from, &to).unwrap().is_empty());
        assert_eq!(fs::read_link(to.join("link")).unwrap(), Path::new("nested"));
        assert_eq!(
            fs::read_link(to.join("dangling")).unwrap(),
            Path::new("missing")
        );
        assert_eq!(fs::read(to.join("link/file")).unwrap(), b"fixture");
    }
}
