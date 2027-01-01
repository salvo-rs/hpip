use std::time::Duration;

use hpip::util::html::{HtmlResponseElement, directory_listing_html, error_html};
use hpip::util::path::decode_path_component;
use hpip::util::time::precise_time_ns;

#[test]
fn precise_time_ns_is_monotonic_across_threads_and_sleeps() {
    let t0 = precise_time_ns();
    std::thread::sleep(Duration::from_millis(2));
    let t1 = std::thread::spawn(precise_time_ns).join().unwrap();
    let t2 = precise_time_ns();
    assert!(t1 > t0);
    assert!(t2 >= t1);
}

#[test]
fn html_response_elements_and_generated_templates_never_assume_valid_utf8_buffers() {
    let mut buffer = vec![0xff, 0x80, b':'];
    format_args!("item-{}", 99).commit(&mut buffer);
    assert_eq!(buffer, b"\xff\x80:item-99");

    let rendered_error = error_html(
        "500 Internal Server Error",
        |buf: &mut Vec<u8>| buf.extend_from_slice(b"prefix\xffsuffix"),
        format_args!("code={}", 500),
    );
    assert!(rendered_error.contains("prefix\u{fffd}suffix"));
    assert!(rendered_error.contains("code=500"));

    let rendered_listing = directory_listing_html(
        "/",
        "",
        "",
        "",
        |buf: &mut Vec<u8>| buf.extend_from_slice(b"\xfe"),
        |buf: &mut Vec<u8>| buf.extend_from_slice(b"<tr><td>row-\xff</td></tr>"),
        "",
        "",
        "",
        "",
    );
    assert!(rendered_listing.contains("row-\u{fffd}"));
}

#[test]
fn decode_path_component_rejects_traversal_separators_nul_and_internal_names() {
    for invalid in [
        "",
        ".",
        "..",
        "%2e%2e",
        "a/b",
        "a%2fb",
        "a\\b",
        "a%5cb",
        "a:b",
        "a%00b",
        ".hpip-upload-tmp",
        ".HPIP-INTERNAL-state",
    ] {
        assert!(
            decode_path_component(invalid).is_none(),
            "expected {invalid:?} to be rejected"
        );
    }
    assert_eq!(
        decode_path_component("report%202027.txt").as_deref(),
        Some("report 2027.txt")
    );
}

#[cfg(windows)]
#[test]
fn decode_path_component_rejects_windows_reserved_devices_with_spaces_and_superscripts() {
    for invalid in [
        "CON .txt",
        "CON%20.txt",
        "conin$",
        "CONIN$.log",
        "conout$",
        "COM\u{00b9}.txt",
        "COM%C2%B9.txt",
        "com\u{00b2}.log",
        "LPT\u{00b3}.dat",
    ] {
        assert!(
            decode_path_component(invalid).is_none(),
            "expected {invalid:?} to be rejected"
        );
    }
    assert_eq!(
        decode_path_component("CONSOLE.txt").as_deref(),
        Some("CONSOLE.txt")
    );
}

#[cfg(windows)]
#[test]
fn win32_file_attributes_rejects_paths_containing_interior_nul() {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::PathBuf;

    let temp = std::env::temp_dir().join(format!("hpip-win32-attr-{}", std::process::id()));
    std::fs::create_dir_all(&temp).unwrap();
    let valid_file = temp.join("target.txt");
    std::fs::write(&valid_file, b"hello").unwrap();
    let meta = std::fs::metadata(&valid_file).unwrap();

    assert_ne!(hpip::util::os::win32_file_attributes(&meta, &valid_file), 0);

    let mut wide: Vec<u16> = valid_file.as_os_str().encode_wide().collect();
    wide.push(0);
    wide.extend("trailing".encode_utf16());
    let truncated_candidate = PathBuf::from(OsString::from_wide(&wide));
    assert_eq!(
        hpip::util::os::win32_file_attributes(&meta, &truncated_candidate),
        0
    );

    let _ = std::fs::remove_dir_all(&temp);
}
