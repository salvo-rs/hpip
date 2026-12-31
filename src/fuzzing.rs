//! Fuzzing entry points exercising production HTTP and WebDAV parsers directly.

#![forbid(unsafe_code)]

use crate::config::EncodingType;
use crate::util::entity_tag::EntityTagList;
use crate::util::webdav::{Depth, Overwrite, win32time};

/// Exercise the handwritten WebDAV `PROPFIND` XML state machine.
pub fn fuzz_propfind_xml(body: &[u8]) {
    crate::handler::webdav::fuzz_propfind_xml(body);
}

/// Exercise the handwritten WebDAV `PROPPATCH` XML state machine and Multi-Status serializer.
pub fn fuzz_proppatch_xml(body: &[u8]) {
    crate::handler::webdav::fuzz_proppatch_xml(body);
}

/// Exercise WebDAV header parsers (`Depth`, `Overwrite`, `Destination`, and Win32 timestamps).
pub fn fuzz_webdav_headers(
    request_uri: &str,
    host_header: Option<&str>,
    destination: &str,
    depth: &str,
    overwrite: &str,
    win32_timestamp: &str,
) {
    if let Some(parsed_depth) = Depth::parse(depth) {
        assert_eq!(Depth::parse(&parsed_depth.to_string()), Some(parsed_depth));
    }
    let _ = Overwrite::parse(overwrite);
    let _ = win32time(win32_timestamp);

    let mut req = salvo::Request::new();
    if let Ok(uri) = request_uri.parse() {
        *req.uri_mut() = uri;
    }
    if let Some(host) = host_header
        && let Ok(val) = host.parse()
    {
        req.headers_mut().insert("Host", val);
    }
    if let Some(local_path) = crate::handler::webdav::fuzz_local_destination_path(&req, destination)
    {
        let _ = crate::util::path::decoded_url_path(&local_path);
    }
}

/// Exercise the HTTP `Range` byte-range parser and verify bounds invariants.
pub fn fuzz_byte_range(header: &str, length: u64) -> Option<(u64, u64)> {
    let parsed = crate::handler::get::parse_byte_range(header, length);
    if let Some((start, end)) = parsed {
        assert!(length > 0, "empty resource cannot satisfy a byte range");
        assert!(start <= end, "range start must not exceed range end");
        assert!(end < length, "range end must stay within resource length");
        assert!(
            end - start < length,
            "range span must not overflow or exceed length"
        );
    }
    parsed
}

/// Exercise `EntityTagList` parsing and strong/weak RFC 9110 comparison invariants.
pub fn fuzz_entity_tags(header: &str, current: Option<&str>) {
    if let Some(list) = EntityTagList::parse(header) {
        assert!(!list.matches(None, false));
        assert!(!list.matches(None, true));
        let strong = list.matches(current, false);
        let weak = list.matches(current, true);
        if strong {
            assert!(weak, "strong entity-tag match must imply weak match");
        }
    }
}

/// Exercise HTTP-date (`IMF-fixdate` and RFC 2822) parsing.
pub fn fuzz_http_date(header: &str) {
    if let Some(dt) = crate::util::http_date::parse_http_date(header) {
        assert_eq!(dt.offset(), time::UtcOffset::UTC);
    }
}

/// Exercise `Accept-Encoding` quality negotiation and `identity` fallback logic.
pub fn fuzz_accept_encoding(header: &str) -> (bool, Option<EncodingType>) {
    let identity_ok = crate::encoding::identity_acceptable(header);
    let selected = crate::encoding::response_encoding(header);
    (identity_ok, selected)
}

/// Exercise HTTP `Basic` authorization header base64 and credential parsing.
pub fn fuzz_basic_auth(header: &str) -> Option<(String, Option<String>)> {
    crate::hoops::auth::parse_basic_auth_header(header)
}
