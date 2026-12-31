#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_main)]

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});

fn fuzz_one(data: &[u8]) {
    hpip::fuzzing::fuzz_propfind_xml(data);
    hpip::fuzzing::fuzz_proppatch_xml(data);

    if let Ok(text) = std::str::from_utf8(data) {
        let mut parts = text.split('\n');
        let destination = parts.next().unwrap_or(text);
        let depth = parts.next().unwrap_or(text);
        let overwrite = parts.next().unwrap_or(text);
        let request_uri = parts.next().unwrap_or("http://localhost/source");
        let host = parts.next();
        let win32_ts = parts.next().unwrap_or(text);
        hpip::fuzzing::fuzz_webdav_headers(
            request_uri,
            host,
            destination,
            depth,
            overwrite,
            win32_ts,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::fuzz_one;

    const SEED_CORPUS: &[&[u8]] = &[
        b"",
        b"   ",
        br#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#,
        br#"<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>"#,
        br#"<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/><D:getlastmodified/><U:custom xmlns:U="urn:custom:"/></D:prop></D:propfind>"#,
        br#"<D:propfind xmlns:D="DAV:"><D:prop><nested><deep/></nested></D:prop></D:propfind>"#,
        br#"<D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:" xmlns:A="http://apache.org/dav/props/"><D:set><D:prop><Z:Win32LastModifiedTime>2020-09-13T12:26:40Z</Z:Win32LastModifiedTime><A:executable>T</A:executable></D:prop></D:set><D:remove><D:prop><Z:Win32LastAccessTime/></D:prop></D:remove></D:propertyupdate>"#,
        b"http://localhost:80/target%20dir/file.txt\ninfinity\nT\nhttp://localhost/src\nlocalhost\n2020-09-13T12:26:40Z",
        b"//attacker.example/escape\n0\nF\nhttps://localhost:443/src\nlocalhost:443\nSun, 06 Nov 1994 08:49:37 GMT",
        b"/%E4%B8%AD%E6%96%87/../ok?query=rejected\n1\ninvalid\n/relative\n[::1]:8080\nnot-a-timestamp",
        &[0xff, 0xfe, b'<', b'D', b':', b'p', b'r', b'o', b'p'],
    ];

    #[test]
    fn replay_seed_corpus() {
        for seed in SEED_CORPUS {
            fuzz_one(seed);
        }
    }
}
