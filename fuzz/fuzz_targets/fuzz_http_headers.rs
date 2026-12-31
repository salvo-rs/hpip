#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_main)]

#[cfg(not(test))]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    fuzz_one(data);
});

fn fuzz_one(data: &[u8]) {
    let (length, payload) = if let Some((len_bytes, rest)) = data.split_first_chunk::<8>() {
        (u64::from_le_bytes(*len_bytes), rest)
    } else {
        (data.len() as u64, data)
    };

    if let Ok(text) = std::str::from_utf8(payload) {
        for candidate_len in [0, 1, 6, length, u64::MAX] {
            let _ = hpip::fuzzing::fuzz_byte_range(text, candidate_len);
        }

        let (primary, secondary) = text.split_once('\0').unwrap_or((text, "\"etag\""));
        hpip::fuzzing::fuzz_entity_tags(primary, Some(secondary));
        hpip::fuzzing::fuzz_entity_tags(text, Some("\"current\""));
        hpip::fuzzing::fuzz_http_date(primary);
        let _ = hpip::fuzzing::fuzz_accept_encoding(primary);
        let _ = hpip::fuzzing::fuzz_basic_auth(primary);
    }
}

#[cfg(test)]
mod tests {
    use super::fuzz_one;

    const SEED_CORPUS: &[&[u8]] = &[
        b"",
        b"\x06\0\0\0\0\0\0\0bytes=0-8",
        b"\x06\0\0\0\0\0\0\0bytes=-20",
        b"\xff\xff\xff\xff\xff\xff\xff\xffbytes=0-18446744073709551615",
        b"\x10\0\0\0\0\0\0\0bytes=18446744073709551615-",
        b"\x10\0\0\0\0\0\0\0\"prefix,*,suffix\", W/\"weak-tag\"\0\"weak-tag\"",
        b"\x10\0\0\0\0\0\0\0*\0\"any\"",
        b"\x10\0\0\0\0\0\0\0Sun, 06 Nov 1994 08:49:37 GMT",
        b"\x10\0\0\0\0\0\0\0Mon, 06 Nov 1994 08:49:37 GMT",
        b"\x10\0\0\0\0\0\0\0br;q=0.9, gzip;q=1.0, *;q=0",
        b"\x10\0\0\0\0\0\0\0identity;q=0, gzip;q=NaN",
        b"\x10\0\0\0\0\0\0\0Basic dXNlcjpwYXNz",
        b"\x10\0\0\0\0\0\0\0basic   dXNlcg==",
    ];

    #[test]
    fn replay_seed_corpus() {
        for seed in SEED_CORPUS {
            fuzz_one(seed);
        }
    }
}
