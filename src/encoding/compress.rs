use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::Path;

use brotli::enc::BrotliCompress as brotli_compress;
use brotli::enc::backward_references::BrotliEncoderParams;
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};

use crate::config::{EncodingSpec, EncodingType};

/// Accept-Encoding is a list field; repeated lines form one ordered field value.
pub fn request_accept_encoding(req: &salvo::Request) -> Option<String> {
    let fields = req
        .headers()
        .get_all("accept-encoding")
        .iter()
        .map(|value| value.to_str())
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    (!fields.is_empty()).then(|| fields.join(","))
}

pub fn identity_acceptable(accept: &str) -> bool {
    let mut identity = None;
    let mut wildcard = None;
    for part in accept.split(',') {
        let mut fields = part.split(';');
        let name = fields.next().unwrap_or("").trim();
        let mut quality = 1.0_f32;
        for parameter in fields {
            if let Some((key, value)) = parameter.trim().split_once('=')
                && key.trim().eq_ignore_ascii_case("q")
            {
                quality = value
                    .trim()
                    .parse::<f32>()
                    .ok()
                    .filter(|q| q.is_finite() && (0.0..=1.0).contains(q))
                    .unwrap_or(0.0);
            }
        }
        if name.eq_ignore_ascii_case("identity") {
            identity = Some(quality);
        }
        if name == "*" {
            wildcard = Some(quality);
        }
    }
    identity.unwrap_or_else(|| if wildcard == Some(0.0) { 0.0 } else { 1.0 }) > 0.0
}

/// Find best supported encoding to use from Accept-Encoding header value, or None for identity.
pub fn response_encoding(accept: &str) -> Option<EncodingType> {
    let preferences: Vec<_> = accept
        .split(',')
        .map(|part| {
            let mut fields = part.split(';');
            let name = fields.next().unwrap_or("").trim().to_ascii_lowercase();
            let mut quality = 1.0_f32;
            for parameter in fields {
                if let Some((key, value)) = parameter.trim().split_once('=')
                    && key.trim().eq_ignore_ascii_case("q")
                {
                    quality = value
                        .trim()
                        .parse::<f32>()
                        .ok()
                        .filter(|q| q.is_finite() && (0.0..=1.0).contains(q))
                        .unwrap_or(0.0);
                }
            }
            (name, quality)
        })
        .collect();
    let wildcard = preferences
        .iter()
        .find(|(name, _)| name == "*")
        .map(|(_, q)| *q);
    // Keep server preference only for equal quality values; explicit exclusions beat '*'.
    let mut best = None;
    for (name, encoding) in [
        ("br", EncodingType::Brotli),
        ("gzip", EncodingType::Gzip),
        ("deflate", EncodingType::Deflate),
    ] {
        let quality = preferences
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, q)| *q)
            .or(wildcard)
            .unwrap_or(0.0);
        if quality > 0.0 && best.as_ref().is_none_or(|(_, q)| quality > *q) {
            best = Some((encoding, quality));
        }
    }
    let identity = preferences
        .iter()
        .find(|(n, _)| n == "identity")
        .map(|(_, q)| *q);
    best.filter(|(_, q)| identity.is_none_or(|identity| *q >= identity))
        .map(|(enc, _)| enc)
}

/// Encode a string slice using an explicit encoding specification.
pub fn encode_str_with_spec(dt: &str, spec: EncodingSpec) -> Option<Vec<u8>> {
    match spec {
        EncodingSpec::Gzip { level } => encode_str_gzip_level(dt, level),
        EncodingSpec::Deflate { level } => encode_str_deflate_level(dt, level),
        EncodingSpec::Brotli { quality, lgwin } => encode_str_brotli_params(dt, quality, lgwin),
    }
}

/// Source and encoded byte digests observed in a single streaming compression pass.
pub struct EncodedStreamStats {
    pub source_hash: blake3::Hash,
    pub source_len: u64,
    pub encoded_hash: blake3::Hash,
    pub encoded_len: u64,
}

struct HashingReader<R> {
    inner: R,
    hasher: blake3::Hasher,
    bytes_read: u64,
    #[cfg(test)]
    first_chunk_hook: Option<Box<dyn FnOnce() + Send>>,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buf)?;
        if count > 0 {
            self.hasher.update(&buf[..count]);
            self.bytes_read += count as u64;
            #[cfg(test)]
            if let Some(hook) = self.first_chunk_hook.take() {
                hook();
            }
        }
        Ok(count)
    }
}

struct HashingWriter<W> {
    inner: W,
    hasher: blake3::Hasher,
    bytes_written: u64,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let count = self.inner.write(buf)?;
        self.hasher.update(&buf[..count]);
        self.bytes_written += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod mid_compress_hooks {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, OnceLock};

    type HookFn = Arc<dyn Fn(&Path) + Send + Sync>;

    fn registry() -> &'static Mutex<HashMap<PathBuf, HookFn>> {
        static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, HookFn>>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn hook_key(path: &Path) -> PathBuf {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name())
            && let Ok(canon_parent) = std::fs::canonicalize(parent)
        {
            return canon_parent.join(name);
        }
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }

    pub struct MidCompressHookGuard {
        path: PathBuf,
    }

    impl MidCompressHookGuard {
        pub fn install(path: &Path, hook: impl Fn(&Path) + Send + Sync + 'static) -> Self {
            let key = hook_key(path);
            registry()
                .lock()
                .unwrap()
                .insert(key.clone(), Arc::new(hook));
            Self { path: key }
        }
    }

    impl Drop for MidCompressHookGuard {
        fn drop(&mut self) {
            registry().lock().unwrap().remove(&self.path);
        }
    }

    pub fn hook_for(path: &Path) -> Option<Box<dyn FnOnce() + Send>> {
        let key = hook_key(path);
        let hook = registry().lock().unwrap().get(&key).cloned()?;
        let owned_path = path.to_path_buf();
        Some(Box::new(move || hook(&owned_path)))
    }
}

#[cfg(test)]
pub use mid_compress_hooks::MidCompressHookGuard;

/// Compress an already-opened input file in a single pass while hashing both the
/// exact input bytes read and the exact compressed bytes written to `op`.
pub fn encode_verified_open_file(
    source: &mut File,
    #[cfg_attr(not(test), allow(unused_variables))] source_path: &Path,
    op: &Path,
    spec: EncodingSpec,
) -> io::Result<EncodedStreamStats> {
    source.rewind()?;
    let outf = File::create(op)?;
    let mut reader = HashingReader {
        inner: &mut *source,
        hasher: blake3::Hasher::new(),
        bytes_read: 0,
        #[cfg(test)]
        first_chunk_hook: mid_compress_hooks::hook_for(source_path),
    };
    let mut writer = HashingWriter {
        inner: outf,
        hasher: blake3::Hasher::new(),
        bytes_written: 0,
    };

    match spec {
        EncodingSpec::Gzip { level } => {
            write_gzip_level(&mut reader, &mut writer, Compression::new(level))?
        }
        EncodingSpec::Deflate { level } => {
            write_deflate_level(&mut reader, &mut writer, Compression::new(level))?
        }
        EncodingSpec::Brotli { quality, lgwin } => {
            write_brotli_params(&mut reader, &mut writer, brotli_params_with(quality, lgwin))?
        }
    }
    writer.flush()?;
    let source_hash = reader.hasher.finalize();
    let source_len = reader.bytes_read;
    let encoded_hash = writer.hasher.finalize();
    let encoded_len = writer.bytes_written;
    let _ = source.rewind();

    Ok(EncodedStreamStats {
        source_hash,
        source_len,
        encoded_hash,
        encoded_len,
    })
}

/// Encoding extension for encoded files.
pub fn encoding_extension(enc: EncodingType) -> &'static str {
    match enc {
        EncodingType::Gzip => "gz",
        EncodingType::Deflate => "dflt",
        EncodingType::Brotli => "br",
    }
}

/// Encoding name for Content-Encoding header.
pub fn encoding_name(enc: EncodingType) -> &'static str {
    match enc {
        EncodingType::Gzip => "gzip",
        EncodingType::Deflate => "deflate",
        EncodingType::Brotli => "br",
    }
}

// Gzip
fn encode_str_gzip_level(dt: &str, level: u32) -> Option<Vec<u8>> {
    let mut cmp = GzEncoder::new(Vec::new(), Compression::new(level));
    cmp.write_all(dt.as_bytes())
        .ok()
        .and_then(|_| cmp.finish().ok())
}

#[cfg(test)]
fn write_gzip(input: impl io::Read, output: impl Write) -> io::Result<()> {
    write_gzip_level(input, output, Compression::default())
}

fn write_gzip_level(
    input: impl io::Read,
    output: impl Write,
    compression: Compression,
) -> io::Result<()> {
    let mut output = BufWriter::with_capacity(256 * 1024, output);
    let mut encoder = GzEncoder::new(&mut output, compression);
    io::copy(
        &mut BufReader::with_capacity(64 * 1024, input),
        &mut encoder,
    )?;
    encoder.finish()?;
    // Finishing the encoder does not flush the outer writer. Drop ignores errors.
    output.flush()
}

// Deflate
#[cfg(test)]
fn encode_str_deflate(dt: &str) -> Option<Vec<u8>> {
    encode_str_deflate_level(dt, Compression::default().level())
}

fn encode_str_deflate_level(dt: &str, level: u32) -> Option<Vec<u8>> {
    let mut cmp = ZlibEncoder::new(Vec::new(), Compression::new(level));
    cmp.write_all(dt.as_bytes())
        .ok()
        .and_then(|_| cmp.finish().ok())
}

#[cfg(test)]
fn write_deflate(input: impl io::Read, output: impl Write) -> io::Result<()> {
    write_deflate_level(input, output, Compression::default())
}

fn write_deflate_level(
    input: impl io::Read,
    output: impl Write,
    compression: Compression,
) -> io::Result<()> {
    let mut output = BufWriter::with_capacity(256 * 1024, output);
    let mut encoder = ZlibEncoder::new(&mut output, compression);
    io::copy(
        &mut BufReader::with_capacity(64 * 1024, input),
        &mut encoder,
    )?;
    encoder.finish()?;
    output.flush()
}

// Brotli
fn brotli_params_with(quality: i32, lgwin: i32) -> BrotliEncoderParams {
    BrotliEncoderParams {
        quality,
        lgwin,
        ..Default::default()
    }
}

fn encode_str_brotli_params(dt: &str, quality: i32, lgwin: i32) -> Option<Vec<u8>> {
    let mut ret = Vec::new();
    brotli_compress(
        &mut dt.as_bytes(),
        &mut ret,
        &brotli_params_with(quality, lgwin),
    )
    .ok()
    .map(|_| ret)
}

#[cfg(test)]
fn write_brotli(input: impl io::Read, output: impl Write) -> io::Result<()> {
    let defaults = BrotliEncoderParams::default();
    write_brotli_params(input, output, brotli_params_with(5, defaults.lgwin))
}

fn write_brotli_params(
    input: impl io::Read,
    output: impl Write,
    params: BrotliEncoderParams,
) -> io::Result<()> {
    let mut output = BufWriter::with_capacity(256 * 1024, output);
    brotli_compress(
        &mut BufReader::with_capacity(64 * 1024, input),
        &mut output,
        &params,
    )?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    struct FailedDisk;

    impl Write for FailedDisk {
        fn write(&mut self, _data: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("simulated full disk"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn file_encoders_propagate_the_final_buffered_write_failure() {
        let input = b"small compressible content that fits the output buffer";
        for result in [
            write_gzip(&input[..], FailedDisk),
            write_deflate(&input[..], FailedDisk),
            write_brotli(&input[..], FailedDisk),
        ] {
            assert_eq!(result.unwrap_err().to_string(), "simulated full disk");
        }
    }

    #[test]
    fn buffered_file_encodings_are_complete_and_decodable() {
        let input = b"complete encoded fixture";
        let mut encoded = Vec::new();
        write_gzip(&input[..], &mut encoded).unwrap();
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&encoded[..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, input);
        encoded.clear();
        decoded.clear();
        write_deflate(&input[..], &mut encoded).unwrap();
        flate2::read::ZlibDecoder::new(&encoded[..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, input);
        encoded.clear();
        decoded.clear();
        write_brotli(&input[..], &mut encoded).unwrap();
        brotli::Decompressor::new(&encoded[..], 4096)
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, input);
    }

    #[test]
    fn respects_quality_before_server_preference() {
        assert_eq!(
            response_encoding("br;q=0.9, gzip;q=1"),
            Some(EncodingType::Gzip)
        );
        assert_eq!(
            response_encoding("GZIP ; q = 0.7, br;q=0.1"),
            Some(EncodingType::Gzip)
        );
        assert_eq!(
            response_encoding("br;q=0, *;q=0.5"),
            Some(EncodingType::Gzip)
        );
        assert_eq!(response_encoding("gzip;q=NaN,br;q=2,deflate;q=-1"), None);
        assert_eq!(response_encoding("gzip;q=0.1,identity;q=1"), None);
    }

    #[test]
    fn deflate_is_a_zlib_wrapped_stream() {
        let compressed = encode_str_deflate("HTTP deflate fixture").unwrap();
        let mut output = String::new();
        flate2::read::ZlibDecoder::new(&compressed[..])
            .read_to_string(&mut output)
            .unwrap();
        assert_eq!(output, "HTTP deflate fixture");
    }
}
