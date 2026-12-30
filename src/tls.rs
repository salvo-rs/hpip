#[cfg(windows)]
use std::path::PathBuf;
use std::process::{Command, Stdio};

use crate::error::Error;

/// Import the documented PKCS12 identity without writing an unencrypted key to disk.
pub fn load_identity(
    path: &std::path::Path,
    password: &str,
) -> Result<salvo::conn::rustls::RustlsConfig, Error> {
    use salvo::conn::rustls::{Keycert, RustlsConfig};

    // OpenSSL's Windows file BIO does not accept Rust's verbatim canonical paths.
    #[cfg(windows)]
    let openssl_path = {
        let path = path.to_string_lossy();
        if let Some(unc) = path.strip_prefix(r"\\?\UNC\") {
            PathBuf::from(format!(r"\\{unc}"))
        } else {
            PathBuf::from(path.strip_prefix(r"\\?\").unwrap_or(&path))
        }
    };
    #[cfg(not(windows))]
    let openssl_path = path;
    let output = Command::new("openssl")
        .args(["pkcs12", "-in"])
        .arg(openssl_path)
        .args([
            "-nodes",
            "-passin",
            if password.is_empty() {
                "pass:"
            } else {
                "env:HPIP_TLS_PASSWORD"
            },
        ])
        .env("HPIP_TLS_PASSWORD", password)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error(format!("Loading TLS identity requires OpenSSL: {e}")))?;
    if !output.status.success() {
        return Err(Error(
            "Unable to load TLS identity; check its format and HTTP_SSL_PASS".into(),
        ));
    }
    Ok(RustlsConfig::new(
        Keycert::new()
            .cert(output.stdout.clone())
            .key(output.stdout),
    ))
}

/// Generate a pure-Rust, in-memory, short-lived ECDSA P-256 localhost TLS configuration
/// without invoking external CLI tools or writing private key material to disk.
pub fn generate_tls_config() -> Result<salvo::conn::rustls::RustlsConfig, Error> {
    use salvo::conn::rustls::{Keycert, RustlsConfig};

    let (cert_pem, key_pem) = generate_localhost_pem()?;
    Ok(RustlsConfig::new(
        Keycert::new().cert(cert_pem).key(key_pem),
    ))
}

fn generate_localhost_pem() -> Result<(Vec<u8>, Vec<u8>), Error> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| Error(format!("Generating TLS key pair: {e}")))?;
    let mut params = rcgen::CertificateParams::new(vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ])
    .map_err(|e| Error(format!("Configuring TLS certificate: {e}")))?;
    let mut distinguished_name = rcgen::DistinguishedName::new();
    distinguished_name.push(rcgen::DnType::CommonName, "localhost");
    params.distinguished_name = distinguished_name;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::hours(24);

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| Error(format!("Generating TLS certificate: {e}")))?;
    Ok((
        cert.pem().into_bytes(),
        key_pair.serialize_pem().into_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use salvo::conn::Acceptor;
    use salvo::prelude::*;

    use super::*;

    #[tokio::test]
    async fn generated_identity_binds_tls() {
        let dir = crate::test_support::TestDir::new();
        let (cert_pem, key_pem) = generate_localhost_pem().unwrap();
        let cert_text = String::from_utf8(cert_pem).unwrap();
        let key_text = String::from_utf8(key_pem).unwrap();
        assert!(cert_text.contains("-----BEGIN CERTIFICATE-----"));
        assert!(key_text.contains("-----BEGIN PRIVATE KEY-----"));

        let tls_config = generate_tls_config().unwrap();
        let acceptor = TcpListener::new("127.0.0.1:0")
            .rustls(tls_config)
            .try_bind()
            .await
            .unwrap();
        assert_eq!(acceptor.holdings()[0].http_scheme.as_str(), "https");
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            0,
            "in-memory TLS generation must not write any files to disk"
        );
    }

    #[tokio::test]
    async fn rejects_invalid_tls_identity() {
        let dir = crate::test_support::TestDir::new();
        let identity = dir.path().join("invalid.p12");
        fs::write(&identity, "invalid certificate").unwrap();
        assert!(load_identity(&identity, "").is_err());
        let invalid = salvo::conn::rustls::RustlsConfig::new(
            salvo::conn::rustls::Keycert::new()
                .cert(b"invalid".to_vec())
                .key(b"invalid".to_vec()),
        );
        assert!(
            TcpListener::new("127.0.0.1:0")
                .rustls(invalid)
                .try_bind()
                .await
                .is_err()
        );
    }
}
