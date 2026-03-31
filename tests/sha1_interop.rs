//! Tests for the `legacy` feature: verify interoperability with OpenSSL for
//! SHA-1 MACs and legacy PBE algorithms (3DES, RC2).
//!
//! Direction 1: Rust builds legacy P12 → OpenSSL verifies
//! Direction 2: OpenSSL builds legacy P12 → Rust reads
//!
//! All tests gated behind `#[cfg(feature = "legacy")]`.

#![cfg(feature = "legacy")]

use std::process::Command;
use std::sync::LazyLock;

use der::Decode;
use der::Encode;
use tempfile::TempDir;
use x509_cert::Certificate;

use pkcs12_builder::{
    LegacyPbeAlgorithm, Pkcs12Builder, asn1_utils::get_key_and_cert,
    mac_data_builder::MacDataBuilder, supported_algs::MacAlgorithm,
};

/// Cached detection of whether the system OpenSSL has the legacy provider.
/// On OpenSSL 1.x the legacy algorithms are always built in (returns `true`).
/// On OpenSSL 3.x we probe with `openssl list -providers -provider legacy`.
static HAS_LEGACY_PROVIDER: LazyLock<bool> = LazyLock::new(|| {
    let version_out = Command::new("openssl")
        .args(["version"])
        .output()
        .expect("openssl version");
    let version = String::from_utf8_lossy(&version_out.stdout);

    // OpenSSL 1.x has legacy algorithms built in
    if version.starts_with("OpenSSL 1.") || version.starts_with("LibreSSL") {
        return true;
    }

    // OpenSSL 3.x: probe the legacy provider
    Command::new("openssl")
        .args(["list", "-providers", "-provider", "legacy"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
});

const PASSWORD: &str = "sha1-interop-test";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn generate_credentials() -> (String, String, Vec<u8>, Vec<u8>, TempDir) {
    let dir = TempDir::new().expect("temp dir");
    let key_pem = dir.path().join("key.pem");
    let cert_pem = dir.path().join("cert.pem");

    let ok = Command::new("openssl")
        .args([
            "genpkey",
            "-quiet",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            key_pem.to_str().unwrap(),
        ])
        .status()
        .expect("spawn openssl genpkey");
    assert!(ok.success(), "openssl genpkey failed");

    let ok = Command::new("openssl")
        .args([
            "req",
            "-quiet",
            "-new",
            "-x509",
            "-key",
            key_pem.to_str().unwrap(),
            "-out",
            cert_pem.to_str().unwrap(),
            "-days",
            "365",
            "-subj",
            "/CN=sha1-interop-test/O=Test",
        ])
        .status()
        .expect("spawn openssl req");
    assert!(ok.success(), "openssl req -x509 failed");

    let key_der = Command::new("openssl")
        .args(["pkey", "-in", key_pem.to_str().unwrap(), "-outform", "DER"])
        .output()
        .expect("openssl pkey");
    assert!(key_der.status.success());

    let cert_der = Command::new("openssl")
        .args(["x509", "-in", cert_pem.to_str().unwrap(), "-outform", "DER"])
        .output()
        .expect("openssl x509");
    assert!(cert_der.status.success());

    let key_pem_str = key_pem.to_str().unwrap().to_string();
    let cert_pem_str = cert_pem.to_str().unwrap().to_string();
    (
        key_pem_str,
        cert_pem_str,
        key_der.stdout,
        cert_der.stdout,
        dir,
    )
}

fn openssl_export_with_opts(
    cert_pem_path: &str,
    key_pem_path: &str,
    keypbe: &str,
    certpbe: &str,
    macalg: &str,
    extra_args: &[&str],
) -> Vec<u8> {
    let dir = TempDir::new().expect("temp dir");
    let p12_path = dir.path().join("out.p12");

    let passout = format!("pass:{PASSWORD}");
    let mut args = vec![
        "pkcs12",
        "-export",
        "-in",
        cert_pem_path,
        "-inkey",
        key_pem_path,
        "-out",
        p12_path.to_str().unwrap(),
        "-passout",
        &passout,
        "-keypbe",
        keypbe,
        "-certpbe",
        certpbe,
        "-macalg",
        macalg,
        "-iter",
        "2048",
    ];
    args.extend_from_slice(extra_args);

    let out = Command::new("openssl")
        .args(&args)
        .output()
        .expect("spawn openssl pkcs12 -export");

    assert!(
        out.status.success(),
        "openssl pkcs12 -export failed (keypbe={keypbe}, certpbe={certpbe}, macalg={macalg}): {}",
        String::from_utf8_lossy(&out.stderr)
    );

    std::fs::read(&p12_path).expect("read exported p12")
}

// ---------------------------------------------------------------------------
// SHA-1 MAC tests
// ---------------------------------------------------------------------------

/// Verify that a PKCS #12 file built by OpenSSL with `-macalg SHA1` (PBES2
/// encryption) can be parsed by our library.
#[test]
fn openssl_sha1_mac_pbes2_rust_reads() {
    let (key_pem, cert_pem, key_der, cert_der, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "AES-256-CBC",
        "AES-256-CBC",
        "SHA1",
        &[],
    );

    let contents = get_key_and_cert(&p12_bytes, PASSWORD).expect("get_key_and_cert with SHA1 MAC");

    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// MAC verification must fail with a wrong password.
#[test]
fn openssl_sha1_mac_wrong_password_fails() {
    let (key_pem, cert_pem, _, _, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "AES-256-CBC",
        "AES-256-CBC",
        "SHA1",
        &[],
    );

    let result = get_key_and_cert(&p12_bytes, "wrong-password");
    assert!(
        result.is_err(),
        "should fail with wrong password on SHA1 MAC P12"
    );
}

// ---------------------------------------------------------------------------
// Legacy PBE tests (3DES, RC2)
// ---------------------------------------------------------------------------

/// Parse a PKCS #12 file that uses 3DES PBE for both key and cert bags.
#[test]
fn openssl_legacy_3des_both_bags_rust_reads() {
    let (key_pem, cert_pem, key_der, cert_der, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "PBE-SHA1-3DES",
        "PBE-SHA1-3DES",
        "SHA1",
        &[],
    );

    let contents = get_key_and_cert(&p12_bytes, PASSWORD).expect("get_key_and_cert with 3DES PBE");

    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// Wrong password should fail on 3DES PBE.
#[test]
fn openssl_legacy_3des_wrong_password_fails() {
    let (key_pem, cert_pem, _, _, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "PBE-SHA1-3DES",
        "PBE-SHA1-3DES",
        "SHA1",
        &[],
    );

    let result = get_key_and_cert(&p12_bytes, "wrong-password");
    assert!(
        result.is_err(),
        "should fail with wrong password on 3DES PBE P12"
    );
}

/// Mixed: legacy 3DES PBE for the cert bag, PBES2 (AES-256-CBC) for the key bag.
#[test]
fn openssl_mixed_legacy_cert_pbes2_key_rust_reads() {
    let (key_pem, cert_pem, key_der, cert_der, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "AES-256-CBC",
        "PBE-SHA1-3DES",
        "SHA1",
        &[],
    );

    let contents =
        get_key_and_cert(&p12_bytes, PASSWORD).expect("get_key_and_cert with mixed PBE/PBES2");

    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// Mixed: PBES2 (AES-256-CBC) for the cert bag, legacy 3DES PBE for the key bag.
#[test]
fn openssl_mixed_pbes2_cert_legacy_key_rust_reads() {
    let (key_pem, cert_pem, key_der, cert_der, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "PBE-SHA1-3DES",
        "AES-256-CBC",
        "SHA1",
        &[],
    );

    let contents =
        get_key_and_cert(&p12_bytes, PASSWORD).expect("get_key_and_cert with mixed PBES2/PBE");

    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// RC2-40-CBC for the cert bag, 3DES for the key bag (the historical OpenSSL default).
/// Skipped if the OpenSSL legacy provider is not available.
#[test]
fn openssl_legacy_rc2_40_cert_3des_key_rust_reads() {
    if !*HAS_LEGACY_PROVIDER {
        println!("Skipping: OpenSSL legacy provider not available");
        return;
    }
    let (key_pem, cert_pem, key_der, cert_der, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "PBE-SHA1-3DES",
        "PBE-SHA1-RC2-40",
        "SHA1",
        &["-legacy"],
    );

    let contents = get_key_and_cert(&p12_bytes, PASSWORD)
        .expect("get_key_and_cert with RC2-40 cert / 3DES key");

    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// RC2-40-CBC for both key and cert bags.
#[test]
fn openssl_legacy_rc2_40_both_bags_rust_reads() {
    if !*HAS_LEGACY_PROVIDER {
        println!("Skipping: OpenSSL legacy provider not available");
        return;
    }
    let (key_pem, cert_pem, key_der, cert_der, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "PBE-SHA1-RC2-40",
        "PBE-SHA1-RC2-40",
        "SHA1",
        &["-legacy"],
    );

    let contents =
        get_key_and_cert(&p12_bytes, PASSWORD).expect("get_key_and_cert with RC2-40 both bags");

    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// RC2-40 for the key bag, 3DES for the cert bag (reverse of the historical default).
#[test]
fn openssl_legacy_3des_cert_rc2_40_key_rust_reads() {
    if !*HAS_LEGACY_PROVIDER {
        println!("Skipping: OpenSSL legacy provider not available");
        return;
    }
    let (key_pem, cert_pem, key_der, cert_der, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "PBE-SHA1-RC2-40",
        "PBE-SHA1-3DES",
        "SHA1",
        &["-legacy"],
    );

    let contents = get_key_and_cert(&p12_bytes, PASSWORD)
        .expect("get_key_and_cert with 3DES cert / RC2-40 key");

    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// RC2-40 cert bag with PBES2 AES-256 key bag.
#[test]
fn openssl_legacy_rc2_40_cert_pbes2_key_rust_reads() {
    if !*HAS_LEGACY_PROVIDER {
        println!("Skipping: OpenSSL legacy provider not available");
        return;
    }
    let (key_pem, cert_pem, key_der, cert_der, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "AES-256-CBC",
        "PBE-SHA1-RC2-40",
        "SHA1",
        &["-legacy"],
    );

    let contents = get_key_and_cert(&p12_bytes, PASSWORD)
        .expect("get_key_and_cert with RC2-40 cert / AES key");

    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// Wrong password must fail on RC2-40 PBE.
#[test]
fn openssl_legacy_rc2_40_wrong_password_fails() {
    if !*HAS_LEGACY_PROVIDER {
        println!("Skipping: OpenSSL legacy provider not available");
        return;
    }
    let (key_pem, cert_pem, _, _, _dir) = generate_credentials();

    let p12_bytes = openssl_export_with_opts(
        &cert_pem,
        &key_pem,
        "PBE-SHA1-RC2-40",
        "PBE-SHA1-RC2-40",
        "SHA1",
        &["-legacy"],
    );

    let result = get_key_and_cert(&p12_bytes, "wrong-password");
    assert!(
        result.is_err(),
        "should fail with wrong password on RC2-40 PBE P12"
    );
}

// ---------------------------------------------------------------------------
// Direction 1: Rust builds legacy P12 → OpenSSL reads
// ---------------------------------------------------------------------------

fn cert_from_der(der: &[u8]) -> Certificate {
    Certificate::from_der(der).expect("parse Certificate from DER")
}

/// Ask OpenSSL to parse `p12_bytes` with the given password.
/// Returns `true` if OpenSSL exits successfully. Passes `-legacy` when extra
/// args are needed (e.g. for RC2-CBC content).
fn openssl_verify(p12_bytes: &[u8], password: &str) -> bool {
    openssl_verify_with_args(p12_bytes, password, &[])
}

/// Like [`openssl_verify`] but allows passing extra OpenSSL CLI arguments.
fn openssl_verify_with_args(p12_bytes: &[u8], password: &str, extra_args: &[&str]) -> bool {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("test.p12");
    std::fs::write(&path, p12_bytes).expect("write p12");

    let passin = format!("pass:{password}");
    let mut args = vec![
        "pkcs12",
        "-in",
        path.to_str().unwrap(),
        "-noout",
        "-passin",
        &passin,
    ];
    args.extend_from_slice(extra_args);

    let out = Command::new("openssl")
        .args(&args)
        .output()
        .expect("spawn openssl pkcs12");

    if !out.status.success() {
        eprintln!(
            "[openssl pkcs12 stderr]\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    out.status.success()
}

/// Build a PFX using a legacy PBE algorithm with SHA-1 MAC.
fn build_legacy_pfx(cert: &Certificate, key_der: &[u8], legacy_pbe: LegacyPbeAlgorithm) -> Vec<u8> {
    let mut mac_builder = MacDataBuilder::new(MacAlgorithm::HmacSha1);
    mac_builder.iterations(Some(2048)).unwrap();

    let mut builder = Pkcs12Builder::new();
    builder
        .iterations(Some(2048))
        .unwrap()
        .cert_legacy_pbe_algorithm(Some(legacy_pbe))
        .key_legacy_pbe_algorithm(Some(legacy_pbe))
        .mac_data_builder(Some(mac_builder));

    let mut rng = rand::rng();
    builder
        .build_with_rng(cert, key_der, PASSWORD, &mut rng)
        .expect("Pkcs12Builder::build_with_rng (legacy)")
}

/// Rust builds a P12 with 3DES PBE + SHA-1 MAC → OpenSSL verifies.
#[test]
fn rust_legacy_3des_openssl_reads() {
    let (_key_pem, _cert_pem, key_der, cert_der, _dir) = generate_credentials();
    let cert = cert_from_der(&cert_der);
    let p12 = build_legacy_pfx(&cert, &key_der, LegacyPbeAlgorithm::ShaAnd3KeyTripleDesCbc);
    assert!(
        openssl_verify(&p12, PASSWORD),
        "OpenSSL failed to read Rust-built 3DES PBE P12"
    );
}

/// Rust builds a P12 with RC2-128 PBE + SHA-1 MAC → OpenSSL verifies.
/// Skipped if OpenSSL lacks the legacy provider for RC2-CBC.
#[test]
fn rust_legacy_rc2_128_openssl_reads() {
    if !*HAS_LEGACY_PROVIDER {
        println!("Skipping: OpenSSL legacy provider not available");
        return;
    }
    let (_key_pem, _cert_pem, key_der, cert_der, _dir) = generate_credentials();
    let cert = cert_from_der(&cert_der);
    let p12 = build_legacy_pfx(&cert, &key_der, LegacyPbeAlgorithm::ShaAnd128BitRc2Cbc);
    assert!(
        openssl_verify_with_args(&p12, PASSWORD, &["-legacy"]),
        "OpenSSL failed to read Rust-built RC2-128 PBE P12"
    );
}

/// Rust builds with 3DES PBE → Rust reads back successfully.
#[test]
fn rust_legacy_3des_roundtrip() {
    let (_key_pem, _cert_pem, key_der, cert_der, _dir) = generate_credentials();
    let cert = cert_from_der(&cert_der);
    let p12 = build_legacy_pfx(&cert, &key_der, LegacyPbeAlgorithm::ShaAnd3KeyTripleDesCbc);

    let contents = get_key_and_cert(&p12, PASSWORD).expect("roundtrip 3DES");
    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// Rust builds with RC2-128 PBE → Rust reads back successfully.
#[test]
fn rust_legacy_rc2_128_roundtrip() {
    let (_key_pem, _cert_pem, key_der, cert_der, _dir) = generate_credentials();
    let cert = cert_from_der(&cert_der);
    let p12 = build_legacy_pfx(&cert, &key_der, LegacyPbeAlgorithm::ShaAnd128BitRc2Cbc);

    let contents = get_key_and_cert(&p12, PASSWORD).expect("roundtrip RC2-128");
    assert_eq!(*contents.key_der, key_der);
    assert_eq!(contents.certificate.to_der().unwrap(), cert_der);
}

/// Wrong password must fail on Rust-built legacy 3DES P12.
#[test]
fn rust_legacy_3des_wrong_password_fails() {
    let (_key_pem, _cert_pem, key_der, cert_der, _dir) = generate_credentials();
    let cert = cert_from_der(&cert_der);
    let p12 = build_legacy_pfx(&cert, &key_der, LegacyPbeAlgorithm::ShaAnd3KeyTripleDesCbc);
    assert!(
        get_key_and_cert(&p12, "wrong-password").is_err(),
        "should fail with wrong password on Rust-built 3DES P12"
    );
}

/// Rust builds with SHA-1 MAC + PBES2 AES-256 → OpenSSL verifies.
#[test]
fn rust_sha1_mac_pbes2_openssl_reads() {
    let (_key_pem, _cert_pem, key_der, cert_der, _dir) = generate_credentials();
    let cert = cert_from_der(&cert_der);

    let mut mac_builder = MacDataBuilder::new(MacAlgorithm::HmacSha1);
    mac_builder.iterations(Some(2048)).unwrap();

    let mut builder = Pkcs12Builder::new();
    builder
        .iterations(Some(2048))
        .unwrap()
        .cert_kdf_algorithm(Some(pkcs5::pbes2::Pbkdf2Prf::HmacWithSha256))
        .cert_enc_algorithm(Some(
            pkcs12_builder::supported_algs::EncryptionAlgorithm::Aes256Cbc,
        ))
        .key_kdf_algorithm(Some(pkcs5::pbes2::Pbkdf2Prf::HmacWithSha256))
        .key_enc_algorithm(Some(
            pkcs12_builder::supported_algs::EncryptionAlgorithm::Aes256Cbc,
        ))
        .mac_data_builder(Some(mac_builder));

    let mut rng = rand::rng();
    let p12 = builder
        .build_with_rng(&cert, &key_der, PASSWORD, &mut rng)
        .expect("build SHA-1 MAC + PBES2");

    assert!(
        openssl_verify(&p12, PASSWORD),
        "OpenSSL failed to read Rust-built SHA-1 MAC + PBES2 P12"
    );
}
