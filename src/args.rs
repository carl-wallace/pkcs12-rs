//! Command-line argument definitions

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// Tool for creating and processing PKCS #12 files.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
#[command(arg_required_else_help(true))]
pub struct Pkcs12Args {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Create a PKCS #12 file from a certificate and private key.
    Create(CreateArgs),
    /// Extract and display the contents of a PKCS #12 file.
    Inspect(InspectArgs),
}

/// Arguments for `create` subcommand.
#[derive(Parser)]
pub struct CreateArgs {
    /// Path to the certificate file (PEM or DER).
    #[arg(short, long)]
    pub cert: PathBuf,

    /// Path to the private key file (PEM or DER, PKCS #8 format).
    #[arg(short, long)]
    pub key: PathBuf,

    /// Path for the output PKCS #12 (.p12 / .pfx) file.
    #[arg(short, long)]
    pub output: PathBuf,

    /// KDF (PBKDF2 PRF) algorithm for deriving encryption keys from the password.
    #[arg(long, value_enum, default_value_t = KdfAlgorithm::Pbkdf2Sha256)]
    pub kdf: KdfAlgorithm,

    /// Symmetric encryption algorithm for protecting certificate and key material.
    #[arg(long, value_enum, default_value_t = EncAlgorithm::Aes256Cbc)]
    pub enc: EncAlgorithm,

    /// MAC algorithm for PKCS #12 integrity protection.
    #[arg(long, value_enum, default_value_t = MacAlgorithm::HmacSha256)]
    pub mac: MacAlgorithm,

    /// Iteration count for PBKDF2 key derivation (encryption) and PKCS #12 KDF (MAC key generation). OWASP 2023 minimum for PBKDF2-HMAC-SHA-256.
    #[arg(long, default_value_t = 600_000, value_parser=iterations_in_range)]
    pub iterations: u32,

    /// Paths to additional CA/intermediate certificate files (PEM or DER) to
    /// include in the PKCS #12 certificate chain. May be specified multiple times.
    #[arg(long)]
    pub ca_certs: Vec<PathBuf>,

    /// Use a legacy PBE algorithm instead of PBES2 for encrypting both the
    /// certificate and key bags. Overrides --kdf and --enc. Requires --features legacy.
    #[cfg(feature = "legacy")]
    #[arg(long, value_enum)]
    pub legacy_pbe: Option<LegacyPbeAlgorithm>,

    /// Friendly name for the certificate in the PKCS #12 file.
    /// Defaults to the certificate's Common Name (CN) if omitted.
    #[arg(long)]
    pub friendly_name: Option<String>,

    /// Password (if omitted, you will be prompted interactively).
    /// WARNING: passing a password on the command line exposes it in
    /// process listings and shell history. Prefer the interactive prompt.
    #[arg(long)]
    pub password: Option<String>,
}

impl std::fmt::Debug for CreateArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("CreateArgs");
        s.field("cert", &self.cert)
            .field("key", &self.key)
            .field("output", &self.output)
            .field("kdf", &self.kdf)
            .field("enc", &self.enc)
            .field("mac", &self.mac)
            .field("iterations", &self.iterations)
            .field("ca_certs", &self.ca_certs);
        #[cfg(feature = "legacy")]
        s.field("legacy_pbe", &self.legacy_pbe);
        s.field("friendly_name", &self.friendly_name)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .finish()
    }
}

impl std::fmt::Debug for InspectArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectArgs")
            .field("file", &self.file)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .finish()
    }
}

fn iterations_in_range(s: &str) -> Result<u32, String> {
    clap_num::number_range(s, 1, pkcs12::builder::MAX_ITERATION_COUNT)
}

/// Arguments for `inspect` subcommand.
#[derive(Parser)]
pub struct InspectArgs {
    /// Path to the PKCS #12 (.p12 / .pfx) file to inspect.
    pub file: PathBuf,

    /// Password (if omitted, you will be prompted interactively).
    /// WARNING: passing a password on the command line exposes it in
    /// process listings and shell history. Prefer the interactive prompt.
    #[arg(long)]
    pub password: Option<String>,
}

/// PBKDF2 PRF choices (passed via `--kdf`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum KdfAlgorithm {
    /// PBKDF2 with HMAC-SHA-256 (default)
    #[value(name = "pbkdf2-sha256")]
    Pbkdf2Sha256,
    /// PBKDF2 with HMAC-SHA-384
    #[value(name = "pbkdf2-sha384")]
    Pbkdf2Sha384,
    /// PBKDF2 with HMAC-SHA-512
    #[value(name = "pbkdf2-sha512")]
    Pbkdf2Sha512,
}

/// Symmetric encryption algorithm choices (passed via `--enc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum EncAlgorithm {
    /// AES-128-CBC
    #[value(name = "aes128-cbc")]
    Aes128Cbc,
    /// AES-192-CBC
    #[value(name = "aes192-cbc")]
    Aes192Cbc,
    /// AES-256-CBC (default)
    #[value(name = "aes256-cbc")]
    Aes256Cbc,
}

/// MAC algorithm choices (passed via `--mac`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum MacAlgorithm {
    /// HMAC-SHA-1 (legacy, requires --features legacy)
    #[cfg(feature = "legacy")]
    #[value(name = "hmac-sha1")]
    HmacSha1,
    /// HMAC-SHA-256 (default)
    #[value(name = "hmac-sha256")]
    HmacSha256,
    /// HMAC-SHA-384
    #[value(name = "hmac-sha384")]
    HmacSha384,
    /// HMAC-SHA-512
    #[value(name = "hmac-sha512")]
    HmacSha512,
}

/// Legacy PBE algorithm choices (passed via `--legacy-pbe`).
/// Requires `--features legacy`.
#[cfg(feature = "legacy")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum LegacyPbeAlgorithm {
    /// pbeWithSHAAnd3-KeyTripleDES-CBC
    #[value(name = "sha-3des")]
    ShaAnd3KeyTripleDesCbc,
    /// pbeWithSHAAnd128BitRC2-CBC
    #[value(name = "sha-rc2-128")]
    ShaAnd128BitRc2Cbc,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iterations_rejects_zero() {
        assert!(iterations_in_range("0").is_err());
    }

    #[test]
    fn iterations_accepts_one() {
        assert_eq!(iterations_in_range("1"), Ok(1u32));
    }

    #[test]
    fn iterations_accepts_max() {
        let s = pkcs12::builder::MAX_ITERATION_COUNT.to_string();
        assert_eq!(
            iterations_in_range(&s),
            Ok(pkcs12::builder::MAX_ITERATION_COUNT)
        );
    }

    #[test]
    fn iterations_rejects_above_max() {
        let above = (pkcs12::builder::MAX_ITERATION_COUNT as u64 + 1).to_string();
        assert!(iterations_in_range(&above).is_err());
    }
}
