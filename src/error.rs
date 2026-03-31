//! Error and Result types for `pkcs12-rs`

/// Result type for `pkcs12-rs`
pub type Result<T> = core::result::Result<T, Error>;

/// Error type for `pkcs12-rs`
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// ASN.1 encoding/decoding error
    Asn1(der::Error),
    /// Generic string-based error
    General(String),
    /// InvalidLength from crypto operation
    InvalidLength(crypto_common::InvalidLength),
    /// Something that was sought was not found
    NotFound,
    /// PKCS5-related errors
    Pkcs5(pkcs5::Error),
    /// Generic string-based error associated with PKCS #12 generation
    Pkcs12Builder(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Asn1(e) => write!(f, "ASN.1 error: {e}"),
            Error::General(s) => write!(f, "{s}"),
            Error::InvalidLength(e) => write!(f, "invalid key length: {e}"),
            Error::NotFound => write!(f, "not found"),
            Error::Pkcs5(e) => write!(f, "PKCS#5 error: {e}"),
            Error::Pkcs12Builder(s) => write!(f, "PKCS#12 build error: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<der::Error> for Error {
    fn from(err: der::Error) -> Error {
        Error::Asn1(err)
    }
}

impl From<crypto_common::InvalidLength> for Error {
    fn from(err: crypto_common::InvalidLength) -> Error {
        Error::InvalidLength(err)
    }
}

impl From<pkcs5::Error> for Error {
    fn from(err: pkcs5::Error) -> Error {
        Error::Pkcs5(err)
    }
}

impl From<pkcs12_builder::Error> for Error {
    fn from(err: pkcs12_builder::Error) -> Error {
        match err {
            pkcs12_builder::Error::Asn1(e) => Error::Asn1(e),
            pkcs12_builder::Error::InvalidLength(e) => Error::InvalidLength(e),
            pkcs12_builder::Error::General(s) => Error::General(s),
            pkcs12_builder::Error::NotFound => Error::NotFound,
            pkcs12_builder::Error::Pkcs5(e) => Error::Pkcs5(e),
            pkcs12_builder::Error::Pkcs12Builder(s) => Error::Pkcs12Builder(s),
        }
    }
}
