//! File I/O utilities

use std::path::Path;

use der::Decode;
use x509_cert::Certificate;

use crate::error::{Error, Result};

/// Read a file and return its raw bytes.
pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path)
        .map_err(|e| Error::General(format!("Cannot read file {}: {e}", path.display())))
}

/// Read a file and return the DER bytes, handling PEM transparently.
pub fn read_file_pem_or_der(path: &Path) -> Result<Vec<u8>> {
    let buf = read_file(path)?;
    if buf.first() == Some(&0x2D) {
        // starts with '-', treat as PEM
        match pem_rfc7468::decode_vec(&buf) {
            Ok((_label, der)) => Ok(der),
            Err(e) => Err(Error::General(format!(
                "PEM decode failed for {}: {e}",
                path.display()
            ))),
        }
    } else {
        Ok(buf)
    }
}

/// Parse a file as an X.509 certificate (PEM or DER).
pub fn read_cert(path: &Path) -> Result<Certificate> {
    let der = read_file_pem_or_der(path)?;
    Certificate::from_der(&der).map_err(|e| {
        Error::General(format!(
            "Failed to parse certificate from {}: {e}",
            path.display()
        ))
    })
}
