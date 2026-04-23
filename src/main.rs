//! pkcs12-rs — create and inspect PKCS #12 files

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::{fs, path::Path};

use clap::Parser;
use cms::encrypted_data::EncryptedData;
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5911::{ID_DATA, ID_ENCRYPTED_DATA};
use const_oid::db::rfc5912::{ID_SHA_1, ID_SHA_256, ID_SHA_384, ID_SHA_512};
use der::asn1::{ContextSpecific, SetOfVec};
use der::{Any, Decode, Encode};
use pkcs5::pbes2::{PBES2_OID, Pbkdf2Prf};
use pkcs12::pfx::Pfx;
use rand::Rng;
use rand::rng;
use zeroize::Zeroizing;

use x509_cert::Certificate;

use pkcs12::{AuthenticatedSafe, safe_bag::SafeContents};
use pkcs12::builder::{
    Pkcs12Builder, add_friendly_name_attr, add_key_id_attr,
    asn1_utils::parse_pkcs12,
    mac_data_builder::MacDataBuilder,
    supported_algs::{EncryptionAlgorithm, MacAlgorithm as BuilderMac},
};

#[cfg(feature = "legacy")]
use pkcs12::builder::LegacyPbeAlgorithm as BuilderLegacyPbe;

use crate::{
    args::{Command, EncAlgorithm, KdfAlgorithm, MacAlgorithm, Pkcs12Args},
    error::{Error, Result},
    utils::{read_cert, read_file_pem_or_der},
};

pub mod args;
pub mod error;
pub mod utils;

fn main() {
    let args = Pkcs12Args::parse();
    if let Err(e) = run(args) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn run(args: Pkcs12Args) -> Result<()> {
    match args.command {
        Command::Create(create_args) => cmd_create(create_args),
        Command::Inspect(inspect_args) => cmd_inspect(inspect_args),
    }
}

fn cmd_create(mut args: args::CreateArgs) -> Result<()> {
    // Read inputs
    let cert = read_cert(&args.cert)?;
    let key_bytes = Zeroizing::new(read_file_pem_or_der(&args.key)?);

    // Use --password flag or prompt interactively.
    // .take() moves the String out of the args struct so it can be zeroized.
    let password = match args.password.take() {
        Some(pw) => {
            eprintln!(
                "Warning: passing a password on the command line exposes it in process listings and shell history. Prefer the interactive prompt."
            );
            Zeroizing::new(pw)
        }
        None => prompt_password_with_confirm()?,
    };
    if password.is_empty() {
        eprintln!(
            "Warning: empty password provides no protection. Some PKCS #12 consumers may not accept empty-password files."
        );
    }

    // Map CLI algorithm choices to builder types
    let mac_alg = map_mac(args.mac);
    #[cfg(feature = "legacy")]
    let legacy_pbe = args.legacy_pbe.map(map_legacy_pbe);

    // Generate a localKeyID and set it on both bags for interoperability
    let mut key_id = [0u8; 20];
    rng().fill_bytes(&mut key_id);

    let mut cert_attrs = SetOfVec::new();
    add_key_id_attr(&mut cert_attrs, &key_id)?;

    // Add friendlyName: use --friendly-name if provided, else extract CN from cert
    let friendly_name = args.friendly_name.take().or_else(|| extract_cn(&cert));
    if let Some(ref name) = friendly_name {
        add_friendly_name_attr(&mut cert_attrs, name)?;
    }

    let mut key_attrs = SetOfVec::new();
    add_key_id_attr(&mut key_attrs, &key_id)?;
    if let Some(ref name) = friendly_name {
        add_friendly_name_attr(&mut key_attrs, name)?;
    }

    // Build the MAC data builder
    let mut mac_builder = MacDataBuilder::new(mac_alg);
    mac_builder.iterations(Some(args.iterations))?;

    // Build the PKCS #12 PFX
    let mut builder = Pkcs12Builder::new();
    builder
        .iterations(Some(args.iterations))?
        .cert_attributes(Some(cert_attrs))
        .key_attributes(Some(key_attrs))
        .mac_data_builder(Some(mac_builder));

    #[cfg(feature = "legacy")]
    if let Some(legacy) = legacy_pbe {
        builder
            .cert_legacy_pbe_algorithm(Some(legacy))
            .key_legacy_pbe_algorithm(Some(legacy));
    } else {
        let kdf_prf = map_kdf(args.kdf);
        let enc_alg = map_enc(args.enc);
        builder
            .cert_kdf_algorithm(Some(kdf_prf))
            .cert_enc_algorithm(Some(enc_alg.clone()))
            .key_kdf_algorithm(Some(kdf_prf))
            .key_enc_algorithm(Some(enc_alg));
    }

    #[cfg(not(feature = "legacy"))]
    {
        let kdf_prf = map_kdf(args.kdf);
        let enc_alg = map_enc(args.enc);
        builder
            .cert_kdf_algorithm(Some(kdf_prf))
            .cert_enc_algorithm(Some(enc_alg.clone()))
            .key_kdf_algorithm(Some(kdf_prf))
            .key_enc_algorithm(Some(enc_alg));
    }

    for path in &args.ca_certs {
        let ca = read_cert(path)?;
        builder.additional_cert(ca);
    }

    let mut rng = rng();
    let pfx_der = Zeroizing::new(builder.build_with_rng(&cert, &key_bytes, &password, &mut rng)?);

    write_private_file(&args.output, &pfx_der)?;

    println!(
        "PKCS #12 file written to {} ({} bytes)",
        args.output.display(),
        pfx_der.len()
    );
    Ok(())
}

fn cmd_inspect(mut args: args::InspectArgs) -> Result<()> {
    let path = &args.file;
    let pfx_der = read_pfx(path)?;

    print_pfx_info(&pfx_der);

    let password = match args.password.take() {
        Some(pw) => {
            eprintln!(
                "Warning: passing a password on the command line exposes it in process listings and shell history. Prefer the interactive prompt."
            );
            Zeroizing::new(pw)
        }
        None => prompt_password("Enter PKCS #12 password: ")?,
    };

    match parse_pkcs12(&pfx_der, &password) {
        Ok(contents) => {
            println!("PKCS #12 file parsed successfully.");
            let ee_cert = Certificate::from_der(&contents.certificate.der)
                .map_err(|e| Error::General(format!("failed to parse certificate: {e}")))?;
            println!("  Subject : {}", ee_cert.tbs_certificate().subject());
            println!("  Issuer  : {}", ee_cert.tbs_certificate().issuer());
            println!("  Serial  : {}", ee_cert.tbs_certificate().serial_number());
            if let Some(ref key_id) = contents.key_id {
                println!(
                    "  Key ID  : {}",
                    key_id
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<Vec<_>>()
                        .join(":")
                );
            }
            if let Some(ref name) = contents.friendly_name {
                println!("  Name    : {name}");
            }
            println!("  Key     : {} bytes (DER)", contents.key_der.len());
            if !contents.additional_certificates.is_empty() {
                println!(
                    "  Chain   : {} additional certificate(s)",
                    contents.additional_certificates.len()
                );
                for (i, ca) in contents.additional_certificates.iter().enumerate() {
                    if let Ok(ca_cert) = Certificate::from_der(&ca.der) {
                        println!(
                            "    [{}] Subject: {}",
                            i + 1,
                            ca_cert.tbs_certificate().subject()
                        );
                        println!("        Issuer : {}", ca_cert.tbs_certificate().issuer());
                    } else {
                        println!("    [{}] (could not parse certificate)", i + 1);
                    }
                }
            }
        }
        Err(e) => {
            return Err(Error::General(format!(
                "failed to decrypt PKCS #12: {e} (check that the password is correct)"
            )));
        }
    }
    Ok(())
}

/// Map a digest algorithm OID to a friendly name.
fn digest_oid_name(oid: &ObjectIdentifier) -> &'static str {
    if *oid == ID_SHA_256 {
        "sha256"
    } else if *oid == ID_SHA_384 {
        "sha384"
    } else if *oid == ID_SHA_512 {
        "sha512"
    } else if *oid == ID_SHA_1 {
        "sha1"
    } else {
        "unknown"
    }
}

/// Map a PBES2 encryption scheme to a friendly name.
fn enc_scheme_name(scheme: &pkcs5::pbes2::EncryptionScheme) -> &'static str {
    match scheme {
        pkcs5::pbes2::EncryptionScheme::Aes128Cbc { .. } => "AES-128-CBC",
        pkcs5::pbes2::EncryptionScheme::Aes192Cbc { .. } => "AES-192-CBC",
        pkcs5::pbes2::EncryptionScheme::Aes256Cbc { .. } => "AES-256-CBC",
        _ => "unknown",
    }
}

/// Map a PBKDF2 PRF to a friendly name.
fn prf_name(prf: &Pbkdf2Prf) -> &'static str {
    match prf {
        Pbkdf2Prf::HmacWithSha1 => "hmacWithSHA1",
        Pbkdf2Prf::HmacWithSha224 => "hmacWithSHA224",
        Pbkdf2Prf::HmacWithSha256 => "hmacWithSHA256",
        Pbkdf2Prf::HmacWithSha384 => "hmacWithSHA384",
        Pbkdf2Prf::HmacWithSha512 => "hmacWithSHA512",
        _ => "unknown",
    }
}

/// Map a legacy PKCS #12 PBE OID to a friendly name.
fn legacy_pbe_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    if *oid == pkcs12::PKCS_12_PBE_WITH_SHAAND3_KEY_TRIPLE_DES_CBC {
        Some("pbeWithSHAAnd3-KeyTripleDES-CBC")
    } else if *oid == pkcs12::PKCS_12_PBE_WITH_SHAAND2_KEY_TRIPLE_DES_CBC {
        Some("pbeWithSHAAnd2-KeyTripleDES-CBC")
    } else if *oid == pkcs12::PKCS_12_PBE_WITH_SHAAND128_BIT_RC2_CBC {
        Some("pbeWithSHAAnd128BitRC2-CBC")
    } else if *oid == pkcs12::PKCS_12_PBEWITH_SHAAND40_BIT_RC2_CBC {
        Some("pbeWithSHAAnd40BitRC2-CBC")
    } else if *oid == pkcs12::PKCS_12_PBE_WITH_SHAAND128_BIT_RC4 {
        Some("pbeWithSHAAnd128BitRC4")
    } else if *oid == pkcs12::PKCS_12_PBE_WITH_SHAAND40_BIT_RC4 {
        Some("pbeWithSHAAnd40BitRC4")
    } else {
        None
    }
}

/// Print an encryption algorithm (PBES2 or legacy PBE) in a human-readable format.
fn print_enc_algorithm(oid: &ObjectIdentifier, parameters: &Option<Any>) {
    if *oid == PBES2_OID {
        if let Some(params_any) = parameters
            && let Ok(params_der) = params_any.to_der()
            && let Ok(params) = pkcs5::pbes2::Parameters::from_der(&params_der)
        {
            let enc_name = enc_scheme_name(&params.encryption);
            match &params.kdf {
                pkcs5::pbes2::Kdf::Pbkdf2(pbkdf2) => {
                    print!(
                        "PBES2, PBKDF2, {enc_name}, Iteration {}, PRF {}",
                        pbkdf2.iteration_count,
                        prf_name(&pbkdf2.prf)
                    );
                }
                pkcs5::pbes2::Kdf::Scrypt(_) => {
                    print!("PBES2, scrypt, {enc_name}");
                }
                _ => {
                    print!("PBES2, unknown KDF, {enc_name}");
                }
            }
        } else {
            print!("PBES2 (could not parse parameters)");
        }
    } else if let Some(name) = legacy_pbe_name(oid) {
        print!("{name}");
        if let Some(params_any) = parameters
            && let Ok(params_der) = params_any.to_der()
            && let Ok(pbe_params) = pkcs12::pbe_params::Pkcs12PbeParams::from_der(&params_der)
        {
            print!(", Iteration {}", pbe_params.iterations);
        }
    } else {
        print!("unknown ({oid})");
    }
}

/// Print algorithm diagnostics from a PFX structure (MAC, encryption algorithms)
/// without needing the password.
fn print_pfx_info(pfx_der: &[u8]) {
    let pfx = match Pfx::from_der(pfx_der) {
        Ok(pfx) => pfx,
        Err(e) => {
            eprintln!("Warning: could not parse PFX structure for algorithm info: {e}");
            return;
        }
    };

    // MAC info
    if let Some(ref mac_data) = pfx.mac_data {
        let digest_name = digest_oid_name(&mac_data.mac.algorithm.oid);
        println!("MAC: {digest_name}, Iteration {}", mac_data.iterations);
        println!(
            "MAC length: {}, salt length: {}",
            mac_data.mac.digest.as_bytes().len(),
            mac_data.mac_salt.as_bytes().len()
        );
    }

    // Iterate auth safes to show encryption algorithms
    let Ok(auth_safes_os) =
        der::asn1::OctetString::from_der(&pfx.auth_safe.content.to_der().unwrap_or_default())
    else {
        return;
    };
    let Ok(auth_safes) = AuthenticatedSafe::from_der(auth_safes_os.as_bytes()) else {
        return;
    };

    for ci in &auth_safes {
        if ci.content_type == ID_ENCRYPTED_DATA
            && let Ok(ci_der) = ci.content.to_der()
            && let Ok(ed) = EncryptedData::from_der(&ci_der)
        {
            let alg = &ed.enc_content_info.content_enc_alg;
            print!("PKCS7 Encrypted data: ");
            print_enc_algorithm(&alg.oid, &alg.parameters);
            println!();
        } else if ci.content_type == ID_DATA
            && let Ok(bags_os) =
                der::asn1::OctetString::from_der(&ci.content.to_der().unwrap_or_default())
            && let Ok(safe_bags) = SafeContents::from_der(bags_os.as_bytes())
        {
            for bag in &safe_bags {
                if bag.bag_id == pkcs12::PKCS_12_PKCS8_KEY_BAG_OID
                    && let Ok(cs) =
                        ContextSpecific::<pkcs12::pbe_params::EncryptedPrivateKeyInfo>::from_der(
                            &bag.bag_value,
                        )
                {
                    let alg = &cs.value.encryption_algorithm;
                    print!("Shrouded Keybag: ");
                    print_enc_algorithm(&alg.oid, &alg.parameters);
                    println!();
                }
            }
        }
    }
}

/// Write bytes to a file with mode 0600 on Unix (owner read/write only).
fn write_private_file(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(path)
        .map_err(|e| Error::General(format!("Failed to create {}: {e}", path.display())))?;
    std::io::Write::write_all(&mut file, data)
        .map_err(|e| Error::General(format!("Failed to write to {}: {e}", path.display())))
}

/// Read a PKCS #12 file (DER, or PEM for the rare tools that emit PEM-wrapped PFX).
fn read_pfx(path: &Path) -> Result<Vec<u8>> {
    let raw = utils::read_file(path)?;
    if raw.first() == Some(&0x2D)
        && let Ok((_label, der)) = pem_rfc7468::decode_vec(&raw)
    {
        return Ok(der);
    }
    Ok(raw)
}

fn prompt_password(prompt: &str) -> Result<Zeroizing<String>> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| Error::General(format!("Failed to read password: {e}")))
}

fn prompt_password_with_confirm() -> Result<Zeroizing<String>> {
    loop {
        let pw1 = prompt_password("Enter PKCS #12 password: ")?;
        let pw2 = prompt_password("Confirm password       : ")?;
        if pw1 == pw2 {
            return Ok(pw1);
        }
        eprintln!("Passwords do not match, please try again.");
    }
}

/// Extract the Common Name (CN) from a certificate's subject, if present.
fn extract_cn(cert: &x509_cert::Certificate) -> Option<String> {
    cert.tbs_certificate()
        .subject()
        .common_name()
        .ok()
        .flatten()
        .map(String::from)
}

fn map_kdf(kdf: KdfAlgorithm) -> Pbkdf2Prf {
    match kdf {
        KdfAlgorithm::Pbkdf2Sha256 => Pbkdf2Prf::HmacWithSha256,
        KdfAlgorithm::Pbkdf2Sha384 => Pbkdf2Prf::HmacWithSha384,
        KdfAlgorithm::Pbkdf2Sha512 => Pbkdf2Prf::HmacWithSha512,
    }
}

fn map_enc(enc: EncAlgorithm) -> EncryptionAlgorithm {
    match enc {
        EncAlgorithm::Aes128Cbc => EncryptionAlgorithm::Aes128Cbc,
        EncAlgorithm::Aes192Cbc => EncryptionAlgorithm::Aes192Cbc,
        EncAlgorithm::Aes256Cbc => EncryptionAlgorithm::Aes256Cbc,
    }
}

fn map_mac(mac: MacAlgorithm) -> BuilderMac {
    match mac {
        #[cfg(feature = "legacy")]
        MacAlgorithm::HmacSha1 => BuilderMac::HmacSha1,
        MacAlgorithm::HmacSha256 => BuilderMac::HmacSha256,
        MacAlgorithm::HmacSha384 => BuilderMac::HmacSha384,
        MacAlgorithm::HmacSha512 => BuilderMac::HmacSha512,
    }
}

#[cfg(feature = "legacy")]
fn map_legacy_pbe(alg: crate::args::LegacyPbeAlgorithm) -> BuilderLegacyPbe {
    match alg {
        crate::args::LegacyPbeAlgorithm::ShaAnd3KeyTripleDesCbc => {
            BuilderLegacyPbe::ShaAnd3KeyTripleDesCbc
        }
        crate::args::LegacyPbeAlgorithm::ShaAnd128BitRc2Cbc => BuilderLegacyPbe::ShaAnd128BitRc2Cbc,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn write_temp(bytes: &[u8]) -> NamedTempFile {
        let mut f = NamedTempFile::new().expect("temp file");
        f.write_all(bytes).expect("write temp");
        f
    }

    /// DER starts with 0x30 (SEQUENCE tag), not '-'; bytes should pass through unchanged.
    #[test]
    fn read_pfx_der_passthrough() {
        let der = vec![0x30u8, 0x00];
        let f = write_temp(&der);
        assert_eq!(read_pfx(f.path()).unwrap(), der);
    }

    /// A valid PEM-wrapped blob should be base64-decoded and the DER returned.
    /// base64([0x30, 0x00]) == "MAA=" — a minimal valid DER SEQUENCE.
    #[test]
    fn read_pfx_valid_pem_decoded() {
        let pem = b"-----BEGIN PKCS12-----\nMAA=\n-----END PKCS12-----\n";
        let f = write_temp(pem);
        assert_eq!(read_pfx(f.path()).unwrap(), &[0x30u8, 0x00]);
    }

    /// A file that starts with '-' but is not valid PEM should fall back to raw bytes.
    #[test]
    fn read_pfx_invalid_pem_falls_back_to_raw() {
        let raw = b"-not valid pem\x00\x01\x02";
        let f = write_temp(raw);
        assert_eq!(read_pfx(f.path()).unwrap(), raw.as_ref());
    }
}
