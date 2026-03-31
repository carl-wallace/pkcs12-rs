# pkcs12-rs

A command-line tool for creating and inspecting PKCS #12 (`.p12` / `.pfx`) files, built with pure-Rust cryptography from the [RustCrypto](https://github.com/RustCrypto) ecosystem.

## Features

- **Create** PKCS #12 files from a certificate, private key, and optional CA/intermediate chain certificates, with optional `friendlyName` attribute (defaults to the certificate's Common Name)
- **Inspect** existing PKCS #12 files (MAC algorithm/iterations, encryption algorithms, subject, issuer, serial number, key size, chain certificates)
- Configurable KDF, encryption, and MAC algorithms
- Accepts PEM or DER input for certificates and keys
- Reads passwords securely from the terminal (no echo)

## Building

Requires Rust (edition 2024). Clone and build with Cargo:

```sh
cargo build --release
```

The binary will be at `target/release/pkcs12-rs`.

### Legacy PBE support (`legacy` feature)

To enable legacy PKCS #12 password-based encryption (needed for interoperability with iOS `SecPKCS12Import` and older software that does not support PBES2):

```sh
cargo build --release --features legacy
```

This adds `--legacy-pbe` and `--mac hmac-sha1` options to the `create` command.

## Usage

```
pkcs12-rs <COMMAND>
```

### `create` — Build a PKCS #12 file

```
pkcs12-rs create --cert <CERT> --key <KEY> --output <OUTPUT> [OPTIONS]
```

| Flag | Description | Default |
|------|-------------|---------|
| `-c, --cert <CERT>` | Certificate file (PEM or DER) | required |
| `-k, --key <KEY>` | Private key file (PEM or DER, PKCS #8) | required |
| `-o, --output <OUTPUT>` | Output `.p12` / `.pfx` file path | required |
| `--kdf <KDF>` | PBKDF2 PRF: `pbkdf2-sha256`, `pbkdf2-sha384`, `pbkdf2-sha512` | `pbkdf2-sha256` |
| `--enc <ENC>` | Encryption: `aes128-cbc`, `aes192-cbc`, `aes256-cbc` | `aes256-cbc` |
| `--mac <MAC>` | MAC: `hmac-sha256`, `hmac-sha384`, `hmac-sha512` (plus `hmac-sha1` with `legacy` feature) | `hmac-sha256` |
| `--iterations <N>` | PBKDF2 iteration count (1 to 100,000,000) | `600000` |
| `--legacy-pbe <ALG>` | Legacy PBE: `sha-3des`, `sha-rc2-128` (requires `--features legacy`; overrides `--kdf`/`--enc`) | none |
| `--ca-certs <PATH>` | Additional CA/intermediate certificate files (may be repeated) | none |
| `--friendly-name <NAME>` | Friendly name for the certificate in the PKCS #12 file | certificate's CN |
| `--password <PW>` | Password (prompted interactively if omitted) | prompted |

You will be prompted to enter and confirm the password at runtime unless `--password` is provided.

**Examples:**

```sh
# Basic usage — prompted for password
pkcs12-rs create \
  --cert server.crt \
  --key server.key \
  --output bundle.p12

# Custom algorithms and iteration count
pkcs12-rs create \
  --cert server.crt \
  --key server.key \
  --output bundle.p12 \
  --kdf pbkdf2-sha512 \
  --enc aes256-cbc \
  --mac hmac-sha512 \
  --iterations 1000000

# Include CA/intermediate chain certificates
pkcs12-rs create \
  --cert server.crt \
  --key server.key \
  --ca-certs intermediate.crt \
  --ca-certs root.crt \
  --output bundle.p12

# Set a custom friendly name for the certificate
pkcs12-rs create \
  --cert server.crt \
  --key server.key \
  --output bundle.p12 \
  --friendly-name "My Server Certificate"

# Legacy PBE for iOS / older software interoperability (requires --features legacy)
pkcs12-rs create \
  --cert server.crt \
  --key server.key \
  --output bundle.p12 \
  --legacy-pbe sha-3des \
  --mac hmac-sha1

# Non-interactive (password on command line)
pkcs12-rs create \
  --cert server.crt \
  --key server.key \
  --output bundle.p12 \
  --password "my-secret"
```

### `inspect` — Display the contents of a PKCS #12 file

```
pkcs12-rs inspect [OPTIONS] <FILE>
```

| Flag | Description | Default |
|------|-------------|---------|
| `--password <PW>` | Password (prompted interactively if omitted) | prompted |

The tool first displays algorithm diagnostics (before prompting for the password), then decrypts and prints the certificate subject, issuer, serial number, `localKeyID`, `friendlyName` (if present), private key size, and any additional chain certificates.

Algorithm diagnostics include:
- **MAC**: digest algorithm, iteration count, MAC length, salt length
- **PKCS7 Encrypted data**: encryption algorithm used for certificate bags (PBES2 params or legacy PBE)
- **Shrouded Keybag**: encryption algorithm used for the private key bag

**Example output:**

```
MAC: sha256, Iteration 2048
MAC length: 32, salt length: 16
PKCS7 Encrypted data: PBES2, PBKDF2, AES-256-CBC, Iteration 2048, PRF hmacWithSHA256
Shrouded Keybag: PBES2, PBKDF2, AES-256-CBC, Iteration 2048, PRF hmacWithSHA256
PKCS #12 file parsed successfully.
  Subject : CN=example.com
  ...
```

**Examples:**

```sh
# Prompted for password
pkcs12-rs inspect bundle.p12

# Non-interactive
pkcs12-rs inspect bundle.p12 --password "my-secret"
```

## Supported Algorithms

| Category | Options |
|----------|---------|
| KDF (PBKDF2 PRF) | HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512 |
| Content encryption | AES-128-CBC, AES-192-CBC, AES-256-CBC |
| Integrity MAC | HMAC-SHA-256, HMAC-SHA-384, HMAC-SHA-512 |
| Legacy PBE (`legacy` feature) | pbeWithSHAAnd3-KeyTripleDES-CBC, pbeWithSHAAnd128BitRC2-CBC |
| Legacy MAC (`legacy` feature) | HMAC-SHA-1 |

## Dependencies

All cryptographic operations use RustCrypto crates. Notable dependencies:

- [`pkcs12_builder`](https://github.com/carl-wallace/pkcs12_builder) — PKCS #12 construction and parsing
- [`x509-cert`](https://github.com/RustCrypto/formats) — X.509 certificate parsing
- [`pkcs5`](https://github.com/RustCrypto/formats) — PBES2 / PBKDF2 key derivation
- [`clap`](https://github.com/clap-rs/clap) — CLI argument parsing
- [`rpassword`](https://github.com/conradkleinespel/rpassword) — Secure password prompting

> **Note:** Several pre-release RustCrypto crates (`cms`, `pkcs12`, `cbc`, `ctr`, `keccak`, `sha3`, `universal-hash`) are patched to use upstream Git repositories while these versions stabilize.

## License

This project is intended for internal/research use. Add a license file as appropriate.
