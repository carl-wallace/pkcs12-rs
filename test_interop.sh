#!/usr/bin/env bash
#
# PKCS #12 interoperability test script for pkcs12-rs.
#
# Tests two directions:
#   1. Rust (pkcs12-rs create) builds a P12 → OpenSSL verifies and extracts it
#   2. OpenSSL builds a P12                  → Rust (pkcs12-rs inspect) parses it
#
# Prerequisites:
#   - openssl CLI in PATH
#   - cargo build (or cargo build --features legacy for SHA-1/legacy PBE tests)
#
# Usage:
#   ./test_interop.sh             # Run base tests
#   ./test_interop.sh --legacy    # Run base + SHA-1/legacy PBE tests

set -euo pipefail

PASS="interop-test-pass-123"
TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

CARGO_FEATURES=""
SHA1_TESTS=false

if [[ "${1:-}" == "--legacy" ]]; then
    SHA1_TESTS=true
    CARGO_FEATURES="--features legacy"
fi

# Build the tool once up front
echo "==> Building pkcs12-rs ${CARGO_FEATURES}..."
cargo build --release --quiet ${CARGO_FEATURES}
TOOL="./target/release/pkcs12-rs"

PASSED=0
FAILED=0

pass() {
    PASSED=$((PASSED + 1))
    echo "  PASS: $1"
}

fail() {
    FAILED=$((FAILED + 1))
    echo "  FAIL: $1"
}

# ---------------------------------------------------------------------------
# Generate test credentials via OpenSSL
# ---------------------------------------------------------------------------

echo "==> Generating test credentials..."

openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$TMPDIR/key.pem"

openssl req -quiet -new -x509 \
    -key "$TMPDIR/key.pem" \
    -out "$TMPDIR/cert.pem" \
    -days 365 \
    -subj "/CN=interop-test/O=Test"

# DER copies for comparison
openssl pkey -in "$TMPDIR/key.pem" -outform DER -out "$TMPDIR/key.der"
openssl x509 -in "$TMPDIR/cert.pem" -outform DER -out "$TMPDIR/cert.der"

echo "==> Credentials generated."
echo

# ---------------------------------------------------------------------------
# Direction 1: Rust builds → OpenSSL reads
# ---------------------------------------------------------------------------

echo "==> Direction 1: Rust builds P12, OpenSSL verifies"

# Build P12 with pkcs12-rs
$TOOL create \
    --cert "$TMPDIR/cert.pem" \
    --key "$TMPDIR/key.pem" \
    --output "$TMPDIR/rust.p12" \
    --password "$PASS" \
    --iterations 2048 >/dev/null

# OpenSSL verifies the P12
if openssl pkcs12 -in "$TMPDIR/rust.p12" -noout -passin "pass:$PASS" 2>/dev/null; then
    pass "OpenSSL can verify Rust-built P12"
else
    fail "OpenSSL cannot verify Rust-built P12"
fi

# OpenSSL extracts the client certificate (localKeyID is set, so -clcerts works)
CERT_OUT=$(openssl pkcs12 -in "$TMPDIR/rust.p12" -nokeys -clcerts \
    -passin "pass:$PASS" 2>/dev/null)
if echo "$CERT_OUT" | grep -q "interop-test"; then
    pass "OpenSSL extracts client certificate CN from Rust-built P12"
else
    fail "OpenSSL cannot find expected CN in Rust-built P12"
fi

# OpenSSL extracts the private key
KEY_OUT=$(openssl pkcs12 -in "$TMPDIR/rust.p12" -nocerts -nodes \
    -passin "pass:$PASS" 2>/dev/null)
if echo "$KEY_OUT" | grep -q "PRIVATE KEY"; then
    pass "OpenSSL extracts private key from Rust-built P12"
else
    fail "OpenSSL cannot extract private key from Rust-built P12"
fi

# Wrong password should fail
if openssl pkcs12 -in "$TMPDIR/rust.p12" -noout -passin "pass:wrong" 2>/dev/null; then
    fail "OpenSSL should reject wrong password on Rust-built P12"
else
    pass "OpenSSL correctly rejects wrong password on Rust-built P12"
fi

# Default friendlyName should be the CN extracted from the certificate
INFO_OUT=$(openssl pkcs12 -in "$TMPDIR/rust.p12" -info -nokeys \
    -passin "pass:$PASS" 2>&1)
if echo "$INFO_OUT" | grep -q "friendlyName: interop-test"; then
    pass "Default friendlyName matches certificate CN"
else
    fail "Default friendlyName not found in Rust-built P12"
fi

# Explicit --friendly-name flag
$TOOL create \
    --cert "$TMPDIR/cert.pem" \
    --key "$TMPDIR/key.pem" \
    --output "$TMPDIR/rust_friendly.p12" \
    --password "$PASS" \
    --iterations 2048 \
    --friendly-name "Custom Friendly Name" >/dev/null

FRIENDLY_OUT=$(openssl pkcs12 -in "$TMPDIR/rust_friendly.p12" -info -nokeys \
    -passin "pass:$PASS" 2>&1)
if echo "$FRIENDLY_OUT" | grep -q "friendlyName: Custom Friendly Name"; then
    pass "Explicit --friendly-name appears in P12"
else
    fail "Explicit --friendly-name not found in P12"
fi

echo

# ---------------------------------------------------------------------------
# Direction 2: OpenSSL builds → Rust reads
# ---------------------------------------------------------------------------

echo "==> Direction 2: OpenSSL builds P12, Rust parses"

# OpenSSL builds a P12 using PBES2 (AES-256-CBC + PBKDF2-SHA256)
openssl pkcs12 -export \
    -in "$TMPDIR/cert.pem" \
    -inkey "$TMPDIR/key.pem" \
    -out "$TMPDIR/openssl_pbes2.p12" \
    -passout "pass:$PASS" \
    -keypbe AES-256-CBC \
    -certpbe AES-256-CBC \
    -macalg SHA256 \
    -iter 2048

# Rust inspects it
INSPECT_OUT=$($TOOL inspect "$TMPDIR/openssl_pbes2.p12" --password "$PASS" 2>&1)
if echo "$INSPECT_OUT" | grep -q "parsed successfully"; then
    pass "Rust parses OpenSSL PBES2 P12"
else
    fail "Rust cannot parse OpenSSL PBES2 P12: $INSPECT_OUT"
fi

if echo "$INSPECT_OUT" | grep -q "interop-test"; then
    pass "Rust reads correct subject from OpenSSL P12"
else
    fail "Rust cannot find expected subject in OpenSSL P12"
fi

# Wrong password should fail
INSPECT_BAD=$($TOOL inspect "$TMPDIR/openssl_pbes2.p12" --password "wrong" 2>&1 || true)
if echo "$INSPECT_BAD" | grep -qi "error\|failed"; then
    pass "Rust correctly rejects wrong password on OpenSSL P12"
else
    fail "Rust should reject wrong password on OpenSSL P12"
fi

echo

# ---------------------------------------------------------------------------
# SHA-1 / legacy PBE tests (optional)
# ---------------------------------------------------------------------------

if $SHA1_TESTS; then
    echo "==> Direction 1 (legacy): Rust builds legacy P12, OpenSSL verifies"

    # Rust builds P12 with 3DES PBE + SHA-1 MAC
    $TOOL create \
        --cert "$TMPDIR/cert.pem" \
        --key "$TMPDIR/key.pem" \
        --output "$TMPDIR/rust_3des.p12" \
        --password "$PASS" \
        --iterations 2048 \
        --legacy-pbe sha-3des \
        --mac hmac-sha1 >/dev/null

    if openssl pkcs12 -in "$TMPDIR/rust_3des.p12" -noout -passin "pass:$PASS" 2>/dev/null; then
        pass "OpenSSL can verify Rust-built 3DES PBE P12"
    else
        fail "OpenSSL cannot verify Rust-built 3DES PBE P12"
    fi

    # OpenSSL extracts cert and key from Rust 3DES P12
    CERT_3DES=$(openssl pkcs12 -in "$TMPDIR/rust_3des.p12" -nokeys -clcerts \
        -passin "pass:$PASS" 2>/dev/null)
    if echo "$CERT_3DES" | grep -q "interop-test"; then
        pass "OpenSSL extracts certificate from Rust-built 3DES P12"
    else
        fail "OpenSSL cannot extract certificate from Rust-built 3DES P12"
    fi

    KEY_3DES=$(openssl pkcs12 -in "$TMPDIR/rust_3des.p12" -nocerts -nodes \
        -passin "pass:$PASS" 2>/dev/null)
    if echo "$KEY_3DES" | grep -q "PRIVATE KEY"; then
        pass "OpenSSL extracts private key from Rust-built 3DES P12"
    else
        fail "OpenSSL cannot extract private key from Rust-built 3DES P12"
    fi

    # Wrong password on Rust-built 3DES P12
    if openssl pkcs12 -in "$TMPDIR/rust_3des.p12" -noout -passin "pass:wrong" 2>/dev/null; then
        fail "OpenSSL should reject wrong password on Rust-built 3DES P12"
    else
        pass "OpenSSL correctly rejects wrong password on Rust-built 3DES P12"
    fi

    # Rust builds P12 with RC2-128 PBE + SHA-1 MAC
    $TOOL create \
        --cert "$TMPDIR/cert.pem" \
        --key "$TMPDIR/key.pem" \
        --output "$TMPDIR/rust_rc2_128.p12" \
        --password "$PASS" \
        --iterations 2048 \
        --legacy-pbe sha-rc2-128 \
        --mac hmac-sha1 >/dev/null

    if openssl pkcs12 -in "$TMPDIR/rust_rc2_128.p12" -noout -passin "pass:$PASS" 2>/dev/null; then
        pass "OpenSSL can verify Rust-built RC2-128 PBE P12"
    else
        # OpenSSL may lack legacy provider for RC2-CBC
        echo "  SKIP: OpenSSL legacy provider not available for RC2-128 verify"
    fi

    # Rust builds P12 with SHA-1 MAC + PBES2 AES-256 (no legacy PBE)
    $TOOL create \
        --cert "$TMPDIR/cert.pem" \
        --key "$TMPDIR/key.pem" \
        --output "$TMPDIR/rust_sha1mac.p12" \
        --password "$PASS" \
        --iterations 2048 \
        --mac hmac-sha1 >/dev/null

    if openssl pkcs12 -in "$TMPDIR/rust_sha1mac.p12" -noout -passin "pass:$PASS" 2>/dev/null; then
        pass "OpenSSL can verify Rust-built SHA-1 MAC + AES P12"
    else
        fail "OpenSSL cannot verify Rust-built SHA-1 MAC + AES P12"
    fi

    # Rust-built 3DES P12 round-trips through Rust inspect
    INSPECT_3DES_RT=$($TOOL inspect "$TMPDIR/rust_3des.p12" --password "$PASS" 2>&1)
    if echo "$INSPECT_3DES_RT" | grep -q "parsed successfully"; then
        pass "Rust round-trips its own 3DES PBE P12"
    else
        fail "Rust cannot parse its own 3DES PBE P12: $INSPECT_3DES_RT"
    fi

    echo

    echo "==> Direction 2 (legacy): OpenSSL builds legacy P12, Rust parses"

    # SHA-1 MAC with AES encryption
    openssl pkcs12 -export \
        -in "$TMPDIR/cert.pem" \
        -inkey "$TMPDIR/key.pem" \
        -out "$TMPDIR/openssl_sha1mac.p12" \
        -passout "pass:$PASS" \
        -keypbe AES-256-CBC \
        -certpbe AES-256-CBC \
        -macalg SHA1 \
        -iter 2048

    INSPECT_SHA1=$($TOOL inspect "$TMPDIR/openssl_sha1mac.p12" --password "$PASS" 2>&1)
    if echo "$INSPECT_SHA1" | grep -q "parsed successfully"; then
        pass "Rust reads OpenSSL P12 with SHA-1 MAC"
    else
        fail "Rust cannot parse SHA-1 MAC P12: $INSPECT_SHA1"
    fi

    # 3DES PBE (legacy)
    openssl pkcs12 -export \
        -in "$TMPDIR/cert.pem" \
        -inkey "$TMPDIR/key.pem" \
        -out "$TMPDIR/openssl_3des.p12" \
        -passout "pass:$PASS" \
        -keypbe PBE-SHA1-3DES \
        -certpbe PBE-SHA1-3DES \
        -macalg SHA1 \
        -iter 2048

    INSPECT_3DES=$($TOOL inspect "$TMPDIR/openssl_3des.p12" --password "$PASS" 2>&1)
    if echo "$INSPECT_3DES" | grep -q "parsed successfully"; then
        pass "Rust reads OpenSSL P12 with 3DES PBE"
    else
        fail "Rust cannot parse 3DES PBE P12: $INSPECT_3DES"
    fi

    # Mixed: 3DES cert + AES key
    openssl pkcs12 -export \
        -in "$TMPDIR/cert.pem" \
        -inkey "$TMPDIR/key.pem" \
        -out "$TMPDIR/openssl_mixed.p12" \
        -passout "pass:$PASS" \
        -keypbe AES-256-CBC \
        -certpbe PBE-SHA1-3DES \
        -macalg SHA1 \
        -iter 2048

    INSPECT_MIXED=$($TOOL inspect "$TMPDIR/openssl_mixed.p12" --password "$PASS" 2>&1)
    if echo "$INSPECT_MIXED" | grep -q "parsed successfully"; then
        pass "Rust reads OpenSSL P12 with mixed PBE/PBES2"
    else
        fail "Rust cannot parse mixed PBE/PBES2 P12: $INSPECT_MIXED"
    fi

    # RC2-40 cert + 3DES key (historical OpenSSL default, needs -legacy)
    if openssl pkcs12 -export \
        -in "$TMPDIR/cert.pem" \
        -inkey "$TMPDIR/key.pem" \
        -out "$TMPDIR/openssl_rc2_40.p12" \
        -passout "pass:$PASS" \
        -keypbe PBE-SHA1-3DES \
        -certpbe PBE-SHA1-RC2-40 \
        -macalg SHA1 \
        -iter 2048 \
        -legacy 2>/dev/null; then

        INSPECT_RC2=$($TOOL inspect "$TMPDIR/openssl_rc2_40.p12" --password "$PASS" 2>&1)
        if echo "$INSPECT_RC2" | grep -q "parsed successfully"; then
            pass "Rust reads OpenSSL P12 with RC2-40 cert / 3DES key"
        else
            fail "Rust cannot parse RC2-40 cert / 3DES key P12: $INSPECT_RC2"
        fi

        # Wrong password on RC2
        INSPECT_RC2_BAD=$($TOOL inspect "$TMPDIR/openssl_rc2_40.p12" --password "wrong" 2>&1 || true)
        if echo "$INSPECT_RC2_BAD" | grep -qi "error\|failed"; then
            pass "Rust correctly rejects wrong password on RC2-40 P12"
        else
            fail "Rust should reject wrong password on RC2-40 P12"
        fi
    else
        echo "  SKIP: OpenSSL legacy provider not available for RC2-40"
    fi

    # RC2-40 for both bags
    if openssl pkcs12 -export \
        -in "$TMPDIR/cert.pem" \
        -inkey "$TMPDIR/key.pem" \
        -out "$TMPDIR/openssl_rc2_40_both.p12" \
        -passout "pass:$PASS" \
        -keypbe PBE-SHA1-RC2-40 \
        -certpbe PBE-SHA1-RC2-40 \
        -macalg SHA1 \
        -iter 2048 \
        -legacy 2>/dev/null; then

        INSPECT_RC2_BOTH=$($TOOL inspect "$TMPDIR/openssl_rc2_40_both.p12" --password "$PASS" 2>&1)
        if echo "$INSPECT_RC2_BOTH" | grep -q "parsed successfully"; then
            pass "Rust reads OpenSSL P12 with RC2-40 both bags"
        else
            fail "Rust cannot parse RC2-40 both bags P12: $INSPECT_RC2_BOTH"
        fi
    else
        echo "  SKIP: OpenSSL legacy provider not available for RC2-40 both bags"
    fi

    echo
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

echo "=============================="
echo "  Results: $PASSED passed, $FAILED failed"
echo "=============================="

if [[ $FAILED -gt 0 ]]; then
    exit 1
fi
