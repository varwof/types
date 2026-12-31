#!/usr/bin/env bash
# Verify the shared ML-DSA-65 CRL / OCSP / CMS protocol vectors with an
# OpenSSL 3.5+ build (for example the openaic OpenSSL 3.5.10 build).
#
# Usage:
#   OPENAIC_OPENSSL=/path/to/openaic/build/dist/root/usr/local/openaic/bin/openssl \
#     scripts/check-pqc-openssl.sh
#   OPENSSL_BIN=/path/to/openssl-3.5 scripts/check-pqc-openssl.sh
set -euo pipefail

TYPES_DIR=$(cd "$(dirname "$0")/.." && pwd)
OSSL="${OPENAIC_OPENSSL:-${OPENSSL_BIN:-openssl}}"
VEC="${1:-$TYPES_DIR/testdata/pqc-protocol-interop.json}"
if [ ! -x "$OSSL" ] && ! command -v "$OSSL" >/dev/null 2>&1; then
  echo "ERROR: OpenSSL 3.5+ binary not found: $OSSL" >&2
  exit 2
fi

# When pointed at an openaic staged build (prefix/bin/openssl), use its
# sibling lib64 and ossl-modules without polluting the system OpenSSL.
case "$OSSL" in
  */bin/openssl)
    prefix="${OSSL%/bin/openssl}"
    if [ -d "$prefix/lib64" ]; then
      export LD_LIBRARY_PATH="$prefix/lib64${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    fi
    if [ -d "$prefix/lib/ossl-modules" ]; then
      export OPENSSL_MODULES="$prefix/lib/ossl-modules"
    fi
    ;;
esac
if [ -r /etc/ssl/openssl.cnf ] && [ -z "${OPENSSL_CONF:-}" ]; then
  export OPENSSL_CONF=/etc/ssl/openssl.cnf
fi

ver=$("$OSSL" version 2>/dev/null | head -1 || true)
case "$ver" in
  "OpenSSL 3.5."*|"OpenSSL 3.6."*|"OpenSSL 3.7."*|"OpenSSL 3.8."*|"OpenSSL 3.9."*|"OpenSSL "[4-9].*)
    ;;
  *)
    echo "ERROR: OpenSSL 3.5+ is required for ML-DSA protocol verification; got: $ver" >&2
    exit 2
    ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

python3 - "$VEC" "$TMP" <<'PY'
import base64, json, os, sys
vec = json.load(open(sys.argv[1], encoding="utf-8"))
out = sys.argv[2]
files = {
    "crl": {"ca_cert_b64": "ca.pem", "crl_der_b64": "crl.der"},
    "ocsp": {"issuer_cert_b64": "issuer.pem", "responder_cert_b64": "responder.pem", "response_der_b64": "ocsp.der"},
    "cms": {"cert_b64": "signer.pem", "content_b64": "content.bin", "signed_data_b64": "cms.der"},
}
for section, fields in files.items():
    for key, name in fields.items():
        path = os.path.join(out, name)
        with open(path, "wb") as f:
            f.write(base64.b64decode(vec[section][key]))
PY

echo "== OpenSSL: $ver =="

echo "== ML-DSA-65 CRL =="
"$OSSL" crl -inform DER -in "$TMP/crl.der" -CAfile "$TMP/ca.pem" -noout -verify

echo "== ML-DSA-65 OCSP BasicResponse =="
ocsp_out=$("$OSSL" ocsp -respin "$TMP/ocsp.der" -issuer "$TMP/issuer.pem" \
  -VAfile "$TMP/responder.pem" -resp_text 2>&1)
printf '%s\n' "$ocsp_out" | grep -q 'Response verify OK'
printf '%s\n' "$ocsp_out" | grep -q 'Cert Status:'

echo "== ML-DSA-65 CMS SignedData =="
cms_out=$("$OSSL" cms -verify -inform DER -in "$TMP/cms.der" \
  -content "$TMP/content.bin" -CAfile "$TMP/signer.pem" \
  -purpose any -no_check_time -out /dev/null 2>&1)
printf '%s\n' "$cms_out" | grep -q 'CMS Verification successful'

echo "openssl PQC protocol interop: ok"
