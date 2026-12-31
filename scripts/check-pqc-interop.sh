#!/usr/bin/env bash
# Verify the shared Composite ML-DSA interop vectors and run the Go, Java and
# .NET PQC/interop test subsets. Intended for CI and local cross-language checks.
set -euo pipefail

TYPES_DIR=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$TYPES_DIR/.." && pwd)
GO_VEC="$TYPES_DIR/testdata/composite-interop.json"
JAVA_VEC="$ROOT/aic-lib-java/src/test/resources/cross-language/composite/composite-interop.json"
DOTNET_VEC="$ROOT/aic-lib-dotnet/tests/Varwof.Aic.Tests/testdata/composite-interop.json"
GO_PROTO="$TYPES_DIR/testdata/pqc-protocol-interop.json"
JAVA_PROTO="$ROOT/aic-lib-java/src/test/resources/cross-language/pqc/pqc-protocol-interop.json"
DOTNET_PROTO="$ROOT/aic-lib-dotnet/tests/Varwof.Aic.Tests/testdata/pqc-protocol-interop.json"

echo "== vector hashes =="
sha256sum "$GO_VEC" "$JAVA_VEC" "$DOTNET_VEC"
sha256sum "$GO_PROTO" "$JAVA_PROTO" "$DOTNET_PROTO"
if ! cmp -s "$GO_VEC" "$JAVA_VEC" || ! cmp -s "$GO_VEC" "$DOTNET_VEC"; then
    echo "ERROR: composite-interop.json differs across Go/Java/.NET" >&2
    exit 1
fi
if ! cmp -s "$GO_PROTO" "$JAVA_PROTO" || ! cmp -s "$GO_PROTO" "$DOTNET_PROTO"; then
    echo "ERROR: pqc-protocol-interop.json differs across Go/Java/.NET" >&2
    exit 1
fi

echo "== Go types PQC/interop tests =="
(cd "$TYPES_DIR" && go test . -run 'TestComposite|TestMLDSA|TestPQC|TestVerifyPQC|TestClassicalCACanIssuePQCLeaf')

echo "== Java PQC/interop tests =="
(cd "$ROOT/aic-lib-java" && mvn -q -Dtest=PqcJwtCertTest,PqcDelegationAuthTest,PqcProtocolInteropTest test)

echo "== .NET PQC/interop tests =="
(cd "$ROOT/aic-lib-dotnet" && dotnet test --nologo --filter 'FullyQualifiedName~CompositeInterop|FullyQualifiedName~Pqc')

if [ -n "${OPENAIC_OPENSSL:-}" ] || [ -n "${OPENSSL_BIN:-}" ]; then
    echo "== OpenSSL 3.5+ PQC protocol verification =="
    "$TYPES_DIR/scripts/check-pqc-openssl.sh"
fi

echo "pqc interop: ok"
