#!/usr/bin/env bash
# Verify the shared Composite ML-DSA interop vectors and run the Go, Java and
# .NET PQC/interop test subsets. Intended for CI and local cross-language checks.
set -euo pipefail

TYPES_DIR=$(cd "$(dirname "$0")/.." && pwd)
ROOT=$(cd "$TYPES_DIR/.." && pwd)
GO_VEC="$TYPES_DIR/testdata/composite-interop.json"
JAVA_VEC="$ROOT/aic-lib-java/src/test/resources/cross-language/composite/composite-interop.json"
DOTNET_VEC="$ROOT/aic-lib-dotnet/tests/Varwof.Aic.Tests/testdata/composite-interop.json"

echo "== vector hashes =="
sha256sum "$GO_VEC" "$JAVA_VEC" "$DOTNET_VEC"
if ! cmp -s "$GO_VEC" "$JAVA_VEC" || ! cmp -s "$GO_VEC" "$DOTNET_VEC"; then
    echo "ERROR: composite-interop.json differs across Go/Java/.NET" >&2
    exit 1
fi

echo "== Go types PQC/interop tests =="
(cd "$TYPES_DIR" && go test . -run 'TestComposite|TestMLDSA|TestPQC|TestVerifyPQC|TestClassicalCACanIssuePQCLeaf')

echo "== Java PQC/interop tests =="
(cd "$ROOT/aic-lib-java" && mvn -q -Dtest=PqcJwtCertTest,PqcDelegationAuthTest test)

echo "== .NET PQC/interop tests =="
(cd "$ROOT/aic-lib-dotnet" && dotnet test --nologo --filter 'FullyQualifiedName~CompositeInterop|FullyQualifiedName~Pqc')

echo "pqc interop: ok"
