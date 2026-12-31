# varwof-types

> Part of the Varwof AIC suite — flagship repos: [aic-agent](https://github.com/varwof/aic-agent) · [aic-verifier](https://github.com/varwof/aic-verifier) · [aic-exec](https://github.com/varwof/aic-exec)

> Shared type definitions for AIC / Capability / PrincipalUid / DelegationAuthorization in the varwof PKI suite, including the AIC-JWT Delegation Authorization claim set (`da.ver=3`).

> ⚠️ **Preview** — Not for production use. APIs and features may change before official release.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/varwof/types)](https://pkg.go.dev/github.com/varwof/types)

[中文](README_CN.md)

## What is varwof-types?

Core shared type definitions for the varwof PKI suite: AIC (Agent Identity Certificate), Capability, PrincipalUid (SPKI key hash), DelegationAuthorization, PrincipalAuthorization, and more. Built on the Go standard library plus Cloudflare CIRCL for ML-DSA (FIPS 204). Referenced by core, gateway-core, register, and all other modules.

## PQC support

- **X.509 AIC**: pure ML-DSA-44/65/87 (RFC 9881) and Composite ML-DSA (RFC 10073; 16 of the 18 instantiations are implemented — the two brainpool combinations fail closed). Certificate/CSR creation, certificate-chain verification, and PKCS#8/PEM key helpers cover PQC keys.
- **AIC-JWT**: ML-DSA JOSE algorithms (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`; RFC 9964) and `AKP` JWK keys. Composite JOSE algorithms are not enabled in this revision. `cnf` proof-of-possession is enforced by default; explicit unconstrained-bearer mode is `VerifyOptions.AllowUnconstrainedBearer`.
- **Deployment policy**: `AlgorithmPolicy{RequirePQC: true}` makes classical-only signatures fail closed. `ValidateAICPolicy` checks the DelegationAuthorization signature, `ValidateCertificatePolicy` checks a certificate's outer signature and subject key, and `ValidateAICPolicyWithCertificates` checks the full authorization path. `aicjwt.VerifyOptions.RequirePQC` applies the policy to the outer and DA JWTs.
- **Protocol interop**: shared ML-DSA-65 CRL/OCSP/CMS vectors (`testdata/pqc-protocol-interop.json`) are verified by Java/.NET BouncyCastle tests and, with an OpenSSL 3.5+ build such as `openaic`, by `OPENAIC_OPENSSL=/path/to/openssl scripts/check-pqc-openssl.sh` (strict CRL/OCSP/CMS verification).
- **Key-binding hashes**: SHA-256 is the default; SHA-384, SHA-512, SHA3-256, SHA3-384, and SHA3-512 are supported for `PrincipalUid.hashAlgo`. X.509 `AgentKeyBinding` is SHA-256 only and MUST explicitly encode SHA-256; omission or another algorithm is rejected.
- **Delegation depth**: this revision supports single-level delegation only (`chainDepth = 0`). `ValidateDelegationDepthControl` rejects `chainDepth > 0`; multi-level chains are outside scope and use [ASOR](https://datatracker.ietf.org/doc/draft-asor-wimse-agent-delegation-chain/).

## Quick Start

```go
import pki "github.com/varwof/types"

// Parse AIC from certificate
aic, err := pki.ParseAIC(cert)

// Validate AIC
err = pki.ValidateAIC(aic)

// Match capability with glob pattern
matched := pki.MatchCapability("acme/mysql-v1:query:users", "acme/mysql-v1:query:*")
```

## Installation

```bash
go get github.com/varwof/types@v0.8.0
```

## Core Types

| Type | Description |
|------|-------------|
| `AIC` | Agent Identity Certificate extension structure |
| `Capability` | Capability declaration (schemeId + capabilityId) |
| `PrincipalUid` | Principal identifier (SPKI public key hash) |
| `DelegationAuthorization` | Delegation authorization signature (timestamp + nonce); DA version 2 carries the principal-signed `AgentKeyBinding` (agent SPKI hash) in `DelegationAuthTBS` - v1 must omit it, v2 must carry it with explicit SHA-256, and newly issued DAs are v2 |
| `AgentKeyBinding` | DA v2 agent-key binding: `keyHash` = SHA-256(agent SPKI DER), `hashAlgo` present and SHA-256 |
| `DelegationDepthControl` | AIC depth delegation control; this revision accepts `chainDepth = 0` only |
| `PrincipalAuthorization` | Principal authorization policy |
| `GatewaySessionExtension` | Gateway session execution constraints |
| `SupervisionEvent` | Unified pre/mid/post-operation supervision record (consent/denied/step_up/approval/break_glass/override) |
| `MatchCapability` | Capability glob pattern matching |
| `ValidateAIC` | AIC validation |

### Delegation Authorization versions

The two carriers use different version numbers for the same Delegation
Authorization lineage (AIC-JWT -03 Section 5.4):

| Carrier | Current | Legacy | Agent-key binding |
|---|---|---|---|
| X.509 AIC (`DelegationAuthTBS.version`) | v2 | v1 | `AgentKeyBinding`: `keyHash` = SHA-256(agent SPKI DER), `hashAlgo` MUST be present and SHA-256; required in v2, absent in v1 |
| AIC-JWT (`da.ver`) | 3 | 2 | `agent_key_binding`: `{hash_alg, key_hash}` with `hash_alg = "sha-256"` and `key_hash` = base64url(SHA-256(SPKI DER)); required in `da.ver=3`, absent in `da.ver=2` |

Mapping: X.509 AIC DA v1 <-> JWT `da.ver=2`; X.509 AIC DA v2 <-> JWT
`da.ver=3`.  Newly issued delegations use the current version in both
carriers, and any other version value is rejected.

## Sub-packages

| Package | Description |
|---------|-------------|
| `aicjwt` | AIC-JWT (`draft-wei-aic-jwt-03`) DA claim set (`da.ver=3` with `agent_key_binding`; `da.ver=2` is the legacy claim set), ML-DSA/Ed25519 JWS sign/verify, AKP JWK support, default proof-of-possession, 11-step validation pipeline |

## Ecosystem

```mermaid
graph TB
    subgraph varwof["varwof Ecosystem"]
        core["core<br/>PKI CA"]
        gw["gateway<br/>TCP/HTTP/UDP"]
        gwcore["gateway-core<br/>Security Engine"]
        types["types<br/>Shared Types"]
        reg["register<br/>Capability Registry"]
    end
    core --> types
    gwcore --> types
    reg --> types
```

types is the **type foundation layer** of the varwof ecosystem. This project is a member of the [Open Invention Network](https://openinventionnetwork.com/).

## Links

| | |
|---|---|
| Homepage | https://varwof.com |
| Community | https://varwof.org |
| IETF Draft | [draft-wei-aic-identity-cert](https://datatracker.ietf.org/doc/draft-wei-aic-identity-cert/) |
| AIC X.509 (docs) | [draft-wei-aic-identity-cert-03.md](docs/draft-wei-aic-identity-cert-03.md) (also `.xml` / `.txt` / `.html`) |
| AIC-JWT (docs) | [draft-wei-aic-jwt-03.md](docs/draft-wei-aic-jwt-03.md) (also `.xml` / `.txt` / `.html`) |
| License | Apache-2.0 |
| Member | [Open Invention Network](https://openinventionnetwork.com/) |

## Community

Questions, feedback, and port status: [AIC Discussions](https://github.com/varwof/aic-jwt/discussions)
