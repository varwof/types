# types Developer Documentation

## Module Purpose

`types` is the **shared type definition library** for the Varwof PKI suite, providing unified AIC, Capability, Principal, and other core ASN.1 type definitions for `core`, `gateway-core`, and the three gateways.

**Design constraints**: Go standard library plus Cloudflare CIRCL for ML-DSA (FIPS 204); no hand-written cryptographic primitives.

## Architecture Overview

```
types (this module)
  │
  ├─ core        — Issue/verify AIC, build DelegationAuthTBS, issue certificates
  ├─ gateway-core — Parse/validate AIC, capability matching, RBAC pipeline
  └─ Three gateways (tcp/http/udp) — Used indirectly via lib
```

Type sharing method: `core` and `gateway-core` reference this module through Go module replace directives, with package alias `pki`.

## File Structure

| File | Responsibility | Key Types/Functions |
|------|------|--------------|
| `aic.go` | AIC core types, parsing, validation, capability matching | `AIC`, `Capability`, `DelegationAuthorization`, `DelegationAuthTBS`, `AgentKeyBinding`, `DelegationDepthControl`, `Reason`, `ParseAIC`, `ValidateAIC`, `MatchCapability` |
| `principal.go` | PrincipalUid construction and parsing | `PrincipalUid`, `ParsePrincipalUid`, `MakePrincipalUidFromCert` |
| `user_permission.go` | PrincipalAuthorization + legacy UserPermission | `PrincipalAuthorization`, `DelegationPolicy`, `ExternalPolicyRef`, `UserPermission` (v1.4 legacy) |
| `oid.go` | OID constant definitions | All `OID*` variables (AIC tree/signing/hashing/extension/national standard/CT) |
| `hash.go` | Hash algorithm utilities | `KeyHashFromSPKI`, `HashOIDName`, `ParseHashAlgo`, `SupportedHashAlgos` |
| `alg_policy.go` | PQC deployment policy | `AlgorithmPolicy`, `ValidateAICPolicy`, `ValidateCertificatePolicy`, `ValidateAICPolicyWithCertificates` |
| `pqc.go` | Pure ML-DSA support | `MLDSAGenerateKey`, `MLDSASign`, `MLDSAVerify`, SPKI/AlgorithmIdentifier helpers |
| `composite.go` | Composite ML-DSA support (RFC 10073) | `CompositePublicKey`, `CompositePrivateKey`, sign/verify/encoding helpers |
| `cert_pqc.go`, `cert_build.go`, `cert_request.go` | PQC-aware X.509/CSR operations | `CreateCertificate`, `CreateCertificateRequest`, `CheckSignatureFrom`, `VerifyCertificateChain` |
| `privkey.go`, `verify.go` | Key/SPKI/verification helpers | PKCS#8/PEM helpers, `CertificatePublicKey`, `VerifyPQCSignature` |
| `gs.go` | GatewaySessionExtension (legacy type, retained for non-AIC use cases) | `GatewaySessionExtension`, `KeyDerivationParams` |
| `match_priority.go` | Five-level priority matching engine | `MatchCapabilityPriority`, `MatchCapabilityRules`, `CapabilityRule` |
| `supervision.go` | Unified supervision event type, constants, and validation | `SupervisionEvent`, `SupervisionEventType`, `ValidateSupervisionEvent` |

## Version Evolution

| Version | Key Changes |
|------|----------|
| v1.4 | Initial `UserPermission` type (with roles) |
| v1.5 | `roles` field removed from PA (now carried by certificate OU); `GatewaySession` moved from AIC standalone extension to `executionConstraints` runtime |
| v1.7.1 | `DelegationAuthorization` required; `Reason` field added (reasonCode + description); `requestedLifetime` required with range 3600-86400; `nonce` required 32 bytes |
| v1.7.2 | `DelegationDepthControl` OID reserved (FUTURE, not currently implemented) |
| v2.x | DA v2: `DelegationAuthTBS.Version = 2` with trailing `[1] EXPLICIT AgentKeyBinding` (explicit SHA-256 agent SPKI hash); binding required on v2 / absent on v1; `DelegationDepthControl` validated as single-level only (`chainDepth = 0`; `> 0` rejected) |
| AIC -03 | PQC support: pure ML-DSA-44/65/87, Composite ML-DSA (16/18), `AlgorithmPolicy.RequirePQC`, AIC-JWT ML-DSA/AKP, default proof-of-possession, SPIFFE agentId mapping |

## ASN.1 Encoding Conventions

- **Tag 0 `[0] EXPLICIT`**: `AuthorizationConstraints`, `KeyDerivation`
- **Tag 1 `[1] EXPLICIT`**: `Extensions` (AIC), `DelegationPolicy` (PA)
- **Tag 2 `[2] EXPLICIT`**: `Extensions` (PA)
- **Default values**: `Version` defaults to 1, `DelegationMode` defaults to 0 (authorized), `MaxAgents` defaults to 1
- **GeneralizedTime**: `DelegationAuthorization.Timestamp` uses ASN.1 GeneralizedTime format

## Capability Matching Engine

### Five-Level Priority

The matching engine (`match_priority.go`) splits capabilityId by `:`, supporting five-level matching priority:

```
Exact match (5) > Single-segment wildcard (4) > Multi-segment wildcard (3) > Scheme wildcard (2) > Global wildcard (1)
```

- **Exact**: `id == pattern`
- **Single-segment wildcard**: same number of segments, each segment is a literal or `*` (e.g. `mysql:SELECT:*`)
- **Multi-segment wildcard**: contains `**` segment, matches one or more segments across boundaries (e.g. `database:**`)
- **Scheme wildcard**: first segment `*`, remaining segments are exact (e.g. `*:query:SELECT`)
- **Global wildcard**: `*`, `**`, or `*:*`

### Decision Rules

`MatchCapabilityRules` makes decisions by priority within a rule set:
1. Takes the highest priority matching rule
2. At the same priority level, **deny overrides allow**
3. When no rules match, returns `Matched=false` (handled by the caller according to default policy)

### Differences from glob

`MatchCapability` (`aic.go`) uses `path.Match` glob semantics (`*` matches any character except `/`), while `MatchCapabilityPriority` (`match_priority.go`) uses `:` delimited structured matching. They apply to different scenarios:
- `MatchCapability`: simple key-value matching (e.g. AIC.HasProtocol / CheckPermission)
- `MatchCapabilityPriority`: policy engine rule evaluation (e.g. allowlist/denylist/rbac plugins)

## Hash Algorithm Support

### Algorithm Tiers

| Tier | Algorithm | Implementation |
|------|------|------|
| Standard library | SHA-256/384/512, SHA3-256/384/512 | `crypto/sha256`, `crypto/sha512`, `crypto/sha3` |
| Cloudflare CIRCL | ML-DSA-44/65/87 (FIPS 204), Ed448 | `github.com/cloudflare/circl/sign/mldsa`, `sign/ed448` |
| Composite ML-DSA | RFC 10073 (16 of 18 instantiations) | `composite.go` (CIRCL ML-DSA + stdlib ECDSA/RSA/Ed25519 + CIRCL Ed448) |
| Not implemented in generic hash map | SM3, BLAKE2/BLAKE3 | SM3 OID constants exist for GM use, but `HashAlgoOIDs`/`HashOutputLen` only map the SHA-2/SHA-3 family; unknown algorithms return explicit errors |

### keyHash Computation

`keyHash` is the hash digest of the SPKI DER, stored in `PrincipalUid.KeyHash`, used for principal identity binding:
- Supported algorithms: SHA-256 (default), SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512
- `ValidatePrincipalUidKeyHash` validates length by declared algorithm; unsupported algorithms return explicit errors
- `AgentKeyBinding` (DA v2) permits SHA-256 only and requires `hashAlgo` to be present explicitly; omission or any other algorithm is rejected
- `AgentKeyBinding.keyHash` is exactly 32 bytes (SHA-256 of the agent SPKI DER)

## Constraint System

### AuthorizationConstraints

Both AIC and PrincipalAuthorization can carry `authorizationConstraints`, reusing the `Capability` container:
- `schemeId` must be `"constraint"` or `"constraint-v1"` (whitelist validation)
- `capabilityId` distinguishes constraint types (e.g. `allowed-cidr`, `time-window`, `max-concurrent`)
- `parameters` is JSON configuration (≤512 bytes)

### max-concurrent Constraint

`ValidateMaxConcurrentParam` validates the `{"max": N}` format, N ∈ [1, 1024].

## Delegation Depth Design

This revision supports single-level delegation (Principal -> Agent, `chainDepth = 0`) only:
- `ValidateAIC` parses `DelegationDepthControl` when present and requires `chainDepth = 0`; `chainDepth > 0` is rejected fail-closed
- Multi-level delegation, including depth-1 chains, is outside the scope of the AIC -03 profile (see [ASOR](https://datatracker.ietf.org/doc/draft-asor-wimse-agent-delegation-chain/) for attenuated chains)
- The AIC-JWT `Validate` pipeline rejects `chain_depth > 0` for the same reason

## Test Strategy

- **PQC interoperability**: pure ML-DSA and Composite ML-DSA vectors, cross-language vectors with Java/.NET, certificate/CSR/PKCS#8 round trips
- **Field boundary testing**: `ValidateAIC` covers positive/negative cases for all constant boundaries
- **Matching engine testing**: five-level priority × deny-overrides-allow rules × empty rule set × boundary cases
- **ASN.1 encode/decode round-trip testing**: AIC/PA/GS structure encode/decode consistency
- **Legacy compatibility testing**: `UserPermission` v1.4 backward-compatible code paths

## Known Limitations

1. **SM3/BLAKE2/BLAKE3 are not in the generic hash map**: SM3/BLAKE OID constants may exist for other protocols, but `KeyHashFromSPKI` and `AgentKeyBinding` reject them; only SHA-2/SHA-3 are supported
2. **Composite ML-DSA brainpool instantiations are unsupported**: 16 of 18 RFC 10073 algorithms are implemented; brainpool variants return explicit errors
3. **ML-DSA/Composite X.509 transport limits**: Go `crypto/tls` does not yet verify ML-DSA/Composite `CertificateVerify` or certificate chains; application-layer helpers in this module do
4. **Multi-level delegation is out of scope**: `chainDepth > 0` is rejected fail-closed; use ASOR or a future AIC profile
5. **`UserPermission.HasRole` always returns false**: after v1.5, roles are carried by certificate OU
