# types API Reference

> Package: `pki` | Module: `github.com/varwof/types` | Go standard library plus Cloudflare CIRCL for ML-DSA (FIPS 204)

## Exported Types

### AIC (Agent Identity Certificate)

X.509v3 extension ASN.1 structure (v1.7.1 spec), the core identity carrier for Agents.

```go
type AIC struct {
    Version                  int                      `asn1:"default:1"`
    AgentId                  string                   `asn1:"utf8"`
    PrincipalUid             PrincipalUid             `asn1:""`
    Capabilities             []Capability             `asn1:"sequence"`
    DelegationMode           DelegationMode           `asn1:"default:0"`
    AuthorizationConstraints []Capability             `asn1:"optional,omitempty,contextspecific,explicit,tag:0"`
    DelegationAuthorization  DelegationAuthorization  `asn1:"optional,omitempty"`
    Extensions               []ExtField               `asn1:"optional,omitempty,contextspecific,explicit,tag:1"`
}
```

**Methods:**

| Method | Signature | Description |
|------|------|------|
| `Principal` | `func (a *AIC) Principal() string` | Returns a human-readable principal identifier (`realm:identifier:fingerprint`) |
| `HasProtocol` | `func (a *AIC) HasProtocol(schemeId string) bool` | Checks whether the specified schemeId capability is held |
| `CheckPermission` | `func (a *AIC) CheckPermission(required string) bool` | Glob-matching check for the specified CapabilityId |
| `IntersectPermissions` | `func (a *AIC) IntersectPermissions(pa *PrincipalAuthorization) []string` | Returns the intersection of AIC capabilities and PA grants |
| `IntersectPermissionsStr` | `func (a *AIC) IntersectPermissionsStr(upPerms []string) []string` | Glob-matching intersection with a given pattern list |
| `IntersectPermissionsStrAny` | `func (a *AIC) IntersectPermissionsStrAny(upPerms string) []string` | Comma/space-separated string version |

### PrincipalUid

Structured principal identity identifier, ASN.1 encoded, with communication format `{realm}:{identifier}:{keyFingerprint}`.

```go
type PrincipalUid struct {
    Version    int                 `asn1:"default:1"`
    Realm      string              `asn1:"utf8"`
    Identifier string              `asn1:"utf8"`
    KeyHash    []byte              `asn1:"octet"`
    HashAlgo   AlgorithmIdentifier `asn1:"optional,omitempty,explicit,tag:0"`
}
```

**Methods:**

| Method | Signature | Description |
|------|------|------|
| `String` | `func (pu PrincipalUid) String() string` | Returns communication format `realm:identifier:base64url(keyHash)` |
| `HashAlgoOID` | `func (pu PrincipalUid) HashAlgoOID() asn1.ObjectIdentifier` | Returns the effective hash algorithm OID (nil/empty defaults to SHA-256) |

### Capability

Protocolized capability container. `schemeId` determines routing (which executor to use), `capabilityId` is the matching subject.

```go
type Capability struct {
    SchemeId     string `json:"scheme_id" asn1:"utf8"`
    CapabilityId string `json:"capability_id" asn1:"utf8"`
    Parameters   []byte `json:"parameters,omitempty" asn1:"optional,omitempty,contextspecific,explicit,tag:0"`
}
```

- `SchemeId`: 1-128 bytes, scheme identifier (e.g. `mysql`, `http`, `constraint`)
- `CapabilityId`: 1-256 bytes, capability identifier (e.g. `SELECT:*`, `GET:/api/users`)
- `Parameters`: 0-4096 bytes, JSON parameters consumed by the executor, not used for matching

### DelegationAuthorization

User authorization cryptographic evidence (v1.7.1 spec §3), required in AIC.

```go
type DelegationAuthorization struct {
    Reason             Reason               `asn1:""`
    RequestedLifetime  int                  `asn1:"default:0"`
    Timestamp          time.Time            `asn1:"generalized"`
    Nonce              []byte               `asn1:"octet"`
    SignatureAlgorithm AlgorithmIdentifier  `asn1:""`
    SignatureValue     []byte               `asn1:"octet"`
}
```

**Methods:**

| Method | Signature | Description |
|------|------|------|
| `IsPresent` | `func (d DelegationAuthorization) IsPresent() bool` | Checks whether it has been actually set (non-zero value) |

### Reason

Delegation authorization reason (v1.7.1 spec §Reason), both fields are required, used only for audit/display, not involved in permission determination.

```go
type Reason struct {
    ReasonCode  string `asn1:"utf8"` // ≤64 bytes
    Description string `asn1:"utf8"` // ≤512 bytes
}
```

### DelegationAuthTBS

To-Be-Signed data for DelegationAuthorization signature.

```go
type DelegationAuthTBS struct {
    Version                  int            `asn1:"default:1"`
    AgentId                  string         `asn1:"utf8"`
    PrincipalUid             PrincipalUid   `asn1:""`
    Reason                   Reason         `asn1:""`
    Capabilities             []Capability   `asn1:"sequence"`
    DelegationMode           DelegationMode `asn1:"default:0"`
    AuthorizationConstraints []Capability   `asn1:"optional,omitempty,contextspecific,explicit,tag:0"`
    RequestedLifetime        int            `asn1:"default:0"`
    Timestamp                time.Time      `asn1:"generalized"`
    Nonce                    []byte         `asn1:"octet"`
    AgentKeyBinding          AgentKeyBinding `asn1:"optional,omitempty,explicit,tag:1"`
}
```

### AgentKeyBinding

DA version 2 binding to the agent public key, carried as the trailing
`[1] EXPLICIT` field of `DelegationAuthTBS`.

```go
type AgentKeyBinding struct {
    KeyHash  []byte              `asn1:"octet"`
    HashAlgo AlgorithmIdentifier `asn1:"optional,omitempty,explicit,tag:0"`
}
```

| Method/Function | Signature | Description |
|---|---|---|
| `HashAlgoOID` | `func (b AgentKeyBinding) HashAlgoOID() asn1.ObjectIdentifier` | Returns the declared hash OID (effective SHA-256 only when absent for legacy inspection; v2 validation requires explicit SHA-256) |
| `IsZero` | `func (b AgentKeyBinding) IsZero() bool` | Reports whether the binding is absent |
| `MakeAgentKeyBinding` | `func MakeAgentKeyBinding(algo asn1.ObjectIdentifier, spkiDER []byte) (AgentKeyBinding, error)` | Computes the SPKI digest and constructs a binding; `nil`/empty selects SHA-256 explicitly |
| `ValidateAgentKeyBinding` | `func ValidateAgentKeyBinding(b AgentKeyBinding) error` | Requires explicit SHA-256 and a 32-byte `keyHash`; omission, other algorithms, and SHA-1 fail closed |

### DelegationDepthControl

Value of the AIC extension `OIDDelegationDepthControl` (`.1.1.4`).
This revision supports single-level delegation only: `chainDepth` MUST be
0; `chainDepth > 0` is rejected fail-closed.

```go
type DelegationDepthControl struct {
    ChainDepth int
    MaxDepth   int
}
```

`ValidateAIC` parses and validates this extension automatically; it can
also be called directly with `ValidateDelegationDepthControl(aic)`.

### DelegationMode

```go
type DelegationMode int

const (
    DelegationAuthorized     DelegationMode = 0 // Authorized-only mode
    DelegationRepresentative DelegationMode = 1 // Representative mode
)
```

### AlgorithmIdentifier

ASN.1 algorithm identifier.

```go
type AlgorithmIdentifier struct {
    Algorithm  asn1.ObjectIdentifier
    Parameters asn1.RawValue `asn1:"optional"`
}
```

### ExtField

A single extension field in the AIC extension slot.

```go
type ExtField struct {
    ExtnID    asn1.ObjectIdentifier `asn1:"objectidentifier"`
    Critical  bool                   `asn1:"default:false"`
    ExtnValue []byte                 `asn1:"octet"`
}
```

### PrincipalAuthorization (User Authorization)

v1.7.1 user authorization structure, carried via certificate extension OID `.1.2`.

```go
type PrincipalAuthorization struct {
    Version                  int                `asn1:"default:1"`
    Grants                   []Capability       `asn1:"optional,omitempty"`
    AuthorizationConstraints []Capability       `asn1:"optional,omitempty,contextspecific,explicit,tag:0"`
    DelegationPolicy         DelegationPolicy   `asn1:"optional,explicit,tag:1"`
    Extensions               []ExtField         `asn1:"optional,omitempty,contextspecific,explicit,tag:2"`
}
```

**Methods:**

| Method | Signature | Description |
|------|------|------|
| `GrantIds` | `func (pa *PrincipalAuthorization) GrantIds() []string` | Flattens all Grants' CapabilityId values |
| `HasRole` | `func (pa *PrincipalAuthorization) HasRole(role string) bool` | Always returns false after v1.5 (roles now carried by certificate OU) |
| `AllowsRepresentative` | `func (pa *PrincipalAuthorization) AllowsRepresentative() bool` | Checks whether representative delegation mode is allowed |

### DelegationPolicy

Delegation policy control.

```go
type DelegationPolicy struct {
    Version         int  `asn1:"default:1"`
    MaxAgents       int  `asn1:"default:1"`          // 0-255
    AllowedMode     int  `asn1:"enum,default:0"`      // 0=authorizedOnly, 1=representativeAllowed
    MaxSessionHours int  `asn1:"optional,omitempty,explicit,tag:0"` // 0=absent
}
```

### ExternalPolicyRef

External policy system reference.

```go
type ExternalPolicyRef struct {
    RefType   string `asn1:"utf8"`
    RefUrl    string `asn1:"utf8"`
    RefDigest []byte `asn1:"optional,omitempty"`
}
```

### GatewaySessionExtension

Gateway session extension (OID `.1.5`), a pre-v1.5 legacy structure, retained as a runtime type for non-AIC use cases.

```go
type GatewaySessionExtension struct {
    Version       int                   `asn1:"default:1"`
    MaxConcurrent int                   `asn1:"optional,omitempty"`
    HardTimeout   int                   `asn1:"optional,omitempty"`
    AllowedCIDRs  []string              `asn1:"optional,omitempty"`
    MaxRetries    int                   `asn1:"optional,omitempty"`
    KeyDerivation []KeyDerivationParams `asn1:"optional,explicit,tag:0"`
}
```

**Methods:**

| Method | Signature | Description |
|------|------|------|
| `MaxConcurrentLimit` | `func (g *GatewaySessionExtension) MaxConcurrentLimit() int` | Maximum concurrent connections |
| `HardTimeoutLimit` | `func (g *GatewaySessionExtension) HardTimeoutLimit() int` | Session hard timeout (seconds) |
| `CIDRAllowed` | `func (g *GatewaySessionExtension) CIDRAllowed(ip string) bool` | Whether the IP is within the allowed CIDR range (empty list = no restriction) |
| `MaxRetriesLimit` | `func (g *GatewaySessionExtension) MaxRetriesLimit() int` | Maximum retry count |
| `ValidateKeyDerivation` | `func (g *GatewaySessionExtension) ValidateKeyDerivation() error` | Validates KDF salt length (16-32 bytes) |

### KeyDerivationParams

Session key derivation parameters.

```go
type KeyDerivationParams struct {
    KDFAlgorithm asn1.ObjectIdentifier `asn1:"objectidentifier"`
    KeyLength    int                    `asn1:"default:32"`
    Salt         []byte                 `asn1:"octet"`
    Info         string                 `asn1:"utf8,optional"`
}
```

### CapabilityRule / CapabilityRuleMatch

Action-bearing matching rules, used for "deny overrides allow" decision-making.

```go
type CapabilityRule struct {
    Pattern string // Matching pattern (supports five-level wildcards)
    Deny    bool   // true=deny rule, false=allow rule
}

type CapabilityRuleMatch struct {
    Matched  bool   // Whether a matching rule exists
    Deny     bool   // Whether it is a deny rule (deny overrides allow)
    Priority int    // Highest matched priority level
    Pattern  string // Matched rule pattern
}
```

### Legacy Types (v1.4 Backward Compatibility)

```go
type UserPermission struct { ... }    // v1.4 legacy user permission
type PermissionLevel int              // PermissionAuto / PermissionRequiresApproval
type PermissionDef struct { ... }     // Permission definition
type RoleDef struct { ... }           // Role definition
type ResourceScope struct { ... }     // Resource scope
```

> **Note**: `UserPermission` is a v1.4 legacy type; new code should use `PrincipalAuthorization`. `HasRole` always returns false after v1.5.

## Exported Functions

### Parsing and Construction

| Function | Signature | Description |
|------|------|------|
| `ParseAIC` | `func ParseAIC(cert *x509.Certificate) (*AIC, error)` | Parses the AIC extension from a certificate (returns nil, nil if not found) |
| `ParsePrincipalUid` | `func ParsePrincipalUid(s string) (PrincipalUid, error)` | Parses PrincipalUid from a communication format string |
| `MakePrincipalUidFromCert` | `func MakePrincipalUidFromCert(realm, identifier string, cert *x509.Certificate) PrincipalUid` | Constructs PrincipalUid from a certificate (SHA-256) |
| `MakePrincipalUidFromCertWithAlgo` | `func MakePrincipalUidFromCertWithAlgo(realm, identifier string, cert *x509.Certificate, algo asn1.ObjectIdentifier) (PrincipalUid, error)` | Constructs PrincipalUid with a specified hash algorithm |
| `ParseUserPermissionExtension` | `func ParseUserPermissionExtension(cert *x509.Certificate) (*PrincipalAuthorization, error)` | Parses the PrincipalAuthorization extension from a certificate |
| `ParseGatewaySessionExtension` | `func ParseGatewaySessionExtension(cert *x509.Certificate) (*GatewaySessionExtension, error)` | Parses the GatewaySession extension from a certificate |

### Validation

| Function | Signature | Description |
|------|------|------|
| `ValidateAIC` | `func ValidateAIC(aic *AIC) error` | Validates all AIC field constraints (v1.7.1) |
| `ValidatePrincipalAuthorization` | `func ValidatePrincipalAuthorization(pa *PrincipalAuthorization) error` | Validates PrincipalAuthorization field constraints |
| `ValidatePrincipalUidKeyHash` | `func ValidatePrincipalUidKeyHash(pu PrincipalUid) error` | Validates that keyHash length matches the declared hash algorithm |
| `ValidateAgentKeyBinding` | `func ValidateAgentKeyBinding(b AgentKeyBinding) error` | Validates DA v2 agent-key binding (explicit SHA-256, 32-byte keyHash) |
| `ValidateDelegationAuthTBSVersion` | `func ValidateDelegationAuthTBSVersion(tbs *DelegationAuthTBS) error` | Enforces DA v1/v2 binding presence matrix |
| `ValidateDelegationDepthControl` | `func ValidateDelegationDepthControl(aic *AIC) error` | Rejects multi-level delegation (`chainDepth > 0`) |
| `ValidateSPIFFEAgentIDMapping` | `func ValidateSPIFFEAgentIDMapping(spiffeID, agentID string) error` | Enforces AIC `agentId` = final SPIFFE SAN path segment (or legacy full-URI form) |
| `ValidateMaxConcurrentParam` | `func ValidateMaxConcurrentParam(raw []byte) error` | Validates the max-concurrent constraint parameter |

### PQC and deployment policy

| Function/Type | Signature | Description |
|---|---|---|
| `AlgorithmPolicy` | `type AlgorithmPolicy struct { RequirePQC bool }` | Deployment-side algorithm policy |
| `IsPQCSignatureOID` | `func IsPQCSignatureOID(oid asn1.ObjectIdentifier) bool` | True for pure ML-DSA or Composite ML-DSA signature OIDs |
| `IsPQCPublicKey` | `func IsPQCPublicKey(pub crypto.PublicKey) bool` | True for pure ML-DSA or Composite ML-DSA public keys |
| `ValidateAICPolicy` | `func ValidateAICPolicy(aic *AIC, policy AlgorithmPolicy) error` | Checks the DelegationAuthorization signature OID |
| `ValidateCertificatePolicy` | `func ValidateCertificatePolicy(cert *x509.Certificate, policy AlgorithmPolicy) error` | Checks the certificate outer signature and subject key |
| `ValidateAICPolicyWithCertificates` | `func ValidateAICPolicyWithCertificates(aic *AIC, certs []*x509.Certificate, policy AlgorithmPolicy) error` | Checks DA signature plus all supplied certificate signatures/subject keys |

With `RequirePQC: true`, the `pqc-required` profile accepts only pure
ML-DSA (RFC 9881) or Composite ML-DSA (RFC 10073) on the checked path and
rejects classical-only components fail-closed.

### PQC keys and signatures

| Function | Signature | Description |
|---|---|---|
| `MLDSANameFromOID` | `func MLDSANameFromOID(oid asn1.ObjectIdentifier) (string, bool)` | OID → `ML-DSA-44/65/87` name |
| `MLDSAOIDFromName` | `func MLDSAOIDFromName(name string) (asn1.ObjectIdentifier, bool)` | Name → RFC 9881 OID |
| `IsMLDSAOID` | `func IsMLDSAOID(oid asn1.ObjectIdentifier) bool` | Checks pure ML-DSA OIDs |
| `MLDSASignatureSize` | `func MLDSASignatureSize(oid asn1.ObjectIdentifier) (int, bool)` | Raw signature size (2420/3309/4627 bytes) |
| `MLDSAPublicKeySize` | `func MLDSAPublicKeySize(oid asn1.ObjectIdentifier) (int, bool)` | Raw public-key size |
| `MLDSAGenerateKey` | `func MLDSAGenerateKey(name string) (crypto.Signer, error)` | Generates a pure ML-DSA key via CIRCL |
| `MLDSANewKeyFromSeed` | `func MLDSANewKeyFromSeed(name string, seed []byte) (crypto.Signer, error)` | Derives a key from a 32-byte seed |
| `MLDSAPublicKeyInfo` | `func MLDSAPublicKeyInfo(pub crypto.PublicKey) (string, []byte, error)` | Algorithm name and raw public key |
| `ParseMLDSAPublicKey` | `func ParseMLDSAPublicKey(name string, raw []byte) (crypto.PublicKey, error)` | Parses raw FIPS 204 public key bytes |
| `MLDSASign` / `MLDSASignWithContext` | `func MLDSASign(...)` / `func MLDSASignWithContext(...)` | Signs with pure ML-DSA; context defaults to empty |
| `MLDSAVerify` / `MLDSAVerifyWithContext` | `func MLDSAVerify(...)` / `func MLDSAVerifyWithContext(...)` | Verifies pure ML-DSA signatures |
| `MarshalMLDSAPublicKeySPKI` | `func MarshalMLDSAPublicKeySPKI(pub crypto.PublicKey) ([]byte, error)` | SPKI DER with absent AlgorithmIdentifier parameters |
| `ParseMLDSAPublicKeySPKI` | `func ParseMLDSAPublicKeySPKI(spkiDER []byte) (crypto.PublicKey, error)` | Parses RFC 9881 SPKI DER |
| `ValidateMLDSASignatureAlgorithm` | `func ValidateMLDSASignatureAlgorithm(ai AlgorithmIdentifier) error` | Rejects non-absent parameters for ML-DSA |

### Composite ML-DSA

| Function/Type | Description |
|---|---|
| `CompositeMLDSANameFromOID` / `CompositeMLDSAOIDFromName` / `IsCompositeMLDSAOID` | OID/name conversion and classification for RFC 10073 |
| `CompositeMLDSASupported` | Reports whether an instantiation is implemented (16 of 18; brainpool variants return false) |
| `CompositeMLDSALabel` | Returns the RFC 10073 signature label |
| `ValidateCompositeMLDSASignatureAlgorithm` | Requires absent AlgorithmIdentifier parameters |
| `CompositePublicKey` / `CompositePrivateKey` | Key types with `Algorithm()`, `Equal()`, `MarshalBinary()` |
| `NewCompositeMLDSAKey` / `GenerateCompositeMLDSAKey` | Construct from component signers or generate fresh components |
| `ParseCompositeMLDSAPublicKey` / `ParseCompositePrivateKey` | Parse the RFC 10073 component encoding |
| `CompositeMLDSASign` / `CompositeMLDSASignWithContext` | Produce component-concatenated raw signatures |
| `CompositeMLDSAVerify` / `CompositeMLDSAVerifyWithContext` | Verify both components; partial signatures fail |
| `MarshalCompositeMLDSAPublicKeySPKI` / `ParseCompositeMLDSAPublicKeySPKI` | SPKI helpers for Composite ML-DSA keys |

### Certificate, CSR, and key helpers

| Function | Description |
|---|---|
| `CreateCertificate` | Creates X.509 certificates with classical or PQC signing keys (ML-DSA/Composite) |
| `CreateCertificateRequest` / `ParseCertificateRequest` / `CheckCertificateRequestSignature` | PQC-aware CSR creation, parsing, and signature verification |
| `CertificateSignatureAlgorithm` / `CertificateSignatureOID` / `IsPQCCertificate` | Reads outer signature metadata, including OIDs unknown to `crypto/x509` |
| `CheckSignatureFrom` / `CheckSignature` | Verifies PQC certificate signatures with issuer/key and parent constraints |
| `VerifyCertificateChain` | Verifies a chain with explicit roots/intermediates, supporting PQC signatures |
| `CertPoolContainsExactly` | Checks a parsed certificate against an explicit trust anchor pool |
| `CertificatePublicKey` / `SPKIDER` / `MarshalPublicKeySPKI` | PQC-aware SPKI/public-key extraction and encoding |
| `VerifyPQCSignature` | Dispatches DA/certificate signature verification for ML-DSA/Composite (handled=false for classical OIDs) |
| `MarshalPrivateKeyPKCS8` / `ParsePrivateKeyPKCS8` / `MarshalPrivateKeyPEM` / `ParsePrivateKeyPEM` | PKCS#8/PEM persistence for classical and PQC private keys |

### Sub-package `aicjwt` (PQC and PoP)

- `AllowedAlgs` includes `ES256/384/512`, `RS256/384/512`,
  `PS256/384/512`, `Ed25519`/`EdDSA`, and ML-DSA JOSE
  `ML-DSA-44/65/87`; Composite JOSE algorithms are rejected.
- `JWK` supports `AKP` ML-DSA public keys (`alg`, `pub`), with `priv` as a
  32-byte seed on private JWKs and RFC 7638 thumbprints over
  `alg`/`kty`/`pub`.
- `VerifyOptions` includes `PresenterKey` (proof-of-possession),
  `AllowUnconstrainedBearer` (explicit opt-in for unconstrained bearer
  mode), and `RequirePQC` (outer and DA JWTs must use ML-DSA).
- `Validate` enforces `cnf` proof-of-possession by default and rejects
  `chain_depth > 0`; `ValidateDA` requires explicit `sha-256` for
  `agent_key_binding` and `da.ver=3` requires a presenter key.
- `SupportedHashAlgs` supports `sha-256`, `sha-384`, `sha-512`,
  `sha3-256`, `sha3-384`, `sha3-512`, and `jkt` (JWK thumbprint).

### Capability Matching

| Function | Signature | Description |
|------|------|------|
| `MatchCapability` | `func MatchCapability(id, pattern string) bool` | Glob wildcard matching (supports `*`/`?`/`**`) |
| `MatchCapabilityPriority` | `func MatchCapabilityPriority(id, pattern string) int` | Returns the matched priority level (0-5) |
| `MatchCapabilityRules` | `func MatchCapabilityRules(id string, rules []CapabilityRule) CapabilityRuleMatch` | Rule set decision (deny overrides allow) |
| `MatchCapabilityPriorityString` | `func MatchCapabilityPriorityString(p int) string` | Human-readable name for the priority level |

### Hash Algorithms

| Function | Signature | Description |
|------|------|------|
| `KeyHashFromSPKI` | `func KeyHashFromSPKI(algo asn1.ObjectIdentifier, spkiDER []byte) ([]byte, error)` | Computes SPKI DER digest by algorithm OID |
| `KeyHashFromCertSPKI` | `func KeyHashFromCertSPKI(algo asn1.ObjectIdentifier, cert *x509.Certificate) ([]byte, error)` | Computes keyHash from certificate public key |
| `HashOIDName` | `func HashOIDName(oid asn1.ObjectIdentifier) string` | OID → algorithm name (returns empty string if unknown) |
| `ParseHashAlgo` | `func ParseHashAlgo(s string) (asn1.ObjectIdentifier, error)` | String → algorithm OID |
| `DefaultHashAlgo` | `func DefaultHashAlgo() asn1.ObjectIdentifier` | Returns the SHA-256 OID |
| `SupportedHashAlgos` | `func SupportedHashAlgos() []string` | Returns the list of computable algorithm names |
| `SigAlgoToOID` | `func SigAlgoToOID(algo x509.SignatureAlgorithm) AlgorithmIdentifier` | x509 signature algorithm → AlgorithmIdentifier |

## OID Constants

### AIC Tree

| Variable | OID | Description |
|------|-----|------|
| `OIDAIC` | `1.3.6.1.4.1.66257.1.1` | AIC root |
| `OIDAICAgentIdentity` | `1.3.6.1.4.1.66257.1.1.1` | Agent identity |
| `OIDAICDelegationAuthorization` | `1.3.6.1.4.1.66257.1.1.2` | Delegation authorization signature |
| `OIDDelegationDepthControl` | `1.3.6.1.4.1.66257.1.1.4` | Delegation depth control (single-level: `chainDepth = 0`) |
| `OIDDDCChainDepth` | `1.3.6.1.4.1.66257.1.1.4.1` | chainDepth |
| `OIDDDCMaxDepth` | `1.3.6.1.4.1.66257.1.1.4.2` | maxDepth |

### Signature Algorithms

| Variable | Algorithm |
|------|------|
| `OIDSigECDSAWithSHA256/384/512` | ECDSA + SHA-2 |
| `OIDSigRSAWithSHA256/384/512` | RSA + SHA-2 |
| `OIDSigRSAPSSWithSHA256` | RSA-PSS + SHA-256 |
| `OIDSigEd25519` | Ed25519 |
| `OIDSigMLDSA44` / `OIDSigMLDSA65` / `OIDSigMLDSA87` | Pure ML-DSA (RFC 9881) |
| `OIDCompMLDSA*` | Composite ML-DSA OIDs (RFC 10073; 16 of 18 implemented) |

### Hash Algorithms

| Variable | OID |
|------|-----|
| `OIDSHA256` | `2.16.840.1.101.3.4.2.1` |
| `OIDSHA384` | `2.16.840.1.101.3.4.2.2` |
| `OIDSHA512` | `2.16.840.1.101.3.4.2.3` |

### Extension OIDs

| Variable | OID | Description |
|------|-----|------|
| `OIDPrincipalAuthorization` | `1.3.6.1.4.1.66257.1.2` | Principal authorization |
| `OIDCapabilitySchemeRegistry` | `1.3.6.1.4.1.66257.1.3` | Capability scheme registry (reserved) |
| `OIDVendorExtensionRegistry` | `1.3.6.1.4.1.66257.1.4` | Vendor extension registry (reserved) |
| `OIDRenewalToken` | `1.3.6.1.4.1.66257.1.6` | Renewal token |

### National Standard / Certification Extensions / Certificate Transparency

| Variable | Description |
|------|------|
| `OIDSM2Sig` / `OIDSM3Hash` / `OIDSM4Enc` / `OIDSM2SM3Sig` | GM algorithms |
| `OIDMarketAccessId` / `OIDTrustLevel` / `OIDCrossBorder` | Certification extensions |
| `OIDCTSCT` / `OIDCTLog` | Certificate transparency |

## Hash Algorithm Mapping

### HashAlgoOIDs

Algorithm name → OID mapping table:

| Name | Output Length |
|------|----------|
| `sha256` | 32 bytes |
| `sha384` | 48 bytes |
| `sha512` | 64 bytes |
| `sha3-256` | 32 bytes |
| `sha3-384` | 48 bytes |
| `sha3-512` | 64 bytes |

### HashOutputLen

Algorithm name → output byte length mapping table (same as above).

## Constants

### Certificate Size and Structure Limits

| Constant | Value | Description |
|------|-----|------|
| `MaxCapabilities` | 256 | Maximum number of AIC.capabilities entries |
| `MaxAuthorizationConstraints` | 32 | Maximum authorization constraint count |
| `MaxExtensionsSlots` | 32 | Maximum capacity of AIC.extensions slots |
| `MaxGrantEntries` | 256 | Maximum number of PrincipalAuthorization.grants entries |
| `MaxConstraintParams` | 512 | Maximum bytes per constraint parameters |
| `MaxCapParams` | 4096 | Maximum bytes per Capability parameters |
| `MaxNonceLen` | 32 | Fixed length of DelegationAuthorization.nonce |
| `MaxRequestedLifetime` | 86400 | Upper bound for requestedLifetime (seconds, 24h) |
| `MinRequestedLifetime` | 3600 | Recommended lower bound for requestedLifetime (seconds, 1h) |
| `MaxRecommendedCertDERSize` | 12288 | Recommended upper bound for AIC certificate DER (12KB) |
| `MaxHardCertDERSize` | 16384 | Hard reject upper bound for classical AIC certificate DER (16KB) |
| `MaxRecommendedPQCCertDERSize` | 16384 | Recommended upper bound for PQC AIC certificate DER (16KB) |
| `MaxHardPQCCertDERSize` | 32768 | Hard upper bound for PQC AIC certificate DER (32KB) |
| `MaxConcurrentMin` | 1 | Minimum value for max-concurrent constraint |
| `MaxConcurrentMax` | 1024 | Maximum value for max-concurrent constraint |
| `ConstraintConcurrentKey` | `"max-concurrent"` | capabilityId for the max-concurrent constraint |

### Match Priority

| Constant | Value | Description |
|------|-----|------|
| `MatchPriorityNoMatch` | 0 | No match |
| `MatchPriorityGlobal` | 1 | Global wildcard (`*`/`**`/`*:*`) |
| `MatchPriorityScheme` | 2 | Scheme wildcard (`*:query:SELECT`) |
| `MatchPriorityMulti` | 3 | Multi-segment wildcard (containing `**`) |
| `MatchPrioritySingle` | 4 | Single-segment wildcard (`*` matches one segment) |
| `MatchPriorityExact` | 5 | Exact match |

## Error Handling

All validation functions return `error`; parsing functions return `(nil, nil)` when the extension is not found. Main error scenarios:

- `ParseAIC`: AIC extension exists but DelegationAuthorization is empty
- `ValidateAIC`: field length out of bounds, Capability count exceeded, constraint scheme appears in capabilities, extensions contain unknown critical OID, keyHash length doesn't match declared algorithm, requestedLifetime out of bounds
- `ValidatePrincipalAuthorization`: grants count exceeded, capability field length out of bounds, constraint schemeId not in whitelist, DelegationPolicy values out of bounds
- `ValidatePrincipalUidKeyHash`: keyHash is empty, hashAlgo unsupported, keyHash length doesn't match algorithm output
- `MatchCapability` / `MatchCapabilityPriority`: do not return error; return false / 0 when no match

## Usage Examples

```go
package main

import (
    "crypto/x509"
    "fmt"
    pki "github.com/varwof/types"
)

func inspectAIC(cert *x509.Certificate) error {
    aic, err := pki.ParseAIC(cert)
    if err != nil {
        return fmt.Errorf("parse AIC: %w", err)
    }
    if aic == nil {
        fmt.Println("Certificate does not contain AIC extension")
        return nil
    }

    // Validation
    if err := pki.ValidateAIC(aic); err != nil {
        return fmt.Errorf("validate AIC: %w", err)
    }

    fmt.Printf("Agent: %s\n", aic.AgentId)
    fmt.Printf("Principal: %s\n", aic.Principal())

    // Capability check
    if aic.HasProtocol("mysql") {
        fmt.Println("Holds mysql protocol capability")
    }
    if aic.CheckPermission("SELECT:*") {
        fmt.Println("Holds SELECT wildcard permission")
    }

    // Priority matching
    rules := []pki.CapabilityRule{
        {Pattern: "mysql:DROP:*", Deny: true},
        {Pattern: "mysql:*", Deny: false},
    }
    result := pki.MatchCapabilityRules("mysql:SELECT:users", rules)
    if result.Matched && !result.Deny {
        fmt.Printf("Allowed (matched %s, priority %d)\n",
            result.Pattern, result.Priority)
    }

    return nil
}
```

```go
// PrincipalUid construction and parsing
uid := pki.MakePrincipalUidFromCert("acme", "alice", cert)
fmt.Println(uid.String()) // acme:alice:base64url(keyHash)

parsed, err := pki.ParsePrincipalUid("acme:alice:abc123")
if err != nil {
    log.Fatal(err)
}
```
