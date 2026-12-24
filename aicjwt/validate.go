// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package aicjwt

import (
	"crypto"
	"encoding/json"
	"fmt"
	"time"
)

const (
	TypOuter                  = "aic+jwt"
	TypDA                     = "aic+da+jwt"
	TypPA                     = "aic+pa+jwt"
	ModeAuthorized            = "authorized"
	ModeRepresentative        = "representative"
	ConstraintScheme          = "varwof/constraint-v1"
	MaxLifetime               = 86400
	AllowedModeRepresentative = "representative_allowed"
	// MaxTokenSize is the hard upper bound on the serialized token size
	// (draft Section 13.7). Tokens larger than this are rejected before
	// parsing to bound CPU/memory cost.
	MaxTokenSize = 64 * 1024
	// MaxParamsSize is the maximum serialized size of a capability
	// params object (draft Section 13.7).
	MaxParamsSize = 512
)

// CapabilityPlugin evaluates a request capability for a scheme.  The
// gateway routes evaluation by schemeId (draft Section 6.1); unknown
// schemes MUST be rejected (fail-closed).
type CapabilityPlugin func(req Capability, ctx RequestContext) error

// StatusChecker validates a Token Status List reference
// (draft-ietf-oauth-status-list).
type StatusChecker func(ref StatusRef) error

// NonceStore records used nonces (DA nonce / jti) for replay
// prevention.
type NonceStore interface {
	CheckAndAdd(nonce string) error
}

// VerifyOptions configures the validation pipeline.
type VerifyOptions struct {
	Now               time.Time
	ExpectedIssuer    string
	ExpectedAudience  []string
	IssuerKeys        map[string]crypto.PublicKey // kid -> issuer public key
	PrincipalMaterial *PrincipalKeyMaterial       // optional credential bundle
	PrincipalJWKS     map[string]crypto.PublicKey // kid -> principal public key (online)
	PresenterKey      crypto.PublicKey            // for cnf proof-of-possession (DPoP/mTLS/WPT)
	// AllowUnconstrainedBearer explicitly opts into accepting a token whose
	// cnf is not verified by a proof-of-possession mechanism.  It MUST stay
	// false unless the deployment intentionally chooses unconstrained bearer
	// mode; omitting PresenterKey alone is not enough.
	AllowUnconstrainedBearer bool
	RequestCapability        *Capability // capability required by the current request
	RequestContext           RequestContext
	ConstraintStrict         bool
	CapabilityPlugins        map[string]CapabilityPlugin
	StatusChecker            StatusChecker
	NonceStore               NonceStore
	RejectDepthGT1           bool
	RequireJtiNonceMatch     bool
	PA                       *PAClaims // optional PrincipalAuthorization material
	// RequirePQC rejects classical-only signatures when the deployment policy
	// requires pure ML-DSA (downgrade protection).  Both the outer AIC-JWT and
	// the inner DA JWT must use ML-DSA when set.
	RequirePQC bool
}

// Decision is the outcome of the validation pipeline.
type Decision struct {
	Permit       bool
	Actor        string // audit actor (draft Section 8.1)
	Executor     string // executing agent: outer.act.sub in representative mode, outer sub otherwise
	Principal    string // audit principal identifier
	Capabilities []Capability
	Notes        []string
}

func (o VerifyOptions) withDefaults() VerifyOptions {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	return o
}

// Validate executes the 11-step pipeline of draft Section 11.
func Validate(token string, opts VerifyOptions) (*Decision, error) {
	opts = opts.withDefaults()

	// ---- Step 0: size bound ----------------------------------------
	if len(token) > MaxTokenSize {
		return nil, fmt.Errorf("step0: token size %d exceeds max %d", len(token), MaxTokenSize)
	}

	// ---- Step 1: parse + verify the outer JWS ----------------------
	hb, pb, _, err := ParseCompact(token)
	if err != nil {
		return nil, fmt.Errorf("step1: %w", err)
	}
	if hasDuplicateJSONKeys(hb) {
		return nil, fmt.Errorf("step1: outer header contains duplicate JSON member names")
	}
	if hasDuplicateJSONKeys(pb) {
		return nil, fmt.Errorf("step1: outer payload contains duplicate JSON member names")
	}
	var hdr Header
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, fmt.Errorf("step1: outer header malformed: %w", err)
	}
	// ---- Step 2: header checks --------------------------------------
	if err := CheckHeader(hdr, TypOuter); err != nil {
		return nil, fmt.Errorf("step2: %w", err)
	}
	if opts.RequirePQC && !isMLDSAJwsAlg(hdr.Alg) {
		return nil, fmt.Errorf("step2: deployment policy requires ML-DSA; outer alg %q rejected", hdr.Alg)
	}
	issuerKey, ok := opts.IssuerKeys[hdr.Kid]
	if !ok {
		return nil, fmt.Errorf("step2: unknown issuer kid %q", hdr.Kid)
	}
	if err := VerifyCompact(token, hdr.Alg, issuerKey); err != nil {
		return nil, fmt.Errorf("step1: outer signature invalid: %w", err)
	}
	var outer OuterClaims
	if err := json.Unmarshal(pb, &outer); err != nil {
		return nil, fmt.Errorf("step1: outer payload malformed: %w", err)
	}
	if err := checkOuterRequired(&outer); err != nil {
		return nil, fmt.Errorf("step1: %w", err)
	}

	// ---- Step 3: time checks ----------------------------------------
	if err := checkTime(&outer, opts.Now); err != nil {
		return nil, fmt.Errorf("step3: %w", err)
	}

	// ---- Step 4: DA validation --------------------------------------
	var da *DAClaims
	if outer.Da != "" {
		d, err := validateDA(&outer, opts)
		if err != nil {
			return nil, fmt.Errorf("step4: %w", err)
		}
		da = d
	} else if outer.Aic.DelegationMode == ModeRepresentative {
		return nil, fmt.Errorf("step4: representative mode requires a DA JWT")
	} else if outer.Exp-outer.Iat > MaxLifetime {
		return nil, fmt.Errorf("step3: lightweight profile lifetime %d exceeds max %d", outer.Exp-outer.Iat, MaxLifetime)
	}

	// ---- Step 5: consistency checks ---------------------------------
	if da != nil {
		if err := checkConsistency(&outer, da); err != nil {
			return nil, fmt.Errorf("step5: %w", err)
		}
	}

	// ---- Step 6: PA check (representative) --------------------------
	if outer.Aic.DelegationMode == ModeRepresentative {
		if err := checkPA(&outer, opts); err != nil {
			return nil, fmt.Errorf("step6: %w", err)
		}
	}

	// ---- Step 7: constraint evaluation ------------------------------
	notes, err := EvaluateConstraints(outer.Aic.Constraints, opts.RequestContext, opts.ConstraintStrict)
	if err != nil {
		return nil, fmt.Errorf("step7: aic.constraints: %w", err)
	}

	// ---- Step 8: delegation depth check -----------------------------
	if err := checkDepth(outer.Aic, opts); err != nil {
		return nil, fmt.Errorf("step8: %w", err)
	}

	// ---- Step 9: capability evaluation ------------------------------
	if opts.RequestCapability != nil {
		if !MatchCapabilities(outer.Aic.Capabilities, *opts.RequestCapability) {
			return nil, fmt.Errorf("step9: capability %s:%s not allowed by aic.capabilities",
				opts.RequestCapability.Scheme, opts.RequestCapability.ID)
		}
		plugin, ok := opts.CapabilityPlugins[opts.RequestCapability.Scheme]
		if !ok {
			return nil, fmt.Errorf("step9: unknown capability scheme %q (fail-closed)", opts.RequestCapability.Scheme)
		}
		if err := plugin(*opts.RequestCapability, opts.RequestContext); err != nil {
			return nil, fmt.Errorf("step9: scheme plugin denies %s:%s: %w",
				opts.RequestCapability.Scheme, opts.RequestCapability.ID, err)
		}
	}

	// ---- Step 10: status check --------------------------------------
	if outer.Status != nil {
		if opts.StatusChecker == nil {
			return nil, fmt.Errorf("step10: status claim present but no status checker configured")
		}
		if err := opts.StatusChecker(*outer.Status); err != nil {
			return nil, fmt.Errorf("step10: token status check failed: %w", err)
		}
	}

	// ---- issuer / audience / presenter binding ----------------------
	if opts.ExpectedIssuer != "" && outer.Iss != opts.ExpectedIssuer {
		return nil, fmt.Errorf("iss %q does not match expected issuer %q", outer.Iss, opts.ExpectedIssuer)
	}
	if len(opts.ExpectedAudience) > 0 {
		matched := false
		for _, a := range opts.ExpectedAudience {
			if outer.Aud.Contains(a) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, fmt.Errorf("aud %v does not include any of %v (audience confusion)", outer.Aud, opts.ExpectedAudience)
		}
	}
	if opts.PresenterKey != nil {
		if outer.Cnf == nil || outer.Cnf.Jkt == "" {
			return nil, fmt.Errorf("cnf claim required but missing")
		}
		thumb, err := KeyHashOf(opts.PresenterKey, "jkt")
		if err != nil {
			return nil, fmt.Errorf("cnf: cannot compute presenter thumbprint: %w", err)
		}
		if thumb != outer.Cnf.Jkt {
			return nil, fmt.Errorf("cnf: presenter key does not match token cnf.jkt (token theft)")
		}
	} else if !opts.AllowUnconstrainedBearer {
		return nil, fmt.Errorf("cnf proof-of-possession required: no presenter key/proof supplied (set AllowUnconstrainedBearer only for explicitly configured unconstrained bearer mode)")
	}

	// ---- Decision ----------------------------------------------------
	actor := outer.Sub
	executor := outer.Sub
	if outer.Aic.DelegationMode == ModeRepresentative {
		actor = outer.Aic.Principal.ID
		if outer.Act != nil {
			executor = outer.Act.Sub
		}
	}
	return &Decision{
		Permit:       true,
		Actor:        actor,
		Executor:     executor,
		Principal:    outer.Aic.Principal.ID,
		Capabilities: outer.Aic.Capabilities,
		Notes:        notes,
	}, nil
}

// CheckHeader validates a JOSE header against the expected typ,
// the algorithm allowlist and the kid requirement (draft Section 11,
// step 2).
func isMLDSAJwsAlg(alg string) bool {
	switch alg {
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return true
	default:
		return false
	}
}

func CheckHeader(h Header, expectedTyp string) error {
	if h.Typ != expectedTyp {
		return fmt.Errorf("unexpected typ %q (expected %q)", h.Typ, expectedTyp)
	}
	if h.Alg == "" || h.Alg == "none" {
		return fmt.Errorf("alg missing or none")
	}
	if !AllowedAlgs[h.Alg] {
		return fmt.Errorf("alg %q not in allowlist", h.Alg)
	}
	if h.Kid == "" {
		return fmt.Errorf("kid required")
	}
	for _, c := range h.Crit {
		return fmt.Errorf("unsupported critical header %q", c)
	}
	return nil
}

func checkOuterRequired(o *OuterClaims) error {
	if o.Iss == "" {
		return fmt.Errorf("iss required")
	}
	if o.Sub == "" || len(o.Sub) > 256 {
		return fmt.Errorf("sub (agentId) required, 1..256 chars")
	}
	if len(o.Aud) == 0 {
		return fmt.Errorf("aud required")
	}
	for _, a := range o.Aud {
		if a == "" {
			return fmt.Errorf("aud must not contain empty strings")
		}
	}
	if o.Iat == 0 || o.Exp == 0 || o.Exp <= o.Iat {
		return fmt.Errorf("iat/exp required and exp must be after iat")
	}
	if o.Jti == "" {
		return fmt.Errorf("jti required")
	}
	if o.Cnf == nil || o.Cnf.Jkt == "" {
		return fmt.Errorf("cnf required")
	}
	if o.Aic == nil {
		return fmt.Errorf("aic claim required")
	}
	if o.Aic.Ver != 1 {
		return fmt.Errorf("aic.ver must be 1")
	}
	p := o.Aic.Principal
	if p.Realm == "" || len(p.Realm) > 128 || p.ID == "" || len(p.ID) > 256 || p.KeyHash == "" {
		return fmt.Errorf("aic.principal realm/id/key_hash required within size limits")
	}
	if p.HashAlg == "" {
		return fmt.Errorf("aic.principal.hash_alg required")
	}
	if _, ok := SupportedHashAlgs[p.HashAlg]; !ok {
		return fmt.Errorf("unsupported aic.principal.hash_alg %q", p.HashAlg)
	}
	if o.Aic.DelegationMode != ModeAuthorized && o.Aic.DelegationMode != ModeRepresentative {
		return fmt.Errorf("aic.delegation_mode must be %q or %q", ModeAuthorized, ModeRepresentative)
	}
	if len(o.Aic.Capabilities) < 1 || len(o.Aic.Capabilities) > 256 {
		return fmt.Errorf("aic.capabilities must contain 1..256 entries")
	}
	for _, c := range o.Aic.Capabilities {
		if len(c.Params) > MaxParamsSize {
			return fmt.Errorf("aic.capabilities params exceed %d bytes", MaxParamsSize)
		}
	}
	if len(o.Aic.Constraints) > 32 {
		return fmt.Errorf("aic.constraints must not exceed 32 entries")
	}
	for _, c := range o.Aic.Constraints {
		if len(c.Params) > MaxParamsSize {
			return fmt.Errorf("aic.constraints params exceed %d bytes", MaxParamsSize)
		}
	}
	if len(o.Aic.Extensions) > 32 {
		return fmt.Errorf("aic.extensions must not exceed 32 entries")
	}
	return nil
}

func checkTime(o *OuterClaims, now time.Time) error {
	nowUnix := now.Unix()
	if o.Nbf != nil && nowUnix < *o.Nbf {
		return fmt.Errorf("token not yet valid (nbf)")
	}
	if nowUnix > o.Exp {
		return fmt.Errorf("token expired")
	}
	return nil
}

// checkAgentKeyBinding validates the da.ver=3 agent_key_binding
// object (draft Section 5.2): hash_alg is REQUIRED and must be a hash
// function implemented here (no silent fallback), and key_hash must be
// unpadded base64url whose decoded length equals the algorithm output
// length.
func checkAgentKeyBinding(b *AgentKeyBinding) error {
	if b.HashAlg == "" {
		return fmt.Errorf("DA agent_key_binding.hash_alg required")
	}
	if b.HashAlg != "sha-256" {
		return fmt.Errorf("DA agent_key_binding.hash_alg %q unsupported: this revision permits sha-256 only", b.HashAlg)
	}
	if b.KeyHash == "" {
		return fmt.Errorf("DA agent_key_binding.key_hash required")
	}
	raw, err := b64uDecode(b.KeyHash)
	if err != nil {
		return fmt.Errorf("DA agent_key_binding.key_hash: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("DA agent_key_binding.key_hash length %d does not match sha-256 output length 32", len(raw))
	}
	return nil
}

func checkDARequired(d *DAClaims) error {
	switch d.Ver {
	case 2:
		// Legacy claim set: the JWT counterpart of X.509 AIC DA v1.
		if d.AgentKeyBinding != nil {
			return fmt.Errorf("DA ver must be 3 to carry agent_key_binding")
		}
	case 3:
		if d.AgentKeyBinding == nil {
			return fmt.Errorf("DA ver=3 requires agent_key_binding")
		}
		if err := checkAgentKeyBinding(d.AgentKeyBinding); err != nil {
			return err
		}
	default:
		return fmt.Errorf("DA ver must be 3 (current) or 2 (legacy), got %d", d.Ver)
	}
	if d.Iss == "" || len(d.Iss) > 256 {
		return fmt.Errorf("DA iss required, 1..256 chars")
	}
	if d.Sub == "" || len(d.Sub) > 256 {
		return fmt.Errorf("DA sub required, 1..256 chars")
	}
	if len(d.Aud) == 0 {
		return fmt.Errorf("DA aud required")
	}
	for _, a := range d.Aud {
		if a == "" {
			return fmt.Errorf("DA aud must not contain empty strings")
		}
	}
	if d.Exp == 0 {
		return fmt.Errorf("DA exp required")
	}
	if d.Jti == "" || len(d.Jti) > 128 {
		return fmt.Errorf("DA jti required, 1..128 chars")
	}
	if d.AgentID == "" || len(d.AgentID) > 256 {
		return fmt.Errorf("DA agent_id required, 1..256 chars")
	}
	if d.Principal.Realm == "" || d.Principal.ID == "" || d.Principal.KeyHash == "" {
		return fmt.Errorf("DA principal required")
	}
	if d.Reason.Code == "" || d.Reason.Desc == "" {
		return fmt.Errorf("DA reason.code and reason.desc required")
	}
	if len(d.Capabilities) < 1 || len(d.Capabilities) > 256 {
		return fmt.Errorf("DA capabilities must contain 1..256 entries")
	}
	for _, c := range d.Capabilities {
		if len(c.Params) > MaxParamsSize {
			return fmt.Errorf("DA capabilities params exceed %d bytes", MaxParamsSize)
		}
	}
	if d.DelegationMode != ModeAuthorized && d.DelegationMode != ModeRepresentative {
		return fmt.Errorf("DA delegation_mode invalid")
	}
	if len(d.Constraints) > 32 {
		return fmt.Errorf("DA constraints must not exceed 32 entries")
	}
	for _, c := range d.Constraints {
		if len(c.Params) > MaxParamsSize {
			return fmt.Errorf("DA constraints params exceed %d bytes", MaxParamsSize)
		}
	}
	if d.RequestedLifetime < 1 || d.RequestedLifetime > MaxLifetime {
		return fmt.Errorf("DA requested_lifetime must be in 1..%d", MaxLifetime)
	}
	if d.TS == 0 {
		return fmt.Errorf("DA ts required")
	}
	if d.Nonce == "" {
		return fmt.Errorf("DA nonce required")
	}
	if d.Jti != d.Nonce {
		return fmt.Errorf("DA jti must equal nonce")
	}
	if d.Iat != 0 && d.Iat != d.TS {
		return fmt.Errorf("DA iat must equal ts when present")
	}
	return nil
}

// ValidateDA validates a DA JWT in isolation: header checks, required
// claims, signature, principal binding and nonce.  It is used by the
// validation pipeline and by the authorization server issuance flow.
func ValidateDA(daToken string, opts VerifyOptions) (*DAClaims, error) {
	opts = opts.withDefaults()
	if len(daToken) > MaxTokenSize {
		return nil, fmt.Errorf("DA token size %d exceeds max %d", len(daToken), MaxTokenSize)
	}
	hb, pb, _, err := ParseCompact(daToken)
	if err != nil {
		return nil, fmt.Errorf("DA parse: %w", err)
	}
	if hasDuplicateJSONKeys(hb) {
		return nil, fmt.Errorf("DA header contains duplicate JSON member names")
	}
	if hasDuplicateJSONKeys(pb) {
		return nil, fmt.Errorf("DA payload contains duplicate JSON member names")
	}
	var hdr Header
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, fmt.Errorf("DA header malformed: %w", err)
	}
	if err := CheckHeader(hdr, TypDA); err != nil {
		return nil, err
	}
	if opts.RequirePQC && !isMLDSAJwsAlg(hdr.Alg) {
		return nil, fmt.Errorf("DA deployment policy requires ML-DSA; alg %q rejected", hdr.Alg)
	}
	var da DAClaims
	if err := json.Unmarshal(pb, &da); err != nil {
		return nil, fmt.Errorf("DA payload malformed: %w", err)
	}
	if err := checkDARequired(&da); err != nil {
		return nil, err
	}
	expectedExp := da.TS + int64(da.RequestedLifetime)
	if da.Exp != expectedExp {
		return nil, fmt.Errorf("DA exp %d must equal ts+requested_lifetime %d", da.Exp, expectedExp)
	}
	if opts.Now.Unix() > da.Exp {
		return nil, fmt.Errorf("DA expired (exp %d)", da.Exp)
	}
	if da.Iss != da.Principal.SubjectID() {
		return nil, fmt.Errorf("DA iss %q != principal %q", da.Iss, da.Principal.SubjectID())
	}
	switch da.DelegationMode {
	case ModeAuthorized:
		if da.Sub != da.AgentID {
			return nil, fmt.Errorf("authorized mode: DA sub %q must be the agent %q", da.Sub, da.AgentID)
		}
	case ModeRepresentative:
		if da.Sub != da.Principal.SubjectID() {
			return nil, fmt.Errorf("representative mode: DA sub %q must be the resource owner %q", da.Sub, da.Principal.SubjectID())
		}
	}
	// L6: enforce DA freshness. A DA whose timestamp is older than its
	// requested lifetime is stale and must not be accepted, even with an
	// unused nonce (replay of a long-superseded authorization).
	if opts.Now.Sub(time.Unix(da.TS, 0)) > time.Duration(da.RequestedLifetime)*time.Second {
		return nil, fmt.Errorf("DA ts %d is stale (beyond requested_lifetime %d)", da.TS, da.RequestedLifetime)
	}
	pub, err := resolvePrincipalKey(da.Principal, hdr.Kid, opts)
	if err != nil {
		return nil, err
	}
	if err := VerifyCompact(daToken, hdr.Alg, pub); err != nil {
		return nil, fmt.Errorf("DA signature invalid: %w", err)
	}
	if da.Principal.HashAlg == "" {
		return nil, fmt.Errorf("DA principal.hash_alg required")
	}
	if _, ok := SupportedHashAlgs[da.Principal.HashAlg]; !ok {
		return nil, fmt.Errorf("unsupported DA principal.hash_alg %q", da.Principal.HashAlg)
	}
	alg := da.Principal.HashAlg
	binding, err := KeyHashOf(pub, alg)
	if err != nil {
		return nil, err
	}
	if binding != da.Principal.KeyHash {
		return nil, fmt.Errorf("DA principal key_hash mismatch")
	}
	nonceBytes, err := b64uDecode(da.Nonce)
	if err != nil || len(nonceBytes) != 32 {
		return nil, fmt.Errorf("DA nonce must be the base64url of 32 bytes")
	}
	if opts.NonceStore != nil {
		if err := opts.NonceStore.CheckAndAdd(da.Nonce); err != nil {
			return nil, fmt.Errorf("DA nonce reuse: %w", err)
		}
	}
	return &da, nil
}

func validateDA(outer *OuterClaims, opts VerifyOptions) (*DAClaims, error) {
	da, err := ValidateDA(outer.Da, opts)
	if err != nil {
		return nil, err
	}
	if opts.RequireJtiNonceMatch && outer.Jti != da.Nonce {
		return nil, fmt.Errorf("outer jti does not match DA nonce")
	}
	// da.ver=3: the binding is covered by the principal signature, so
	// the verifier must require the key identified by cnf to match it.
	// The cnf/presenter check above anchored cnf to opts.PresenterKey.
	// cnf.jkt is an RFC 7638 thumbprint and agent_key_binding.key_hash is
	// hash_alg(SPKI DER); the two are different values for the same key and
	// cannot be compared without the public key, so a ver=3 token whose
	// presenter key the caller did not supply is refused instead of accepted
	// unverified.
	if da.Ver == 3 {
		if opts.PresenterKey == nil {
			return nil, fmt.Errorf("DA ver=3: agent_key_binding cannot be checked against cnf without the presenter key")
		}
		if da.AgentKeyBinding == nil {
			return nil, fmt.Errorf("DA ver=3: agent_key_binding is required")
		}
		h, err := KeyHashOf(opts.PresenterKey, da.AgentKeyBinding.HashAlg)
		if err != nil {
			return nil, fmt.Errorf("agent_key_binding: %w", err)
		}
		if h != da.AgentKeyBinding.KeyHash {
			return nil, fmt.Errorf("DA agent_key_binding does not match the presenter key")
		}
	}
	if outer.Exp > da.Exp {
		return nil, fmt.Errorf("outer exp %d exceeds DA exp %d", outer.Exp, da.Exp)
	}
	if !da.Aud.Contains(outer.Iss) {
		return nil, fmt.Errorf("DA aud %v does not include outer iss %q", da.Aud, outer.Iss)
	}
	if outer.Exp-outer.Iat > int64(da.RequestedLifetime) {
		return nil, fmt.Errorf("token lifetime %d exceeds DA requested_lifetime %d", outer.Exp-outer.Iat, da.RequestedLifetime)
	}
	return da, nil
}

func resolvePrincipalKey(p Principal, kid string, opts VerifyOptions) (crypto.PublicKey, error) {
	if opts.PrincipalMaterial != nil {
		if kid != "" && opts.PrincipalMaterial.JWK != nil {
			if j, ok := opts.PrincipalMaterial.JWK[kid]; ok {
				return JWKToPublic(j)
			}
		}
		if pub, err := opts.PrincipalMaterial.LookupByBinding(p); err == nil {
			return pub, nil
		}
	}
	if opts.PrincipalJWKS != nil && kid != "" {
		if pub, ok := opts.PrincipalJWKS[kid]; ok {
			return pub, nil
		}
	}
	return nil, fmt.Errorf("principal key not resolvable (kid %q)", kid)
}

func checkConsistency(o *OuterClaims, da *DAClaims) error {
	switch da.DelegationMode {
	case ModeRepresentative:
		if o.Sub != da.Sub || o.Sub != da.Principal.SubjectID() {
			return fmt.Errorf("representative mode: outer sub %q must be the resource owner %q", o.Sub, da.Sub)
		}
		if o.Act == nil || o.Act.Sub != da.AgentID {
			return fmt.Errorf("representative mode: outer act must carry the agent %q", da.AgentID)
		}
	case ModeAuthorized:
		if da.AgentID != o.Sub {
			return fmt.Errorf("DA agent_id %q != outer sub %q", da.AgentID, o.Sub)
		}
		if o.Act != nil {
			return fmt.Errorf("authorized mode: outer act must be absent")
		}
	default:
		return fmt.Errorf("DA delegation_mode invalid")
	}
	if ok, _ := jsonEqual(da.Principal, o.Aic.Principal); !ok {
		return fmt.Errorf("DA principal != outer aic.principal")
	}
	if da.DelegationMode != o.Aic.DelegationMode {
		return fmt.Errorf("DA delegation_mode != outer aic.delegation_mode")
	}
	if ok, _ := jsonEqual(da.Capabilities, o.Aic.Capabilities); !ok {
		return fmt.Errorf("DA capabilities != outer aic.capabilities")
	}
	if ok, _ := jsonEqual(da.Constraints, o.Aic.Constraints); !ok {
		return fmt.Errorf("DA constraints != outer aic.constraints")
	}
	return nil
}

func checkPA(o *OuterClaims, opts VerifyOptions) error {
	pa := opts.PA
	if pa == nil {
		return fmt.Errorf("representative mode requires PrincipalAuthorization material")
	}
	if pa.Ver != 1 {
		return fmt.Errorf("PA ver must be 1")
	}
	if ok, _ := jsonEqual(pa.Principal, o.Aic.Principal); !ok {
		return fmt.Errorf("PA principal != outer aic.principal")
	}
	if pa.DelegationPolicy == nil || pa.DelegationPolicy.AllowedMode != AllowedModeRepresentative {
		return fmt.Errorf("delegation policy does not allow representative mode")
	}
	for _, c := range o.Aic.Capabilities {
		if !CapabilitySubset(c, pa.Grants) {
			return fmt.Errorf("capability %s:%s not within P_grants", c.Scheme, c.ID)
		}
	}
	for _, g := range pa.Grants {
		if len(g.Params) > MaxParamsSize {
			return fmt.Errorf("PA grants params exceed %d bytes", MaxParamsSize)
		}
	}
	for _, c := range pa.Constraints {
		if len(c.Params) > MaxParamsSize {
			return fmt.Errorf("PA constraints params exceed %d bytes", MaxParamsSize)
		}
	}
	if _, err := EvaluateConstraints(pa.Constraints, opts.RequestContext, opts.ConstraintStrict); err != nil {
		return fmt.Errorf("PA constraints: %w", err)
	}
	return nil
}

func checkDepth(a *AICClaims, opts VerifyOptions) error {
	if a.ChainDepth < 0 || a.ChainDepth > 255 {
		return fmt.Errorf("chain_depth out of range")
	}
	if a.MaxDepth < 0 || a.MaxDepth > 255 {
		return fmt.Errorf("max_depth out of range")
	}
	if a.ChainDepth != 0 {
		return fmt.Errorf("chain_depth %d not supported: this revision defines single-level delegation only", a.ChainDepth)
	}
	if a.ChainDepth > a.MaxDepth {
		return fmt.Errorf("chain_depth %d exceeds max_depth %d", a.ChainDepth, a.MaxDepth)
	}
	if opts.RejectDepthGT1 && a.MaxDepth > 1 {
		return fmt.Errorf("max_depth %d exceeds recommended limit 1", a.MaxDepth)
	}
	return nil
}
