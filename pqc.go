// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto"
	"crypto/rand"
	"encoding/asn1"
	"fmt"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// ML-DSA (FIPS 204) support backed by Cloudflare CIRCL.  The OIDs are the
// NIST CSOR OIDs assigned by RFC 9881; the AlgorithmIdentifier parameters
// are absent.  The pure ML-DSA variant is used with an empty context.

var mldsaSchemes = map[string]sign.Scheme{
	"ML-DSA-44": mldsa44.Scheme(),
	"ML-DSA-65": mldsa65.Scheme(),
	"ML-DSA-87": mldsa87.Scheme(),
}

var mldsaOIDs = map[string]asn1.ObjectIdentifier{
	"ML-DSA-44": OIDSigMLDSA44,
	"ML-DSA-65": OIDSigMLDSA65,
	"ML-DSA-87": OIDSigMLDSA87,
}

// MLDSANameFromOID returns the ML-DSA algorithm name for oid.
func MLDSANameFromOID(oid asn1.ObjectIdentifier) (string, bool) {
	for name, o := range mldsaOIDs {
		if o.Equal(oid) {
			return name, true
		}
	}
	return "", false
}

// MLDSAOIDFromName returns the RFC 9881 OID for an ML-DSA algorithm name.
func MLDSAOIDFromName(name string) (asn1.ObjectIdentifier, bool) {
	oid, ok := mldsaOIDs[name]
	return oid, ok
}

// IsMLDSAOID reports whether oid is one of the ML-DSA signature OIDs.
func IsMLDSAOID(oid asn1.ObjectIdentifier) bool {
	_, ok := MLDSANameFromOID(oid)
	return ok
}

// MLDSASignatureSize returns the raw signature size for an ML-DSA OID.
func MLDSASignatureSize(oid asn1.ObjectIdentifier) (int, bool) {
	name, ok := MLDSANameFromOID(oid)
	if !ok {
		return 0, false
	}
	return mldsaSchemes[name].SignatureSize(), true
}

// MLDSAPublicKeySize returns the raw public-key size for an ML-DSA OID.
func MLDSAPublicKeySize(oid asn1.ObjectIdentifier) (int, bool) {
	name, ok := MLDSANameFromOID(oid)
	if !ok {
		return 0, false
	}
	return mldsaSchemes[name].PublicKeySize(), true
}

// MLDSAGenerateKey generates an ML-DSA private key for name
// ("ML-DSA-44", "ML-DSA-65", or "ML-DSA-87").  The returned key implements
// crypto.Signer; its Public() is an ML-DSA public key.
func MLDSAGenerateKey(name string) (crypto.Signer, error) {
	scheme, ok := mldsaSchemes[name]
	if !ok {
		return nil, fmt.Errorf("mldsa: unsupported algorithm %q", name)
	}
	_, sk, err := scheme.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("mldsa: generate %s key: %w", name, err)
	}
	signer, ok := sk.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("mldsa: %s private key does not implement crypto.Signer", name)
	}
	return signer, nil
}

// MLDSANewKeyFromSeed derives an ML-DSA key from a 32-byte seed.
func MLDSANewKeyFromSeed(name string, seed []byte) (crypto.Signer, error) {
	scheme, ok := mldsaSchemes[name]
	if !ok {
		return nil, fmt.Errorf("mldsa: unsupported algorithm %q", name)
	}
	if len(seed) != scheme.SeedSize() {
		return nil, fmt.Errorf("mldsa: %s seed length %d, want %d", name, len(seed), scheme.SeedSize())
	}
	_, sk := scheme.DeriveKey(seed)
	signer, ok := sk.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("mldsa: %s private key does not implement crypto.Signer", name)
	}
	return signer, nil
}

// MLDSAPublicKeyInfo returns the algorithm name and raw public-key bytes for
// an ML-DSA public key.
func MLDSAPublicKeyInfo(pub crypto.PublicKey) (string, []byte, error) {
	pk, ok := pub.(sign.PublicKey)
	if !ok {
		return "", nil, fmt.Errorf("mldsa: unsupported public key type %T", pub)
	}
	name := pk.Scheme().Name()
	if _, ok := mldsaSchemes[name]; !ok {
		return "", nil, fmt.Errorf("mldsa: unsupported algorithm %q", name)
	}
	raw, err := pk.MarshalBinary()
	if err != nil {
		return "", nil, fmt.Errorf("mldsa: marshal %s public key: %w", name, err)
	}
	return name, raw, nil
}

// ParseMLDSAPublicKey parses raw FIPS 204 public-key bytes for name.
func ParseMLDSAPublicKey(name string, raw []byte) (crypto.PublicKey, error) {
	scheme, ok := mldsaSchemes[name]
	if !ok {
		return nil, fmt.Errorf("mldsa: unsupported algorithm %q", name)
	}
	pk, err := scheme.UnmarshalBinaryPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("mldsa: parse %s public key: %w", name, err)
	}
	return pk, nil
}

// MLDSASign signs msg with an ML-DSA crypto.Signer using the pure variant
// and an empty context.  The signer's scheme must match alg.
func MLDSASign(alg string, signer crypto.Signer, msg []byte) ([]byte, error) {
	return MLDSASignWithContext(alg, signer, msg, nil)
}

// MLDSASignWithContext signs msg with the pure ML-DSA variant and the given
// context string (nil and empty are equivalent).
func MLDSASignWithContext(alg string, signer crypto.Signer, msg, ctx []byte) ([]byte, error) {
	scheme, ok := mldsaSchemes[alg]
	if !ok {
		return nil, fmt.Errorf("mldsa: unsupported algorithm %q", alg)
	}
	if len(ctx) > 255 {
		return nil, fmt.Errorf("mldsa: context length %d exceeds 255", len(ctx))
	}
	if sk, ok := signer.(sign.PrivateKey); ok {
		if sk.Scheme().Name() != alg {
			return nil, fmt.Errorf("mldsa: signer is %s, want %s", sk.Scheme().Name(), alg)
		}
		opts := &sign.SignatureOpts{Context: string(ctx)}
		return scheme.Sign(sk, msg, opts), nil
	}
	// Generic crypto.Signer (e.g. remote HSM): verify the advertised public
	// key algorithm and delegate raw-message signing to the signer.
	pubName, _, err := MLDSAPublicKeyInfo(signer.Public())
	if err != nil || pubName != alg {
		return nil, fmt.Errorf("mldsa: %s requires an ML-DSA signer, got %T", alg, signer)
	}
	if len(ctx) > 0 {
		return nil, fmt.Errorf("mldsa: generic signer cannot bind an application context")
	}
	return signer.Sign(rand.Reader, msg, crypto.Hash(0))
}

// MLDSAVerify verifies a pure ML-DSA signature with an empty context.
func MLDSAVerify(alg string, pub crypto.PublicKey, msg, sig []byte) error {
	return MLDSAVerifyWithContext(alg, pub, msg, sig, nil)
}

// MLDSAVerifyWithContext verifies a pure ML-DSA signature with the given
// context string (nil and empty are equivalent).
func MLDSAVerifyWithContext(alg string, pub crypto.PublicKey, msg, sig, ctx []byte) error {
	scheme, ok := mldsaSchemes[alg]
	if !ok {
		return fmt.Errorf("mldsa: unsupported algorithm %q", alg)
	}
	if len(ctx) > 255 {
		return fmt.Errorf("mldsa: context length %d exceeds 255", len(ctx))
	}
	pk, ok := pub.(sign.PublicKey)
	if !ok {
		return fmt.Errorf("mldsa: %s requires an ML-DSA public key, got %T", alg, pub)
	}
	if pk.Scheme().Name() != alg {
		return fmt.Errorf("mldsa: public key is %s, want %s", pk.Scheme().Name(), alg)
	}
	if len(sig) != scheme.SignatureSize() {
		return fmt.Errorf("mldsa: %s signature length %d, want %d", alg, len(sig), scheme.SignatureSize())
	}
	opts := &sign.SignatureOpts{Context: string(ctx)}
	if !scheme.Verify(pk, msg, sig, opts) {
		return fmt.Errorf("mldsa: %s signature verification failed", alg)
	}
	return nil
}

type algorithmIdentifierNoParams struct {
	Algorithm asn1.ObjectIdentifier
}

type subjectPublicKeyInfo struct {
	Algorithm algorithmIdentifierNoParams
	PublicKey asn1.BitString
}

// MarshalMLDSAPublicKeySPKI encodes an ML-DSA public key as a DER
// SubjectPublicKeyInfo with absent AlgorithmIdentifier parameters, as
// required by RFC 9881.
func MarshalMLDSAPublicKeySPKI(pub crypto.PublicKey) ([]byte, error) {
	name, raw, err := MLDSAPublicKeyInfo(pub)
	if err != nil {
		return nil, err
	}
	oid, ok := mldsaOIDs[name]
	if !ok {
		return nil, fmt.Errorf("mldsa: no OID for %s", name)
	}
	der, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifierNoParams{Algorithm: oid},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
	})
	if err != nil {
		return nil, fmt.Errorf("mldsa: marshal SPKI: %w", err)
	}
	return der, nil
}

// ParseMLDSAPublicKeySPKI parses a DER SubjectPublicKeyInfo carrying an
// ML-DSA public key.  AlgorithmIdentifier parameters must be absent.
func ParseMLDSAPublicKeySPKI(spkiDER []byte) (crypto.PublicKey, error) {
	var spki struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(spkiDER, &spki)
	if err != nil {
		return nil, fmt.Errorf("mldsa: parse SPKI: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("mldsa: parse SPKI: %d trailing bytes", len(rest))
	}
	if rawValuePresent(spki.Algorithm.Parameters) {
		return nil, fmt.Errorf("mldsa: AlgorithmIdentifier parameters must be absent")
	}
	name, ok := MLDSANameFromOID(spki.Algorithm.Algorithm)
	if !ok {
		return nil, fmt.Errorf("mldsa: SPKI algorithm %v is not an ML-DSA OID", spki.Algorithm.Algorithm)
	}
	if spki.PublicKey.BitLength != len(spki.PublicKey.Bytes)*8 {
		return nil, fmt.Errorf("mldsa: SPKI public key has non-octet-aligned bits")
	}
	return ParseMLDSAPublicKey(name, spki.PublicKey.Bytes)
}

// ValidateMLDSASignatureAlgorithm checks the AlgorithmIdentifier for an
// ML-DSA signature: the parameters must be absent.  It returns nil for
// non-ML-DSA OIDs.
func ValidateMLDSASignatureAlgorithm(ai AlgorithmIdentifier) error {
	name, ok := MLDSANameFromOID(ai.Algorithm)
	if !ok {
		return nil
	}
	if rawValuePresent(ai.Parameters) {
		return fmt.Errorf("aic: %s AlgorithmIdentifier parameters must be absent", name)
	}
	return nil
}

func rawValuePresent(r asn1.RawValue) bool {
	return len(r.FullBytes) != 0 || len(r.Bytes) != 0 || r.Tag != 0 || r.Class != 0 || r.IsCompound
}
