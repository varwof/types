// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/ed448"
)

// Composite ML-DSA (RFC 10073) support.  The post-quantum component is
// ML-DSA from Cloudflare CIRCL; the traditional component uses the Go
// standard library (ECDSA, RSA, Ed25519) or CIRCL Ed448.  The two
// brainpool-based instantiations (OIDs .47 and .50) are registered by
// RFC 10073 but not implemented here because Go's standard library has no
// brainpool curves.

const compositePrefix = "CompositeAlgorithmSignatures2025"

type compositeSpec struct {
	name       string
	oid        asn1.ObjectIdentifier
	label      string
	mldsa      string
	ph         string
	trad       string
	rsaBits    int
	pssHash    crypto.Hash
	pssSaltLen int
	pkcs1Hash  crypto.Hash
	ecdsaCurve elliptic.Curve
	ecdsaHash  crypto.Hash
	supported  bool
}

var compositeSpecs = map[string]compositeSpec{
	"id-MLDSA44-RSA2048-PSS-SHA256": {
		name: "id-MLDSA44-RSA2048-PSS-SHA256", oid: OIDCompMLDSA44RSA2048PSSSHA256,
		label: "COMPSIG-MLDSA44-RSA2048-PSS-SHA256", mldsa: "ML-DSA-44", ph: "SHA256",
		trad: "RSA-PSS", rsaBits: 2048, pssHash: crypto.SHA256, pssSaltLen: 32, supported: true,
	},
	"id-MLDSA44-RSA2048-PKCS15-SHA256": {
		name: "id-MLDSA44-RSA2048-PKCS15-SHA256", oid: OIDCompMLDSA44RSA2048PKCS15SHA256,
		label: "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256", mldsa: "ML-DSA-44", ph: "SHA256",
		trad: "RSA-PKCS15", rsaBits: 2048, pkcs1Hash: crypto.SHA256, supported: true,
	},
	"id-MLDSA44-Ed25519-SHA512": {
		name: "id-MLDSA44-Ed25519-SHA512", oid: OIDCompMLDSA44Ed25519SHA512,
		label: "COMPSIG-MLDSA44-Ed25519-SHA512", mldsa: "ML-DSA-44", ph: "SHA512",
		trad: "Ed25519", supported: true,
	},
	"id-MLDSA44-ECDSA-P256-SHA256": {
		name: "id-MLDSA44-ECDSA-P256-SHA256", oid: OIDCompMLDSA44ECDSAP256SHA256,
		label: "COMPSIG-MLDSA44-ECDSA-P256-SHA256", mldsa: "ML-DSA-44", ph: "SHA256",
		trad: "ECDSA", ecdsaCurve: elliptic.P256(), ecdsaHash: crypto.SHA256, supported: true,
	},
	"id-MLDSA65-RSA3072-PSS-SHA512": {
		name: "id-MLDSA65-RSA3072-PSS-SHA512", oid: OIDCompMLDSA65RSA3072PSSSHA512,
		label: "COMPSIG-MLDSA65-RSA3072-PSS-SHA512", mldsa: "ML-DSA-65", ph: "SHA512",
		trad: "RSA-PSS", rsaBits: 3072, pssHash: crypto.SHA256, pssSaltLen: 32, supported: true,
	},
	"id-MLDSA65-RSA3072-PKCS15-SHA512": {
		name: "id-MLDSA65-RSA3072-PKCS15-SHA512", oid: OIDCompMLDSA65RSA3072PKCS15SHA512,
		label: "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512", mldsa: "ML-DSA-65", ph: "SHA512",
		trad: "RSA-PKCS15", rsaBits: 3072, pkcs1Hash: crypto.SHA256, supported: true,
	},
	"id-MLDSA65-RSA4096-PSS-SHA512": {
		name: "id-MLDSA65-RSA4096-PSS-SHA512", oid: OIDCompMLDSA65RSA4096PSSSHA512,
		label: "COMPSIG-MLDSA65-RSA4096-PSS-SHA512", mldsa: "ML-DSA-65", ph: "SHA512",
		trad: "RSA-PSS", rsaBits: 4096, pssHash: crypto.SHA384, pssSaltLen: 48, supported: true,
	},
	"id-MLDSA65-RSA4096-PKCS15-SHA512": {
		name: "id-MLDSA65-RSA4096-PKCS15-SHA512", oid: OIDCompMLDSA65RSA4096PKCS15SHA512,
		label: "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512", mldsa: "ML-DSA-65", ph: "SHA512",
		trad: "RSA-PKCS15", rsaBits: 4096, pkcs1Hash: crypto.SHA384, supported: true,
	},
	"id-MLDSA65-ECDSA-P256-SHA512": {
		name: "id-MLDSA65-ECDSA-P256-SHA512", oid: OIDCompMLDSA65ECDSAP256SHA512,
		label: "COMPSIG-MLDSA65-ECDSA-P256-SHA512", mldsa: "ML-DSA-65", ph: "SHA512",
		trad: "ECDSA", ecdsaCurve: elliptic.P256(), ecdsaHash: crypto.SHA256, supported: true,
	},
	"id-MLDSA65-ECDSA-P384-SHA512": {
		name: "id-MLDSA65-ECDSA-P384-SHA512", oid: OIDCompMLDSA65ECDSAP384SHA512,
		label: "COMPSIG-MLDSA65-ECDSA-P384-SHA512", mldsa: "ML-DSA-65", ph: "SHA512",
		trad: "ECDSA", ecdsaCurve: elliptic.P384(), ecdsaHash: crypto.SHA384, supported: true,
	},
	"id-MLDSA65-ECDSA-brainpoolP256r1-SHA512": {
		name: "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", oid: OIDCompMLDSA65ECDSABrainpoolP256r1SHA512,
		label: "COMPSIG-MLDSA65-ECDSA-BP256-SHA512", mldsa: "ML-DSA-65", ph: "SHA512",
		trad: "ECDSA-brainpool", supported: false,
	},
	"id-MLDSA65-Ed25519-SHA512": {
		name: "id-MLDSA65-Ed25519-SHA512", oid: OIDCompMLDSA65Ed25519SHA512,
		label: "COMPSIG-MLDSA65-Ed25519-SHA512", mldsa: "ML-DSA-65", ph: "SHA512",
		trad: "Ed25519", supported: true,
	},
	"id-MLDSA87-ECDSA-P384-SHA512": {
		name: "id-MLDSA87-ECDSA-P384-SHA512", oid: OIDCompMLDSA87ECDSAP384SHA512,
		label: "COMPSIG-MLDSA87-ECDSA-P384-SHA512", mldsa: "ML-DSA-87", ph: "SHA512",
		trad: "ECDSA", ecdsaCurve: elliptic.P384(), ecdsaHash: crypto.SHA384, supported: true,
	},
	"id-MLDSA87-ECDSA-brainpoolP384r1-SHA512": {
		name: "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", oid: OIDCompMLDSA87ECDSABrainpoolP384r1SHA512,
		label: "COMPSIG-MLDSA87-ECDSA-BP384-SHA512", mldsa: "ML-DSA-87", ph: "SHA512",
		trad: "ECDSA-brainpool", supported: false,
	},
	"id-MLDSA87-Ed448-SHAKE256": {
		name: "id-MLDSA87-Ed448-SHAKE256", oid: OIDCompMLDSA87Ed448SHAKE256,
		label: "COMPSIG-MLDSA87-Ed448-SHAKE256", mldsa: "ML-DSA-87", ph: "SHAKE256",
		trad: "Ed448", supported: true,
	},
	"id-MLDSA87-RSA3072-PSS-SHA512": {
		name: "id-MLDSA87-RSA3072-PSS-SHA512", oid: OIDCompMLDSA87RSA3072PSSSHA512,
		label: "COMPSIG-MLDSA87-RSA3072-PSS-SHA512", mldsa: "ML-DSA-87", ph: "SHA512",
		trad: "RSA-PSS", rsaBits: 3072, pssHash: crypto.SHA256, pssSaltLen: 32, supported: true,
	},
	"id-MLDSA87-RSA4096-PSS-SHA512": {
		name: "id-MLDSA87-RSA4096-PSS-SHA512", oid: OIDCompMLDSA87RSA4096PSSSHA512,
		label: "COMPSIG-MLDSA87-RSA4096-PSS-SHA512", mldsa: "ML-DSA-87", ph: "SHA512",
		trad: "RSA-PSS", rsaBits: 4096, pssHash: crypto.SHA384, pssSaltLen: 48, supported: true,
	},
	"id-MLDSA87-ECDSA-P521-SHA512": {
		name: "id-MLDSA87-ECDSA-P521-SHA512", oid: OIDCompMLDSA87ECDSAP521SHA512,
		label: "COMPSIG-MLDSA87-ECDSA-P521-SHA512", mldsa: "ML-DSA-87", ph: "SHA512",
		trad: "ECDSA", ecdsaCurve: elliptic.P521(), ecdsaHash: crypto.SHA512, supported: true,
	},
}

var compositeSpecByOID = func() map[string]compositeSpec {
	out := make(map[string]compositeSpec, len(compositeSpecs))
	for name, spec := range compositeSpecs {
		out[spec.oid.String()] = compositeSpecs[name]
	}
	return out
}()

// CompositeMLDSANameFromOID returns the RFC 10073 algorithm name for oid.
func CompositeMLDSANameFromOID(oid asn1.ObjectIdentifier) (string, bool) {
	spec, ok := compositeSpecByOID[oid.String()]
	if !ok {
		return "", false
	}
	return spec.name, true
}

// CompositeMLDSAOIDFromName returns the RFC 10073 OID for an algorithm name.
func CompositeMLDSAOIDFromName(name string) (asn1.ObjectIdentifier, bool) {
	spec, ok := compositeSpecs[name]
	if !ok {
		return nil, false
	}
	return spec.oid, true
}

// IsCompositeMLDSAOID reports whether oid is one of the RFC 10073 Composite
// ML-DSA signature OIDs.
func IsCompositeMLDSAOID(oid asn1.ObjectIdentifier) bool {
	_, ok := compositeSpecByOID[oid.String()]
	return ok
}

// CompositeMLDSASupported reports whether this build implements the named
// Composite ML-DSA algorithm.  The two brainpool instantiations return false.
func CompositeMLDSASupported(name string) bool {
	spec, ok := compositeSpecs[name]
	return ok && spec.supported
}

// CompositeMLDSALabel returns the RFC 10073 signature label for name.
func CompositeMLDSALabel(name string) (string, bool) {
	spec, ok := compositeSpecs[name]
	if !ok {
		return "", false
	}
	return spec.label, true
}

// ValidateCompositeMLDSASignatureAlgorithm checks the AlgorithmIdentifier
// for a Composite ML-DSA signature: parameters must be absent.  It returns
// nil for non-composite OIDs.
func ValidateCompositeMLDSASignatureAlgorithm(ai AlgorithmIdentifier) error {
	name, ok := CompositeMLDSANameFromOID(ai.Algorithm)
	if !ok {
		return nil
	}
	if rawValuePresent(ai.Parameters) {
		return fmt.Errorf("aic: %s AlgorithmIdentifier parameters must be absent", name)
	}
	return nil
}

// CompositePublicKey is an RFC 10073 Composite ML-DSA public key.
type CompositePublicKey struct {
	Alg   string
	MLDSA crypto.PublicKey
	Trad  crypto.PublicKey
}

// Algorithm returns the RFC 10073 algorithm name.
func (k *CompositePublicKey) Algorithm() string { return k.Alg }

// Equal reports whether other is the same composite public key.
func (k *CompositePublicKey) Equal(other crypto.PublicKey) bool {
	o, ok := other.(*CompositePublicKey)
	if !ok || k == nil || o == nil || k.Alg != o.Alg {
		return false
	}
	a, err1 := k.MarshalBinary()
	b, err2 := o.MarshalBinary()
	return err1 == nil && err2 == nil && bytes.Equal(a, b)
}

// MarshalBinary returns MLDSA-PK || Trad-PK (RFC 10073 Section 4.1).
func (k *CompositePublicKey) MarshalBinary() ([]byte, error) {
	if k == nil {
		return nil, fmt.Errorf("composite: nil public key")
	}
	spec, ok := compositeSpecs[k.Alg]
	if !ok {
		return nil, fmt.Errorf("composite: unsupported algorithm %q", k.Alg)
	}
	if !spec.supported {
		return nil, fmt.Errorf("composite: %s is not implemented", k.Alg)
	}
	_, mldsaRaw, err := MLDSAPublicKeyInfo(k.MLDSA)
	if err != nil {
		return nil, fmt.Errorf("composite: ML-DSA public key: %w", err)
	}
	tradRaw, err := encodeTradPublicKey(spec, k.Trad)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(nil), mldsaRaw...), tradRaw...), nil
}

// CompositePrivateKey is an RFC 10073 Composite ML-DSA private key.
type CompositePrivateKey struct {
	Alg         string
	mldsaSeed   []byte
	mldsaSigner crypto.Signer
	tradSigner  crypto.Signer
}

// Algorithm returns the RFC 10073 algorithm name.
func (k *CompositePrivateKey) Algorithm() string { return k.Alg }

// Public returns the composite public key.
func (k *CompositePrivateKey) Public() crypto.PublicKey {
	if k == nil || k.mldsaSigner == nil || k.tradSigner == nil {
		return nil
	}
	return &CompositePublicKey{
		Alg:   k.Alg,
		MLDSA: k.mldsaSigner.Public(),
		Trad:  k.tradSigner.Public(),
	}
}

// Seed returns a copy of the 32-byte ML-DSA seed if it is retained.
func (k *CompositePrivateKey) Seed() []byte {
	if k == nil || len(k.mldsaSeed) == 0 {
		return nil
	}
	return append([]byte(nil), k.mldsaSeed...)
}

// Sign implements crypto.Signer.  opts.HashFunc() must be zero (the input is
// the full message, like Ed25519 and ML-DSA).  The application context is
// empty; use SignWithContext to bind a context.
func (k *CompositePrivateKey) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.Hash(0) {
		return nil, fmt.Errorf("composite: %s cannot sign a pre-hashed message", k.Alg)
	}
	return k.SignWithContext(r, msg, nil)
}

// SignWithContext signs msg with the composite scheme and application
// context ctx.  The per-algorithm label is passed to ML-DSA as its context.
func (k *CompositePrivateKey) SignWithContext(r io.Reader, msg, ctx []byte) ([]byte, error) {
	if k == nil || k.mldsaSigner == nil || k.tradSigner == nil {
		return nil, fmt.Errorf("composite: nil private key")
	}
	spec, ok := compositeSpecs[k.Alg]
	if !ok {
		return nil, fmt.Errorf("composite: unsupported algorithm %q", k.Alg)
	}
	if !spec.supported {
		return nil, fmt.Errorf("composite: %s is not implemented", k.Alg)
	}
	mprime, err := compositeMessageRepresentative(spec, msg, ctx)
	if err != nil {
		return nil, err
	}
	mldsaSig, err := MLDSASignWithContext(spec.mldsa, k.mldsaSigner, mprime, []byte(spec.label))
	if err != nil {
		return nil, fmt.Errorf("composite: ML-DSA component sign: %w", err)
	}
	if r == nil {
		r = rand.Reader
	}
	tradSig, err := compositeTradSign(r, spec, k.tradSigner, mprime)
	if err != nil {
		return nil, fmt.Errorf("composite: traditional component sign: %w", err)
	}
	return append(append([]byte(nil), mldsaSig...), tradSig...), nil
}

// NewCompositeMLDSAKey builds a composite private key from existing
// component private keys.  The component algorithms must match name.
func NewCompositeMLDSAKey(name string, mldsaSigner, tradSigner crypto.Signer) (*CompositePrivateKey, error) {
	spec, ok := compositeSpecs[name]
	if !ok {
		return nil, fmt.Errorf("composite: unsupported algorithm %q", name)
	}
	if !spec.supported {
		return nil, fmt.Errorf("composite: %s is not implemented", name)
	}
	if mldsaSigner == nil || tradSigner == nil {
		return nil, fmt.Errorf("composite: component signers required")
	}
	sk, ok := mldsaSigner.(sign.PrivateKey)
	if !ok || sk.Scheme().Name() != spec.mldsa {
		return nil, fmt.Errorf("composite: ML-DSA signer must be %s", spec.mldsa)
	}
	if err := validateTradPrivateKey(spec, tradSigner); err != nil {
		return nil, err
	}
	var seed []byte
	if seeded, ok := mldsaSigner.(interface{ Seed() []byte }); ok {
		if s := seeded.Seed(); len(s) == 32 {
			seed = append([]byte(nil), s...)
		}
	}
	return &CompositePrivateKey{Alg: name, mldsaSeed: seed, mldsaSigner: mldsaSigner, tradSigner: tradSigner}, nil
}

// GenerateCompositeMLDSAKey generates a fresh key pair for name.
func GenerateCompositeMLDSAKey(name string) (*CompositePrivateKey, error) {
	spec, ok := compositeSpecs[name]
	if !ok {
		return nil, fmt.Errorf("composite: unsupported algorithm %q", name)
	}
	if !spec.supported {
		return nil, fmt.Errorf("composite: %s is not implemented", name)
	}
	seed := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return nil, fmt.Errorf("composite: generate ML-DSA seed: %w", err)
	}
	mldsaSigner, err := MLDSANewKeyFromSeed(spec.mldsa, seed)
	if err != nil {
		return nil, err
	}
	var tradSigner crypto.Signer
	switch spec.trad {
	case "RSA-PSS", "RSA-PKCS15":
		k, err := rsa.GenerateKey(rand.Reader, spec.rsaBits)
		if err != nil {
			return nil, fmt.Errorf("composite: generate RSA key: %w", err)
		}
		tradSigner = k
	case "ECDSA":
		k, err := ecdsa.GenerateKey(spec.ecdsaCurve, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("composite: generate ECDSA key: %w", err)
		}
		tradSigner = k
	case "Ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("composite: generate Ed25519 key: %w", err)
		}
		tradSigner = k
	case "Ed448":
		_, k, err := ed448.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("composite: generate Ed448 key: %w", err)
		}
		tradSigner = k
	default:
		return nil, fmt.Errorf("composite: unsupported traditional algorithm %q", spec.trad)
	}
	return &CompositePrivateKey{Alg: name, mldsaSeed: seed, mldsaSigner: mldsaSigner, tradSigner: tradSigner}, nil
}

// ParseCompositeMLDSAPublicKey parses the raw MLDSA-PK || Trad-PK encoding.
func ParseCompositeMLDSAPublicKey(name string, raw []byte) (*CompositePublicKey, error) {
	spec, ok := compositeSpecs[name]
	if !ok {
		return nil, fmt.Errorf("composite: unsupported algorithm %q", name)
	}
	if !spec.supported {
		return nil, fmt.Errorf("composite: %s is not implemented", name)
	}
	mldsaSize := mldsaSchemes[spec.mldsa].PublicKeySize()
	if len(raw) <= mldsaSize {
		return nil, fmt.Errorf("composite: public key too short (%d bytes)", len(raw))
	}
	mldsaPub, err := ParseMLDSAPublicKey(spec.mldsa, raw[:mldsaSize])
	if err != nil {
		return nil, err
	}
	tradPub, err := parseTradPublicKey(spec, raw[mldsaSize:])
	if err != nil {
		return nil, err
	}
	return &CompositePublicKey{Alg: name, MLDSA: mldsaPub, Trad: tradPub}, nil
}

// CompositeMLDSASign signs msg with key and the empty application context.
func CompositeMLDSASign(key *CompositePrivateKey, msg []byte) ([]byte, error) {
	return key.SignWithContext(nil, msg, nil)
}

// CompositeMLDSASignWithContext signs msg with key and application context ctx.
func CompositeMLDSASignWithContext(key *CompositePrivateKey, msg, ctx []byte) ([]byte, error) {
	return key.SignWithContext(nil, msg, ctx)
}

// CompositeMLDSAVerify verifies a Composite ML-DSA signature with the empty
// application context.
func CompositeMLDSAVerify(pub crypto.PublicKey, msg, sig []byte) error {
	return CompositeMLDSAVerifyWithContext(pub, msg, sig, nil)
}

// CompositeMLDSAVerifyWithContext verifies a Composite ML-DSA signature.
// Both component signatures must verify.
func CompositeMLDSAVerifyWithContext(pub crypto.PublicKey, msg, sig, ctx []byte) error {
	k, ok := pub.(*CompositePublicKey)
	if !ok {
		return fmt.Errorf("composite: requires *CompositePublicKey, got %T", pub)
	}
	spec, ok := compositeSpecs[k.Alg]
	if !ok {
		return fmt.Errorf("composite: unsupported algorithm %q", k.Alg)
	}
	if !spec.supported {
		return fmt.Errorf("composite: %s is not implemented", k.Alg)
	}
	mprime, err := compositeMessageRepresentative(spec, msg, ctx)
	if err != nil {
		return err
	}
	mldsaSigSize := mldsaSchemes[spec.mldsa].SignatureSize()
	if len(sig) <= mldsaSigSize {
		return fmt.Errorf("composite: signature too short (%d bytes)", len(sig))
	}
	mldsaSig := sig[:mldsaSigSize]
	tradSig := sig[mldsaSigSize:]
	if err := MLDSAVerifyWithContext(spec.mldsa, k.MLDSA, mprime, mldsaSig, []byte(spec.label)); err != nil {
		return fmt.Errorf("composite: ML-DSA component: %w", err)
	}
	if err := compositeTradVerify(spec, k.Trad, mprime, tradSig); err != nil {
		return fmt.Errorf("composite: traditional component: %w", err)
	}
	return nil
}

// MarshalCompositeMLDSAPublicKeySPKI encodes a Composite ML-DSA public key
// as a DER SubjectPublicKeyInfo with absent AlgorithmIdentifier parameters.
func MarshalCompositeMLDSAPublicKeySPKI(pub crypto.PublicKey) ([]byte, error) {
	k, ok := pub.(*CompositePublicKey)
	if !ok {
		return nil, fmt.Errorf("composite: requires *CompositePublicKey, got %T", pub)
	}
	spec, ok := compositeSpecs[k.Alg]
	if !ok {
		return nil, fmt.Errorf("composite: unsupported algorithm %q", k.Alg)
	}
	raw, err := k.MarshalBinary()
	if err != nil {
		return nil, err
	}
	der, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: algorithmIdentifierNoParams{Algorithm: spec.oid},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
	})
	if err != nil {
		return nil, fmt.Errorf("composite: marshal SPKI: %w", err)
	}
	return der, nil
}

// ParseCompositeMLDSAPublicKeySPKI parses a DER SubjectPublicKeyInfo carrying
// a Composite ML-DSA public key.  AlgorithmIdentifier parameters must be absent.
func ParseCompositeMLDSAPublicKeySPKI(spkiDER []byte) (*CompositePublicKey, error) {
	oid, raw, err := parseSPKIWithoutParams(spkiDER)
	if err != nil {
		return nil, err
	}
	name, ok := CompositeMLDSANameFromOID(oid)
	if !ok {
		return nil, fmt.Errorf("composite: SPKI algorithm %v is not a Composite ML-DSA OID", oid)
	}
	return ParseCompositeMLDSAPublicKey(name, raw)
}

// MarshalBinary returns mldsaSeed || tradSK (RFC 10073 Section 4.2) when the
// ML-DSA seed is retained.
func (k *CompositePrivateKey) MarshalBinary() ([]byte, error) {
	if k == nil || len(k.mldsaSeed) != 32 {
		return nil, fmt.Errorf("composite: private key does not retain its ML-DSA seed")
	}
	spec, ok := compositeSpecs[k.Alg]
	if !ok || !spec.supported {
		return nil, fmt.Errorf("composite: unsupported algorithm %q", k.Alg)
	}
	tradRaw, err := encodeTradPrivateKey(spec, k.tradSigner)
	if err != nil {
		return nil, err
	}
	return append(append([]byte(nil), k.mldsaSeed...), tradRaw...), nil
}

// ParseCompositePrivateKey parses an RFC 10073 private key encoding
// (mldsaSeed || tradSK).
func ParseCompositePrivateKey(name string, raw []byte) (*CompositePrivateKey, error) {
	spec, ok := compositeSpecs[name]
	if !ok {
		return nil, fmt.Errorf("composite: unsupported algorithm %q", name)
	}
	if !spec.supported {
		return nil, fmt.Errorf("composite: %s is not implemented", name)
	}
	if len(raw) <= 32 {
		return nil, fmt.Errorf("composite: private key too short (%d bytes)", len(raw))
	}
	seed := append([]byte(nil), raw[:32]...)
	mldsaSigner, err := MLDSANewKeyFromSeed(spec.mldsa, seed)
	if err != nil {
		return nil, err
	}
	tradSigner, err := parseTradPrivateKey(spec, raw[32:])
	if err != nil {
		return nil, err
	}
	return &CompositePrivateKey{Alg: name, mldsaSeed: seed, mldsaSigner: mldsaSigner, tradSigner: tradSigner}, nil
}

func compositeMessageRepresentative(spec compositeSpec, msg, ctx []byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, fmt.Errorf("composite: context length %d exceeds 255", len(ctx))
	}
	var ph []byte
	switch spec.ph {
	case "SHA256":
		d := sha256.Sum256(msg)
		ph = d[:]
	case "SHA384":
		d := sha512.Sum384(msg)
		ph = d[:]
	case "SHA512":
		d := sha512.Sum512(msg)
		ph = d[:]
	case "SHAKE256":
		ph = sha3.SumSHAKE256(msg, 64)
	default:
		return nil, fmt.Errorf("composite: unsupported pre-hash %q", spec.ph)
	}
	out := make([]byte, 0, len(compositePrefix)+len(spec.label)+1+len(ctx)+len(ph))
	out = append(out, compositePrefix...)
	out = append(out, spec.label...)
	out = append(out, byte(len(ctx)))
	out = append(out, ctx...)
	out = append(out, ph...)
	return out, nil
}

func hashForComposite(h crypto.Hash, msg []byte) ([]byte, error) {
	switch h {
	case crypto.SHA256:
		d := sha256.Sum256(msg)
		return d[:], nil
	case crypto.SHA384:
		d := sha512.Sum384(msg)
		return d[:], nil
	case crypto.SHA512:
		d := sha512.Sum512(msg)
		return d[:], nil
	default:
		return nil, fmt.Errorf("composite: unsupported hash %v", h)
	}
}

func compositeTradSign(r io.Reader, spec compositeSpec, signer crypto.Signer, mprime []byte) ([]byte, error) {
	switch spec.trad {
	case "RSA-PSS":
		priv, ok := signer.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s requires *rsa.PrivateKey, got %T", spec.name, signer)
		}
		if priv.N.BitLen() != spec.rsaBits {
			return nil, fmt.Errorf("%s requires RSA %d-bit key, got %d", spec.name, spec.rsaBits, priv.N.BitLen())
		}
		digest, err := hashForComposite(spec.pssHash, mprime)
		if err != nil {
			return nil, err
		}
		return rsa.SignPSS(r, priv, spec.pssHash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: spec.pssHash})
	case "RSA-PKCS15":
		priv, ok := signer.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s requires *rsa.PrivateKey, got %T", spec.name, signer)
		}
		if priv.N.BitLen() != spec.rsaBits {
			return nil, fmt.Errorf("%s requires RSA %d-bit key, got %d", spec.name, spec.rsaBits, priv.N.BitLen())
		}
		digest, err := hashForComposite(spec.pkcs1Hash, mprime)
		if err != nil {
			return nil, err
		}
		return rsa.SignPKCS1v15(r, priv, spec.pkcs1Hash, digest)
	case "ECDSA":
		priv, ok := signer.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s requires *ecdsa.PrivateKey, got %T", spec.name, signer)
		}
		if priv.Curve != spec.ecdsaCurve {
			return nil, fmt.Errorf("%s requires curve %s", spec.name, spec.ecdsaCurve.Params().Name)
		}
		digest, err := hashForComposite(spec.ecdsaHash, mprime)
		if err != nil {
			return nil, err
		}
		return ecdsa.SignASN1(r, priv, digest)
	case "Ed25519":
		priv, ok := signer.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s requires ed25519.PrivateKey, got %T", spec.name, signer)
		}
		return ed25519.Sign(priv, mprime), nil
	case "Ed448":
		priv, ok := signer.(ed448.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%s requires ed448.PrivateKey, got %T", spec.name, signer)
		}
		return ed448.Sign(priv, mprime, ""), nil
	default:
		return nil, fmt.Errorf("composite: unsupported traditional algorithm %q", spec.trad)
	}
}

func compositeTradVerify(spec compositeSpec, pub crypto.PublicKey, mprime, sig []byte) error {
	switch spec.trad {
	case "RSA-PSS":
		pk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%s requires *rsa.PublicKey, got %T", spec.name, pub)
		}
		if pk.N.BitLen() != spec.rsaBits {
			return fmt.Errorf("%s requires RSA %d-bit key, got %d", spec.name, spec.rsaBits, pk.N.BitLen())
		}
		digest, err := hashForComposite(spec.pssHash, mprime)
		if err != nil {
			return err
		}
		return rsa.VerifyPSS(pk, spec.pssHash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: spec.pssHash})
	case "RSA-PKCS15":
		pk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("%s requires *rsa.PublicKey, got %T", spec.name, pub)
		}
		if pk.N.BitLen() != spec.rsaBits {
			return fmt.Errorf("%s requires RSA %d-bit key, got %d", spec.name, spec.rsaBits, pk.N.BitLen())
		}
		digest, err := hashForComposite(spec.pkcs1Hash, mprime)
		if err != nil {
			return err
		}
		return rsa.VerifyPKCS1v15(pk, spec.pkcs1Hash, digest, sig)
	case "ECDSA":
		pk, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("%s requires *ecdsa.PublicKey, got %T", spec.name, pub)
		}
		if pk.Curve != spec.ecdsaCurve {
			return fmt.Errorf("%s requires curve %s", spec.name, spec.ecdsaCurve.Params().Name)
		}
		digest, err := hashForComposite(spec.ecdsaHash, mprime)
		if err != nil {
			return err
		}
		if !ecdsa.VerifyASN1(pk, digest, sig) {
			return fmt.Errorf("%s ECDSA signature verification failed", spec.name)
		}
		return nil
	case "Ed25519":
		pk, ok := pub.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("%s requires ed25519.PublicKey, got %T", spec.name, pub)
		}
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pk, mprime, sig) {
			return fmt.Errorf("%s Ed25519 signature verification failed", spec.name)
		}
		return nil
	case "Ed448":
		pk, ok := pub.(ed448.PublicKey)
		if !ok {
			return fmt.Errorf("%s requires ed448.PublicKey, got %T", spec.name, pub)
		}
		if len(sig) != ed448.SignatureSize || !ed448.Verify(pk, mprime, sig, "") {
			return fmt.Errorf("%s Ed448 signature verification failed", spec.name)
		}
		return nil
	default:
		return fmt.Errorf("composite: unsupported traditional algorithm %q", spec.trad)
	}
}

func validateTradPrivateKey(spec compositeSpec, signer crypto.Signer) error {
	switch spec.trad {
	case "RSA-PSS", "RSA-PKCS15":
		k, ok := signer.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("composite: %s requires *rsa.PrivateKey, got %T", spec.name, signer)
		}
		if k.N.BitLen() != spec.rsaBits {
			return fmt.Errorf("composite: %s requires RSA %d-bit key, got %d", spec.name, spec.rsaBits, k.N.BitLen())
		}
		return nil
	case "ECDSA":
		k, ok := signer.(*ecdsa.PrivateKey)
		if !ok {
			return fmt.Errorf("composite: %s requires *ecdsa.PrivateKey, got %T", spec.name, signer)
		}
		if k.Curve != spec.ecdsaCurve {
			return fmt.Errorf("composite: %s requires curve %s", spec.name, spec.ecdsaCurve.Params().Name)
		}
		return nil
	case "Ed25519":
		if _, ok := signer.(ed25519.PrivateKey); !ok {
			return fmt.Errorf("composite: %s requires ed25519.PrivateKey, got %T", spec.name, signer)
		}
		return nil
	case "Ed448":
		if _, ok := signer.(ed448.PrivateKey); !ok {
			return fmt.Errorf("composite: %s requires ed448.PrivateKey, got %T", spec.name, signer)
		}
		return nil
	default:
		return fmt.Errorf("composite: unsupported traditional algorithm %q", spec.trad)
	}
}

func encodeTradPublicKey(spec compositeSpec, pub crypto.PublicKey) ([]byte, error) {
	switch spec.trad {
	case "RSA-PSS", "RSA-PKCS15":
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("composite: %s requires *rsa.PublicKey, got %T", spec.name, pub)
		}
		if k.N.BitLen() != spec.rsaBits {
			return nil, fmt.Errorf("composite: %s requires RSA %d-bit key, got %d", spec.name, spec.rsaBits, k.N.BitLen())
		}
		return x509.MarshalPKCS1PublicKey(k), nil
	case "ECDSA":
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("composite: %s requires *ecdsa.PublicKey, got %T", spec.name, pub)
		}
		if k.Curve != spec.ecdsaCurve {
			return nil, fmt.Errorf("composite: %s requires curve %s", spec.name, spec.ecdsaCurve.Params().Name)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 1+2*size)
		out[0] = 4
		k.X.FillBytes(out[1 : 1+size])
		k.Y.FillBytes(out[1+size:])
		return out, nil
	case "Ed25519":
		k, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("composite: %s requires ed25519.PublicKey, got %T", spec.name, pub)
		}
		if len(k) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("composite: %s Ed25519 public key length %d", spec.name, len(k))
		}
		return append([]byte(nil), k...), nil
	case "Ed448":
		k, ok := pub.(ed448.PublicKey)
		if !ok {
			return nil, fmt.Errorf("composite: %s requires ed448.PublicKey, got %T", spec.name, pub)
		}
		if len(k) != ed448.PublicKeySize {
			return nil, fmt.Errorf("composite: %s Ed448 public key length %d", spec.name, len(k))
		}
		return append([]byte(nil), k...), nil
	default:
		return nil, fmt.Errorf("composite: unsupported traditional algorithm %q", spec.trad)
	}
}

func parseTradPublicKey(spec compositeSpec, raw []byte) (crypto.PublicKey, error) {
	switch spec.trad {
	case "RSA-PSS", "RSA-PKCS15":
		k, err := x509.ParsePKCS1PublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("composite: parse RSA public key: %w", err)
		}
		if k.N.BitLen() != spec.rsaBits {
			return nil, fmt.Errorf("composite: %s requires RSA %d-bit key, got %d", spec.name, spec.rsaBits, k.N.BitLen())
		}
		return k, nil
	case "ECDSA":
		k, err := ecdsa.ParseUncompressedPublicKey(spec.ecdsaCurve, raw)
		if err != nil {
			return nil, fmt.Errorf("composite: parse ECDSA public key: %w", err)
		}
		return k, nil
	case "Ed25519":
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("composite: %s Ed25519 public key length %d", spec.name, len(raw))
		}
		return ed25519.PublicKey(append([]byte(nil), raw...)), nil
	case "Ed448":
		if len(raw) != ed448.PublicKeySize {
			return nil, fmt.Errorf("composite: %s Ed448 public key length %d", spec.name, len(raw))
		}
		return ed448.PublicKey(append([]byte(nil), raw...)), nil
	default:
		return nil, fmt.Errorf("composite: unsupported traditional algorithm %q", spec.trad)
	}
}

func encodeTradPrivateKey(spec compositeSpec, signer crypto.Signer) ([]byte, error) {
	switch spec.trad {
	case "RSA-PSS", "RSA-PKCS15":
		k, ok := signer.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("composite: %s requires *rsa.PrivateKey, got %T", spec.name, signer)
		}
		if k.N.BitLen() != spec.rsaBits {
			return nil, fmt.Errorf("composite: %s requires RSA %d-bit key, got %d", spec.name, spec.rsaBits, k.N.BitLen())
		}
		return x509.MarshalPKCS1PrivateKey(k), nil
	case "ECDSA":
		k, ok := signer.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("composite: %s requires *ecdsa.PrivateKey, got %T", spec.name, signer)
		}
		if k.Curve != spec.ecdsaCurve {
			return nil, fmt.Errorf("composite: %s requires curve %s", spec.name, spec.ecdsaCurve.Params().Name)
		}
		oid, ok := ecdsaCurveOID(k.Curve)
		if !ok {
			return nil, fmt.Errorf("composite: unsupported ECDSA curve")
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		priv := make([]byte, size)
		k.D.FillBytes(priv)
		return asn1.Marshal(ecPrivateKeyNoPublic{
			Version:       1,
			PrivateKey:    priv,
			NamedCurveOID: oid,
		})
	case "Ed25519":
		k, ok := signer.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("composite: %s requires ed25519.PrivateKey, got %T", spec.name, signer)
		}
		return append([]byte(nil), k.Seed()...), nil
	case "Ed448":
		k, ok := signer.(ed448.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("composite: %s requires ed448.PrivateKey, got %T", spec.name, signer)
		}
		return append([]byte(nil), k.Seed()...), nil
	default:
		return nil, fmt.Errorf("composite: unsupported traditional algorithm %q", spec.trad)
	}
}

func parseTradPrivateKey(spec compositeSpec, raw []byte) (crypto.Signer, error) {
	switch spec.trad {
	case "RSA-PSS", "RSA-PKCS15":
		k, err := x509.ParsePKCS1PrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("composite: parse RSA private key: %w", err)
		}
		if k.N.BitLen() != spec.rsaBits {
			return nil, fmt.Errorf("composite: %s requires RSA %d-bit key, got %d", spec.name, spec.rsaBits, k.N.BitLen())
		}
		return k, nil
	case "ECDSA":
		var pk ecPrivateKeyNoPublic
		rest, err := asn1.Unmarshal(raw, &pk)
		if err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("composite: parse ECDSA private key: %v", err)
		}
		curve, ok := ecdsaCurveByOID(pk.NamedCurveOID)
		if !ok || curve != spec.ecdsaCurve {
			return nil, fmt.Errorf("composite: %s requires curve %s", spec.name, spec.ecdsaCurve.Params().Name)
		}
		d := new(big.Int).SetBytes(pk.PrivateKey)
		x, y := curve.ScalarBaseMult(pk.PrivateKey)
		return &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y},
			D:         d,
		}, nil
	case "Ed25519":
		if len(raw) != ed25519.SeedSize {
			return nil, fmt.Errorf("composite: %s Ed25519 seed length %d", spec.name, len(raw))
		}
		return ed25519.NewKeyFromSeed(raw), nil
	case "Ed448":
		if len(raw) != ed448.SeedSize {
			return nil, fmt.Errorf("composite: %s Ed448 seed length %d", spec.name, len(raw))
		}
		return ed448.NewKeyFromSeed(raw), nil
	default:
		return nil, fmt.Errorf("composite: unsupported traditional algorithm %q", spec.trad)
	}
}

type ecPrivateKeyNoPublic struct {
	Version       int
	PrivateKey    []byte
	NamedCurveOID asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
}

func ecdsaCurveOID(curve elliptic.Curve) (asn1.ObjectIdentifier, bool) {
	switch curve {
	case elliptic.P256():
		return asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}, true
	case elliptic.P384():
		return asn1.ObjectIdentifier{1, 3, 132, 0, 34}, true
	case elliptic.P521():
		return asn1.ObjectIdentifier{1, 3, 132, 0, 35}, true
	default:
		return nil, false
	}
}

func ecdsaCurveByOID(oid asn1.ObjectIdentifier) (elliptic.Curve, bool) {
	switch oid.String() {
	case "1.2.840.10045.3.1.7":
		return elliptic.P256(), true
	case "1.3.132.0.34":
		return elliptic.P384(), true
	case "1.3.132.0.35":
		return elliptic.P521(), true
	default:
		return nil, false
	}
}

func parseSPKIWithoutParams(spkiDER []byte) (asn1.ObjectIdentifier, []byte, error) {
	var spki struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		PublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(spkiDER, &spki)
	if err != nil {
		return nil, nil, fmt.Errorf("spki: parse: %w", err)
	}
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("spki: %d trailing bytes", len(rest))
	}
	if rawValuePresent(spki.Algorithm.Parameters) {
		return nil, nil, fmt.Errorf("spki: AlgorithmIdentifier parameters must be absent")
	}
	if spki.PublicKey.BitLength != len(spki.PublicKey.Bytes)*8 {
		return nil, nil, fmt.Errorf("spki: public key has non-octet-aligned bits")
	}
	return spki.Algorithm.Algorithm, spki.PublicKey.Bytes, nil
}
