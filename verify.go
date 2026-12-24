// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto"
	"crypto/x509"
	"fmt"
)

// CertificatePublicKey returns the certificate public key.  Go's crypto/x509
// does not yet parse ML-DSA or Composite ML-DSA SubjectPublicKeyInfo, so when
// PublicKey is nil the raw SPKI is decoded for those algorithms.
func CertificatePublicKey(cert *x509.Certificate) (crypto.PublicKey, error) {
	if cert == nil {
		return nil, fmt.Errorf("certificate: nil certificate")
	}
	if cert.PublicKey != nil {
		return cert.PublicKey, nil
	}
	if len(cert.RawSubjectPublicKeyInfo) == 0 {
		return nil, fmt.Errorf("certificate: no public key or SubjectPublicKeyInfo")
	}
	if pub, err := ParseMLDSAPublicKeySPKI(cert.RawSubjectPublicKeyInfo); err == nil {
		return pub, nil
	}
	if pub, err := ParseCompositeMLDSAPublicKeySPKI(cert.RawSubjectPublicKeyInfo); err == nil {
		return pub, nil
	}
	pub, err := x509.ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
	if err != nil {
		return nil, fmt.Errorf("certificate: parse SubjectPublicKeyInfo: %w", err)
	}
	return pub, nil
}

// SPKIDER returns the DER SubjectPublicKeyInfo of a certificate.  It prefers
// the raw bytes carried by the certificate so PQC SPKI values are preserved
// exactly.
func SPKIDER(cert *x509.Certificate) ([]byte, error) {
	if cert == nil {
		return nil, fmt.Errorf("certificate: nil certificate")
	}
	if len(cert.RawSubjectPublicKeyInfo) > 0 {
		return append([]byte(nil), cert.RawSubjectPublicKeyInfo...), nil
	}
	if cert.PublicKey == nil {
		return nil, fmt.Errorf("certificate: no public key or SubjectPublicKeyInfo")
	}
	der, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("certificate: marshal SubjectPublicKeyInfo: %w", err)
	}
	return der, nil
}

// MarshalPublicKeySPKI encodes a public key as DER SubjectPublicKeyInfo.
// It handles classical keys (crypto/x509) and the PQC ML-DSA and Composite
// ML-DSA keys that crypto/x509 does not know yet.
func MarshalPublicKeySPKI(pub crypto.PublicKey) ([]byte, error) {
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		return der, nil
	}
	if der, err := MarshalMLDSAPublicKeySPKI(pub); err == nil {
		return der, nil
	}
	if der, err := MarshalCompositeMLDSAPublicKeySPKI(pub); err == nil {
		return der, nil
	}
	return nil, fmt.Errorf("certificate: unsupported public key type %T", pub)
}

// VerifyPQCSignature verifies a DelegationAuthorization-style signature when
// alg is an ML-DSA (RFC 9881) or Composite ML-DSA (RFC 10073) OID.  It returns
// handled=false when alg is a classical algorithm so callers can dispatch to
// their existing classical verification path.
//
// The message passed to the post-quantum verifier is the raw TBS bytes; ML-DSA
// and Composite ML-DSA hash internally (Composite also applies its own
// pre-hash and signature label).
func VerifyPQCSignature(alg AlgorithmIdentifier, tbsDER, sig []byte, pub crypto.PublicKey) (handled bool, err error) {
	if name, ok := MLDSANameFromOID(alg.Algorithm); ok {
		if err := ValidateMLDSASignatureAlgorithm(alg); err != nil {
			return true, err
		}
		return true, MLDSAVerify(name, pub, tbsDER, sig)
	}
	if name, ok := CompositeMLDSANameFromOID(alg.Algorithm); ok {
		if err := ValidateCompositeMLDSASignatureAlgorithm(alg); err != nil {
			return true, err
		}
		if !CompositeMLDSASupported(name) {
			return true, fmt.Errorf("composite: %s is not implemented", name)
		}
		return true, CompositeMLDSAVerify(pub, tbsDER, sig)
	}
	return false, nil
}
