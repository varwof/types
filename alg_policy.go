// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
)

// AlgorithmPolicy captures deployment-side signature algorithm policy for
// AIC validation.  A zero value imposes no extra restriction.
type AlgorithmPolicy struct {
	// RequirePQC enforces the AIC -03 pqc-required profile: every signature
	// and subject key on the authorization path must be pure ML-DSA or
	// Composite ML-DSA (downgrade protection).
	RequirePQC bool
}

// IsPQCSignatureOID reports whether oid is a pure ML-DSA or Composite
// ML-DSA signature algorithm OID.
func IsPQCSignatureOID(oid asn1.ObjectIdentifier) bool {
	return IsMLDSAOID(oid) || IsCompositeMLDSAOID(oid)
}

// IsPQCPublicKey reports whether pub is a pure ML-DSA (CIRCL) or
// Composite ML-DSA public key.
func IsPQCPublicKey(pub crypto.PublicKey) bool {
	if pub == nil {
		return false
	}
	if _, _, err := MLDSAPublicKeyInfo(pub); err == nil {
		return true
	}
	_, ok := pub.(*CompositePublicKey)
	return ok
}

// ValidateAICPolicy applies the DELEGATION-AUTHORIZATION signature part of the
// algorithm policy to a parsed AIC.  For the full pqc-required profile also
// call ValidateCertificatePolicy on the agent/principal certificates and
// chain certificates (or use ValidateAICPolicyWithCertificates).
func ValidateAICPolicy(aic *AIC, policy AlgorithmPolicy) error {
	if aic == nil {
		return fmt.Errorf("aic: nil")
	}
	if policy.RequirePQC && !IsPQCSignatureOID(aic.DelegationAuthorization.SignatureAlgorithm.Algorithm) {
		return fmt.Errorf("aic: deployment policy requires ML-DSA or Composite ML-DSA; delegationAuthorization uses %s",
			aic.DelegationAuthorization.SignatureAlgorithm.Algorithm)
	}
	return nil
}

// ValidateCertificatePolicy checks a certificate's outer signature algorithm
// and subject public key against the deployment algorithm policy.  With
// RequirePQC set, both must be pure ML-DSA or Composite ML-DSA.
func ValidateCertificatePolicy(cert *x509.Certificate, policy AlgorithmPolicy) error {
	if cert == nil {
		return fmt.Errorf("certificate: nil")
	}
	if !policy.RequirePQC {
		return nil
	}
	sigAlg, err := CertificateSignatureAlgorithm(cert)
	if err != nil {
		return fmt.Errorf("certificate policy: outer signature: %w", err)
	}
	if !IsPQCSignatureOID(sigAlg.Algorithm) {
		return fmt.Errorf("certificate policy: outer signature %s is not ML-DSA or Composite ML-DSA", sigAlg.Algorithm)
	}
	pub, err := CertificatePublicKey(cert)
	if err != nil {
		return fmt.Errorf("certificate policy: subject public key: %w", err)
	}
	if !IsPQCPublicKey(pub) {
		return fmt.Errorf("certificate policy: subject public key is not ML-DSA or Composite ML-DSA")
	}
	return nil
}

// ValidateAICPolicyWithCertificates enforces the full pqc-required profile:
// the DelegationAuthorization signature, and the outer signature and subject
// key of every certificate supplied on the authorization path.
func ValidateAICPolicyWithCertificates(aic *AIC, certs []*x509.Certificate, policy AlgorithmPolicy) error {
	if err := ValidateAICPolicy(aic, policy); err != nil {
		return err
	}
	for i, cert := range certs {
		if err := ValidateCertificatePolicy(cert, policy); err != nil {
			return fmt.Errorf("certificate[%d]: %w", i, err)
		}
	}
	return nil
}
