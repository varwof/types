// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"encoding/asn1"
	"fmt"
)

// AlgorithmPolicy captures deployment-side signature algorithm policy for
// AIC validation.  A zero value imposes no extra restriction.
type AlgorithmPolicy struct {
	// RequirePQC rejects classical-only DelegationAuthorization signatures
	// and requires a pure ML-DSA or Composite ML-DSA signature OID
	// (downgrade protection; see the AIC Post-Quantum Deployment Profile).
	RequirePQC bool
}

// IsPQCSignatureOID reports whether oid is a pure ML-DSA or Composite
// ML-DSA signature algorithm OID.
func IsPQCSignatureOID(oid asn1.ObjectIdentifier) bool {
	return IsMLDSAOID(oid) || IsCompositeMLDSAOID(oid)
}

// ValidateAICPolicy applies the deployment algorithm policy to a parsed AIC.
// It checks the DelegationAuthorization signature algorithm OID; callers
// remain responsible for verifying the certificate's subject key policy.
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
