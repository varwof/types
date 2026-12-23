// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"encoding/asn1"
	"testing"
)

func TestValidateAICPolicy(t *testing.T) {
	classical := &AIC{DelegationAuthorization: DelegationAuthorization{
		SignatureAlgorithm: AlgorithmIdentifier{Algorithm: OIDSigECDSAWithSHA256},
	}}
	mldsa := &AIC{DelegationAuthorization: DelegationAuthorization{
		SignatureAlgorithm: AlgorithmIdentifier{Algorithm: OIDSigMLDSA65},
	}}
	comp := &AIC{DelegationAuthorization: DelegationAuthorization{
		SignatureAlgorithm: AlgorithmIdentifier{Algorithm: OIDCompMLDSA44Ed25519SHA512},
	}}
	if err := ValidateAICPolicy(classical, AlgorithmPolicy{}); err != nil {
		t.Fatalf("classical without policy: %v", err)
	}
	if err := ValidateAICPolicy(classical, AlgorithmPolicy{RequirePQC: true}); err == nil {
		t.Fatal("RequirePQC accepted classical ECDSA signature")
	}
	for _, aic := range []*AIC{mldsa, comp} {
		if err := ValidateAICPolicy(aic, AlgorithmPolicy{RequirePQC: true}); err != nil {
			t.Errorf("RequirePQC rejected PQC AIC: %v", err)
		}
	}
	if !IsPQCSignatureOID(OIDSigMLDSA44) || !IsPQCSignatureOID(OIDCompMLDSA65ECDSAP256SHA512) {
		t.Fatal("PQC OID classification failed")
	}
	if IsPQCSignatureOID(OIDSigECDSAWithSHA256) || IsPQCSignatureOID(asn1.ObjectIdentifier{1, 3, 101, 112}) {
		t.Fatal("classical OID classified as PQC")
	}
}
