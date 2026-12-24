// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestVerifyPQCSignatureAndCertificateHelpers(t *testing.T) {
	// ML-DSA
	mlKey, err := MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("delegation auth tbs")
	mlSig, err := MLDSASign("ML-DSA-65", mlKey, msg)
	if err != nil {
		t.Fatal(err)
	}
	mlAI := AlgorithmIdentifier{Algorithm: OIDSigMLDSA65}
	handled, err := VerifyPQCSignature(mlAI, msg, mlSig, mlKey.Public())
	if !handled || err != nil {
		t.Fatalf("ML-DSA VerifyPQCSignature = %v,%v", handled, err)
	}
	if handled, err := VerifyPQCSignature(mlAI, []byte("other"), mlSig, mlKey.Public()); !handled || err == nil {
		t.Fatal("tampered ML-DSA message accepted")
	}
	badMLAI := AlgorithmIdentifier{Algorithm: OIDSigMLDSA65, Parameters: asn1.NullRawValue}
	if handled, err := VerifyPQCSignature(badMLAI, msg, mlSig, mlKey.Public()); !handled || err == nil {
		t.Fatal("ML-DSA algorithm with parameters accepted")
	}

	// Composite ML-DSA
	compKey, err := GenerateCompositeMLDSAKey("id-MLDSA44-Ed25519-SHA512")
	if err != nil {
		t.Fatal(err)
	}
	compSig, err := CompositeMLDSASign(compKey, msg)
	if err != nil {
		t.Fatal(err)
	}
	compAI := AlgorithmIdentifier{Algorithm: OIDCompMLDSA44Ed25519SHA512}
	if handled, err := VerifyPQCSignature(compAI, msg, compSig, compKey.Public()); !handled || err != nil {
		t.Fatalf("Composite VerifyPQCSignature = %v,%v", handled, err)
	}
	if handled, err := VerifyPQCSignature(compAI, []byte("other"), compSig, compKey.Public()); !handled || err == nil {
		t.Fatal("tampered Composite message accepted")
	}

	// Classical OIDs are not handled by the PQC helper.
	if handled, _ := VerifyPQCSignature(AlgorithmIdentifier{Algorithm: OIDSigECDSAWithSHA256}, msg, mlSig, mlKey.Public()); handled {
		t.Fatal("classical OID reported as PQC")
	}

	// Certificate helpers decode PQC SPKI when PublicKey is nil.
	mlSPKI, err := MarshalMLDSAPublicKeySPKI(mlKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	mlCert := &x509.Certificate{RawSubjectPublicKeyInfo: mlSPKI}
	mlPub, err := CertificatePublicKey(mlCert)
	if err != nil {
		t.Fatal(err)
	}
	if err := MLDSAVerify("ML-DSA-65", mlPub, msg, mlSig); err != nil {
		t.Fatalf("CertificatePublicKey ML-DSA: %v", err)
	}
	gotSPKI, err := SPKIDER(mlCert)
	if err != nil || string(gotSPKI) != string(mlSPKI) {
		t.Fatalf("SPKIDER mismatch: %v", err)
	}

	compSPKI, err := MarshalCompositeMLDSAPublicKeySPKI(compKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	compCert := &x509.Certificate{RawSubjectPublicKeyInfo: compSPKI}
	compPub, err := CertificatePublicKey(compCert)
	if err != nil {
		t.Fatal(err)
	}
	if err := CompositeMLDSAVerify(compPub, msg, compSig); err != nil {
		t.Fatalf("CertificatePublicKey Composite: %v", err)
	}
}
