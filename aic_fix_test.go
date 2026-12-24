// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestValidateDelegationDepthControl(t *testing.T) {
	base := func(v DelegationDepthControl) *AIC {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return &AIC{
			Extensions: []ExtField{{ExtnID: OIDDelegationDepthControl, Critical: true, ExtnValue: der}},
		}
	}
	if err := ValidateDelegationDepthControl(base(DelegationDepthControl{ChainDepth: 0, MaxDepth: 0})); err != nil {
		t.Fatalf("single-level depth control rejected: %v", err)
	}
	if err := ValidateDelegationDepthControl(base(DelegationDepthControl{ChainDepth: 1, MaxDepth: 1})); err == nil {
		t.Fatal("chainDepth=1 accepted")
	} else if !strings.Contains(err.Error(), "single-level") {
		t.Fatalf("chainDepth=1 error = %v", err)
	}
	bad := &AIC{Extensions: []ExtField{{ExtnID: OIDDelegationDepthControl, ExtnValue: []byte{0x30}}}}
	if err := ValidateDelegationDepthControl(bad); err == nil {
		t.Fatal("malformed depth extension accepted")
	}
}

func TestValidateCertificatePolicy(t *testing.T) {
	// Classical self-signed certificate must be rejected by RequirePQC.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "classical"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateCertificatePolicy(classical, AlgorithmPolicy{}); err != nil {
		t.Fatalf("no policy rejected classical cert: %v", err)
	}
	if err := ValidateCertificatePolicy(classical, AlgorithmPolicy{RequirePQC: true}); err == nil {
		t.Fatal("RequirePQC accepted classical certificate")
	}

	// Pure ML-DSA certificate (outer signature and subject key) is accepted.
	caKey, _ := MLDSAGenerateKey("ML-DSA-65")
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pqc"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	pqcDER, err := CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create PQC certificate: %v", err)
	}
	pqcCert, err := x509.ParseCertificate(pqcDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateCertificatePolicy(pqcCert, AlgorithmPolicy{RequirePQC: true}); err != nil {
		t.Fatalf("RequirePQC rejected ML-DSA certificate: %v", err)
	}
}

func TestValidateSPIFFEAgentIDMapping(t *testing.T) {
	const uri = "spiffe://example.org/agent/worker-1"
	if err := ValidateSPIFFEAgentIDMapping(uri, "worker-1"); err != nil {
		t.Fatalf("matching clean mapping rejected: %v", err)
	}
	if err := ValidateSPIFFEAgentIDMapping(uri, uri); err != nil {
		t.Fatalf("legacy full-URI mapping rejected: %v", err)
	}
	if err := ValidateSPIFFEAgentIDMapping(uri, "worker-2"); err == nil {
		t.Fatal("mismatched agentId accepted")
	}
	if err := ValidateSPIFFEAgentIDMapping("spiffe://example.org/agent/", "agent"); err == nil {
		t.Fatal("empty final path segment accepted")
	}
}
