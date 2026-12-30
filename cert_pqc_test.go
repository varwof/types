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
	"testing"
	"time"
)

func TestPQCCertificateChainAndCreation(t *testing.T) {
	caKey, err := MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ml-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("CreateCertificate CA: %v", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	if !IsPQCCertificate(ca) {
		t.Fatal("CA not recognized as PQC")
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatalf("CreateCertificate leaf: %v", err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSignatureFrom(leaf, ca); err != nil {
		t.Fatalf("CheckSignatureFrom: %v", err)
	}
	chains, err := VerifyCertificateChain(leaf, nil, []*x509.Certificate{ca},
		[]x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, now)
	if err != nil || len(chains) != 1 || len(chains[0]) != 2 {
		t.Fatalf("VerifyCertificateChain: chains=%d err=%v", len(chains), err)
	}
	// Tamper the leaf signature: verification must fail.
	bad := *leaf
	badSig := append([]byte(nil), leaf.Signature...)
	badSig[0] ^= 1
	bad.Signature = badSig
	if err := CheckSignatureFrom(&bad, ca); err == nil {
		t.Fatal("tampered PQC certificate signature accepted")
	}
}

func TestPQCCertificateChainPathLenConstraint(t *testing.T) {
	rootKey, _ := MLDSAGenerateKey("ML-DSA-65")
	interKey, _ := MLDSAGenerateKey("ML-DSA-65")
	leafKey, _ := MLDSAGenerateKey("ML-DSA-65")
	now := time.Now()
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: "root-pathlen0"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	rootDER, err := CreateCertificate(rand.Reader, rootTmpl, rootTmpl, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	// Root has pathLen=0 but signs an intermediate: this chain must be rejected.
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(21), Subject: pkix.Name{CommonName: "inter-under-pathlen0"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign,
	}
	interDER, err := CreateCertificate(rand.Reader, interTmpl, root, interKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(interDER)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(22), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	leafDER, err := CreateCertificate(rand.Reader, leafTmpl, inter, leafKey.Public(), interKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	if _, err := VerifyCertificateChain(leaf, []*x509.Certificate{inter}, []*x509.Certificate{root}, nil, now); err == nil {
		t.Fatal("closed-off chain with pathLen=0 root accepted")
	}
}

func TestPQCCertificateChainRejectsUnknownCriticalExtension(t *testing.T) {
	caKey, _ := MLDSAGenerateKey("ML-DSA-65")
	leafKey, _ := MLDSAGenerateKey("ML-DSA-65")
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(30), Subject: pkix.Name{CommonName: "ca-crit"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(31), Subject: pkix.Name{CommonName: "leaf-crit"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 66257, 99, 99}, Critical: true, Value: []byte{0x05, 0x00}}},
	}
	leafDER, err := CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)
	if _, err := VerifyCertificateChain(leaf, nil, []*x509.Certificate{ca}, nil, now); err == nil {
		t.Fatal("PQC chain with unknown critical extension accepted")
	}
}

func TestPQCCertificateChainPolicy(t *testing.T) {
	caKey, _ := MLDSAGenerateKey("ML-DSA-65")
	leafKey, _ := MLDSAGenerateKey("ML-DSA-65")
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(50), Subject: pkix.Name{CommonName: "ca-policy"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, _ := CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	ca, _ := x509.ParseCertificate(caDER)
	policyOID, _ := x509.OIDFromInts([]uint64{1, 2, 3, 4})
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(51), Subject: pkix.Name{CommonName: "leaf-policy"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Policies: []x509.OID{policyOID},
	}
	leafDER, _ := CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	leaf, _ := x509.ParseCertificate(leafDER)
	if _, err := VerifyCertificateChain(leaf, nil, []*x509.Certificate{ca}, nil, now); err != nil {
		t.Fatalf("valid policy chain rejected: %v", err)
	}

	// Require explicit policy with a leaf that carries none must fail.
	ca2Tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(52), Subject: pkix.Name{CommonName: "ca-explicit-policy"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		// PolicyConstraints: requireExplicitPolicy = 0 (DER: SEQUENCE { [0] 0 })
		ExtraExtensions: []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 36}, Critical: true,
			Value: []byte{0x30, 0x03, 0x80, 0x01, 0x00},
		}},
	}
	ca2DER, _ := CreateCertificate(rand.Reader, ca2Tmpl, ca2Tmpl, caKey.Public(), caKey)
	ca2, _ := x509.ParseCertificate(ca2DER)
	leaf2Tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(53), Subject: pkix.Name{CommonName: "leaf-no-policy"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
	leaf2DER, _ := CreateCertificate(rand.Reader, leaf2Tmpl, ca2, leafKey.Public(), caKey)
	leaf2, _ := x509.ParseCertificate(leaf2DER)
	if _, err := VerifyCertificateChain(leaf2, nil, []*x509.Certificate{ca2}, nil, now); err == nil {
		t.Fatal("chain violating RequireExplicitPolicy accepted")
	}
}

func TestPQCCertificateChainNameConstraints(t *testing.T) {
	caKey, _ := MLDSAGenerateKey("ML-DSA-65")
	leafKey, _ := MLDSAGenerateKey("ML-DSA-65")
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(40), Subject: pkix.Name{CommonName: "ca-nc"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		ExcludedDNSDomains:          []string{"blocked.example"},
		PermittedDNSDomainsCritical: true,
	}
	caDER, _ := CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(41), Subject: pkix.Name{CommonName: "leaf-nc"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: []string{"evil.blocked.example"},
	}
	leafDER, _ := CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	leaf, _ := x509.ParseCertificate(leafDER)
	if _, err := VerifyCertificateChain(leaf, nil, []*x509.Certificate{ca}, nil, now); err == nil {
		t.Fatal("PQC chain violating excluded DNS name constraint accepted")
	}
}

func TestClassicalCACanIssuePQCLeaf(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "ec-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, err := MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "pqc-leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	leafDER, err := CreateCertificate(rand.Reader, leafTmpl, ca, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	if pub, err := CertificatePublicKey(leaf); err != nil {
		t.Fatal(err)
	} else if _, _, err := MLDSAPublicKeyInfo(pub); err != nil {
		t.Fatalf("CertificatePublicKey did not return ML-DSA key: %v", err)
	}
	if err := CheckSignatureFrom(leaf, ca); err != nil {
		t.Fatalf("classical CheckSignatureFrom: %v", err)
	}
}
