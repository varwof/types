// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type compositeInteropVector struct {
	Producer string `json:"producer"`
	Alg      string `json:"alg"`
	OID      string `json:"oid"`
	SpkiB64  string `json:"spki_b64"`
	SigB64   string `json:"sig_b64"`
	CertB64  string `json:"cert_b64"`
}

type compositeInteropDoc struct {
	MessageB64 string                   `json:"message_b64"`
	Vectors    []compositeInteropVector `json:"vectors"`
}

// TestCompositeInteropVectors verifies shared Composite ML-DSA vectors produced
// by the Go implementation and by BouncyCastle (.NET): raw signatures, SPKI
// encodings and self-signed certificates must all cross-verify.
func TestCompositeInteropVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "composite-interop.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc compositeInteropDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	msg, err := base64.StdEncoding.DecodeString(doc.MessageB64)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) == 0 {
		t.Fatal("empty composite interop vectors")
	}
	producers := map[string]int{}
	for _, v := range doc.Vectors {
		producers[v.Producer]++
		spki, _ := base64.StdEncoding.DecodeString(v.SpkiB64)
		sig, _ := base64.StdEncoding.DecodeString(v.SigB64)
		certDER, _ := base64.StdEncoding.DecodeString(v.CertB64)
		pub, err := ParseCompositeMLDSAPublicKeySPKI(spki)
		if err != nil {
			t.Fatalf("%s %s SPKI: %v", v.Producer, v.Alg, err)
		}
		wantAlg := v.Alg
		if _, ok := CompositeMLDSAOIDFromName(wantAlg); !ok {
			wantAlg = "id-" + wantAlg
		}
		if pub.Alg != wantAlg {
			t.Fatalf("%s %s: parsed alg %q (want %q)", v.Producer, v.Alg, pub.Alg, wantAlg)
		}
		if err := CompositeMLDSAVerify(pub, msg, sig); err != nil {
			t.Fatalf("%s %s signature: %v", v.Producer, v.Alg, err)
		}
		bad := append([]byte(nil), sig...)
		bad[len(bad)-1] ^= 1
		if err := CompositeMLDSAVerify(pub, msg, bad); err == nil {
			t.Fatalf("%s %s: tampered signature accepted", v.Producer, v.Alg)
		}
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			t.Fatalf("%s %s parse cert: %v", v.Producer, v.Alg, err)
		}
		if _, err := CheckSignature(cert, pub); err != nil {
			t.Fatalf("%s %s cert signature: %v", v.Producer, v.Alg, err)
		}
		certPub, err := CertificatePublicKey(cert)
		if err != nil {
			t.Fatalf("%s %s cert public key: %v", v.Producer, v.Alg, err)
		}
		cp, ok := certPub.(*CompositePublicKey)
		if !ok || !cp.Equal(pub) {
			t.Fatalf("%s %s: certificate public key mismatch", v.Producer, v.Alg)
		}
	}
	if producers["go"] == 0 || producers["dotnet"] == 0 {
		t.Fatalf("interop corpus missing producer: %v", producers)
	}
}
