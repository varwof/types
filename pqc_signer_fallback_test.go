// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"testing"
	"time"
)

// genericSigner hides the concrete ML-DSA key type to simulate a remote HSM
// signer that only implements crypto.Signer.
type genericSigner struct{ inner crypto.Signer }

func (g genericSigner) Public() crypto.PublicKey { return g.inner.Public() }
func (g genericSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return g.inner.Sign(r, msg, opts)
}

func TestGenericSignerMLDSACertificate(t *testing.T) {
	key, err := MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	gs := genericSigner{inner: key}
	msg := []byte("remote hsm message")
	sig, err := MLDSASign("ML-DSA-65", gs, msg)
	if err != nil {
		t.Fatalf("MLDSASign(generic signer): %v", err)
	}
	if err := MLDSAVerify("ML-DSA-65", gs.Public(), msg, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "generic-pqc"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if _, err := CreateCertificate(rand.Reader, tmpl, tmpl, gs.Public(), gs); err != nil {
		t.Fatalf("CreateCertificate(generic PQC signer): %v", err)
	}
}
