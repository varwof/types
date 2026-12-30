// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package aicjwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"testing"

	pki "github.com/varwof/types"
)

// genericSigner hides the concrete key type so SignCompact must use the
// generic crypto.Signer path (as a remote HSM signer would).
type genericSigner struct{ inner crypto.Signer }

func (g genericSigner) Public() crypto.PublicKey { return g.inner.Public() }
func (g genericSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return g.inner.Sign(r, msg, opts)
}

func TestSignCompactGenericSigner(t *testing.T) {
	payload := []byte(`{"sub":"test"}`)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mldsa, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		alg string
		key crypto.Signer
		pub crypto.PublicKey
	}{
		{"ES256", genericSigner{ec}, &ec.PublicKey},
		{"RS256", genericSigner{rk}, &rk.PublicKey},
		{"PS256", genericSigner{rk}, &rk.PublicKey},
		{"EdDSA", genericSigner{edKey}, edPub},
		{"ML-DSA-65", genericSigner{mldsa}, mldsa.Public()},
	}
	header := func(alg string) []byte {
		h, _ := json.Marshal(map[string]any{"alg": alg, "typ": TypDA, "kid": "k-1"})
		return h
	}
	for _, tc := range cases {
		tok, err := SignCompact(header(tc.alg), payload, tc.alg, tc.key)
		if err != nil {
			t.Fatalf("%s SignCompact(generic): %v", tc.alg, err)
		}
		if err := VerifyCompact(tok, tc.alg, tc.pub); err != nil {
			t.Fatalf("%s VerifyCompact: %v", tc.alg, err)
		}
	}
}
