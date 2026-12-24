// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package aicjwt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"testing"

	pki "github.com/varwof/types"
)

func TestCompositeSPKIHashPub(t *testing.T) {
	key, err := pki.GenerateCompositeMLDSAKey("id-MLDSA44-Ed25519-SHA512")
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	spki, err := pki.MarshalCompositeMLDSAPublicKeySPKI(pub)
	if err != nil {
		t.Fatal(err)
	}
	fromPub, err := SPKIHashPub(pub, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	fromCert, err := SPKIHash(&x509.Certificate{RawSubjectPublicKeyInfo: spki}, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	if fromPub != fromCert {
		t.Fatalf("SPKIHashPub = %q, SPKIHash(cert) = %q", fromPub, fromCert)
	}
}

func TestJWSMLDSARoundTrips(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{"ver": 3, "agent_id": "agent:pqc"})
	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(alg, func(t *testing.T) {
			header, _ := json.Marshal(map[string]any{"alg": alg, "typ": TypDA, "kid": "k-pqc"})
			signer, err := pki.MLDSAGenerateKey(alg)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			tok, err := SignCompact(header, payload, alg, signer)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if err := VerifyCompact(tok, alg, signer.Public()); err != nil {
				t.Fatalf("verify: %v", err)
			}
			// A token signed by one parameter set must not verify as another.
			for _, other := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
				if other == alg {
					continue
				}
				if err := VerifyCompact(tok, other, signer.Public()); err == nil {
					t.Fatalf("%s token verified as %s", alg, other)
				}
			}
			// Tampering with the payload must fail.
			parts := splitCompactForTest(t, tok)
			bad := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"ver":3,"agent_id":"agent:evil"}`)) + "." + parts[2]
			if err := VerifyCompact(bad, alg, signer.Public()); err == nil {
				t.Fatal("tampered payload verified")
			}
		})
	}
}

func splitCompactForTest(t *testing.T, tok string) [3]string {
	t.Helper()
	var out [3]string
	start := 0
	n := 0
	for i := 0; i <= len(tok); i++ {
		if i == len(tok) || tok[i] == '.' {
			if n >= 3 {
				t.Fatal("too many JWS parts")
			}
			out[n] = tok[start:i]
			n++
			start = i + 1
		}
	}
	if n != 3 {
		t.Fatalf("JWS has %d parts", n)
	}
	return out
}

func TestJWSEd25519FullySpecifiedAlg(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(map[string]any{"alg": "Ed25519", "typ": TypDA, "kid": "k-ed"})
	payload := []byte(`{"ver":3}`)
	tok, err := SignCompact(header, payload, "Ed25519", priv)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifyCompact(tok, "Ed25519", pub); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !AllowedAlgs["Ed25519"] || !ImplementedAlgs["Ed25519"] {
		t.Fatal("Ed25519 not in allowlist/implemented")
	}
}

func TestMLDSAJWKAndThumbprint(t *testing.T) {
	signer, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.Public()
	j, err := PublicKeyToJWK(pub)
	if err != nil {
		t.Fatalf("PublicKeyToJWK: %v", err)
	}
	if j.Kty != "AKP" || j.Alg != "ML-DSA-65" || j.Pub == "" {
		t.Fatalf("unexpected AKP JWK: %+v", j)
	}
	if j.Priv != "" {
		t.Fatal("public JWK carries priv")
	}
	// Round-trip through JSON and back to a usable public key.
	b, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	j2, err := ParseJWK(b)
	if err != nil {
		t.Fatal(err)
	}
	pub2, err := JWKToPublic(j2)
	if err != nil {
		t.Fatalf("JWKToPublic: %v", err)
	}
	sig, err := pki.MLDSASign("ML-DSA-65", signer, []byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.MLDSAVerify("ML-DSA-65", pub2, []byte("msg"), sig); err != nil {
		t.Fatalf("key from JWK failed verification: %v", err)
	}

	// RFC 9964 AKP thumbprint covers alg, kty, pub in lexicographic order.
	canon := `{"alg":"ML-DSA-65","kty":"AKP","pub":"` + j.Pub + `"}`
	sum := sha256.Sum256([]byte(canon))
	wantThumb := base64.RawURLEncoding.EncodeToString(sum[:])
	gotThumb, err := JWKThumbprint(j)
	if err != nil {
		t.Fatalf("JWKThumbprint: %v", err)
	}
	if gotThumb != wantThumb {
		t.Fatalf("thumbprint = %q, want %q", gotThumb, wantThumb)
	}
	jkt, err := KeyHashOf(pub, "jkt")
	if err != nil || jkt != wantThumb {
		t.Fatalf("KeyHashOf(jkt) = %q,%v want %q", jkt, err, wantThumb)
	}

	// SPKI hash agrees with the RFC 9881 SPKI encoding.
	spki, err := pki.MarshalMLDSAPublicKeySPKI(pub)
	if err != nil {
		t.Fatal(err)
	}
	spkiHash, err := SPKIHashPub(pub, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	fromCert, err := SPKIHash(&x509.Certificate{RawSubjectPublicKeyInfo: spki}, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	if spkiHash != fromCert {
		t.Fatalf("SPKIHashPub = %q, SPKIHash(cert) = %q", spkiHash, fromCert)
	}
	if kh, err := KeyHashOf(pub, "sha-256"); err != nil || kh != spkiHash {
		t.Fatalf("KeyHashOf(sha-256) = %q,%v want %q", kh, err, spkiHash)
	}
}

func TestMLDSACertToJWKAndBinding(t *testing.T) {
	signer, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	pub := signer.Public()
	spki, err := pki.MarshalMLDSAPublicKeySPKI(pub)
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic certificate: Go's x509 does not populate PublicKey for ML-DSA.
	cert := &x509.Certificate{
		Raw:                     []byte("synthetic-mldsa-cert"),
		RawSubjectPublicKeyInfo: spki,
	}
	j, err := CertToJWK(cert)
	if err != nil {
		t.Fatalf("CertToJWK: %v", err)
	}
	if j.Kty != "AKP" || j.Alg != "ML-DSA-65" || j.Pub == "" {
		t.Fatalf("unexpected cert JWK: %+v", j)
	}
	wantKid, _ := SPKIHash(cert, "sha-256")
	if j.Kid != wantKid || len(j.X5c) != 1 || j.X5t == "" || j.Use != "sig" {
		t.Fatalf("bad cert JWK metadata: %+v", j)
	}
	if alg, err := AlgForPublicKey(pub); err != nil || alg != "ML-DSA-65" {
		t.Fatalf("AlgForPublicKey = %q,%v", alg, err)
	}
	if alg, err := AlgForSPKI(spki); err != nil || alg != "ML-DSA-65" {
		t.Fatalf("AlgForSPKI = %q,%v", alg, err)
	}

	// Binding lookup via jkt and via x5c.
	thumb, err := KeyHashOf(pub, "jkt")
	if err != nil {
		t.Fatal(err)
	}
	m := &PrincipalKeyMaterial{
		JWK: map[string]JWK{"pqc": j},
		X5C: []*x509.Certificate{cert},
	}
	sig, err := pki.MLDSASign("ML-DSA-65", signer, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []Principal{
		{HashAlg: "jkt", KeyHash: thumb},
		{HashAlg: "sha-256", KeyHash: wantKid},
	} {
		got, err := m.LookupByBinding(p)
		if err != nil {
			t.Fatalf("LookupByBinding(%s): %v", p.HashAlg, err)
		}
		if err := pki.MLDSAVerify("ML-DSA-65", got, []byte("x"), sig); err != nil {
			t.Fatalf("binding lookup returned wrong key: %v", err)
		}
	}
}

func TestAKPJWKNegatives(t *testing.T) {
	signer, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	j, err := PublicKeyToJWK(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := JWKThumbprint(JWK{Kty: "AKP", Alg: "ML-DSA-65"}); err == nil {
		t.Fatal("AKP thumbprint without pub accepted")
	}
	if _, err := JWKThumbprint(JWK{Kty: "AKP", Pub: j.Pub}); err == nil {
		t.Fatal("AKP thumbprint without alg accepted")
	}
	if _, err := JWKToPublic(JWK{Kty: "AKP", Alg: "ML-DSA-65"}); err == nil {
		t.Fatal("AKP JWK without pub accepted")
	}
	if _, err := JWKToPublic(JWK{Kty: "AKP", Pub: j.Pub}); err == nil {
		t.Fatal("AKP JWK without alg accepted")
	}
	withPriv := j
	withPriv.Priv = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if _, err := JWKToPublic(withPriv); err == nil {
		t.Fatal("AKP JWK with priv accepted as public key")
	}
	badLen := j
	badLen.Pub = base64.RawURLEncoding.EncodeToString([]byte("short"))
	if _, err := JWKToPublic(badLen); err == nil {
		t.Fatal("AKP JWK with short pub accepted")
	}
	badAlg := j
	badAlg.Alg = "ML-DSA-99"
	if _, err := JWKToPublic(badAlg); err == nil {
		t.Fatal("AKP JWK with unsupported alg accepted")
	}
}
