// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"testing"

	"github.com/cloudflare/circl/sign/ed448"
)

func TestCompositeMLDSAOIDTable(t *testing.T) {
	if len(compositeSpecs) != 18 {
		t.Fatalf("composite specs = %d, want 18", len(compositeSpecs))
	}
	for name, spec := range compositeSpecs {
		if got, ok := CompositeMLDSANameFromOID(spec.oid); !ok || got != name {
			t.Fatalf("CompositeMLDSANameFromOID(%v) = %q,%v want %q,true", spec.oid, got, ok, name)
		}
		if oid, ok := CompositeMLDSAOIDFromName(name); !ok || !oid.Equal(spec.oid) {
			t.Fatalf("CompositeMLDSAOIDFromName(%q) = %v,%v want %v,true", name, oid, ok, spec.oid)
		}
		if !IsCompositeMLDSAOID(spec.oid) {
			t.Fatalf("%s OID not recognized", name)
		}
		if label, ok := CompositeMLDSALabel(name); !ok || label != spec.label {
			t.Fatalf("CompositeMLDSALabel(%q) = %q,%v want %q,true", name, label, ok, spec.label)
		}
	}
	if IsCompositeMLDSAOID(OIDSigMLDSA65) {
		t.Fatal("ML-DSA OID reported as composite")
	}
	if CompositeMLDSASupported("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512") {
		t.Fatal("brainpool composite reported as supported")
	}
	if CompositeMLDSASupported("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512") {
		t.Fatal("brainpool composite reported as supported")
	}
}

func TestCompositeMessageRepresentativeAppendixD(t *testing.T) {
	spec := compositeSpecs["id-MLDSA65-ECDSA-P256-SHA512"]
	msg, _ := hex.DecodeString("00010203040506070809")
	got, err := compositeMessageRepresentative(spec, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	wantPH, _ := hex.DecodeString("0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533")
	want := append([]byte("CompositeAlgorithmSignatures2025"), []byte("COMPSIG-MLDSA65-ECDSA-P256-SHA512")...)
	want = append(want, 0)
	want = append(want, wantPH...)
	if !bytes.Equal(got, want) {
		t.Fatalf("M' mismatch\n got=%x\nwant=%x", got, want)
	}

	ctx, _ := hex.DecodeString("0813061205162623")
	gotCtx, err := compositeMessageRepresentative(spec, msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	wantCtx := append([]byte("CompositeAlgorithmSignatures2025"), []byte("COMPSIG-MLDSA65-ECDSA-P256-SHA512")...)
	wantCtx = append(wantCtx, 8)
	wantCtx = append(wantCtx, ctx...)
	wantCtx = append(wantCtx, wantPH...)
	if !bytes.Equal(gotCtx, wantCtx) {
		t.Fatalf("M'(ctx) mismatch\n got=%x\nwant=%x", gotCtx, wantCtx)
	}
	if _, err := compositeMessageRepresentative(spec, msg, make([]byte, 256)); err == nil {
		t.Fatal("context longer than 255 bytes accepted")
	}
}

func TestCompositeMLDSASignVerifyAllSupported(t *testing.T) {
	msg := []byte("AIC composite delegation authorization TBS")
	mldsa := map[string]crypto.Signer{}
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		seed := bytes.Repeat([]byte{byte(len(name))}, 32)
		s, err := MLDSANewKeyFromSeed(name, seed)
		if err != nil {
			t.Fatal(err)
		}
		mldsa[name] = s
	}
	rsaKeys := map[int]crypto.Signer{}
	for _, bits := range []int{2048, 3072, 4096} {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		rsaKeys[bits] = k
	}
	ecKeys := map[elliptic.Curve]crypto.Signer{}
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		k, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ecKeys[curve] = k
	}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed448Key, err := ed448.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	for name, spec := range compositeSpecs {
		if !spec.supported {
			continue
		}
		t.Run(name, func(t *testing.T) {
			var trad crypto.Signer
			switch spec.trad {
			case "RSA-PSS", "RSA-PKCS15":
				trad = rsaKeys[spec.rsaBits]
			case "ECDSA":
				trad = ecKeys[spec.ecdsaCurve]
			case "Ed25519":
				trad = ed25519Key
			case "Ed448":
				trad = ed448Key
			default:
				t.Fatalf("unexpected traditional algorithm %q", spec.trad)
			}
			key, err := NewCompositeMLDSAKey(name, mldsa[spec.mldsa], trad)
			if err != nil {
				t.Fatalf("NewCompositeMLDSAKey: %v", err)
			}
			sig, err := CompositeMLDSASign(key, msg)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			pub := key.Public()
			if err := CompositeMLDSAVerify(pub, msg, sig); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if err := CompositeMLDSAVerify(pub, append(msg, '!'), sig); err == nil {
				t.Fatal("tampered message verified")
			}
			// Both components are required: corrupt each half separately.
			mldsaSigSize := mldsaSchemes[spec.mldsa].SignatureSize()
			badMLDSA := append([]byte(nil), sig...)
			badMLDSA[0] ^= 1
			if err := CompositeMLDSAVerify(pub, msg, badMLDSA); err == nil {
				t.Fatal("corrupted ML-DSA component verified")
			}
			badTrad := append([]byte(nil), sig...)
			badTrad[len(badTrad)-1] ^= 1
			if err := CompositeMLDSAVerify(pub, msg, badTrad); err == nil {
				t.Fatal("corrupted traditional component verified")
			}
			if len(sig) <= mldsaSigSize {
				t.Fatalf("signature length %d <= ML-DSA component %d", len(sig), mldsaSigSize)
			}

			// Public key raw and SPKI round trips.
			raw, err := key.Public().(*CompositePublicKey).MarshalBinary()
			if err != nil {
				t.Fatalf("public MarshalBinary: %v", err)
			}
			pub2, err := ParseCompositeMLDSAPublicKey(name, raw)
			if err != nil {
				t.Fatalf("ParseCompositeMLDSAPublicKey: %v", err)
			}
			if err := CompositeMLDSAVerify(pub2, msg, sig); err != nil {
				t.Fatalf("verify parsed public key: %v", err)
			}
			if !key.Public().(*CompositePublicKey).Equal(pub2) {
				t.Fatal("public key Equal mismatch")
			}
			spki, err := MarshalCompositeMLDSAPublicKeySPKI(pub)
			if err != nil {
				t.Fatalf("MarshalCompositeMLDSAPublicKeySPKI: %v", err)
			}
			pubSPKI, err := ParseCompositeMLDSAPublicKeySPKI(spki)
			if err != nil {
				t.Fatalf("ParseCompositeMLDSAPublicKeySPKI: %v", err)
			}
			if err := CompositeMLDSAVerify(pubSPKI, msg, sig); err != nil {
				t.Fatalf("verify SPKI public key: %v", err)
			}
			// SPKI with non-absent AlgorithmIdentifier parameters must be rejected.
			badSPKI, err := asn1.Marshal(struct {
				Algorithm struct {
					Algorithm  asn1.ObjectIdentifier
					Parameters asn1.RawValue
				}
				PublicKey asn1.BitString
			}{
				Algorithm: struct {
					Algorithm  asn1.ObjectIdentifier
					Parameters asn1.RawValue
				}{Algorithm: spec.oid, Parameters: asn1.NullRawValue},
				PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseCompositeMLDSAPublicKeySPKI(badSPKI); err == nil {
				t.Fatal("SPKI with parameters accepted")
			}

			// Private key serialization round trip.
			skRaw, err := key.MarshalBinary()
			if err != nil {
				t.Fatalf("private MarshalBinary: %v", err)
			}
			key2, err := ParseCompositePrivateKey(name, skRaw)
			if err != nil {
				t.Fatalf("ParseCompositePrivateKey: %v", err)
			}
			sig2, err := CompositeMLDSASign(key2, msg)
			if err != nil {
				t.Fatalf("sign with parsed key: %v", err)
			}
			if err := CompositeMLDSAVerify(pub, msg, sig2); err != nil {
				t.Fatalf("verify parsed key signature: %v", err)
			}
		})
	}
}

func TestCompositeMLDSAContextAndErrors(t *testing.T) {
	key, err := GenerateCompositeMLDSAKey("id-MLDSA65-ECDSA-P256-SHA512")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	msg := []byte("message")
	sig, err := key.SignWithContext(rand.Reader, msg, []byte("aic"))
	if err != nil {
		t.Fatalf("sign with context: %v", err)
	}
	if err := CompositeMLDSAVerifyWithContext(key.Public(), msg, sig, []byte("aic")); err != nil {
		t.Fatalf("verify with context: %v", err)
	}
	if err := CompositeMLDSAVerifyWithContext(key.Public(), msg, sig, nil); err == nil {
		t.Fatal("context-bound signature verified with empty context")
	}
	if err := CompositeMLDSAVerifyWithContext(key.Public(), msg, sig, []byte("other")); err == nil {
		t.Fatal("context-bound signature verified with different context")
	}
	if _, err := key.SignWithContext(rand.Reader, msg, make([]byte, 256)); err == nil {
		t.Fatal("context longer than 255 bytes accepted")
	}
	if _, err := key.Sign(rand.Reader, msg, crypto.SHA256); err == nil {
		t.Fatal("Sign accepted a non-zero hash function")
	}
	// crypto.Signer interface path.
	sig2, err := key.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		t.Fatalf("crypto.Signer Sign: %v", err)
	}
	if err := CompositeMLDSAVerify(key.Public(), msg, sig2); err != nil {
		t.Fatalf("verify crypto.Signer signature: %v", err)
	}

	// Unsupported brainpool instantiation.
	if _, err := GenerateCompositeMLDSAKey("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512"); err == nil {
		t.Fatal("brainpool composite generated")
	}
	// Algorithm mismatch between key and OID.
	if _, err := NewCompositeMLDSAKey("id-MLDSA65-ECDSA-P256-SHA512", mustMLDSASigner(t, "ML-DSA-44"), mustECDSAKey(t)); err == nil {
		t.Fatal("ML-DSA-44 signer accepted for ML-DSA-65 algorithm")
	}
	// Wrong public key type.
	if err := CompositeMLDSAVerify(&ecdsa.PublicKey{}, msg, sig); err == nil {
		t.Fatal("non-composite public key accepted")
	}
}

func TestCompositeValidateSignatureAlgorithm(t *testing.T) {
	good := AlgorithmIdentifier{Algorithm: OIDCompMLDSA65ECDSAP256SHA512}
	if err := ValidateCompositeMLDSASignatureAlgorithm(good); err != nil {
		t.Fatalf("absent parameters rejected: %v", err)
	}
	bad := AlgorithmIdentifier{Algorithm: OIDCompMLDSA65ECDSAP256SHA512, Parameters: asn1.NullRawValue}
	if err := ValidateCompositeMLDSASignatureAlgorithm(bad); err == nil {
		t.Fatal("composite AlgorithmIdentifier with parameters accepted")
	}
	if err := ValidateCompositeMLDSASignatureAlgorithm(AlgorithmIdentifier{Algorithm: OIDSigMLDSA65}); err != nil {
		t.Fatalf("non-composite OID rejected: %v", err)
	}

	// ValidateAIC applies the same parameters check.
	aic := &AIC{
		Version:      1,
		AgentId:      "agent-composite",
		PrincipalUid: PrincipalUid{Realm: "r", Identifier: "p", KeyHash: make([]byte, 32)},
		Capabilities: []Capability{{SchemeId: "std/database-v1", CapabilityId: "query:SELECT"}},
		DelegationAuthorization: DelegationAuthorization{
			Reason:             Reason{ReasonCode: "X", Description: "d"},
			RequestedLifetime:  3600,
			Nonce:              make([]byte, 32),
			SignatureAlgorithm: good,
			SignatureValue:     []byte("sig"),
		},
	}
	if err := ValidateAIC(aic); err != nil {
		t.Fatalf("valid composite AIC rejected: %v", err)
	}
	aic.DelegationAuthorization.SignatureAlgorithm = bad
	if err := ValidateAIC(aic); err == nil {
		t.Fatal("composite AIC with non-absent parameters accepted")
	}

	// A composite certificate SPKI hashes through RawSubjectPublicKeyInfo.
	key, err := GenerateCompositeMLDSAKey("id-MLDSA44-Ed25519-SHA512")
	if err != nil {
		t.Fatal(err)
	}
	spki, err := MarshalCompositeMLDSAPublicKeySPKI(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{RawSubjectPublicKeyInfo: spki}
	h1, err := KeyHashFromCertSPKI(OIDSHA256, cert)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := KeyHashFromSPKI(OIDSHA256, spki)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h1, h2) {
		t.Fatal("composite certificate SPKI hash mismatch")
	}
}

func mustMLDSASigner(t *testing.T, name string) crypto.Signer {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, 32)
	s, err := MLDSANewKeyFromSeed(name, seed)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustECDSAKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
