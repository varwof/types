// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

func TestMLDSAOIDsAndSizes(t *testing.T) {
	cases := []struct {
		name string
		oid  asn1.ObjectIdentifier
		pub  int
		sig  int
	}{
		{"ML-DSA-44", OIDSigMLDSA44, 1312, 2420},
		{"ML-DSA-65", OIDSigMLDSA65, 1952, 3309},
		{"ML-DSA-87", OIDSigMLDSA87, 2592, 4627},
	}
	for _, c := range cases {
		if got, ok := MLDSANameFromOID(c.oid); !ok || got != c.name {
			t.Fatalf("MLDSANameFromOID(%v) = %q,%v want %q,true", c.oid, got, ok, c.name)
		}
		if oid, ok := MLDSAOIDFromName(c.name); !ok || !oid.Equal(c.oid) {
			t.Fatalf("MLDSAOIDFromName(%q) = %v,%v want %v,true", c.name, oid, ok, c.oid)
		}
		if !IsMLDSAOID(c.oid) || IsMLDSAOID(OIDSigEd25519) {
			t.Fatalf("IsMLDSAOID mismatch")
		}
		if n, ok := MLDSAPublicKeySize(c.oid); !ok || n != c.pub {
			t.Fatalf("%s public key size = %d,%v want %d,true", c.name, n, ok, c.pub)
		}
		if n, ok := MLDSASignatureSize(c.oid); !ok || n != c.sig {
			t.Fatalf("%s signature size = %d,%v want %d,true", c.name, n, ok, c.sig)
		}
	}
	if IsMLDSAOID(asn1.ObjectIdentifier{1, 2, 3}) {
		t.Fatal("non-ML-DSA OID reported as ML-DSA")
	}
	if _, ok := MLDSASignatureSize(OIDSigEd25519); ok {
		t.Fatal("Ed25519 OID has an ML-DSA signature size")
	}
}

func TestMLDSASignVerifyAndSPKI(t *testing.T) {
	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		t.Run(name, func(t *testing.T) {
			signer, err := MLDSAGenerateKey(name)
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			pub := signer.Public()
			msg := []byte("aic delegation authorization tbs")
			sig, err := MLDSASign(name, signer, msg)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			oid, _ := MLDSAOIDFromName(name)
			if want, _ := MLDSASignatureSize(oid); len(sig) != want {
				t.Fatalf("signature length %d, want %d", len(sig), want)
			}
			if err := MLDSAVerify(name, pub, msg, sig); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if err := MLDSAVerify(name, pub, []byte("other"), sig); err == nil {
				t.Fatal("tampered message verified")
			}
			if err := MLDSAVerify(name, pub, msg, sig[:len(sig)-1]); err == nil {
				t.Fatal("truncated signature verified")
			}

			gotName, raw, err := MLDSAPublicKeyInfo(pub)
			if err != nil || gotName != name {
				t.Fatalf("MLDSAPublicKeyInfo = %q,%v", gotName, err)
			}
			if want, _ := MLDSAPublicKeySize(oid); len(raw) != want {
				t.Fatalf("public key length %d, want %d", len(raw), want)
			}
			pub2, err := ParseMLDSAPublicKey(name, raw)
			if err != nil {
				t.Fatalf("ParseMLDSAPublicKey: %v", err)
			}
			_, raw2, err := MLDSAPublicKeyInfo(pub2)
			if err != nil || !bytes.Equal(raw2, raw) {
				t.Fatalf("public key round trip mismatch: %v", err)
			}

			spki, err := MarshalMLDSAPublicKeySPKI(pub)
			if err != nil {
				t.Fatalf("MarshalMLDSAPublicKeySPKI: %v", err)
			}
			parsed, err := ParseMLDSAPublicKeySPKI(spki)
			if err != nil {
				t.Fatalf("ParseMLDSAPublicKeySPKI: %v", err)
			}
			if err := MLDSAVerify(name, parsed, msg, sig); err != nil {
				t.Fatalf("verify parsed SPKI key: %v", err)
			}

			// Certificate hashing uses the exact SPKI DER without re-marshalling
			// the (unknown to Go x509) PQC public key.
			cert := &x509.Certificate{RawSubjectPublicKeyInfo: spki}
			h1, err := KeyHashFromCertSPKI(OIDSHA256, cert)
			if err != nil {
				t.Fatalf("KeyHashFromCertSPKI: %v", err)
			}
			h2, err := KeyHashFromSPKI(OIDSHA256, spki)
			if err != nil {
				t.Fatalf("KeyHashFromSPKI: %v", err)
			}
			if !bytes.Equal(h1, h2) {
				t.Fatal("cert SPKI hash does not match raw SPKI hash")
			}
		})
	}
}

func TestMLDSAAlgorithmMismatchAndSeed(t *testing.T) {
	signer, err := MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("msg")
	if _, err := MLDSASign("ML-DSA-44", signer, msg); err == nil {
		t.Fatal("signing ML-DSA-65 key under ML-DSA-44 must fail")
	}
	sig, err := MLDSASign("ML-DSA-65", signer, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := MLDSAVerify("ML-DSA-44", signer.Public(), msg, sig); err == nil {
		t.Fatal("verifying ML-DSA-65 signature as ML-DSA-44 must fail")
	}
	other, err := MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	if err := MLDSAVerify("ML-DSA-65", other.Public(), msg, sig); err == nil {
		t.Fatal("signature verified under the wrong public key")
	}

	seed := bytes.Repeat([]byte{0x42}, 32)
	s1, err := MLDSANewKeyFromSeed("ML-DSA-65", seed)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := MLDSANewKeyFromSeed("ML-DSA-65", seed)
	if err != nil {
		t.Fatal(err)
	}
	sig1, err := MLDSASign("ML-DSA-65", s1, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := MLDSAVerify("ML-DSA-65", s2.Public(), msg, sig1); err != nil {
		t.Fatalf("seeded keys do not match: %v", err)
	}
	if _, err := MLDSANewKeyFromSeed("ML-DSA-65", seed[:31]); err == nil {
		t.Fatal("short seed accepted")
	}
	if _, err := MLDSAGenerateKey("ML-DSA-99"); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
}

func TestMLDSASPKAbsentParameters(t *testing.T) {
	signer, err := MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := MLDSAPublicKeyInfo(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	bad, err := asn1.Marshal(struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue
		}
		PublicKey asn1.BitString
	}{
		Algorithm: struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.RawValue
		}{Algorithm: OIDSigMLDSA65, Parameters: asn1.NullRawValue},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMLDSAPublicKeySPKI(bad); err == nil {
		t.Fatal("SPKI with non-absent AlgorithmIdentifier parameters accepted")
	}

	goodAI := AlgorithmIdentifier{Algorithm: OIDSigMLDSA65}
	if err := ValidateMLDSASignatureAlgorithm(goodAI); err != nil {
		t.Fatalf("absent parameters rejected: %v", err)
	}
	badAI := AlgorithmIdentifier{Algorithm: OIDSigMLDSA65, Parameters: asn1.NullRawValue}
	if err := ValidateMLDSASignatureAlgorithm(badAI); err == nil {
		t.Fatal("ML-DSA AlgorithmIdentifier with parameters accepted")
	}
	// Non-ML-DSA OIDs are left to the classical verifier.
	if err := ValidateMLDSASignatureAlgorithm(AlgorithmIdentifier{Algorithm: OIDSigECDSAWithSHA256}); err != nil {
		t.Fatalf("non-ML-DSA OID rejected: %v", err)
	}
}

func TestPQCConstantsAndValidateAIC(t *testing.T) {
	if MaxRecommendedPQCCertDERSize != 16*1024 || MaxHardPQCCertDERSize != 32*1024 {
		t.Fatalf("PQC size constants = %d/%d", MaxRecommendedPQCCertDERSize, MaxHardPQCCertDERSize)
	}
	base := func() *AIC {
		return &AIC{
			Version:      1,
			AgentId:      "agent-pqc",
			PrincipalUid: PrincipalUid{Realm: "r", Identifier: "p", KeyHash: make([]byte, 32)},
			Capabilities: []Capability{{SchemeId: "std/database-v1", CapabilityId: "query:SELECT"}},
			DelegationAuthorization: DelegationAuthorization{
				Reason:             Reason{ReasonCode: "X", Description: "d"},
				RequestedLifetime:  3600,
				Nonce:              make([]byte, 32),
				SignatureAlgorithm: AlgorithmIdentifier{Algorithm: OIDSigMLDSA65},
				SignatureValue:     []byte("sig"),
			},
		}
	}
	if err := ValidateAIC(base()); err != nil {
		t.Fatalf("valid ML-DSA AIC rejected: %v", err)
	}
	bad := base()
	bad.DelegationAuthorization.SignatureAlgorithm.Parameters = asn1.NullRawValue
	if err := ValidateAIC(bad); err == nil {
		t.Fatal("ML-DSA AIC with non-absent parameters accepted")
	}
}
