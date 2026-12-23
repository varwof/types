// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package aicjwt

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	pki "github.com/varwof/types"
)

func TestRequirePQCRejectsClassicalDA(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1755500000, 0).UTC()
	keyHash, err := KeyHashOf(pub, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	nonceB64 := base64.RawURLEncoding.EncodeToString(nonce)
	principal := Principal{Realm: "corp.com", ID: "zhangsan", KeyHash: keyHash, HashAlg: "sha-256"}
	da := DAClaims{
		Ver: 2, Iss: principal.SubjectID(), Sub: "agent-1", Aud: Audience{"https://as.example"},
		Exp: now.Unix() + 3600, Iat: now.Unix(), Jti: nonceB64,
		AgentID: "agent-1", Principal: principal,
		Reason:         Reason{Code: "MAINT", Desc: "scheduled maintenance"},
		Capabilities:   []Capability{{Scheme: "http", ID: "GET:/api"}},
		DelegationMode: ModeAuthorized, RequestedLifetime: 3600,
		TS: now.Unix(), Nonce: nonceB64,
	}
	payload, err := json.Marshal(da)
	if err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(map[string]any{"alg": "Ed25519", "typ": TypDA, "kid": "k1"})
	tok, err := SignCompact(header, payload, "Ed25519", priv)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]crypto.PublicKey{"k1": pub}
	if _, err := ValidateDA(tok, VerifyOptions{Now: now, PrincipalJWKS: keys}); err != nil {
		t.Fatalf("classical DA without policy: %v", err)
	}
	if _, err := ValidateDA(tok, VerifyOptions{Now: now, PrincipalJWKS: keys, RequirePQC: true}); err == nil {
		t.Fatal("RequirePQC accepted classical Ed25519 DA")
	}

	// ML-DSA DA is accepted under RequirePQC.
	mlSigner, err := pki.MLDSAGenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	mlHash, err := KeyHashOf(mlSigner.Public(), "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	da.Principal.KeyHash = mlHash
	payload, _ = json.Marshal(da)
	header, _ = json.Marshal(map[string]any{"alg": "ML-DSA-65", "typ": TypDA, "kid": "k1"})
	mlTok, err := SignCompact(header, payload, "ML-DSA-65", mlSigner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateDA(mlTok, VerifyOptions{Now: now, PrincipalJWKS: map[string]crypto.PublicKey{"k1": mlSigner.Public()}, RequirePQC: true}); err != nil {
		t.Fatalf("RequirePQC rejected ML-DSA DA: %v", err)
	}
}
