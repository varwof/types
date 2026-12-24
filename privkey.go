// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
)

// PKCS#8 helpers for keys Go's crypto/x509 cannot encode or decode
// (ML-DSA-44/65/87).  The encoding follows RFC 9881 / BouncyCastle's
// privateKey OCTET STRING wrapping SEQUENCE { seed OCTET STRING,
// expandedKey OCTET STRING }; parsers also accept a bare 32-byte seed for
// interoperability with simpler tools.

type pkcs8PrivateKeyASN1 struct {
	Version    int
	Algorithm  AlgorithmIdentifier
	PrivateKey []byte
}

type mldsaPrivateKeyInner struct {
	Seed     []byte
	Expanded []byte `asn1:"optional"`
}

// MarshalPrivateKeyPKCS8 encodes a private key as PKCS#8.  Classical keys use
// x509.MarshalPKCS8PrivateKey; ML-DSA keys use the RFC 9881 structure.
func MarshalPrivateKeyPKCS8(priv any) ([]byte, error) {
	if der, err := x509.MarshalPKCS8PrivateKey(priv); err == nil {
		return der, nil
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("x509: private key does not implement crypto.Signer")
	}
	pub := signer.Public()
	if name, _, err := MLDSAPublicKeyInfo(pub); err == nil {
		oid, ok := MLDSAOIDFromName(name)
		if !ok {
			return nil, fmt.Errorf("pkcs8: unknown ML-DSA algorithm %q", name)
		}
		seeder, ok := priv.(interface{ Seed() []byte })
		if !ok {
			return nil, fmt.Errorf("pkcs8: %s key has no extractable seed", name)
		}
		seed := seeder.Seed()
		if len(seed) == 0 {
			return nil, fmt.Errorf("pkcs8: %s key seed unavailable", name)
		}
		inner := mldsaPrivateKeyInner{Seed: seed}
		if mar, ok := priv.(interface{ MarshalBinary() ([]byte, error) }); ok {
			if expanded, err := mar.MarshalBinary(); err == nil && len(expanded) > 0 {
				inner.Expanded = expanded
			}
		}
		innerDER, err := asn1.Marshal(inner)
		if err != nil {
			return nil, fmt.Errorf("pkcs8: encode ML-DSA private key: %w", err)
		}
		return asn1.Marshal(pkcs8PrivateKeyASN1{
			Version:    0,
			Algorithm:  AlgorithmIdentifier{Algorithm: oid},
			PrivateKey: innerDER,
		})
	}
	return nil, fmt.Errorf("pkcs8: unsupported private key type %T", priv)
}

// ParsePrivateKeyPKCS8 decodes a PKCS#8 private key, accepting ML-DSA keys in
// addition to the classical algorithms crypto/x509 supports.
func ParsePrivateKeyPKCS8(der []byte) (crypto.Signer, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("pkcs8: key is not a crypto.Signer")
		}
		return s, nil
	}
	var outer pkcs8PrivateKeyASN1
	if rest, err := asn1.Unmarshal(der, &outer); err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("pkcs8: parse private key info: %v", err)
	}
	if name, ok := MLDSANameFromOID(outer.Algorithm.Algorithm); ok {
		if rawValuePresent(outer.Algorithm.Parameters) {
			return nil, fmt.Errorf("pkcs8: %s AlgorithmIdentifier parameters must be absent", name)
		}
		seed := outer.PrivateKey
		var inner mldsaPrivateKeyInner
		if rest, err := asn1.Unmarshal(outer.PrivateKey, &inner); err == nil && len(rest) == 0 && len(inner.Seed) > 0 {
			seed = inner.Seed
		}
		signer, err := MLDSANewKeyFromSeed(name, seed)
		if err != nil {
			return nil, fmt.Errorf("pkcs8: ML-DSA private key: %w", err)
		}
		return signer, nil
	}
	return nil, fmt.Errorf("pkcs8: unsupported private key algorithm %v", outer.Algorithm.Algorithm)
}

// MarshalPrivateKeyPEM encodes a PKCS#8 private key as PEM ("PRIVATE KEY").
func MarshalPrivateKeyPEM(priv any) ([]byte, error) {
	der, err := MarshalPrivateKeyPKCS8(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKeyPEM decodes a PEM private key block.
func ParsePrivateKeyPEM(pemData []byte) (crypto.Signer, error) {
	for {
		var block *pem.Block
		block, pemData = pem.Decode(pemData)
		if block == nil {
			return nil, fmt.Errorf("pkcs8: no PEM private key block")
		}
		switch block.Type {
		case "PRIVATE KEY":
			return ParsePrivateKeyPKCS8(block.Bytes)
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(block.Bytes)
		}
	}
}
