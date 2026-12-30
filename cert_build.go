// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"hash"
	"io"
)

// CreateCertificate builds an X.509 certificate, accepting ML-DSA and
// Composite ML-DSA keys for the subject public key and/or the signing key in
// addition to everything crypto/x509.CreateCertificate supports.
//
// Implementation note: Go's x509.CreateCertificate only knows RSA/ECDSA/Ed25519
// keys and rejects PQC SPKI and signature OIDs.  To keep Go's exact extension
// and name encoding, a classical placeholder certificate is generated with the
// same template and then its TBS SignatureAlgorithm and SubjectPublicKeyInfo
// fields are replaced before signing with the real (possibly PQC) signer.
// Classical-only inputs go straight to x509.CreateCertificate.
func CreateCertificate(randReader io.Reader, template, parent *x509.Certificate, pub, priv any) ([]byte, error) {
	if randReader == nil {
		randReader = rand.Reader
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("x509: certificate private key does not implement crypto.Signer")
	}
	if template == nil || parent == nil {
		return nil, fmt.Errorf("x509: missing template or parent")
	}

	// Classical subject and classical issuer: keep Go's implementation.
	if !isPQCKey(pub) && !isPQCKey(signer.Public()) && !IsPQCCertificate(parent) {
		return x509.CreateCertificate(randReader, template, parent, pub, priv)
	}

	// Build the TBS body with a placeholder ECDSA P-256 key so Go encodes all
	// standard template fields and extensions.  The placeholder signature and
	// public key are replaced below.
	dummyKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := *template
	tmpl.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	if tmpl.IsCA && len(tmpl.SubjectKeyId) == 0 {
		if ski, err := subjectKeyIDForPublicKey(pub); err == nil {
			tmpl.SubjectKeyId = ski
		}
	}
	parentCopy := *parent
	parentCopy.PublicKey = dummyKey.Public()
	parentPtr := &parentCopy
	if parent == template {
		parentPtr = &tmpl
	}
	dummyDER, err := x509.CreateCertificate(randReader, &tmpl, parentPtr, dummyKey.Public(), dummyKey)
	if err != nil {
		return nil, fmt.Errorf("x509: build template: %w", err)
	}

	var raw rawCertificateASN1
	if _, err := asn1.Unmarshal(dummyDER, &raw); err != nil {
		return nil, fmt.Errorf("x509: parse template certificate: %w", err)
	}
	tbsChildren, err := splitDERSequence(raw.TBSCertificate.FullBytes)
	if err != nil {
		return nil, err
	}
	// SEQUENCE layout: [version], serial, signature, issuer, validity, subject,
	// subjectPublicKeyInfo, [uniqueIDs], [extensions].
	off := 0
	if len(tbsChildren) > 0 && tbsChildren[0][0] == 0xA0 {
		off = 1
	}
	if len(tbsChildren) < off+6 {
		return nil, fmt.Errorf("x509: unexpected TBS layout")
	}
	sigIdx := off + 1
	spkiIdx := off + 5

	actualSPKI, err := MarshalPublicKeySPKI(pub)
	if err != nil {
		return nil, fmt.Errorf("x509: marshal subject public key: %w", err)
	}
	algID, err := signatureAlgorithmForKey(signer, template)
	if err != nil {
		return nil, err
	}
	algDER, err := asn1.Marshal(algID)
	if err != nil {
		return nil, err
	}
	tbsChildren[sigIdx] = algDER
	tbsChildren[spkiIdx] = actualSPKI
	newTBS, err := joinDERSequence(tbsChildren)
	if err != nil {
		return nil, err
	}

	sig, err := signTBSCertificate(randReader, signer, template, newTBS)
	if err != nil {
		return nil, err
	}

	out := rawCertificateASN1{
		TBSCertificate:     asn1.RawValue{FullBytes: newTBS},
		SignatureAlgorithm: algID,
		SignatureValue:     asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	}
	return asn1.Marshal(out)
}

func isPQCKey(pub any) bool {
	if pub == nil {
		return false
	}
	if _, _, err := MLDSAPublicKeyInfo(pub); err == nil {
		return true
	}
	_, ok := pub.(*CompositePublicKey)
	return ok
}

func subjectKeyIDForPublicKey(pub any) ([]byte, error) {
	spki, err := MarshalPublicKeySPKI(pub)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Algorithm AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spki, &parsed); err != nil {
		return nil, err
	}
	h := sha1.Sum(parsed.PublicKey.Bytes)
	return h[:], nil
}

// signatureAlgorithmForKey picks the certificate signature AlgorithmIdentifier
// from the signer's key type (PQC OIDs or a classical algorithm honoring
// template.SignatureAlgorithm when set).
func signatureAlgorithmForKey(signer crypto.Signer, template *x509.Certificate) (AlgorithmIdentifier, error) {
	if name, _, err := MLDSAPublicKeyInfo(signer.Public()); err == nil {
		oid, ok := MLDSAOIDFromName(name)
		if !ok {
			return AlgorithmIdentifier{}, fmt.Errorf("x509: unknown ML-DSA algorithm %q", name)
		}
		return AlgorithmIdentifier{Algorithm: oid}, nil
	}
	if cp, ok := signer.Public().(*CompositePublicKey); ok {
		oid, ok := CompositeMLDSAOIDFromName(cp.Alg)
		if !ok {
			return AlgorithmIdentifier{}, fmt.Errorf("x509: unknown Composite ML-DSA algorithm %q", cp.Alg)
		}
		return AlgorithmIdentifier{Algorithm: oid}, nil
	}
	switch k := signer.Public().(type) {
	case ed25519.PublicKey:
		return AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}}, nil
	case *ecdsa.PublicKey:
		hashAlg, oid, err := ecdsaSignatureAlg(template.SignatureAlgorithm, k)
		if err != nil {
			return AlgorithmIdentifier{}, err
		}
		_ = hashAlg
		return AlgorithmIdentifier{Algorithm: oid}, nil
	case *rsa.PublicKey:
		return rsaSignatureAlg(template.SignatureAlgorithm)
	default:
		return AlgorithmIdentifier{}, fmt.Errorf("x509: unsupported signing key type %T", signer.Public())
	}
}

func ecdsaSignatureAlg(requested x509.SignatureAlgorithm, k *ecdsa.PublicKey) (crypto.Hash, asn1.ObjectIdentifier, error) {
	switch requested {
	case x509.ECDSAWithSHA256:
		return crypto.SHA256, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, nil
	case x509.ECDSAWithSHA384:
		return crypto.SHA384, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, nil
	case x509.ECDSAWithSHA512:
		return crypto.SHA512, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, nil
	case 0:
		switch k.Curve {
		case elliptic.P224(), elliptic.P256():
			return crypto.SHA256, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, nil
		case elliptic.P384():
			return crypto.SHA384, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, nil
		case elliptic.P521():
			return crypto.SHA512, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, nil
		default:
			return 0, nil, fmt.Errorf("x509: unsupported elliptic curve")
		}
	default:
		return 0, nil, fmt.Errorf("x509: requested SignatureAlgorithm %v does not match ECDSA key", requested)
	}
}

var (
	pssParamsSHA256 = asn1.RawValue{FullBytes: []byte{48, 52, 160, 15, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 161, 28, 48, 26, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 8, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 162, 3, 2, 1, 32}}
	pssParamsSHA384 = asn1.RawValue{FullBytes: []byte{48, 52, 160, 15, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 2, 5, 0, 161, 28, 48, 26, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 8, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 2, 5, 0, 162, 3, 2, 1, 48}}
	pssParamsSHA512 = asn1.RawValue{FullBytes: []byte{48, 52, 160, 15, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 3, 5, 0, 161, 28, 48, 26, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 8, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 3, 5, 0, 162, 3, 2, 1, 64}}
	oidRSAPSS       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
)

func rsaSignatureAlg(requested x509.SignatureAlgorithm) (AlgorithmIdentifier, error) {
	switch requested {
	case 0, x509.SHA256WithRSA:
		return AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, Parameters: asn1.NullRawValue}, nil
	case x509.SHA384WithRSA:
		return AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, Parameters: asn1.NullRawValue}, nil
	case x509.SHA512WithRSA:
		return AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, Parameters: asn1.NullRawValue}, nil
	case x509.SHA256WithRSAPSS:
		return AlgorithmIdentifier{Algorithm: oidRSAPSS, Parameters: pssParamsSHA256}, nil
	case x509.SHA384WithRSAPSS:
		return AlgorithmIdentifier{Algorithm: oidRSAPSS, Parameters: pssParamsSHA384}, nil
	case x509.SHA512WithRSAPSS:
		return AlgorithmIdentifier{Algorithm: oidRSAPSS, Parameters: pssParamsSHA512}, nil
	default:
		return AlgorithmIdentifier{}, fmt.Errorf("x509: unsupported RSA SignatureAlgorithm %v", requested)
	}
}

func signTBSCertificate(randReader io.Reader, signer crypto.Signer, template *x509.Certificate, tbs []byte) ([]byte, error) {
	if name, _, err := MLDSAPublicKeyInfo(signer.Public()); err == nil {
		return MLDSASign(name, signer, tbs)
	}
	if _, ok := signer.Public().(*CompositePublicKey); ok {
		if cp, ok := signer.(*CompositePrivateKey); ok {
			return CompositeMLDSASign(cp, tbs)
		}
		// Generic crypto.Signer (e.g. remote HSM) signs the raw message.
		return signer.Sign(randReader, tbs, crypto.Hash(0))
	}
	if _, ok := signer.Public().(ed25519.PublicKey); ok {
		return signer.Sign(randReader, tbs, crypto.Hash(0))
	}
	if k, ok := signer.Public().(*ecdsa.PublicKey); ok {
		hashAlg, _, err := ecdsaSignatureAlg(template.SignatureAlgorithm, k)
		if err != nil {
			return nil, err
		}
		digest := hashBytes(hashAlg, tbs)
		// crypto.Signer convention: ECDSA Sign returns ASN.1 DER.
		return signer.Sign(randReader, digest, hashAlg)
	}
	if _, ok := signer.Public().(*rsa.PublicKey); ok {
		var hashAlg crypto.Hash
		pss := false
		switch template.SignatureAlgorithm {
		case x509.SHA384WithRSA:
			hashAlg = crypto.SHA384
		case x509.SHA512WithRSA:
			hashAlg = crypto.SHA512
		case x509.SHA384WithRSAPSS:
			hashAlg = crypto.SHA384
			pss = true
		case x509.SHA512WithRSAPSS:
			hashAlg = crypto.SHA512
			pss = true
		case x509.SHA256WithRSAPSS:
			hashAlg = crypto.SHA256
			pss = true
		default:
			hashAlg = crypto.SHA256
		}
		digest := hashBytes(hashAlg, tbs)
		if pss {
			return signer.Sign(randReader, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hashAlg})
		}
		return signer.Sign(randReader, digest, hashAlg)
	}
	return nil, fmt.Errorf("x509: unsupported signing key type %T", signer.Public())
}

func hashBytes(h crypto.Hash, data []byte) []byte {
	var hh hash.Hash
	switch h {
	case crypto.SHA256:
		hh = sha256.New()
	case crypto.SHA384:
		hh = sha512.New384()
	case crypto.SHA512:
		hh = sha512.New()
	default:
		return nil
	}
	hh.Write(data)
	return hh.Sum(nil)
}

// ── small DER TLV helpers ──────────────────────────────────────────────

func derReadTLV(b []byte) (tag byte, content, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, fmt.Errorf("x509: truncated DER")
	}
	tag = b[0]
	n := int(b[1])
	hdr := 2
	if b[1]&0x80 != 0 {
		nbytes := int(b[1] & 0x7f)
		if nbytes == 0 || nbytes > 4 || len(b) < 2+nbytes {
			return 0, nil, nil, fmt.Errorf("x509: invalid DER length")
		}
		n = 0
		for i := 0; i < nbytes; i++ {
			n = n<<8 | int(b[2+i])
		}
		hdr = 2 + nbytes
	}
	if n < 0 || len(b) < hdr+n {
		return 0, nil, nil, fmt.Errorf("x509: DER length overflow")
	}
	return tag, b[hdr : hdr+n], b[hdr+n:], nil
}

func splitDERSequence(b []byte) ([][]byte, error) {
	tag, content, rest, err := derReadTLV(b)
	if err != nil {
		return nil, err
	}
	if tag != 0x30 || len(rest) != 0 {
		return nil, fmt.Errorf("x509: expected DER SEQUENCE")
	}
	var out [][]byte
	for len(content) > 0 {
		start := content
		t, _, r, err := derReadTLV(content)
		if err != nil {
			return nil, err
		}
		_ = t
		used := len(start) - len(r)
		out = append(out, append([]byte(nil), start[:used]...))
		content = r
	}
	return out, nil
}

func derEncodeTLV(tag byte, content []byte) []byte {
	n := len(content)
	var hdr []byte
	hdr = append(hdr, tag)
	switch {
	case n < 0x80:
		hdr = append(hdr, byte(n))
	case n <= 0xff:
		hdr = append(hdr, 0x81, byte(n))
	case n <= 0xffff:
		hdr = append(hdr, 0x82, byte(n>>8), byte(n))
	case n <= 0xffffff:
		hdr = append(hdr, 0x83, byte(n>>16), byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x84, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
	out := make([]byte, 0, len(hdr)+n)
	out = append(out, hdr...)
	out = append(out, content...)
	return out
}

func joinDERSequence(children [][]byte) ([]byte, error) {
	var content []byte
	for _, c := range children {
		content = append(content, c...)
	}
	return derEncodeDERSequence(content), nil
}

func derEncodeDERSequence(content []byte) []byte {
	return derEncodeTLV(0x30, content)
}
