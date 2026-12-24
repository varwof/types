// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"
)

type rawCertificateRequestASN1 struct {
	CertificationRequestInfo asn1.RawValue
	SignatureAlgorithm       AlgorithmIdentifier
	Signature                asn1.BitString
}

// CreateCertificateRequest builds a PKCS#10 CSR, accepting ML-DSA and
// Composite ML-DSA signing keys.  Classical keys delegate to
// x509.CreateCertificateRequest.
func CreateCertificateRequest(randReader io.Reader, template *x509.CertificateRequest, priv any) ([]byte, error) {
	if randReader == nil {
		randReader = rand.Reader
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("x509: private key does not implement crypto.Signer")
	}
	if template == nil {
		return nil, fmt.Errorf("x509: nil certificate request template")
	}
	if !isPQCKey(signer.Public()) {
		return x509.CreateCertificateRequest(randReader, template, priv)
	}
	dummy, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := *template
	tmpl.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	dummyDER, err := x509.CreateCertificateRequest(randReader, &tmpl, dummy)
	if err != nil {
		return nil, err
	}
	var raw rawCertificateRequestASN1
	if _, err := asn1.Unmarshal(dummyDER, &raw); err != nil {
		return nil, err
	}
	children, err := splitDERSequence(raw.CertificationRequestInfo.FullBytes)
	if err != nil {
		return nil, err
	}
	if len(children) < 3 {
		return nil, fmt.Errorf("x509: unexpected CSR layout")
	}
	spki, err := MarshalPublicKeySPKI(signer.Public())
	if err != nil {
		return nil, err
	}
	children[2] = spki
	infoDER, err := joinDERSequence(children)
	if err != nil {
		return nil, err
	}
	alg, err := signatureAlgorithmForKey(signer, &x509.Certificate{SignatureAlgorithm: template.SignatureAlgorithm})
	if err != nil {
		return nil, err
	}
	sig, err := signTBSCertificate(randReader, signer, &x509.Certificate{SignatureAlgorithm: template.SignatureAlgorithm}, infoDER)
	if err != nil {
		return nil, err
	}
	out := rawCertificateRequestASN1{
		CertificationRequestInfo: asn1.RawValue{FullBytes: infoDER},
		SignatureAlgorithm:       alg,
		Signature:                asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	}
	return asn1.Marshal(out)
}

// ParseCertificateRequest parses a PKCS#10 CSR, falling back to a PQC-aware
// parser when Go x509 rejects an ML-DSA / Composite ML-DSA subject key or
// signature algorithm.  The returned request's PublicKey and Subject are
// populated; callers must verify the signature with
// CheckCertificateRequestSignature (the standard CheckSignature cannot verify
// PQC algorithms).
func ParseCertificateRequest(der []byte) (*x509.CertificateRequest, error) {
	if req, err := x509.ParseCertificateRequest(der); err == nil {
		if req.PublicKey == nil && len(req.RawSubjectPublicKeyInfo) > 0 {
			if pub, perr := parsePublicKeySPKI(req.RawSubjectPublicKeyInfo); perr == nil {
				req.PublicKey = pub
			}
		}
		return req, nil
	}
	var raw rawCertificateRequestASN1
	rest, err := asn1.Unmarshal(der, &raw)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("x509: parse certificate request: %v", err)
	}
	children, err := splitDERSequence(raw.CertificationRequestInfo.FullBytes)
	if err != nil {
		return nil, err
	}
	if len(children) < 3 {
		return nil, fmt.Errorf("x509: unexpected CSR layout")
	}
	var version int
	if _, err := asn1.Unmarshal(children[0], &version); err != nil {
		return nil, fmt.Errorf("x509: parse CSR version: %w", err)
	}
	var rdn pkix.RDNSequence
	if _, err := asn1.Unmarshal(children[1], &rdn); err != nil {
		return nil, fmt.Errorf("x509: parse CSR subject: %w", err)
	}
	var name pkix.Name
	name.FillFromRDNSequence(&rdn)
	pub, err := parsePublicKeySPKI(children[2])
	if err != nil {
		return nil, err
	}
	// Parse attributes lightly: extensionRequest attributes carry requested
	// extensions (e.g. SAN).  Preserve what we can; callers in this ecosystem
	// use PublicKey/Subject and the signature.
	var exts []pkix.Extension
	if len(children) > 3 {
		exts = parseCSRExtensionRequests(children[3])
	}
	req := &x509.CertificateRequest{
		Raw:                      append([]byte(nil), der...),
		RawTBSCertificateRequest: append([]byte(nil), raw.CertificationRequestInfo.FullBytes...),
		RawSubjectPublicKeyInfo:  append([]byte(nil), children[2]...),
		RawSubject:               append([]byte(nil), children[1]...),
		Version:                  version,
		Signature:                append([]byte(nil), raw.Signature.Bytes...),
		PublicKey:                pub,
		Subject:                  name,
		Extensions:               exts,
	}
	return req, nil
}

func parseCSRExtensionRequests(attrRaw []byte) []pkix.Extension {
	// attributes is [0] IMPLICIT SET OF Attribute; strip the context tag.
	tag, content, _, err := derReadTLV(attrRaw)
	if err != nil || tag != 0xA0 {
		return nil
	}
	var out []pkix.Extension
	for len(content) > 0 {
		t, _, rest, err := derReadTLV(content)
		if err != nil || t != 0x30 {
			break
		}
		used := len(content) - len(rest)
		attrDER := content[:used]
		content = rest
		var attr struct {
			Type   asn1.ObjectIdentifier
			Values []asn1.RawValue `asn1:"set"`
		}
		if _, err := asn1.Unmarshal(attrDER, &attr); err != nil {
			continue
		}
		if !attr.Type.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 14}) || len(attr.Values) == 0 {
			continue
		}
		var list []pkix.Extension
		if _, err := asn1.Unmarshal(attr.Values[0].FullBytes, &list); err == nil {
			out = append(out, list...)
		}
	}
	return out
}

// CheckCertificateRequestSignature verifies a CSR signature, accepting ML-DSA
// and Composite ML-DSA in addition to the classical algorithms.
func CheckCertificateRequestSignature(req *x509.CertificateRequest) error {
	if req == nil {
		return fmt.Errorf("x509: nil certificate request")
	}
	var raw rawCertificateRequestASN1
	if _, err := asn1.Unmarshal(req.Raw, &raw); err != nil {
		return fmt.Errorf("x509: parse CSR: %w", err)
	}
	if IsMLDSAOID(raw.SignatureAlgorithm.Algorithm) || IsCompositeMLDSAOID(raw.SignatureAlgorithm.Algorithm) {
		pub := req.PublicKey
		if pub == nil {
			var err error
			pub, err = parsePublicKeySPKI(req.RawSubjectPublicKeyInfo)
			if err != nil {
				return err
			}
		}
		handled, err := VerifyPQCSignature(raw.SignatureAlgorithm, raw.CertificationRequestInfo.FullBytes, raw.Signature.Bytes, pub)
		if !handled {
			return fmt.Errorf("x509: unsupported CSR signature algorithm %v", raw.SignatureAlgorithm.Algorithm)
		}
		return err
	}
	return req.CheckSignature()
}

func parsePublicKeySPKI(spki []byte) (crypto.PublicKey, error) {
	if pub, err := ParseMLDSAPublicKeySPKI(spki); err == nil {
		return pub, nil
	}
	if pub, err := ParseCompositeMLDSAPublicKeySPKI(spki); err == nil {
		return pub, nil
	}
	return x509.ParsePKIXPublicKey(spki)
}
