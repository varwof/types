// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"time"
)

// This file adds the certificate-level primitives that Go's crypto/x509 does
// not provide for the post-quantum signature algorithms (ML-DSA and Composite
// ML-DSA):
//
//   - reading a certificate's outer signature AlgorithmIdentifier (x509 leaves
//     SignatureAlgorithm Unknown for OIDs it does not know);
//   - verifying a certificate signature with CheckSignatureFrom (x509 returns
//     ErrUnsupportedAlgorithm for PQC signatures);
//   - building and verifying a certificate chain when the explicit root and
//     intermediate certificates are supplied (x509.CertPool cannot be iterated
//     and x509.Verify cannot verify PQC signatures).
//
// Classical-only chains continue to use x509.Verify semantics.

type rawCertificateASN1 struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

// CertificateSignatureAlgorithm returns the outer signature AlgorithmIdentifier
// of a DER certificate, including its parameters, even for OIDs Go x509 does
// not recognise.
func CertificateSignatureAlgorithm(cert *x509.Certificate) (AlgorithmIdentifier, error) {
	if cert == nil {
		return AlgorithmIdentifier{}, fmt.Errorf("certificate: nil certificate")
	}
	if len(cert.Raw) == 0 {
		return AlgorithmIdentifier{}, fmt.Errorf("certificate: missing raw DER")
	}
	var raw rawCertificateASN1
	rest, err := asn1.Unmarshal(cert.Raw, &raw)
	if err != nil {
		return AlgorithmIdentifier{}, fmt.Errorf("certificate: parse outer DER: %w", err)
	}
	if len(rest) != 0 {
		return AlgorithmIdentifier{}, fmt.Errorf("certificate: trailing DER data")
	}
	return raw.SignatureAlgorithm, nil
}

// CertificateSignatureOID returns only the outer signature algorithm OID.
func CertificateSignatureOID(cert *x509.Certificate) (asn1.ObjectIdentifier, error) {
	ai, err := CertificateSignatureAlgorithm(cert)
	if err != nil {
		return nil, err
	}
	return ai.Algorithm, nil
}

// IsPQCCertificate reports whether the certificate's outer signature uses a
// post-quantum ML-DSA or Composite ML-DSA OID.  It is a signature-algorithm
// check; a classical CA signing a PQC subject key returns false (the CA
// signature is classical).
func IsPQCCertificate(cert *x509.Certificate) bool {
	oid, err := CertificateSignatureOID(cert)
	if err != nil {
		return false
	}
	return IsMLDSAOID(oid) || IsCompositeMLDSAOID(oid)
}

// CheckSignatureFrom verifies cert's signature with issuer, accepting pure
// ML-DSA and Composite ML-DSA in addition to the classical algorithms Go x509
// supports.  Parent CA constraints mirror x509.Certificate.CheckSignatureFrom.
func CheckSignatureFrom(cert, issuer *x509.Certificate) error {
	if cert == nil || issuer == nil {
		return fmt.Errorf("certificate: nil certificate in CheckSignatureFrom")
	}
	alg, err := CertificateSignatureAlgorithm(cert)
	if err != nil {
		return err
	}
	if !IsMLDSAOID(alg.Algorithm) && !IsCompositeMLDSAOID(alg.Algorithm) {
		return cert.CheckSignatureFrom(issuer)
	}
	// RFC 5280 §4.2.1.9 parent constraints, matching x509.CheckSignatureFrom.
	if (issuer.Version == 3 && !issuer.BasicConstraintsValid) ||
		(issuer.BasicConstraintsValid && !issuer.IsCA) {
		return x509.ConstraintViolationError{}
	}
	if issuer.KeyUsage != 0 && issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
		return x509.ConstraintViolationError{}
	}
	pub, err := CertificatePublicKey(issuer)
	if err != nil {
		return fmt.Errorf("certificate: issuer public key: %w", err)
	}
	handled, err := VerifyPQCSignature(alg, cert.RawTBSCertificate, cert.Signature, pub)
	if !handled {
		return fmt.Errorf("certificate: unsupported signature algorithm %v", alg.Algorithm)
	}
	if err != nil {
		return fmt.Errorf("certificate: signature verification: %w", err)
	}
	return nil
}

// CheckSignature verifies a PQC certificate's signature with an explicitly
// supplied public key (no parent constraints, matching x509.CheckSignature).
// It returns handled=false for classical algorithms.
func CheckSignature(cert *x509.Certificate, pub any) (handled bool, err error) {
	if cert == nil {
		return false, fmt.Errorf("certificate: nil certificate")
	}
	alg, err := CertificateSignatureAlgorithm(cert)
	if err != nil {
		return false, err
	}
	if !IsMLDSAOID(alg.Algorithm) && !IsCompositeMLDSAOID(alg.Algorithm) {
		return false, nil
	}
	handled, err = VerifyPQCSignature(alg, cert.RawTBSCertificate, cert.Signature, pub)
	return handled, err
}

// VerifyCertificateChain verifies leaf against an explicit root set and
// intermediate certificates, supporting ML-DSA and Composite ML-DSA certificate
// signatures.  rootCerts are trust anchors; intermediates are untrusted path
// building hints.  The returned chains are leaf-first (leaf → ... → root),
// matching x509.Verify's shape.
//
// keyUsages uses x509's semantics (empty means no EKU restriction for the
// caller's purposes; ExtKeyUsageAny accepts any usage).  now zero means
// time.Now().
func VerifyCertificateChain(leaf *x509.Certificate, intermediates, roots []*x509.Certificate, keyUsages []x509.ExtKeyUsage, now time.Time) ([][]*x509.Certificate, error) {
	if leaf == nil {
		return nil, fmt.Errorf("certificate: nil leaf")
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("certificate: no trust roots")
	}
	if now.IsZero() {
		now = time.Now()
	}

	// First try Go's full verifier: for classical chains it implements all
	// RFC 5280 checks.  If it succeeds, that chain is authoritative.
	pool := x509.NewCertPool()
	for _, c := range roots {
		if c != nil {
			pool.AddCert(c)
		}
	}
	// Does this chain involve any PQC signature?  If not, keep x509's strict
	// result (including policy/name-constraint validation) and do not fall
	// through to the reduced path builder.
	hasPQC := IsPQCCertificate(leaf)
	for _, c := range intermediates {
		if c != nil && IsPQCCertificate(c) {
			hasPQC = true
		}
	}
	if !hasPQC {
		interPool := x509.NewCertPool()
		for _, c := range intermediates {
			if c != nil {
				interPool.AddCert(c)
			}
		}
		chains, err := leaf.Verify(x509.VerifyOptions{
			Roots:         pool,
			Intermediates: interPool,
			KeyUsages:     keyUsages,
			CurrentTime:   now,
		})
		if err != nil {
			return nil, err
		}
		return chains, nil
	}

	// PQC path: try to build one or more leaf→root paths over the explicit
	// cert sets, verifying each link with the PQC-aware CheckSignatureFrom.
	isRoot := func(c *x509.Certificate) bool {
		for _, r := range roots {
			if r != nil && bytes.Equal(r.Raw, c.Raw) {
				return true
			}
		}
		return false
	}
	validAt := func(c *x509.Certificate) bool {
		return !now.Before(c.NotBefore) && !now.After(c.NotAfter)
	}
	if !validAt(leaf) {
		return nil, fmt.Errorf("certificate: leaf not valid at %s", now.UTC().Format(time.RFC3339))
	}
	if !checkChainKeyUsage([]*x509.Certificate{leaf}, keyUsages) {
		return nil, fmt.Errorf("certificate: leaf key usage does not permit %v", keyUsages)
	}
	if isRoot(leaf) {
		return [][]*x509.Certificate{{leaf}}, nil
	}

	var paths [][]*x509.Certificate
	var walk func(chain []*x509.Certificate)
	walk = func(chain []*x509.Certificate) {
		if len(chain) > 16 {
			return
		}
		cur := chain[len(chain)-1]
		candidates := make([]*x509.Certificate, 0, len(roots)+len(intermediates))
		candidates = append(candidates, intermediates...)
		candidates = append(candidates, roots...)
		for _, cand := range candidates {
			if cand == nil || !bytes.Equal(cur.RawIssuer, cand.RawSubject) {
				continue
			}
			seen := false
			for _, existing := range chain {
				if bytes.Equal(existing.Raw, cand.Raw) {
					seen = true
					break
				}
			}
			if seen {
				continue
			}
			if !validAt(cand) {
				continue
			}
			if err := CheckSignatureFrom(cur, cand); err != nil {
				continue
			}
			next := append(append([]*x509.Certificate(nil), chain...), cand)
			if isRoot(cand) {
				paths = append(paths, next)
				continue
			}
			walk(next)
		}
	}
	walk([]*x509.Certificate{leaf})
	if len(paths) == 0 {
		return nil, fmt.Errorf("certificate: no valid PQC chain from %q to the trust roots", leaf.Subject.String())
	}
	filtered := paths[:0]
	for _, chain := range paths {
		if err := checkPQCChainConstraints(chain, now); err != nil {
			continue
		}
		// Re-check EKU across the whole chain (parents with an EKU restriction
		// must also permit the requested usage, like x509's checkChainForKeyUsage).
		if checkChainKeyUsage(chain, keyUsages) {
			filtered = append(filtered, chain)
		}
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("certificate: no valid PQC chain satisfying constraints/key usage")
	}
	return filtered, nil
}

// checkPQCChainConstraints applies the RFC 5280 structural checks that the
// reduced PQC path builder must still enforce: no unhandled critical
// extensions, validity, basic constraints on issuers, and pathLenConstraint.
// (Full policy/name-constraint processing remains in core.VerifyPath; this
// closes the obvious path-length/critical-extension gaps for callers such as
// aic-verifier.)
func checkPQCChainConstraints(chain []*x509.Certificate, now time.Time) error {
	if len(chain) == 0 {
		return fmt.Errorf("certificate: empty chain")
	}
	for _, c := range chain {
		if c == nil {
			return fmt.Errorf("certificate: nil certificate in chain")
		}
		if now.Before(c.NotBefore) || now.After(c.NotAfter) {
			return fmt.Errorf("certificate: %s not valid at %s", c.Subject.String(), now.UTC().Format(time.RFC3339))
		}
		if len(c.UnhandledCriticalExtensions) > 0 {
			return fmt.Errorf("certificate: %s has unhandled critical extensions %v", c.Subject.String(), c.UnhandledCriticalExtensions)
		}
	}
	for i := 1; i < len(chain); i++ {
		ca := chain[i]
		if ca.Version == 3 && !ca.BasicConstraintsValid {
			return fmt.Errorf("certificate: issuer %s has no basic constraints", ca.Subject.String())
		}
		if ca.BasicConstraintsValid && !ca.IsCA {
			return fmt.Errorf("certificate: issuer %s is not a CA", ca.Subject.String())
		}
		if ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("certificate: issuer %s lacks keyCertSign", ca.Subject.String())
		}
		intermediatesBelow := i - 1
		if ca.MaxPathLenZero && intermediatesBelow > 0 {
			return fmt.Errorf("certificate: pathLenConstraint 0 exceeded at %s", ca.Subject.String())
		}
		if ca.MaxPathLen > 0 && intermediatesBelow > ca.MaxPathLen {
			return fmt.Errorf("certificate: pathLenConstraint %d exceeded at %s", ca.MaxPathLen, ca.Subject.String())
		}
	}
	for i := 0; i < len(chain); i++ {
		for j := i + 1; j < len(chain); j++ {
			if reason := checkNameConstraints(chain[j], chain[i]); reason != "" {
				return fmt.Errorf("certificate: name constraint violation (issuer %s): %s", chain[j].Subject.String(), reason)
			}
		}
	}
	if chainNeedsPolicyCheck(chain) {
		if err := checkPQCChainPolicy(chain); err != nil {
			return err
		}
	}
	return nil
}

func checkChainKeyUsage(chain []*x509.Certificate, keyUsages []x509.ExtKeyUsage) bool {
	if len(keyUsages) == 0 {
		return true
	}
	usages := append([]x509.ExtKeyUsage(nil), keyUsages...)
	remaining := len(usages)
	for i := len(chain) - 1; i >= 0; i-- {
		c := chain[i]
		if len(c.ExtKeyUsage) == 0 && len(c.UnknownExtKeyUsage) == 0 {
			continue
		}
		any := false
		for _, u := range c.ExtKeyUsage {
			if u == x509.ExtKeyUsageAny {
				any = true
				break
			}
		}
		if any {
			continue
		}
		for j, req := range usages {
			if req == -1 {
				continue
			}
			found := false
			for _, u := range c.ExtKeyUsage {
				if u == req {
					found = true
					break
				}
			}
			if !found {
				usages[j] = -1
				remaining--
				if remaining == 0 {
					return false
				}
			}
		}
	}
	return true
}

// CertPoolContainsExactly reports whether pool contains exactly one certificate
// and that certificate is cert.  Go's x509.CertPool cannot be iterated, but
// this equality check is a safe way for callers holding a small candidate set
// (for example the issuer chain) to decide whether a certificate is the whole
// configured trust store before using it as an explicit PQC root.
func CertPoolContainsExactly(pool *x509.CertPool, cert *x509.Certificate) bool {
	if pool == nil || cert == nil {
		return false
	}
	one := x509.NewCertPool()
	one.AddCert(cert)
	return pool.Equal(one)
}
