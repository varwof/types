// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/x509"
	"fmt"
	"net"
	"strings"
)

// checkNameConstraints applies RFC 5280 §7 name constraints from issuer to
// child. It is used by the PQC path in VerifyCertificateChain; the classical
// path delegates to crypto/x509.Verify.
func checkNameConstraints(issuer, child *x509.Certificate) string {
	hasAny := len(issuer.PermittedDNSDomains) > 0 || len(issuer.ExcludedDNSDomains) > 0 ||
		len(issuer.PermittedIPRanges) > 0 || len(issuer.ExcludedIPRanges) > 0 ||
		len(issuer.PermittedEmailAddresses) > 0 || len(issuer.ExcludedEmailAddresses) > 0 ||
		len(issuer.PermittedURIDomains) > 0 || len(issuer.ExcludedURIDomains) > 0
	if !hasAny {
		return ""
	}

	dnsNames := append([]string{}, child.DNSNames...)
	if len(child.DNSNames) == 0 && child.Subject.CommonName != "" {
		dnsNames = append(dnsNames, child.Subject.CommonName)
	}
	for _, dns := range dnsNames {
		matched, reason := constraintViolation(dns, issuer.PermittedDNSDomains, issuer.ExcludedDNSDomains, dnsMatch, "DNS name")
		if reason != "" {
			return fmt.Sprintf("DNS name %q: %s", dns, reason)
		}
		if !matched {
			return fmt.Sprintf("DNS name %q not in any permitted subtree", dns)
		}
	}

	for _, u := range child.URIs {
		host := u.Hostname()
		if host == "" {
			if len(issuer.PermittedURIDomains) > 0 {
				return fmt.Sprintf("hostless URI %q not in any permitted URI domain subtree", u.String())
			}
			continue
		}
		matched, ipHost, reason := uriHostMatch(host, issuer.PermittedURIDomains, issuer.ExcludedURIDomains)
		if reason != "" {
			return fmt.Sprintf("URI host %q: %s", host, reason)
		}
		if ipHost {
			return fmt.Sprintf("URI host %q specified as an IP address under URI constraints", host)
		}
		if !matched {
			return fmt.Sprintf("URI host %q not in any permitted subtree", host)
		}
	}

	for _, em := range child.EmailAddresses {
		matched, reason := emailMatchName(em, issuer.PermittedEmailAddresses, issuer.ExcludedEmailAddresses)
		if reason != "" {
			return fmt.Sprintf("email %q: %s", em, reason)
		}
		if !matched {
			return fmt.Sprintf("email %q not in any permitted subtree", em)
		}
	}

	for _, ip := range child.IPAddresses {
		for _, ex := range issuer.ExcludedIPRanges {
			if ex.Contains(ip) {
				return fmt.Sprintf("IP address %v excluded by constraint", ip)
			}
		}
		if len(issuer.PermittedIPRanges) == 0 {
			continue
		}
		inPermitted := false
		for _, p := range issuer.PermittedIPRanges {
			if p.Contains(ip) {
				inPermitted = true
				break
			}
		}
		if !inPermitted {
			return fmt.Sprintf("IP address %v not in any permitted subtree", ip)
		}
	}
	return ""
}

func constraintViolation[T any](name T, permitted, excluded []T, match func(constraint, name T) bool, kind string) (bool, string) {
	for _, c := range excluded {
		if match(c, name) {
			return false, fmt.Sprintf("excluded by %s constraint", kind)
		}
	}
	if len(permitted) == 0 {
		return true, ""
	}
	for _, c := range permitted {
		if match(c, name) {
			return true, ""
		}
	}
	return false, ""
}

func dnsMatch(constraint, name string) bool {
	c := strings.ToLower(strings.TrimPrefix(constraint, "."))
	n := strings.ToLower(name)
	return n == c || strings.HasSuffix(n, "."+c)
}

func uriHostMatch(host string, permitted, excluded []string) (bool, bool, string) {
	constraintPresent := len(permitted) > 0 || len(excluded) > 0
	if net.ParseIP(host) != nil {
		return false, constraintPresent, ""
	}
	for _, c := range excluded {
		if uriHostIn(c, host) {
			return false, false, "excluded by URI host constraint"
		}
	}
	if len(permitted) == 0 {
		return true, false, ""
	}
	for _, c := range permitted {
		if uriHostIn(c, host) {
			return true, false, ""
		}
	}
	return false, false, ""
}

func uriHostIn(constraint, host string) bool {
	c := strings.ToLower(constraint)
	h := strings.ToLower(host)
	if strings.HasPrefix(c, ".") {
		base := c[1:]
		return h != base && strings.HasSuffix(h, "."+base)
	}
	return h == c
}

func emailMatchName(addr string, permitted, excluded []string) (bool, string) {
	for _, c := range excluded {
		if emailAddrIn(c, addr) {
			return false, "excluded by email constraint"
		}
	}
	if len(permitted) == 0 {
		return true, ""
	}
	for _, c := range permitted {
		if emailAddrIn(c, addr) {
			return true, ""
		}
	}
	return false, ""
}

func emailAddrIn(constraint, addr string) bool {
	c := strings.ToLower(constraint)
	a := strings.ToLower(addr)
	if strings.Contains(c, "@") {
		return c == a
	}
	at := strings.LastIndexByte(a, '@')
	if at < 0 {
		return false
	}
	domain := a[at+1:]
	if strings.HasPrefix(c, ".") {
		base := c[1:]
		return domain != base && strings.HasSuffix(domain, "."+base)
	}
	return domain == c
}
