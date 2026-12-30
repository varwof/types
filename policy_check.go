// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/x509"
	"fmt"
	"strings"
)

type policySet map[string]bool

var oidAnyPolicyStr = "2.5.29.32.0"

// chainNeedsPolicyCheck reports whether any certificate carries certificate
// policies or policy constraints/mappings that require RFC 5280 §6.1
// processing. Chains without any policy material are accepted as x509.Verify
// accepts them by default.
func chainNeedsPolicyCheck(chain []*x509.Certificate) bool {
	for _, c := range chain {
		if c == nil {
			continue
		}
		if len(c.Policies) > 0 || len(c.PolicyMappings) > 0 ||
			c.RequireExplicitPolicy > 0 || c.RequireExplicitPolicyZero ||
			c.InhibitPolicyMapping > 0 || c.InhibitPolicyMappingZero ||
			c.InhibitAnyPolicy > 0 || c.InhibitAnyPolicyZero {
			return true
		}
	}
	return false
}

// checkPQCChainPolicy performs RFC 5280 §6.1 policy processing for
// VerifyCertificateChain's PQC path with an empty user-initial-policy-set
// (any policy accepted). The chain must yield at least one valid policy when
// policy material is present.
func checkPQCChainPolicy(chain []*x509.Certificate) error {
	if len(chain) == 0 {
		return fmt.Errorf("certificate: empty chain")
	}
	leaf := chain[0]
	explicitPolicy, inhibitPolicyMapping, inhibitAnyPolicy := policyCounterState(leaf)
	tree := make(map[int]policySet)
	tree[0] = policySet{}
	if len(leaf.Policies) > 0 {
		for _, p := range leaf.Policies {
			tree[0][p.String()] = true
		}
	} else {
		tree[0][oidAnyPolicyStr] = true
	}
	var explicitPolicyRequired bool
	for i := 0; i < len(chain); i++ {
		cert := chain[i]
		if i > 0 {
			explicitPolicy, inhibitPolicyMapping, inhibitAnyPolicy =
				policyDecrementCounters(explicitPolicy, inhibitPolicyMapping, inhibitAnyPolicy, cert)
			e2, m2, a2 := policyCounterState(cert)
			if e2 >= 0 && (explicitPolicy < 0 || e2 < explicitPolicy) {
				explicitPolicy = e2
			}
			if m2 >= 0 && (inhibitPolicyMapping < 0 || m2 < inhibitPolicyMapping) {
				inhibitPolicyMapping = m2
			}
			if a2 >= 0 && (inhibitAnyPolicy < 0 || a2 < inhibitAnyPolicy) {
				inhibitAnyPolicy = a2
			}
		}
		if explicitPolicy == 0 && i > 0 {
			explicitPolicyRequired = true
		}
		if i >= 1 && inhibitPolicyMapping != 0 {
			policyApplyMappings(tree[i-1], cert.PolicyMappings)
		}
		if i > 0 {
			child := tree[i-1]
			tree[i] = policySet{}
			parentPolicies := policyCertSet(cert)
			hasAny := parentPolicies[oidAnyPolicyStr]
			if len(parentPolicies) == 0 || hasAny {
				for p := range child {
					if p != oidAnyPolicyStr {
						tree[i][p] = true
					}
				}
			} else {
				for p := range child {
					if p == oidAnyPolicyStr || !parentPolicies[p] {
						continue
					}
					tree[i][p] = true
				}
			}
		}
		if i > 0 && inhibitAnyPolicy == 0 {
			delete(tree[i], oidAnyPolicyStr)
		}
	}
	rootDepth := len(chain) - 1
	finalSet := tree[rootDepth]
	if finalSet == nil {
		finalSet = tree[0]
	}
	valid := false
	for p := range finalSet {
		if p != oidAnyPolicyStr {
			valid = true
			break
		}
	}
	if !valid {
		if finalSet[oidAnyPolicyStr] && !explicitPolicyRequired {
			return nil
		}
		return fmt.Errorf("certificate: no valid certificate policy accepted")
	}
	return nil
}

func policyCounterState(cert *x509.Certificate) (explicit, inhibitMapping, inhibitAny int) {
	explicit = cert.RequireExplicitPolicy
	if explicit == 0 && !cert.RequireExplicitPolicyZero {
		explicit = -1
	}
	inhibitMapping = cert.InhibitPolicyMapping
	if inhibitMapping == 0 && !cert.InhibitPolicyMappingZero {
		inhibitMapping = -1
	}
	inhibitAny = cert.InhibitAnyPolicy
	if inhibitAny == 0 && !cert.InhibitAnyPolicyZero {
		inhibitAny = -1
	}
	return explicit, inhibitMapping, inhibitAny
}

func policyDecrementCounters(explicit, inhibitMapping, inhibitAny int, cert *x509.Certificate) (int, int, int) {
	if explicit > 0 {
		explicit--
	}
	if inhibitMapping > 0 {
		inhibitMapping--
	}
	if inhibitAny > 0 {
		inhibitAny--
	}
	return explicit, inhibitMapping, inhibitAny
}

func policyCertSet(cert *x509.Certificate) policySet {
	out := policySet{}
	for _, p := range cert.Policies {
		out[p.String()] = true
	}
	return out
}

func policyApplyMappings(child policySet, mappings []x509.PolicyMapping) {
	if len(mappings) == 0 {
		return
	}
	for _, m := range mappings {
		issuerP := strings.TrimSpace(m.IssuerDomainPolicy.String())
		subjectP := strings.TrimSpace(m.SubjectDomainPolicy.String())
		if issuerP == "" || subjectP == "" {
			continue
		}
		if child[issuerP] {
			child[subjectP] = true
		}
	}
}
