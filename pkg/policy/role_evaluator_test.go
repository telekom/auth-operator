// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"context"
	"fmt"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

func policyWithDefaultRoleLimits(policy *authorizationv1alpha1.RBACPolicy) *authorizationv1alpha1.RBACPolicy {
	if len(policy.Spec.AppliesTo.Namespaces) == 0 && policy.Spec.AppliesTo.NamespaceSelector == nil {
		policy.Spec.AppliesTo.Namespaces = []string{allNamespacesScope}
	}
	if policy.Spec.RoleLimits == nil {
		policy.Spec.RoleLimits = &authorizationv1alpha1.RoleLimits{AllowClusterRoles: true}
	}
	return policy
}

func TestEvaluateRoleDefinition_NoLimits(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{}
	policy.Spec.AppliesTo.Namespaces = []string{allNamespacesScope}
	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole: authorizationv1alpha1.DefinitionClusterRole,
			TargetName: "test-role",
		},
	}

	violations := EvaluateRoleDefinition(policy, rrd)
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation for missing roleLimits, got %d: %v", len(violations), violations)
	}
	if violations[0].Field != "spec.policyRef" {
		t.Errorf("expected field spec.policyRef, got %q", violations[0].Field)
	}
}

func TestEvaluateRoleDefinition_ClusterRoleNotAllowed(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{allNamespacesScope}},
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				AllowClusterRoles: false,
			},
		},
	}
	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole: authorizationv1alpha1.DefinitionClusterRole,
			TargetName: "test-role",
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation, got %d: %v", len(violations), violations)
	}
	if violations[0].Field != "spec.targetRole" {
		t.Errorf("expected field spec.targetRole, got %q", violations[0].Field)
	}
}

func TestEvaluateRoleDefinition_RoleAllowedWhenClusterRolesDisabled(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{"default"}},
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				AllowClusterRoles: false,
			},
		},
	}
	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
			TargetName:      "test-role",
			TargetNamespace: "default",
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	if len(violations) != 0 {
		t.Errorf("expected no violations for Role when ClusterRoles are disabled, got %v", violations)
	}
}

func TestEvaluateRoleDefinition_ForbiddenVerbs(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				ForbiddenVerbs: []string{"delete", "escalate"},
			},
		},
	}

	tests := []struct {
		name            string
		restrictedVerbs []string
		wantViolations  int
	}{
		{name: "no forbidden verbs excluded", restrictedVerbs: []string{"get", "list"}, wantViolations: 2},
		{name: "one forbidden verb excluded", restrictedVerbs: []string{"get", "delete"}, wantViolations: 1},
		{name: "all forbidden verbs excluded", restrictedVerbs: []string{"delete", "escalate"}, wantViolations: 0},
		{name: "wildcard covers all forbidden verbs", restrictedVerbs: []string{"*"}, wantViolations: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-role",
					TargetNamespace: "default",
					RestrictedVerbs: tt.restrictedVerbs,
				},
			}
			violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
			if len(violations) != tt.wantViolations {
				t.Errorf("expected %d violations, got %d: %v", tt.wantViolations, len(violations), violations)
			}
		})
	}
}

func TestEvaluateRoleDefinition_ForbiddenAPIGroups(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				ForbiddenAPIGroups: []string{"certificates.k8s.io"},
			},
		},
	}

	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
			TargetName:      "test-role",
			TargetNamespace: "default",
			RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
				{Name: "apps"},
				{Name: "certificates.k8s.io"},
			},
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	if len(violations) != 0 {
		t.Fatalf("expected 0 violations (forbidden API group is already excluded), got %d: %v", len(violations), violations)
	}
}

func TestEvaluateRoleDefinition_ForbiddenAPIGroupsWildcard(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				ForbiddenAPIGroups: []string{"*"},
			},
		},
	}

	t.Run("wildcard restricted API group covers wildcard policy", func(t *testing.T) {
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "default",
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "*"},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Fatalf("expected wildcard RestrictedAPIs to satisfy wildcard forbiddenAPIGroups, got %v", violations)
		}
	})

	t.Run("single restricted API group does not cover wildcard policy", func(t *testing.T) {
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "default",
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps"},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 1 {
			t.Fatalf("expected violation when only one API group is restricted, got %d: %v", len(violations), violations)
		}
	})
}

func TestEvaluateRoleDefinition_ForbiddenAPIGroups_Missing(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				ForbiddenAPIGroups: []string{"certificates.k8s.io"},
			},
		},
	}

	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
			TargetName:      "test-role",
			TargetNamespace: "default",
			RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
				{Name: "apps"},
			},
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation (forbidden API group not excluded), got %d: %v", len(violations), violations)
	}
	if violations[0].Field != "spec.restrictedApis" {
		t.Errorf("expected field spec.restrictedApis, got %q", violations[0].Field)
	}
}

func TestEvaluateRoleDefinition_ForbiddenAPIGroups_VersionBypass(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				ForbiddenAPIGroups: []string{"certificates.k8s.io"},
			},
		},
	}

	// A tenant includes the forbidden group but with a specific version,
	// which would not restrict other versions at runtime.
	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
			TargetName:      "test-role",
			TargetNamespace: "default",
			RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
				{Name: "certificates.k8s.io", Versions: []metav1.GroupVersionForDiscovery{
					{Version: "v999"},
				}},
			},
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation (version-specific restriction does not fully exclude group), got %d: %v", len(violations), violations)
	}
}

func TestEvaluateRoleDefinition_ForbiddenAPIGroups_VerbScopedBypass(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				ForbiddenAPIGroups: []string{"apps"},
			},
		},
	}

	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
			TargetName:      "test-role",
			TargetNamespace: "default",
			RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
				{Name: "apps", Verbs: []string{"get"}},
			},
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation (verb-scoped restriction does not fully exclude group), got %d: %v", len(violations), violations)
	}
}

func TestEvaluateRoleDefinition_ForbiddenResources(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				ForbiddenResources: []string{"secrets", "configmaps"},
			},
		},
	}

	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
			TargetName:      "test-role",
			TargetNamespace: "default",
			RestrictedResources: []metav1.APIResource{
				{Name: "pods"},
				{Name: "secrets"},
			},
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	// "secrets" is in restrictedResources (excluded = compliant).
	// "configmaps" is NOT in restrictedResources (could appear in role = violation).
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation, got %d: %v", len(violations), violations)
	}
	if violations[0].Field != "spec.restrictedResources" {
		t.Errorf("expected field spec.restrictedResources, got %q", violations[0].Field)
	}
}

func TestEvaluateRoleDefinition_LegacyInvalidVerbs(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				ForbiddenResources: []string{"secrets"},
				ForbiddenResourceVerbs: []authorizationv1alpha1.ResourceVerbRule{
					{Resource: "secrets", APIGroup: "", Verbs: []string{"get", "watch"}},
				},
			},
		},
	}
	for _, verbs := range []metav1.Verbs{{"GET", "list"}, {""}, {"get\u00a0"}, {"get\v"}, {"get,list"}, {"get\u200b"}} {
		t.Run(fmt.Sprint(verbs), func(t *testing.T) {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName: "test-role", TargetNamespace: "default",
					RestrictedResources: []metav1.APIResource{{Name: "secrets", Verbs: verbs}},
				},
			}
			if violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd); len(violations) != 0 {
				t.Fatalf("expected legacy invalid verbs to fully restrict secrets, got %v", violations)
			}
		})
	}
}

func TestEvaluateRoleDefinition_RepeatedRestrictionVerbs(t *testing.T) {
	policy := policyWithDefaultRoleLimits(&authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{RoleLimits: &authorizationv1alpha1.RoleLimits{
			ForbiddenResources: []string{"secrets"},
			ForbiddenResourceVerbs: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "secrets", Verbs: []string{"get", "watch"}},
				{Resource: "configmaps", Verbs: []string{"get", "watch"}},
			},
		}},
	})
	for _, tt := range []struct {
		name       string
		verbs      metav1.Verbs
		violations int
	}{
		{name: "partial restriction", verbs: slices.Repeat([]string{"get"}, 1000), violations: 3},
		{name: "invalid final verb excludes resource", verbs: append(slices.Repeat([]string{"get"}, 1000), "get,list"), violations: 1},
		{name: "wildcard excludes resource", verbs: append(slices.Repeat([]string{"get"}, 1000), "*"), violations: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName: "test-role", TargetNamespace: "default",
					RestrictedResources: []metav1.APIResource{{Name: "secrets", Verbs: tt.verbs}},
				},
			}
			if violations := EvaluateRoleDefinition(policy, rrd); len(violations) != tt.violations {
				t.Fatalf("expected %d violations, got %v", tt.violations, violations)
			}
		})
	}
}

func TestEvaluateRoleDefinition_ForbiddenResources_SubresourceAndWildcard(t *testing.T) {
	t.Run("parent restricted resource covers forbidden subresource", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				RoleLimits: &authorizationv1alpha1.RoleLimits{
					ForbiddenResources: []string{"pods/exec"},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "default",
				RestrictedResources: []metav1.APIResource{
					{Name: "pods"},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Fatalf("expected parent restricted resource to satisfy forbidden subresource, got %v", violations)
		}
	})

	t.Run("parent restriction covers forbidden connect subresource regardless of verbs", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				RoleLimits: &authorizationv1alpha1.RoleLimits{
					ForbiddenResources: []string{"nodes/proxy"},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "default",
				RestrictedResources: []metav1.APIResource{
					{Name: "nodes", Verbs: metav1.Verbs{"update"}},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Fatalf("expected parent restriction to cover connect subresource, got %v", violations)
		}
	})

	t.Run("connect subresource restriction covers full-resource prohibition regardless of verbs", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				RoleLimits: &authorizationv1alpha1.RoleLimits{
					ForbiddenResources: []string{"nodes/proxy"},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "default",
				RestrictedResources: []metav1.APIResource{
					{Name: "nodes/proxy", Verbs: metav1.Verbs{"get"}},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Fatalf("expected connect subresource restriction to cover full-resource prohibition, got %v", violations)
		}
	})

	t.Run("wildcard resource restriction covers wildcard policy", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				RoleLimits: &authorizationv1alpha1.RoleLimits{
					ForbiddenResources: []string{"*"},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "default",
				RestrictedResources: []metav1.APIResource{
					{Name: "*"},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Fatalf("expected wildcard RestrictedResources to satisfy wildcard forbiddenResources, got %v", violations)
		}
	})

	t.Run("wildcard restricted resource group covers all groups", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				RoleLimits: &authorizationv1alpha1.RoleLimits{
					ForbiddenResources: []string{"secrets"},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "default",
				RestrictedResources: []metav1.APIResource{
					{Name: "secrets", Group: "*"},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Fatalf("expected wildcard RestrictedResources group to satisfy forbiddenResources, got %v", violations)
		}
	})

	t.Run("single restricted resource does not cover wildcard policy", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				RoleLimits: &authorizationv1alpha1.RoleLimits{
					ForbiddenResources: []string{"*"},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "default",
				RestrictedResources: []metav1.APIResource{
					{Name: "pods"},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 1 {
			t.Fatalf("expected violation when only one resource is restricted, got %d: %v", len(violations), violations)
		}
	})
}

func TestEvaluateRoleDefinition_ResourceVerbRestrictions(t *testing.T) {
	for _, tt := range []struct {
		name                string
		restrictions        []metav1.APIResource
		forbidWholeResource bool
		wantViolations      int
	}{
		{
			name:                "partial restriction cannot satisfy forbidden resource",
			restrictions:        []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"update"}}},
			forbidWholeResource: true,
			wantViolations:      1,
		},
		{
			name:                "wildcard verbs satisfy forbidden resource",
			restrictions:        []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"*"}}},
			forbidWholeResource: true,
		},
		{
			name:                "explicit current verbs cannot satisfy future-proof forbidden resource",
			restrictions:        []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}}},
			forbidWholeResource: true,
			wantViolations:      1,
		},
		{
			name:                "legacy all verbs satisfy forbidden resource",
			restrictions:        []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"all"}}},
			forbidWholeResource: true,
		},
		{
			name:         "legacy all verbs satisfy forbidden resource verbs",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"all"}}},
		},
		{
			name:           "partial restriction cannot cover other forbidden verbs",
			restrictions:   []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"update"}}},
			wantViolations: 1,
		},
		{
			name: "overlapping restrictions cover forbidden verbs",
			restrictions: []metav1.APIResource{
				{Name: "*", Group: "*", Verbs: metav1.Verbs{"update"}},
				{Name: "nodes", Verbs: metav1.Verbs{"delete"}},
			},
		},
		{
			name:           "wrong group does not cover forbidden verbs",
			restrictions:   []metav1.APIResource{{Name: "nodes", Group: "example.com", Verbs: metav1.Verbs{"*"}}},
			wantViolations: 1,
		},
		{
			name:           "subresource restriction does not cover parent",
			restrictions:   []metav1.APIResource{{Name: "nodes/proxy", Verbs: metav1.Verbs{"*"}}},
			wantViolations: 1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			limits := &authorizationv1alpha1.RoleLimits{}
			if tt.forbidWholeResource {
				limits.ForbiddenResources = []string{"nodes"}
			} else {
				limits.ForbiddenResourceVerbs = []authorizationv1alpha1.ResourceVerbRule{
					{Resource: "nodes", Verbs: []string{"update", "delete"}},
				}
			}
			policy := &authorizationv1alpha1.RBACPolicy{
				Spec: authorizationv1alpha1.RBACPolicySpec{RoleLimits: limits},
			}
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole:          authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:          "test-role",
					TargetNamespace:     "default",
					RestrictedResources: tt.restrictions,
				},
			}
			violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
			if len(violations) != tt.wantViolations {
				t.Fatalf("expected %d violations, got %v", tt.wantViolations, violations)
			}
		})
	}
}

func TestEvaluateRoleDefinition_ForbiddenResources_GroupBypass(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				ForbiddenResources: []string{"secrets"},
			},
		},
	}

	// A tenant includes "secrets" but with a specific group, which would
	// only exclude secrets from that group at runtime, not from all groups.
	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
			TargetName:      "test-role",
			TargetNamespace: "default",
			RestrictedResources: []metav1.APIResource{
				{Name: "secrets", Group: "non.existent.group"},
			},
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation (group-specific restriction does not exclude from all groups), got %d: %v", len(violations), violations)
	}
}

func TestEvaluateRoleDefinition_ClusterRoleAllowed(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{allNamespacesScope}},
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				AllowClusterRoles: true,
			},
		},
	}

	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole: authorizationv1alpha1.DefinitionClusterRole,
			TargetName: "test-role",
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	if len(violations) != 0 {
		t.Errorf("expected no violations when ClusterRoles are allowed, got %v", violations)
	}
}

func TestEvaluateRoleDefinition_MultipleLimits(t *testing.T) {
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				AllowClusterRoles:  false,
				ForbiddenVerbs:     []string{"delete"},
				ForbiddenResources: []string{"secrets"},
			},
		},
	}

	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
			TargetName:      "test-role",
			RestrictedVerbs: []string{"delete"},
			RestrictedResources: []metav1.APIResource{
				{Name: "secrets"},
			},
		},
	}

	violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
	// ClusterRole not allowed (1). Forbidden verb "delete" and resource "secrets"
	// are both in the restricted lists (excluded from role), so no violations there.
	if len(violations) != 1 {
		t.Errorf("expected 1 violation (ClusterRole only), got %d: %v", len(violations), violations)
	}
}

func TestEvaluateRoleDefinition_ForbiddenResourceVerbs(t *testing.T) {
	tests := []struct {
		name            string
		rules           []authorizationv1alpha1.ResourceVerbRule
		restrictedVerbs []string
		restrictedAPIs  []authorizationv1alpha1.RestrictedAPIGroup
		restrictedRes   []metav1.APIResource
		wantViolations  int
	}{
		{
			name: "resource excluded via RestrictedResources",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "secrets", APIGroup: "", Verbs: []string{"delete"}},
			},
			restrictedRes:  []metav1.APIResource{{Name: "secrets"}},
			wantViolations: 0,
		},
		{
			name: "resource excluded via RestrictedResources with matching group",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "certificates", APIGroup: "cert-manager.io", Verbs: []string{"create"}},
			},
			restrictedRes:  []metav1.APIResource{{Name: "certificates", Group: "cert-manager.io"}},
			wantViolations: 0,
		},
		{
			name: "resource excluded via RestrictedResources with different group",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "certificates", APIGroup: "cert-manager.io", Verbs: []string{"create"}},
			},
			restrictedRes:  []metav1.APIResource{{Name: "certificates", Group: "certificates.k8s.io"}},
			wantViolations: 1,
		},
		{
			name: "API group excluded via RestrictedAPIs",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "certificates", APIGroup: "certificates.k8s.io", Verbs: []string{"create"}},
			},
			restrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{{Name: "certificates.k8s.io"}},
			wantViolations: 0,
		},
		{
			name: "all verbs excluded via RestrictedVerbs",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "secrets", APIGroup: "", Verbs: []string{"delete", "patch"}},
			},
			restrictedVerbs: []string{"delete", "patch"},
			wantViolations:  0,
		},
		{
			name: "some verbs not restricted",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "secrets", APIGroup: "", Verbs: []string{"delete", "patch"}},
			},
			restrictedVerbs: []string{"delete"},
			wantViolations:  1,
		},
		{
			name: "no exclusion at all",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "secrets", APIGroup: "", Verbs: []string{"delete"}},
			},
			wantViolations: 1,
		},
		{
			name: "multiple rules mixed",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "secrets", APIGroup: "", Verbs: []string{"delete"}},
				{Resource: "pods", APIGroup: "", Verbs: []string{"create"}},
			},
			restrictedRes:  []metav1.APIResource{{Name: "secrets"}},
			wantViolations: 1, // pods/create not excluded
		},
		{
			name: "parent resource covers forbidden subresource verb",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "pods/exec", APIGroup: "", Verbs: []string{"create"}},
			},
			restrictedRes:  []metav1.APIResource{{Name: "pods"}},
			wantViolations: 0,
		},
		{
			name: "parent resource covers forbidden connect subresource regardless of verbs",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "nodes/proxy", APIGroup: "", Verbs: []string{"get"}},
			},
			restrictedRes: []metav1.APIResource{
				{Name: "nodes", Verbs: metav1.Verbs{"update"}},
			},
			wantViolations: 0,
		},
		{
			name: "wildcard resource and group excluded via RestrictedResources",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "*", APIGroup: "*", Verbs: []string{"delete"}},
			},
			restrictedRes:  []metav1.APIResource{{Name: "*"}},
			wantViolations: 0,
		},
		{
			name: "single resource does not cover wildcard resource verb rule",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "*", APIGroup: "*", Verbs: []string{"delete"}},
			},
			restrictedRes:  []metav1.APIResource{{Name: "pods"}},
			wantViolations: 1,
		},
		{
			name: "wildcard API group excluded via RestrictedAPIs",
			rules: []authorizationv1alpha1.ResourceVerbRule{
				{Resource: "deployments", APIGroup: "*", Verbs: []string{"delete"}},
			},
			restrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{{Name: "*"}},
			wantViolations: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &authorizationv1alpha1.RBACPolicy{
				Spec: authorizationv1alpha1.RBACPolicySpec{
					RoleLimits: &authorizationv1alpha1.RoleLimits{
						AllowClusterRoles:      true,
						ForbiddenResourceVerbs: tt.rules,
					},
				},
			}
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole:          authorizationv1alpha1.DefinitionClusterRole,
					TargetName:          "test-role",
					RestrictedVerbs:     tt.restrictedVerbs,
					RestrictedAPIs:      tt.restrictedAPIs,
					RestrictedResources: tt.restrictedRes,
				},
			}
			violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(p), rrd)
			if len(violations) != tt.wantViolations {
				t.Errorf("expected %d violations, got %d: %v", tt.wantViolations, len(violations), violations)
			}
		})
	}
}

func TestCheckMaxRulesPerRole_NoLimit(t *testing.T) {
	limits := &authorizationv1alpha1.RoleLimits{}
	if v := CheckMaxRulesPerRole(limits, 100); v != nil {
		t.Errorf("expected no violation when MaxRulesPerRole is nil, got: %v", v)
	}
}

func TestCheckMaxRulesPerRole_NilLimits(t *testing.T) {
	if v := CheckMaxRulesPerRole(nil, 100); v != nil {
		t.Errorf("expected no violation when limits is nil, got: %v", v)
	}
}

func TestCheckMaxRulesPerRole_WithinLimit(t *testing.T) {
	maxRules := int32(10)
	limits := &authorizationv1alpha1.RoleLimits{MaxRulesPerRole: &maxRules}
	if v := CheckMaxRulesPerRole(limits, 10); v != nil {
		t.Errorf("expected no violation when rule count equals max, got: %v", v)
	}
}

func TestCheckMaxRulesPerRole_ExceedsLimit(t *testing.T) {
	maxRules := int32(5)
	limits := &authorizationv1alpha1.RoleLimits{MaxRulesPerRole: &maxRules}
	v := CheckMaxRulesPerRole(limits, 10)
	if v == nil {
		t.Fatal("expected violation when rule count exceeds max")
	}
	if v.Field != "generated rules" {
		t.Errorf("unexpected field: %q", v.Field)
	}
}

// TestIsAPIGroupExcluded_VerbLevelChecks verifies that a RestrictedAPI entry with
// a specific version subset does NOT cause isAPIGroupExcluded to skip verb-level
// checks for ForbiddenResourceVerbs rules in that API group.
func TestIsAPIGroupExcluded_VerbLevelChecks(t *testing.T) {
	t.Run("fully restricted group skips verb check", func(t *testing.T) {
		// RestrictedAPIs lists "apps" with no version filter — fully restricted.
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps"}, // no Versions — fully excluded
				},
			},
		}
		// isAPIGroupExcluded should return true (group fully restricted)
		if !isAPIGroupExcluded(rrd, "apps") {
			t.Error("expected isAPIGroupExcluded=true for fully restricted group")
		}
	})

	t.Run("partially restricted group does not skip verb check", func(t *testing.T) {
		// RestrictedAPIs lists "apps" with a specific version — partial restriction only.
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps", Versions: []metav1.GroupVersionForDiscovery{{Version: "v1beta1"}}},
				},
			},
		}
		// isAPIGroupExcluded must return false so verb checks proceed
		if isAPIGroupExcluded(rrd, "apps") {
			t.Error("expected isAPIGroupExcluded=false for partially restricted group (specific version only)")
		}
	})

	t.Run("verb-scoped group does not skip verb check", func(t *testing.T) {
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps", Verbs: []string{"delete"}},
				},
			},
		}
		if isAPIGroupExcluded(rrd, "apps") {
			t.Error("expected isAPIGroupExcluded=false for verb-scoped restricted group")
		}
	})
}

func TestForbiddenResourceVerbs_PartialGroupRestriction_DoesNotSkipVerbs(t *testing.T) {
	// A ForbiddenResourceVerbs rule for "apps" group with "delete" verb.
	// The RRD lists "apps" in RestrictedAPIs with a specific version (partial restriction).
	// The partial restriction must NOT skip the verb check — delete must still be in RestrictedVerbs.
	policy := &authorizationv1alpha1.RBACPolicy{
		Spec: authorizationv1alpha1.RBACPolicySpec{
			RoleLimits: &authorizationv1alpha1.RoleLimits{
				AllowClusterRoles: true,
				ForbiddenResourceVerbs: []authorizationv1alpha1.ResourceVerbRule{
					{Resource: "deployments", APIGroup: "apps", Verbs: []string{"delete"}},
				},
			},
		},
	}

	t.Run("partial apps restriction and delete not in RestrictedVerbs is a violation", func(t *testing.T) {
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				TargetName: "test-role",
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					// Only v1beta1 is restricted, not all versions of apps
					{Name: "apps", Versions: []metav1.GroupVersionForDiscovery{{Version: "v1beta1"}}},
				},
				// delete NOT in RestrictedVerbs
				RestrictedVerbs: []string{"get", "list"},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) == 0 {
			t.Error("expected violation: partial apps group restriction should not skip the delete-verb check")
		}
	})

	t.Run("partial apps restriction but delete in RestrictedVerbs has no violation", func(t *testing.T) {
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				TargetName: "test-role",
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps", Versions: []metav1.GroupVersionForDiscovery{{Version: "v1beta1"}}},
				},
				RestrictedVerbs: []string{"delete"},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Errorf("expected no violations when delete is in RestrictedVerbs, got %v", violations)
		}
	})

	t.Run("fully restricted apps group skips verb check", func(t *testing.T) {
		// Fully restricted group (no version filter) should still skip the verb check.
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				TargetName: "test-role",
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps"}, // fully excluded (no version filter)
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Errorf("expected no violations when apps group is fully restricted, got %v", violations)
		}
	})

	t.Run("all-version group verb restriction covers matching forbidden verb", func(t *testing.T) {
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				TargetName: "test-role",
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps", Verbs: []string{"delete"}},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Errorf("expected no violations when apps/delete is covered by a group verb restriction, got %v", violations)
		}
	})

	t.Run("all-version group verb restriction does not cover other forbidden verbs", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				RoleLimits: &authorizationv1alpha1.RoleLimits{
					AllowClusterRoles: true,
					ForbiddenResourceVerbs: []authorizationv1alpha1.ResourceVerbRule{
						{Resource: "deployments", APIGroup: "apps", Verbs: []string{"delete", "patch"}},
					},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				TargetName: "test-role",
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps", Verbs: []string{"delete"}},
				},
			},
		}

		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 1 {
			t.Fatalf("expected one violation for uncovered patch verb, got %d: %v", len(violations), violations)
		}
	})

	t.Run("get verb on partially restricted group is not covered by delete-only ForbiddenResourceVerbs", func(t *testing.T) {
		// A ForbiddenResourceVerbs rule only covers "delete". "get" is allowed even if
		// the partial apps restriction is in place. This verifies our fix doesn't over-restrict.
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				TargetName: "test-role",
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps", Versions: []metav1.GroupVersionForDiscovery{{Version: "v1beta1"}}},
				},
				RestrictedVerbs: []string{"delete"},
			},
		}
		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		// Only "delete" is a ForbiddenResourceVerb. Since delete IS in RestrictedVerbs,
		// no violation should be reported.
		if len(violations) != 0 {
			t.Errorf("expected no violations (delete is covered), got %v", violations)
		}
	})
}

func TestEvaluateRoleDefinition_AppliesToScope(t *testing.T) {
	t.Run("targetNamespace in static list is allowed", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					Namespaces: []string{"namespace-a"},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "namespace-a",
			},
		}
		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Errorf("expected no violations for targetNamespace in scope, got %v", violations)
		}
	})

	t.Run("targetNamespace outside static list is a violation", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					Namespaces: []string{"namespace-a"},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "namespace-b",
			},
		}
		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 1 {
			t.Fatalf("expected 1 violation for targetNamespace outside scope, got %d: %v", len(violations), violations)
		}
		if violations[0].Field != "spec.targetNamespace" {
			t.Errorf("expected field spec.targetNamespace, got %q", violations[0].Field)
		}
	})

	t.Run("ClusterRole requires explicit global scope", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					Namespaces: []string{"namespace-a"},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				TargetName: "test-role",
			},
		}
		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 1 {
			t.Fatalf("expected 1 cluster scope violation, got %d: %v", len(violations), violations)
		}
		if violations[0].Field != "spec.targetRole" {
			t.Errorf("expected field spec.targetRole, got %q", violations[0].Field)
		}
	})

	t.Run("ClusterRole allowed with explicit global scope", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					Namespaces: []string{allNamespacesScope},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				TargetName: "test-role",
			},
		}
		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Errorf("expected no violations for ClusterRole with global scope, got %v", violations)
		}
	})

	t.Run("global cluster scope plus selector still restricts namespaced Role targets", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					Namespaces:        []string{allNamespacesScope},
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "namespace-b",
			},
		}
		lg := &fakeLabelGetter{namespaces: map[string]map[string]string{
			"namespace-b": {"team": "b"},
		}}
		violations := EvaluateRoleDefinitionWithLabels(context.Background(), policyWithDefaultRoleLimits(policy), rrd, lg)
		if len(violations) != 1 {
			t.Fatalf("expected 1 violation for selector-bounded targetNamespace, got %d: %v", len(violations), violations)
		}
		if violations[0].Field != "spec.targetNamespace" {
			t.Errorf("expected field spec.targetNamespace, got %q", violations[0].Field)
		}
	})

	t.Run("global cluster scope plus selector still allows ClusterRole targets", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					Namespaces:        []string{allNamespacesScope},
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				TargetName: "test-role",
			},
		}
		violations := EvaluateRoleDefinition(policyWithDefaultRoleLimits(policy), rrd)
		if len(violations) != 0 {
			t.Errorf("expected no violations for ClusterRole with wildcard cluster scope, got %v", violations)
		}
	})

	t.Run("selector-only scope allows matching targetNamespace", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "namespace-a",
			},
		}
		lg := &fakeLabelGetter{namespaces: map[string]map[string]string{
			"namespace-a": {"team": "a"},
		}}
		violations := EvaluateRoleDefinitionWithLabels(context.Background(), policyWithDefaultRoleLimits(policy), rrd, lg)
		if len(violations) != 0 {
			t.Errorf("expected no violations for selector-matching targetNamespace, got %v", violations)
		}
	})

	t.Run("selector-only scope rejects non-matching targetNamespace", func(t *testing.T) {
		policy := &authorizationv1alpha1.RBACPolicy{
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"team": "a"}},
				},
			},
		}
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
				TargetName:      "test-role",
				TargetNamespace: "namespace-b",
			},
		}
		lg := &fakeLabelGetter{namespaces: map[string]map[string]string{
			"namespace-b": {"team": "b"},
		}}
		violations := EvaluateRoleDefinitionWithLabels(context.Background(), policyWithDefaultRoleLimits(policy), rrd, lg)
		if len(violations) != 1 {
			t.Fatalf("expected 1 violation for selector-nonmatching targetNamespace, got %d: %v", len(violations), violations)
		}
	})
}
