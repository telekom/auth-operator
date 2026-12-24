// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

func TestResourceRestrictionAdmission(t *testing.T) {
	scheme := runtime.NewScheme()
	NewWithT(t).Expect(authorizationv1alpha1.AddToScheme(scheme)).To(Succeed())
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&authorizationv1alpha1.RBACPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "restriction-policy"},
	}).Build()
	for _, tt := range []struct {
		name     string
		resource string
		verbs    metav1.Verbs
		wantErr  bool
		wantRead bool
	}{
		{name: "uppercase", resource: "secrets", verbs: metav1.Verbs{"Get", "LIST"}, wantErr: true},
		{name: "empty verb", resource: "secrets", verbs: metav1.Verbs{""}, wantErr: true},
		{name: "whitespace", resource: "secrets", verbs: metav1.Verbs{"get "}, wantErr: true},
		{name: "unicode whitespace", resource: "secrets", verbs: metav1.Verbs{"get\u00a0"}, wantErr: true},
		{name: "vertical tab", resource: "secrets", verbs: metav1.Verbs{"get\v"}, wantErr: true},
		{name: "comma separated", resource: "secrets", verbs: metav1.Verbs{"get,list"}, wantErr: true},
		{name: "zero width space", resource: "secrets", verbs: metav1.Verbs{"get\u200b"}, wantErr: true},
		{name: "digits", resource: "secrets", verbs: metav1.Verbs{"get1"}, wantErr: true},
		{name: "invalid impersonation mode", resource: "secrets", verbs: metav1.Verbs{"impersonate:unknown"}, wantErr: true},
		{name: "over length", resource: "secrets", verbs: metav1.Verbs{strings.Repeat("a", 64)}, wantErr: true},
		{name: "custom verb", resource: "widgets", verbs: metav1.Verbs{"use"}},
		{name: "maximum length", resource: "widgets", verbs: metav1.Verbs{strings.Repeat("a", 63)}},
		{name: "constrained impersonation", resource: "widgets", verbs: metav1.Verbs{"impersonate:user-info"}},
		{name: "constrained impersonation action", resource: "widgets", verbs: metav1.Verbs{"impersonate-on:associated-node:get"}},
		{name: "wildcard", resource: "pods", verbs: metav1.Verbs{"*"}},
		{name: "legacy all", resource: "pods", verbs: metav1.Verbs{"all"}},
		{name: "empty list", resource: "pods", verbs: metav1.Verbs{}},
		{name: "partial read", resource: "configmaps", verbs: metav1.Verbs{"get", "list"}, wantRead: true},
		{name: "all read verbs", resource: "configmaps", verbs: metav1.Verbs{"get", "list", "watch"}},
		{name: "partial connect", resource: "pods/exec", verbs: metav1.Verbs{"create"}},
		{name: "parent", resource: "nodes", verbs: metav1.Verbs{"update"}},
		{name: "wildcard parent", resource: "*", verbs: metav1.Verbs{"get"}, wantRead: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			restrictions := []metav1.APIResource{{Name: tt.resource, Verbs: tt.verbs}}
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "test-restriction"},
				Spec:       authorizationv1alpha1.RoleDefinitionSpec{TargetRole: authorizationv1alpha1.DefinitionClusterRole, TargetName: "test-restriction", RestrictedResources: restrictions},
			}
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "test-restricted-restriction"},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole, TargetName: "test-restricted-restriction",
					PolicyRef: authorizationv1alpha1.RBACPolicyReference{Name: "restriction-policy"}, RestrictedResources: restrictions,
				},
			}
			rdValidator := &RoleDefinitionValidator{Client: c}
			rrdValidator := &RestrictedRoleDefinitionValidator{Client: c}
			oldRD := rd.DeepCopy()
			oldRD.Spec.RestrictedResources = nil
			oldRRD := rrd.DeepCopy()
			oldRRD.Spec.RestrictedResources = nil
			for i, check := range []func() (admission.Warnings, error){
				func() (admission.Warnings, error) { return rdValidator.ValidateCreate(context.Background(), rd) },
				func() (admission.Warnings, error) { return rdValidator.ValidateUpdate(context.Background(), oldRD, rd) },
				func() (admission.Warnings, error) { return rrdValidator.ValidateCreate(context.Background(), rrd) },
				func() (admission.Warnings, error) {
					return rrdValidator.ValidateUpdate(context.Background(), oldRRD, rrd)
				},
			} {
				warnings, err := check()
				if tt.wantErr {
					NewWithT(t).Expect(err).To(MatchError(ContainSubstring("spec.restrictedResources[0].verbs[0]")))
					continue
				}
				NewWithT(t).Expect(err).NotTo(HaveOccurred())
				message := strings.Join(warnings, "\n")
				NewWithT(t).Expect(strings.Contains(message, "get/list/watch")).To(Equal(tt.wantRead))
				// An empty group is every group, roles included, only for RestrictedRoleDefinition.
				NewWithT(t).Expect(strings.Contains(message, "bind or escalate")).To(Equal(tt.resource == "*" && i >= 2))
			}
			if tt.wantErr {
				legacyRD := rd.DeepCopy()
				legacyRD.Labels = map[string]string{"updated": "true"}
				legacyRRD := rrd.DeepCopy()
				legacyRRD.Labels = map[string]string{"updated": "true"}
				for _, check := range []func() (admission.Warnings, error){
					func() (admission.Warnings, error) {
						return rdValidator.ValidateUpdate(context.Background(), rd, legacyRD)
					},
					func() (admission.Warnings, error) {
						return rrdValidator.ValidateUpdate(context.Background(), rrd, legacyRRD)
					},
				} {
					warnings, err := check()
					NewWithT(t).Expect(err).NotTo(HaveOccurred())
					NewWithT(t).Expect(strings.Join(warnings, "\n")).To(ContainSubstring("entire matching resource to be excluded"))
				}
			}
		})
	}

	t.Run("warnings remain bounded", func(t *testing.T) {
		resources := make([]metav1.APIResource, 128)
		for i := range resources {
			resources[i] = metav1.APIResource{Name: "pods", Verbs: metav1.Verbs{"get"}}
		}
		NewWithT(t).Expect(resourceRestrictionWarnings(resources, false)).To(HaveLen(1))
	})

	t.Run("legacy invalid verbs warn about full exclusion, not partial reads", func(t *testing.T) {
		resources := []metav1.APIResource{{Name: "secrets", Verbs: metav1.Verbs{"get", "LIST"}}}
		warnings := resourceRestrictionWarnings(resources, false)
		NewWithT(t).Expect(warnings).To(HaveLen(1))
		NewWithT(t).Expect(warnings[0]).To(ContainSubstring("entire matching resource to be excluded"))
	})
}

func TestResourceRestrictionWarningsNameRemainingAccess(t *testing.T) {
	const (
		unknown      = "not Kubernetes verbs"
		bindEscalate = "bind or escalate"
	)
	writes := metav1.Verbs{"create", "update", "patch", "delete", "deletecollection"}
	for _, tt := range []struct {
		name                 string
		resource             metav1.APIResource
		emptyGroupMatchesAll bool
		want                 string
	}{
		{name: "unknown verb", resource: metav1.APIResource{Name: "secrets", Verbs: metav1.Verbs{"read"}}, want: unknown},
		{name: "known special verbs", resource: metav1.APIResource{Name: "signers", Verbs: metav1.Verbs{"approve", "sign", "impersonate:user-info"}}},
		{name: "clusterroles writes", resource: metav1.APIResource{Name: "clusterroles", Group: "rbac.authorization.k8s.io", Verbs: writes}, want: bindEscalate},
		{name: "wildcard entry", resource: metav1.APIResource{Name: "*", Group: "*", Verbs: writes}, want: bindEscalate},
		{name: "only bind restricted", resource: metav1.APIResource{Name: "roles", Group: "*", Verbs: metav1.Verbs{"bind"}}, want: bindEscalate},
		{name: "bind and escalate restricted", resource: metav1.APIResource{Name: "roles", Group: "*", Verbs: metav1.Verbs{"bind", "escalate"}}},
		{name: "full exclusion", resource: metav1.APIResource{Name: "roles", Group: "*", Verbs: metav1.Verbs{"*"}}},
		{name: "empty group is core", resource: metav1.APIResource{Name: "*", Verbs: writes}},
		{name: "empty group is every group", resource: metav1.APIResource{Name: "*", Verbs: writes}, emptyGroupMatchesAll: true, want: bindEscalate},
	} {
		t.Run(tt.name, func(t *testing.T) {
			excluded := metav1.APIResource{Name: "nodes", Verbs: metav1.Verbs{"*"}}
			warnings := resourceRestrictionWarnings([]metav1.APIResource{tt.resource, excluded, tt.resource}, tt.emptyGroupMatchesAll)
			if tt.want == "" {
				NewWithT(t).Expect(warnings).To(BeEmpty())
				return
			}
			NewWithT(t).Expect(warnings).To(ConsistOf(And(HavePrefix("spec.restrictedResources[0 2]:"), ContainSubstring(tt.want))))
		})
	}
}

func TestResourceRestrictionLegacyUpdateMatching(t *testing.T) {
	scheme := runtime.NewScheme()
	NewWithT(t).Expect(authorizationv1alpha1.AddToScheme(scheme)).To(Succeed())
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(&authorizationv1alpha1.RBACPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "restriction-policy"},
	}).Build()
	previous := []metav1.APIResource{
		{Name: "secrets", Group: "", Verbs: metav1.Verbs{"Get"}},
		{Name: "secrets", Group: "", Verbs: metav1.Verbs{"LIST"}},
		{Name: "secrets", Group: "apps", Verbs: metav1.Verbs{"Watch"}},
	}
	for _, tt := range []struct {
		name        string
		restriction metav1.APIResource
		wantErr     bool
	}{
		{name: "duplicates and reordered old entries", restriction: metav1.APIResource{Name: "secrets", Verbs: metav1.Verbs{"LIST", "Get", "Get"}}},
		{name: "matching group", restriction: metav1.APIResource{Name: "secrets", Group: "apps", Verbs: metav1.Verbs{"Watch"}}},
		{name: "different resource", restriction: metav1.APIResource{Name: "configmaps", Verbs: metav1.Verbs{"Get"}}, wantErr: true},
		{name: "different group", restriction: metav1.APIResource{Name: "secrets", Group: "apps", Verbs: metav1.Verbs{"Get"}}, wantErr: true},
		{name: "different invalid verb", restriction: metav1.APIResource{Name: "secrets", Verbs: metav1.Verbs{"GET"}}, wantErr: true},
		{name: "many new invalid verbs", restriction: metav1.APIResource{Name: "secrets", Verbs: slices.Repeat([]string{"GET"}, 1000)}, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "test-restriction"},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-restriction", RestrictedResources: previous},
			}
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "test-restricted-restriction"},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-restricted-restriction", PolicyRef: authorizationv1alpha1.RBACPolicyReference{Name: "restriction-policy"},
					RestrictedResources: previous},
			}
			nextRD := rd.DeepCopy()
			nextRD.Spec.RestrictedResources = []metav1.APIResource{tt.restriction}
			nextRRD := rrd.DeepCopy()
			nextRRD.Spec.RestrictedResources = []metav1.APIResource{tt.restriction}
			checks := []func() (admission.Warnings, error){
				func() (admission.Warnings, error) {
					return (&RoleDefinitionValidator{Client: c}).ValidateUpdate(context.Background(), rd, nextRD)
				},
				func() (admission.Warnings, error) {
					return (&RestrictedRoleDefinitionValidator{Client: c}).ValidateUpdate(context.Background(), rrd, nextRRD)
				},
			}
			for _, check := range checks {
				warnings, err := check()
				if tt.wantErr {
					NewWithT(t).Expect(err).To(MatchError(ContainSubstring("spec.restrictedResources[0].verbs[0]")))
					if tt.name == "many new invalid verbs" {
						NewWithT(t).Expect(err).To(MatchError(ContainSubstring("additional invalid verbs may not be reported")))
						var status *apierrors.StatusError
						NewWithT(t).Expect(errors.As(err, &status)).To(BeTrue())
						NewWithT(t).Expect(status.ErrStatus.Details.Causes).To(HaveLen(20))
					}
				} else {
					NewWithT(t).Expect(err).NotTo(HaveOccurred())
					NewWithT(t).Expect(strings.Join(warnings, "\n")).To(ContainSubstring("entire matching resource to be excluded"))
				}
			}
		})
	}
}

func safeAggregateFromSelectorLabels() map[string]string {
	return map[string]string{
		aggregateFromFragmentLabelKey: aggregateFromFragmentLabelValue,
		aggregateFromScopeLabelKey:    "team",
	}
}

// NOTE: This test proves that validateRoleDefinitionSpec() processes fields correctly.
// It does NOT test that the CRD's OpenAPI schema itself rejects invalid patterns.
// Schema validation is handled by the Kubernetes API server.
// A webhook or envtest would be needed to test schema rejections end-to-end.
func TestValidateRoleDefinitionSpec(t *testing.T) {
	tests := []struct {
		name    string
		rd      *authorizationv1alpha1.RoleDefinition
		wantErr string
	}{
		{
			name: "valid ClusterRole with no aggregation",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
				},
			},
		},
		{
			name: "valid ClusterRole with metrics access",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:           authorizationv1alpha1.DefinitionClusterRole,
					TargetName:           "test-role",
					MetricsAccessAllowed: true,
				},
			},
		},
		{
			name: "valid ClusterRole with RFC1123 subdomain targetName",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: strings.Repeat("a", 63) + "." + strings.Repeat("b", 63),
				},
			},
		},
		{
			name: "valid ClusterRole with aggregationLabels",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregationLabels: map[string]string{
						"custom.example.com/aggregate-to-monitoring": "true",
					},
				},
			},
		},
		{
			name: "valid ClusterRole with aggregateFrom",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
				},
			},
		},
		{
			name: "reject aggregationLabels on Role",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-role",
					TargetNamespace: "default",
					AggregationLabels: map[string]string{
						"rbac.authorization.k8s.io/aggregate-to-view": "true",
					},
				},
			},
			wantErr: "aggregationLabels can only be used when targetRole is 'ClusterRole'",
		},
		{
			name: "reject metrics access on Role",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:           authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:           "test-role",
					TargetNamespace:      "default",
					MetricsAccessAllowed: true,
				},
			},
			wantErr: "metricsAccessAllowed may only be set when targetRole is 'ClusterRole'",
		},
		{
			name: "reject metadata aggregation label on Role",
			rd: &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-role",
					Labels: map[string]string{
						rbacv1.GroupName + "/aggregate-to-view": "true",
					},
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-role",
					TargetNamespace: "default",
				},
			},
			wantErr: "metadata labels propagate",
		},
		{
			name: "reject aggregateFrom on Role",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-role",
					TargetNamespace: "default",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
				},
			},
			wantErr: "aggregateFrom can only be used when targetRole is 'ClusterRole'",
		},
		{
			name: "reject aggregateFrom with restrictedApis",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{{Name: "apps"}},
				},
			},
			wantErr: "aggregateFrom is mutually exclusive",
		},
		{
			name: "reject aggregateFrom with restrictedResources",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
					RestrictedResources: []metav1.APIResource{{Name: "secrets"}},
				},
			},
			wantErr: "aggregateFrom is mutually exclusive",
		},
		{
			name: "reject aggregateFrom with restrictedVerbs",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
					RestrictedVerbs: []string{"delete"},
				},
			},
			wantErr: "aggregateFrom is mutually exclusive",
		},
		{
			name: "reject aggregateFrom with metrics access",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
					MetricsAccessAllowed: true,
				},
			},
			wantErr: "aggregateFrom is mutually exclusive with metricsAccessAllowed",
		},
		{
			name: "reject aggregateFrom with empty selectors",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{},
					},
				},
			},
			wantErr: "must have at least one clusterRoleSelector",
		},
		{
			name: "reject aggregateFrom without fragment label",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: map[string]string{
								"t-caas.telekom.com/aggregate-scope": "team",
							}},
						},
					},
				},
			},
			wantErr: "t-caas.telekom.com/rbac-fragment",
		},
		{
			name: "reject aggregateFrom with system label",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: map[string]string{
								"t-caas.telekom.com/rbac-fragment":   "true",
								"t-caas.telekom.com/aggregate-scope": "team",
								"kubernetes.io/bootstrapping":        "rbac-defaults",
							}},
						},
					},
				},
			},
			wantErr: "aggregateFrom selectors may only use",
		},
		{
			name: "reject aggregateFrom with matchExpressions",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-role",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{{
							MatchLabels: safeAggregateFromSelectorLabels(),
							MatchExpressions: []metav1.LabelSelectorRequirement{{
								Key:      "t-caas.telekom.com/aggregate-scope",
								Operator: metav1.LabelSelectorOpExists,
							}},
						}},
					},
				},
			},
			wantErr: "matchExpressions are not allowed",
		},
		{
			name: "reject missing target fields",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{},
			},
			wantErr: "targetRole is required",
		},
		{
			name: "reject invalid targetRole",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: "InvalidRole",
					TargetName: "test-role",
				},
			},
			wantErr: "supported values: \"ClusterRole\", \"Role\"",
		},
		{
			name: "reject invalid targetNamespace",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-role",
					TargetNamespace: "Bad/Name",
				},
			},
			wantErr: "spec.targetNamespace",
		},
		{
			name: "reject Role without targetNamespace",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName: "test-role",
				},
			},
			wantErr: "targetNamespace is required when targetRole is 'Role'",
		},
		{
			name: "reject ClusterRole with targetNamespace",
			rd: &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-role",
					TargetNamespace: "default",
				},
			},
			wantErr: "targetNamespace must be empty when targetRole is 'ClusterRole'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			err := validateRoleDefinitionSpec(tt.rd)
			if tt.wantErr == "" {
				g.Expect(err).NotTo(HaveOccurred())
			} else {
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring(tt.wantErr))
			}
		})
	}
}
