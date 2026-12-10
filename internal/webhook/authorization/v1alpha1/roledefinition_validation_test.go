// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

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
