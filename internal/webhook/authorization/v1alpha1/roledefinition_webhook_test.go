/*
Copyright © 2026 Deutsche Telekom AG
SPDX-License-Identifier: Apache-2.0
*/
package v1alpha1

import (
	"errors"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

var _ = Describe("RoleDefinition Webhook", func() {

	Context("When creating RoleDefinition under Validating Webhook", func() {

		It("Should validate resource restriction verbs on create and update", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "test-resource-restriction-verbs"},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole, TargetName: "test-resource-restriction-verbs",
					RestrictedResources: []metav1.APIResource{{
						Name: "nodes", Kind: "Node", SingularName: "node", Verbs: metav1.Verbs{"Get"},
					}},
				},
			}
			Expect(k8sClient.Create(ctx, rd, client.DryRunAll)).To(MatchError(ContainSubstring("must be nonempty and lowercase")))
			rd.Spec.RestrictedResources[0].Verbs = metav1.Verbs{"*"}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			DeferCleanup(k8sClient.Delete, ctx, rd)
			rd.Spec.RestrictedResources[0].Verbs = metav1.Verbs{"GET"}
			Expect(k8sClient.Update(ctx, rd, client.DryRunAll)).To(MatchError(ContainSubstring("must be nonempty and lowercase")))
		})

		It("Should allow unchanged legacy resource restriction verbs on updates", func() {
			oldRD := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "test-legacy-resource-restriction-verb"},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole, TargetName: "test-legacy-resource-restriction-verb",
					RestrictedResources: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"Get"}}},
				},
			}
			newRD := oldRD.DeepCopy()
			newRD.Labels = map[string]string{"updated": "true"}

			validator := &RoleDefinitionValidator{Client: k8sClient}
			warnings, err := validator.ValidateUpdate(ctx, oldRD, newRD)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(ContainElement(ContainSubstring("verb matching is case-sensitive")))
			Expect(warnings).To(ContainElement(ContainSubstring("do not restrict access")))

			newRD.Spec.RestrictedResources[0].Verbs = append(newRD.Spec.RestrictedResources[0].Verbs, "GET")
			_, err = validator.ValidateUpdate(ctx, oldRD, newRD)
			Expect(err).To(MatchError(ContainSubstring("must be nonempty and lowercase")))
		})

		It("Should admit a valid ClusterRole RoleDefinition", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-valid-clusterrole",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-valid-clusterrole",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())

			// Cleanup
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should admit metrics access on a ClusterRole RoleDefinition", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-valid-metrics-clusterrole",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:           authorizationv1alpha1.DefinitionClusterRole,
					TargetName:           "test-valid-metrics-clusterrole",
					ScopeNamespaced:      false,
					MetricsAccessAllowed: true,
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should admit a valid namespaced Role RoleDefinition", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-valid-role",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-valid-role",
					TargetNamespace: "default",
					ScopeNamespaced: true,
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())

			// Cleanup
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should deny metrics access on a namespaced Role", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-metrics-role",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:           authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:           "test-metrics-role",
					TargetNamespace:      "default",
					ScopeNamespaced:      true,
					MetricsAccessAllowed: true,
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("metricsAccessAllowed may only be set when targetRole is 'ClusterRole'"))
		})

		It("Should deny when targetRole is Role but targetNamespace is empty", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-role-no-ns",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-role-no-ns",
					ScopeNamespaced: true,
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("targetNamespace is required when targetRole is 'Role'"))
		})

		It("Should deny when targetRole is ClusterRole but targetNamespace is set", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-cr-with-ns",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-cr-with-ns",
					TargetNamespace: "default",
					ScopeNamespaced: false,
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("targetNamespace must be empty when targetRole is 'ClusterRole'"))
		})

		It("Should deny duplicate targetName for the same targetRole", func() {
			rd1 := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-dup-first",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "shared-target-name",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rd1)).To(Succeed())

			// DryRun verifies duplicate admission behavior without leaving behind
			// the rejected object.
			rd2 := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-dup-second",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "shared-target-name",
					ScopeNamespaced: false,
				},
			}
			Eventually(func(g Gomega) {
				err := k8sClient.Create(ctx, rd2.DeepCopy(), client.DryRunAll)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("spec.targetName"))
			}).WithTimeout(10 * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			// Cleanup
			Expect(k8sClient.Delete(ctx, rd1)).To(Succeed())
		})

		It("Should allow same targetName for different targetRoles", func() {
			rd1 := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-same-name-cr",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "cross-role-target",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rd1)).To(Succeed())

			// DryRun verifies cross-role allowance before creating the object.
			rd2 := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-same-name-role",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "cross-role-target",
					TargetNamespace: "default",
					ScopeNamespaced: true,
				},
			}
			Eventually(func(g Gomega) {
				// DryRun: Cache must have synced rd1 for this check to be meaningful.
				// The webhook should allow this since targetRoles differ.
				err := k8sClient.Create(ctx, rd2.DeepCopy(), client.DryRunAll)
				g.Expect(err).NotTo(HaveOccurred())
			}).WithTimeout(10 * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			// Now actually create rd2.
			Expect(k8sClient.Create(ctx, rd2)).To(Succeed())

			// Cleanup
			Expect(k8sClient.Delete(ctx, rd1)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd2)).To(Succeed())
		})

		It("Should allow same targetName for namespaced Role targets in different namespaces", func() {
			rd1 := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-same-name-role-team-a",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "shared-role-name",
					TargetNamespace: "team-a",
					ScopeNamespaced: true,
				},
			}
			Expect(k8sClient.Create(ctx, rd1)).To(Succeed())

			rd2 := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-same-name-role-team-b",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "shared-role-name",
					TargetNamespace: "team-b",
					ScopeNamespaced: true,
				},
			}
			Eventually(func(g Gomega) {
				err := k8sClient.Create(ctx, rd2.DeepCopy(), client.DryRunAll)
				g.Expect(err).NotTo(HaveOccurred())
			}).WithTimeout(10 * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Create(ctx, rd2)).To(Succeed())

			Expect(k8sClient.Delete(ctx, rd1)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd2)).To(Succeed())
		})

		It("Should admit a ClusterRole with aggregationLabels", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-labels",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-labels",
					ScopeNamespaced: false,
					AggregationLabels: map[string]string{
						"custom.example.com/aggregate-to-monitoring": "true",
					},
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should deny aggregationLabels on a namespaced Role", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-labels-role",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-agg-labels-role",
					TargetNamespace: "default",
					ScopeNamespaced: true,
					AggregationLabels: map[string]string{
						"rbac.authorization.k8s.io/aggregate-to-view": "true",
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("aggregationLabels can only be used when targetRole is 'ClusterRole'"))
		})

		It("Should admit a ClusterRole with aggregateFrom", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-from",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-from",
					ScopeNamespaced: false,
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should deny aggregateFrom on a namespaced Role", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-from-role",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-agg-from-role",
					TargetNamespace: "default",
					ScopeNamespaced: true,
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("aggregateFrom can only be used when targetRole is 'ClusterRole'"))
		})

		It("Should deny aggregateFrom with restrictedVerbs", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-restricted",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-restricted",
					ScopeNamespaced: false,
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
					RestrictedVerbs: []string{"delete"},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("aggregateFrom is mutually exclusive"))
		})

		It("Should deny aggregateFrom with metrics access", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-metrics-access",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-agg-metrics-access",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
					MetricsAccessAllowed: true,
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("aggregateFrom is mutually exclusive with metricsAccessAllowed"))
		})

		It("Should deny aggregateFrom with empty selectors", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-empty-sel",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-empty-sel",
					ScopeNamespaced: false,
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("must have at least one clusterRoleSelector"))
		})

		It("Should deny aggregation labels targeting cluster-admin", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-builtin-cluster-admin",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-builtin-cluster-admin",
					ScopeNamespaced: false,
					AggregationLabels: map[string]string{
						"rbac.authorization.k8s.io/aggregate-to-cluster-admin": "true",
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred(), "expected rejection for aggregate-to-cluster-admin")
			Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden status error")
			Expect(err.Error()).To(ContainSubstring("Kubernetes RBAC aggregation labels"))
		})

		It("Should deny Kubernetes RBAC aggregation labels", func() {
			for _, target := range []string{"cluster-admin", "admin", "edit", "view"} {
				rd := &authorizationv1alpha1.RoleDefinition{
					ObjectMeta: metav1.ObjectMeta{
						Name: "test-agg-denied-" + target,
					},
					Spec: authorizationv1alpha1.RoleDefinitionSpec{
						TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
						TargetName:      "test-agg-denied-" + target,
						ScopeNamespaced: false,
						AggregationLabels: map[string]string{
							"rbac.authorization.k8s.io/aggregate-to-" + target: "true",
						},
					},
				}
				err := k8sClient.Create(ctx, rd)
				Expect(err).To(HaveOccurred(), "expected rejection for aggregate-to-%s", target)
				Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden status error")
				Expect(err.Error()).To(ContainSubstring("Kubernetes RBAC aggregation labels"))
			}
		})

		It("Should deny Kubernetes RBAC aggregation labels on metadata", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-metadata-denied",
					Labels: map[string]string{
						"rbac.authorization.k8s.io/aggregate-to-view": "true",
					},
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-metadata-denied",
					ScopeNamespaced: false,
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred(), "expected metadata aggregate-to-view rejection")
			Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden status error")
			Expect(err.Error()).To(ContainSubstring("metadata labels propagate"))
		})

		It("Should deny Kubernetes RBAC aggregation labels on Role metadata", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-role-agg-metadata-denied",
					Labels: map[string]string{
						rbacv1.GroupName + "/aggregate-to-view": "true",
					},
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-role-agg-metadata-denied",
					TargetNamespace: "default",
					ScopeNamespaced: true,
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred(), "expected Role metadata aggregate-to-view rejection")
			Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden status error")
			Expect(err.Error()).To(ContainSubstring("metadata labels propagate"))
		})

		It("Should deny aggregateFrom with empty selector criteria", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-empty-criteria",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-empty-criteria",
					ScopeNamespaced: false,
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{}, // empty selector — no matchLabels, no matchExpressions
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("empty selector would match all ClusterRoles"))
		})

		It("Should deny aggregateFrom selectors without rbac fragment marker", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-missing-fragment",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-missing-fragment",
					ScopeNamespaced: false,
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{{
							MatchLabels: map[string]string{
								"t-caas.telekom.com/aggregate-scope": "team",
							},
						}},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden status error")
			Expect(err.Error()).To(ContainSubstring("t-caas.telekom.com/rbac-fragment"))
		})

		It("Should deny aggregateFrom selectors with system labels", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-system-selector",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-system-selector",
					ScopeNamespaced: false,
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{{
							MatchLabels: map[string]string{
								"t-caas.telekom.com/rbac-fragment":   "true",
								"t-caas.telekom.com/aggregate-scope": "team",
								"kubernetes.io/bootstrapping":        "rbac-defaults",
							},
						}},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden status error")
			Expect(err.Error()).To(ContainSubstring("aggregateFrom selectors may only use"))
		})

		It("Should deny aggregateFrom selectors with matchExpressions", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-match-expressions",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-agg-match-expressions",
					ScopeNamespaced: false,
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
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsForbidden(err)).To(BeTrue(), "expected Forbidden status error")
			Expect(err.Error()).To(ContainSubstring("matchExpressions are not allowed"))
		})
	})

	Context("RestrictedAPIs version validation", func() {

		It("Should admit a RoleDefinition with valid API version strings", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-valid-versions",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-valid-versions",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{
							Name: "apps",
							Versions: []metav1.GroupVersionForDiscovery{
								{GroupVersion: "apps/v1", Version: "v1"},
								{GroupVersion: "apps/v1alpha1", Version: "v1alpha1"},
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should deny a version missing the 'v' prefix", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-bad-version-prefix",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-bad-version-prefix",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{
							Name: "apps",
							Versions: []metav1.GroupVersionForDiscovery{
								{GroupVersion: "apps/1.0", Version: "1.0"},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("must start with 'v'"))
		})

		It("Should deny a version exceeding 20 characters", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-version-too-long",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-version-too-long",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{
							Name: "apps",
							Versions: []metav1.GroupVersionForDiscovery{
								{GroupVersion: "apps/v12345678901234567890", Version: "v12345678901234567890"},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("must start with 'v' and be at most 20 characters"))
		})

		It("Should admit a version at exactly 20 characters", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-version-boundary",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-version-boundary",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{
							Name: "apps",
							Versions: []metav1.GroupVersionForDiscovery{
								{GroupVersion: "apps/v1234567890123456789", Version: "v1234567890123456789"},
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})
	})

	Context("Update Immutability", func() {
		It("should deny update that changes targetRole", func() {
			// Create a Role-scoped RD (valid initial state with targetNamespace).
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-immut-targetrole",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-immut-targetrole",
					TargetNamespace: "default",
					ScopeNamespaced: true,
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())

			// Changing targetRole to ClusterRole is a valid new state on its
			// own, but our immutability check must reject the mutation.
			rd.Spec.TargetRole = authorizationv1alpha1.DefinitionClusterRole
			rd.Spec.TargetNamespace = ""
			err := k8sClient.Update(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.targetRole"))
			Expect(err.Error()).To(ContainSubstring("immutable"))

			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("should deny update that changes targetName", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-immut-targetname",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-immut-targetname",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())

			rd.Spec.TargetName = "changed-target-name"
			err := k8sClient.Update(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.targetName"))
			Expect(err.Error()).To(ContainSubstring("immutable"))

			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("should deny update that changes targetNamespace", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-immut-targetnamespace",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-immut-targetnamespace",
					TargetNamespace: "team-a",
					ScopeNamespaced: true,
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())

			rd.Spec.TargetNamespace = "team-b"
			err := k8sClient.Update(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.targetNamespace"))
			Expect(err.Error()).To(ContainSubstring("immutable"))

			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("should allow update that does not change targetRole or targetName", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-immut-allowed",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-immut-allowed",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())

			// Only change scopeNamespaced (allowed)
			rd.Spec.ScopeNamespaced = true
			Expect(k8sClient.Update(ctx, rd)).To(Succeed())

			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})
	})

	Context("MaxItems and field validation constraints", func() {

		It("should reject RestrictedVerbs exceeding MaxItems=64", func() {
			// MaxItems was raised from 16 to 64 when constrained impersonation verbs
			// became expressible: each mode x verb combination is a separate entry.
			verbs := make([]string, 65)
			for i := range verbs {
				verbs[i] = "get"
			}
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-maxitems-verbs",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-maxitems-verbs",
					ScopeNamespaced: false,
					RestrictedVerbs: verbs,
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "expected Invalid status reason")
			statusErr := &apierrors.StatusError{}
			Expect(errors.As(err, &statusErr)).To(BeTrue())
			Expect(statusErr.ErrStatus.Details.Causes).To(ContainElement(
				Satisfy(func(c metav1.StatusCause) bool {
					return c.Field == "spec.restrictedVerbs"
				}),
			), "expected cause targeting spec.restrictedVerbs")
		})

		It("should reject RestrictedVerbs with empty string item", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-verb-empty",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-verb-empty",
					ScopeNamespaced: false,
					RestrictedVerbs: []string{""},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "expected Invalid status reason")
			statusErr := &apierrors.StatusError{}
			Expect(errors.As(err, &statusErr)).To(BeTrue())
			Expect(statusErr.ErrStatus.Details.Causes).To(ContainElement(
				Satisfy(func(c metav1.StatusCause) bool {
					return c.Field == "spec.restrictedVerbs[0]"
				}),
			), "expected cause targeting spec.restrictedVerbs[0]")
		})

		It("should reject RestrictedVerbs with invalid pattern", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-verb-pattern",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-verb-pattern",
					ScopeNamespaced: false,
					RestrictedVerbs: []string{"GET"},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "expected Invalid status reason")
			statusErr := &apierrors.StatusError{}
			Expect(errors.As(err, &statusErr)).To(BeTrue())
			Expect(statusErr.ErrStatus.Details.Causes).To(ContainElement(
				Satisfy(func(c metav1.StatusCause) bool {
					return c.Field == "spec.restrictedVerbs[0]"
				}),
			), "expected cause targeting spec.restrictedVerbs[0]")
		})

		It("should accept valid RestrictedVerbs within limits", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-valid-verbs",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-valid-verbs",
					ScopeNamespaced: false,
					RestrictedVerbs: []string{"get", "list", "watch", "*"},
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("should reject RestrictedResources exceeding MaxItems=128", func() {
			resources := make([]metav1.APIResource, 129)
			for i := range resources {
				resources[i] = metav1.APIResource{
					Name:         fmt.Sprintf("resource%d", i),
					SingularName: fmt.Sprintf("resource%d", i),
					Kind:         fmt.Sprintf("Resource%d", i),
					Namespaced:   true,
					Verbs:        metav1.Verbs{"get", "list"},
				}
			}
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-maxitems-resources",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:          authorizationv1alpha1.DefinitionClusterRole,
					TargetName:          "test-maxitems-resources",
					ScopeNamespaced:     false,
					RestrictedResources: resources,
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "expected Invalid status reason")
			statusErr := &apierrors.StatusError{}
			Expect(errors.As(err, &statusErr)).To(BeTrue())
			Expect(statusErr.ErrStatus.Details.Causes).To(ContainElement(
				Satisfy(func(c metav1.StatusCause) bool {
					return c.Field == "spec.restrictedResources"
				}),
			), "expected cause targeting spec.restrictedResources")
		})
	})

	Context("RestrictedAPIs verb restrictions (Issue #236)", func() {

		It("Should admit a RoleDefinition with per-API-group verb restrictions", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-api-group-verbs",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-api-group-verbs",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{
							Name:  "storage.k8s.io",
							Verbs: []string{"create", "update", "patch", "delete"},
							Versions: []metav1.GroupVersionForDiscovery{
								{GroupVersion: "storage.k8s.io/v1", Version: "v1"},
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should admit a RoleDefinition with empty Verbs (backward compatible full block)", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-empty-verbs-block",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-empty-verbs-block",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{Name: "velero.io"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should admit mixed fully blocked and verb-restricted API groups", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-mixed-api-verbs",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-mixed-api-verbs",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{Name: "velero.io"}, // fully blocked
						{
							Name:  "storage.k8s.io",
							Verbs: []string{"create", "delete", "deletecollection"},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should still reject aggregateFrom with restrictedApis that have Verbs", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-agg-with-api-verbs",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: "test-agg-with-api-verbs",
					AggregateFrom: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: safeAggregateFromSelectorLabels()},
						},
					},
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{
							Name:  "apps",
							Verbs: []string{"delete"},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("aggregateFrom is mutually exclusive"))
		})

		It("Should reject duplicate API group names in RestrictedAPIs", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-dup-api-group",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-dup-api-group",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{Name: "apps", Verbs: []string{"delete"}},
						{Name: "apps", Verbs: []string{"create"}},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("Duplicate"))
		})

		It("Should reject RestrictedAPIs verbs with invalid pattern (uppercase)", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-invalid-verb-pattern",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-invalid-verb-pattern",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{Name: "apps", Verbs: []string{"GET"}},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
		})

		It("Should reject RestrictedAPIs verbs exceeding MaxItems=64", func() {
			// MaxItems was raised from 16 to 64 when constrained impersonation verbs
			// became expressible. Duplicate "get" entries still count towards MaxItems and
			// match the widened verb pattern.
			manyVerbs := make([]string, 65)
			for i := range manyVerbs {
				manyVerbs[i] = "get"
			}
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-too-many-verbs",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-too-many-verbs",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{Name: "apps", Verbs: manyVerbs},
					},
				},
			}
			err := k8sClient.Create(ctx, rd)
			Expect(err).To(HaveOccurred())
		})
	})
})
