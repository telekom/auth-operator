// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

const testTimeoutSeconds = 10

var _ = Describe("RBACPolicy Webhook", func() {

	Context("When creating RBACPolicy under Validating Webhook", func() {

		It("Should admit a minimal valid RBACPolicy", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-minimal",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, pol)).To(Succeed())
			Expect(k8sClient.Delete(ctx, pol)).To(Succeed())
		})

		It("Should deny an RBACPolicy without an appliesTo scope", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-empty-scope",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec"))
			Expect(err.Error()).To(ContainSubstring("namespaceSelector or namespaces"))
		})

		It("Should admit an RBACPolicy with valid label selectors", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-labels",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						NamespaceSelector: &metav1.LabelSelector{
							MatchLabels: map[string]string{"env": "test"},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, pol)).To(Succeed())
			Expect(k8sClient.Delete(ctx, pol)).To(Succeed())
		})

		It("Should deny an RBACPolicy with invalid namespace label selector", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-bad-nssel",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						NamespaceSelector: &metav1.LabelSelector{
							MatchExpressions: []metav1.LabelSelectorRequirement{
								{Key: "key", Operator: "InvalidOp"},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("namespaceSelector"))
		})

		It("Should deny an RBACPolicy with invalid binding limits label selector", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-bad-blsel",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					BindingLimits: &authorizationv1alpha1.BindingLimits{
						ClusterRoleBindingLimits: &authorizationv1alpha1.RoleRefLimits{
							AllowedRoleRefSelector: &metav1.LabelSelector{
								MatchExpressions: []metav1.LabelSelectorRequirement{
									{Key: "key", Operator: "InvalidOp"},
								},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("allowedRoleRefSelector"))
		})

		It("Should deny an RBACPolicy with invalid forbidden role ref selector", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-bad-forbsel",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					BindingLimits: &authorizationv1alpha1.BindingLimits{
						RoleBindingLimits: &authorizationv1alpha1.RoleRefLimits{
							ForbiddenRoleRefSelector: &metav1.LabelSelector{
								MatchExpressions: []metav1.LabelSelectorRequirement{
									{Key: "key", Operator: "InvalidOp"},
								},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("forbiddenRoleRefSelector"))
		})

		It("Should deny an RBACPolicy with invalid target namespace selector", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-bad-tnssel",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					BindingLimits: &authorizationv1alpha1.BindingLimits{
						TargetNamespaceLimits: &authorizationv1alpha1.NamespaceLimits{
							AllowedNamespaceSelector: &metav1.LabelSelector{
								MatchExpressions: []metav1.LabelSelectorRequirement{
									{Key: "key", Operator: "InvalidOp"},
								},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("allowedNamespaceSelector"))
		})

		It("Should deny an RBACPolicy with invalid SA namespace selector", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-bad-sanssel",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					SubjectLimits: &authorizationv1alpha1.SubjectLimits{
						ServiceAccountLimits: &authorizationv1alpha1.ServiceAccountLimits{
							AllowedNamespaceSelector: &metav1.LabelSelector{
								MatchExpressions: []metav1.LabelSelectorRequirement{
									{Key: "key", Operator: "InvalidOp"},
								},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("allowedNamespaceSelector"))
		})

		It("Should deny an RBACPolicy with invalid SA creation namespace selector", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-bad-sacsel",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					SubjectLimits: &authorizationv1alpha1.SubjectLimits{
						ServiceAccountLimits: &authorizationv1alpha1.ServiceAccountLimits{
							Creation: &authorizationv1alpha1.SACreationConfig{
								AllowedCreationNamespaceSelector: &metav1.LabelSelector{
									MatchExpressions: []metav1.LabelSelectorRequirement{
										{Key: "key", Operator: "InvalidOp"},
									},
								},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("allowedCreationNamespaceSelector"))
		})

		It("Should admit an RBACPolicy with valid defaultAssignment", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-default-assignment-valid",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					DefaultAssignment: &authorizationv1alpha1.DefaultPolicyAssignment{
						Groups: []string{"oidc:team-a-admins"},
						ServiceAccounts: []authorizationv1alpha1.SARef{
							{Name: "rbac-applier", Namespace: "team-a"},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, pol)).To(Succeed())
			Expect(k8sClient.Delete(ctx, pol)).To(Succeed())
		})

		It("Should deny overlapping defaultAssignment groups", func() {
			existing := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-default-assignment-group-existing",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{"default"}},
					DefaultAssignment: &authorizationv1alpha1.DefaultPolicyAssignment{
						Groups: []string{"oidc:shared-admins"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, existing)).To(Succeed())
			defer func() {
				Expect(k8sClient.Delete(ctx, existing)).To(Succeed())
			}()

			conflicting := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-default-assignment-group-conflict",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{"default"}},
					DefaultAssignment: &authorizationv1alpha1.DefaultPolicyAssignment{
						Groups: []string{"oidc:shared-admins"},
					},
				},
			}
			err := k8sClient.Create(ctx, conflicting)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("defaultAssignment.groups[0]"))
			Expect(err.Error()).To(ContainSubstring(existing.Name))
		})

		It("Should deny overlapping defaultAssignment serviceAccounts on update", func() {
			existing := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-default-assignment-sa-existing",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{"default"}},
					DefaultAssignment: &authorizationv1alpha1.DefaultPolicyAssignment{
						ServiceAccounts: []authorizationv1alpha1.SARef{{Name: "shared-applier", Namespace: "team-a"}},
					},
				},
			}
			updated := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-default-assignment-sa-update",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{"default"}},
					DefaultAssignment: &authorizationv1alpha1.DefaultPolicyAssignment{
						ServiceAccounts: []authorizationv1alpha1.SARef{{Name: "other-applier", Namespace: "team-a"}},
					},
				},
			}
			Expect(k8sClient.Create(ctx, existing)).To(Succeed())
			defer func() {
				Expect(k8sClient.Delete(ctx, existing)).To(Succeed())
			}()
			Expect(k8sClient.Create(ctx, updated)).To(Succeed())
			defer func() {
				Expect(k8sClient.Delete(ctx, updated)).To(Succeed())
			}()

			latest := &authorizationv1alpha1.RBACPolicy{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(updated), latest)).To(Succeed())
			latest.Spec.DefaultAssignment.ServiceAccounts = []authorizationv1alpha1.SARef{{Name: "shared-applier", Namespace: "team-a"}}
			err := k8sClient.Update(ctx, latest)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("defaultAssignment.serviceAccounts[0]"))
			Expect(err.Error()).To(ContainSubstring(existing.Name))
		})

		It("Should deny an RBACPolicy with empty defaultAssignment", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-default-assignment-empty",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					DefaultAssignment: &authorizationv1alpha1.DefaultPolicyAssignment{},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("defaultAssignment"))
		})

		It("Should deny an RBACPolicy defaultAssignment serviceAccount without namespace", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-default-assignment-sa-missing-ns",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					DefaultAssignment: &authorizationv1alpha1.DefaultPolicyAssignment{
						ServiceAccounts: []authorizationv1alpha1.SARef{{Name: "rbac-applier"}},
					},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("serviceAccounts[0].namespace"))
		})

		It("Should admit an RBACPolicy with enabled impersonation and valid serviceAccountRef", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-impersonation-valid",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					Impersonation: &authorizationv1alpha1.ImpersonationConfig{
						Enabled: true,
						ServiceAccountRef: &authorizationv1alpha1.SARef{
							Name:      "rbac-applier",
							Namespace: "team-a",
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, pol)).To(Succeed())
			Expect(k8sClient.Delete(ctx, pol)).To(Succeed())
		})

		It("Should deny an RBACPolicy with enabled impersonation and missing serviceAccountRef", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-impersonation-missing-ref",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					Impersonation: &authorizationv1alpha1.ImpersonationConfig{
						Enabled: true,
					},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("serviceAccountRef"))
		})

		It("Should deny an RBACPolicy with enabled impersonation and missing serviceAccount namespace", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-impersonation-missing-namespace",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
					Impersonation: &authorizationv1alpha1.ImpersonationConfig{
						Enabled:           true,
						ServiceAccountRef: &authorizationv1alpha1.SARef{Name: "rbac-applier"},
					},
				},
			}
			err := k8sClient.Create(ctx, pol)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("serviceAccountRef.namespace"))
		})
	})

	Context("When updating RBACPolicy under Validating Webhook", func() {

		It("Should admit a valid update", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-update",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, pol)).To(Succeed())

			// Update with new namespaces.
			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RBACPolicy{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pol), latest)).To(Succeed())
				latest.Spec.AppliesTo.Namespaces = []string{"default", "kube-system"}
				g.Expect(k8sClient.Update(ctx, latest)).To(Succeed())
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, pol)).To(Succeed())
		})

		It("Should deny an update with invalid label selector", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-update-bad",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, pol)).To(Succeed())

			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RBACPolicy{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pol), latest)).To(Succeed())
				latest.Spec.AppliesTo.NamespaceSelector = &metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{
						{Key: "key", Operator: "InvalidOp"},
					},
				}
				err := k8sClient.Update(ctx, latest)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("namespaceSelector"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, pol)).To(Succeed())
		})
	})

	Context("When deleting RBACPolicy under Validating Webhook", func() {

		It("Should allow deleting an unreferenced RBACPolicy", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-delete-ok",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, pol)).To(Succeed())
			Expect(k8sClient.Delete(ctx, pol)).To(Succeed())
		})

		It("Should deny deleting an RBACPolicy referenced by RestrictedBindDefinition", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-del-ref-rbd",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, pol)).To(Succeed())

			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-refs-policy",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: "test-rbacpol-del-ref-rbd"},
					TargetName: "test-rbd-refs-policy",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-role"},
					},
				},
			}
			// Use Eventually to tolerate webhook cache-sync delay for the
			// RBACPolicy that was just created above.
			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Create(ctx, rbd)).To(Succeed())
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			// Use DryRun to poll until the informer cache has synced the RBD;
			// a real Delete could permanently remove the policy if the cache
			// hasn't synced the reference yet.
			Eventually(func(g Gomega) {
				err := k8sClient.Delete(ctx, pol.DeepCopy(), client.DryRunAll)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("still reference this policy"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			// Cleanup: delete the RBD first, then the policy.
			Expect(k8sClient.Delete(ctx, rbd)).To(Succeed())
			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Delete(ctx, pol.DeepCopy())).To(Succeed())
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())
		})

		It("Should deny deleting an RBACPolicy referenced by RestrictedRoleDefinition", func() {
			pol := &authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbacpol-del-ref-rrd",
				},
				Spec: authorizationv1alpha1.RBACPolicySpec{
					AppliesTo: authorizationv1alpha1.PolicyScope{
						Namespaces: []string{"default"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, pol)).To(Succeed())

			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-refs-policy",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: "test-rbacpol-del-ref-rrd"},
					TargetName:      "test-rrd-refs-policy",
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					ScopeNamespaced: false,
				},
			}
			// Use Eventually to tolerate webhook cache-sync delay for the
			// RBACPolicy that was just created above.
			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Create(ctx, rrd)).To(Succeed())
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			// Use DryRun to poll until the informer cache has synced the RRD;
			// a real Delete could permanently remove the policy if the cache
			// hasn't synced the reference yet.
			Eventually(func(g Gomega) {
				err := k8sClient.Delete(ctx, pol.DeepCopy(), client.DryRunAll)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("still reference this policy"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			// Cleanup: delete the RRD first, then the policy.
			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Delete(ctx, pol.DeepCopy())).To(Succeed())
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())
		})
	})
})
