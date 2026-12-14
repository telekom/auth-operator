// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

var _ = Describe("RestrictedRoleDefinition Webhook", func() {

	var (
		policy *authorizationv1alpha1.RBACPolicy
	)

	BeforeEach(func() {
		policy = &authorizationv1alpha1.RBACPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-rrd-webhook-policy",
			},
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					Namespaces: []string{"default"},
				},
			},
		}
		err := k8sClient.Create(ctx, policy)
		if err != nil {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		}

		// Wait for the informer cache to sync the RBACPolicy so webhook validators
		// using mgr.GetClient() can find it. DryRun avoids side effects.
		probe := &authorizationv1alpha1.RestrictedRoleDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: "cache-sync-probe-rrd"},
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
				TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
				TargetName:      "cache-sync-probe-rrd",
				ScopeNamespaced: false,
			},
		}
		Eventually(func() error {
			return k8sClient.Create(ctx, probe.DeepCopy(), client.DryRunAll)
		}).WithTimeout(5 * time.Second).WithPolling(100 * time.Millisecond).Should(Succeed())
	})

	Context("When creating RestrictedRoleDefinition under Validating Webhook", func() {

		It("Should validate resource restriction verbs on create and update", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "test-rrd-resource-restriction-verbs"},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole: authorizationv1alpha1.DefinitionClusterRole, TargetName: "test-rrd-resource-restriction-verbs",
					RestrictedResources: []metav1.APIResource{{
						Name: "nodes", Kind: "Node", SingularName: "node", Verbs: metav1.Verbs{"Get"},
					}},
				},
			}
			Expect(k8sClient.Create(ctx, rrd, client.DryRunAll)).To(MatchError(ContainSubstring("must be nonempty and lowercase")))
			rrd.Spec.RestrictedResources[0].Verbs = metav1.Verbs{"*"}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())
			DeferCleanup(k8sClient.Delete, ctx, rrd)
			rrd.Spec.RestrictedResources[0].Verbs = metav1.Verbs{"GET"}
			Expect(k8sClient.Update(ctx, rrd, client.DryRunAll)).To(MatchError(ContainSubstring("must be nonempty and lowercase")))
		})

		It("Should allow unchanged legacy resource restriction verbs on updates", func() {
			oldRRD := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "test-rrd-legacy-resource-restriction-verb"},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole: authorizationv1alpha1.DefinitionClusterRole, TargetName: "test-rrd-legacy-resource-restriction-verb",
					RestrictedResources: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"Get"}}},
				},
			}
			newRRD := oldRRD.DeepCopy()
			newRRD.Labels = map[string]string{"updated": "true"}

			validator := &RestrictedRoleDefinitionValidator{Client: k8sClient}
			warnings, err := validator.ValidateUpdate(ctx, oldRRD, newRRD)
			Expect(err).NotTo(HaveOccurred())
			Expect(warnings).To(ContainElement(ContainSubstring("verb matching is case-sensitive")))
			Expect(warnings).To(ContainElement(ContainSubstring("do not restrict access")))

			newRRD.Spec.RestrictedResources[0].Verbs = append(newRRD.Spec.RestrictedResources[0].Verbs, "GET")
			_, err = validator.ValidateUpdate(ctx, oldRRD, newRRD)
			Expect(err).To(MatchError(ContainSubstring("must be nonempty and lowercase")))
		})

		It("Should admit a valid ClusterRole RestrictedRoleDefinition", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-valid-cr",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-valid-cr",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
		})

		It("Should admit Kubernetes subdomain targetName values", func() {
			for _, tt := range []struct {
				name       string
				targetName string
			}{
				{name: "test-rrd-subdomain-dot", targetName: "team.alpha.reader"},
				{name: "test-rrd-subdomain-long", targetName: strings.Repeat("a", 63) + "." + strings.Repeat("b", 63)},
			} {
				rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
					ObjectMeta: metav1.ObjectMeta{
						Name: tt.name,
					},
					Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
						PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
						TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
						TargetName:      tt.targetName,
						ScopeNamespaced: false,
					},
				}
				Expect(k8sClient.Create(ctx, rrd)).To(Succeed())
				Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
			}
		})

		It("Should deny when referenced RBACPolicy does not exist", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-no-policy",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: "nonexistent-policy"},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-no-policy",
					ScopeNamespaced: false,
				},
			}
			err := k8sClient.Create(ctx, rrd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("nonexistent-policy"))
		})

		It("Should deny duplicate targetName for same targetRole", func() {
			rrd1 := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-dup-first",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "shared-rrd-target",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rrd1)).To(Succeed())

			rrd2 := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-dup-second",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "shared-rrd-target",
					ScopeNamespaced: false,
				},
			}
			Eventually(func(g Gomega) {
				err := k8sClient.Create(ctx, rrd2.DeepCopy(), client.DryRunAll)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("spec.targetName"))
				g.Expect(err.Error()).To(ContainSubstring("shared-rrd-target"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rrd1)).To(Succeed())
		})

		It("Should deny targetName collision with RoleDefinition", func() {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rd-rrd-collision",
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "shared-rd-rrd-target",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())

			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-rd-collision",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "shared-rd-rrd-target",
					ScopeNamespaced: false,
				},
			}
			Eventually(func(g Gomega) {
				err := k8sClient.Create(ctx, rrd.DeepCopy(), client.DryRunAll)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("RoleDefinition"))
				g.Expect(err.Error()).To(ContainSubstring("spec.targetName"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rd)).To(Succeed())
		})

		It("Should allow same targetName for different targetRole", func() {
			rrd1 := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-diff-role1",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "same-target-name",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rrd1)).To(Succeed())

			rrd2 := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-diff-role2",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "same-target-name",
					TargetNamespace: "default",
					ScopeNamespaced: true,
				},
			}
			// Wait for cache to sync rrd1 before creating rrd2.
			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Create(ctx, rrd2.DeepCopy(), client.DryRunAll)).To(Succeed())
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rrd1)).To(Succeed())
		})

		It("Should allow same targetName for namespaced Role targets in different namespaces", func() {
			rrd1 := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-same-role-name-team-a",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "shared-rrd-role-name",
					TargetNamespace: "team-a",
					ScopeNamespaced: true,
				},
			}
			Expect(k8sClient.Create(ctx, rrd1)).To(Succeed())

			rrd2 := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-same-role-name-team-b",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "shared-rrd-role-name",
					TargetNamespace: "team-b",
					ScopeNamespaced: true,
				},
			}
			Eventually(func(g Gomega) {
				err := k8sClient.Create(ctx, rrd2.DeepCopy(), client.DryRunAll)
				g.Expect(err).NotTo(HaveOccurred())
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Create(ctx, rrd2)).To(Succeed())

			Expect(k8sClient.Delete(ctx, rrd1)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rrd2)).To(Succeed())
		})

		It("Should reject duplicate API group names in RestrictedAPIs", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-dup-api-group",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-dup-api-group",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{Name: "apps", Verbs: []string{"delete"}},
						{Name: "apps", Verbs: []string{"create"}},
					},
				},
			}
			err := k8sClient.Create(ctx, rrd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("Duplicate"))
		})

		It("Should reject invalid RestrictedAPIs version strings", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-invalid-api-version",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-invalid-api-version",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{
							Name: "apps",
							Versions: []metav1.GroupVersionForDiscovery{
								{GroupVersion: "apps/1", Version: "1"},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rrd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.restrictedApis[0].versions[0].version"))
			Expect(err.Error()).To(ContainSubstring("must start with 'v'"))
		})

		It("Should allow RestrictedAPIs with verb restrictions", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-verb-restriction",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-verb-restriction",
					ScopeNamespaced: false,
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{Name: "apps", Verbs: []string{"delete", "create"}},
						{Name: "batch"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
		})
	})

	Context("When updating RestrictedRoleDefinition under Validating Webhook", func() {

		It("Should deny changing targetName (immutable)", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-immut-tn",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-immut-tn",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())

			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RestrictedRoleDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rrd), latest)).To(Succeed())
				latest.Spec.TargetName = "modified-name"
				err := k8sClient.Update(ctx, latest)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("immutable"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
		})

		It("Should deny changing targetRole (immutable)", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-immut-tr",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-immut-tr",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())

			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RestrictedRoleDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rrd), latest)).To(Succeed())
				latest.Spec.TargetRole = authorizationv1alpha1.DefinitionNamespacedRole
				latest.Spec.TargetNamespace = "default"
				err := k8sClient.Update(ctx, latest)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("immutable"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
		})

		It("Should deny changing policyRef (immutable)", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-immut-pr",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-immut-pr",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())

			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RestrictedRoleDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rrd), latest)).To(Succeed())
				latest.Spec.PolicyRef.Name = "different-policy"
				err := k8sClient.Update(ctx, latest)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("immutable"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
		})

		It("Should deny changing targetNamespace (immutable)", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-immut-tns",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "test-rrd-immut-tns",
					TargetNamespace: "team-a",
					ScopeNamespaced: true,
				},
			}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())

			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RestrictedRoleDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rrd), latest)).To(Succeed())
				latest.Spec.TargetNamespace = "team-b"
				err := k8sClient.Update(ctx, latest)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("spec.targetNamespace"))
				g.Expect(err.Error()).To(ContainSubstring("immutable"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
		})

		It("Should admit valid updates to mutable fields", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-mut-ok",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-mut-ok",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())

			// Update restrictedVerbs (mutable).
			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RestrictedRoleDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rrd), latest)).To(Succeed())
				latest.Spec.RestrictedVerbs = []string{"delete"}
				g.Expect(k8sClient.Update(ctx, latest)).To(Succeed())
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
		})

		It("Should deny metadata-only protected label updates", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-metadata-protected-label",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-metadata-protected-label",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())

			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RestrictedRoleDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rrd), latest)).To(Succeed())
				latest.Labels = map[string]string{
					"rbac.authorization.k8s.io/aggregate-to-admin": "true",
				}
				err := k8sClient.Update(ctx, latest)
				g.Expect(err).To(HaveOccurred())
				g.Expect(apierrors.IsInvalid(err)).To(BeTrue())
				g.Expect(err.Error()).To(ContainSubstring("metadata.labels"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
		})
	})

	Context("When deleting RestrictedRoleDefinition under Validating Webhook", func() {

		It("Should allow delete when the selected policy has no default assignment", func() {
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rrd-delete",
				},
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef:       authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "test-rrd-delete",
					ScopeNamespaced: false,
				},
			}
			Expect(k8sClient.Create(ctx, rrd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rrd)).To(Succeed())
		})
	})
})
