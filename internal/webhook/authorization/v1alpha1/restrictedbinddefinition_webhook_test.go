// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

var _ = Describe("RestrictedBindDefinition Webhook", func() {

	var (
		policy *authorizationv1alpha1.RBACPolicy
	)

	// Create a shared RBACPolicy for all tests.
	BeforeEach(func() {
		policy = &authorizationv1alpha1.RBACPolicy{
			ObjectMeta: metav1.ObjectMeta{
				Name: "test-rbd-webhook-policy",
			},
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{
					Namespaces: []string{"default"},
				},
			},
		}
		// Only create if it doesn't already exist (envtest webhook suite shares state).
		err := k8sClient.Create(ctx, policy)
		if err != nil {
			// Already exists from a previous test.
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(policy), policy)).To(Succeed())
		}

		// Wait for the informer cache to sync the RBACPolicy so webhook validators
		// using mgr.GetClient() can find it. DryRun avoids side effects.
		probe := &authorizationv1alpha1.RestrictedBindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: "cache-sync-probe-rbd"},
			Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
				PolicyRef:           authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
				TargetName:          "cache-sync-probe-rbd",
				Subjects:            []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "probe"}},
				ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{ClusterRoleRefs: []string{"probe"}},
			},
		}
		Eventually(func() error {
			return k8sClient.Create(ctx, probe.DeepCopy(), client.DryRunAll)
		}).WithTimeout(5 * time.Second).WithPolling(100 * time.Millisecond).Should(Succeed())
	})

	Context("When creating RestrictedBindDefinition under Validating Webhook", func() {

		It("Should admit a valid RestrictedBindDefinition", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-valid",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-valid",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-role"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rbd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rbd)).To(Succeed())
		})

		It("Should deny when referenced RBACPolicy does not exist", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-no-policy",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: "nonexistent-policy"},
					TargetName: "test-rbd-no-policy",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-role"},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(apierrors.IsInvalid(err)).To(BeTrue())
			Expect(err.Error()).To(ContainSubstring("nonexistent-policy"))
			Expect(err.Error()).To(ContainSubstring("spec.policyRef.name"))
		})

		It("Should deny duplicate targetName", func() {
			rbd1 := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-dup-first",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "shared-rbd-target",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-role"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rbd1)).To(Succeed())

			rbd2 := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-dup-second",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "shared-rbd-target",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-role"},
					},
				},
			}
			Eventually(func(g Gomega) {
				err := k8sClient.Create(ctx, rbd2.DeepCopy(), client.DryRunAll)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("spec.targetName"))
				g.Expect(err.Error()).To(ContainSubstring("shared-rbd-target"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rbd1)).To(Succeed())
		})

		It("Should deny with invalid namespace selector", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-bad-nssel",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-bad-nssel",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					RoleBindings: []authorizationv1alpha1.NamespaceBinding{
						{
							ClusterRoleRefs: []string{"some-role"},
							NamespaceSelector: []metav1.LabelSelector{
								{
									MatchExpressions: []metav1.LabelSelectorRequirement{
										{Key: "key", Operator: "InvalidOp"},
									},
								},
							},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("namespaceSelector"))
			Expect(err.Error()).To(ContainSubstring("spec.roleBindings[0].namespaceSelector[0]"))
		})
	})

	Context("When CEL validation rejects invalid RestrictedBindDefinitions", func() {

		It("Should deny a RestrictedBindDefinition without clusterRoleBindings or roleBindings", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-cel-no-bindings",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-cel-no-bindings",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("at least one binding with a referenced role must be specified"))
		})

		It("Should deny a RestrictedBindDefinition with empty subjects", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-cel-no-subjects",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-cel-no-subjects",
					Subjects:   []rbacv1.Subject{},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"view"},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("at least one subject must be specified"))
		})

		It("Should deny a RestrictedBindDefinition with an empty ClusterRole ref name", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-cel-empty-cr",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-cel-empty-cr",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{""},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("clusterRoleRefs[0]"))
		})

		It("Should deny a RestrictedBindDefinition with an empty Role ref name", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-cel-empty-role",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-cel-empty-role",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					RoleBindings: []authorizationv1alpha1.NamespaceBinding{
						{
							Namespace: "default",
							RoleRefs:  []string{""},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("roleRefs[0]"))
		})

		It("Should deny a RestrictedBindDefinition with ServiceAccount subject missing namespace", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-cel-sa-no-ns",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-cel-sa-no-ns",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.ServiceAccountKind, Name: "my-sa"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"view"},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("ServiceAccount subjects must specify a namespace"))
		})

		It("Should deny malformed RBAC subject shapes", func() {
			testCases := []struct {
				name       string
				objectName string
				subject    rbacv1.Subject
				want       []string
			}{
				{
					name:       "empty subject name",
					objectName: "test-rbd-subject-empty-name",
					subject:    rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName},
					want:       []string{"spec.subjects[0].name", "subject name is required"},
				},
				{
					name:       "user subject apiGroup",
					objectName: "test-rbd-subject-user-apigroup",
					subject:    rbacv1.Subject{Kind: rbacv1.UserKind, Name: "alice"},
					want:       []string{"spec.subjects[0].apiGroup", rbacv1.GroupName},
				},
				{
					name:       "user subject namespace",
					objectName: "test-rbd-subject-user-namespace",
					subject:    rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "alice", Namespace: "default"},
					want:       []string{"spec.subjects[0].namespace", "must not set namespace"},
				},
				{
					name:       "group subject apiGroup",
					objectName: "test-rbd-subject-group-apigroup",
					subject:    rbacv1.Subject{Kind: rbacv1.GroupKind, Name: "team-a"},
					want:       []string{"spec.subjects[0].apiGroup", rbacv1.GroupName},
				},
				{
					name:       "serviceaccount subject apiGroup",
					objectName: "test-rbd-subject-sa-apigroup",
					subject:    rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, APIGroup: rbacv1.GroupName, Name: "runner", Namespace: "default"},
					want:       []string{"spec.subjects[0].apiGroup", "must not set apiGroup"},
				},
				{
					name:       "serviceaccount subject invalid namespace",
					objectName: "test-rbd-subject-sa-bad-ns",
					subject:    rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: "runner", Namespace: "Bad/Name"},
					want:       []string{"spec.subjects[0].namespace", "Bad/Name"},
				},
				{
					name:       "unsupported subject kind",
					objectName: "test-rbd-subject-bad-kind",
					subject:    rbacv1.Subject{Kind: "Robot", Name: "bot"},
					want:       []string{"spec.subjects[0].kind", "Unsupported value"},
				},
			}

			for _, tc := range testCases {
				By(tc.name)
				rbd := &authorizationv1alpha1.RestrictedBindDefinition{
					ObjectMeta: metav1.ObjectMeta{
						Name: tc.objectName,
					},
					Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
						PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
						TargetName: tc.objectName,
						Subjects:   []rbacv1.Subject{tc.subject},
						ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
							ClusterRoleRefs: []string{"view"},
						},
					},
				}
				err := k8sClient.Create(ctx, rbd)
				Expect(err).To(HaveOccurred())
				for _, want := range tc.want {
					Expect(err.Error()).To(ContainSubstring(want))
				}
			}
		})

		It("Should deny a RestrictedBindDefinition roleBinding with refs but no namespace target", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-cel-rb-no-target",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-cel-rb-no-target",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					RoleBindings: []authorizationv1alpha1.NamespaceBinding{
						{RoleRefs: []string{"reader"}},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("roleBindings entries with role refs must specify namespace or namespaceSelector"))
			Expect(err.Error()).To(ContainSubstring("spec.roleBindings[0]"))
		})

		It("Should deny a RestrictedBindDefinition roleBinding that references the same Role and ClusterRole name", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-cel-rb-name-collision",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-cel-rb-name-collision",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					RoleBindings: []authorizationv1alpha1.NamespaceBinding{
						{
							Namespace:       "default",
							ClusterRoleRefs: []string{"reader"},
							RoleRefs:        []string{"reader"},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.roleBindings[0].roleRefs[0]"))
			Expect(err.Error()).To(ContainSubstring("Duplicate value"))
		})

		It("Should deny RoleBinding name collisions across separate roleBinding entries", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-cross-entry-rb-name-collision",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-cross-entry-rb-name-collision",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					RoleBindings: []authorizationv1alpha1.NamespaceBinding{
						{
							Namespace:       "default",
							ClusterRoleRefs: []string{"reader"},
						},
						{
							Namespace: "default",
							RoleRefs:  []string{"reader"},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.roleBindings[1].roleRefs[0]"))
			Expect(err.Error()).To(ContainSubstring("collides with ClusterRole"))
		})

		It("Should deny ClusterRoleBinding name collisions", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-crb-name-collision",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: strings.Repeat("t", 200),
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{
							strings.Repeat("r", 43) + "-00009021",
							strings.Repeat("r", 43) + "-00015513",
						},
					},
				},
			}
			err := k8sClient.Create(ctx, rbd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.clusterRoleBindings.clusterRoleRefs[1]"))
			Expect(err.Error()).To(ContainSubstring("collides with ClusterRole"))
		})
	})

	Context("When updating RestrictedBindDefinition under Validating Webhook", func() {

		It("Should deny changing targetName (immutable)", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-immut-tn",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-immut-tn",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-role"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rbd)).To(Succeed())

			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RestrictedBindDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rbd), latest)).To(Succeed())
				latest.Spec.TargetName = "modified"
				err := k8sClient.Update(ctx, latest)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("immutable"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rbd)).To(Succeed())
		})

		It("Should deny changing policyRef (immutable)", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-immut-pr",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-immut-pr",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-role"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rbd)).To(Succeed())

			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RestrictedBindDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rbd), latest)).To(Succeed())
				latest.Spec.PolicyRef.Name = "different-policy"
				err := k8sClient.Update(ctx, latest)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("immutable"))
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rbd)).To(Succeed())
		})

		It("Should admit valid updates to mutable fields", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-mut-ok",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-mut-ok",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-role"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rbd)).To(Succeed())

			// Update subjects (mutable).
			Eventually(func(g Gomega) {
				latest := &authorizationv1alpha1.RestrictedBindDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rbd), latest)).To(Succeed())
				latest.Spec.Subjects = []rbacv1.Subject{
					{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "updated-group"},
				}
				g.Expect(k8sClient.Update(ctx, latest)).To(Succeed())
			}).WithTimeout(testTimeoutSeconds * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, rbd)).To(Succeed())
		})
	})

	Context("When deleting RestrictedBindDefinition under Validating Webhook", func() {

		It("Should allow delete when the selected policy has no default assignment", func() {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-rbd-delete",
				},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policy.Name},
					TargetName: "test-rbd-delete",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "test-group"},
					},
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-role"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, rbd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, rbd)).To(Succeed())
		})
	})
})
