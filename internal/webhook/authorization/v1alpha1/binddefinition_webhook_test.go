/*
Copyright © 2026 Deutsche Telekom AG
SPDX-License-Identifier: Apache-2.0
*/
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

var _ = Describe("BindDefinition Webhook", func() {

	validSubjects := []rbacv1.Subject{
		{
			Kind:     rbacv1.GroupKind,
			APIGroup: rbacv1.GroupName,
			Name:     "test-group",
		},
	}

	Context("When creating BindDefinition under Validating Webhook", func() {

		It("Should admit a valid BindDefinition with ClusterRoleBindings", func() {
			// Create the referenced ClusterRole first
			cr := &rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-bd-admit-role",
				},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}},
				},
			}
			Expect(k8sClient.Create(ctx, cr)).To(Succeed())

			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-valid-bd",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-valid-bd",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"test-bd-admit-role"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, bd)).To(Succeed())

			// Cleanup
			Expect(k8sClient.Delete(ctx, bd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
		})

		It("Should deny duplicate targetName", func() {
			bd1 := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-dup-bd-first",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "shared-bd-target",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-clusterrole"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, bd1)).To(Succeed())

			// DryRun verifies duplicate admission behavior without leaving behind
			// the rejected object.
			bd2 := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-dup-bd-second",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "shared-bd-target",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"some-clusterrole"},
					},
				},
			}
			Eventually(func(g Gomega) {
				err := k8sClient.Create(ctx, bd2.DeepCopy(), client.DryRunAll)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("targetName shared-bd-target is already in use"))
			}).WithTimeout(10 * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())

			// Cleanup
			Expect(k8sClient.Delete(ctx, bd1)).To(Succeed())
		})

		It("should admit even if referenced ClusterRole does not exist", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-bd-missing-role",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-bd-missing-role",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"nonexistent-clusterrole"},
					},
				},
			}
			// The webhook admits with a warning when roles don't exist;
			// warning verification requires a custom round-tripper (not yet wired).
			Expect(k8sClient.Create(ctx, bd)).To(Succeed())

			// Cleanup
			Expect(k8sClient.Delete(ctx, bd)).To(Succeed())
		})

		It("should reject when missing-role-policy is error and role does not exist", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-bd-error-policy",
					Annotations: map[string]string{
						authorizationv1alpha1.MissingRolePolicyAnnotation: string(authorizationv1alpha1.MissingRolePolicyError),
					},
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-bd-error-policy",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"nonexistent-role-error"},
					},
				},
			}
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("missing-role-policy is 'error'"))
		})

		It("should admit when missing-role-policy is ignore and role does not exist", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-bd-ignore-policy",
					Annotations: map[string]string{
						authorizationv1alpha1.MissingRolePolicyAnnotation: string(authorizationv1alpha1.MissingRolePolicyIgnore),
					},
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-bd-ignore-policy",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"nonexistent-role-ignore"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, bd)).To(Succeed())

			// Cleanup
			Expect(k8sClient.Delete(ctx, bd)).To(Succeed())
		})

		It("should admit when missing-role-policy is error and role exists", func() {
			cr := &rbacv1.ClusterRole{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-bd-error-existing-role",
				},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}},
				},
			}
			Expect(k8sClient.Create(ctx, cr)).To(Succeed())

			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-bd-error-existing",
					Annotations: map[string]string{
						authorizationv1alpha1.MissingRolePolicyAnnotation: string(authorizationv1alpha1.MissingRolePolicyError),
					},
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-bd-error-existing",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"test-bd-error-existing-role"},
					},
				},
			}
			// DryRun verifies the live ClusterRole reference before creating the object.
			Eventually(func(g Gomega) {
				g.Expect(k8sClient.Create(ctx, bd.DeepCopy(), client.DryRunAll)).To(Succeed())
			}).WithTimeout(10 * time.Second).WithPolling(250 * time.Millisecond).Should(Succeed())
			Expect(k8sClient.Create(ctx, bd)).To(Succeed())

			// Cleanup
			Expect(k8sClient.Delete(ctx, bd)).To(Succeed())
			Expect(k8sClient.Delete(ctx, cr)).To(Succeed())
		})
	})

	Context("When CEL validation rejects invalid BindDefinitions", func() {

		It("should deny a BindDefinition without clusterRoleBindings or roleBindings", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-cel-no-bindings",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-cel-no-bindings",
					Subjects:   validSubjects,
				},
			}
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("at least one binding with a referenced role must be specified"))
		})

		It("should deny a BindDefinition with empty subjects", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-cel-no-subjects",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-cel-no-subjects",
					Subjects:   []rbacv1.Subject{},
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"view"},
					},
				},
			}
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("at least one subject must be specified"))
		})

		It("should deny a BindDefinition with an empty ClusterRole ref name", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-cel-empty-cr",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-cel-empty-cr",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{""},
					},
				},
			}
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("clusterRoleRefs[0]"))
		})

		It("should deny a BindDefinition with an empty Role ref name", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-cel-empty-role",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-cel-empty-role",
					Subjects:   validSubjects,
					RoleBindings: []authorizationv1alpha1.NamespaceBinding{
						{
							Namespace: "default",
							RoleRefs:  []string{""},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("roleRefs[0]"))
		})

		It("should deny a BindDefinition with ServiceAccount subject missing namespace", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-cel-sa-no-ns",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-cel-sa-no-ns",
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.ServiceAccountKind, Name: "my-sa"},
					},
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"view"},
					},
				},
			}
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("ServiceAccount subjects must specify a namespace"))
		})

		It("should deny a BindDefinition roleBinding with refs but no namespace target", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-cel-rb-no-target",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-cel-rb-no-target",
					Subjects:   validSubjects,
					RoleBindings: []authorizationv1alpha1.NamespaceBinding{
						{RoleRefs: []string{"reader"}},
					},
				},
			}
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("roleBindings entries with role refs must specify namespace or namespaceSelector"))
			Expect(err.Error()).To(ContainSubstring("spec.roleBindings[0]"))
		})

		It("should deny a BindDefinition roleBinding that references the same Role and ClusterRole name", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-cel-rb-name-collision",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-cel-rb-name-collision",
					Subjects:   validSubjects,
					RoleBindings: []authorizationv1alpha1.NamespaceBinding{
						{
							Namespace:       "default",
							ClusterRoleRefs: []string{"reader"},
							RoleRefs:        []string{"reader"},
						},
					},
				},
			}
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.roleBindings[0].roleRefs[0]"))
			Expect(err.Error()).To(ContainSubstring("Duplicate value"))
		})

		It("should deny RoleBinding name collisions across separate roleBinding entries", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-bd-cross-entry-rb-name-collision",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-bd-cross-entry-rb-name-collision",
					Subjects:   validSubjects,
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
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.roleBindings[1].roleRefs[0]"))
			Expect(err.Error()).To(ContainSubstring("collides with ClusterRole"))
		})
	})

	Context("Subject Kind Validation", func() {
		It("should reject a BindDefinition with unsupported subject Kind", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-bad-subject-kind",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-bad-subject-kind",
					Subjects: []rbacv1.Subject{
						{Kind: "Pod", Name: "test-pod"},
					},
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"view"},
					},
				},
			}
			err := k8sClient.Create(ctx, bd)
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("spec.subjects[0].kind"))
		})
	})

	Context("Update Immutability", func() {
		It("should deny update that changes targetName", func() {
			// Create a valid BindDefinition first
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-immut-bd-target",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-immut-bd-target",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"test-bd-admit-role"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, bd)).To(Succeed())

			// Attempt to change targetName — should be rejected
			Eventually(func(g Gomega) {
				fresh := &authorizationv1alpha1.BindDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bd), fresh)).To(Succeed())
				fresh.Spec.TargetName = "changed-target-name"
				err := k8sClient.Update(ctx, fresh)
				g.Expect(err).To(HaveOccurred())
				g.Expect(err.Error()).To(ContainSubstring("spec.targetName"))
				g.Expect(err.Error()).To(ContainSubstring("immutable"))
			}, 5*time.Second, 250*time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, bd)).To(Succeed())
		})

		It("should allow update that does not change targetName", func() {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{
					Name: "test-immut-bd-allowed",
				},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName: "test-immut-bd-allowed",
					Subjects:   validSubjects,
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{
						ClusterRoleRefs: []string{"test-bd-admit-role"},
					},
				},
			}
			Expect(k8sClient.Create(ctx, bd)).To(Succeed())

			// Change subjects (allowed)
			Eventually(func(g Gomega) {
				fresh := &authorizationv1alpha1.BindDefinition{}
				g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bd), fresh)).To(Succeed())
				fresh.Spec.Subjects = []rbacv1.Subject{
					{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "new-user"},
				}
				g.Expect(k8sClient.Update(ctx, fresh)).To(Succeed())
			}, 5*time.Second, 250*time.Millisecond).Should(Succeed())

			Expect(k8sClient.Delete(ctx, bd)).To(Succeed())
		})
	})
})
