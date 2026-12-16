package authorization

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	rbacv1ac "k8s.io/client-go/applyconfigurations/rbac/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/discovery"
	"github.com/telekom/auth-operator/pkg/policy"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
)

func roleDefinitionTestOwnerRef(rd *authorizationv1alpha1.RoleDefinition) metav1.OwnerReference {
	controller := true
	return metav1.OwnerReference{
		APIVersion: authorizationv1alpha1.GroupVersion.String(),
		Kind:       "RoleDefinition",
		Name:       rd.Name,
		UID:        rd.UID,
		Controller: &controller,
	}
}

type roleApplyCountingClient struct {
	client.Client
	applies int
}

func (c *roleApplyCountingClient) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	switch obj.(type) {
	case *rbacv1ac.RoleApplyConfiguration, *rbacv1ac.ClusterRoleApplyConfiguration:
		c.applies++
	}
	return c.Client.Apply(ctx, obj, opts...)
}

var _ = Describe("RoleDefinition Controller", func() {
	Context("When reconciling a resource", func() {
		const resourceName = "test-resource"

		ctx := context.Background()

		// RoleDefinition is cluster-scoped, so Namespace should be empty
		typeNamespacedName := types.NamespacedName{
			Name: resourceName,
		}
		roledefinition := &authorizationv1alpha1.RoleDefinition{}

		BeforeEach(func() {
			By("creating the custom resource for the Kind RoleDefinition")
			err := k8sClient.Get(ctx, typeNamespacedName, roledefinition)
			if err != nil && apierrors.IsNotFound(err) {
				resource := &authorizationv1alpha1.RoleDefinition{
					ObjectMeta: metav1.ObjectMeta{
						Name: resourceName,
					},

					Spec: authorizationv1alpha1.RoleDefinitionSpec{
						TargetName: "lorem",
						TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					},
				}
				Expect(k8sClient.Create(ctx, resource)).To(Succeed())
			}
		})

		AfterEach(func() {
			resource := &authorizationv1alpha1.RoleDefinition{}
			err := k8sClient.Get(ctx, typeNamespacedName, resource)
			Expect(err).NotTo(HaveOccurred())

			By("Cleanup the specific resource instance RoleDefinition")
			Expect(k8sClient.Delete(ctx, resource)).To(Succeed())
		})
		It("should successfully reconcile the resource", func() {
			By("Reconciling the created resource")
			ctx := log.IntoContext(context.Background(), logger)
			controllerReconciler, err := NewRoleDefinitionReconciler(k8sClient, scheme.Scheme, recorder, discovery.NewResourceTracker(scheme.Scheme, cfg))
			Expect(err).NotTo(HaveOccurred())
			go func() {
				for event := range recorder.Events {
					logger.Info("Received event", "event", event)
				}
			}()
			_, err = controllerReconciler.Reconcile(ctx, reconcile.Request{
				NamespacedName: typeNamespacedName,
			})
			Expect(err).NotTo(HaveOccurred())

			// Verify finalizer was added and conditions are set via SSA
			By("Verifying finalizer and initial conditions are set")
			var updatedRD authorizationv1alpha1.RoleDefinition
			Expect(k8sClient.Get(ctx, typeNamespacedName, &updatedRD)).To(Succeed())

			// Verify Finalizer condition is set (happens before resource tracker check)
			var finalizerCondition *metav1.Condition
			for i := range updatedRD.Status.Conditions {
				if updatedRD.Status.Conditions[i].Type == string(authorizationv1alpha1.FinalizerCondition) {
					finalizerCondition = &updatedRD.Status.Conditions[i]
					break
				}
			}
			Expect(finalizerCondition).NotTo(BeNil(), "Finalizer condition should be set via SSA")
			Expect(finalizerCondition.Status).To(Equal(metav1.ConditionTrue), "Finalizer condition should be True")
		})
	})
})

func TestRoleDefinitionHandleDeletionSkipsUnownedClusterRole(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()

	s := runtime.NewScheme()
	_ = authorizationv1alpha1.AddToScheme(s)
	_ = rbacv1.AddToScheme(s)

	rd := &authorizationv1alpha1.RoleDefinition{
		TypeMeta: metav1.TypeMeta{
			APIVersion: authorizationv1alpha1.GroupVersion.String(),
			Kind:       "RoleDefinition",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "delete-unowned-rd",
			UID:        "delete-unowned-rd-uid",
			Finalizers: []string{authorizationv1alpha1.RoleDefinitionFinalizer},
			Generation: 1,
		},
		Spec: authorizationv1alpha1.RoleDefinitionSpec{
			TargetName:      "shared-clusterrole",
			TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
			ScopeNamespaced: false,
		},
	}
	unownedClusterRole := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "shared-clusterrole"},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{""},
			Resources: []string{"pods"},
			Verbs:     []string{"get"},
		}},
	}

	c := fake.NewClientBuilder().
		WithScheme(s).
		WithObjects(rd, unownedClusterRole).
		WithStatusSubresource(&authorizationv1alpha1.RoleDefinition{}).
		Build()
	r := &RoleDefinitionReconciler{client: c, scheme: s, recorder: events.NewFakeRecorder(10)}

	result, err := r.handleDeletion(ctx, rd, &rbacv1.ClusterRole{})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result).To(Equal(reconcile.Result{}))

	var kept rbacv1.ClusterRole
	g.Expect(c.Get(ctx, types.NamespacedName{Name: unownedClusterRole.Name}, &kept)).To(Succeed())
	g.Expect(kept.Rules).To(Equal(unownedClusterRole.Rules))

	var updated authorizationv1alpha1.RoleDefinition
	g.Expect(c.Get(ctx, types.NamespacedName{Name: rd.Name}, &updated)).To(Succeed())
	g.Expect(updated.Finalizers).NotTo(ContainElement(authorizationv1alpha1.RoleDefinitionFinalizer))
}

var _ = Describe("RoleDefinition Drift Detection and Rollback", func() {
	ctx := context.Background()

	Context("ClusterRole rules drift rollback", func() {
		var roleDef *authorizationv1alpha1.RoleDefinition
		var reconciler *RoleDefinitionReconciler
		var resourceTracker *discovery.ResourceTracker

		BeforeEach(func() {
			By("creating a ResourceTracker")
			resourceTracker = discovery.NewResourceTracker(scheme.Scheme, cfg)
			// Start the tracker to populate API resources
			go func() {
				_ = resourceTracker.Start(ctx)
			}()

			By("creating a RoleDefinition for ClusterRole")
			roleDef = &authorizationv1alpha1.RoleDefinition{TypeMeta: metav1.TypeMeta{
				APIVersion: authorizationv1alpha1.GroupVersion.String(),
				Kind:       "RoleDefinition",
			}, ObjectMeta: metav1.ObjectMeta{
				Name: fmt.Sprintf("drift-test-cr-%d", time.Now().UnixNano()),
			},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetName:      "drift-clusterrole",
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					ScopeNamespaced: false,
					RestrictedVerbs: []string{"delete", "deletecollection"},
					RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
						{
							Name: "certificates.k8s.io",
							Versions: []metav1.GroupVersionForDiscovery{
								{GroupVersion: "certificates.k8s.io/v1", Version: "v1"},
							},
						},
					},
				},
			}
			Expect(k8sClient.Create(ctx, roleDef)).To(Succeed())
			// Re-set TypeMeta as it's not preserved by the API server
			roleDef.TypeMeta = metav1.TypeMeta{
				APIVersion: authorizationv1alpha1.GroupVersion.String(),
				Kind:       "RoleDefinition",
			}

			var err error
			reconciler, err = NewRoleDefinitionReconciler(k8sClient, scheme.Scheme, recorder, resourceTracker)
			Expect(err).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			By("cleaning up the RoleDefinition")
			_ = k8sClient.Delete(ctx, roleDef)
			// Clean up ClusterRole if it exists
			cr := &rbacv1.ClusterRole{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: "drift-clusterrole"}, cr); err == nil {
				_ = k8sClient.Delete(ctx, cr)
			}
		})

		It("should not re-apply an unchanged ClusterRole on the next reconcile", func() {
			Eventually(func() bool {
				_, err := resourceTracker.GetAPIResources()
				return err == nil
			}, "30s", "1s").Should(BeTrue())
			countingClient := &roleApplyCountingClient{Client: k8sClient}
			reconciler.client = countingClient
			request := reconcile.Request{NamespacedName: types.NamespacedName{Name: roleDef.Name}}
			_, err := reconciler.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
			Expect(countingClient.applies).To(Equal(1))
			countingClient.applies = 0
			_, err = reconciler.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
			Expect(countingClient.applies).To(BeZero())
		})

		It("should restore ClusterRole when rules are modified externally", func() {
			By("waiting for ResourceTracker to be ready")
			Eventually(func() bool {
				_, err := resourceTracker.GetAPIResources()
				return err == nil
			}, "30s", "1s").Should(BeTrue(), "ResourceTracker should be ready")

			By("reconciling to create the ClusterRole")
			logCtx := log.IntoContext(ctx, logger)
			_, err := reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying the ClusterRole was created")
			cr := &rbacv1.ClusterRole{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-clusterrole"}, cr)).To(Succeed())
			originalRulesCount := len(cr.Rules)
			Expect(originalRulesCount).To(BeNumerically(">", 0), "ClusterRole should have rules")

			By("simulating external drift by modifying ClusterRole rules")
			driftedCRAC := pkgssa.ClusterRoleWithLabelsAndRules("drift-clusterrole", nil, []rbacv1.PolicyRule{
				{
					APIGroups: []string{""},
					Resources: []string{"drifted-resources"},
					Verbs:     []string{"get", "list"},
				},
			})
			Expect(k8sClient.Apply(logCtx, driftedCRAC, client.FieldOwner("external-drift-manager"), client.ForceOwnership)).To(Succeed())

			By("verifying drift occurred")
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-clusterrole"}, cr)).To(Succeed())
			Expect(cr.Rules).To(HaveLen(1))
			Expect(cr.Rules[0].Resources).To(ContainElement("drifted-resources"))

			By("reconciling to correct drift")
			_, err = reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying ClusterRole rules are restored")
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-clusterrole"}, cr)).To(Succeed())
			// Rules should be restored to dynamically generated rules
			Expect(cr.Rules).ToNot(BeEmpty())
			// Drifted resources should not be present
			hasDriftedResource := false
			for _, rule := range cr.Rules {
				for _, res := range rule.Resources {
					if res == "drifted-resources" {
						hasDriftedResource = true
						break
					}
				}
			}
			Expect(hasDriftedResource).To(BeFalse(), "Drifted resources should be removed")
		})

		It("should restore ClusterRole labels when modified externally", func() {
			By("waiting for ResourceTracker to be ready")
			Eventually(func() bool {
				_, err := resourceTracker.GetAPIResources()
				return err == nil
			}, "30s", "1s").Should(BeTrue(), "ResourceTracker should be ready")

			By("reconciling to create the ClusterRole")
			logCtx := log.IntoContext(ctx, logger)
			_, err := reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying ClusterRole exists")
			cr := &rbacv1.ClusterRole{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-clusterrole"}, cr)).To(Succeed())

			By("simulating label drift")
			driftedCRAC := pkgssa.ClusterRoleWithLabelsAndRules("drift-clusterrole", map[string]string{
				"drifted-label":                "drifted-value",
				"app.kubernetes.io/managed-by": "someone-else",
			}, cr.Rules)
			Expect(k8sClient.Apply(logCtx, driftedCRAC, client.FieldOwner("external-drift-manager"), client.ForceOwnership)).To(Succeed())

			By("reconciling to correct drift")
			_, err = reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying labels are restored")
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-clusterrole"}, cr)).To(Succeed())
			Expect(cr.Labels["app.kubernetes.io/managed-by"]).To(Equal("auth-operator"))
		})
	})

	Context("Role rules drift rollback", func() {
		var roleDef *authorizationv1alpha1.RoleDefinition
		var reconciler *RoleDefinitionReconciler
		var resourceTracker *discovery.ResourceTracker
		var testNamespace *corev1.Namespace

		BeforeEach(func() {
			By("creating a test namespace")
			testNamespace = &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("role-drift-ns-%d", time.Now().UnixNano()),
				},
			}
			Expect(k8sClient.Create(ctx, testNamespace)).To(Succeed())

			By("creating a ResourceTracker")
			resourceTracker = discovery.NewResourceTracker(scheme.Scheme, cfg)
			go func() {
				_ = resourceTracker.Start(ctx)
			}()

			By("creating a RoleDefinition for namespaced Role")
			roleDef = &authorizationv1alpha1.RoleDefinition{
				TypeMeta: metav1.TypeMeta{
					APIVersion: authorizationv1alpha1.GroupVersion.String(),
					Kind:       "RoleDefinition",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("drift-test-role-%d", time.Now().UnixNano()),
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetName:      "drift-role",
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetNamespace: testNamespace.Name,
					ScopeNamespaced: true,
					RestrictedVerbs: []string{"delete"},
				},
			}
			Expect(k8sClient.Create(ctx, roleDef)).To(Succeed())
			// Re-set TypeMeta as it's not preserved by the API server
			roleDef.TypeMeta = metav1.TypeMeta{
				APIVersion: authorizationv1alpha1.GroupVersion.String(),
				Kind:       "RoleDefinition",
			}

			var err error
			reconciler, err = NewRoleDefinitionReconciler(k8sClient, scheme.Scheme, recorder, resourceTracker)
			Expect(err).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			By("cleaning up")
			_ = k8sClient.Delete(ctx, roleDef)
			_ = k8sClient.Delete(ctx, testNamespace)
		})

		It("should not re-apply an unchanged Role on the next reconcile", func() {
			Eventually(func() bool {
				_, err := resourceTracker.GetAPIResources()
				return err == nil
			}, "30s", "1s").Should(BeTrue())
			countingClient := &roleApplyCountingClient{Client: k8sClient}
			reconciler.client = countingClient
			request := reconcile.Request{NamespacedName: types.NamespacedName{Name: roleDef.Name}}
			_, err := reconciler.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
			Expect(countingClient.applies).To(Equal(1))
			countingClient.applies = 0
			_, err = reconciler.Reconcile(ctx, request)
			Expect(err).NotTo(HaveOccurred())
			Expect(countingClient.applies).To(BeZero())
		})

		It("should restore Role when rules are modified externally", func() {
			By("waiting for ResourceTracker to be ready")
			Eventually(func() bool {
				_, err := resourceTracker.GetAPIResources()
				return err == nil
			}, "30s", "1s").Should(BeTrue(), "ResourceTracker should be ready")

			By("reconciling to create the Role")
			logCtx := log.IntoContext(ctx, logger)
			_, err := reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying the Role was created")
			role := &rbacv1.Role{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-role", Namespace: testNamespace.Name}, role)).To(Succeed())
			Expect(role.Rules).ToNot(BeEmpty())

			By("simulating external drift by replacing rules")
			driftedRoleAC := pkgssa.RoleWithLabelsAndRules("drift-role", testNamespace.Name, nil, []rbacv1.PolicyRule{
				{
					APIGroups: []string{""},
					Resources: []string{"drifted-ns-resource"},
					Verbs:     []string{"get"},
				},
			})
			Expect(k8sClient.Apply(logCtx, driftedRoleAC, client.FieldOwner("external-drift-manager"), client.ForceOwnership)).To(Succeed())

			By("verifying drift occurred")
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-role", Namespace: testNamespace.Name}, role)).To(Succeed())
			Expect(role.Rules).To(HaveLen(1))
			Expect(role.Rules[0].Resources).To(ContainElement("drifted-ns-resource"))

			By("reconciling to correct drift")
			_, err = reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying Role rules are restored")
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-role", Namespace: testNamespace.Name}, role)).To(Succeed())
			// Rules should be regenerated from API discovery
			Expect(role.Rules).ToNot(BeEmpty())
			// Drifted resources should no longer be present
			hasDriftedResource := false
			for _, rule := range role.Rules {
				for _, res := range rule.Resources {
					if res == "drifted-ns-resource" {
						hasDriftedResource = true
						break
					}
				}
			}
			Expect(hasDriftedResource).To(BeFalse(), "Drifted resources should be removed")
		})

		It("should restore Role when additional rules are added externally", func() {
			By("waiting for ResourceTracker to be ready")
			Eventually(func() bool {
				_, err := resourceTracker.GetAPIResources()
				return err == nil
			}, "30s", "1s").Should(BeTrue())

			By("reconciling to create the Role")
			logCtx := log.IntoContext(ctx, logger)
			_, err := reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("adding unauthorized rules to the Role")
			role := &rbacv1.Role{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-role", Namespace: testNamespace.Name}, role)).To(Succeed())

			// Add an extra rule that shouldn't be there
			driftedRules := append(role.Rules, rbacv1.PolicyRule{
				APIGroups: []string{""},
				Resources: []string{"secrets"},
				Verbs:     []string{"*"},
			})
			driftedRoleAC := pkgssa.RoleWithLabelsAndRules("drift-role", testNamespace.Name, role.Labels, driftedRules)
			Expect(k8sClient.Apply(logCtx, driftedRoleAC, client.FieldOwner("external-drift-manager"), client.ForceOwnership)).To(Succeed())

			By("reconciling to remove unauthorized rules")
			_, err = reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying unauthorized rule is removed")
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "drift-role", Namespace: testNamespace.Name}, role)).To(Succeed())
			// Check that wildcard verb rule is not present in final rules
			for _, rule := range role.Rules {
				// Wildcard verbs should be filtered by RestrictedVerbs
				Expect(rule.Verbs).NotTo(ContainElement("delete"), "delete verb should be restricted")
			}
		})
	})

	Context("ClusterRole recreation when deleted externally", func() {
		var roleDef *authorizationv1alpha1.RoleDefinition
		var reconciler *RoleDefinitionReconciler
		var resourceTracker *discovery.ResourceTracker

		BeforeEach(func() {
			By("creating a ResourceTracker")
			resourceTracker = discovery.NewResourceTracker(scheme.Scheme, cfg)
			go func() {
				_ = resourceTracker.Start(ctx)
			}()

			By("creating a RoleDefinition for ClusterRole recreation test")
			roleDef = &authorizationv1alpha1.RoleDefinition{
				TypeMeta: metav1.TypeMeta{
					APIVersion: authorizationv1alpha1.GroupVersion.String(),
					Kind:       "RoleDefinition",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("cr-recreate-test-%d", time.Now().UnixNano()),
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetName:      "recreate-clusterrole",
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					ScopeNamespaced: false,
					RestrictedVerbs: []string{"delete"},
				},
			}
			Expect(k8sClient.Create(ctx, roleDef)).To(Succeed())
			roleDef.TypeMeta = metav1.TypeMeta{
				APIVersion: authorizationv1alpha1.GroupVersion.String(),
				Kind:       "RoleDefinition",
			}

			var err error
			reconciler, err = NewRoleDefinitionReconciler(k8sClient, scheme.Scheme, recorder, resourceTracker)
			Expect(err).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			By("cleaning up the RoleDefinition")
			_ = k8sClient.Delete(ctx, roleDef)
			cr := &rbacv1.ClusterRole{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: "recreate-clusterrole"}, cr); err == nil {
				_ = k8sClient.Delete(ctx, cr)
			}
		})

		It("should recreate ClusterRole when deleted externally", func() {
			By("waiting for ResourceTracker to be ready")
			Eventually(func() bool {
				_, err := resourceTracker.GetAPIResources()
				return err == nil
			}, "30s", "1s").Should(BeTrue(), "ResourceTracker should be ready")

			By("reconciling to create the ClusterRole")
			logCtx := log.IntoContext(ctx, logger)
			_, err := reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying the ClusterRole was created")
			cr := &rbacv1.ClusterRole{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "recreate-clusterrole"}, cr)).To(Succeed())
			Expect(cr.Rules).ToNot(BeEmpty())
			originalRulesCount := len(cr.Rules)

			By("deleting the ClusterRole externally")
			Expect(k8sClient.Delete(ctx, cr)).To(Succeed())

			By("verifying ClusterRole no longer exists")
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "recreate-clusterrole"}, cr)
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "ClusterRole should not exist after deletion")

			By("reconciling again to recreate the ClusterRole")
			_, err = reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying the ClusterRole was recreated with correct spec")
			cr = &rbacv1.ClusterRole{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "recreate-clusterrole"}, cr)).To(Succeed())
			Expect(cr.Rules).ToNot(BeEmpty())
			Expect(cr.Rules).To(HaveLen(originalRulesCount), "ClusterRole should have the same rules as before")
			Expect(cr.Labels["app.kubernetes.io/managed-by"]).To(Equal("auth-operator"))
		})
	})

	Context("Role recreation when deleted externally", func() {
		var roleDef *authorizationv1alpha1.RoleDefinition
		var reconciler *RoleDefinitionReconciler
		var resourceTracker *discovery.ResourceTracker
		var testNamespace *corev1.Namespace

		BeforeEach(func() {
			By("creating a test namespace")
			testNamespace = &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("role-recreate-ns-%d", time.Now().UnixNano()),
				},
			}
			Expect(k8sClient.Create(ctx, testNamespace)).To(Succeed())

			By("creating a ResourceTracker")
			resourceTracker = discovery.NewResourceTracker(scheme.Scheme, cfg)
			go func() {
				_ = resourceTracker.Start(ctx)
			}()

			By("creating a RoleDefinition for namespaced Role recreation test")
			roleDef = &authorizationv1alpha1.RoleDefinition{
				TypeMeta: metav1.TypeMeta{
					APIVersion: authorizationv1alpha1.GroupVersion.String(),
					Kind:       "RoleDefinition",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("role-recreate-test-%d", time.Now().UnixNano()),
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetName:      "recreate-role",
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetNamespace: testNamespace.Name,
					ScopeNamespaced: true,
					RestrictedVerbs: []string{"delete"},
				},
			}
			Expect(k8sClient.Create(ctx, roleDef)).To(Succeed())
			roleDef.TypeMeta = metav1.TypeMeta{
				APIVersion: authorizationv1alpha1.GroupVersion.String(),
				Kind:       "RoleDefinition",
			}

			var err error
			reconciler, err = NewRoleDefinitionReconciler(k8sClient, scheme.Scheme, recorder, resourceTracker)
			Expect(err).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			By("cleaning up")
			_ = k8sClient.Delete(ctx, roleDef)
			_ = k8sClient.Delete(ctx, testNamespace)
		})

		It("should recreate Role when deleted externally", func() {
			By("waiting for ResourceTracker to be ready")
			Eventually(func() bool {
				_, err := resourceTracker.GetAPIResources()
				return err == nil
			}, "30s", "1s").Should(BeTrue(), "ResourceTracker should be ready")

			By("reconciling to create the Role")
			logCtx := log.IntoContext(ctx, logger)
			_, err := reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying the Role was created")
			role := &rbacv1.Role{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "recreate-role", Namespace: testNamespace.Name}, role)).To(Succeed())
			Expect(role.Rules).ToNot(BeEmpty())
			originalRulesCount := len(role.Rules)

			By("deleting the Role externally")
			Expect(k8sClient.Delete(ctx, role)).To(Succeed())

			By("verifying Role no longer exists")
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "recreate-role", Namespace: testNamespace.Name}, role)
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "Role should not exist after deletion")

			By("reconciling again to recreate the Role")
			_, err = reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying the Role was recreated with correct spec")
			role = &rbacv1.Role{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "recreate-role", Namespace: testNamespace.Name}, role)).To(Succeed())
			Expect(role.Rules).ToNot(BeEmpty())
			Expect(role.Rules).To(HaveLen(originalRulesCount), "Role should have the same rules as before")
			Expect(role.Labels["app.kubernetes.io/managed-by"]).To(Equal("auth-operator"))
		})
	})

	Context("RoleDefinition deletion lifecycle", func() {
		var roleDef *authorizationv1alpha1.RoleDefinition
		var reconciler *RoleDefinitionReconciler
		var resourceTracker *discovery.ResourceTracker

		BeforeEach(func() {
			By("creating a ResourceTracker")
			resourceTracker = discovery.NewResourceTracker(scheme.Scheme, cfg)
			go func() {
				_ = resourceTracker.Start(ctx)
			}()

			By("creating a RoleDefinition for deletion test")
			roleDef = &authorizationv1alpha1.RoleDefinition{
				TypeMeta: metav1.TypeMeta{
					APIVersion: authorizationv1alpha1.GroupVersion.String(),
					Kind:       "RoleDefinition",
				},
				ObjectMeta: metav1.ObjectMeta{
					Name: fmt.Sprintf("delete-test-%d", time.Now().UnixNano()),
				},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetName:      "delete-test-clusterrole",
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					ScopeNamespaced: false,
					RestrictedVerbs: []string{"delete"},
				},
			}
			Expect(k8sClient.Create(ctx, roleDef)).To(Succeed())
			roleDef.TypeMeta = metav1.TypeMeta{
				APIVersion: authorizationv1alpha1.GroupVersion.String(),
				Kind:       "RoleDefinition",
			}

			var err error
			reconciler, err = NewRoleDefinitionReconciler(k8sClient, scheme.Scheme, recorder, resourceTracker)
			Expect(err).NotTo(HaveOccurred())
		})

		AfterEach(func() {
			By("cleaning up")
			_ = k8sClient.Delete(ctx, roleDef)
			cr := &rbacv1.ClusterRole{}
			if err := k8sClient.Get(ctx, types.NamespacedName{Name: "delete-test-clusterrole"}, cr); err == nil {
				_ = k8sClient.Delete(ctx, cr)
			}
		})

		It("should delete ClusterRole and remove finalizer when RoleDefinition is deleted", func() {
			By("waiting for ResourceTracker to be ready")
			Eventually(func() bool {
				_, err := resourceTracker.GetAPIResources()
				return err == nil
			}, "30s", "1s").Should(BeTrue(), "ResourceTracker should be ready")

			By("reconciling to create the ClusterRole and add finalizer")
			logCtx := log.IntoContext(ctx, logger)
			_, err := reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			By("verifying the ClusterRole was created")
			cr := &rbacv1.ClusterRole{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: "delete-test-clusterrole"}, cr)).To(Succeed())
			Expect(cr.Rules).ToNot(BeEmpty())

			By("verifying the finalizer was added")
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: roleDef.Name}, roleDef)).To(Succeed())
			Expect(roleDef.Finalizers).To(ContainElement(authorizationv1alpha1.RoleDefinitionFinalizer))

			By("deleting the RoleDefinition")
			Expect(k8sClient.Delete(ctx, roleDef)).To(Succeed())

			By("reconciling to handle deletion")
			// Re-fetch to get deletion timestamp
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: roleDef.Name}, roleDef)).To(Succeed())
			roleDef.TypeMeta = metav1.TypeMeta{
				APIVersion: authorizationv1alpha1.GroupVersion.String(),
				Kind:       "RoleDefinition",
			}
			result, err := reconciler.Reconcile(logCtx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: roleDef.Name},
			})
			Expect(err).NotTo(HaveOccurred())

			// handleDeletion requeues after 1s to wait for GC
			if result.RequeueAfter > 0 {
				By("reconciling again after requeue to complete deletion")
				// Re-fetch to get updated state
				Expect(k8sClient.Get(ctx, types.NamespacedName{Name: roleDef.Name}, roleDef)).To(Succeed())
				roleDef.TypeMeta = metav1.TypeMeta{
					APIVersion: authorizationv1alpha1.GroupVersion.String(),
					Kind:       "RoleDefinition",
				}
				_, err = reconciler.Reconcile(logCtx, reconcile.Request{
					NamespacedName: types.NamespacedName{Name: roleDef.Name},
				})
				Expect(err).NotTo(HaveOccurred())
			}

			By("verifying the ClusterRole was deleted")
			err = k8sClient.Get(ctx, types.NamespacedName{Name: "delete-test-clusterrole"}, cr)
			Expect(apierrors.IsNotFound(err)).To(BeTrue(), "ClusterRole should be deleted")
		})
	})
})

var _ = Describe("Resource-specific node restrictions", func() {
	DescribeTable("retains onboarding node reads without granting node writes",
		func(role string, reader bool) {
			ctx, cancel := context.WithCancel(context.Background())
			tracker := discovery.NewResourceTracker(scheme.Scheme, cfg)
			stopped := make(chan error, 1)
			go func() { stopped <- tracker.Start(ctx) }()
			DeferCleanup(func() {
				cancel()
				Eventually(stopped).Should(Receive(Succeed()))
			})
			Eventually(func() error {
				_, err := tracker.GetAPIResources()
				return err
			}, "30s", "100ms").Should(Succeed())

			name := fmt.Sprintf("onboarding-%s-%d", role, time.Now().UnixNano())
			writes := []string{"create", "update", "patch", "delete", "deletecollection"}
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionClusterRole,
					TargetName: name,
					RestrictedResources: []metav1.APIResource{
						{Name: "nodes", Verbs: writes},
						{Name: "nodes/proxy", Verbs: metav1.Verbs{"all"}},
					},
				},
			}
			if reader {
				rd.Spec.RestrictedResources = rd.Spec.RestrictedResources[1:]
				rd.Spec.RestrictedVerbs = writes
			} else {
				rd.Spec.RestrictedResources = rd.Spec.RestrictedResources[:1]
			}
			Expect(k8sClient.Create(ctx, rd)).To(Succeed())
			DeferCleanup(k8sClient.Delete, ctx, rd)
			reconciler, err := NewRoleDefinitionReconciler(k8sClient, scheme.Scheme, recorder, tracker)
			Expect(err).NotTo(HaveOccurred())
			_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: name}})
			Expect(err).NotTo(HaveOccurred())

			clusterRole := &rbacv1.ClusterRole{}
			Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name}, clusterRole)).To(Succeed())
			DeferCleanup(k8sClient.Delete, ctx, clusterRole)
			var nodeVerbs []string
			for _, rule := range clusterRole.Rules {
				if slices.Contains(rule.APIGroups, "") && slices.Contains(rule.Resources, "nodes") {
					nodeVerbs = append(nodeVerbs, rule.Verbs...)
				}
			}
			Expect(nodeVerbs).To(ConsistOf("get", "list", "watch"))

			binding := &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name},
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: name}},
			}
			Expect(k8sClient.Create(ctx, binding)).To(Succeed())
			DeferCleanup(k8sClient.Delete, ctx, binding)
			Eventually(func(g Gomega) {
				for _, verb := range append([]string{"get", "list", "watch"}, writes...) {
					review := &authorizationv1.SubjectAccessReview{
						Spec: authorizationv1.SubjectAccessReviewSpec{
							User: name,
							ResourceAttributes: &authorizationv1.ResourceAttributes{
								Group: "", Resource: "nodes", Verb: verb,
							},
						},
					}
					g.Expect(k8sClient.Create(ctx, review)).To(Succeed())
					g.Expect(review.Status.Allowed).To(Equal(!slices.Contains(writes, verb)), "nodes verb %s", verb)
				}
				proxyReview := &authorizationv1.SubjectAccessReview{
					Spec: authorizationv1.SubjectAccessReviewSpec{
						User: name,
						ResourceAttributes: &authorizationv1.ResourceAttributes{
							Resource: "nodes", Subresource: "proxy", Verb: "get",
						},
					},
				}
				g.Expect(k8sClient.Create(ctx, proxyReview)).To(Succeed())
				g.Expect(proxyReview.Status.Allowed).To(BeFalse(), "nodes/proxy must remain excluded")
			}, "10s", "100ms").Should(Succeed())
		},
		Entry("collaborator", "collaborator", false),
		Entry("reader remains unchanged", "reader", true),
	)

	DescribeTable("keeps legacy restrictions on secrets and pod subresources", func(legacyVerb string) {
		ctx, cancel := context.WithCancel(context.Background())
		tracker := discovery.NewResourceTracker(scheme.Scheme, cfg)
		stopped := make(chan error, 1)
		go func() { stopped <- tracker.Start(ctx) }()
		DeferCleanup(func() {
			cancel()
			Eventually(stopped).Should(Receive(Succeed()))
		})
		Eventually(func() error {
			_, err := tracker.GetAPIResources()
			return err
		}, "30s", "100ms").Should(Succeed())

		name := fmt.Sprintf("legacy-all-%d", time.Now().UnixNano())
		rd := &authorizationv1alpha1.RoleDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
				TargetName:      name,
				ScopeNamespaced: true,
				RestrictedResources: []metav1.APIResource{
					{Name: "secrets", Verbs: metav1.Verbs{legacyVerb}},
					{Name: "pods/exec", Verbs: metav1.Verbs{"all"}},
					{Name: "pods/proxy", Verbs: metav1.Verbs{"all"}},
				},
			},
		}
		Expect(k8sClient.Create(ctx, rd)).To(Succeed())
		DeferCleanup(k8sClient.Delete, ctx, rd)
		reconciler, err := NewRoleDefinitionReconciler(k8sClient, scheme.Scheme, recorder, tracker)
		Expect(err).NotTo(HaveOccurred())
		_, err = reconciler.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: name}})
		Expect(err).NotTo(HaveOccurred())
		clusterRole := &rbacv1.ClusterRole{}
		Expect(k8sClient.Get(ctx, types.NamespacedName{Name: name}, clusterRole)).To(Succeed())
		DeferCleanup(k8sClient.Delete, ctx, clusterRole)
		binding := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name},
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: name}},
		}
		Expect(k8sClient.Create(ctx, binding)).To(Succeed())
		DeferCleanup(k8sClient.Delete, ctx, binding)
		Eventually(func(g Gomega) {
			for _, check := range []struct {
				resource, subresource, verb string
				allowed                     bool
			}{
				{resource: "pods", verb: "get", allowed: true},
				{resource: "secrets", verb: "get"},
				{resource: "pods", subresource: "exec", verb: "create"},
				{resource: "pods", subresource: "proxy", verb: "get"},
			} {
				review := &authorizationv1.SubjectAccessReview{
					Spec: authorizationv1.SubjectAccessReviewSpec{
						User: name,
						ResourceAttributes: &authorizationv1.ResourceAttributes{
							Namespace: "default", Resource: check.resource,
							Subresource: check.subresource, Verb: check.verb,
						},
					},
				}
				g.Expect(k8sClient.Create(ctx, review)).To(Succeed())
				g.Expect(review.Status.Allowed).To(Equal(check.allowed),
					"%s %s/%s", check.verb, check.resource, check.subresource)
			}
		}, "10s", "100ms").Should(Succeed())
	},
		Entry("all sentinel", "all"),
		Entry("invalid uppercase verb", "GET"),
	)
})

func TestResourceVerbRestrictions(t *testing.T) {
	readVerbs := []string{"get", "list", "watch"}
	writeVerbs := metav1.Verbs{"create", "update", "patch", "delete", "deletecollection"}
	allVerbs := metav1.Verbs{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}
	for _, tt := range []struct {
		name         string
		restrictions []metav1.APIResource
		globalVerbs  []string
		groupVerbs   []string
		want         []string
		wantProxy    []string
	}{
		{
			name:         "node writes restricted but reads retained",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: writeVerbs}},
			want:         readVerbs,
		},
		{
			name:         "omitted verbs block entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes"}},
		},
		{
			name:         "empty verbs block entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{}}},
		},
		{
			name:         "wildcard verbs block entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"*"}}},
		},
		{
			name:         "legacy all verbs block entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"all"}}},
		},
		{
			name:         "legacy uppercase verb blocks entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"get", "LIST"}}},
		},
		{
			name:         "legacy empty verb blocks entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"", "get"}}},
		},
		{
			name:         "legacy unicode whitespace verb blocks entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"get\u00a0"}}},
		},
		{
			name:         "legacy vertical tab verb blocks entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"get\v"}}},
		},
		{
			name:         "legacy comma separated verb blocks entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"get,list"}}},
		},
		{
			name:         "legacy zero width space verb blocks entire resource",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: metav1.Verbs{"get\u200b"}}},
		},
		{
			name:         "repeated valid verbs restrict only matching verbs",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: slices.Repeat([]string{"get"}, 1000)}},
			want:         slices.DeleteFunc(slices.Clone(allVerbs), func(verb string) bool { return verb == "get" }),
		},
		{
			name: "invalid final verb fails closed after repeated valid verbs",
			restrictions: []metav1.APIResource{{
				Name: "nodes", Verbs: append(slices.Repeat([]string{"get"}, 1000), "get,list"),
			}},
		},
		{
			name: "overlapping restrictions are cumulative",
			restrictions: []metav1.APIResource{
				{Name: "*", Group: "*", Verbs: writeVerbs},
				{Name: "nodes", Verbs: metav1.Verbs{"watch"}},
			},
			want: []string{"get", "list"},
		},
		{
			name: "later full exclusion overrides partial restriction",
			restrictions: []metav1.APIResource{
				{Name: "nodes", Verbs: writeVerbs},
				{Name: "nodes"},
			},
		},
		{
			name:         "other API group does not restrict core nodes",
			restrictions: []metav1.APIResource{{Name: "nodes", Group: "example.com", Verbs: writeVerbs}},
			want:         allVerbs,
			wantProxy:    []string{"create", "delete", "get", "patch", "update"},
		},
		{
			name:         "invalid legacy verb in another group does not restrict core nodes",
			restrictions: []metav1.APIResource{{Name: "nodes", Group: "example.com", Verbs: metav1.Verbs{"GET"}}},
			want:         allVerbs,
			wantProxy:    []string{"create", "delete", "get", "patch", "update"},
		},
		{
			name:         "global and API group restrictions remain effective",
			restrictions: []metav1.APIResource{{Name: "nodes", Verbs: writeVerbs}},
			globalVerbs:  []string{"get"},
			groupVerbs:   []string{"watch"},
			want:         []string{"list"},
		},
		{
			name:        "unrestricted reader retains reads",
			globalVerbs: writeVerbs,
			want:        readVerbs,
			wantProxy:   []string{"get"},
		},
		{
			name: "node reads retained with explicit proxy exclusion",
			restrictions: []metav1.APIResource{
				{Name: "nodes", Verbs: writeVerbs},
				{Name: "nodes/proxy", Verbs: metav1.Verbs{"*"}},
			},
			want: readVerbs,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rd := &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{
					RestrictedResources: tt.restrictions,
					RestrictedVerbs:     tt.globalVerbs,
				},
			}
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					RestrictedResources: tt.restrictions,
					RestrictedVerbs:     tt.globalVerbs,
				},
			}
			for _, resourceCase := range []struct {
				name       string
				discovered metav1.Verbs
				want       []string
			}{
				{name: "nodes", discovered: allVerbs, want: tt.want},
				{name: "nodes/proxy", discovered: metav1.Verbs{"create", "delete", "get", "patch", "update"}, want: tt.wantProxy},
			} {
				resource := metav1.APIResource{Name: resourceCase.name, Verbs: resourceCase.discovered}
				NewWithT(t).Expect(allowedVerbsForAPIResource(rd, policy.CompileResourceRestrictions(rd.Spec.RestrictedResources), "", resource, tt.groupVerbs)).
					To(ConsistOf(resourceCase.want), "RoleDefinition resource %s", resourceCase.name)

				rules := make(map[string]*rbacv1.PolicyRule)
				rrdFilterResource(rrd, policy.CompileResourceRestrictions(rrd.Spec.RestrictedResources), schema.GroupVersion{Version: "v1"}, resource, tt.groupVerbs, rules)
				var verbs []string
				for _, rule := range rules {
					verbs = append(verbs, rule.Verbs...)
				}
				NewWithT(t).Expect(verbs).To(ConsistOf(resourceCase.want), "RestrictedRoleDefinition resource %s", resourceCase.name)
			}
		})
	}
}

func TestConnectSubresourceRestrictions(t *testing.T) {
	for _, tt := range []struct {
		name        string
		restriction metav1.APIResource
		resource    string
		want        []string
	}{
		{name: "parent exec", restriction: metav1.APIResource{Name: "pods", Verbs: metav1.Verbs{"delete"}}, resource: "pods/exec"},
		{name: "explicit attach", restriction: metav1.APIResource{Name: "pods/attach", Verbs: metav1.Verbs{"create"}}, resource: "pods/attach"},
		{name: "wildcard portforward", restriction: metav1.APIResource{Name: "*", Group: "*", Verbs: metav1.Verbs{"delete"}}, resource: "pods/portforward"},
		{name: "parent proxy", restriction: metav1.APIResource{Name: "nodes", Verbs: metav1.Verbs{"delete"}}, resource: "nodes/proxy"},
		{name: "other subresource", restriction: metav1.APIResource{Name: "pods", Verbs: metav1.Verbs{"create"}}, resource: "pods/log", want: []string{"get"}},
		{name: "unmatched parent", restriction: metav1.APIResource{Name: "nodes", Verbs: metav1.Verbs{"create"}}, resource: "pods/exec", want: []string{"get", "create"}},
		{name: "unmatched group", restriction: metav1.APIResource{Name: "pods", Group: "example.com", Verbs: metav1.Verbs{"create"}}, resource: "pods/exec", want: []string{"get", "create"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			restrictions := []metav1.APIResource{tt.restriction}
			resource := metav1.APIResource{Name: tt.resource, Verbs: metav1.Verbs{"get", "create"}}
			rd := &authorizationv1alpha1.RoleDefinition{Spec: authorizationv1alpha1.RoleDefinitionSpec{RestrictedResources: restrictions}}
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{RestrictedResources: restrictions}}
			NewWithT(t).Expect(allowedVerbsForAPIResource(rd, policy.CompileResourceRestrictions(rd.Spec.RestrictedResources), "", resource, nil)).To(ConsistOf(tt.want))
			rules := make(map[string]*rbacv1.PolicyRule)
			rrdFilterResource(rrd, policy.CompileResourceRestrictions(rrd.Spec.RestrictedResources), schema.GroupVersion{Version: "v1"}, resource, nil, rules)
			var verbs []string
			for _, rule := range rules {
				verbs = append(verbs, rule.Verbs...)
			}
			NewWithT(t).Expect(verbs).To(ConsistOf(tt.want))
		})
	}
}

func TestDiscoveredWildcardVerbRestrictions(t *testing.T) {
	for _, tt := range []struct {
		name         string
		restrictions []metav1.APIResource
		globalVerbs  []string
		groupVerbs   []string
		want         []string
	}{
		{name: "unrestricted wildcard", want: []string{"get", "list", "*"}},
		{name: "resource restriction", restrictions: []metav1.APIResource{{Name: "secrets", Verbs: metav1.Verbs{"get"}}}, want: []string{"list"}},
		{name: "global restriction", globalVerbs: []string{"get"}, want: []string{"list"}},
		{name: "API group restriction", groupVerbs: []string{"get"}, want: []string{"list"}},
		{name: "different resource", restrictions: []metav1.APIResource{{Name: "pods", Verbs: metav1.Verbs{"get"}}}, want: []string{"get", "list", "*"}},
		{name: "different group", restrictions: []metav1.APIResource{{Name: "secrets", Group: "apps", Verbs: metav1.Verbs{"get"}}}, want: []string{"get", "list", "*"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resource := metav1.APIResource{Name: "secrets", Verbs: metav1.Verbs{"get", "list", "*"}}
			rd := &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{RestrictedResources: tt.restrictions, RestrictedVerbs: tt.globalVerbs},
			}
			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{RestrictedResources: tt.restrictions, RestrictedVerbs: tt.globalVerbs},
			}
			NewWithT(t).Expect(allowedVerbsForAPIResource(rd, policy.CompileResourceRestrictions(rd.Spec.RestrictedResources), "", resource, tt.groupVerbs)).To(ConsistOf(tt.want))
			rules := make(map[string]*rbacv1.PolicyRule)
			rrdFilterResource(rrd, policy.CompileResourceRestrictions(rrd.Spec.RestrictedResources), schema.GroupVersion{Version: "v1"}, resource, tt.groupVerbs, rules)
			var verbs []string
			for _, rule := range rules {
				verbs = append(verbs, rule.Verbs...)
			}
			NewWithT(t).Expect(verbs).To(ConsistOf(tt.want))
		})
	}
}

func TestResourceRestrictionAPIGroupSemantics(t *testing.T) {
	for _, group := range []string{"", "*", "apps"} {
		t.Run(group, func(t *testing.T) {
			restrictions := []metav1.APIResource{{Name: "deployments", Group: group, Verbs: metav1.Verbs{"delete"}}}
			resource := metav1.APIResource{Name: "deployments", Namespaced: true, Verbs: metav1.Verbs{"get", "delete"}}
			rd := &authorizationv1alpha1.RoleDefinition{
				Spec: authorizationv1alpha1.RoleDefinitionSpec{ScopeNamespaced: true, RestrictedResources: restrictions},
			}
			want := []string{"get"}
			if group == "" {
				want = append(want, "delete")
			}
			NewWithT(t).Expect(allowedVerbsForAPIResource(rd, policy.CompileResourceRestrictions(rd.Spec.RestrictedResources), "apps", resource, nil)).To(ConsistOf(want))

			rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{ScopeNamespaced: true, RestrictedResources: restrictions},
			}
			rules := make(map[string]*rbacv1.PolicyRule)
			rrdFilterResource(rrd, policy.CompileResourceRestrictions(rrd.Spec.RestrictedResources), schema.GroupVersion{Group: "apps", Version: "v1"}, resource, nil, rules)
			var verbs []string
			for _, rule := range rules {
				verbs = append(verbs, rule.Verbs...)
			}
			NewWithT(t).Expect(verbs).To(ConsistOf("get"))
		})
	}
}

func TestRoleDefinitionSampleRestrictions(t *testing.T) {
	sampleFile, err := os.Open("../../../config/samples/authorization_v1alpha1_roledefinition.yaml")
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	defer func() { NewWithT(t).Expect(sampleFile.Close()).To(Succeed()) }()
	samples := make(map[string]*authorizationv1alpha1.RoleDefinition)
	decoder := yaml.NewYAMLOrJSONDecoder(sampleFile, 4096)
	for {
		rd := &authorizationv1alpha1.RoleDefinition{}
		err := decoder.Decode(rd)
		if errors.Is(err, io.EOF) {
			break
		}
		NewWithT(t).Expect(err).NotTo(HaveOccurred())
		samples[rd.Name] = rd
	}
	for _, tt := range []struct {
		sample, resource string
		namespaced       bool
		verbs, want      metav1.Verbs
	}{
		{
			sample: "rd-tenant-operator", resource: "nodes",
			verbs: metav1.Verbs{"create", "get", "list", "watch", "update", "patch", "delete", "deletecollection"},
			want:  metav1.Verbs{"get", "list", "watch"},
		},
		{
			sample: "rd-tenant-operator", resource: "nodes/proxy",
			verbs: metav1.Verbs{"create", "get", "update", "patch", "delete"},
		},
		{
			sample: "rd-namespace-developer", resource: "pods/exec", namespaced: true,
			verbs: metav1.Verbs{"get", "create"},
		},
		{
			sample: "rd-namespace-viewer", resource: "configmaps", namespaced: true,
			verbs: metav1.Verbs{"get", "list", "watch"},
		},
		{
			sample: "rd-shared-services-operator", resource: "secrets", namespaced: true,
			verbs: metav1.Verbs{"create", "get", "list", "watch", "update", "patch", "delete", "deletecollection"},
		},
	} {
		t.Run(tt.sample+"/"+tt.resource, func(t *testing.T) {
			rd := samples[tt.sample]
			NewWithT(t).Expect(rd).NotTo(BeNil())
			resource := metav1.APIResource{Name: tt.resource, Namespaced: tt.namespaced, Verbs: tt.verbs}
			NewWithT(t).Expect(allowedVerbsForAPIResource(rd, policy.CompileResourceRestrictions(rd.Spec.RestrictedResources), "", resource, nil)).To(ConsistOf(tt.want))
		})
	}
}

func TestFilterAPIResourcesAdditionalCases(t *testing.T) {
	ctx := context.Background()

	t.Run("excludes restricted API groups", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{{Name: "apps"}},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list"}},
			},
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get", "list"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		// Only core API group should remain
		for _, rule := range rules {
			g.Expect(rule.Resources).NotTo(ContainElement("deployments"))
			g.Expect(rule.Resources).To(ContainElement("pods"))
		}
	})

	t.Run("excludes restricted resources", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedResources: []metav1.APIResource{
					{Name: "secrets", Group: ""},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get"}},
				{Name: "secrets", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		for _, rule := range rules {
			g.Expect(rule.Resources).NotTo(ContainElement("secrets"))
		}
	})

	t.Run("excludes subresources when parent resource is restricted", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedResources: []metav1.APIResource{
					{Name: "pods", Group: ""},
					{Name: "deployments/scale", Group: "apps"},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get"}},
				{Name: "pods/log", Verbs: metav1.Verbs{"get"}},
				{Name: "pods/exec", Verbs: metav1.Verbs{"create"}},
				{Name: "services", Verbs: metav1.Verbs{"get"}},
			},
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
				{Name: "deployments/scale", Verbs: metav1.Verbs{"update"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())

		resources := make([]string, 0, len(rules))
		for _, rule := range rules {
			resources = append(resources, rule.Resources...)
		}
		g.Expect(resources).To(ConsistOf("services", "deployments"))
	})

	t.Run("excludes all resources when resource and group wildcards are restricted", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedResources: []metav1.APIResource{
					{Name: "*", Group: "*"},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get"}},
				{Name: "pods/log", Verbs: metav1.Verbs{"get"}},
			},
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).To(BeEmpty())
	})

	t.Run("excludes all API groups when wildcard API group is restricted", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "*"},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get"}},
			},
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).To(BeEmpty())
	})

	t.Run("excludes restricted verbs", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedVerbs: []string{"delete"},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get", "delete"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).To(HaveLen(1))
		for _, rule := range rules {
			g.Expect(rule.Verbs).NotTo(ContainElement("delete"))
			g.Expect(rule.Verbs).To(ContainElement("get"))
		}
	})

	t.Run("filters namespaced resources when ScopeNamespaced is false", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				ScopeNamespaced: false,
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"v1": []metav1.APIResource{
				{Name: "pods", Namespaced: true, Verbs: metav1.Verbs{"get"}},
				{Name: "nodes", Namespaced: false, Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		for _, rule := range rules {
			g.Expect(rule.Resources).NotTo(ContainElement("pods"))
			g.Expect(rule.Resources).To(ContainElement("nodes"))
		}
	})

	t.Run("groups resources by API group and verbs", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get", "list"}},
				{Name: "services", Verbs: metav1.Verbs{"get", "list"}},
				{Name: "secrets", Verbs: metav1.Verbs{"get"}}, // Different verb set
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		// Should have 2 rules: one for {get,list} and one for {get}
		g.Expect(rules).To(HaveLen(2))
	})

	t.Run("skips resources with all verbs restricted", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedVerbs: []string{"get", "list"},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get", "list"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).To(BeEmpty())
	})

	t.Run("restricts all versions when Versions is empty", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{{Name: "apps"}},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
			"apps/v1alpha1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).To(BeEmpty(), "all versions of apps should be restricted")
	})

	t.Run("restricts only specified version when Versions is set", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name: "apps",
						Versions: []metav1.GroupVersionForDiscovery{
							{GroupVersion: "apps/v1alpha1", Version: "v1alpha1"},
						},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
			"apps/v1alpha1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		// apps/v1alpha1 should be restricted, apps/v1 should remain
		g.Expect(rules).To(HaveLen(1))
		for _, rule := range rules {
			g.Expect(rule.APIGroups).To(ContainElement("apps"))
			g.Expect(rule.Resources).To(ContainElement("deployments"))
		}
	})

	t.Run("allows non-matching version of restricted group", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name: "batch",
						Versions: []metav1.GroupVersionForDiscovery{
							{GroupVersion: "batch/v1alpha1", Version: "v1alpha1"},
						},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"batch/v1": []metav1.APIResource{
				{Name: "jobs", Verbs: metav1.Verbs{"get", "list"}},
			},
			"batch/v1alpha1": []metav1.APIResource{
				{Name: "cronjobs", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		// batch/v1 should remain, batch/v1alpha1 should be restricted
		hasJobs := false
		hasCronjobs := false
		for _, rule := range rules {
			for _, res := range rule.Resources {
				if res == "jobs" {
					hasJobs = true
				}
				if res == "cronjobs" {
					hasCronjobs = true
				}
			}
		}
		g.Expect(hasJobs).To(BeTrue(), "batch/v1 jobs should not be restricted")
		g.Expect(hasCronjobs).To(BeFalse(), "batch/v1alpha1 cronjobs should be restricted")
	})

	t.Run("restricts multiple specified versions", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name: "apps",
						Versions: []metav1.GroupVersionForDiscovery{
							{GroupVersion: "apps/v1alpha1", Version: "v1alpha1"},
							{GroupVersion: "apps/v1alpha2", Version: "v1alpha2"},
						},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
			"apps/v1alpha1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
			"apps/v1alpha2": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		// Only apps/v1 should remain
		g.Expect(rules).To(HaveLen(1))
		for _, rule := range rules {
			g.Expect(rule.Resources).To(ContainElement("deployments"))
		}
	})

	t.Run("invalid version string does not match any real API version", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name: "apps",
						Versions: []metav1.GroupVersionForDiscovery{
							{GroupVersion: "apps/not-a-real-version", Version: "not-a-real-version"},
						},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		// Invalid version should not match apps/v1, so deployments should remain
		g.Expect(rules).To(HaveLen(1))
		for _, rule := range rules {
			g.Expect(rule.Resources).To(ContainElement("deployments"))
		}
	})

	t.Run("empty restricted API list does not filter anything", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list"}},
			},
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		// Nothing is restricted, so all resources should remain
		allResources := make([]string, 0, len(rules))
		for _, rule := range rules {
			allResources = append(allResources, rule.Resources...)
		}
		g.Expect(allResources).To(ContainElement("deployments"))
		g.Expect(allResources).To(ContainElement("pods"))
	})

	t.Run("duplicate entries in restricted list are handled gracefully", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "apps"},
					{Name: "apps"}, // duplicate
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get"}},
			},
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		// apps should still be restricted despite duplicate entry
		for _, rule := range rules {
			g.Expect(rule.Resources).NotTo(ContainElement("deployments"),
				"duplicate restricted API entries should still filter correctly")
		}
		// core API group should remain
		allResources := make([]string, 0, len(rules))
		for _, rule := range rules {
			allResources = append(allResources, rule.Resources...)
		}
		g.Expect(allResources).To(ContainElement("pods"))
	})
}

func TestFilterAPIResourcesDeduplication(t *testing.T) {
	ctx := context.Background()

	t.Run("deduplicates resources across multiple versions of the same API group", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{},
		}

		// Same resource "virtualservers" exposed in two versions of the same API group.
		// RBAC PolicyRules are version-agnostic, so this must produce a single rule
		// with "virtualservers" listed only once.
		apiResources := discovery.APIResourcesByGroupVersion{
			"k8s.nginx.org/v1": []metav1.APIResource{
				{Name: "virtualservers", Verbs: metav1.Verbs{"get", "list", "watch"}},
				{Name: "virtualservers/status", Verbs: metav1.Verbs{"get"}},
			},
			"k8s.nginx.org/v1beta1": []metav1.APIResource{
				{Name: "virtualservers", Verbs: metav1.Verbs{"get", "list", "watch"}},
				{Name: "virtualservers/status", Verbs: metav1.Verbs{"get"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())

		// Collect all resources across rules for the k8s.nginx.org group.
		for _, rule := range rules {
			if len(rule.APIGroups) == 1 && rule.APIGroups[0] == "k8s.nginx.org" {
				// Each resource name should appear exactly once per rule.
				seen := make(map[string]int)
				for _, res := range rule.Resources {
					seen[res]++
				}
				for res, count := range seen {
					g.Expect(count).To(Equal(1),
						fmt.Sprintf("resource %q should appear once, found %d times", res, count))
				}
			}
		}
	})

	t.Run("deduplicates resources across versions with different discovered verbs", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"e2etest.auth-operator.io/v1": []metav1.APIResource{
				{Name: "multiwidgets", Verbs: metav1.Verbs{"get", "list", "watch"}},
			},
			"e2etest.auth-operator.io/v1beta1": []metav1.APIResource{
				{Name: "multiwidgets", Verbs: metav1.Verbs{"get", "list", "update"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())

		occurrences := 0
		var verbs []string
		for _, rule := range rules {
			if len(rule.APIGroups) != 1 || rule.APIGroups[0] != "e2etest.auth-operator.io" {
				continue
			}
			for _, resource := range rule.Resources {
				if resource == "multiwidgets" {
					occurrences++
					verbs = rule.Verbs
				}
			}
		}

		g.Expect(occurrences).To(Equal(1), "multiwidgets should appear in exactly one RBAC rule")
		g.Expect(verbs).To(ConsistOf("get", "list", "update", "watch"))
	})

	t.Run("merges resources from multiple versions into a single rule per API group", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{},
		}

		// v1 has "deployments", v1alpha1 has "deployments" too (same),
		// plus v1 has "statefulsets" that v1alpha1 does not.
		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list"}},
				{Name: "statefulsets", Verbs: metav1.Verbs{"get", "list"}},
			},
			"apps/v1alpha1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())

		// Should produce a single rule for the "apps" group with [get, list] verbs.
		g.Expect(rules).To(HaveLen(1))
		for _, rule := range rules {
			g.Expect(rule.APIGroups).To(ConsistOf("apps"))
			g.Expect(rule.Resources).To(ConsistOf("deployments", "statefulsets"))
		}
	})
}

// TestFilterAPIResourcesPerAPIGroupVerbRestrictions tests the per-API-group verb restriction
// feature (Issue #236) where restrictedApis entries can specify a verbs field to restrict
// only certain verbs instead of fully blocking the API group.
func TestFilterAPIResourcesPerAPIGroupVerbRestrictions(t *testing.T) {
	ctx := context.Background()
	const appsGroup = "apps"

	t.Run("restricts only specified verbs for an API group when Verbs is set", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name:  "storage.k8s.io",
						Verbs: []string{"create", "update", "patch", "delete", "deletecollection"},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"storage.k8s.io/v1": []metav1.APIResource{
				{Name: "storageclasses", Verbs: metav1.Verbs{"get", "list", "watch", "create", "update", "patch", "delete"}},
				{Name: "volumeattachments", Verbs: metav1.Verbs{"get", "list", "watch", "create", "delete"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).NotTo(BeEmpty(), "resources should remain with read-only verbs")

		for _, rule := range rules {
			g.Expect(rule.Verbs).NotTo(ContainElement("create"))
			g.Expect(rule.Verbs).NotTo(ContainElement("update"))
			g.Expect(rule.Verbs).NotTo(ContainElement("patch"))
			g.Expect(rule.Verbs).NotTo(ContainElement("delete"))
			g.Expect(rule.Verbs).NotTo(ContainElement("deletecollection"))
			// Read verbs should remain
			g.Expect(rule.Verbs).To(ContainElement("get"))
			g.Expect(rule.Verbs).To(ContainElement("list"))
			g.Expect(rule.Verbs).To(ContainElement("watch"))
		}
	})

	t.Run("fully blocks API group when Verbs is empty (backward compatible)", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "velero.io"},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"velero.io/v1": []metav1.APIResource{
				{Name: "backups", Verbs: metav1.Verbs{"get", "list", "create", "delete"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).To(BeEmpty(), "entire API group should be blocked when Verbs is empty")
	})

	t.Run("verb restrictions apply only to matching API group", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name:  appsGroup,
						Verbs: []string{"delete"},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list", "delete"}},
			},
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get", "list", "delete"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())

		appsGroupSeen := false
		coreGroupSeen := false

		for _, rule := range rules {
			if len(rule.APIGroups) > 0 && rule.APIGroups[0] == appsGroup {
				appsGroupSeen = true
				// apps group should NOT have delete
				g.Expect(rule.Verbs).NotTo(ContainElement("delete"))
				g.Expect(rule.Verbs).To(ContainElement("get"))
			}
			if len(rule.APIGroups) > 0 && rule.APIGroups[0] == "" {
				coreGroupSeen = true
				// core group should still have delete (not restricted)
				g.Expect(rule.Verbs).To(ContainElement("delete"))
			}
		}

		g.Expect(appsGroupSeen).To(BeTrue(), "expected a rule for the apps API group")
		g.Expect(coreGroupSeen).To(BeTrue(), "expected a rule for the core API group")
	})

	t.Run("per-API-group verb restriction combined with global restricted verbs", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedVerbs: []string{"deletecollection"},
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name:  appsGroup,
						Verbs: []string{"create", "update"},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list", "create", "update", "deletecollection"}},
			},
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get", "list", "create", "deletecollection"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())

		for _, rule := range rules {
			// Global restriction: deletecollection should be removed everywhere
			g.Expect(rule.Verbs).NotTo(ContainElement("deletecollection"))

			if len(rule.APIGroups) > 0 && rule.APIGroups[0] == appsGroup {
				// Per-group restriction: create and update should be removed
				g.Expect(rule.Verbs).NotTo(ContainElement("create"))
				g.Expect(rule.Verbs).NotTo(ContainElement("update"))
				g.Expect(rule.Verbs).To(ContainElement("get"))
				g.Expect(rule.Verbs).To(ContainElement("list"))
			}
			if len(rule.APIGroups) > 0 && rule.APIGroups[0] == "" {
				// Core group: create should still be there
				g.Expect(rule.Verbs).To(ContainElement("create"))
			}
		}
	})

	t.Run("per-API-group verb restriction removes all verbs for a resource", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name:  appsGroup,
						Verbs: []string{"get", "list"},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				// This resource only has get and list - both are restricted
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).To(BeEmpty(), "resource with all verbs restricted should be excluded")
	})
}

// TestFilterAPIResourcesVerbRestrictionCombinations tests advanced combinations of
// per-API-group verb restrictions including version-specific, multi-group, wildcard,
// and mixed restriction scenarios (Issue #236).
func TestFilterAPIResourcesVerbRestrictionCombinations(t *testing.T) {
	ctx := context.Background()
	const appsGroup = "apps"

	t.Run("per-API-group verb restriction with version-specific restriction", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name: appsGroup,
						Versions: []metav1.GroupVersionForDiscovery{
							{GroupVersion: "apps/v1", Version: "v1"},
						},
						Verbs: []string{"create", "delete"},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list", "create", "delete"}},
			},
			"apps/v1alpha1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list", "create", "delete"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).NotTo(BeEmpty())

		// RBAC is version-agnostic, so the same resource exposed by a restricted
		// and unrestricted served version is emitted once with the union of
		// allowed verbs.
		occurrences := 0
		var verbs []string
		for _, rule := range rules {
			if len(rule.APIGroups) > 0 && rule.APIGroups[0] == appsGroup {
				for _, resource := range rule.Resources {
					if resource == "deployments" {
						occurrences++
						verbs = rule.Verbs
					}
				}
			}
		}
		g.Expect(occurrences).To(Equal(1), "deployments should appear in exactly one RBAC rule")
		g.Expect(verbs).To(ConsistOf("create", "delete", "get", "list"))
	})

	t.Run("multiple API groups with different verb restrictions", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name:  appsGroup,
						Verbs: []string{"delete"},
					},
					{
						Name:  "batch",
						Verbs: []string{"create", "update"},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "create", "delete"}},
			},
			"batch/v1": []metav1.APIResource{
				{Name: "jobs", Verbs: metav1.Verbs{"get", "create", "update"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())

		for _, rule := range rules {
			if len(rule.APIGroups) > 0 && rule.APIGroups[0] == appsGroup {
				g.Expect(rule.Verbs).NotTo(ContainElement("delete"))
				g.Expect(rule.Verbs).To(ContainElement("get"))
				g.Expect(rule.Verbs).To(ContainElement("create"))
			}
			if len(rule.APIGroups) > 0 && rule.APIGroups[0] == "batch" {
				g.Expect(rule.Verbs).NotTo(ContainElement("create"))
				g.Expect(rule.Verbs).NotTo(ContainElement("update"))
				g.Expect(rule.Verbs).To(ContainElement("get"))
			}
		}
	})

	t.Run("per-API-group verb restriction with wildcard verb", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name:  appsGroup,
						Verbs: []string{"*"},
					},
				},
			},
		}

		// Include a resource with a literal "*" verb alongside normal verbs.
		// The restriction should remove every verb, including the literal "*".
		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list", "create", "*"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).To(BeEmpty(), "wildcard restriction should remove every discovered verb")
	})

	t.Run("empty Verbs on RestrictedAPIGroup fully blocks group", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{
						Name:  appsGroup,
						Verbs: []string{}, // explicitly empty
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"apps/v1": []metav1.APIResource{
				{Name: "deployments", Verbs: metav1.Verbs{"get", "list"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(rules).To(BeEmpty(), "explicitly empty Verbs should fully block the API group")
	})

	t.Run("mix of fully blocked and verb-restricted API groups", func(t *testing.T) {
		g := NewWithT(t)

		rd := &authorizationv1alpha1.RoleDefinition{
			Spec: authorizationv1alpha1.RoleDefinitionSpec{
				RestrictedAPIs: []authorizationv1alpha1.RestrictedAPIGroup{
					{Name: "velero.io"}, // fully blocked (no Verbs)
					{
						Name:  "storage.k8s.io",
						Verbs: []string{"create", "delete"},
					},
				},
			},
		}

		apiResources := discovery.APIResourcesByGroupVersion{
			"velero.io/v1": []metav1.APIResource{
				{Name: "backups", Verbs: metav1.Verbs{"get", "list", "create"}},
			},
			"storage.k8s.io/v1": []metav1.APIResource{
				{Name: "storageclasses", Verbs: metav1.Verbs{"get", "list", "create", "delete"}},
			},
			"v1": []metav1.APIResource{
				{Name: "pods", Verbs: metav1.Verbs{"get", "list", "create", "delete"}},
			},
		}

		r := &RoleDefinitionReconciler{}
		rules, err := r.filterAPIResourcesForRoleDefinition(ctx, rd, apiResources)
		g.Expect(err).NotTo(HaveOccurred())

		allResources := make([]string, 0, len(rules))
		for _, rule := range rules {
			allResources = append(allResources, rule.Resources...)
		}
		// velero.io should be fully blocked
		g.Expect(allResources).NotTo(ContainElement("backups"))
		// storage.k8s.io should remain with restricted verbs
		g.Expect(allResources).To(ContainElement("storageclasses"))
		// core API group should be unaffected
		g.Expect(allResources).To(ContainElement("pods"))

		for _, rule := range rules {
			if len(rule.APIGroups) > 0 && rule.APIGroups[0] == "storage.k8s.io" {
				g.Expect(rule.Verbs).NotTo(ContainElement("create"))
				g.Expect(rule.Verbs).NotTo(ContainElement("delete"))
				g.Expect(rule.Verbs).To(ContainElement("get"))
				g.Expect(rule.Verbs).To(ContainElement("list"))
			}
		}
	})
}

func TestQueueAll(t *testing.T) {
	ctx := context.Background()

	s := runtime.NewScheme()
	_ = authorizationv1alpha1.AddToScheme(s)

	t.Run("returns request for each RoleDefinition", func(t *testing.T) {
		g := NewWithT(t)

		rd1 := &authorizationv1alpha1.RoleDefinition{ObjectMeta: metav1.ObjectMeta{Name: "rd-1"}}
		rd2 := &authorizationv1alpha1.RoleDefinition{ObjectMeta: metav1.ObjectMeta{Name: "rd-2"}}

		c := fake.NewClientBuilder().WithScheme(s).WithObjects(rd1, rd2).Build()
		r := &RoleDefinitionReconciler{client: c, scheme: s}

		mapFn := r.queueAll()
		requests := mapFn(ctx, nil)
		g.Expect(requests).To(HaveLen(2))
	})

	t.Run("returns empty for no RoleDefinitions", func(t *testing.T) {
		g := NewWithT(t)

		c := fake.NewClientBuilder().WithScheme(s).Build()
		r := &RoleDefinitionReconciler{client: c, scheme: s}

		mapFn := r.queueAll()
		requests := mapFn(ctx, nil)
		g.Expect(requests).To(BeEmpty())
	})
}

// TestRDReconcileBuildRoleObjectError verifies that Reconcile fails
// and marks the RoleDefinition stalled when TargetRole is invalid.
func TestRDReconcileBuildRoleObjectError(t *testing.T) {
	g := NewWithT(t)
	s := runtime.NewScheme()
	_ = authorizationv1alpha1.AddToScheme(s)
	_ = rbacv1.AddToScheme(s)
	_ = corev1.AddToScheme(s)

	rd := &authorizationv1alpha1.RoleDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "bad-target-rd", UID: "uid1"},
		Spec: authorizationv1alpha1.RoleDefinitionSpec{
			TargetRole: "InvalidRole",
			TargetName: "test",
		},
	}

	c := fake.NewClientBuilder().WithScheme(s).WithObjects(rd).
		WithStatusSubresource(rd).Build()
	r := &RoleDefinitionReconciler{
		client:   c,
		scheme:   s,
		recorder: events.NewFakeRecorder(10),
	}

	_, err := r.Reconcile(context.Background(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: "bad-target-rd"},
	})
	g.Expect(err).To(HaveOccurred())
	g.Expect(err.Error()).To(ContainSubstring("invalid target role"))
}

// TestRDReconcileEnsureFinalizerError covers the path where Update fails
// when adding the finalizer during Reconcile.
func TestRDReconcileEnsureFinalizerError(t *testing.T) {
	g := NewWithT(t)
	s := runtime.NewScheme()
	_ = authorizationv1alpha1.AddToScheme(s)
	_ = rbacv1.AddToScheme(s)
	_ = corev1.AddToScheme(s)

	rd := &authorizationv1alpha1.RoleDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "fin-err-rd", UID: "uid2"},
		Spec: authorizationv1alpha1.RoleDefinitionSpec{
			TargetRole: authorizationv1alpha1.DefinitionClusterRole,
			TargetName: "test-cr",
		},
	}

	c := fake.NewClientBuilder().WithScheme(s).WithObjects(rd).
		WithStatusSubresource(rd).
		WithInterceptorFuncs(interceptor.Funcs{
			Patch: func(_ context.Context, _ client.WithWatch, obj client.Object, _ client.Patch, _ ...client.PatchOption) error {
				if _, ok := obj.(*authorizationv1alpha1.RoleDefinition); ok {
					return fmt.Errorf("injected patch error")
				}
				return nil
			},
		}).Build()
	r := &RoleDefinitionReconciler{
		client:   c,
		scheme:   s,
		recorder: events.NewFakeRecorder(10),
	}

	_, err := r.Reconcile(context.Background(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: "fin-err-rd"},
	})
	g.Expect(err).To(HaveOccurred())
	g.Expect(err.Error()).To(ContainSubstring("injected patch error"))
}

// TestRDReconcileTrackerNotStarted covers the requeue path when
// the ResourceTracker reports it's not started yet.
func TestRDReconcileTrackerNotStarted(t *testing.T) {
	g := NewWithT(t)
	s := runtime.NewScheme()
	_ = authorizationv1alpha1.AddToScheme(s)
	_ = rbacv1.AddToScheme(s)
	_ = corev1.AddToScheme(s)

	rd := &authorizationv1alpha1.RoleDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "tracker-ns-rd",
			UID:        "uid3",
			Finalizers: []string{authorizationv1alpha1.RoleDefinitionFinalizer},
		},
		Spec: authorizationv1alpha1.RoleDefinitionSpec{
			TargetRole: authorizationv1alpha1.DefinitionClusterRole,
			TargetName: "test-cr",
		},
	}

	c := fake.NewClientBuilder().WithScheme(s).WithObjects(rd).
		WithStatusSubresource(rd).Build()

	// NewResourceTracker with nil config; started=false by default,
	// so GetAPIResources() returns ErrResourceTrackerNotStarted
	tracker := discovery.NewResourceTracker(s, nil)

	r := &RoleDefinitionReconciler{
		client:          c,
		scheme:          s,
		recorder:        events.NewFakeRecorder(10),
		resourceTracker: tracker,
	}

	result, err := r.Reconcile(context.Background(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: "tracker-ns-rd"},
	})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result.RequeueAfter).To(Equal(10 * time.Second))
}

// TestRDReconcileGetError covers the path where the initial Get fails
// with a non-NotFound error during Reconcile.
func TestRDReconcileGetError(t *testing.T) {
	g := NewWithT(t)
	s := runtime.NewScheme()
	_ = authorizationv1alpha1.AddToScheme(s)
	_ = rbacv1.AddToScheme(s)

	c := fake.NewClientBuilder().WithScheme(s).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(_ context.Context, _ client.WithWatch, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
				if _, ok := obj.(*authorizationv1alpha1.RoleDefinition); ok {
					return fmt.Errorf("injected get error")
				}
				return nil
			},
		}).Build()
	r := &RoleDefinitionReconciler{client: c, scheme: s}

	_, err := r.Reconcile(context.Background(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: "get-err-rd"},
	})
	g.Expect(err).To(HaveOccurred())
	g.Expect(err.Error()).To(ContainSubstring("injected get error"))
}

func TestRDReconcileStallsUnsafeStoredAggregateFrom(t *testing.T) {
	g := NewWithT(t)
	s := runtime.NewScheme()
	_ = authorizationv1alpha1.AddToScheme(s)
	_ = rbacv1.AddToScheme(s)

	rd := &authorizationv1alpha1.RoleDefinition{
		TypeMeta: metav1.TypeMeta{
			APIVersion: authorizationv1alpha1.GroupVersion.String(),
			Kind:       "RoleDefinition",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "unsafe-aggregate-from",
			UID:        "unsafe-aggregate-from-uid",
			Generation: 3,
		},
		Spec: authorizationv1alpha1.RoleDefinitionSpec{
			TargetRole: authorizationv1alpha1.DefinitionClusterRole,
			TargetName: "unsafe-aggregating-role",
			AggregateFrom: &rbacv1.AggregationRule{
				ClusterRoleSelectors: []metav1.LabelSelector{{
					MatchLabels: map[string]string{
						"kubernetes.io/bootstrapping": "rbac-defaults",
					},
				}},
			},
		},
	}

	stale := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{
			Name:            rd.Spec.TargetName,
			OwnerReferences: []metav1.OwnerReference{roleDefinitionTestOwnerRef(rd)},
		},
		AggregationRule: &rbacv1.AggregationRule{
			ClusterRoleSelectors: []metav1.LabelSelector{{
				MatchLabels: map[string]string{
					"kubernetes.io/bootstrapping": "rbac-defaults",
				},
			}},
		},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}},
		},
	}

	c := fake.NewClientBuilder().WithScheme(s).
		WithObjects(rd, stale).
		WithStatusSubresource(rd).
		Build()
	r := &RoleDefinitionReconciler{client: c, scheme: s, recorder: events.NewFakeRecorder(10)}

	_, err := r.Reconcile(context.Background(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: rd.Name},
	})
	g.Expect(err).NotTo(HaveOccurred())

	var generated rbacv1.ClusterRole
	err = c.Get(context.Background(), types.NamespacedName{Name: rd.Spec.TargetName}, &generated)
	g.Expect(apierrors.IsNotFound(err)).To(BeTrue(), "unsafe aggregateFrom must remove the stale target ClusterRole")

	var updated authorizationv1alpha1.RoleDefinition
	g.Expect(c.Get(context.Background(), types.NamespacedName{Name: rd.Name}, &updated)).To(Succeed())
	g.Expect(updated.Status.ObservedGeneration).To(Equal(int64(3)))
	condition := findCondition(updated.Status.Conditions, "Stalled")
	g.Expect(condition).NotTo(BeNil())
	g.Expect(condition.Status).To(Equal(metav1.ConditionTrue))
}

func TestRDReconcileStallsStoredAggregateFromOnNamespacedRole(t *testing.T) {
	g := NewWithT(t)
	s := runtime.NewScheme()
	_ = authorizationv1alpha1.AddToScheme(s)
	_ = rbacv1.AddToScheme(s)

	rd := &authorizationv1alpha1.RoleDefinition{
		TypeMeta: metav1.TypeMeta{
			APIVersion: authorizationv1alpha1.GroupVersion.String(),
			Kind:       "RoleDefinition",
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:       "aggregate-from-role",
			UID:        "aggregate-from-role-uid",
			Generation: 4,
		},
		Spec: authorizationv1alpha1.RoleDefinitionSpec{
			TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
			TargetName:      "aggregate-from-role-target",
			TargetNamespace: "tenant-a",
			AggregateFrom: &rbacv1.AggregationRule{
				ClusterRoleSelectors: []metav1.LabelSelector{{
					MatchLabels: map[string]string{
						"t-caas.telekom.com/rbac-fragment":   "true",
						"t-caas.telekom.com/aggregate-scope": "tenant-admin",
					},
				}},
			},
		},
	}

	c := fake.NewClientBuilder().WithScheme(s).
		WithObjects(rd).
		WithStatusSubresource(rd).
		Build()
	r := &RoleDefinitionReconciler{client: c, scheme: s, recorder: events.NewFakeRecorder(10)}

	_, err := r.Reconcile(context.Background(), reconcile.Request{
		NamespacedName: types.NamespacedName{Name: rd.Name},
	})
	g.Expect(err).NotTo(HaveOccurred())

	var generated rbacv1.Role
	err = c.Get(context.Background(), types.NamespacedName{Namespace: rd.Spec.TargetNamespace, Name: rd.Spec.TargetName}, &generated)
	g.Expect(apierrors.IsNotFound(err)).To(BeTrue(), "aggregateFrom must not create a namespaced Role")

	var updated authorizationv1alpha1.RoleDefinition
	g.Expect(c.Get(context.Background(), types.NamespacedName{Name: rd.Name}, &updated)).To(Succeed())
	g.Expect(updated.Status.ObservedGeneration).To(Equal(int64(4)))
	condition := findCondition(updated.Status.Conditions, "Stalled")
	g.Expect(condition).NotTo(BeNil())
	g.Expect(condition.Status).To(Equal(metav1.ConditionTrue))
}

// TestHandleDeletionDeleteAndStatusError covers the combined error path
// where Delete fails AND the subsequent status update also fails.
func TestHandleDeletionDeleteAndStatusError(t *testing.T) {
	ctx := context.Background()
	g := NewWithT(t)

	s := runtime.NewScheme()
	_ = authorizationv1alpha1.AddToScheme(s)
	_ = rbacv1.AddToScheme(s)

	now := metav1.Now()
	rd := &authorizationv1alpha1.RoleDefinition{
		TypeMeta:   metav1.TypeMeta{APIVersion: authorizationv1alpha1.GroupVersion.String(), Kind: "RoleDefinition"},
		ObjectMeta: metav1.ObjectMeta{Name: "del-both-err", UID: "uid5", DeletionTimestamp: &now, Finalizers: []string{authorizationv1alpha1.RoleDefinitionFinalizer}},
		Spec: authorizationv1alpha1.RoleDefinitionSpec{
			TargetRole: authorizationv1alpha1.DefinitionClusterRole,
			TargetName: "del-both-cr",
		},
	}

	cr := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{
		Name:            "del-both-cr",
		OwnerReferences: []metav1.OwnerReference{roleDefinitionTestOwnerRef(rd)},
	}}

	statusPatchCount := 0
	c := fake.NewClientBuilder().WithScheme(s).
		WithObjects(rd, cr).
		WithStatusSubresource(rd).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.DeleteOption) error {
				if _, ok := obj.(*rbacv1.ClusterRole); ok {
					return fmt.Errorf("injected delete error")
				}
				return nil
			},
			SubResourceApply: func(_ context.Context, _ client.Client, _ string, _ runtime.ApplyConfiguration, _ ...client.SubResourceApplyOption) error {
				statusPatchCount++
				if statusPatchCount >= 2 {
					return fmt.Errorf("injected status error")
				}
				return nil
			},
		}).Build()
	r := &RoleDefinitionReconciler{client: c, scheme: s, recorder: events.NewFakeRecorder(10)}

	builtRole, err := r.buildRoleObject(rd)
	g.Expect(err).NotTo(HaveOccurred())

	_, err = r.handleDeletion(ctx, rd, builtRole)
	g.Expect(err).To(HaveOccurred())
	g.Expect(err.Error()).To(ContainSubstring("injected delete error"))
	g.Expect(err.Error()).To(ContainSubstring("injected status error"))
}
