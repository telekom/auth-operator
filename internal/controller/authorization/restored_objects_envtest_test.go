// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/discovery"
	"github.com/telekom/auth-operator/pkg/helpers"
)

// The objects here differ from the desired state in fields that server-side apply does not
// change. The fake client does not show this, so the tests need a real API server.
var _ = Describe("Objects restored without owner references", func() {
	var (
		ctx  context.Context
		name string
	)
	oldRules := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}}
	oldSubjects := []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "old-user"}}
	aggregation := &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{
		{MatchLabels: map[string]string{
			"t-caas.telekom.com/rbac-fragment":   "true",
			"t-caas.telekom.com/aggregate-scope": "restored",
		}},
	}}

	create := func(obj client.Object) {
		GinkgoHelper()
		Expect(k8sClient.Create(ctx, obj, client.FieldOwner("velero-server"))).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed()) })
	}
	get := func(obj client.Object) {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
	}
	run := func(r reconcile.Reconciler) ctrl.Result {
		GinkgoHelper()
		result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())
		return result
	}
	// beforeDelete runs change on the live object right before the first delete of each object.
	beforeDelete := func(change func(client.Object)) client.WithWatch {
		seen := map[string]bool{}
		return interceptor.NewClient(k8sClient, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				key := fmt.Sprintf("%T/%s/%s", obj, obj.GetNamespace(), obj.GetName())
				if !seen[key] {
					seen[key] = true
					live := obj.DeepCopyObject().(client.Object)
					get(live)
					change(live)
				}
				return c.Delete(ctx, obj, opts...)
			},
		})
	}
	removeAnnotations := func(obj client.Object) {
		GinkgoHelper()
		obj.SetAnnotations(nil)
		Expect(k8sClient.Update(ctx, obj)).To(Succeed())
	}
	replaceByForeign := func(obj client.Object) {
		GinkgoHelper()
		Expect(k8sClient.Delete(ctx, obj)).To(Succeed())
		obj.SetUID("")
		obj.SetResourceVersion("")
		obj.SetManagedFields(nil)
		obj.SetLabels(nil)
		obj.SetAnnotations(nil)
		Expect(k8sClient.Create(ctx, obj, client.FieldOwner("kubectl-create"))).To(Succeed())
	}
	addLabel := func(obj client.Object) {
		GinkgoHelper()
		obj.GetLabels()["example.com/note"] = "changed"
		Expect(k8sClient.Update(ctx, obj)).To(Succeed())
	}
	startedTracker := func() *discovery.ResourceTracker {
		GinkgoHelper()
		trackerCtx, cancel := context.WithCancel(context.Background())
		tracker := discovery.NewResourceTracker(scheme.Scheme, cfg)
		stopped := make(chan error, 1)
		go func() { stopped <- tracker.Start(trackerCtx) }()
		DeferCleanup(func() {
			cancel()
			Eventually(stopped).Should(Receive(Succeed()))
		})
		Eventually(func() error {
			_, err := tracker.GetAPIResources()
			return err
		}, "30s", "100ms").Should(Succeed())
		return tracker
	}

	BeforeEach(func() {
		ctx = context.Background()
		name = fmt.Sprintf("restored-%d", time.Now().UnixNano())
		create(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})
	})

	It("recreates a RoleBinding of a BindDefinition that has another roleRef", func() {
		bd := &authorizationv1alpha1.BindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authorizationv1alpha1.BindDefinitionSpec{
				TargetName:   name,
				Subjects:     []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "team"}},
				RoleBindings: []authorizationv1alpha1.NamespaceBinding{{Namespace: name, RoleRefs: []string{"reader"}}},
			},
		}
		create(bd)
		rb := &rbacv1.RoleBinding{
			ObjectMeta: restoredMeta(helpers.BuildBindingName(name, "reader"), name, "BindDefinition", name),
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "reader"},
			Subjects:   oldSubjects,
		}
		create(rb)

		r := &BindDefinitionReconciler{client: k8sClient, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(100)}
		Expect(run(r).RequeueAfter).To(Equal(roleBindingRecreateRequeueInterval))
		run(r)
		get(rb)
		Expect(rb.RoleRef.Kind).To(Equal("Role"))
		Expect(rb.Subjects).To(Equal(bd.Spec.Subjects))
		Expect(hasControllerOwnerRef(rb, bd)).To(BeTrue())
	})

	DescribeTable("checks a RoleBinding with another roleRef again when it changes before the delete",
		func(change func(client.Object), recreated bool) {
			c := beforeDelete(change)
			subjects := []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "team"}}
			bindings := []authorizationv1alpha1.NamespaceBinding{{Namespace: name, RoleRefs: []string{"my-role"}}}
			create(&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "my-role", Namespace: name}})
			create(rbdPolicyWithDefaultAllowances(&authorizationv1alpha1.RBACPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec:       authorizationv1alpha1.RBACPolicySpec{AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{"*"}}},
			}))
			create(&authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec:       authorizationv1alpha1.BindDefinitionSpec{TargetName: name, Subjects: subjects, RoleBindings: bindings},
			})
			create(&authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: name},
					TargetName: name + "-r", Subjects: subjects, RoleBindings: bindings,
				},
			})
			for _, tc := range []struct {
				kind, target string
				r            reconcile.Reconciler
			}{
				{"BindDefinition", name, &BindDefinitionReconciler{client: c, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(100)}},
				{"RestrictedBindDefinition", name + "-r", &RestrictedBindDefinitionReconciler{client: c, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(100)}},
			} {
				By(tc.kind)
				rb := &rbacv1.RoleBinding{
					ObjectMeta: restoredMeta(helpers.BuildBindingName(tc.target, "my-role"), name, tc.kind, name),
					RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "my-role"},
					Subjects:   oldSubjects,
				}
				create(rb)
				request := ctrl.Request{NamespacedName: client.ObjectKey{Name: name}}
				_, err := tc.r.Reconcile(ctx, request)
				if recreated {
					Expect(err).NotTo(HaveOccurred())
					run(tc.r)
					get(rb)
					Expect(rb.RoleRef.Kind).To(Equal("Role"))
					continue
				}
				Expect(err).To(MatchError(ContainSubstring("is not owned by")))
				get(rb)
				Expect(rb.RoleRef.Kind).To(Equal("ClusterRole"))
				Expect(rb.Subjects).To(Equal(oldSubjects))
			}
		},
		Entry("annotations removed", removeAnnotations, false),
		Entry("replaced by a foreign object", replaceByForeign, false),
		Entry("other change", addLabel, true),
	)

	It("takes over the bindings of a RestrictedBindDefinition in one pass", func() {
		create(rbdPolicyWithDefaultAllowances(&authorizationv1alpha1.RBACPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{name}},
				SubjectLimits: &authorizationv1alpha1.SubjectLimits{
					AllowedKinds: []string{rbacv1.ServiceAccountKind},
					ServiceAccountLimits: &authorizationv1alpha1.ServiceAccountLimits{
						Creation: &authorizationv1alpha1.SACreationConfig{AllowAutoCreate: false},
					},
				},
			},
		}))
		create(&rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "my-role", Namespace: name}})
		// The ServiceAccount does not exist and may not be created: no subject is left.
		rbd := &authorizationv1alpha1.RestrictedBindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
				PolicyRef:           authorizationv1alpha1.RBACPolicyReference{Name: name},
				TargetName:          name,
				Subjects:            []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "missing", Namespace: name}},
				ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{ClusterRoleRefs: []string{"view"}},
				RoleBindings: []authorizationv1alpha1.NamespaceBinding{
					{Namespace: name, ClusterRoleRefs: []string{"view"}, RoleRefs: []string{"my-role"}},
				},
			},
		}
		create(rbd)
		clusterRoleRef := func(ref string) rbacv1.RoleRef {
			return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: ref}
		}
		crb := &rbacv1.ClusterRoleBinding{
			ObjectMeta: restoredMeta(helpers.BuildBindingName(name, "view"), "", "RestrictedBindDefinition", name),
			RoleRef:    clusterRoleRef("view"), Subjects: oldSubjects,
		}
		rb := &rbacv1.RoleBinding{
			ObjectMeta: restoredMeta(helpers.BuildBindingName(name, "view"), name, "RestrictedBindDefinition", name),
			RoleRef:    clusterRoleRef("view"), Subjects: oldSubjects,
		}
		otherRef := &rbacv1.RoleBinding{
			ObjectMeta: restoredMeta(helpers.BuildBindingName(name, "my-role"), name, "RestrictedBindDefinition", name),
			RoleRef:    clusterRoleRef("my-role"), Subjects: oldSubjects,
		}
		for _, obj := range []client.Object{crb, rb, otherRef} {
			create(obj)
		}

		run(&RestrictedBindDefinitionReconciler{client: k8sClient, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(100)})
		for _, obj := range []client.Object{crb, rb, otherRef} {
			get(obj)
			Expect(hasControllerOwnerRef(obj, rbd)).To(BeTrue())
		}
		Expect(crb.Subjects).To(BeEmpty())
		Expect(rb.Subjects).To(BeEmpty())
		Expect(otherRef.Subjects).To(BeEmpty())
		Expect(otherRef.RoleRef.Kind).To(Equal("Role"))
	})

	DescribeTable("takes over the role of a RoleDefinition in one pass",
		func(targetRole string, change func(*authorizationv1alpha1.RoleDefinitionSpec), restored *rbacv1.AggregationRule, want *rbacv1.AggregationRule) {
			rd := &authorizationv1alpha1.RoleDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec:       authorizationv1alpha1.RoleDefinitionSpec{TargetRole: targetRole, TargetName: name},
			}
			change(&rd.Spec)
			// The cache does not show the restored role yet.
			lagging := interceptor.NewClient(k8sClient, interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					switch obj.(type) {
					case *rbacv1.ClusterRole, *rbacv1.Role:
						return apierrors.NewNotFound(schema.GroupResource{Group: rbacv1.GroupName, Resource: "roles"}, key.Name)
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			r := &RoleDefinitionReconciler{client: lagging, reader: k8sClient, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(100)}
			if rd.Spec.AggregateFrom == nil {
				r.resourceTracker = startedTracker()
			}
			if targetRole == authorizationv1alpha1.DefinitionNamespacedRole {
				rd.Spec.TargetNamespace = name
				create(rd)
				role := &rbacv1.Role{ObjectMeta: restoredMeta(name, name, "RoleDefinition", name), Rules: oldRules}
				create(role)
				run(r)
				get(role)
				Expect(role.Rules).To(BeEmpty())
				Expect(hasControllerOwnerRef(role, rd)).To(BeTrue())
				return
			}
			create(rd)
			role := &rbacv1.ClusterRole{
				ObjectMeta: restoredMeta(name, "", "RoleDefinition", name), Rules: oldRules, AggregationRule: restored,
			}
			create(role)
			run(r)
			get(role)
			Expect(role.Rules).To(BeEmpty())
			Expect(role.AggregationRule).To(Equal(want))
			Expect(hasControllerOwnerRef(role, rd)).To(BeTrue())
		},
		Entry("ClusterRole without rules", authorizationv1alpha1.DefinitionClusterRole,
			func(s *authorizationv1alpha1.RoleDefinitionSpec) { s.RestrictedVerbs = []string{"*"} }, nil, nil),
		Entry("Role without rules", authorizationv1alpha1.DefinitionNamespacedRole,
			func(s *authorizationv1alpha1.RoleDefinitionSpec) { s.RestrictedVerbs = []string{"*"} }, nil, nil),
		Entry("ClusterRole that had an aggregation rule", authorizationv1alpha1.DefinitionClusterRole,
			func(s *authorizationv1alpha1.RoleDefinitionSpec) { s.RestrictedVerbs = []string{"*"} }, aggregation, nil),
		Entry("ClusterRole with aggregateFrom that had rules", authorizationv1alpha1.DefinitionClusterRole,
			func(s *authorizationv1alpha1.RoleDefinitionSpec) { s.AggregateFrom = aggregation }, nil, aggregation),
	)

	DescribeTable("takes over the role of a RestrictedRoleDefinition in one pass", func(targetRole string) {
		create(&authorizationv1alpha1.RBACPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo:  authorizationv1alpha1.PolicyScope{Namespaces: []string{"*"}},
				RoleLimits: &authorizationv1alpha1.RoleLimits{AllowClusterRoles: true},
			},
		})
		rrd := &authorizationv1alpha1.RestrictedRoleDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
				PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: name},
				TargetRole: targetRole, TargetName: name, RestrictedVerbs: []string{"*"},
			},
		}
		var role client.Object = &rbacv1.ClusterRole{
			ObjectMeta: restoredMeta(name, "", "RestrictedRoleDefinition", name), Rules: oldRules, AggregationRule: aggregation,
		}
		if targetRole == authorizationv1alpha1.DefinitionNamespacedRole {
			rrd.Spec.TargetNamespace = name
			role = &rbacv1.Role{ObjectMeta: restoredMeta(name, name, "RestrictedRoleDefinition", name), Rules: oldRules}
		}
		create(rrd)
		create(role)

		run(&RestrictedRoleDefinitionReconciler{
			client: k8sClient, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(100), resourceTracker: startedTracker(),
		})
		get(role)
		Expect(hasControllerOwnerRef(role, rrd)).To(BeTrue())
		switch role := role.(type) {
		case *rbacv1.ClusterRole:
			Expect(role.Rules).To(BeEmpty())
			Expect(role.AggregationRule).To(BeNil())
		case *rbacv1.Role:
			Expect(role.Rules).To(BeEmpty())
		}
	},
		Entry("ClusterRole", authorizationv1alpha1.DefinitionClusterRole),
		Entry("Role", authorizationv1alpha1.DefinitionNamespacedRole),
	)
})
