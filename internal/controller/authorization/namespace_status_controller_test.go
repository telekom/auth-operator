// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"testing"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/helpers"
)

const nsStatusTestNamespace = "tenant-ns"

func nsStatusTestNamespaceObj(withOwnerLabel bool) *corev1.Namespace {
	ns := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   nsStatusTestNamespace,
			Labels: map[string]string{"tenant": "a"},
		},
		Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive},
	}
	if withOwnerLabel {
		ns.Labels[authorizationv1alpha1.LabelKeyOwner] = authorizationv1alpha1.OwnerTenant
	}
	return ns
}

func nsStatusTestBindDefinition() *authorizationv1alpha1.BindDefinition {
	return &authorizationv1alpha1.BindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-bd", UID: types.UID("bd-uid"), Generation: 1},
		Spec: authorizationv1alpha1.BindDefinitionSpec{
			TargetName: "tenant",
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice", APIGroup: rbacv1.GroupName}},
			RoleBindings: []authorizationv1alpha1.NamespaceBinding{{
				ClusterRoleRefs:   []string{"edit"},
				NamespaceSelector: []metav1.LabelSelector{{MatchLabels: map[string]string{"tenant": "a"}}},
			}},
		},
		Status: authorizationv1alpha1.BindDefinitionStatus{ObservedGeneration: 1},
	}
}

func nsStatusTestRoleBinding(owner metav1.OwnerReference) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:            helpers.BuildBindingName("tenant", "edit"),
			Namespace:       nsStatusTestNamespace,
			OwnerReferences: []metav1.OwnerReference{owner},
		},
		RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "edit"},
	}
}

func nsStatusTestClusterRole() *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "edit"}}
}

func reconcileNamespaceStatus(t *testing.T, includeRestricted bool, objs ...client.Object) (*corev1.Namespace, reconcile.Result) {
	t.Helper()
	g := NewWithT(t)
	ctx := context.Background()

	var statusObjs []client.Object
	for _, o := range objs {
		if _, ok := o.(*corev1.Namespace); ok {
			statusObjs = append(statusObjs, o)
		}
	}
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(objs...).
		WithStatusSubresource(statusObjs...).
		Build()
	r := NewNamespaceStatusReconciler(c, includeRestricted)

	result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}})
	g.Expect(err).NotTo(HaveOccurred())

	ns := &corev1.Namespace{}
	g.Expect(c.Get(ctx, types.NamespacedName{Name: nsStatusTestNamespace}, ns)).To(Succeed())
	return ns, result
}

func TestNamespaceStatusReconcile(t *testing.T) {
	t.Parallel()

	ownedBy := testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid")
	foreignOwner := testBindDefinitionControllerOwnerRef("other-bd", "other-uid")

	stalledBD := nsStatusTestBindDefinition()
	stalledBD.Status.Conditions = []metav1.Condition{{
		Type: "Stalled", Status: metav1.ConditionTrue, Reason: "Error", LastTransitionTime: metav1.Now(),
	}}

	outdatedBD := nsStatusTestBindDefinition()
	outdatedBD.Generation = 2

	violatingRBD := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-rbd", Namespace: "policy-ns", UID: types.UID("rbd-uid")},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			TargetName: "restricted",
			RoleBindings: []authorizationv1alpha1.NamespaceBinding{{
				ClusterRoleRefs: []string{"view"},
				Namespace:       nsStatusTestNamespace,
			}},
		},
		Status: authorizationv1alpha1.RestrictedBindDefinitionStatus{PolicyViolations: []string{"role view is forbidden"}},
	}

	tests := []struct {
		name              string
		includeRestricted bool
		objs              []client.Object
		wantStatus        metav1.ConditionStatus
		wantReason        authorizationv1alpha1.AuthZConditionReason
		wantRequeue       bool
	}{
		{
			name:       "no definition selects the namespace",
			objs:       []client.Object{nsStatusTestNamespaceObj(true)},
			wantStatus: metav1.ConditionTrue,
			wantReason: authorizationv1alpha1.RoleBindingsNotRequiredReason,
		},
		{
			name:        "required RoleBinding not created yet",
			objs:        []client.Object{nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), nsStatusTestClusterRole()},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name: "RoleBinding exists but referenced ClusterRole is missing",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), nsStatusTestRoleBinding(ownedBy),
			},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name: "same-name RoleBinding owned by another definition",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(),
				nsStatusTestRoleBinding(foreignOwner), nsStatusTestClusterRole(),
			},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name: "definition spec not yet observed",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), outdatedBD, nsStatusTestRoleBinding(ownedBy), nsStatusTestClusterRole(),
			},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name: "all required RoleBindings exist",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(),
				nsStatusTestRoleBinding(ownedBy), nsStatusTestClusterRole(),
			},
			wantStatus: metav1.ConditionTrue,
			wantReason: authorizationv1alpha1.RoleBindingsReconciledReason,
		},
		{
			name:       "stalled definition wins over missing RoleBinding",
			objs:       []client.Object{nsStatusTestNamespaceObj(true), stalledBD, nsStatusTestClusterRole()},
			wantStatus: metav1.ConditionFalse,
			wantReason: authorizationv1alpha1.RoleBindingsFailedReason,
		},
		{
			name:              "RestrictedBindDefinition with policy violations",
			includeRestricted: true,
			objs:              []client.Object{nsStatusTestNamespaceObj(true), violatingRBD},
			wantStatus:        metav1.ConditionFalse,
			wantReason:        authorizationv1alpha1.RoleBindingsFailedReason,
		},
		{
			name:       "RestrictedBindDefinitions ignored when CRD is not enabled",
			objs:       []client.Object{nsStatusTestNamespaceObj(true), violatingRBD},
			wantStatus: metav1.ConditionTrue,
			wantReason: authorizationv1alpha1.RoleBindingsNotRequiredReason,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := NewWithT(t)

			ns, result := reconcileNamespaceStatus(t, tt.includeRestricted, tt.objs...)

			cond := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
			g.Expect(cond).NotTo(BeNil())
			g.Expect(string(cond.Status)).To(Equal(string(tt.wantStatus)))
			g.Expect(cond.Reason).To(Equal(string(tt.wantReason)))
			g.Expect(cond.Message).NotTo(BeEmpty())
			if tt.wantRequeue {
				g.Expect(result.RequeueAfter).To(BeNumerically(">", 0))
			} else {
				g.Expect(result.RequeueAfter).To(BeZero())
			}
		})
	}
}

func TestNamespaceStatusReconcileSkipsNamespaceWithoutOwnerLabel(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	ns, _ := reconcileNamespaceStatus(t, false, nsStatusTestNamespaceObj(false), nsStatusTestBindDefinition())

	g.Expect(namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)).To(BeNil())
}

func TestNamespaceStatusReconcileWithoutOwnerLabelWritesOnlyToRemoveCondition(t *testing.T) {
	t.Parallel()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}
	withStaleCondition := func() *corev1.Namespace {
		ns := nsStatusTestNamespaceObj(false)
		ns.Status.Conditions = []corev1.NamespaceCondition{{
			Type:   corev1.NamespaceConditionType(authorizationv1alpha1.RoleBindingsReadyCondition),
			Status: corev1.ConditionTrue, Reason: string(authorizationv1alpha1.RoleBindingsReconciledReason),
			LastTransitionTime: metav1.Now(),
		}}
		return ns
	}

	t.Run("never had the condition", func(t *testing.T) {
		t.Parallel()
		g := NewWithT(t)
		c, applies := countingStatusApplyClient(t, nil, nsStatusTestNamespaceObj(false))
		_, err := NewNamespaceStatusReconciler(c, false).Reconcile(context.Background(), req)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(*applies).To(BeZero())
	})

	t.Run("still has a stale condition", func(t *testing.T) {
		t.Parallel()
		g := NewWithT(t)
		c, applies := countingStatusApplyClient(t, nil, withStaleCondition())
		_, err := NewNamespaceStatusReconciler(c, false).Reconcile(context.Background(), req)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(*applies).To(Equal(1))
	})

	t.Run("removal fails", func(t *testing.T) {
		t.Parallel()
		g := NewWithT(t)
		applyErr := errors.New("apply rejected")
		c, _ := countingStatusApplyClient(t, applyErr, withStaleCondition())
		_, err := NewNamespaceStatusReconciler(c, false).Reconcile(context.Background(), req)
		g.Expect(err).To(MatchError(applyErr))
	})
}

func TestNamespaceStatusReconcilePreservesForeignConditions(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	ns := nsStatusTestNamespaceObj(true)
	ns.Status.Conditions = []corev1.NamespaceCondition{{
		Type: "ExternalCondition", Status: corev1.ConditionTrue, Reason: "External", LastTransitionTime: metav1.Now(),
	}}

	updated, _ := reconcileNamespaceStatus(t, false, ns)

	g.Expect(namespaceCondition(updated, "ExternalCondition")).NotTo(BeNil())
	g.Expect(namespaceCondition(updated, authorizationv1alpha1.RoleBindingsReadyCondition)).NotTo(BeNil())
}

func TestBuildRoleBindingsReadyConditionMessageIsBounded(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	missing := []string{"rb-g", "rb-f", "rb-e", "rb-d", "rb-c", "rb-b", "rb-a"}
	cond := buildRoleBindingsReadyCondition(map[string]expectedRoleBinding{"rb-a": {}}, missing, nil)

	g.Expect(cond.Message).To(Equal("Waiting for RoleBindings: rb-a, rb-b, rb-c, rb-d, rb-e, ... +2 more"))
}

func TestIsControlledByBindDefinitionKind(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	owned := nsStatusTestRoleBinding(testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid"))
	g.Expect(isControlledByBindDefinitionKind(owned)).To(BeTrue())

	unowned := nsStatusTestRoleBinding(metav1.OwnerReference{})
	unowned.OwnerReferences = nil
	g.Expect(isControlledByBindDefinitionKind(unowned)).To(BeFalse())

	controller := true
	restrictedOwned := nsStatusTestRoleBinding(metav1.OwnerReference{
		APIVersion: authorizationv1alpha1.GroupVersion.String(), Kind: authorizationv1alpha1.RestrictedBindDefinitionKind,
		Name: "rbd", UID: "rbd-uid", Controller: &controller,
	})
	g.Expect(isControlledByBindDefinitionKind(restrictedOwned)).To(BeTrue())

	foreignKind := nsStatusTestRoleBinding(metav1.OwnerReference{
		APIVersion: "apps/v1", Kind: "Deployment", Name: "app", UID: "app-uid", Controller: &controller,
	})
	g.Expect(isControlledByBindDefinitionKind(foreignKind)).To(BeFalse())
}

func TestNamespaceBindingsSelectNamespace(t *testing.T) {
	t.Parallel()

	ns := nsStatusTestNamespaceObj(true)
	tests := []struct {
		name    string
		binding authorizationv1alpha1.NamespaceBinding
		want    bool
	}{
		{
			name:    "explicit namespace matches",
			binding: authorizationv1alpha1.NamespaceBinding{ClusterRoleRefs: []string{"edit"}, Namespace: nsStatusTestNamespace},
			want:    true,
		},
		{
			name:    "explicit namespace does not match",
			binding: authorizationv1alpha1.NamespaceBinding{ClusterRoleRefs: []string{"edit"}, Namespace: "other"},
		},
		{
			name: "explicit namespace takes precedence over matching selector",
			binding: authorizationv1alpha1.NamespaceBinding{
				ClusterRoleRefs:   []string{"edit"},
				Namespace:         "other",
				NamespaceSelector: []metav1.LabelSelector{{MatchLabels: map[string]string{"tenant": "a"}}},
			},
		},
		{
			name: "any of several selectors matches",
			binding: authorizationv1alpha1.NamespaceBinding{
				RoleRefs: []string{"reader"},
				NamespaceSelector: []metav1.LabelSelector{
					{MatchLabels: map[string]string{"tenant": "b"}},
					{MatchLabels: map[string]string{"tenant": "a"}},
				},
			},
			want: true,
		},
		{
			name: "selector does not match",
			binding: authorizationv1alpha1.NamespaceBinding{
				ClusterRoleRefs:   []string{"edit"},
				NamespaceSelector: []metav1.LabelSelector{{MatchLabels: map[string]string{"tenant": "b"}}},
			},
		},
		{
			name: "empty selector matches all namespaces",
			binding: authorizationv1alpha1.NamespaceBinding{
				ClusterRoleRefs: []string{"edit"}, NamespaceSelector: []metav1.LabelSelector{{}},
			},
			want: true,
		},
		{
			name: "binding without role refs produces no RoleBinding",
			binding: authorizationv1alpha1.NamespaceBinding{
				NamespaceSelector: []metav1.LabelSelector{{MatchLabels: map[string]string{"tenant": "a"}}},
			},
		},
		{
			name: "invalid selector is ignored",
			binding: authorizationv1alpha1.NamespaceBinding{
				ClusterRoleRefs: []string{"edit"},
				NamespaceSelector: []metav1.LabelSelector{{MatchExpressions: []metav1.LabelSelectorRequirement{
					{Key: "tenant", Operator: "Bogus", Values: []string{"a"}},
				}}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := NewWithT(t)
			g.Expect(namespaceBindingsSelectNamespace([]authorizationv1alpha1.NamespaceBinding{tt.binding}, ns)).To(Equal(tt.want))
		})
	}
}

func TestNamespaceStatusMappers(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()

	selected := nsStatusTestNamespaceObj(true)
	notSelected := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   "other-tenant",
		Labels: map[string]string{"tenant": "b", authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant},
	}}
	notOptedIn := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "not-opted-in", Labels: map[string]string{"tenant": "a"},
	}}
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(selected, notSelected, notOptedIn).
		Build()
	r := NewNamespaceStatusReconciler(c, true)
	want := []reconcile.Request{{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}}

	g.Expect(r.bindDefinitionToNamespaces(ctx, nsStatusTestBindDefinition())).To(Equal(want))

	rbd := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "rbd", Namespace: "policy-ns"},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			TargetName:   "restricted",
			RoleBindings: nsStatusTestBindDefinition().Spec.RoleBindings,
		},
	}
	g.Expect(r.restrictedBindDefinitionToNamespaces(ctx, rbd)).To(Equal(want))

	g.Expect(roleBindingToNamespace(ctx, nsStatusTestRoleBinding(metav1.OwnerReference{}))).To(Equal(want))

	g.Expect(r.bindDefinitionToNamespaces(ctx, rbd)).To(BeEmpty())
	g.Expect(r.restrictedBindDefinitionToNamespaces(ctx, nsStatusTestBindDefinition())).To(BeEmpty())
}

func TestNamespaceStatusReconcileNamespacedRoleRef(t *testing.T) {
	t.Parallel()

	bd := nsStatusTestBindDefinition()
	bd.Spec.RoleBindings[0].ClusterRoleRefs = nil
	bd.Spec.RoleBindings[0].RoleRefs = []string{"secret-writer"}
	rb := nsStatusTestRoleBinding(testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid"))
	rb.Name = helpers.BuildBindingName("tenant", "secret-writer")
	rb.RoleRef = rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "secret-writer"}
	role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "secret-writer", Namespace: nsStatusTestNamespace}}
	roleElsewhere := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "secret-writer", Namespace: "other"}}

	t.Run("Role only exists in another namespace", func(t *testing.T) {
		t.Parallel()
		g := NewWithT(t)
		ns, _ := reconcileNamespaceStatus(t, false, nsStatusTestNamespaceObj(true), bd.DeepCopy(), rb.DeepCopy(), roleElsewhere.DeepCopy())
		cond := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
		g.Expect(cond.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsPendingReason)))
		g.Expect(cond.Message).To(ContainSubstring(rb.Name))
	})

	t.Run("Role exists in the namespace", func(t *testing.T) {
		t.Parallel()
		g := NewWithT(t)
		ns, _ := reconcileNamespaceStatus(t, false, nsStatusTestNamespaceObj(true), bd.DeepCopy(), rb.DeepCopy(), role.DeepCopy())
		cond := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
		g.Expect(cond.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsReconciledReason)))
	})
}

func TestNamespaceStatusReconcileSkipsTerminatingNamespace(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	ns := nsStatusTestNamespaceObj(true)
	ns.Status.Phase = corev1.NamespaceTerminating

	updated, result := reconcileNamespaceStatus(t, false, ns, nsStatusTestBindDefinition())

	g.Expect(namespaceCondition(updated, authorizationv1alpha1.RoleBindingsReadyCondition)).To(BeNil())
	g.Expect(result).To(Equal(reconcile.Result{}))
}

func TestNamespaceStatusReconcileMissingNamespace(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	c := fake.NewClientBuilder().WithScheme(newTestScheme()).Build()
	r := NewNamespaceStatusReconciler(c, false)

	result, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "gone"}})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result).To(Equal(reconcile.Result{}))
}

// countingStatusApplyClient counts Namespace status applies so tests can assert that unchanged conditions are not rewritten.
func countingStatusApplyClient(t *testing.T, applyErr error, objs ...client.Object) (client.Client, *int) {
	t.Helper()
	applies := 0
	var statusObjs []client.Object
	for _, o := range objs {
		if _, ok := o.(*corev1.Namespace); ok {
			statusObjs = append(statusObjs, o)
		}
	}
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(objs...).
		WithStatusSubresource(statusObjs...).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceApply: func(ctx context.Context, c client.Client, subResource string, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
				applies++
				if applyErr != nil {
					return applyErr
				}
				return c.SubResource(subResource).Apply(ctx, obj, opts...)
			},
		}).
		Build()
	return c, &applies
}

func TestNamespaceStatusReconcileDoesNotRewriteUnchangedCondition(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}

	c, applies := countingStatusApplyClient(t, nil, nsStatusTestNamespaceObj(true))
	r := NewNamespaceStatusReconciler(c, false)

	_, err := r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(*applies).To(Equal(1))

	before := &corev1.Namespace{}
	g.Expect(c.Get(ctx, req.NamespacedName, before)).To(Succeed())

	_, err = r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(*applies).To(Equal(1), "an unchanged condition must not be applied again")

	after := &corev1.Namespace{}
	g.Expect(c.Get(ctx, req.NamespacedName, after)).To(Succeed())
	g.Expect(after.ResourceVersion).To(Equal(before.ResourceVersion))
}

func TestNamespaceStatusReconcileUpdatesChangedCondition(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}

	c, applies := countingStatusApplyClient(t, nil, nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), nsStatusTestClusterRole())
	r := NewNamespaceStatusReconciler(c, false)

	_, err := r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	ns := &corev1.Namespace{}
	g.Expect(c.Get(ctx, req.NamespacedName, ns)).To(Succeed())
	pending := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
	g.Expect(pending.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsPendingReason)))

	g.Expect(c.Create(ctx, nsStatusTestRoleBinding(testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid")))).To(Succeed())
	result, err := r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result).To(Equal(reconcile.Result{}))
	g.Expect(*applies).To(Equal(2))

	g.Expect(c.Get(ctx, req.NamespacedName, ns)).To(Succeed())
	reconciled := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
	g.Expect(string(reconciled.Status)).To(Equal(string(metav1.ConditionTrue)))
	g.Expect(reconciled.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsReconciledReason)))
}

func TestNamespaceStatusReconcileReturnsStatusApplyError(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	applyErr := errors.New("apply rejected")
	c, _ := countingStatusApplyClient(t, applyErr, nsStatusTestNamespaceObj(true))
	r := NewNamespaceStatusReconciler(c, false)

	_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}})
	g.Expect(err).To(MatchError(applyErr))
}

func TestNamespaceStatusReconcileIgnoresDeletingDefinition(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	now := metav1.Now()
	bd := nsStatusTestBindDefinition()
	bd.DeletionTimestamp = &now
	bd.Finalizers = []string{authorizationv1alpha1.BindDefinitionFinalizer}

	ns, _ := reconcileNamespaceStatus(t, false, nsStatusTestNamespaceObj(true), bd)

	cond := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
	g.Expect(cond.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsNotRequiredReason)))
}

func TestSummarizeNames(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	g.Expect(summarizeNames([]string{"b", "a"})).To(Equal("a, b"))
	g.Expect(summarizeNames([]string{"f", "e", "d", "c", "b", "a"})).To(Equal("a, b, c, d, e, ... +1 more"))
}
