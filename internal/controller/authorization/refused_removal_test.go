// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"testing"

	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/metrics"
)

// newRefusalFixture returns a BindDefinition controller whose API server refuses to delete the named bindings.
func newRefusalFixture(refused map[string]bool, objs ...client.Object) (*BindDefinitionReconciler, client.Client) {
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).WithObjects(objs...).
		WithStatusSubresource(&authorizationv1alpha1.BindDefinition{}, &authorizationv1alpha1.RoleDefinition{}, &corev1.Namespace{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if refused[obj.GetName()] {
					return errWriteDenied
				}
				return c.Delete(ctx, obj, opts...)
			},
		}).Build()
	return &BindDefinitionReconciler{client: c, scheme: newTestScheme(), recorder: events.NewFakeRecorder(100)}, c
}

func ownedRoleBinding(name string) *rbacv1.RoleBinding {
	rb := nsStatusTestRoleBinding(testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid"))
	rb.Name = name
	return rb
}

func reconcileTenantBD(r *BindDefinitionReconciler) error {
	_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "tenant-bd"}})
	return err
}

func roleBindingNames(g *WithT, c client.Client) []string {
	list := &rbacv1.RoleBindingList{}
	g.Expect(c.List(context.Background(), list)).To(Succeed())
	names := make([]string, 0, len(list.Items))
	for i := range list.Items {
		names = append(names, list.Items[i].Name)
	}
	return names
}

// While the API server refuses to delete a RoleBinding that is no longer required, the binding still grants access.
// The namespace must not be reported as done until it is gone.
func TestNamespaceStatusReconcileRefusedBindingRemovalIsPending(t *testing.T) {
	t.Parallel()
	now := metav1.Now()
	tests := map[string]func(*authorizationv1alpha1.BindDefinition){
		"namespace no longer selected": func(bd *authorizationv1alpha1.BindDefinition) {
			bd.Spec.RoleBindings[0].NamespaceSelector[0].MatchLabels = map[string]string{"tenant": "other"}
		},
		"definition being deleted": func(bd *authorizationv1alpha1.BindDefinition) { bd.DeletionTimestamp = &now },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := NewWithT(t)
			ctx := context.Background()
			bd := nsStatusTestBindDefinition()
			bd.Finalizers = []string{authorizationv1alpha1.BindDefinitionFinalizer}
			change(bd)
			rb := ownedRoleBinding("tenant-edit-binding")
			refused := map[string]bool{rb.Name: true}
			definitions, c := newRefusalFixture(refused, bd, rb, nsStatusTestNamespaceObj(true), nsStatusTestClusterRole())
			namespaces := newTestNamespaceStatusReconciler(c, false)
			condition := func() (*metav1.Condition, reconcile.Result) {
				result, err := namespaces.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}})
				g.Expect(err).NotTo(HaveOccurred())
				ns := &corev1.Namespace{}
				g.Expect(c.Get(ctx, types.NamespacedName{Name: nsStatusTestNamespace}, ns)).To(Succeed())
				return conditions.Get(conditions.NewNamespaceWrapper(ns), authorizationv1alpha1.RoleBindingsReadyCondition), result
			}

			g.Expect(apierrors.IsForbidden(reconcileTenantBD(definitions))).To(BeTrue())
			cond, result := condition()
			g.Expect(cond.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(cond.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsPendingReason)))
			g.Expect(cond.Message).To(Equal("Waiting for the removal of 1 RoleBindings that are no longer required"))
			g.Expect(result.RequeueAfter).To(Equal(namespaceStatusPendingRequeueBase))

			refused[rb.Name] = false
			g.Expect(reconcileTenantBD(definitions)).To(Succeed())
			g.Expect(roleBindingNames(g, c)).To(BeEmpty())
			cond, _ = condition()
			g.Expect(cond.Status).To(Equal(metav1.ConditionTrue))
			g.Expect(cond.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsNotRequiredReason)))
		})
	}
}

func TestNamespaceStatusReconcileOutdatedRoleBindings(t *testing.T) {
	t.Parallel()
	restricted := metav1.OwnerReference{
		APIVersion: authorizationv1alpha1.GroupVersion.String(), Kind: authorizationv1alpha1.RestrictedBindDefinitionKind,
		Name: "gone", UID: "gone-uid", Controller: new(true),
	}
	outdatedRestricted := nsStatusTestRoleBinding(restricted)
	outdatedRestricted.Name = "outdated"
	foreign := nsStatusTestRoleBinding(metav1.OwnerReference{APIVersion: "example.com/v1", Kind: "BindDefinition", Name: "x", UID: "x", Controller: new(true)})
	foreign.Name = "foreign"

	tests := []struct {
		name              string
		includeRestricted bool
		extra             client.Object
		want              authorizationv1alpha1.AuthZConditionReason
	}{
		{"role removed from the definition", false, ownedRoleBinding("outdated"), authorizationv1alpha1.RoleBindingsPendingReason},
		{"owned by a RestrictedBindDefinition", true, outdatedRestricted, authorizationv1alpha1.RoleBindingsPendingReason},
		{"RestrictedBindDefinitions not evaluated", false, outdatedRestricted, authorizationv1alpha1.RoleBindingsReconciledReason},
		{"not managed by the operator", true, foreign, authorizationv1alpha1.RoleBindingsReconciledReason},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ns, _ := reconcileNamespaceStatus(t, tt.includeRestricted, nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(),
				nsStatusTestClusterRole(), ownedRoleBinding("tenant-edit-binding"), tt.extra.DeepCopyObject().(client.Object))
			NewWithT(t).Expect(namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition).Reason).To(Equal(string(tt.want)))
		})
	}
}

// A binding that somebody else owns fails every attempt. Access that the spec no longer grants must go away anyway.
func TestReconcile_LastingErrorDoesNotKeepOutdatedBindings(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	bd := nsStatusTestBindDefinition()
	conflicting := ownedRoleBinding("tenant-edit-binding")
	conflicting.OwnerReferences = nil
	r, c := newRefusalFixture(nil, bd, conflicting, ownedRoleBinding("outdated"), nsStatusTestNamespaceObj(true), nsStatusTestClusterRole())

	g.Expect(reconcileTenantBD(r)).To(MatchError(ContainSubstring("not owned by BindDefinition")))
	g.Expect(roleBindingNames(g, c)).To(ConsistOf("tenant-edit-binding"))

	updated := &authorizationv1alpha1.BindDefinition{}
	g.Expect(c.Get(context.Background(), client.ObjectKeyFromObject(bd), updated)).To(Succeed())
	g.Expect(conditions.IsStalled(updated)).To(BeTrue())
}

// Waiting for the recreation of a binding is no failure, but a refused removal at the same time is.
func TestReconcile_RefusedRemovalDuringRoleRefChangeIsReported(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	changed := ownedRoleBinding("tenant-edit-binding")
	changed.RoleRef.Name = "previous"
	r, _ := newRefusalFixture(map[string]bool{"outdated": true}, nsStatusTestBindDefinition(), changed, ownedRoleBinding("outdated"),
		nsStatusTestNamespaceObj(true), nsStatusTestClusterRole())

	g.Expect(apierrors.IsForbidden(reconcileTenantBD(r))).To(BeTrue())
}

func TestReconcileDelete_OneRefusedRemovalDoesNotKeepOtherBindings(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	now := metav1.Now()
	bd := nsStatusTestBindDefinition()
	bd.DeletionTimestamp = &now
	bd.Finalizers = []string{authorizationv1alpha1.BindDefinitionFinalizer}
	bd.Spec.RoleBindings[0].ClusterRoleRefs = []string{"edit", "view"}
	r, c := newRefusalFixture(map[string]bool{"tenant-edit-binding": true}, bd,
		ownedRoleBinding("tenant-edit-binding"), ownedRoleBinding("tenant-view-binding"), ownedRoleBinding("outdated"),
		nsStatusTestNamespaceObj(true))

	g.Expect(apierrors.IsForbidden(reconcileTenantBD(r))).To(BeTrue())
	g.Expect(roleBindingNames(g, c)).To(ConsistOf("tenant-edit-binding"))
	g.Expect(c.Get(context.Background(), client.ObjectKeyFromObject(bd), bd)).To(Succeed(), "the finalizer stays until all are gone")
}

// Nothing in the spec leads to an outdated binding any more, so the finalizer must wait for it.
func TestReconcileDelete_RefusedRemovalOfOutdatedBindingKeepsFinalizer(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	now := metav1.Now()
	bd := nsStatusTestBindDefinition()
	bd.DeletionTimestamp = &now
	bd.Finalizers = []string{authorizationv1alpha1.BindDefinitionFinalizer}
	refused := map[string]bool{"outdated": true}
	r, c := newRefusalFixture(refused, bd, ownedRoleBinding("tenant-edit-binding"), ownedRoleBinding("outdated"), nsStatusTestNamespaceObj(true))

	g.Expect(apierrors.IsForbidden(reconcileTenantBD(r))).To(BeTrue())
	g.Expect(roleBindingNames(g, c)).To(ConsistOf("outdated"))
	g.Expect(c.Get(context.Background(), client.ObjectKeyFromObject(bd), bd)).To(Succeed())

	delete(refused, "outdated")
	g.Expect(reconcileTenantBD(r)).To(Succeed())
	g.Expect(roleBindingNames(g, c)).To(BeEmpty())
	g.Expect(apierrors.IsNotFound(c.Get(context.Background(), client.ObjectKeyFromObject(bd), bd))).To(BeTrue())
}

// A RoleBinding with a finalizer still exists after its deletion was accepted.
func TestReconcileDelete_CountsTerminatingBindingOnce(t *testing.T) {
	g := NewWithT(t)
	now := metav1.Now()
	bd := nsStatusTestBindDefinition()
	bd.DeletionTimestamp = &now
	bd.Finalizers = []string{authorizationv1alpha1.BindDefinitionFinalizer}
	rb := ownedRoleBinding("tenant-edit-binding")
	rb.Finalizers = []string{authorizationv1alpha1.RoleBindingFinalizer}
	r, _ := newRefusalFixture(nil, bd, rb, nsStatusTestNamespaceObj(true))
	deleted := metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceRoleBinding)
	before := testutil.ToFloat64(deleted)

	g.Expect(reconcileTenantBD(r)).To(Succeed())
	g.Expect(testutil.ToFloat64(deleted) - before).To(BeEquivalentTo(1))
}

func TestRBD_ReconcileResources_ServiceAccountErrorDoesNotKeepOutdatedBindings(t *testing.T) {
	g := NewWithT(t)
	rbd := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-rbd", UID: "rbd-uid", Generation: 1},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			TargetName: "tenant",
			Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "app", Namespace: nsStatusTestNamespace}},
			RoleBindings: []authorizationv1alpha1.NamespaceBinding{{
				Namespace: nsStatusTestNamespace, ClusterRoleRefs: []string{"edit"},
			}},
		},
	}
	outdated := nsStatusTestRoleBinding(metav1.OwnerReference{
		APIVersion: authorizationv1alpha1.GroupVersion.String(), Kind: authorizationv1alpha1.RestrictedBindDefinitionKind,
		Name: rbd.Name, UID: rbd.UID, Controller: new(true),
	})
	outdated.Name = "outdated"
	required := outdated.DeepCopy()
	required.Name = "tenant-edit-binding"
	r, c := newRBDTestReconciler(rbd, outdated, required, nsStatusTestNamespaceObj(true))
	errServiceAccount := errors.New("no ServiceAccounts today")
	failing := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*corev1.ServiceAccount); ok {
				return errServiceAccount
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})
	r.client = failing

	g.Expect(r.rbdReconcileResources(rbdCtx(), rbd, failing, &authorizationv1alpha1.SACreationConfig{AllowAutoCreate: true})).To(MatchError(errServiceAccount))
	g.Expect(roleBindingNames(g, c)).To(ConsistOf("tenant-edit-binding"))
}

// While the API server refuses a removal, the Deleted condition says why the object still exists. Another finalizer
// keeps the object after the cleanup; by then the condition must be True again.
func TestReconcileDelete_RefusedRemovalIsReportedInDeletedCondition(t *testing.T) {
	const holdFinalizer = "example.com/hold"
	now := metav1.Now()

	bd := nsStatusTestBindDefinition()
	bd.DeletionTimestamp = &now
	bd.Finalizers = []string{authorizationv1alpha1.BindDefinitionFinalizer, holdFinalizer}
	bd.Spec.ClusterRoleBindings.ClusterRoleRefs = []string{"view"}
	bd.Spec.Subjects = append(bd.Spec.Subjects, rbacv1.Subject{
		Kind: rbacv1.ServiceAccountKind, Name: "app", Namespace: nsStatusTestNamespace,
	})
	bdOwner := []metav1.OwnerReference{testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid")}

	rd := &authorizationv1alpha1.RoleDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name: "tenant-rd", UID: "rd-uid", Generation: 1, DeletionTimestamp: &now,
			Finalizers: []string{authorizationv1alpha1.RoleDefinitionFinalizer, holdFinalizer},
		},
		Spec: authorizationv1alpha1.RoleDefinitionSpec{
			TargetName: "generated", TargetRole: authorizationv1alpha1.DefinitionClusterRole,
		},
	}

	tests := []struct {
		name       string
		definition client.Object
		refused    string
	}{
		{"BindDefinition, RoleBinding", bd, "tenant-edit-binding"},
		{"BindDefinition, outdated RoleBinding", bd, "outdated"},
		{"BindDefinition, ClusterRoleBinding", bd, "tenant-view-binding"},
		{"BindDefinition, ServiceAccount", bd, "app"},
		{"RoleDefinition, ClusterRole", rd, "generated"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			ctx := context.Background()
			refused := map[string]bool{tt.refused: true}
			binds, c := newRefusalFixture(refused, bd.DeepCopy(), rd.DeepCopy(), nsStatusTestNamespaceObj(true),
				ownedRoleBinding("tenant-edit-binding"), ownedRoleBinding("outdated"),
				&rbacv1.ClusterRoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: "tenant-view-binding", OwnerReferences: bdOwner},
					RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "view"},
				},
				&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: nsStatusTestNamespace, OwnerReferences: bdOwner}},
				&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{
					Name: "generated", OwnerReferences: []metav1.OwnerReference{roleDefinitionTestOwnerRef(rd)},
				}})
			key := client.ObjectKeyFromObject(tt.definition)
			attempt := func() (client.Object, error) {
				var err error
				if _, ok := tt.definition.(*authorizationv1alpha1.RoleDefinition); ok {
					roles := &RoleDefinitionReconciler{client: c, scheme: binds.scheme, recorder: binds.recorder}
					current := &authorizationv1alpha1.RoleDefinition{}
					g.Expect(c.Get(ctx, key, current)).To(Succeed())
					_, err = roles.handleDeletion(ctx, current, &rbacv1.ClusterRole{})
				} else {
					err = reconcileTenantBD(binds)
				}
				updated := tt.definition.DeepCopyObject().(client.Object)
				g.Expect(c.Get(ctx, key, updated)).To(Succeed())
				return updated, err
			}
			deleted := func(obj client.Object) *metav1.Condition {
				return conditions.Get(obj.(conditions.Getter), authorizationv1alpha1.DeleteCondition)
			}

			failed, err := attempt()
			g.Expect(apierrors.IsForbidden(err)).To(BeTrue(), "got %v", err)
			g.Expect(deleted(failed).Status).To(Equal(metav1.ConditionFalse))
			g.Expect(deleted(failed).Message).To(Equal(
				"failed to clean up managed resource: authorization denied (check operator logs for details)"))

			repeated, err := attempt()
			g.Expect(apierrors.IsForbidden(err)).To(BeTrue(), "got %v", err)
			g.Expect(repeated.GetResourceVersion()).To(Equal(failed.GetResourceVersion()), "a retry must not write the status again")

			delete(refused, tt.refused)
			done, err := attempt()
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(deleted(done).Status).To(Equal(metav1.ConditionTrue))
			g.Expect(deleted(done).Message).To(Equal(string(authorizationv1alpha1.DeleteMessage)))
			g.Expect(done.GetFinalizers()).To(ContainElement(holdFinalizer))
		})
	}
}
