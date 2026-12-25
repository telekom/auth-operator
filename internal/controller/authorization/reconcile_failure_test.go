// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"fmt"
	"testing"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	rbacv1ac "k8s.io/client-go/applyconfigurations/rbac/v1"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/helpers"
)

func TestNeedsIntervention(t *testing.T) {
	resource := schema.GroupResource{Group: rbacv1.GroupName, Resource: "clusterrolebindings"}
	kind := schema.GroupKind{Group: rbacv1.GroupName, Kind: "ClusterRoleBinding"}
	marked := interventionError{errors.New("owned by someone else")}

	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"marked":                    {marked, true},
		"marked and wrapped":        {fmt.Errorf("ensure binding: %w", marked), true},
		"marked and joined":         {errors.Join(apierrors.NewTooManyRequests("slow down", 1), marked), true},
		"invalid target role":       {fmt.Errorf("%w: got %q", ErrInvalidTargetRole, "x"), true},
		"API invalid":               {fmt.Errorf("apply: %w", apierrors.NewInvalid(kind, "x", nil)), true},
		"API bad request":           {apierrors.NewBadRequest("malformed"), true},
		"API forbidden":             {apierrors.NewForbidden(resource, "x", errors.New("denied")), false},
		"API conflict":              {apierrors.NewConflict(resource, "x", errors.New("changed")), false},
		"API too many requests":     {apierrors.NewTooManyRequests("slow down", 1), false},
		"API internal error":        {apierrors.NewInternalError(errors.New("etcd")), false},
		"API not found":             {apierrors.NewNotFound(resource, "x"), false},
		"timeout":                   {fmt.Errorf("list: %w", context.DeadlineExceeded), false},
		"error without other marks": {errors.New("connection refused"), false},
	} {
		t.Run(name, func(t *testing.T) {
			NewWithT(t).Expect(needsIntervention(tc.err)).To(Equal(tc.want))
		})
	}
}

func TestClassifyApplyError(t *testing.T) {
	g := NewWithT(t)
	resource := schema.GroupResource{Group: rbacv1.GroupName, Resource: "roles"}
	denied := fmt.Errorf("apply role: %w", apierrors.NewForbidden(resource, "x", errors.New("denied")))
	terminating := apierrors.NewForbidden(resource, "x", errors.New("namespace is being terminated"))
	terminating.ErrStatus.Details.Causes = []metav1.StatusCause{{Type: corev1.NamespaceTerminatingCause}}
	user := "system:serviceaccount:team-a:deployer"

	g.Expect(needsIntervention(classifyApplyError(denied, user))).To(BeTrue())
	g.Expect(needsIntervention(classifyApplyError(denied, ""))).To(BeFalse(), "the operator's own request is retried")
	g.Expect(needsIntervention(classifyApplyError(terminating, user))).To(BeFalse())
	g.Expect(needsIntervention(classifyApplyError(apierrors.NewConflict(resource, "x", errors.New("changed")), user))).To(BeFalse())
}

// Helm and Flux stop waiting for a Stalled resource, so an API error that goes away on a later
// attempt must not make a new BindDefinition Stalled.
func TestReconcile_RetriedApplyErrorIsNotStalled(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	s := newTestScheme()

	bd := newBDWithPolicy("retried-bd", authorizationv1alpha1.MissingRolePolicyIgnore)
	fail := true
	c := fake.NewClientBuilder().WithScheme(s).
		WithObjects(bd).
		WithStatusSubresource(bd).
		WithInterceptorFuncs(interceptor.Funcs{
			Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
				if _, ok := obj.(*rbacv1ac.ClusterRoleBindingApplyConfiguration); ok && fail {
					return apierrors.NewForbidden(schema.GroupResource{Group: rbacv1.GroupName, Resource: "clusterrolebindings"},
						"x", errors.New("not yet"))
				}
				return c.Apply(ctx, obj, opts...)
			},
		}).
		Build()
	r := &BindDefinitionReconciler{client: c, scheme: s, recorder: events.NewFakeRecorder(10)}
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: bd.Name}}

	_, err := r.Reconcile(ctx, req)
	g.Expect(apierrors.IsForbidden(err)).To(BeTrue(), "the error must reach the work queue: %v", err)
	var updated authorizationv1alpha1.BindDefinition
	g.Expect(c.Get(ctx, req.NamespacedName, &updated)).To(Succeed())
	g.Expect(conditions.IsStalled(&updated)).To(BeFalse())
	g.Expect(conditions.IsReady(&updated)).To(BeFalse())
	g.Expect(conditions.GetReason(&updated, conditions.ReconcilingConditionType)).
		To(Equal(string(authorizationv1alpha1.ReconcilingReasonRetrying)))

	fail = false
	_, err = r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	updated = authorizationv1alpha1.BindDefinition{}
	g.Expect(c.Get(ctx, req.NamespacedName, &updated)).To(Succeed())
	g.Expect(conditions.IsReady(&updated)).To(BeTrue())
	g.Expect(conditions.Get(&updated, conditions.ReconcilingConditionType)).To(BeNil())
}

func TestReconcile_OwnershipConflictIsStalled(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	s := newTestScheme()

	bd := newBDWithPolicy("conflict-bd", authorizationv1alpha1.MissingRolePolicyIgnore)
	foreign := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: helpers.BuildBindingName(bd.Spec.TargetName, "nonexistent-role")},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "nonexistent-role"},
	}
	c := fake.NewClientBuilder().WithScheme(s).
		WithObjects(bd, foreign, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "default"}}).
		WithStatusSubresource(bd).
		Build()
	r := &BindDefinitionReconciler{client: c, scheme: s, recorder: events.NewFakeRecorder(10)}
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: bd.Name}}

	_, err := r.Reconcile(ctx, req)
	g.Expect(err).To(MatchError(ContainSubstring("is not owned by BindDefinition")))
	var updated authorizationv1alpha1.BindDefinition
	g.Expect(c.Get(ctx, req.NamespacedName, &updated)).To(Succeed())
	g.Expect(conditions.GetReason(&updated, conditions.StalledConditionType)).
		To(Equal(string(authorizationv1alpha1.StalledReasonError)))
}
