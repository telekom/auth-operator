// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"fmt"
	"net"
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
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	authorizationv1alpha1ac "github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/helpers"
)

func TestClassifyFailure(t *testing.T) {
	resource := schema.GroupResource{Group: rbacv1.GroupName, Resource: "clusterrolebindings"}
	kind := schema.GroupKind{Group: rbacv1.GroupName, Kind: "ClusterRoleBinding"}
	marked := intervention(detailOwnershipConflict, errors.New("target is not owned"))
	invalid := apierrors.NewInvalid(kind, "x", nil)
	busy := apierrors.NewTooManyRequests("slow down", 1)
	forbidden := apierrors.NewForbidden(resource, "x", errors.New("denied"))

	for name, tc := range map[string]struct {
		err         error
		detail      string
		needsPerson bool
	}{
		"marked and wrapped":    {fmt.Errorf("ensure binding: %w", marked), detailOwnershipConflict, true},
		"invalid target role":   {fmt.Errorf("%w: got %q", ErrInvalidTargetRole, "x"), detailInvalidSpec, true},
		"API invalid":           {fmt.Errorf("apply: %w", invalid), "API server rejected an invalid object", true},
		"API bad request":       {apierrors.NewBadRequest("malformed"), "API server rejected a malformed request", true},
		"API forbidden":         {forbidden, "authorization denied", false},
		"API not found":         {apierrors.NewNotFound(resource, "x"), "required resource not found", false},
		"API conflict":          {apierrors.NewConflict(resource, "x", errors.New("changed")), "resource update conflict", false},
		"API too many requests": {fmt.Errorf("apply: %w", busy), "too many API requests", false},
		"API internal error":    {apierrors.NewInternalError(errors.New("etcd")), "API server error", false},
		"API unavailable":       {apierrors.NewServiceUnavailable("starting"), "API server error", false},
		"API timeout":           {apierrors.NewTimeoutError("slow", 1), "API request timed out", false},
		"deadline":              {fmt.Errorf("list: %w", context.DeadlineExceeded), "reconciliation timed out", false},
		"connection":            {&net.OpError{Op: "dial", Err: errors.New("connection refused")}, "API server not reachable", false},
		"unknown":               {errors.New("something else"), "unexpected error", false},

		// The worst joined error decides, whatever the order.
		"429 and marked":     {errors.Join(busy, marked), detailOwnershipConflict, true},
		"429 and invalid":    {errors.Join(busy, invalid), "API server rejected an invalid object", true},
		"invalid and 429":    {errors.Join(invalid, busy), "API server rejected an invalid object", true},
		"429 and 403":        {errors.Join(busy, forbidden), "authorization denied", false},
		"nested and wrapped": {fmt.Errorf("prune: %w", errors.Join(busy, fmt.Errorf("deprovision: %w", errors.Join(forbidden, invalid)))), "API server rejected an invalid object", true},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			detail, needsPerson := classifyFailure(tc.err)
			g.Expect(detail).To(Equal(tc.detail))
			g.Expect(needsPerson).To(Equal(tc.needsPerson))
		})
	}
}

func TestMarkDeniedRequests(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	resource := schema.GroupResource{Group: rbacv1.GroupName, Resource: "roles"}
	denied := apierrors.NewForbidden(resource, "x", errors.New("denied"))
	terminating := apierrors.NewForbidden(resource, "x", errors.New("namespace is being terminated"))
	terminating.ErrStatus.Details.Causes = []metav1.StatusCause{{Type: corev1.NamespaceTerminatingCause}}
	var response error
	base := fake.NewClientBuilder().WithScheme(newTestScheme()).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
			return response
		},
		Apply: func(context.Context, client.WithWatch, runtime.ApplyConfiguration, ...client.ApplyOption) error {
			return response
		},
		Patch: func(context.Context, client.WithWatch, client.Object, client.Patch, ...client.PatchOption) error {
			return response
		},
		Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error { return response },
	}).Build()
	role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "team-a"}}
	requests := func(c client.Client) []error {
		return []error{
			c.Get(ctx, client.ObjectKeyFromObject(role), role),
			c.Apply(ctx, rbacv1ac.Role("x", "team-a")),
			c.Patch(ctx, role, client.MergeFrom(role.DeepCopy())),
			c.Delete(ctx, role),
		}
	}
	impersonated := markDeniedRequests(base, "system:serviceaccount:team-a:deployer")

	response = denied
	g.Expect(requests(impersonated)).To(HaveEach(Satisfy(needsIntervention)))
	g.Expect(requests(markDeniedRequests(base, ""))).NotTo(ContainElement(Satisfy(needsIntervention)),
		"a denied request of the operator itself is retried")
	response = terminating
	g.Expect(requests(impersonated)).NotTo(ContainElement(Satisfy(needsIntervention)))
	response = nil
	g.Expect(requests(impersonated)).To(HaveEach(BeNil()))
}

// deniedWritesClient is an impersonated client whose user may not write RBAC objects.
type deniedWritesClient struct{ client.Client }

var errWriteDenied = apierrors.NewForbidden(schema.GroupResource{Group: rbacv1.GroupName, Resource: "rbacresources"}, "x", errors.New("denied"))

func (deniedWritesClient) Apply(context.Context, runtime.ApplyConfiguration, ...client.ApplyOption) error {
	return errWriteDenied
}

func (deniedWritesClient) Patch(context.Context, client.Object, client.Patch, ...client.PatchOption) error {
	return errWriteDenied
}

// Helm and Flux stop waiting for a Stalled resource, so an API error that goes away on a later
// attempt must not make a new BindDefinition Stalled.
func TestReconcile_RetriedApplyErrorIsNotStalled(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	s := newTestScheme()

	bd := newBDWithPolicy("retried-bd", authorizationv1alpha1.MissingRolePolicyIgnore)
	fail := true
	var reasons []string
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
			SubResourceApply: func(ctx context.Context, c client.Client, sub string, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
				if ac, ok := obj.(*authorizationv1alpha1ac.BindDefinitionApplyConfiguration); ok && ac.Status != nil {
					for _, cond := range ac.Status.Conditions {
						if ptr.Deref(cond.Type, "") == string(conditions.ReconcilingConditionType) {
							reasons = append(reasons, ptr.Deref(cond.Reason, ""))
						}
					}
				}
				return c.SubResource(sub).Apply(ctx, obj, opts...)
			},
		}).
		Build()
	r := &BindDefinitionReconciler{client: c, scheme: s, recorder: events.NewFakeRecorder(10)}
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: bd.Name}}

	_, err := r.Reconcile(ctx, req)
	g.Expect(reasons).To(Equal([]string{string(authorizationv1alpha1.ReconcilingReasonRetrying)}),
		"a failed attempt must write its status once")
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
	g.Expect(conditions.Get(&updated, conditions.StalledConditionType).Message).To(ContainSubstring(detailOwnershipConflict))
}
