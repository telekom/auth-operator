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
	"github.com/prometheus/client_golang/prometheus/testutil"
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
	"github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/ssa"
	"github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/discovery"
	"github.com/telekom/auth-operator/pkg/helpers"
	"github.com/telekom/auth-operator/pkg/metrics"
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
		"missing roles":         {fmt.Errorf("%w (policy=error): x", ErrMissingRoleRefs), "referenced roles are missing", false},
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

// Roles and policies can arrive after the definition that needs them. The definition recovers without
// a change to it, so tools that use kstatus must keep waiting instead of failing at once.
func TestReconcile_MissingDependencyIsRetriedUntilItExists(t *testing.T) {
	const roleName, policyName = "view", "late-policy"
	newRole := func() client.Object { return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: roleName}} }
	newPolicy := func() *authorizationv1alpha1.RBACPolicy {
		return rbdPolicyWithDefaultAllowances(&authorizationv1alpha1.RBACPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: policyName, Generation: 1},
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo:  authorizationv1alpha1.PolicyScope{Namespaces: []string{"*"}},
				RoleLimits: &authorizationv1alpha1.RoleLimits{AllowClusterRoles: true},
			},
		})
	}
	deletingPolicy := newPolicy()
	deletingPolicy.DeletionTimestamp = ptr.To(metav1.Now())
	deletingPolicy.Finalizers = []string{"test/hold"}

	clusterBinding := authorizationv1alpha1.ClusterBinding{ClusterRoleRefs: []string{roleName}}
	bindDefinition := &authorizationv1alpha1.BindDefinition{
		ObjectMeta: metav1.ObjectMeta{
			Name: "late-bd", UID: "late-bd-uid", Generation: 1,
			Annotations: map[string]string{
				authorizationv1alpha1.MissingRolePolicyAnnotation: string(authorizationv1alpha1.MissingRolePolicyError),
			},
		},
		Spec: authorizationv1alpha1.BindDefinitionSpec{
			TargetName:          "late-target",
			Subjects:            []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice", APIGroup: rbacv1.GroupName}},
			ClusterRoleBindings: clusterBinding,
		},
	}
	restrictedBind := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "late-rbd", UID: "late-rbd-uid", Generation: 1},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			PolicyRef:           authorizationv1alpha1.RBACPolicyReference{Name: policyName},
			TargetName:          "late-target",
			Subjects:            bindDefinition.Spec.Subjects,
			ClusterRoleBindings: &clusterBinding,
		},
	}
	restrictedRole := &authorizationv1alpha1.RestrictedRoleDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "late-rrd", UID: "late-rrd-uid", Generation: 1},
		Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
			PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: policyName},
			TargetName: "late-generated-role",
			TargetRole: authorizationv1alpha1.DefinitionClusterRole,
		},
	}

	for name, tc := range map[string]struct {
		definition client.Object
		before     []client.Object
		after      client.Object
		detail     string
	}{
		"BindDefinition, role missing under missing-role-policy=error": {bindDefinition, nil, newRole(), "referenced roles are missing"},
		"RestrictedBindDefinition, policy missing":                     {restrictedBind, []client.Object{newRole()}, newPolicy(), "policy not found"},
		"RestrictedBindDefinition, policy deleting":                    {restrictedBind, []client.Object{newRole(), deletingPolicy}, newPolicy(), "policy deleting"},
		"RestrictedRoleDefinition, policy missing":                     {restrictedRole, nil, newPolicy(), "policy not found"},
		"RestrictedRoleDefinition, policy deleting":                    {restrictedRole, []client.Object{deletingPolicy}, newPolicy(), "policy deleting"},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			var (
				r                  reconcile.Reconciler
				c                  client.Client
				recoveredCondition = conditions.ReadyConditionType
			)
			objs := append([]client.Object{tc.definition.DeepCopyObject().(client.Object)}, tc.before...)
			switch tc.definition.(type) {
			case *authorizationv1alpha1.BindDefinition:
				s := newTestScheme()
				c = fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithStatusSubresource(objs[0]).Build()
				r = &BindDefinitionReconciler{client: c, scheme: s, recorder: events.NewFakeRecorder(20)}
			case *authorizationv1alpha1.RestrictedBindDefinition:
				r, c = newRBDTestReconciler(objs...)
			default:
				var roles *RestrictedRoleDefinitionReconciler
				roles, c = newRRDTestReconcilerFake(objs...)
				// Not started: the reconcile ends after the policy check, before the API discovery.
				roles.resourceTracker = discovery.NewResourceTracker(roles.scheme, nil)
				recoveredCondition = authorizationv1alpha1.PolicyCompliantCondition
				r = roles
			}
			ctx := rbdCtx()
			key := client.ObjectKeyFromObject(tc.definition)
			reconcileAndGet := func() conditions.Getter {
				result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(result.RequeueAfter).To(BeNumerically(">", 0))
				updated := tc.definition.DeepCopyObject().(client.Object)
				g.Expect(c.Get(ctx, key, updated)).To(Succeed())
				return updated.(conditions.Getter)
			}

			blocked := reconcileAndGet()
			g.Expect(conditions.IsReady(blocked)).To(BeFalse())
			stalledAtFirst := conditions.IsStalled(blocked)

			if len(tc.before) > 0 {
				if policy, ok := tc.before[len(tc.before)-1].(*authorizationv1alpha1.RBACPolicy); ok {
					current := &authorizationv1alpha1.RBACPolicy{}
					g.Expect(c.Get(ctx, client.ObjectKeyFromObject(policy), current)).To(Succeed())
					current.Finalizers = nil
					g.Expect(c.Update(ctx, current)).To(Succeed())
				}
			}
			g.Expect(c.Create(ctx, tc.after)).To(Succeed())
			recovered := reconcileAndGet()
			g.Expect(conditions.Get(recovered, recoveredCondition)).To(HaveField("Status", metav1.ConditionTrue),
				"must recover without a change to the definition")

			g.Expect(stalledAtFirst).To(BeFalse(), "recovers without help, so it must not be Stalled")
			g.Expect(isRetrying(blocked)).To(BeTrue())
			g.Expect(conditions.Get(blocked, conditions.ReconcilingConditionType).Message).To(ContainSubstring(tc.detail))
		})
	}
}

// A definition that an earlier version left Stalled waits for a role or an RBACPolicy, and the API server first
// refuses to remove its access.
func TestReconcile_BlockedDefinitionReplacesOldStalledStatus(t *testing.T) {
	const targetName, existingRole, namespace = "blocked-target", "existing-role", "team-a"
	meta := func(finalizer string) metav1.ObjectMeta {
		return metav1.ObjectMeta{
			Name: "blocked", UID: "blocked-uid", Generation: 1, Finalizers: []string{finalizer},
			Annotations: map[string]string{
				authorizationv1alpha1.MissingRolePolicyAnnotation: string(authorizationv1alpha1.MissingRolePolicyError),
			},
		}
	}
	subjects := []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice", APIGroup: rbacv1.GroupName}}
	bindings := []authorizationv1alpha1.NamespaceBinding{{
		Namespace: namespace, ClusterRoleRefs: []string{existingRole, "missing-role"},
	}}
	policyRef := authorizationv1alpha1.RBACPolicyReference{Name: "missing-policy"}
	binding := func(kind string) client.Object {
		return &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name: helpers.BuildBindingName(targetName, existingRole), Namespace: namespace,
				OwnerReferences: []metav1.OwnerReference{restrictedTestOwnerRef(kind, "blocked", "blocked-uid")},
			},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: existingRole},
			Subjects: subjects,
		}
	}

	for name, tc := range map[string]struct {
		definition client.Object
		owned      client.Object
		// Condition of the namespace after the removal; empty for a kind without RoleBindings.
		namespaceReason authorizationv1alpha1.AuthZConditionReason
	}{
		"BindDefinition": {
			&authorizationv1alpha1.BindDefinition{
				ObjectMeta: meta(authorizationv1alpha1.BindDefinitionFinalizer),
				Spec:       authorizationv1alpha1.BindDefinitionSpec{TargetName: targetName, Subjects: subjects, RoleBindings: bindings},
			},
			binding(authorizationv1alpha1.BindDefinitionKind),
			authorizationv1alpha1.RoleBindingsPendingReason,
		},
		"RestrictedBindDefinition": {
			&authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: meta(authorizationv1alpha1.RestrictedBindDefinitionFinalizer),
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef: policyRef, TargetName: targetName, Subjects: subjects, RoleBindings: bindings,
				},
			},
			binding(authorizationv1alpha1.RestrictedBindDefinitionKind),
			authorizationv1alpha1.RoleBindingsNotRequiredReason,
		},
		"RestrictedRoleDefinition": {
			&authorizationv1alpha1.RestrictedRoleDefinition{
				ObjectMeta: meta(authorizationv1alpha1.RestrictedRoleDefinitionFinalizer),
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					PolicyRef: policyRef, TargetName: targetName, TargetRole: authorizationv1alpha1.DefinitionClusterRole,
				},
			},
			&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{
				Name: targetName,
				OwnerReferences: []metav1.OwnerReference{
					restrictedTestOwnerRef(authorizationv1alpha1.RestrictedRoleDefinitionKind, "blocked", "blocked-uid"),
				},
			}},
			"",
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			ctx := context.Background()
			key := client.ObjectKeyFromObject(tc.definition)
			refuse := true
			s := newTestScheme()
			c := fake.NewClientBuilder().WithScheme(s).
				WithObjects(tc.definition, tc.owned,
					&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace, Labels: map[string]string{
						authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant,
					}}},
					&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: existingRole}}).
				WithStatusSubresource(tc.definition, &corev1.Namespace{}).
				WithInterceptorFuncs(interceptor.Funcs{
					Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
						if refuse {
							return apierrors.NewForbidden(schema.GroupResource{Group: rbacv1.GroupName}, obj.GetName(), errors.New("denied"))
						}
						return c.Delete(ctx, obj, opts...)
					},
				}).Build()
			recorder := events.NewFakeRecorder(100)

			g.Expect(c.Get(ctx, key, tc.definition)).To(Succeed())
			conditions.MarkStalled(tc.definition.(conditions.Setter), 1, authorizationv1alpha1.StalledReasonMissingRoleRefs, "old status")
			var r reconcile.Reconciler
			switch definition := tc.definition.(type) {
			case *authorizationv1alpha1.BindDefinition:
				g.Expect(ssa.ApplyBindDefinitionStatus(ctx, c, definition)).To(Succeed())
				r = &BindDefinitionReconciler{client: c, scheme: s, recorder: recorder}
			case *authorizationv1alpha1.RestrictedBindDefinition:
				g.Expect(ssa.ApplyRestrictedBindDefinitionStatus(ctx, c, definition)).To(Succeed())
				r = NewRestrictedBindDefinitionReconciler(c, s, recorder)
			case *authorizationv1alpha1.RestrictedRoleDefinition:
				g.Expect(ssa.ApplyRestrictedRoleDefinitionStatus(ctx, c, definition)).To(Succeed())
				r = &RestrictedRoleDefinitionReconciler{client: c, scheme: s, recorder: recorder}
			}
			current := func() RestrictedPolicyObject {
				obj := tc.definition.DeepCopyObject().(RestrictedPolicyObject)
				g.Expect(c.Get(ctx, key, obj)).To(Succeed())
				return obj
			}
			g.Expect(conditions.IsStalled(current())).To(BeTrue())
			expectNamespace := func(reason authorizationv1alpha1.AuthZConditionReason) {
				if tc.namespaceReason != "" {
					g.Expect(namespaceBindingsReason(g, c, namespace)).To(Equal(string(reason)))
				}
			}

			_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			g.Expect(apierrors.IsForbidden(err)).To(BeTrue(), "a refused removal must be returned, got %v", err)
			g.Expect(isRetrying(current())).To(BeTrue())
			g.Expect(conditions.GetMessage(current(), conditions.ReconcilingConditionType)).To(ContainSubstring(detailAuthorizationDenied))
			expectNamespace(authorizationv1alpha1.RoleBindingsPendingReason)

			refuse = false
			_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
			g.Expect(err).NotTo(HaveOccurred())
			blocked := current()
			g.Expect(conditions.IsStalled(blocked)).To(BeFalse())
			g.Expect(isRetrying(blocked)).To(BeTrue())
			g.Expect(apierrors.IsNotFound(c.Get(ctx, client.ObjectKeyFromObject(tc.owned), tc.owned))).To(BeTrue(), "access must be removed")
			expectNamespace(tc.namespaceReason)

			for range 3 {
				_, err = r.Reconcile(ctx, reconcile.Request{NamespacedName: key})
				g.Expect(err).NotTo(HaveOccurred())
			}
			g.Expect(current().GetResourceVersion()).To(Equal(blocked.GetResourceVersion()), "an unchanged status must not be written again")
		})
	}
}

func namespaceBindingsReason(g *WithT, c client.Client, name string) string {
	ctx := context.Background()
	key := types.NamespacedName{Name: name}
	_, err := newTestNamespaceStatusReconciler(c, true).Reconcile(ctx, reconcile.Request{NamespacedName: key})
	g.Expect(err).NotTo(HaveOccurred())
	ns := &corev1.Namespace{}
	g.Expect(c.Get(ctx, key, ns)).To(Succeed())
	return conditions.GetReason(conditions.NewNamespaceWrapper(ns), authorizationv1alpha1.RoleBindingsReadyCondition)
}

// Under missing-role-policy=error a deleted role takes the RoleBinding with it, and a role created again brings it
// back. Meanwhile a finalizer of somebody else can hold the RoleBinding, which then still grants access.
func TestReconcile_RoleCreatedAgainRestoresRemovedBinding(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	bd := nsStatusTestBindDefinition()
	bd.Annotations = map[string]string{
		authorizationv1alpha1.MissingRolePolicyAnnotation: string(authorizationv1alpha1.MissingRolePolicyError),
	}
	r, c := newRefusalFixture(nil, bd, nsStatusTestNamespaceObj(true), nsStatusTestClusterRole())
	rb := ownedRoleBinding("tenant-edit-binding")
	expectState := func(retrying bool, reason authorizationv1alpha1.AuthZConditionReason) {
		t.Helper()
		g.Expect(reconcileTenantBD(r)).To(Succeed())
		updated := &authorizationv1alpha1.BindDefinition{}
		g.Expect(c.Get(ctx, client.ObjectKeyFromObject(bd), updated)).To(Succeed())
		g.Expect(isRetrying(updated)).To(Equal(retrying))
		g.Expect(conditions.IsReady(updated)).To(Equal(!retrying))
		g.Expect(namespaceBindingsReason(g, c, nsStatusTestNamespace)).To(Equal(string(reason)))
	}

	expectState(false, authorizationv1alpha1.RoleBindingsReconciledReason)

	g.Expect(c.Get(ctx, client.ObjectKeyFromObject(rb), rb)).To(Succeed())
	rb.Finalizers = []string{"example.com/hold"}
	g.Expect(c.Update(ctx, rb)).To(Succeed())
	g.Expect(c.Delete(ctx, nsStatusTestClusterRole())).To(Succeed())
	deleted := metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceRoleBinding)
	before := testutil.ToFloat64(deleted)
	for range 2 {
		expectState(true, authorizationv1alpha1.RoleBindingsPendingReason)
		g.Expect(c.Get(ctx, client.ObjectKeyFromObject(rb), rb)).To(Succeed())
		g.Expect(rb.DeletionTimestamp).NotTo(BeNil())
	}
	g.Expect(testutil.ToFloat64(deleted)-before).To(BeEquivalentTo(1), "a terminating RoleBinding must not be deleted again")

	rb.Finalizers = nil
	g.Expect(c.Update(ctx, rb)).To(Succeed())
	expectState(true, authorizationv1alpha1.RoleBindingsPendingReason)
	g.Expect(roleBindingNames(g, c)).To(BeEmpty())

	g.Expect(c.Create(ctx, nsStatusTestClusterRole())).To(Succeed())
	expectState(false, authorizationv1alpha1.RoleBindingsReconciledReason)
	g.Expect(roleBindingNames(g, c)).To(ConsistOf("tenant-edit-binding"))
}
