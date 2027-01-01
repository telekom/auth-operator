// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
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
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/helpers"
	"github.com/telekom/auth-operator/pkg/metrics"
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
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "edit"},
		Subjects: []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice", APIGroup: rbacv1.GroupName}},
	}
}

func nsStatusTestClusterRole() *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "edit"}}
}

func nsStatusTestPolicy() *authorizationv1alpha1.RBACPolicy {
	return &authorizationv1alpha1.RBACPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-policy"},
		Spec: authorizationv1alpha1.RBACPolicySpec{
			AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{nsStatusTestNamespace}},
		},
	}
}

func newTestNamespaceStatusReconciler(c client.Client, includeRestricted bool) *NamespaceStatusReconciler {
	return NewNamespaceStatusReconciler(c, events.NewFakeRecorder(100), includeRestricted)
}

// deepCopyObjects keeps parallel subtests from sharing fixtures; the fake client writes their resourceVersion.
func deepCopyObjects(objs []client.Object) []client.Object {
	copies := make([]client.Object, len(objs))
	for i, o := range objs {
		copies[i] = o.DeepCopyObject().(client.Object)
	}
	return copies
}

// readOnlyListGuard snapshots every list read with UnsafeDisableDeepCopy. The fake client always returns copies,
// so comparing them with their snapshots afterwards reveals any modification the informer cache would suffer.
type readOnlyListGuard struct {
	mu    sync.Mutex
	reads []readOnlyListRead
}

type readOnlyListRead struct {
	list, snapshot client.ObjectList
}

func (g *readOnlyListGuard) list(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
	if err := c.List(ctx, list, opts...); err != nil {
		return err
	}
	if slices.ContainsFunc(opts, func(o client.ListOption) bool {
		skip, ok := o.(client.UnsafeDisableDeepCopyOption)
		return ok && bool(skip)
	}) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.reads = append(g.reads, readOnlyListRead{list: list, snapshot: list.DeepCopyObject().(client.ObjectList)})
	}
	return nil
}

// modified returns the types of the lists that changed after they were read without a deep copy.
func (g *readOnlyListGuard) modified() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var changed []string
	for _, read := range g.reads {
		if !equality.Semantic.DeepEqual(read.list, read.snapshot) {
			changed = append(changed, fmt.Sprintf("%T", read.list))
		}
	}
	return changed
}

// readTypes returns the types of all lists read without a deep copy.
func (g *readOnlyListGuard) readTypes() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	listTypes := make([]string, 0, len(g.reads))
	for _, read := range g.reads {
		listTypes = append(listTypes, fmt.Sprintf("%T", read.list))
	}
	return listTypes
}

func TestReadOnlyListGuardDetectsModification(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()

	guard := &readOnlyListGuard{}
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(nsStatusTestBindDefinition()).
		WithInterceptorFuncs(interceptor.Funcs{List: guard.list}).
		Build()

	deepCopied := &authorizationv1alpha1.BindDefinitionList{}
	g.Expect(c.List(ctx, deepCopied)).To(Succeed())
	g.Expect(guard.readTypes()).To(BeEmpty(), "deep-copied lists are not guarded")

	shared := &authorizationv1alpha1.BindDefinitionList{}
	g.Expect(c.List(ctx, shared, readOnlyList)).To(Succeed())
	g.Expect(guard.modified()).To(BeEmpty())
	shared.Items[0].Spec.Subjects[0].Name = "mallory"
	g.Expect(guard.modified()).To(ConsistOf("*v1alpha1.BindDefinitionList"))
}

func TestNamespaceStatusReadsDefinitionsWithoutModifyingThem(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()

	stalled := nsStatusTestBindDefinition()
	stalled.Status.Conditions = []metav1.Condition{{
		Type: "Stalled", Status: metav1.ConditionTrue, Reason: "Error", LastTransitionTime: metav1.Now(),
	}}
	rbd := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-rbd", UID: "rbd-uid"},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			PolicyRef:    authorizationv1alpha1.RBACPolicyReference{Name: nsStatusTestPolicy().Name},
			TargetName:   "restricted",
			Subjects:     []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice"}},
			RoleBindings: []authorizationv1alpha1.NamespaceBinding{{ClusterRoleRefs: []string{"edit"}, Namespace: nsStatusTestNamespace}},
		},
		Status: authorizationv1alpha1.RestrictedBindDefinitionStatus{PolicyViolations: []string{"role edit is forbidden"}},
	}
	guard := &readOnlyListGuard{}
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(nsStatusTestNamespaceObj(true), stalled, rbd, nsStatusTestPolicy(), nsStatusTestClusterRole(),
			nsStatusTestRoleBinding(testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid"))).
		WithStatusSubresource(&corev1.Namespace{}).
		WithInterceptorFuncs(interceptor.Funcs{List: guard.list}).
		Build()
	r := newTestNamespaceStatusReconciler(c, true)

	_, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}})
	g.Expect(err).NotTo(HaveOccurred())
	r.clusterRoleToNamespaces(ctx, nsStatusTestClusterRole())
	r.rbacPolicyToNamespaces(ctx, nsStatusTestPolicy())

	g.Expect(guard.readTypes()).To(ContainElements(
		"*v1alpha1.BindDefinitionList", "*v1alpha1.RestrictedBindDefinitionList", "*v1.ClusterRoleList"))
	g.Expect(guard.readTypes()).To(HaveLen(6), "reconcile and both mappers list definitions and ClusterRoles without deep copies")
	g.Expect(guard.modified()).To(BeEmpty())
}

func reconcileNamespaceStatus(t *testing.T, includeRestricted bool, objs ...client.Object) (*corev1.Namespace, reconcile.Result) {
	t.Helper()
	g := NewWithT(t)
	ctx := context.Background()

	objs = deepCopyObjects(objs)
	var statusObjs []client.Object
	for _, o := range objs {
		if _, ok := o.(*corev1.Namespace); ok {
			statusObjs = append(statusObjs, o)
		}
	}
	guard := &readOnlyListGuard{}
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(objs...).
		WithStatusSubresource(statusObjs...).
		WithInterceptorFuncs(interceptor.Funcs{List: guard.list}).
		Build()
	r := newTestNamespaceStatusReconciler(c, includeRestricted)

	result, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(guard.modified()).To(BeEmpty(), "objects read with UnsafeDisableDeepCopy must not be modified")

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

	// kube-controller-manager copies fragment rules into an aggregated ClusterRole asynchronously.
	aggregationLabels := map[string]string{"example.com/aggregate-to-edit": "true"}
	aggregatedEdit := nsStatusTestClusterRole()
	aggregatedEdit.AggregationRule = &rbacv1.AggregationRule{
		ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: aggregationLabels}},
	}
	secretRules := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create"}}}
	fragment := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "edit-fragment", Labels: aggregationLabels}, Rules: secretRules}
	emptyFragment := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "edit-fragment", Labels: aggregationLabels}}
	aggregatedEditFilled := aggregatedEdit.DeepCopy()
	aggregatedEditFilled.Rules = secretRules

	// Admission normally rejects the malformed selector; the binding controller stalls on the whole entry.
	mixedSelectorBD := stalledBD.DeepCopy()
	mixedSelectorBD.Spec.RoleBindings[0].NamespaceSelector = append([]metav1.LabelSelector{{
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tenant", Operator: "Bogus", Values: []string{"a"}}},
	}}, mixedSelectorBD.Spec.RoleBindings[0].NamespaceSelector...)

	withoutSubjects := nsStatusTestRoleBinding(ownedBy)
	withoutSubjects.Subjects = nil
	driftedSubjects := nsStatusTestRoleBinding(ownedBy)
	driftedSubjects.Subjects = []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "bob", APIGroup: rbacv1.GroupName}}
	// The API server defaults the User API group; extra subjects and ordering do not matter.
	extraSubjects := nsStatusTestRoleBinding(ownedBy)
	extraSubjects.Subjects = []rbacv1.Subject{
		{Kind: rbacv1.GroupKind, Name: "auditors", APIGroup: rbacv1.GroupName},
		{Kind: rbacv1.UserKind, Name: "alice"},
	}

	// Targets "tenant-edit"/"view" and "tenant"/"edit-view" both generate "tenant-edit-view-binding".
	collidingA := nsStatusTestBindDefinition()
	collidingA.Spec.TargetName = "tenant-edit"
	collidingA.Spec.RoleBindings[0].ClusterRoleRefs = []string{"view"}
	collidingB := nsStatusTestBindDefinition()
	collidingB.Name, collidingB.UID = "other-bd", "other-uid"
	collidingB.Spec.RoleBindings[0].ClusterRoleRefs = []string{"edit-view"}

	// Two entries of one definition selecting the namespace with the same role are a single claim.
	duplicateEntries := nsStatusTestBindDefinition()
	duplicateEntries.Spec.RoleBindings = append(duplicateEntries.Spec.RoleBindings, authorizationv1alpha1.NamespaceBinding{
		ClusterRoleRefs: []string{"edit"}, Namespace: nsStatusTestNamespace,
	})

	// The RestrictedBindDefinition controller leaves skipped ServiceAccounts out of the RoleBinding.
	skippedSARBD := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-rbd", UID: types.UID("rbd-uid"), Generation: 1},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: nsStatusTestPolicy().Name},
			TargetName: "restricted",
			Subjects: []rbacv1.Subject{
				{Kind: rbacv1.UserKind, Name: "alice", APIGroup: rbacv1.GroupName},
				{Kind: rbacv1.ServiceAccountKind, Name: "flux", Namespace: "flux-system"},
			},
			RoleBindings: []authorizationv1alpha1.NamespaceBinding{{ClusterRoleRefs: []string{"edit"}, Namespace: nsStatusTestNamespace}},
		},
		Status: authorizationv1alpha1.RestrictedBindDefinitionStatus{
			ObservedGeneration:     1,
			SkippedServiceAccounts: []string{"flux-system/flux: auto-create disabled"},
		},
	}
	skippedSARoleBinding := nsStatusTestRoleBinding(metav1.OwnerReference{
		APIVersion: authorizationv1alpha1.GroupVersion.String(), Kind: authorizationv1alpha1.RestrictedBindDefinitionKind,
		Name: "tenant-rbd", UID: "rbd-uid", Controller: ptr.To(true),
	})
	skippedSARoleBinding.Name = helpers.BuildBindingName("restricted", "edit")

	// Both have all their RoleBindings; only a failed attempt may have left outdated access behind.
	retriedRBD := skippedSARBD.DeepCopy()
	retriedRBD.Spec.Subjects = retriedRBD.Spec.Subjects[:1]
	waitingRBD := retriedRBD.DeepCopy()
	conditions.MarkReconciling(retriedRBD, 1, authorizationv1alpha1.ReconcilingReasonRetrying, "failed")
	conditions.MarkReconciling(waitingRBD, 1, authorizationv1alpha1.ReconcilingReasonProgressing, "another namespace is missing")

	violatingRBD := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-rbd", UID: types.UID("rbd-uid")},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: nsStatusTestPolicy().Name},
			TargetName: "restricted",
			RoleBindings: []authorizationv1alpha1.NamespaceBinding{{
				ClusterRoleRefs: []string{"view"},
				Namespace:       nsStatusTestNamespace,
			}},
		},
		Status: authorizationv1alpha1.RestrictedBindDefinitionStatus{PolicyViolations: []string{"role view is forbidden"}},
	}

	// Another tenant's RestrictedBindDefinition targets this namespace, outside its policy's appliesTo.
	crossTenantRBD := violatingRBD.DeepCopy()
	crossTenantRBD.Spec.PolicyRef.Name = "other-tenant-policy"
	otherTenantPolicy := nsStatusTestPolicy()
	otherTenantPolicy.Name = "other-tenant-policy"
	otherTenantPolicy.Spec.AppliesTo = authorizationv1alpha1.PolicyScope{Namespaces: []string{"other-tenant"}}

	selectorPolicy := nsStatusTestPolicy()
	selectorPolicy.Spec.AppliesTo = authorizationv1alpha1.PolicyScope{
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"tenant": "a"}},
	}

	missingPolicyRBD := violatingRBD.DeepCopy()
	missingPolicyRBD.Spec.PolicyRef.Name = "missing-policy"

	// The policy was edited to allow the role, but the definition has not re-evaluated it yet.
	relaxedPolicy := nsStatusTestPolicy()
	relaxedPolicy.Spec.BindingLimits = &authorizationv1alpha1.BindingLimits{
		ClusterRoleBindingLimits: &authorizationv1alpha1.RoleRefLimits{AllowedRoleRefs: []string{"view"}},
	}

	// The policy exists again, but the definition still reports it as missing.
	stalePolicyRBD := violatingRBD.DeepCopy()
	stalePolicyRBD.Status.PolicyViolations = []string{`policy "tenant-policy" not found`}
	stalePolicyRBD.Status.Conditions = []metav1.Condition{{
		Type: string(authorizationv1alpha1.PolicyCompliantCondition), Status: metav1.ConditionFalse,
		Reason: string(authorizationv1alpha1.PolicyCompliantReasonPolicyNotFound), LastTransitionTime: metav1.Now(),
	}}

	// The spec was corrected, but the status still describes the previous generation.
	fixedStalledBD := stalledBD.DeepCopy()
	fixedStalledBD.Generation = 2
	fixedViolatingRBD := violatingRBD.DeepCopy()
	fixedViolatingRBD.Generation = 2
	fixedViolatingRBD.Status.ObservedGeneration = 1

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
			name: "aggregated ClusterRole not yet filled from its fragments",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), nsStatusTestRoleBinding(ownedBy), aggregatedEdit, fragment,
			},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name: "aggregated ClusterRole filled from its fragments",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), nsStatusTestRoleBinding(ownedBy), aggregatedEditFilled, fragment,
			},
			wantStatus: metav1.ConditionTrue,
			wantReason: authorizationv1alpha1.RoleBindingsReconciledReason,
		},
		{
			name: "aggregated ClusterRole whose fragments grant nothing",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), nsStatusTestRoleBinding(ownedBy), aggregatedEdit, emptyFragment,
			},
			wantStatus: metav1.ConditionTrue,
			wantReason: authorizationv1alpha1.RoleBindingsReconciledReason,
		},
		{
			name: "RoleBinding without subjects",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), withoutSubjects, nsStatusTestClusterRole(),
			},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name: "RoleBinding subjects drifted",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), driftedSubjects, nsStatusTestClusterRole(),
			},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name: "RoleBinding with extra subjects in another order",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), extraSubjects, nsStatusTestClusterRole(),
			},
			wantStatus: metav1.ConditionTrue,
			wantReason: authorizationv1alpha1.RoleBindingsReconciledReason,
		},
		{
			name:              "RestrictedBindDefinition skipped a ServiceAccount",
			includeRestricted: true,
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), skippedSARBD, skippedSARoleBinding, nsStatusTestClusterRole(), nsStatusTestPolicy(),
			},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name:              "RestrictedBindDefinition is retried after an error",
			includeRestricted: true,
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), retriedRBD, skippedSARoleBinding, nsStatusTestClusterRole(), nsStatusTestPolicy(),
			},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name:              "RestrictedBindDefinition waits for another namespace",
			includeRestricted: true,
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), waitingRBD, skippedSARoleBinding, nsStatusTestClusterRole(), nsStatusTestPolicy(),
			},
			wantStatus: metav1.ConditionTrue,
			wantReason: authorizationv1alpha1.RoleBindingsReconciledReason,
		},
		{
			name: "two definitions claim the same RoleBinding name",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), collidingA, collidingB, nsStatusTestClusterRole(),
			},
			wantStatus: metav1.ConditionFalse,
			wantReason: authorizationv1alpha1.RoleBindingsFailedReason,
		},
		{
			name: "one definition selecting the namespace twice with the same role",
			objs: []client.Object{
				nsStatusTestNamespaceObj(true), duplicateEntries, nsStatusTestRoleBinding(ownedBy), nsStatusTestClusterRole(),
			},
			wantStatus: metav1.ConditionTrue,
			wantReason: authorizationv1alpha1.RoleBindingsReconciledReason,
		},
		{
			name:       "stalled definition with a malformed selector next to a matching one",
			objs:       []client.Object{nsStatusTestNamespaceObj(true), mixedSelectorBD, nsStatusTestClusterRole()},
			wantStatus: metav1.ConditionFalse,
			wantReason: authorizationv1alpha1.RoleBindingsFailedReason,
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
			objs:              []client.Object{nsStatusTestNamespaceObj(true), violatingRBD, nsStatusTestPolicy()},
			wantStatus:        metav1.ConditionFalse,
			wantReason:        authorizationv1alpha1.RoleBindingsFailedReason,
		},
		{
			name:              "policy violations the edited policy no longer has",
			includeRestricted: true,
			objs:              []client.Object{nsStatusTestNamespaceObj(true), violatingRBD, relaxedPolicy},
			wantStatus:        metav1.ConditionFalse,
			wantReason:        authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue:       true,
		},
		{
			name:        "stall from a previous generation",
			objs:        []client.Object{nsStatusTestNamespaceObj(true), fixedStalledBD, nsStatusTestClusterRole()},
			wantStatus:  metav1.ConditionFalse,
			wantReason:  authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue: true,
		},
		{
			name:              "policy violations from a previous generation",
			includeRestricted: true,
			objs:              []client.Object{nsStatusTestNamespaceObj(true), fixedViolatingRBD, nsStatusTestPolicy()},
			wantStatus:        metav1.ConditionFalse,
			wantReason:        authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue:       true,
		},
		{
			name:              "RestrictedBindDefinition still reports its now-live policy as missing",
			includeRestricted: true,
			objs:              []client.Object{nsStatusTestNamespaceObj(true), stalePolicyRBD, nsStatusTestPolicy()},
			wantStatus:        metav1.ConditionFalse,
			wantReason:        authorizationv1alpha1.RoleBindingsPendingReason,
			wantRequeue:       true,
		},
		{
			name:              "RestrictedBindDefinition in scope of a selector-based policy",
			includeRestricted: true,
			objs:              []client.Object{nsStatusTestNamespaceObj(true), violatingRBD, selectorPolicy},
			wantStatus:        metav1.ConditionFalse,
			wantReason:        authorizationv1alpha1.RoleBindingsFailedReason,
		},
		{
			name:              "another tenant's RestrictedBindDefinition outside its policy scope",
			includeRestricted: true,
			objs:              []client.Object{nsStatusTestNamespaceObj(true), crossTenantRBD, otherTenantPolicy},
			wantStatus:        metav1.ConditionTrue,
			wantReason:        authorizationv1alpha1.RoleBindingsNotRequiredReason,
		},
		{
			name:              "RestrictedBindDefinition whose RBACPolicy does not exist",
			includeRestricted: true,
			objs:              []client.Object{nsStatusTestNamespaceObj(true), missingPolicyRBD},
			wantStatus:        metav1.ConditionTrue,
			wantReason:        authorizationv1alpha1.RoleBindingsNotRequiredReason,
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
				g.Expect(result.RequeueAfter).To(Equal(namespaceStatusPendingRequeueBase))
			} else {
				g.Expect(result.RequeueAfter).To(Equal(namespaceStatusResyncInterval))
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
		ns.Status.Conditions = []corev1.NamespaceCondition{
			{Type: "ExternalCondition", Status: corev1.ConditionTrue, Reason: "External", LastTransitionTime: metav1.Now()},
			{
				Type:   corev1.NamespaceConditionType(authorizationv1alpha1.RoleBindingsReadyCondition),
				Status: corev1.ConditionTrue, Reason: string(authorizationv1alpha1.RoleBindingsReconciledReason),
				LastTransitionTime: metav1.Now(),
			},
		}
		return ns
	}

	t.Run("never had the condition", func(t *testing.T) {
		t.Parallel()
		g := NewWithT(t)
		c, applies := countingStatusWriteClient(t, nil, nsStatusTestNamespaceObj(false))
		_, err := newTestNamespaceStatusReconciler(c, false).Reconcile(context.Background(), req)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(*applies).To(BeZero())
	})

	t.Run("still has a stale condition", func(t *testing.T) {
		t.Parallel()
		g := NewWithT(t)
		c, applies := countingStatusWriteClient(t, nil, withStaleCondition())
		_, err := newTestNamespaceStatusReconciler(c, false).Reconcile(context.Background(), req)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(*applies).To(Equal(1))

		ns := &corev1.Namespace{}
		g.Expect(c.Get(context.Background(), req.NamespacedName, ns)).To(Succeed())
		g.Expect(namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)).To(BeNil())
		g.Expect(namespaceCondition(ns, "ExternalCondition")).NotTo(BeNil())
	})

	t.Run("removal fails", func(t *testing.T) {
		t.Parallel()
		g := NewWithT(t)
		applyErr := errors.New("apply rejected")
		c, _ := countingStatusWriteClient(t, applyErr, withStaleCondition())
		_, err := newTestNamespaceStatusReconciler(c, false).Reconcile(context.Background(), req)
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

func TestBuildRoleBindingsReadyConditionMessagesCarryCountsOnly(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	expected := map[string][]expectedRoleBinding{"rb-a": {{}}, "rb-b": {{}}, "rb-c": {{}}}
	pending := buildRoleBindingsReadyCondition(expected, []string{"rb-b", "rb-c"}, []string{"rb-old"}, nil)
	g.Expect(pending.Message).To(Equal("Waiting for 2 of 3 required RoleBindings"))

	failed := buildRoleBindingsReadyCondition(expected, []string{"rb-b"}, nil, []string{"RestrictedBindDefinition/team/secret-name"})
	g.Expect(failed.Message).To(Equal("1 definition(s) selecting this namespace failed to reconcile"))
	g.Expect(failed.Message).NotTo(ContainSubstring("secret-name"))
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
		{
			name: "valid selector next to an invalid one still matches",
			binding: authorizationv1alpha1.NamespaceBinding{
				ClusterRoleRefs: []string{"edit"},
				NamespaceSelector: []metav1.LabelSelector{
					{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tenant", Operator: "Bogus", Values: []string{"a"}}}},
					{MatchLabels: map[string]string{"tenant": "a"}},
				},
			},
			want: true,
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
	r := newTestNamespaceStatusReconciler(c, true)
	want := []reconcile.Request{{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}}

	g.Expect(r.bindDefinitionToNamespaces(ctx, nsStatusTestBindDefinition())).To(Equal(want))

	rbd := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "rbd"},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			TargetName:   "restricted",
			RoleBindings: nsStatusTestBindDefinition().Spec.RoleBindings,
		},
	}
	g.Expect(r.restrictedBindDefinitionToNamespaces(ctx, rbd)).To(Equal(want))

	g.Expect(objectNamespaceToRequest(ctx, nsStatusTestRoleBinding(metav1.OwnerReference{}))).To(Equal(want))
	g.Expect(objectNamespaceToRequest(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: nsStatusTestNamespace}})).
		To(Equal(want))

	g.Expect(r.bindDefinitionToNamespaces(ctx, rbd)).To(BeEmpty())
	g.Expect(r.restrictedBindDefinitionToNamespaces(ctx, nsStatusTestBindDefinition())).To(BeEmpty())
}

func TestNamespaceStatusClusterRoleMapper(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	selected := nsStatusTestNamespaceObj(true)
	notOptedIn := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "not-opted-in", Labels: map[string]string{"tenant": "a"},
	}}
	viaRBD := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: "via-rbd", Labels: map[string]string{authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant},
	}}
	rbd := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "rbd"},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			TargetName:   "restricted",
			RoleBindings: []authorizationv1alpha1.NamespaceBinding{{ClusterRoleRefs: []string{"view"}, Namespace: "via-rbd"}},
		},
	}
	aggregateLabels := map[string]string{"aggregate-to-edit": "true"}
	aggregatedEdit := nsStatusTestClusterRole()
	aggregatedEdit.AggregationRule = &rbacv1.AggregationRule{
		ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: aggregateLabels}},
	}
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(selected, notOptedIn, viaRBD, nsStatusTestBindDefinition(), rbd, aggregatedEdit).
		Build()
	clusterRole := func(name string, labels map[string]string) *rbacv1.ClusterRole {
		return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
	}

	tests := []struct {
		name              string
		clusterRole       string
		labels            map[string]string
		includeRestricted bool
		want              []string
	}{
		{name: "referenced by a BindDefinition", clusterRole: "edit", want: []string{nsStatusTestNamespace}},
		{name: "referenced by a RestrictedBindDefinition", clusterRole: "view", includeRestricted: true, want: []string{"via-rbd"}},
		{name: "RestrictedBindDefinitions disabled", clusterRole: "view"},
		{name: "not referenced", clusterRole: "admin", includeRestricted: true},
		{name: "fragment of a referenced aggregated ClusterRole", clusterRole: "edit-fragment", labels: aggregateLabels,
			want: []string{nsStatusTestNamespace}},
		{name: "labeled ClusterRole no aggregate selects", clusterRole: "other", labels: map[string]string{"aggregate-to-view": "true"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var want []reconcile.Request
			for _, name := range tt.want {
				want = append(want, reconcile.Request{NamespacedName: types.NamespacedName{Name: name}})
			}
			got := newTestNamespaceStatusReconciler(c, tt.includeRestricted).clusterRoleToNamespaces(ctx, clusterRole(tt.clusterRole, tt.labels))
			if len(want) == 0 {
				NewWithT(t).Expect(got).To(BeEmpty())
				return
			}
			NewWithT(t).Expect(got).To(Equal(want))
		})
	}
}

func TestNamespaceStatusRBACPolicyMapper(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()

	outsideScope := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   "outside-scope",
		Labels: map[string]string{authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant},
	}}
	referencing := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "referencing"},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			PolicyRef:    authorizationv1alpha1.RBACPolicyReference{Name: nsStatusTestPolicy().Name},
			TargetName:   "restricted",
			RoleBindings: []authorizationv1alpha1.NamespaceBinding{{ClusterRoleRefs: []string{"view"}, Namespace: "outside-scope"}},
		},
	}
	unrelated := referencing.DeepCopy()
	unrelated.Name = "unrelated"
	unrelated.Spec.PolicyRef.Name = "other-policy"
	unrelated.Spec.RoleBindings[0].Namespace = nsStatusTestNamespace
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(nsStatusTestNamespaceObj(true), outsideScope, referencing, unrelated).
		Build()
	r := newTestNamespaceStatusReconciler(c, true)

	// The namespace is selected although the policy does not cover it, so narrowing and widening both re-evaluate it.
	g.Expect(r.rbacPolicyToNamespaces(ctx, nsStatusTestPolicy())).
		To(Equal([]reconcile.Request{{NamespacedName: types.NamespacedName{Name: "outside-scope"}}}))
	unreferenced := nsStatusTestPolicy()
	unreferenced.Name = "unreferenced-policy"
	g.Expect(r.rbacPolicyToNamespaces(ctx, unreferenced)).To(BeEmpty())
}

func TestPolicyScopeChangedPredicate(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	old := nsStatusTestPolicy()
	old.Generation = 1
	specChanged := old.DeepCopy()
	specChanged.Generation = 2
	labelChanged := old.DeepCopy()
	labelChanged.Labels = map[string]string{"team": "a"}
	now := metav1.Now()
	deleting := old.DeepCopy()
	deleting.DeletionTimestamp = &now

	pred := policyScopeChangedPredicate()
	g.Expect(pred.Create(event.CreateEvent{Object: old})).To(BeTrue())
	g.Expect(pred.Delete(event.DeleteEvent{Object: old})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: specChanged})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: deleting})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: labelChanged})).To(BeFalse())
}

func TestNamespaceStatusReconcileReadsPoliciesOnlyForSelectingDefinitions(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	rbd := func(name, policyName, namespace string) *authorizationv1alpha1.RestrictedBindDefinition {
		return &authorizationv1alpha1.RestrictedBindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
				PolicyRef:    authorizationv1alpha1.RBACPolicyReference{Name: policyName},
				TargetName:   name,
				RoleBindings: []authorizationv1alpha1.NamespaceBinding{{ClusterRoleRefs: []string{"view"}, Namespace: namespace}},
			},
		}
	}
	var policyReads []string
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(nsStatusTestNamespaceObj(true), nsStatusTestPolicy(),
			rbd("selecting", nsStatusTestPolicy().Name, nsStatusTestNamespace),
			rbd("elsewhere", "elsewhere-policy", "other-tenant")).
		WithStatusSubresource(&corev1.Namespace{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*authorizationv1alpha1.RBACPolicy); ok {
					policyReads = append(policyReads, key.Name)
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).
		Build()

	_, err := newTestNamespaceStatusReconciler(c, true).Reconcile(context.Background(),
		reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(policyReads).To(ConsistOf(nsStatusTestPolicy().Name))
}

func TestDefinitionRef(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	bd := nsStatusTestBindDefinition()
	rbd := &authorizationv1alpha1.RestrictedBindDefinition{ObjectMeta: metav1.ObjectMeta{Name: bd.Name}}

	g.Expect(definitionRef(bd)).To(Equal("BindDefinition/tenant-bd"))
	g.Expect(definitionRef(rbd)).To(Equal("RestrictedBindDefinition/tenant-bd"))
}

func TestManagedRoleBindingPredicate(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	managed := nsStatusTestRoleBinding(testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid"))
	unmanaged := managed.DeepCopy()
	unmanaged.OwnerReferences = nil

	pred := managedRoleBindingPredicate()
	g.Expect(pred.Create(event.CreateEvent{Object: managed})).To(BeTrue())
	g.Expect(pred.Create(event.CreateEvent{Object: unmanaged})).To(BeFalse())
	g.Expect(pred.Delete(event.DeleteEvent{Object: managed})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: managed, ObjectNew: managed})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: managed, ObjectNew: unmanaged})).To(BeTrue(),
		"losing the operator owner must re-evaluate the namespace")
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: unmanaged, ObjectNew: managed})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: unmanaged, ObjectNew: unmanaged})).To(BeFalse())
}

func TestClusterRoleReadinessChangedPredicate(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	rules := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"create"}}}
	aggregated := nsStatusTestClusterRole()
	aggregated.AggregationRule = &rbacv1.AggregationRule{}
	aggregatedFilled := aggregated.DeepCopy()
	aggregatedFilled.Rules = rules
	plain := nsStatusTestClusterRole()
	plainWithRules := plain.DeepCopy()
	plainWithRules.Rules = rules
	fragment := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "edit-fragment", Labels: map[string]string{"aggregate-to-edit": "true"}}}
	fragmentWithRules := fragment.DeepCopy()
	fragmentWithRules.Rules = rules
	fragmentRelabeled := fragmentWithRules.DeepCopy()
	fragmentRelabeled.Labels = map[string]string{"aggregate-to-view": "true"}
	fragmentMoreRules := fragmentWithRules.DeepCopy()
	fragmentMoreRules.Rules = append(fragmentMoreRules.Rules, rules...)

	pred := clusterRoleReadinessChangedPredicate()
	g.Expect(pred.Create(event.CreateEvent{Object: plain})).To(BeTrue())
	g.Expect(pred.Delete(event.DeleteEvent{Object: plain})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: aggregated, ObjectNew: aggregatedFilled})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: aggregatedFilled, ObjectNew: aggregated})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: aggregatedFilled, ObjectNew: aggregatedFilled})).To(BeFalse())
	// An aggregation rule with an empty selector also aggregates unlabelled ClusterRoles.
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: plain, ObjectNew: plainWithRules})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: fragment, ObjectNew: fragmentWithRules})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: fragmentWithRules, ObjectNew: fragmentRelabeled})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: fragmentWithRules, ObjectNew: fragmentMoreRules})).To(BeFalse())
	// An empty aggregate whose selector now matches rule-bearing fragments grants nothing until it is filled.
	reselected := aggregated.DeepCopy()
	reselected.AggregationRule.ClusterRoleSelectors = []metav1.LabelSelector{{MatchLabels: fragment.Labels}}
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: aggregated, ObjectNew: reselected})).To(BeTrue())
	g.Expect(pred.Generic(event.GenericEvent{Object: plain})).To(BeFalse())
}

func TestRoleExistenceChangedPredicate(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	role := nsStatusTestClusterRole()
	pred := roleExistenceChangedPredicate()
	g.Expect(pred.Create(event.CreateEvent{Object: role})).To(BeTrue())
	g.Expect(pred.Delete(event.DeleteEvent{Object: role})).To(BeTrue())
	g.Expect(pred.Update(event.UpdateEvent{ObjectOld: role, ObjectNew: role})).To(BeFalse())
	g.Expect(pred.Generic(event.GenericEvent{Object: role})).To(BeFalse())
}

func TestNamespaceStatusReconcileDeletedClusterRoleIsPending(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}

	role := nsStatusTestClusterRole()
	c, _ := countingStatusWriteClient(t, nil, nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(),
		nsStatusTestRoleBinding(testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid")), role)
	r := newTestNamespaceStatusReconciler(c, false)

	_, err := r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	ns := &corev1.Namespace{}
	g.Expect(c.Get(ctx, req.NamespacedName, ns)).To(Succeed())
	g.Expect(namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition).Reason).
		To(Equal(string(authorizationv1alpha1.RoleBindingsReconciledReason)))

	g.Expect(c.Delete(ctx, role)).To(Succeed())
	_, err = r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(c.Get(ctx, req.NamespacedName, ns)).To(Succeed())
	g.Expect(namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition).Reason).
		To(Equal(string(authorizationv1alpha1.RoleBindingsPendingReason)))
}

// The cache can still show Reconciled after this process wrote Pending; the next Reconciled must not be skipped.
func TestNamespaceStatusReconcileWritesOverStaleCachedCondition(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}

	c, writes := countingStatusWriteClient(t, nil, nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(),
		nsStatusTestRoleBinding(testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid")), nsStatusTestClusterRole())
	r := newTestNamespaceStatusReconciler(c, false)
	_, err := r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(*writes).To(Equal(1))

	// Pending was written, but the client still returns the Reconciled condition, as a lagging cache does.
	r.written.Store(nsStatusTestNamespace, writtenCondition{
		status: metav1.ConditionFalse, reason: string(authorizationv1alpha1.RoleBindingsPendingReason), message: "pending",
	})
	stale := &corev1.Namespace{}
	g.Expect(c.Get(ctx, req.NamespacedName, stale)).To(Succeed())
	staleSince := metav1.NewTime(time.Now().Add(-time.Hour).UTC().Truncate(time.Second))
	stale.Status.Conditions[0].LastTransitionTime = staleSince
	g.Expect(c.Status().Update(ctx, stale)).To(Succeed())
	_, err = r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(*writes).To(Equal(2), "Reconciled must be written again over the stale cached condition")
	ns := &corev1.Namespace{}
	g.Expect(c.Get(ctx, req.NamespacedName, ns)).To(Succeed())
	g.Expect(namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition).LastTransitionTime.After(staleSince.Time)).
		To(BeTrue(), "the transition from the written Pending happens now, not at the stale cached time")

	_, err = r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(*writes).To(Equal(2), "once cache and last write agree, nothing is written")

	// A last write with the same status but another reason, e.g. Pending after Failed, also changes the condition now.
	g.Expect(c.Get(ctx, req.NamespacedName, stale)).To(Succeed())
	stale.Status.Conditions[0].LastTransitionTime = staleSince
	g.Expect(c.Status().Update(ctx, stale)).To(Succeed())
	r.written.Store(nsStatusTestNamespace, writtenCondition{
		status: metav1.ConditionTrue, reason: string(authorizationv1alpha1.RoleBindingsNotRequiredReason), message: "not required",
	})
	_, err = r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(*writes).To(Equal(3))
	g.Expect(c.Get(ctx, req.NamespacedName, ns)).To(Succeed())
	g.Expect(namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition).LastTransitionTime.After(staleSince.Time)).
		To(BeTrue(), "a forced write with the same status but another reason also happens now")
}

// The cache does not show the condition this process wrote, so the removal has to ask the API server.
func TestNamespaceStatusRemovesConditionMissingInCache(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}
	boom := errors.New("API server unavailable")
	withCondition := func(ownerLabel bool) *corev1.Namespace {
		ns := nsStatusTestNamespaceObj(ownerLabel)
		ns.Status.Conditions = []corev1.NamespaceCondition{
			{Type: "ExternalCondition", Status: corev1.ConditionTrue},
			{Type: corev1.NamespaceConditionType(authorizationv1alpha1.RoleBindingsReadyCondition), Status: corev1.ConditionFalse},
		}
		return ns
	}
	tests := []struct {
		name              string
		live              *corev1.Namespace
		notWritten        bool
		optInAfterRead    bool
		readErr, patchErr error
		wantReads         int
		wantWrites        int
		wantCondition     bool
		wantTracked       bool
	}{
		{name: "removes the live condition", live: withCondition(false), wantReads: 1, wantWrites: 1},
		{name: "live condition already gone", live: nsStatusTestNamespaceObj(false), wantReads: 1},
		{name: "namespace deleted", wantReads: 1, wantTracked: true},
		{name: "never written, so nothing is read", live: nsStatusTestNamespaceObj(false), notWritten: true},
		{name: "opted in again", live: withCondition(true), wantReads: 1, wantCondition: true, wantTracked: true},
		{name: "opted in again after the read", live: withCondition(false), optInAfterRead: true, wantReads: 1, wantWrites: 1, wantCondition: true, wantTracked: true},
		{name: "live read fails", live: withCondition(false), readErr: boom, wantReads: 1, wantCondition: true, wantTracked: true},
		{name: "patch fails", live: withCondition(false), patchErr: boom, wantReads: 1, wantWrites: 1, wantCondition: true, wantTracked: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			g := NewWithT(t)
			var liveObjs []client.Object
			if tt.live != nil {
				liveObjs = append(liveObjs, tt.live)
			}
			live, writes := countingStatusWriteClient(t, tt.patchErr, liveObjs...)
			reads := 0
			r := newTestNamespaceStatusReconciler(staleNamespaceClient{Client: live, cached: nsStatusTestNamespaceObj(false)}, false)
			r.reader = interceptor.NewClient(live.(client.WithWatch), interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					reads++
					if tt.readErr != nil {
						return tt.readErr
					}
					if err := c.Get(ctx, key, obj, opts...); err != nil || !tt.optInAfterRead {
						return err
					}
					relabeled := obj.DeepCopyObject().(*corev1.Namespace)
					relabeled.Labels = map[string]string{authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant}
					return c.Update(ctx, relabeled)
				},
			})
			if !tt.notWritten {
				r.written.Store(nsStatusTestNamespace, writtenCondition{status: metav1.ConditionFalse})
			}

			result, err := r.Reconcile(ctx, req)
			switch {
			case tt.optInAfterRead:
				g.Expect(err).To(HaveOccurred(), "the patch must be refused and tried again")
			case tt.readErr != nil || tt.patchErr != nil:
				g.Expect(err).To(MatchError(boom))
			default:
				g.Expect(err).NotTo(HaveOccurred())
			}
			g.Expect(result).To(Equal(reconcile.Result{}))
			g.Expect(reads).To(Equal(tt.wantReads))
			g.Expect(*writes).To(Equal(tt.wantWrites))
			_, tracked := r.written.Load(nsStatusTestNamespace)
			g.Expect(tracked).To(Equal(tt.wantTracked))
			if tt.live != nil {
				ns := &corev1.Namespace{}
				g.Expect(live.Get(ctx, req.NamespacedName, ns)).To(Succeed())
				g.Expect(namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition) != nil).To(Equal(tt.wantCondition))
				g.Expect(namespaceCondition(ns, "ExternalCondition") != nil).To(Equal(len(tt.live.Status.Conditions) > 0), "other conditions stay")
			}

			if !tt.wantTracked {
				_, err = r.Reconcile(ctx, req)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(reads).To(Equal(tt.wantReads), "a confirmed removal is not read again")
				g.Expect(*writes).To(Equal(tt.wantWrites))
			}
		})
	}
}

// staleNamespaceClient returns a fixed Namespace from Get, as a lagging cache does.
type staleNamespaceClient struct {
	client.Client
	cached *corev1.Namespace
}

func (c staleNamespaceClient) Get(_ context.Context, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	c.cached.DeepCopyInto(obj.(*corev1.Namespace))
	return nil
}

func TestNamespaceStatusForgetsDeletedNamespaces(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	c, _ := countingStatusWriteClient(t, nil)
	r := newTestNamespaceStatusReconciler(c, false)
	r.written.Store("deleted", writtenCondition{status: metav1.ConditionFalse})
	_, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "deleted"}})
	g.Expect(err).NotTo(HaveOccurred())
	_, found := r.written.Load("deleted")
	g.Expect(found).To(BeFalse())
}

func TestNamespaceStatusClusterRoleMapperEmptySelector(t *testing.T) {
	t.Parallel()
	// An aggregation rule with an empty selector also aggregates unlabelled ClusterRoles.
	aggregatedEdit := nsStatusTestClusterRole()
	aggregatedEdit.AggregationRule = &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{}}}
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), aggregatedEdit).
		Build()
	got := newTestNamespaceStatusReconciler(c, false).
		clusterRoleToNamespaces(context.Background(), &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "unlabelled"}})
	NewWithT(t).Expect(got).To(Equal([]reconcile.Request{{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}}))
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
		g.Expect(cond.Message).To(Equal("Waiting for 1 of 1 required RoleBindings"))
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
	r := newTestNamespaceStatusReconciler(c, false)

	result, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "gone"}})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result).To(Equal(reconcile.Result{}))
}

// countingStatusWriteClient counts Namespace status applies and patches so tests can assert that unchanged conditions are not rewritten.
func countingStatusWriteClient(t *testing.T, writeErr error, objs ...client.Object) (client.Client, *int) {
	t.Helper()
	writes := 0
	objs = deepCopyObjects(objs)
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
				writes++
				if writeErr != nil {
					return writeErr
				}
				return c.SubResource(subResource).Apply(ctx, obj, opts...)
			},
			SubResourcePatch: func(ctx context.Context, c client.Client, subResource string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				writes++
				if writeErr != nil {
					return writeErr
				}
				return c.SubResource(subResource).Patch(ctx, obj, patch, opts...)
			},
		}).
		Build()
	return c, &writes
}

func TestNamespaceStatusReconcileDoesNotRewriteUnchangedCondition(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}

	c, applies := countingStatusWriteClient(t, nil, nsStatusTestNamespaceObj(true))
	r := newTestNamespaceStatusReconciler(c, false)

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

	c, applies := countingStatusWriteClient(t, nil, nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition(), nsStatusTestClusterRole())
	r := newTestNamespaceStatusReconciler(c, false)

	_, err := r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	ns := &corev1.Namespace{}
	g.Expect(c.Get(ctx, req.NamespacedName, ns)).To(Succeed())
	pending := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
	g.Expect(pending.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsPendingReason)))

	g.Expect(c.Create(ctx, nsStatusTestRoleBinding(testBindDefinitionControllerOwnerRef("tenant-bd", "bd-uid")))).To(Succeed())
	result, err := r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result).To(Equal(reconcile.Result{RequeueAfter: namespaceStatusResyncInterval}))
	g.Expect(*applies).To(Equal(2))

	g.Expect(c.Get(ctx, req.NamespacedName, ns)).To(Succeed())
	reconciled := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
	g.Expect(string(reconciled.Status)).To(Equal(string(metav1.ConditionTrue)))
	g.Expect(reconciled.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsReconciledReason)))
}

func TestNamespaceStatusReconcileRestoresEditedCondition(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}

	// Someone set the condition to True by hand although the RoleBinding is still missing.
	ns := nsStatusTestNamespaceObj(true)
	ns.Status.Conditions = []corev1.NamespaceCondition{{
		Type:   corev1.NamespaceConditionType(authorizationv1alpha1.RoleBindingsReadyCondition),
		Status: corev1.ConditionTrue, Reason: string(authorizationv1alpha1.RoleBindingsReconciledReason),
		Message: string(authorizationv1alpha1.RoleBindingsReconciledMessage), LastTransitionTime: metav1.Now(),
	}}
	c, applies := countingStatusWriteClient(t, nil, ns, nsStatusTestBindDefinition(), nsStatusTestClusterRole())

	_, err := newTestNamespaceStatusReconciler(c, false).Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(*applies).To(Equal(1))

	g.Expect(c.Get(ctx, req.NamespacedName, ns)).To(Succeed())
	cond := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
	g.Expect(string(cond.Status)).To(Equal(string(metav1.ConditionFalse)))
	g.Expect(cond.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsPendingReason)))
}

func TestNamespaceStatusReconcileReturnsStatusApplyError(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	applyErr := errors.New("apply rejected")
	c, _ := countingStatusWriteClient(t, applyErr, nsStatusTestNamespaceObj(true))
	r := newTestNamespaceStatusReconciler(c, false)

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

func TestDefinitionNeedsIntervention(t *testing.T) {
	t.Parallel()

	stalled := metav1.Condition{Type: "Stalled", Status: metav1.ConditionTrue, Reason: "Error"}
	stalledOnMissingRoles := metav1.Condition{
		Type: "Stalled", Status: metav1.ConditionTrue, Reason: string(authorizationv1alpha1.StalledReasonMissingRoleRefs),
	}
	roleRefsMissing := metav1.Condition{
		Type: string(authorizationv1alpha1.RoleRefValidCondition), Status: metav1.ConditionFalse,
		Reason: string(authorizationv1alpha1.RoleRefInvalidReason),
	}

	tests := []struct {
		name       string
		conditions []metav1.Condition
		want       bool
	}{
		{name: "not stalled", conditions: []metav1.Condition{roleRefsMissing}},
		{name: "stalled with an error", conditions: []metav1.Condition{stalled}, want: true},
		{name: "stalled by missing-role-policy=error", conditions: []metav1.Condition{stalledOnMissingRoles, roleRefsMissing}},
		// With missing-role-policy=warn, RoleRefsValid=False stays set when a later step fails.
		{name: "stalled with an error while roles are missing", conditions: []metav1.Condition{stalled, roleRefsMissing}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bd := nsStatusTestBindDefinition()
			bd.Status.Conditions = tt.conditions
			NewWithT(t).Expect(definitionNeedsIntervention(bd)).To(Equal(tt.want))
		})
	}
}

func TestDefinitionChangeAffectsNamespacesPredicate(t *testing.T) {
	t.Parallel()

	stalled := metav1.Condition{Type: "Stalled", Status: metav1.ConditionTrue, Reason: "Error"}
	bd := func(mutate func(*authorizationv1alpha1.BindDefinition)) *authorizationv1alpha1.BindDefinition {
		obj := nsStatusTestBindDefinition()
		obj.Status.Conditions = []metav1.Condition{
			{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Reconciled", Message: "old"},
		}
		if mutate != nil {
			mutate(obj)
		}
		return obj
	}
	rbd := func(violations ...string) *authorizationv1alpha1.RestrictedBindDefinition {
		return &authorizationv1alpha1.RestrictedBindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: "rbd", Generation: 1},
			Status:     authorizationv1alpha1.RestrictedBindDefinitionStatus{ObservedGeneration: 1, PolicyViolations: violations},
		}
	}
	now := metav1.Now()

	tests := []struct {
		name     string
		old, new client.Object
		want     bool
	}{
		{
			name: "unrelated status change",
			old:  bd(nil),
			new:  bd(func(o *authorizationv1alpha1.BindDefinition) { o.Status.Conditions[0].Message = "new" }),
		},
		{
			name: "label change",
			old:  bd(nil),
			new:  bd(func(o *authorizationv1alpha1.BindDefinition) { o.Labels = map[string]string{"team": "a"} }),
		},
		{
			name: "spec change",
			old:  bd(nil),
			new:  bd(func(o *authorizationv1alpha1.BindDefinition) { o.Generation = 2 }),
			want: true,
		},
		{
			name: "definition finished reconciling a new generation",
			old:  bd(func(o *authorizationv1alpha1.BindDefinition) { o.Generation = 2 }),
			new: bd(func(o *authorizationv1alpha1.BindDefinition) {
				o.Generation = 2
				o.Status.ObservedGeneration = 2
			}),
			want: true,
		},
		{
			name: "definition becomes stalled",
			old:  bd(nil),
			new: bd(func(o *authorizationv1alpha1.BindDefinition) {
				o.Status.Conditions = append(o.Status.Conditions, stalled)
			}),
			want: true,
		},
		{
			name: "definition is retried after an error",
			old:  bd(nil),
			new: bd(func(o *authorizationv1alpha1.BindDefinition) {
				conditions.MarkReconciling(o, 1, authorizationv1alpha1.ReconcilingReasonRetrying, "failed")
			}),
			want: true,
		},
		{
			name: "deletion starts",
			old:  bd(nil),
			new:  bd(func(o *authorizationv1alpha1.BindDefinition) { o.DeletionTimestamp = &now }),
			want: true,
		},
		{
			name: "policy violations appear",
			old:  rbd(),
			new:  rbd("ClusterRole edit is forbidden"),
			want: true,
		},
		{
			name: "policy violations change text only",
			old:  rbd("ClusterRole edit is forbidden"),
			new:  rbd("ClusterRole admin is forbidden"),
		},
		{
			name: "definition stops reporting its policy as missing but keeps other violations",
			old: func() client.Object {
				obj := rbd(`policy "p" not found`)
				obj.Status.Conditions = []metav1.Condition{{
					Type: string(authorizationv1alpha1.PolicyCompliantCondition), Status: metav1.ConditionFalse,
					Reason: string(authorizationv1alpha1.PolicyCompliantReasonPolicyNotFound),
				}}
				return obj
			}(),
			new:  rbd("ClusterRole edit is forbidden"),
			want: true,
		},
	}
	pred := definitionChangeAffectsNamespacesPredicate()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			NewWithT(t).Expect(pred.Update(event.UpdateEvent{ObjectOld: tt.old, ObjectNew: tt.new})).To(Equal(tt.want))
		})
	}

	g := NewWithT(t)
	g.Expect(pred.Create(event.CreateEvent{Object: bd(nil)})).To(BeTrue())
	g.Expect(pred.Delete(event.DeleteEvent{Object: bd(nil)})).To(BeTrue())
}

func TestNamespaceStatusReconcileStalledOnMissingRolesIsPending(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)

	bd := nsStatusTestBindDefinition()
	bd.Status.Conditions = []metav1.Condition{
		{
			Type: "Stalled", Status: metav1.ConditionTrue,
			Reason: string(authorizationv1alpha1.StalledReasonMissingRoleRefs), LastTransitionTime: metav1.Now(),
		},
		{
			Type: string(authorizationv1alpha1.RoleRefValidCondition), Status: metav1.ConditionFalse,
			Reason: string(authorizationv1alpha1.RoleRefInvalidReason), LastTransitionTime: metav1.Now(),
		},
	}

	ns, result := reconcileNamespaceStatus(t, false, nsStatusTestNamespaceObj(true), bd)

	cond := namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
	g.Expect(cond.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsPendingReason)))
	g.Expect(result.RequeueAfter).To(Equal(namespaceStatusPendingRequeueBase))
}

// The API server refuses the RoleBinding update that removes a subject, so the old RoleBinding still
// grants access. The namespace must not be reported as reconciled until the update succeeds.
func TestNamespaceStatusReconcileRefusedSubjectRemovalIsPending(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	bd := nsStatusTestBindDefinition()
	bd.Generation = 2
	bd.Finalizers = []string{authorizationv1alpha1.BindDefinitionFinalizer}
	rb := nsStatusTestRoleBinding(metav1.OwnerReference{
		APIVersion: authorizationv1alpha1.GroupVersion.String(), Kind: "BindDefinition",
		Name: bd.Name, UID: bd.UID, Controller: ptr.To(true),
	})
	rb.Subjects = append(rb.Subjects, rbacv1.Subject{Kind: rbacv1.UserKind, Name: "removed", APIGroup: rbacv1.GroupName})
	refuse := true
	c := fake.NewClientBuilder().WithScheme(newTestScheme()).
		WithObjects(bd, rb, nsStatusTestNamespaceObj(true), nsStatusTestClusterRole()).
		WithStatusSubresource(bd, &corev1.Namespace{}).
		WithInterceptorFuncs(interceptor.Funcs{
			Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
				if _, ok := obj.(*rbacv1ac.RoleBindingApplyConfiguration); ok && refuse {
					return apierrors.NewForbidden(schema.GroupResource{Group: rbacv1.GroupName, Resource: "rolebindings"},
						rb.Name, errors.New("denied"))
				}
				return c.Apply(ctx, obj, opts...)
			},
		}).Build()
	definitions := &BindDefinitionReconciler{client: c, scheme: newTestScheme(), recorder: events.NewFakeRecorder(10)}
	namespaces := newTestNamespaceStatusReconciler(c, false)
	reconcileBoth := func() (*metav1.Condition, error) {
		_, definitionErr := definitions.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: bd.Name}})
		_, err := namespaces.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}})
		g.Expect(err).NotTo(HaveOccurred())
		ns := &corev1.Namespace{}
		g.Expect(c.Get(ctx, types.NamespacedName{Name: nsStatusTestNamespace}, ns)).To(Succeed())
		return conditions.Get(conditions.NewNamespaceWrapper(ns), authorizationv1alpha1.RoleBindingsReadyCondition), definitionErr
	}

	cond, err := reconcileBoth()
	g.Expect(apierrors.IsForbidden(err)).To(BeTrue(), "got %v", err)
	g.Expect(c.Get(ctx, client.ObjectKeyFromObject(rb), rb)).To(Succeed())
	g.Expect(rb.Subjects).To(HaveLen(2), "the removed subject still has access")
	g.Expect(cond.Status).To(Equal(metav1.ConditionFalse))
	g.Expect(cond.Reason).To(Equal(string(authorizationv1alpha1.RoleBindingsPendingReason)))

	refuse = false
	cond, err = reconcileBoth()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(c.Get(ctx, client.ObjectKeyFromObject(rb), rb)).To(Succeed())
	g.Expect(rb.Subjects).To(HaveLen(1))
	g.Expect(cond.Status).To(Equal(metav1.ConditionTrue))
}

func TestNamespaceStatusPendingBackoff(t *testing.T) {
	t.Parallel()

	pendingFor := func(d time.Duration) *corev1.Namespace {
		ns := nsStatusTestNamespaceObj(true)
		ns.Status.Conditions = []corev1.NamespaceCondition{{
			Type:   corev1.NamespaceConditionType(authorizationv1alpha1.RoleBindingsReadyCondition),
			Status: corev1.ConditionFalse, Reason: string(authorizationv1alpha1.RoleBindingsPendingReason),
			LastTransitionTime: metav1.NewTime(time.Now().Add(-d)),
		}}
		return ns
	}
	tests := []struct {
		name string
		ns   *corev1.Namespace
		want time.Duration
	}{
		{name: "no condition yet", ns: nsStatusTestNamespaceObj(true), want: 10 * time.Second},
		{name: "pending for seconds", ns: pendingFor(30 * time.Second), want: 10 * time.Second},
		{name: "pending for two minutes", ns: pendingFor(2*time.Minute + time.Second), want: 40 * time.Second},
		{name: "pending for a long time", ns: pendingFor(time.Hour), want: 5 * time.Minute},
		{name: "transition time in the future", ns: pendingFor(-time.Hour), want: 10 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			NewWithT(t).Expect(namespaceStatusPendingBackoff(tt.ns)).To(Equal(tt.want))
		})
	}
}

func TestNamespaceStatusReconcileRecordsEventsOnlyOnChange(t *testing.T) {
	t.Parallel()
	g := NewWithT(t)
	ctx := context.Background()
	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: nsStatusTestNamespace}}

	stalledBD := nsStatusTestBindDefinition()
	stalledBD.Status.Conditions = []metav1.Condition{{
		Type: "Stalled", Status: metav1.ConditionTrue, Reason: "Error", LastTransitionTime: metav1.Now(),
	}}
	c, _ := countingStatusWriteClient(t, nil, nsStatusTestNamespaceObj(true), stalledBD)
	recorder := events.NewFakeRecorder(10)
	r := NewNamespaceStatusReconciler(c, recorder, false)

	_, err := r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(recorder.Events).To(Receive(And(
		ContainSubstring(corev1.EventTypeWarning),
		ContainSubstring(string(authorizationv1alpha1.RoleBindingsFailedReason)),
		ContainSubstring("1 definition(s)"),
		Not(ContainSubstring(stalledBD.Name)),
	)))

	_, err = r.Reconcile(ctx, req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(recorder.Events).NotTo(Receive())
}

func TestNamespaceStatusReconcileRecordsMetrics(t *testing.T) {
	g := NewWithT(t)
	total := func(result string) float64 {
		return testutil.ToFloat64(metrics.ReconcileTotal.WithLabelValues(metrics.ControllerNamespaceStatus, result))
	}
	successBefore, skippedBefore, requeueBefore := total(metrics.ResultSuccess), total(metrics.ResultSkipped), total(metrics.ResultRequeue)

	reconcileNamespaceStatus(t, false, nsStatusTestNamespaceObj(true))
	reconcileNamespaceStatus(t, false, nsStatusTestNamespaceObj(false))
	reconcileNamespaceStatus(t, false, nsStatusTestNamespaceObj(true), nsStatusTestBindDefinition())

	g.Expect(total(metrics.ResultSuccess) - successBefore).To(BeNumerically(">=", 1))
	g.Expect(total(metrics.ResultSkipped) - skippedBefore).To(BeNumerically(">=", 1))
	g.Expect(total(metrics.ResultRequeue) - requeueBefore).To(BeNumerically(">=", 1))
}
