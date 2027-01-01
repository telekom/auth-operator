package authorization

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	libraryssa "github.com/telekom/t-caas-go-library/pkg/ssa"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	conditions "github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/helpers"
	"github.com/telekom/auth-operator/pkg/metrics"
	"github.com/telekom/auth-operator/pkg/policy"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
	"github.com/telekom/auth-operator/pkg/tracing"
)

const (
	// namespaceStatusPendingRequeueBase rechecks pending namespaces whose missing roles produce no watch event.
	namespaceStatusPendingRequeueBase = 10 * time.Second
	// namespaceStatusPendingRequeueMax caps the backoff for namespaces that stay pending.
	namespaceStatusPendingRequeueMax = 5 * time.Minute
	// namespaceStatusResyncInterval rechecks settled namespaces; the namespace predicate drops cache resyncs, so this corrects edited conditions.
	namespaceStatusResyncInterval = 10 * time.Minute
	// maxNamesInNamespaceStatusLog bounds the names logged for namespaces with many bindings.
	maxNamesInNamespaceStatusLog = 5
)

// namespaceStatusFieldOwner differs from pkgssa.FieldOwner so SSA does not prune the terminator's condition.
var namespaceStatusFieldOwner = pkgssa.FieldOwnerFor("namespace-status")

// readOnlyList skips the cache's deep copy of every definition; objects listed with it are shared with the
// informer cache and must never be modified.
var readOnlyList = client.UnsafeDisableDeepCopy

// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=binddefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=restrictedbinddefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=rbacpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=rolebindings,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces/status,verbs=get;patch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch;update
// +kubebuilder:rbac:groups="events.k8s.io",resources=events,verbs=create;patch;update

// NamespaceStatusReconciler reports on opted-in Namespaces whether all RoleBindings
// that BindDefinitions and RestrictedBindDefinitions require there exist.
type NamespaceStatusReconciler struct {
	client            client.Client
	reader            client.Reader // uncached once SetupWithManager ran
	recorder          events.EventRecorder
	tracer            trace.Tracer
	includeRestricted bool
	// written holds the last condition this process wrote per namespace, because the cache can lag behind it.
	written sync.Map // namespace name -> writtenCondition
}

// writtenCondition is the part of the condition that decides whether it must be written.
type writtenCondition struct {
	status  metav1.ConditionStatus
	reason  string
	message string
}

// setTracer implements tracerSetter.
func (r *NamespaceStatusReconciler) setTracer(t trace.Tracer) { r.tracer = t }

// NewNamespaceStatusReconciler creates a NamespaceStatusReconciler. includeRestricted
// must only be true when the RestrictedBindDefinition CRD is installed.
func NewNamespaceStatusReconciler(
	cachedClient client.Client,
	recorder events.EventRecorder,
	includeRestricted bool,
	opts ...ReconcilerOption,
) *NamespaceStatusReconciler {
	r := &NamespaceStatusReconciler{client: cachedClient, reader: cachedClient, recorder: recorder, includeRestricted: includeRestricted}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// SetupWithManager sets up the controller with the Manager.
func (r *NamespaceStatusReconciler) SetupWithManager(mgr ctrl.Manager, concurrency int) error {
	r.reader = mgr.GetAPIReader()
	b := ctrl.NewControllerManagedBy(mgr).
		Named("namespacestatus").
		WithOptions(controllerOptions(concurrency)).
		// Reuse the label/phase predicate so our own status writes don't retrigger us.
		For(&corev1.Namespace{}, builder.WithPredicates(namespaceLabelOrPhaseChangePredicate())).
		Watches(&rbacv1.RoleBinding{},
			handler.EnqueueRequestsFromMapFunc(objectNamespaceToRequest),
			builder.WithPredicates(managedRoleBindingPredicate())).
		Watches(&rbacv1.Role{},
			handler.EnqueueRequestsFromMapFunc(objectNamespaceToRequest),
			builder.WithPredicates(roleExistenceChangedPredicate())).
		Watches(&rbacv1.ClusterRole{},
			handler.EnqueueRequestsFromMapFunc(r.clusterRoleToNamespaces),
			builder.WithPredicates(clusterRoleReadinessChangedPredicate())).
		Watches(&authorizationv1alpha1.BindDefinition{},
			handler.EnqueueRequestsFromMapFunc(r.bindDefinitionToNamespaces),
			builder.WithPredicates(definitionChangeAffectsNamespacesPredicate()))
	if r.includeRestricted {
		b = b.Watches(&authorizationv1alpha1.RestrictedBindDefinition{},
			handler.EnqueueRequestsFromMapFunc(r.restrictedBindDefinitionToNamespaces),
			builder.WithPredicates(definitionChangeAffectsNamespacesPredicate())).
			Watches(&authorizationv1alpha1.RBACPolicy{},
				handler.EnqueueRequestsFromMapFunc(r.rbacPolicyToNamespaces),
				builder.WithPredicates(policyScopeChangedPredicate()))
	}
	return b.Complete(r)
}

// definitionStatusSummary holds the definition status fields the namespace condition depends on.
type definitionStatusSummary struct {
	observedGeneration  int64
	needsIntervention   bool
	retrying            bool
	hasPolicyViolations bool
	policyUnavailable   bool
}

func summarizeDefinitionStatus(obj client.Object) definitionStatusSummary {
	switch def := obj.(type) {
	case *authorizationv1alpha1.BindDefinition:
		return definitionStatusSummary{
			observedGeneration: def.Status.ObservedGeneration,
			needsIntervention:  definitionNeedsIntervention(def),
			retrying:           isRetrying(def),
		}
	case *authorizationv1alpha1.RestrictedBindDefinition:
		return definitionStatusSummary{
			observedGeneration:  def.Status.ObservedGeneration,
			needsIntervention:   definitionNeedsIntervention(def),
			retrying:            isRetrying(def),
			hasPolicyViolations: len(def.Status.PolicyViolations) > 0,
			policyUnavailable:   reportsPolicyUnavailable(def),
		}
	}
	return definitionStatusSummary{}
}

// definitionChangeAffectsNamespacesPredicate drops definition updates that cannot change any namespace's
// condition, so status-only writes do not fan out to every selected namespace.
func definitionChangeAffectsNamespacesPredicate() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectOld == nil || e.ObjectNew == nil {
				return true
			}
			return e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() ||
				!e.ObjectOld.GetDeletionTimestamp().Equal(e.ObjectNew.GetDeletionTimestamp()) ||
				summarizeDefinitionStatus(e.ObjectOld) != summarizeDefinitionStatus(e.ObjectNew)
		},
	}
}

// isControlledByBindDefinitionKind filters out RoleBindings the operator does not manage.
func isControlledByBindDefinitionKind(obj client.Object) bool {
	owner := metav1.GetControllerOf(obj)
	if owner == nil || owner.APIVersion != authorizationv1alpha1.GroupVersion.String() {
		return false
	}
	return owner.Kind == authorizationv1alpha1.BindDefinitionKind ||
		owner.Kind == authorizationv1alpha1.RestrictedBindDefinitionKind
}

// managedRoleBindingPredicate also passes updates that remove the operator's controller reference.
func managedRoleBindingPredicate() predicate.Predicate {
	funcs := predicate.NewPredicateFuncs(isControlledByBindDefinitionKind)
	funcs.UpdateFunc = func(e event.UpdateEvent) bool {
		return (e.ObjectOld != nil && isControlledByBindDefinitionKind(e.ObjectOld)) ||
			(e.ObjectNew != nil && isControlledByBindDefinitionKind(e.ObjectNew))
	}
	return funcs
}

// roleExistenceChangedPredicate passes role creations and deletions; readiness only depends on a role existing.
func roleExistenceChangedPredicate() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc:  func(event.UpdateEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

// clusterRoleReadinessChangedPredicate also passes aggregated ClusterRoles and possible fragments receiving their first
// rules or losing all of them, label changes that move a fragment into or out of an aggregation, and selector changes
// that make an empty aggregate select rule-bearing fragments.
func clusterRoleReadinessChangedPredicate() predicate.Predicate {
	funcs := roleExistenceChangedPredicate().(predicate.Funcs)
	funcs.UpdateFunc = func(e event.UpdateEvent) bool {
		oldRole, okOld := e.ObjectOld.(*rbacv1.ClusterRole)
		newRole, okNew := e.ObjectNew.(*rbacv1.ClusterRole)
		if !okOld || !okNew {
			return false
		}
		if !maps.Equal(oldRole.Labels, newRole.Labels) ||
			!equality.Semantic.DeepEqual(oldRole.AggregationRule, newRole.AggregationRule) {
			return true
		}
		// Any ClusterRole can be a fragment: an aggregation rule with an empty selector selects unlabelled ones too.
		return (len(oldRole.Rules) == 0) != (len(newRole.Rules) == 0)
	}
	return funcs
}

// objectNamespaceToRequest enqueues the namespace of a namespaced object such as a RoleBinding or Role.
func objectNamespaceToRequest(_ context.Context, obj client.Object) []reconcile.Request {
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: obj.GetNamespace()}}}
}

// clusterRoleToNamespaces enqueues the opted-in namespaces selected by bindings that reference the ClusterRole or an
// aggregated ClusterRole it is a fragment of.
func (r *NamespaceStatusReconciler) clusterRoleToNamespaces(ctx context.Context, obj client.Object) []reconcile.Request {
	logger := log.FromContext(ctx)
	names, err := r.clusterRoleAndAggregates(ctx, obj)
	if err != nil {
		logger.Error(err, "failed to map ClusterRole to namespaces", "clusterRole", obj.GetName())
		return nil
	}
	referencing := func(bindings []authorizationv1alpha1.NamespaceBinding) []authorizationv1alpha1.NamespaceBinding {
		return slices.DeleteFunc(slices.Clone(bindings), func(b authorizationv1alpha1.NamespaceBinding) bool {
			return !slices.ContainsFunc(b.ClusterRoleRefs, func(ref string) bool { return slices.Contains(names, ref) })
		})
	}

	var bindings []authorizationv1alpha1.NamespaceBinding
	bdList := &authorizationv1alpha1.BindDefinitionList{}
	if err := r.client.List(ctx, bdList, readOnlyList); err != nil {
		logger.Error(err, "failed to map ClusterRole to namespaces", "clusterRole", obj.GetName())
		return nil
	}
	for i := range bdList.Items {
		bindings = append(bindings, referencing(bdList.Items[i].Spec.RoleBindings)...)
	}
	if r.includeRestricted {
		rbdList := &authorizationv1alpha1.RestrictedBindDefinitionList{}
		if err := r.client.List(ctx, rbdList, readOnlyList); err != nil {
			logger.Error(err, "failed to map ClusterRole to namespaces", "clusterRole", obj.GetName())
			return nil
		}
		for i := range rbdList.Items {
			bindings = append(bindings, referencing(rbdList.Items[i].Spec.RoleBindings)...)
		}
	}
	if len(bindings) == 0 {
		return nil
	}

	nsList, err := getNamespacesWithOwnerLabel(ctx, r.client)
	if err != nil {
		logger.Error(err, "failed to map ClusterRole to namespaces", "clusterRole", obj.GetName())
		return nil
	}
	return toReconcileRequests(filterNamespacesByBindings(nsList, bindings))
}

// clusterRoleAndAggregates returns the ClusterRole's name and the names of aggregated ClusterRoles selecting its labels.
// Unlabelled ClusterRoles are looked up too, because an empty selector matches them.
func (r *NamespaceStatusReconciler) clusterRoleAndAggregates(ctx context.Context, obj client.Object) ([]string, error) {
	names := []string{obj.GetName()}
	clusterRoles := &rbacv1.ClusterRoleList{}
	if err := r.client.List(ctx, clusterRoles, readOnlyList); err != nil {
		return nil, fmt.Errorf("list ClusterRoles: %w", err)
	}
	fragmentLabels := labels.Set(obj.GetLabels())
	for i := range clusterRoles.Items {
		aggregate := &clusterRoles.Items[i]
		if aggregate.AggregationRule == nil || aggregate.Name == obj.GetName() {
			continue
		}
		if slices.ContainsFunc(aggregate.AggregationRule.ClusterRoleSelectors, func(s metav1.LabelSelector) bool {
			selector, err := metav1.LabelSelectorAsSelector(&s)
			return err == nil && selector.Matches(fragmentLabels)
		}) {
			names = append(names, aggregate.Name)
		}
	}
	return names, nil
}

// bindDefinitionToNamespaces enqueues the opted-in namespaces a BindDefinition selects.
func (r *NamespaceStatusReconciler) bindDefinitionToNamespaces(ctx context.Context, obj client.Object) []reconcile.Request {
	bd, ok := obj.(*authorizationv1alpha1.BindDefinition)
	if !ok {
		return nil
	}
	nsList, err := getNamespacesWithOwnerLabel(ctx, r.client)
	if err != nil {
		log.FromContext(ctx).Error(err, "failed to map BindDefinition to namespaces", "bindDefinition", bd.Name)
		return nil
	}
	rbs := bd.Spec.RoleBindings
	// filter namespaces based on the bind definition's role bindings
	filteredNamespaces := filterNamespacesByBindings(nsList, rbs)
	return toReconcileRequests(filteredNamespaces)
}

// restrictedBindDefinitionToNamespaces enqueues the opted-in namespaces a RestrictedBindDefinition selects.
func (r *NamespaceStatusReconciler) restrictedBindDefinitionToNamespaces(ctx context.Context, obj client.Object) []reconcile.Request {
	rbd, ok := obj.(*authorizationv1alpha1.RestrictedBindDefinition)
	if !ok {
		return nil
	}
	nsList, err := getNamespacesWithOwnerLabel(ctx, r.client)
	if err != nil {
		log.FromContext(ctx).Error(err, "failed to map RestrictedBindDefinition to namespaces",
			"restrictedBindDefinition", rbd.Name)
		return nil
	}
	rbs := rbd.Spec.RoleBindings
	// filter namespaces based on the restricted bind definition's role bindings
	filteredNamespaces := filterNamespacesByBindings(nsList, rbs)
	return toReconcileRequests(filteredNamespaces)
}

// policyScopeChangedPredicate passes policy creation, deletion and spec changes, which can change appliesTo.
func policyScopeChangedPredicate() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectOld == nil || e.ObjectNew == nil {
				return true
			}
			return e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() ||
				!e.ObjectOld.GetDeletionTimestamp().Equal(e.ObjectNew.GetDeletionTimestamp())
		},
	}
}

// rbacPolicyToNamespaces enqueues the opted-in namespaces selected by RestrictedBindDefinitions referencing the policy,
// regardless of its current scope, so namespaces that just left the scope are re-evaluated too.
func (r *NamespaceStatusReconciler) rbacPolicyToNamespaces(ctx context.Context, obj client.Object) []reconcile.Request {
	logger := log.FromContext(ctx)
	rbdList := &authorizationv1alpha1.RestrictedBindDefinitionList{}
	if err := r.client.List(ctx, rbdList, readOnlyList); err != nil {
		logger.Error(err, "failed to map RBACPolicy to namespaces", "rbacPolicy", obj.GetName())
		return nil
	}
	var bindings []authorizationv1alpha1.NamespaceBinding
	for i := range rbdList.Items {
		if rbdList.Items[i].Spec.PolicyRef.Name == obj.GetName() {
			bindings = append(bindings, rbdList.Items[i].Spec.RoleBindings...)
		}
	}
	if len(bindings) == 0 {
		return nil
	}
	nsList, err := getNamespacesWithOwnerLabel(ctx, r.client)
	if err != nil {
		logger.Error(err, "failed to map RBACPolicy to namespaces", "rbacPolicy", obj.GetName())
		return nil
	}
	return toReconcileRequests(filterNamespacesByBindings(nsList, bindings))
}

// Reconcile computes the RoleBindings required in the Namespace and reports them in its status.
func (r *NamespaceStatusReconciler) Reconcile(ctx context.Context, req reconcile.Request) (result reconcile.Result, retErr error) {
	startTime := time.Now()
	logger := log.FromContext(ctx)

	if r.tracer != nil {
		var span trace.Span
		ctx, span = r.tracer.Start(ctx, "reconcile.NamespaceStatus",
			trace.WithAttributes(
				tracing.AttrController.String(metrics.ControllerNamespaceStatus),
				tracing.AttrResource.String(req.Name),
				tracing.AttrNamespace.String(req.Name),
			))
		defer func() {
			if retErr != nil {
				span.RecordError(retErr)
				span.SetStatus(codes.Error, retErr.Error())
			}
			span.End()
		}()
	}

	outcome := metrics.ResultSuccess
	defer func() {
		metrics.ReconcileDuration.WithLabelValues(metrics.ControllerNamespaceStatus).Observe(time.Since(startTime).Seconds())
		if retErr != nil {
			outcome = metrics.ResultError
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerNamespaceStatus, metrics.ErrorTypeAPI).Inc()
		}
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerNamespaceStatus, outcome).Inc()
	}()

	ns := &corev1.Namespace{}
	if err := r.client.Get(ctx, req.NamespacedName, ns); err != nil {
		outcome = metrics.ResultSkipped
		if apierrors.IsNotFound(err) {
			r.written.Delete(req.Name)
		}
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	if _, ok := ns.Labels[authorizationv1alpha1.LabelKeyOwner]; !ok {
		outcome = metrics.ResultSkipped
		return reconcile.Result{}, r.removeCondition(ctx, ns)
	}
	if conditions.IsNamespaceTerminating(ns) {
		outcome = metrics.ResultSkipped
		return reconcile.Result{}, nil
	}

	expected, failed, err := r.expectedRoleBindings(ctx, ns) // BD + RBD
	if err != nil {
		return reconcile.Result{}, err
	}
	missing, outdated, err := r.compareRoleBindings(ctx, ns.Name, expected)
	if err != nil {
		return reconcile.Result{}, err
	}
	cond := buildRoleBindingsReadyCondition(expected, missing, outdated, failed)
	changed, err := r.applyConditionIfChanged(ctx, ns, cond)
	if err != nil {
		return reconcile.Result{}, err
	}
	if changed {
		r.reportConditionChange(ctx, ns, cond, missing, outdated, failed)
	}
	logger.V(2).Info("namespace RoleBindings evaluated",
		"namespace", ns.Name, "reason", cond.Reason,
		"expectedCount", len(expected), "missingCount", len(missing),
		"outdatedCount", len(outdated), "failedCount", len(failed))

	switch {
	case len(failed) > 0:
		outcome = metrics.ResultDegraded
	case len(missing) > 0 || len(outdated) > 0:
		outcome = metrics.ResultRequeue
		return reconcile.Result{RequeueAfter: namespaceStatusPendingBackoff(ns)}, nil
	}
	return reconcile.Result{RequeueAfter: namespaceStatusResyncInterval}, nil
}

// namespaceStatusPendingBackoff doubles the recheck interval for every minute the namespace has been pending.
func namespaceStatusPendingBackoff(ns *corev1.Namespace) time.Duration {
	cond := conditions.Get(conditions.NewNamespaceWrapper(ns), authorizationv1alpha1.RoleBindingsReadyCondition)
	if cond == nil {
		return namespaceStatusPendingRequeueBase
	}
	doublings := int(max(time.Since(cond.LastTransitionTime.Time), 0) / time.Minute)
	if doublings >= 5 {
		return namespaceStatusPendingRequeueMax
	}
	return min(namespaceStatusPendingRequeueBase<<doublings, namespaceStatusPendingRequeueMax)
}

// reportConditionChange records an event on the namespace and logs which bindings or definitions are involved.
func (r *NamespaceStatusReconciler) reportConditionChange(
	ctx context.Context, ns *corev1.Namespace, cond *metav1.Condition, missing, outdated, failed []string,
) {
	eventType := corev1.EventTypeNormal
	if cond.Reason == string(authorizationv1alpha1.RoleBindingsFailedReason) {
		eventType = corev1.EventTypeWarning
	}
	if r.recorder != nil {
		r.recorder.Eventf(ns, nil, eventType, cond.Reason, authorizationv1alpha1.EventActionReconcile, "%s", cond.Message)
	}
	log.FromContext(ctx).Info("namespace RoleBindings condition changed",
		"namespace", ns.Name, "status", cond.Status, "reason", cond.Reason,
		"missingRoleBindings", summarizeNames(missing), "outdatedRoleBindings", summarizeNames(outdated),
		"failedDefinitions", summarizeNames(failed))
}

func (r *NamespaceStatusReconciler) expectedRoleBindings(ctx context.Context, ns *corev1.Namespace) (
	expected map[string][]expectedRoleBinding, failed []string, err error,
) {
	expected = map[string][]expectedRoleBinding{}

	bdList := &authorizationv1alpha1.BindDefinitionList{}
	if err := r.client.List(ctx, bdList, readOnlyList); err != nil {
		return nil, nil, fmt.Errorf("list BindDefinitions: %w", err)
	}
	for i := range bdList.Items {
		bd := &bdList.Items[i]
		if !bd.DeletionTimestamp.IsZero() {
			continue
		}
		upToDate := bd.Status.ObservedGeneration == bd.Generation
		// Status from an older generation may describe a failure the new spec already fixed; its claims stay Pending.
		// So do the claims of a retried definition: its RoleBindings may still grant access to a removed subject.
		if expandNamespaceBindings(bd, bd.Spec.TargetName, upToDate && !isRetrying(bd), bd.Spec.Subjects, bd.Spec.RoleBindings, ns, expected) &&
			upToDate && definitionNeedsIntervention(bd) {
			failed = append(failed, definitionRef(bd))
		}
	}

	if r.includeRestricted {
		rbdList := &authorizationv1alpha1.RestrictedBindDefinitionList{}
		if err := r.client.List(ctx, rbdList, readOnlyList); err != nil {
			return nil, nil, fmt.Errorf("list RestrictedBindDefinitions: %w", err)
		}
		labelGetter := newLabelGetter(r.client)
		for i := range rbdList.Items {
			rbd := &rbdList.Items[i]
			if !rbd.DeletionTimestamp.IsZero() || !namespaceBindingsSelectNamespace(rbd.Spec.RoleBindings, ns) {
				continue
			}
			definitionFailed, err := r.expandRestrictedBindDefinition(ctx, rbd, ns, labelGetter, expected)
			if err != nil {
				return nil, nil, err
			}
			if definitionFailed {
				failed = append(failed, definitionRef(rbd))
			}
		}
	}

	failed = append(failed, conflictingClaimOwners(expected)...)
	slices.Sort(failed)
	return expected, slices.Compact(failed), nil
}

// expandRestrictedBindDefinition adds the claims of a RestrictedBindDefinition selecting ns and reports whether it failed.
func (r *NamespaceStatusReconciler) expandRestrictedBindDefinition(ctx context.Context,
	rbd *authorizationv1alpha1.RestrictedBindDefinition, ns *corev1.Namespace, labelGetter *clientLabelGetter,
	expected map[string][]expectedRoleBinding,
) (bool, error) {
	rbacPolicy, governed, err := r.governingPolicy(ctx, rbd, ns, labelGetter)
	if err != nil || !governed {
		return false, err
	}
	// The policy is live here, so a missing/deleting-policy status is stale until the definition re-evaluates it.
	upToDate := rbd.Status.ObservedGeneration == rbd.Generation && !reportsPolicyUnavailable(rbd)
	if !expandNamespaceBindings(rbd, rbd.Spec.TargetName, upToDate && !isRetrying(rbd), rbd.Spec.Subjects, rbd.Spec.RoleBindings, ns, expected) ||
		!upToDate {
		return false, nil
	}
	if definitionNeedsIntervention(rbd) {
		return true, nil
	}
	if len(rbd.Status.PolicyViolations) == 0 {
		return false, nil
	}
	// ObservedGeneration does not cover policy edits, so violations count only while the live policy still has them.
	violations := policy.EvaluateBindDefinition(ctx, rbacPolicy, rbd, labelGetter)
	if err := labelGetter.Err(); err != nil {
		return false, fmt.Errorf("evaluate RBACPolicy %s: %w", rbacPolicy.Name, err)
	}
	return len(violations) > 0, nil
}

// governingPolicy returns the live RBACPolicy of the definition and whether its appliesTo scope covers the namespace,
// which keeps tenants from affecting namespaces outside it. A RestrictedBindDefinition without a live policy creates
// no bindings, so it governs nothing.
func (r *NamespaceStatusReconciler) governingPolicy(ctx context.Context,
	rbd *authorizationv1alpha1.RestrictedBindDefinition, ns *corev1.Namespace, labelGetter *clientLabelGetter,
) (*authorizationv1alpha1.RBACPolicy, bool, error) {
	rbacPolicy := &authorizationv1alpha1.RBACPolicy{}
	if err := r.client.Get(ctx, types.NamespacedName{Name: rbd.Spec.PolicyRef.Name}, rbacPolicy); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("get RBACPolicy %s: %w", rbd.Spec.PolicyRef.Name, err)
	}
	if !rbacPolicy.DeletionTimestamp.IsZero() {
		return nil, false, nil
	}
	governed := policy.NamespaceInScope(ctx, rbacPolicy.Spec.AppliesTo, ns.Name, labelGetter)
	if err := labelGetter.Err(); err != nil {
		return nil, false, fmt.Errorf("evaluate RBACPolicy %s scope: %w", rbacPolicy.Name, err)
	}
	return rbacPolicy, governed, nil
}

func reportsPolicyUnavailable(rbd *authorizationv1alpha1.RestrictedBindDefinition) bool {
	compliant := conditions.Get(rbd, authorizationv1alpha1.PolicyCompliantCondition)
	return compliant != nil && compliant.Status == metav1.ConditionFalse &&
		(compliant.Reason == string(authorizationv1alpha1.PolicyCompliantReasonPolicyNotFound) ||
			compliant.Reason == string(authorizationv1alpha1.PolicyCompliantReasonPolicyDeleting))
}

// conflictingClaimOwners returns the definitions that claim one RoleBinding name with different owners or roles;
// e.g. targets "team-edit" with role "view" and "team" with role "edit-view" both generate "team-edit-view-binding".
func conflictingClaimOwners(expected map[string][]expectedRoleBinding) []string {
	var owners []string
	for _, claims := range expected {
		if !slices.ContainsFunc(claims[1:], func(c expectedRoleBinding) bool { return !c.sameClaim(claims[0]) }) {
			continue
		}
		for _, c := range claims {
			owners = append(owners, definitionRef(c.Owner))
		}
	}
	return owners
}

// definitionRef names a definition by kind; both kinds are cluster-scoped and may share a name.
func definitionRef(owner client.Object) string {
	if _, ok := owner.(*authorizationv1alpha1.RestrictedBindDefinition); ok {
		return authorizationv1alpha1.RestrictedBindDefinitionKind + "/" + owner.GetName()
	}
	return authorizationv1alpha1.BindDefinitionKind + "/" + owner.GetName()
}

// definitionNeedsIntervention reports a stall that does not resolve on its own. StalledReasonMissingRoleRefs does; only
// a status from an earlier version has it, until the BindDefinition is reconciled again.
func definitionNeedsIntervention(def conditions.Getter) bool {
	stalled := conditions.Get(def, conditions.StalledConditionType)
	return stalled != nil && stalled.Status == metav1.ConditionTrue &&
		stalled.Reason != string(authorizationv1alpha1.StalledReasonMissingRoleRefs)
}

// compareRoleBindings returns the names of the expected RoleBindings that are not ready and of the outdated ones:
// RoleBindings of a definition that no definition requires any more, which grant access until they are removed.
func (r *NamespaceStatusReconciler) compareRoleBindings(
	ctx context.Context, nsName string, expected map[string][]expectedRoleBinding,
) (missing, outdated []string, err error) {
	rbList := &rbacv1.RoleBindingList{}
	if err := r.client.List(ctx, rbList, client.InNamespace(nsName)); err != nil {
		return nil, nil, fmt.Errorf("list RoleBindings in %s: %w", nsName, err)
	}
	existing := make(map[string]*rbacv1.RoleBinding, len(rbList.Items))
	for i := range rbList.Items {
		rb := &rbList.Items[i]
		existing[rb.Name] = rb
		if _, ok := expected[rb.Name]; !ok && r.managesRoleBinding(rb) {
			outdated = append(outdated, rb.Name)
		}
	}

	for name, claims := range expected {
		rb, ok := existing[name]
		if !ok || slices.ContainsFunc(claims, func(c expectedRoleBinding) bool { return !roleBindingSatisfies(rb, c) }) {
			missing = append(missing, name)
			continue
		}
		// A binding to a role that does not exist or has no rules yet grants nothing, so it is not ready yet.
		roleReady, err := r.roleReady(ctx, nsName, claims[0].RoleRef)
		if err != nil {
			return nil, nil, err
		}
		if !roleReady {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	slices.Sort(outdated)
	return missing, outdated, nil
}

// managesRoleBinding reports whether a definition this controller evaluates owns the RoleBinding.
func (r *NamespaceStatusReconciler) managesRoleBinding(rb *rbacv1.RoleBinding) bool {
	return isControlledByBindDefinitionKind(rb) &&
		(r.includeRestricted || metav1.GetControllerOf(rb).Kind == authorizationv1alpha1.BindDefinitionKind)
}

func (r *NamespaceStatusReconciler) roleReady(ctx context.Context, nsName string, roleRef rbacv1.RoleRef) (bool, error) {
	var (
		obj client.Object
		key = types.NamespacedName{Name: roleRef.Name}
	)
	switch roleRef.Kind {
	case "ClusterRole":
		obj = &rbacv1.ClusterRole{}
	case "Role":
		obj = &rbacv1.Role{}
		key.Namespace = nsName
	default:
		return false, nil
	}
	if err := r.client.Get(ctx, key, obj); err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("get %s %s: %w", roleRef.Kind, key, err)
	}
	if clusterRole, ok := obj.(*rbacv1.ClusterRole); ok {
		return r.aggregationCaughtUp(ctx, clusterRole)
	}
	return true, nil
}

// aggregationCaughtUp reports false while kube-controller-manager has not yet copied fragment rules into an
// aggregated ClusterRole that still has none, e.g. one a RoleDefinition with aggregateFrom just created.
func (r *NamespaceStatusReconciler) aggregationCaughtUp(ctx context.Context, clusterRole *rbacv1.ClusterRole) (bool, error) {
	if clusterRole.AggregationRule == nil || len(clusterRole.Rules) > 0 {
		return true, nil
	}
	for i := range clusterRole.AggregationRule.ClusterRoleSelectors {
		selector, err := metav1.LabelSelectorAsSelector(&clusterRole.AggregationRule.ClusterRoleSelectors[i])
		if err != nil {
			continue
		}
		fragments := &rbacv1.ClusterRoleList{}
		if err := r.client.List(ctx, fragments, client.MatchingLabelsSelector{Selector: selector}); err != nil {
			return false, fmt.Errorf("list aggregation fragments of ClusterRole %s: %w", clusterRole.Name, err)
		}
		if slices.ContainsFunc(fragments.Items, func(f rbacv1.ClusterRole) bool {
			return f.Name != clusterRole.Name && len(f.Rules) > 0
		}) {
			return false, nil
		}
	}
	return true, nil
}

func (r *NamespaceStatusReconciler) applyConditionIfChanged(ctx context.Context, ns *corev1.Namespace, cond *metav1.Condition) (bool, error) {
	nsSetter := conditions.NewNamespaceWrapper(ns)
	desired := writtenCondition{status: cond.Status, reason: cond.Reason, message: cond.Message}
	// The cache can still show the condition from before this process's last write, e.g. Reconciled while Pending
	// was written moments ago; skip only when the cache and the last write both match.
	last, wrote := r.written.Load(ns.Name)
	if current := conditions.Get(nsSetter, authorizationv1alpha1.RoleBindingsReadyCondition); current != nil &&
		(writtenCondition{status: current.Status, reason: current.Reason, message: current.Message}) == desired &&
		(!wrote || last.(writtenCondition) == desired) {
		return false, nil
	}
	conditions.Set(nsSetter, cond)
	if wrote && last.(writtenCondition) != desired {
		// Set kept the transition time of the stale cached condition, but the condition changes now.
		for i := range ns.Status.Conditions {
			if string(ns.Status.Conditions[i].Type) == cond.Type {
				ns.Status.Conditions[i].LastTransitionTime = metav1.NewTime(time.Now().UTC().Truncate(time.Second))
			}
		}
	}

	condAC := extractNamespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
	if condAC == nil {
		return false, nil
	}
	ac := corev1ac.Namespace(ns.Name).WithStatus(corev1ac.NamespaceStatus().WithConditions(condAC))
	if err := libraryssa.ApplyStatus(ctx, r.client, ac, namespaceStatusFieldOwner); err != nil {
		return false, fmt.Errorf("apply Namespace %s status: %w", ns.Name, err)
	}
	r.written.Store(ns.Name, desired)
	return true, nil
}

// removeCondition deletes the condition with a JSON patch; an empty SSA apply would keep it while another manager co-owns it.
func (r *NamespaceStatusReconciler) removeCondition(ctx context.Context, ns *corev1.Namespace) error {
	idx := roleBindingsReadyIndex(ns)
	if _, wrote := r.written.Load(ns.Name); idx < 0 && wrote {
		// The cache may not show this process's last write yet, and that write triggers no further event, so only the
		// API server can tell whether the condition exists. The entry stays until then, so this costs one read.
		live := &corev1.Namespace{}
		if err := r.reader.Get(ctx, client.ObjectKeyFromObject(ns), live); err != nil {
			if apierrors.IsNotFound(err) {
				return nil // the delete event drops the entry
			}
			return fmt.Errorf("read Namespace %s before the condition removal: %w", ns.Name, err)
		}
		if _, ok := live.Labels[authorizationv1alpha1.LabelKeyOwner]; ok {
			return nil // opted in again; the event of that label change re-evaluates the namespace
		}
		ns, idx = live, roleBindingsReadyIndex(live)
	}
	if idx < 0 {
		r.written.Delete(ns.Name)
		return nil
	}
	// Without the resourceVersion test, a namespace that is opted in again right now would lose its condition.
	patch, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/resourceVersion", "value": ns.ResourceVersion},
		{"op": "test", "path": fmt.Sprintf("/status/conditions/%d/type", idx), "value": authorizationv1alpha1.RoleBindingsReadyCondition},
		{"op": "remove", "path": fmt.Sprintf("/status/conditions/%d", idx)},
	})
	if err != nil {
		return fmt.Errorf("build condition removal patch for Namespace %s: %w", ns.Name, err)
	}
	if err := r.client.Status().Patch(ctx, ns, client.RawPatch(types.JSONPatchType, patch)); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("remove condition from Namespace %s: %w", ns.Name, err)
	}
	r.written.Delete(ns.Name)
	log.FromContext(ctx).Info("namespace RoleBindings condition removed", "namespace", ns.Name)
	return nil
}

// roleBindingsReadyIndex returns the position of the condition in the namespace's status, or -1.
func roleBindingsReadyIndex(ns *corev1.Namespace) int {
	return slices.IndexFunc(ns.Status.Conditions, func(c corev1.NamespaceCondition) bool {
		return string(c.Type) == string(authorizationv1alpha1.RoleBindingsReadyCondition)
	})
}

// buildRoleBindingsReadyCondition evaluates Failed, Pending, NotRequired and Reconciled in that order.
// Messages carry counts only; names are logged because tenants choose restricted definition names.
func buildRoleBindingsReadyCondition(expected map[string][]expectedRoleBinding, missing, outdated, failed []string) *metav1.Condition {
	cond := &metav1.Condition{
		Type:   string(authorizationv1alpha1.RoleBindingsReadyCondition),
		Status: metav1.ConditionFalse,
	}
	switch {
	case len(failed) > 0:
		cond.Reason = string(authorizationv1alpha1.RoleBindingsFailedReason)
		cond.Message = fmt.Sprintf(string(authorizationv1alpha1.RoleBindingsFailedMessage), len(failed))
	case len(missing) > 0:
		cond.Reason = string(authorizationv1alpha1.RoleBindingsPendingReason)
		cond.Message = fmt.Sprintf(string(authorizationv1alpha1.RoleBindingsPendingMessage), len(missing), len(expected))
	case len(outdated) > 0:
		cond.Reason = string(authorizationv1alpha1.RoleBindingsPendingReason)
		cond.Message = fmt.Sprintf(string(authorizationv1alpha1.RoleBindingsRemovalPendingMessage), len(outdated))
	case len(expected) == 0:
		cond.Status = metav1.ConditionTrue
		cond.Reason = string(authorizationv1alpha1.RoleBindingsNotRequiredReason)
		cond.Message = string(authorizationv1alpha1.RoleBindingsNotRequiredMessage)
	default:
		cond.Status = metav1.ConditionTrue
		cond.Reason = string(authorizationv1alpha1.RoleBindingsReconciledReason)
		cond.Message = string(authorizationv1alpha1.RoleBindingsReconciledMessage)
	}
	return cond
}

func summarizeNames(names []string) string {
	sorted := slices.Sorted(slices.Values(names))
	if len(sorted) <= maxNamesInNamespaceStatusLog {
		return strings.Join(sorted, ", ")
	}
	return fmt.Sprintf("%s, ... +%d more",
		strings.Join(sorted[:maxNamesInNamespaceStatusLog], ", "),
		len(sorted)-maxNamesInNamespaceStatusLog)
}

// compiledNamespaceBinding holds the parsed targeting of a NamespaceBinding, mirroring the controllers' resolve logic.
type compiledNamespaceBinding struct {
	namespace string
	selectors []labels.Selector
}

// compileNamespaceBinding parses a binding once; bindings without role refs select nothing.
// Invalid selectors are skipped individually, so a valid match still claims the namespace and the definition's stall counts.
func compileNamespaceBinding(b authorizationv1alpha1.NamespaceBinding) (compiledNamespaceBinding, bool) {
	if len(b.ClusterRoleRefs) == 0 && len(b.RoleRefs) == 0 {
		return compiledNamespaceBinding{}, false
	}
	if b.Namespace != "" {
		return compiledNamespaceBinding{namespace: b.Namespace}, true
	}
	selectors := make([]labels.Selector, 0, len(b.NamespaceSelector))
	for i := range b.NamespaceSelector {
		if selector, err := metav1.LabelSelectorAsSelector(&b.NamespaceSelector[i]); err == nil {
			selectors = append(selectors, selector)
		}
	}
	return compiledNamespaceBinding{selectors: selectors}, true
}

func (c compiledNamespaceBinding) selects(ns *corev1.Namespace) bool {
	if c.namespace != "" {
		return c.namespace == ns.Name
	}
	set := labels.Set(ns.Labels)
	return slices.ContainsFunc(c.selectors, func(s labels.Selector) bool { return s.Matches(set) })
}

func compileNamespaceBindings(bindings []authorizationv1alpha1.NamespaceBinding) []compiledNamespaceBinding {
	compiled := make([]compiledNamespaceBinding, 0, len(bindings))
	for _, b := range bindings {
		if c, ok := compileNamespaceBinding(b); ok {
			compiled = append(compiled, c)
		}
	}
	return compiled
}

// namespaceBindingsSelectNamespace reports whether any binding currently targets ns.
func namespaceBindingsSelectNamespace(bindings []authorizationv1alpha1.NamespaceBinding, ns *corev1.Namespace) bool {
	return slices.ContainsFunc(compileNamespaceBindings(bindings), func(c compiledNamespaceBinding) bool { return c.selects(ns) })
}

// getNamespacesWithOwnerLabel returns a list of namespaces that have the t-caas.telekom.com/owner label set.
func getNamespacesWithOwnerLabel(ctx context.Context, c client.Client) (*corev1.NamespaceList, error) {
	nsList := &corev1.NamespaceList{}
	if err := c.List(ctx, nsList, client.HasLabels{authorizationv1alpha1.LabelKeyOwner}); err != nil {
		return nil, fmt.Errorf("list namespaces with owner label: %w", err)
	}
	return nsList, nil
}

// filterNamespacesByBindings returns a list of namespaces that are selected by at least one of the given bindings.
func filterNamespacesByBindings(nsList *corev1.NamespaceList, bindings []authorizationv1alpha1.NamespaceBinding) *corev1.NamespaceList {
	compiled := compileNamespaceBindings(bindings)
	var filtered corev1.NamespaceList
	for i := range nsList.Items {
		ns := &nsList.Items[i]
		if slices.ContainsFunc(compiled, func(c compiledNamespaceBinding) bool { return c.selects(ns) }) {
			filtered.Items = append(filtered.Items, *ns)
		}
	}
	return &filtered
}

// toReconcileRequests converts a list of namespaces into a list of reconcile requests for their status.
func toReconcileRequests(nsList *corev1.NamespaceList) []reconcile.Request {
	reqs := make([]reconcile.Request, 0, len(nsList.Items))
	for i := range nsList.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: nsList.Items[i].Name}})
	}
	return reqs
}

// expectedRoleBinding is one definition's claim on a RoleBinding the operator must create in a namespace.
type expectedRoleBinding struct {
	Name          string
	RoleRef       rbacv1.RoleRef
	Owner         client.Object // *BindDefinition or *RestrictedBindDefinition
	OwnerUpToDate bool          // owner has reconciled its current generation without an error
	Subjects      []rbacv1.Subject
}

func (e expectedRoleBinding) sameClaim(o expectedRoleBinding) bool {
	return e.Owner.GetUID() == o.Owner.GetUID() && e.Owner.GetName() == o.Owner.GetName() &&
		e.Owner.GetNamespace() == o.Owner.GetNamespace() && e.RoleRef == o.RoleRef
}

// expandNamespaceBindings adds the RoleBinding claims that bindings produce in ns and reports whether any were added.
func expandNamespaceBindings(owner client.Object, targetName string, upToDate bool, subjects []rbacv1.Subject,
	bindings []authorizationv1alpha1.NamespaceBinding, ns *corev1.Namespace,
	out map[string][]expectedRoleBinding,
) bool {
	added := false
	add := func(kind, ref string) {
		name := helpers.BuildBindingName(targetName, ref)
		claim := expectedRoleBinding{
			Name:          name,
			RoleRef:       rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: ref},
			Owner:         owner,
			OwnerUpToDate: upToDate,
			Subjects:      subjects,
		}
		if !slices.ContainsFunc(out[name], claim.sameClaim) {
			out[name] = append(out[name], claim)
		}
		added = true
	}
	for _, b := range bindings {
		if c, ok := compileNamespaceBinding(b); !ok || !c.selects(ns) {
			continue
		}
		for _, ref := range b.ClusterRoleRefs {
			add("ClusterRole", ref)
		}
		for _, ref := range b.RoleRefs {
			add("Role", ref)
		}
	}
	return added
}

func roleBindingSatisfies(rb *rbacv1.RoleBinding, exp expectedRoleBinding) bool {
	return rb.DeletionTimestamp.IsZero() &&
		rb.RoleRef == exp.RoleRef && // immutable; controller recreates the binding on change
		hasControllerOwnerRef(rb, exp.Owner) && // same-name binding created by someone else doesn't count
		exp.OwnerUpToDate && // owner has applied its current spec
		hasSubjects(rb.Subjects, exp.Subjects)
}

// hasSubjects reports whether every required subject is bound; RestrictedBindDefinitions leave out skipped ServiceAccounts.
func hasSubjects(bound, required []rbacv1.Subject) bool {
	keys := make(map[string]struct{}, len(bound))
	for _, s := range bound {
		keys[pkgssa.SubjectKey(s.Kind, s.APIGroup, s.Name, s.Namespace)] = struct{}{}
	}
	return !slices.ContainsFunc(required, func(s rbacv1.Subject) bool {
		_, ok := keys[pkgssa.SubjectKey(s.Kind, s.APIGroup, s.Name, s.Namespace)]
		return !ok
	})
}
