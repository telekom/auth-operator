// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	librarypatch "github.com/telekom/t-caas-go-library/pkg/patch"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/ssa"
	"github.com/telekom/auth-operator/pkg/capabilities"
	conditions "github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/discovery"
	"github.com/telekom/auth-operator/pkg/helpers"
	"github.com/telekom/auth-operator/pkg/indexer"
	"github.com/telekom/auth-operator/pkg/metrics"
	"github.com/telekom/auth-operator/pkg/policy"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
	"github.com/telekom/auth-operator/pkg/tracing"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=restrictedroledefinitions,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=restrictedroledefinitions/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=restrictedroledefinitions/finalizers,verbs=update
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=rbacpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=get;list;watch;create;patch;delete;escalate;bind
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles,verbs=get;list;watch;create;patch;delete;escalate;bind
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch;update
// +kubebuilder:rbac:groups="events.k8s.io",resources=events,verbs=create;patch;update

// RestrictedRoleDefinitionReconciler reconciles a RestrictedRoleDefinition object.
type RestrictedRoleDefinitionReconciler struct {
	client          client.Client
	reader          client.Reader
	scheme          *runtime.Scheme
	recorder        events.EventRecorder
	resourceTracker *discovery.ResourceTracker
	trackerEvents   chan event.TypedGenericEvent[client.Object]
	tracer          trace.Tracer

	restConfig                *rest.Config
	impersonatedClientFactory impersonatedClientFactory
	impersonatedClientCache   *impersonatedClientCache

	// capabilityDetector probes the API server for constrained impersonation
	// support so an inert grant is surfaced rather than silently reported as
	// reconciled. Optional: when nil the condition is set to Unknown.
	capabilityDetector capabilityDetector
}

// setCapabilityDetector implements capabilityDetectorSetter.
func (r *RestrictedRoleDefinitionReconciler) setCapabilityDetector(d capabilityDetector) {
	r.capabilityDetector = d
}

// setTracer implements tracerSetter.
func (r *RestrictedRoleDefinitionReconciler) setTracer(t trace.Tracer) { r.tracer = t }

// NewRestrictedRoleDefinitionReconciler creates a new RestrictedRoleDefinition reconciler.
func NewRestrictedRoleDefinitionReconciler(
	cachedClient client.Client,
	scheme *runtime.Scheme,
	recorder events.EventRecorder,
	resourceTracker *discovery.ResourceTracker,
	opts ...ReconcilerOption,
) (*RestrictedRoleDefinitionReconciler, error) {
	if resourceTracker == nil {
		return nil, fmt.Errorf("resourceTracker cannot be nil")
	}
	trackerEvents := make(chan event.TypedGenericEvent[client.Object], 100)
	trackerCallback := func() error {
		return notifyDiscoveryChange(trackerEvents)
	}
	resourceTracker.AddSignalFunc(trackerCallback)

	r := &RestrictedRoleDefinitionReconciler{
		client:                    cachedClient,
		reader:                    cachedClient,
		scheme:                    scheme,
		recorder:                  recorder,
		resourceTracker:           resourceTracker,
		trackerEvents:             trackerEvents,
		impersonatedClientFactory: newImpersonatedClient,
		impersonatedClientCache:   newImpersonatedClientCache(),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *RestrictedRoleDefinitionReconciler) SetupWithManager(mgr ctrl.Manager, concurrency int) error {
	if r.restConfig == nil {
		r.restConfig = mgr.GetConfig()
	}
	if r.reader == nil || r.reader == r.client {
		r.reader = mgr.GetAPIReader()
	}

	trackerChannel := source.Channel(r.trackerEvents, handler.EnqueueRequestsFromMapFunc(r.queueAll()))

	return ctrl.NewControllerManagedBy(mgr).
		For(&authorizationv1alpha1.RestrictedRoleDefinition{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&rbacv1.ClusterRole{}).
		Owns(&rbacv1.Role{}).
		// Re-reconcile when the referenced RBACPolicy changes.
		Watches(&authorizationv1alpha1.RBACPolicy{},
			handler.EnqueueRequestsFromMapFunc(r.policyToRestrictedRoleDefinitions),
		).
		// Re-reconcile namespaced Role targets when namespace labels or phase
		// change. Policy appliesTo namespace selectors are evaluated against
		// spec.targetNamespace.
		Watches(&corev1.Namespace{},
			handler.EnqueueRequestsFromMapFunc(r.namespaceToRestrictedRoleDefinitions),
			builder.WithPredicates(namespaceLabelOrPhaseChangePredicate()),
		).
		WatchesRawSource(trackerChannel).
		WithOptions(controller.TypedOptions[reconcile.Request]{MaxConcurrentReconciles: concurrency}).
		Complete(r)
}

func (r *RestrictedRoleDefinitionReconciler) ownershipReader() client.Reader {
	if r.reader != nil {
		return r.reader
	}
	return r.client
}

func (r *RestrictedRoleDefinitionReconciler) rrdResolveApplyClient(
	rbacPolicy *authorizationv1alpha1.RBACPolicy,
) (client.Client, string, error) {
	return resolvePolicyApplyClient(
		r.client,
		r.scheme,
		r.restConfig,
		rbacPolicy,
		r.impersonatedClientFactory,
		r.impersonatedClientCache,
	)
}

//nolint:dupl // Both controllers share this common evaluation structure
func (r *RestrictedRoleDefinitionReconciler) rrdEvaluatePolicy(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
	rbacPolicy *authorizationv1alpha1.RBACPolicy,
) (result ctrl.Result, handled bool, retErr error) {
	cfg := r.rrdPolicyLifecycleConfig(rrd)
	violations, handled, err := evaluateRestrictedPolicy(ctx, cfg, rrd, rbacPolicy)
	if err != nil || !handled {
		return ctrl.Result{}, handled, err
	}

	result, err = handlePolicyViolations(ctx, rrd, rrd.Generation, violations, r.recorder, rrd, ViolationHandlerConfig{
		ControllerLabel: metrics.ControllerRestrictedRoleDefinition,
		ResourceKind:    "RestrictedRoleDefinition",
		Deprovision:     cfg.Deprovision,
		MarkStalled:     cfg.MarkStalled,
		SetReconciled:   func(v bool) { rrd.Status.RoleReconciled = v },
		ApplyStatus:     func(ctx context.Context) error { return ssa.ApplyRestrictedRoleDefinitionStatus(ctx, r.client, rrd) },
	})
	return result, true, err
}

func (r *RestrictedRoleDefinitionReconciler) rrdPolicyLifecycleConfig(rrd *authorizationv1alpha1.RestrictedRoleDefinition) restrictedPolicyLifecycleConfig {
	return restrictedPolicyLifecycleConfig{
		ResourceName:    rrd.Name,
		ResourceKind:    "RestrictedRoleDefinition",
		PolicyRefName:   rrd.Spec.PolicyRef.Name,
		ControllerLabel: metrics.ControllerRestrictedRoleDefinition,
		Recorder:        r.recorder,
		Evaluate: func(ctx context.Context, p *authorizationv1alpha1.RBACPolicy) ([]policy.Violation, error) {
			labelGetter := newLabelGetter(r.ownershipReader())
			violations := policy.EvaluateRoleDefinitionWithLabels(ctx, p, rrd, labelGetter)
			return violations, labelGetter.Err()
		},
		Deprovision: func(ctx context.Context) error {
			return r.rrdDeprovision(ctx, rrd, r.client)
		},
		MarkStalled: func(ctx context.Context, err error) { r.rrdMarkStalled(ctx, rrd, err) },
		ApplyStatusAndMarkStalled: func(ctx context.Context, msg string) error {
			return r.rrdApplyStatusAndMarkStalled(ctx, rrd, msg)
		},
		SetPolicyViolations: func(v []string) { rrd.Status.PolicyViolations = v },
		MarkPolicyCompliantFalse: func(reason authorizationv1alpha1.AuthZConditionReason, message authorizationv1alpha1.AuthZConditionMessage, arg string) {
			conditions.MarkFalse(rrd, authorizationv1alpha1.PolicyCompliantCondition, rrd.Generation, reason, message, arg)
		},
	}
}

// queueAll enqueues all RestrictedRoleDefinitions for reconciliation.
func (r *RestrictedRoleDefinitionReconciler) queueAll() handler.MapFunc {
	return func(ctx context.Context, _ client.Object) []reconcile.Request {
		logger := log.FromContext(ctx)
		list := &authorizationv1alpha1.RestrictedRoleDefinitionList{}
		listCtx, cancel := context.WithTimeout(ctx, queueAllTimeout)
		defer cancel()
		if err := r.client.List(listCtx, list); err != nil {
			logger.Error(err, "failed to list RestrictedRoleDefinitions")
			return nil
		}
		requests := make([]reconcile.Request, len(list.Items))
		for i, item := range list.Items {
			requests[i] = reconcile.Request{NamespacedName: types.NamespacedName{Name: item.Name}}
		}
		return requests
	}
}

// policyToRestrictedRoleDefinitions maps an RBACPolicy event to reconcile requests
// for all RestrictedRoleDefinitions referencing that policy.
func (r *RestrictedRoleDefinitionReconciler) policyToRestrictedRoleDefinitions(ctx context.Context, obj client.Object) []reconcile.Request {
	list := &authorizationv1alpha1.RestrictedRoleDefinitionList{}
	return mapPolicyToRestrictedRequests(
		ctx, r.client, obj, list,
		indexer.RestrictedRoleDefinitionPolicyRefField,
		"RestrictedRoleDefinition",
		func() []client.Object {
			objs := make([]client.Object, len(list.Items))
			for i := range list.Items {
				objs[i] = &list.Items[i]
			}
			return objs
		},
		func(obj client.Object) string {
			return obj.(*authorizationv1alpha1.RestrictedRoleDefinition).Spec.PolicyRef.Name
		},
	)
}

// namespaceToRestrictedRoleDefinitions maps a Namespace event to namespaced
// RestrictedRoleDefinitions that target the changed namespace.
func (r *RestrictedRoleDefinitionReconciler) namespaceToRestrictedRoleDefinitions(ctx context.Context, obj client.Object) []reconcile.Request {
	logger := log.FromContext(ctx)
	namespace, ok := obj.(*corev1.Namespace)
	if !ok {
		logger.Error(fmt.Errorf("unexpected type"), "Expected *Namespace", "got", fmt.Sprintf("%T", obj))
		return nil
	}

	list := &authorizationv1alpha1.RestrictedRoleDefinitionList{}
	listCtx, cancel := context.WithTimeout(ctx, queueAllTimeout)
	defer cancel()
	if err := r.client.List(listCtx, list,
		client.MatchingFields{indexer.RestrictedRoleDefinitionTargetNamespaceField: namespace.Name}); err != nil {
		if !helpers.IsMissingFieldIndexError(err) {
			logger.Error(err, "failed to list RestrictedRoleDefinitions by target namespace", "namespace", namespace.Name)
			return nil
		}
		logger.V(2).Info("targetNamespace field index unavailable, falling back to full RestrictedRoleDefinition scan", "namespace", namespace.Name)
		if listErr := r.client.List(listCtx, list); listErr != nil {
			logger.Error(listErr, "failed to list RestrictedRoleDefinitions for namespace", "namespace", namespace.Name)
			return nil
		}
	}

	requests := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		rrd := &list.Items[i]
		if rrd.Spec.TargetRole != authorizationv1alpha1.DefinitionNamespacedRole ||
			rrd.Spec.TargetNamespace != namespace.Name {
			continue
		}
		requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{Name: rrd.Name}})
	}
	return requests
}

// Reconcile handles the reconciliation loop for RestrictedRoleDefinition resources.
func (r *RestrictedRoleDefinitionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, retErr error) {
	startTime := time.Now()
	logger := log.FromContext(ctx)

	if r.tracer != nil {
		var span trace.Span
		ctx, span = r.tracer.Start(ctx, "reconcile.RestrictedRoleDefinition",
			trace.WithAttributes(
				tracing.AttrController.String("RestrictedRoleDefinition"),
				tracing.AttrResource.String(req.Name),
				tracing.AttrNamespace.String(req.Namespace),
			))
		defer func() {
			if retErr != nil {
				span.RecordError(errors.New("restricted role definition reconciliation failed"))
				span.SetStatus(codes.Error, "restricted role definition reconciliation failed")
			}
			span.End()
		}()
	}

	logger.V(1).Info("=== Reconcile START ===", "restrictedRoleDefinition", req.Name)

	defer func() {
		duration := time.Since(startTime)
		metrics.ReconcileDuration.WithLabelValues(metrics.ControllerRestrictedRoleDefinition).Observe(duration.Seconds())
		logger.V(1).Info("=== Reconcile END ===", "restrictedRoleDefinition", req.Name, "duration", duration.String())
	}()

	// Step 1: Fetch the RestrictedRoleDefinition.
	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{}
	if err := r.client.Get(ctx, req.NamespacedName, rrd); err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(1).Info("RestrictedRoleDefinition not found (deleted), skipping", "name", req.Name)
			metrics.DeletePolicyViolationContribution(metrics.ControllerRestrictedRoleDefinition, req.Name)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultSkipped).Inc()
			return ctrl.Result{}, nil
		}
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("fetch RestrictedRoleDefinition %s: %w", req.Name, err)
	}

	// Step 2: Handle deletion.
	if !rrd.DeletionTimestamp.IsZero() {
		if err := r.rrdHandleDeletion(ctx, rrd); err != nil {
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeAPI).Inc()
			return ctrl.Result{}, err
		}
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultFinalized).Inc()
		return ctrl.Result{}, nil
	}

	// Step 3: Initialize status.
	conditions.MarkReconciling(rrd, rrd.Generation,
		authorizationv1alpha1.ReconcilingReasonProgressing, authorizationv1alpha1.ReconcilingMessageProgressing)
	rrd.Status.ObservedGeneration = rrd.Generation

	// Step 4: Ensure finalizer.
	if !controllerutil.ContainsFinalizer(rrd, authorizationv1alpha1.RestrictedRoleDefinitionFinalizer) {
		if _, err := librarypatch.EnsureFinalizer(ctx, r.client, rrd, authorizationv1alpha1.RestrictedRoleDefinitionFinalizer); err != nil {
			if apierrors.IsConflict(err) {
				logger.V(1).Info("conflict adding finalizer, requeuing", "name", rrd.Name)
				return ctrl.Result{Requeue: true}, nil //nolint:staticcheck // SA1019: keep rate-limited backoff on finalizer conflicts; RequeueAfter is a fixed delay
			}
			r.rrdMarkStalled(ctx, rrd, err)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeAPI).Inc()
			return ctrl.Result{}, fmt.Errorf("add finalizer to RestrictedRoleDefinition %s: %w", rrd.Name, err)
		}
	}

	// Step 5: Fetch referenced RBACPolicy.
	rbacPolicy := &authorizationv1alpha1.RBACPolicy{}
	if err := r.ownershipReader().Get(ctx, types.NamespacedName{Name: rrd.Spec.PolicyRef.Name}, rbacPolicy); err != nil {
		if apierrors.IsNotFound(err) {
			return r.rrdHandleMissingPolicy(ctx, rrd)
		}
		r.rrdMarkStalled(ctx, rrd, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("fetch RBACPolicy %s: %w", rrd.Spec.PolicyRef.Name, err)
	}
	if rbacPolicy.GetDeletionTimestamp() != nil {
		return r.rrdHandleDeletingPolicy(ctx, rrd)
	}

	// Step 6: Evaluate policy compliance.
	if result, handled, err := r.rrdEvaluatePolicy(ctx, rrd, rbacPolicy); handled {
		return result, err
	}

	// Policy compliant.
	markPolicyCompliant(rrd, rrd.Generation, r.recorder, rrd, rbacPolicy.Name, metrics.ControllerRestrictedRoleDefinition)
	rrd.Status.PolicyViolations = nil

	// Step 7: Discover and filter API resources.
	finalRules, requeue, err := r.rrdDiscoverAndFilter(ctx, rrd)
	if err != nil {
		if deprovisionErr := r.rrdDeprovision(ctx, rrd, r.client); deprovisionErr != nil {
			err = errors.Join(err, fmt.Errorf("deprovision after role discovery failure: %w", deprovisionErr))
		}
		markPolicyEvaluationError(rrd, rrd.Generation, err)
		r.rrdMarkStalled(ctx, rrd, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, err
	}
	if requeue {
		if err := ssa.ApplyRestrictedRoleDefinitionStatus(ctx, r.client, rrd); err != nil {
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeAPI).Inc()
			return ctrl.Result{}, fmt.Errorf("apply status before requeue for RestrictedRoleDefinition %s: %w", rrd.Name, err)
		}
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultRequeue).Inc()
		return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}

	// Step 7.4: Append the typed constrained-impersonation grant, if any. This runs
	// after policy evaluation so a non-compliant grant never reaches the cluster, and
	// before the MaxRulesPerRole check so generated impersonation rules count towards
	// the policy's rule budget.
	finalRules, err = appendConstrainedImpersonationRules(rrd.Spec.ConstrainedImpersonation, finalRules)
	if err != nil {
		r.rrdMarkStalled(ctx, rrd, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeValidation).Inc()
		return ctrl.Result{}, err
	}
	r.rrdRecordConstrainedImpersonationState(ctx, rrd)

	// Step 7.5: Check MaxRulesPerRole (requires generated rule count).
	if v := policy.CheckMaxRulesPerRole(rbacPolicy.Spec.RoleLimits, len(finalRules)); v != nil {
		rrd.Status.PolicyViolations = []string{v.String()}
		result, err := handlePolicyViolations(ctx, rrd, rrd.Generation, []policy.Violation{*v}, r.recorder, rrd, ViolationHandlerConfig{
			ControllerLabel: metrics.ControllerRestrictedRoleDefinition,
			ResourceKind:    "RestrictedRoleDefinition",
			Deprovision:     func(ctx context.Context) error { return r.rrdDeprovision(ctx, rrd, r.client) },
			MarkStalled:     func(ctx context.Context, err error) { r.rrdMarkStalled(ctx, rrd, err) },
			SetReconciled:   func(v bool) { rrd.Status.RoleReconciled = v },
			ApplyStatus:     func(ctx context.Context) error { return ssa.ApplyRestrictedRoleDefinitionStatus(ctx, r.client, rrd) },
		})
		return result, err
	}

	// Step 8: Ensure the target role exists.
	applyClient, impersonatedUser, err := r.rrdResolveApplyClient(rbacPolicy)
	if err != nil {
		r.rrdMarkStalled(ctx, rrd, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("resolve apply client for RestrictedRoleDefinition %s: %w", rrd.Name, err)
	}
	r.rrdLogApplyIdentity(ctx, rrd.Name, rbacPolicy.Name, impersonatedUser)
	if err := r.rrdEnsureRole(ctx, rrd, finalRules, applyClient); err != nil {
		r.rrdMarkStalled(ctx, rrd, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, err
	}

	// Step 9: Apply final status.
	rrd.Status.RoleReconciled = true
	conditions.MarkReady(rrd, rrd.Generation,
		authorizationv1alpha1.ReadyReasonReconciled, authorizationv1alpha1.ReadyMessageReconciled)

	if err := ssa.ApplyRestrictedRoleDefinitionStatus(ctx, r.client, rrd); err != nil {
		logger.Error(err, "failed to apply RestrictedRoleDefinition status", "name", rrd.Name)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("apply RestrictedRoleDefinition %s status: %w", rrd.Name, err)
	}

	metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRestrictedRoleDefinition, metrics.ResultSuccess).Inc()
	return ctrl.Result{RequeueAfter: DefaultRequeueInterval}, nil
}

func (r *RestrictedRoleDefinitionReconciler) rrdHandleMissingPolicy(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
) (ctrl.Result, error) {
	return handleMissingRestrictedPolicy(ctx, r.rrdPolicyLifecycleConfig(rrd), rrd)
}

func (r *RestrictedRoleDefinitionReconciler) rrdHandleDeletingPolicy(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
) (ctrl.Result, error) {
	return handleDeletingRestrictedPolicy(ctx, r.rrdPolicyLifecycleConfig(rrd), rrd)
}

// rrdDiscoverAndFilter discovers API resources and filters based on the spec.
func (r *RestrictedRoleDefinitionReconciler) rrdDiscoverAndFilter(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
) ([]rbacv1.PolicyRule, bool, error) {
	logger := log.FromContext(ctx)

	apiResources, err := r.resourceTracker.GetAPIResources()
	if errors.Is(err, discovery.ErrResourceTrackerNotStarted) {
		logger.V(1).Info("ResourceTracker not started yet - requeuing", "name", rrd.Name)
		return nil, true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("get API resources: %w", err)
	}

	rulesByKey := make(map[string]*rbacv1.PolicyRule)
	restrictions := compileResourceRestrictions(rrd.Spec.RestrictedResources)
	for gv, resources := range apiResources {
		groupVersion, err := schema.ParseGroupVersion(gv)
		if err != nil {
			return nil, false, fmt.Errorf("parse GroupVersion %q: %w", gv, err)
		}

		// Check if this group/version is restricted and collect per-API-group verb restrictions.
		apiIsRestricted, apiGroupRestrictedVerbs := rrdCheckAPIRestriction(rrd.Spec.RestrictedAPIs, groupVersion)

		// Skip fully restricted API groups (no verb-level granularity)
		if apiIsRestricted && len(apiGroupRestrictedVerbs) == 0 {
			continue
		}

		for _, res := range resources {
			rrdFilterResource(rrd, restrictions, groupVersion, res, apiGroupRestrictedVerbs, rulesByKey)
		}
	}

	// Build sorted final rules.
	finalRules := make([]rbacv1.PolicyRule, 0, len(rulesByKey))
	for _, rule := range rulesByKey {
		finalRules = append(finalRules, *rule)
	}

	// Sort resources within each rule for deterministic output.
	for i := range finalRules {
		slices.Sort(finalRules[i].APIGroups)
		slices.Sort(finalRules[i].Resources)
		slices.Sort(finalRules[i].Verbs)
	}

	// Sort rules for consistent ordering.
	slices.SortFunc(finalRules, func(a, b rbacv1.PolicyRule) int {
		if c := strings.Compare(strings.Join(a.APIGroups, ","), strings.Join(b.APIGroups, ",")); c != 0 {
			return c
		}
		if c := strings.Compare(strings.Join(a.Resources, ","), strings.Join(b.Resources, ",")); c != 0 {
			return c
		}
		return strings.Compare(strings.Join(a.Verbs, ","), strings.Join(b.Verbs, ","))
	})

	logger.V(2).Info("discovery and filtering complete", "name", rrd.Name, "ruleCount", len(finalRules))
	return finalRules, false, nil
}

// rrdFilterResource evaluates a single API resource against the spec restrictions
// and adds matching verbs to the rulesByKey map.
func rrdFilterResource(
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
	restrictions []compiledResourceRestriction,
	groupVersion schema.GroupVersion,
	res metav1.APIResource,
	apiGroupRestrictedVerbs []string,
	rulesByKey map[string]*rbacv1.PolicyRule,
) {
	// Filter by namespace scope.
	if res.Namespaced != rrd.Spec.ScopeNamespaced {
		return
	}

	// Combine global, API group and resource-level restrictions.
	verbs := make([]string, 0, len(res.Verbs))
	for _, verb := range res.Verbs {
		if !isAPIResourceVerbRestricted(restrictions, rrd.Spec.RestrictedVerbs,
			apiGroupRestrictedVerbs, groupVersion.Group, res.Name, verb, true) {
			verbs = append(verbs, verb)
		}
	}
	if len(verbs) == 0 {
		return
	}

	slices.Sort(verbs)
	key := fmt.Sprintf("%s|%s", groupVersion.Group, strings.Join(verbs, ","))
	existing, exists := rulesByKey[key]
	if !exists {
		existing = &rbacv1.PolicyRule{
			APIGroups: []string{groupVersion.Group},
			Verbs:     verbs,
		}
		rulesByKey[key] = existing
	}
	if !slices.Contains(existing.Resources, res.Name) {
		existing.Resources = append(existing.Resources, res.Name)
	}
}

type compiledResourceRestriction struct {
	name, group string
	all         bool
	verbs       map[string]struct{}
}

func compileResourceRestrictions(restrictions []metav1.APIResource) []compiledResourceRestriction {
	compiled := make([]compiledResourceRestriction, 0, len(restrictions))
	for _, rule := range restrictions {
		entry := compiledResourceRestriction{name: rule.Name, group: rule.Group, all: len(rule.Verbs) == 0}
		entry.verbs = make(map[string]struct{})
		for _, verb := range rule.Verbs {
			if verb == rbacv1.VerbAll || verb == "all" || !policy.ValidResourceRestrictionVerb(verb) {
				entry.all = true
				break
			}
			entry.verbs[verb] = struct{}{}
		}
		compiled = append(compiled, entry)
	}
	return compiled
}

func isAPIResourceVerbRestricted(restrictions []compiledResourceRestriction, globalVerbs, groupVerbs []string, apiGroup, resourceName, verb string, emptyGroupMatchesAll bool) bool {
	if policy.ContainsStringOrWildcard(globalVerbs, verb) || policy.ContainsStringOrWildcard(groupVerbs, verb) ||
		(verb == rbacv1.VerbAll && (len(globalVerbs) > 0 || len(groupVerbs) > 0)) {
		return true
	}

	connect := policy.IsConnectSubresource(resourceName)
	return slices.ContainsFunc(restrictions, func(rule compiledResourceRestriction) bool {
		groupMatches := policy.MatchesAPIGroup(rule.group, apiGroup) || (emptyGroupMatchesAll && rule.group == "")
		_, verbMatches := rule.verbs[verb]
		return groupMatches && policy.MatchesResourceName(rule.name, resourceName) &&
			(verb == rbacv1.VerbAll || connect || rule.all || verbMatches)
	})
}

// rrdCheckAPIRestriction checks whether a given group/version matches any entry
// in the RestrictedAPIs list. It returns whether the API is restricted and the
// per-API-group restricted verbs (empty means fully blocked).
func rrdCheckAPIRestriction(
	restrictedAPIs []authorizationv1alpha1.RestrictedAPIGroup,
	groupVersion schema.GroupVersion,
) (restricted bool, verbs []string) {
	verbSet := make(map[string]struct{})
	for _, ag := range restrictedAPIs {
		if !policy.MatchesAPIGroup(ag.Name, groupVersion.Group) {
			continue
		}
		if len(ag.Versions) > 0 {
			if !slices.ContainsFunc(ag.Versions, func(v metav1.GroupVersionForDiscovery) bool {
				return v.Version == groupVersion.Version
			}) {
				continue
			}
		}
		restricted = true
		if len(ag.Verbs) == 0 {
			return true, nil
		}
		for _, verb := range ag.Verbs {
			verbSet[verb] = struct{}{}
		}
	}
	if !restricted {
		return false, nil
	}
	verbs = make([]string, 0, len(verbSet))
	for verb := range verbSet {
		verbs = append(verbs, verb)
	}
	slices.Sort(verbs)
	return true, verbs
}

// rrdEnsureRole ensures the target role exists with the computed rules.
func (r *RestrictedRoleDefinitionReconciler) rrdEnsureRole(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
	finalRules []rbacv1.PolicyRule,
	applyClient client.Client,
) error {
	logger := log.FromContext(ctx)

	// Pre-flight ownership check: verify the target role is not already controlled
	// by a different owner. This produces a clearer error/event than the raw API rejection.
	if err := checkRestrictedRoleOwnership(ctx, r.ownershipReader(), r.recorder, rrd,
		rrd.Spec.TargetRole, rrd.Spec.TargetName, rrd.Spec.TargetNamespace); err != nil {
		conditions.MarkFalse(rrd, authorizationv1alpha1.OwnerRefCondition, rrd.Generation,
			authorizationv1alpha1.OwnerRefReason, "ownership conflict (check operator logs for details)")
		return err
	}

	ownerRef := ownerRefForRestricted(rrd, authorizationv1alpha1.RestrictedRoleDefinitionKind)
	annotations := helpers.BuildResourceAnnotations("RestrictedRoleDefinition", rrd.Name)

	switch rrd.Spec.TargetRole {
	case authorizationv1alpha1.DefinitionClusterRole:
		labelsMap := helpers.BuildRestrictedResourceLabels(nil)
		if err := r.rrdNormalizeOwnedClusterRoleMetadata(ctx, applyClient, rrd, rrd.Spec.TargetName, labelsMap); err != nil {
			return err
		}
		if err := r.rrdClearClusterRoleRulesIfEmpty(ctx, applyClient, rrd, rrd.Spec.TargetName, finalRules); err != nil {
			return err
		}
		ac := pkgssa.ClusterRoleWithLabelsAndRules(
			rrd.Spec.TargetName, labelsMap, finalRules,
		).WithOwnerReferences(ownerRef).WithAnnotations(annotations)

		result, err := pkgssa.PatchApplyClusterRolePruningLabelsAlways(ctx, applyClient, ac, helpers.IsProtectedRestrictedLabel, client.ForceOwnership)
		if err != nil {
			return fmt.Errorf("apply ClusterRole %s: %w", rrd.Spec.TargetName, err)
		}
		if result == pkgssa.PatchApplyResultSkipped {
			metrics.RBACResourcesSkipped.WithLabelValues(metrics.ResourceClusterRole).Inc()
		} else {
			metrics.RBACResourcesApplied.WithLabelValues(metrics.ResourceClusterRole).Inc()
		}
	case authorizationv1alpha1.DefinitionNamespacedRole:
		if err := r.rrdClearRoleRulesIfEmpty(ctx, applyClient, rrd, rrd.Spec.TargetNamespace, rrd.Spec.TargetName, finalRules); err != nil {
			return err
		}
		labelsMap := helpers.BuildRestrictedResourceLabels(rrd.Labels)
		ac := pkgssa.RoleWithLabelsAndRules(
			rrd.Spec.TargetName, rrd.Spec.TargetNamespace, labelsMap, finalRules,
		).WithOwnerReferences(ownerRef).WithAnnotations(annotations)

		result, err := pkgssa.PatchApplyRoleAlways(ctx, applyClient, ac, client.ForceOwnership)
		if err != nil {
			return fmt.Errorf("apply Role %s/%s: %w", rrd.Spec.TargetNamespace, rrd.Spec.TargetName, err)
		}
		if result == pkgssa.PatchApplyResultSkipped {
			metrics.RBACResourcesSkipped.WithLabelValues(metrics.ResourceRole).Inc()
		} else {
			metrics.RBACResourcesApplied.WithLabelValues(metrics.ResourceRole).Inc()
		}
	default:
		return fmt.Errorf("%w: got %q", ErrInvalidTargetRole, rrd.Spec.TargetRole)
	}

	logger.V(1).Info("role ensured", "name", rrd.Name, "targetRole", rrd.Spec.TargetRole, "targetName", rrd.Spec.TargetName)
	r.recorder.Eventf(rrd, nil, corev1.EventTypeNormal,
		authorizationv1alpha1.EventReasonCreation, authorizationv1alpha1.EventActionReconcile,
		"Ensured target resource %s %s", rrd.Spec.TargetRole, rrd.Spec.TargetName)
	return nil
}

func (r *RestrictedRoleDefinitionReconciler) rrdNormalizeOwnedClusterRoleMetadata(
	ctx context.Context,
	applyClient client.Client,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
	name string,
	desiredLabels map[string]string,
) error {
	existing := &rbacv1.ClusterRole{}
	if err := r.ownershipReader().Get(ctx, client.ObjectKey{Name: name}, existing); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !hasControllerOwnerRef(existing, rrd) {
		return nil
	}

	patched := existing.DeepCopy()
	changed := false
	if !maps.Equal(patched.Labels, desiredLabels) {
		patched.Labels = maps.Clone(desiredLabels)
		changed = true
	}
	if patched.AggregationRule != nil {
		patched.AggregationRule = nil
		changed = true
	}
	if !changed {
		return nil
	}
	if err := applyClient.Patch(ctx, patched, client.MergeFrom(existing)); err != nil {
		return fmt.Errorf("normalize owned ClusterRole %s metadata: %w", name, err)
	}
	return nil
}

func (r *RestrictedRoleDefinitionReconciler) rrdClearClusterRoleRulesIfEmpty(
	ctx context.Context,
	applyClient client.Client,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
	name string,
	finalRules []rbacv1.PolicyRule,
) error {
	if len(finalRules) > 0 {
		return nil
	}
	existing := &rbacv1.ClusterRole{}
	if err := r.ownershipReader().Get(ctx, client.ObjectKey{Name: name}, existing); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !hasControllerOwnerRef(existing, rrd) {
		return nil
	}
	if len(existing.Rules) == 0 {
		return nil
	}
	patch := client.RawPatch(types.MergePatchType, []byte(`{"rules":null}`))
	if err := applyClient.Patch(ctx, existing, patch); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("clear ClusterRole %s rules: %w", name, err)
	}
	return nil
}

//nolint:dupl // RoleBinding subjects and Role rules use mirrored empty-state patch flow for distinct RBAC kinds.
func (r *RestrictedRoleDefinitionReconciler) rrdClearRoleRulesIfEmpty(
	ctx context.Context,
	applyClient client.Client,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
	namespace string,
	name string,
	finalRules []rbacv1.PolicyRule,
) error {
	if len(finalRules) > 0 {
		return nil
	}
	existing := &rbacv1.Role{}
	if err := r.ownershipReader().Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, existing); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !hasControllerOwnerRef(existing, rrd) {
		return nil
	}
	if len(existing.Rules) == 0 {
		return nil
	}
	patch := client.RawPatch(types.MergePatchType, []byte(`{"rules":null}`))
	if err := applyClient.Patch(ctx, existing, patch); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("clear Role %s/%s rules: %w", namespace, name, err)
	}
	return nil
}

// rrdDeprovision deletes the managed role.
func (r *RestrictedRoleDefinitionReconciler) rrdDeprovision(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
	deleteClient client.Client,
) error {
	logger := log.FromContext(ctx)
	logger.Info("deprovisioning RestrictedRoleDefinition", "name", rrd.Name)
	if deleteClient == nil {
		deleteClient = r.client
	}

	var role client.Object
	switch rrd.Spec.TargetRole {
	case authorizationv1alpha1.DefinitionClusterRole:
		role = &rbacv1.ClusterRole{}
		role.SetName(rrd.Spec.TargetName)
	case authorizationv1alpha1.DefinitionNamespacedRole:
		role = &rbacv1.Role{}
		role.SetName(rrd.Spec.TargetName)
		role.SetNamespace(rrd.Spec.TargetNamespace)
	default:
		return fmt.Errorf("%w: got %q", ErrInvalidTargetRole, rrd.Spec.TargetRole)
	}

	if err := r.ownershipReader().Get(ctx, client.ObjectKeyFromObject(role), role); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get %s %s before deprovision: %w", rrd.Spec.TargetRole, rrd.Spec.TargetName, err)
	}
	if !hasControllerOwnerRef(role, rrd) {
		logger.Info("skipping deprovision of target role because it is not owned by this RestrictedRoleDefinition",
			"targetRole", rrd.Spec.TargetRole,
			"targetName", rrd.Spec.TargetName,
			"targetNamespace", rrd.Spec.TargetNamespace,
			"rrd", rrd.Name)
		r.recorder.Eventf(rrd, nil, corev1.EventTypeWarning,
			authorizationv1alpha1.EventReasonOwnership, authorizationv1alpha1.EventActionReconcile,
			"Skipped deprovisioning %s %s because it is not owned by this RestrictedRoleDefinition",
			rrd.Spec.TargetRole, rrd.Spec.TargetName)
		return nil
	}

	if err := deleteClient.Delete(ctx, role); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete %s %s: %w", rrd.Spec.TargetRole, rrd.Spec.TargetName, err)
	}
	switch rrd.Spec.TargetRole {
	case authorizationv1alpha1.DefinitionClusterRole:
		metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceClusterRole).Inc()
	case authorizationv1alpha1.DefinitionNamespacedRole:
		metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceRole).Inc()
	}

	r.recorder.Eventf(rrd, nil, corev1.EventTypeWarning,
		authorizationv1alpha1.EventReasonDeprovisioned, authorizationv1alpha1.EventActionReconcile,
		"Deprovisioned owned %s %s", rrd.Spec.TargetRole, rrd.Spec.TargetName)
	return nil
}

// rrdHandleDeletion handles deletion of a RestrictedRoleDefinition.
func (r *RestrictedRoleDefinitionReconciler) rrdHandleDeletion(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
) error {
	logger := log.FromContext(ctx)

	if !controllerutil.ContainsFinalizer(rrd, authorizationv1alpha1.RestrictedRoleDefinitionFinalizer) {
		return nil
	}

	// Delete the managed role.
	if err := r.rrdDeprovision(ctx, rrd, r.client); err != nil {
		return fmt.Errorf("delete cleanup for RestrictedRoleDefinition %s: %w", rrd.Name, err)
	}

	// Clean up metric series.
	metrics.DeletePolicyViolationContribution(metrics.ControllerRestrictedRoleDefinition, rrd.Name)

	// Remove finalizer.
	if _, err := librarypatch.RemoveFinalizer(ctx, r.client, rrd, authorizationv1alpha1.RestrictedRoleDefinitionFinalizer); err != nil {
		return fmt.Errorf("remove finalizer from RestrictedRoleDefinition %s: %w", rrd.Name, err)
	}

	logger.V(1).Info("finalizer removed, deletion complete", "name", rrd.Name)
	return nil
}

// rrdMarkStalled marks the RestrictedRoleDefinition as stalled.
func (r *RestrictedRoleDefinitionReconciler) rrdMarkStalled(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
	err error,
) {
	logger := log.FromContext(ctx)
	detail := stalledErrorDetail(err)
	logger.V(1).Info("marking RestrictedRoleDefinition as stalled", "name", rrd.Name, "error", err, "detail", detail)
	conditions.MarkStalled(rrd, rrd.Generation,
		authorizationv1alpha1.StalledReasonError, authorizationv1alpha1.StalledMessageError, detail)
	rrd.Status.RoleReconciled = false
	rrd.Status.ObservedGeneration = rrd.Generation
	if updateErr := ssa.ApplyRestrictedRoleDefinitionStatus(ctx, r.client, rrd); updateErr != nil {
		logger.Error(updateErr, "failed to apply Stalled status via SSA", "name", rrd.Name)
	}
}

// rrdApplyStatusAndMarkStalled applies current status and marks the RRD as stalled.
func (r *RestrictedRoleDefinitionReconciler) rrdApplyStatusAndMarkStalled(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
	msg string,
) error {
	logger := log.FromContext(ctx)
	conditions.MarkStalled(rrd, rrd.Generation,
		authorizationv1alpha1.StalledReasonError, authorizationv1alpha1.StalledMessageError, msg)
	rrd.Status.RoleReconciled = false
	rrd.Status.ObservedGeneration = rrd.Generation
	if err := ssa.ApplyRestrictedRoleDefinitionStatus(ctx, r.client, rrd); err != nil {
		logger.Error(err, "failed to apply status via SSA", "name", rrd.Name)
		return fmt.Errorf("apply stalled status: %w", err)
	}
	return nil
}

func (r *RestrictedRoleDefinitionReconciler) rrdLogApplyIdentity(
	ctx context.Context,
	resourceName, policyName, impersonatedUser string,
) {
	if impersonatedUser == "" {
		return
	}

	logger := log.FromContext(ctx)
	trace.SpanFromContext(ctx).SetAttributes(tracing.AttrUser.String(impersonatedUser))
	logger.V(2).Info("using impersonated apply identity", "name", resourceName, "impersonatedUser", impersonatedUser, "policy", policyName)
}

// rrdRecordConstrainedImpersonationState sets the
// ConstrainedImpersonationEffective condition and emits a Warning event when the
// generated grant would be inert on this API server.
func (r *RestrictedRoleDefinitionReconciler) rrdRecordConstrainedImpersonationState(
	ctx context.Context,
	rrd *authorizationv1alpha1.RestrictedRoleDefinition,
) {
	result := setConstrainedImpersonationCondition(
		ctx,
		rrd,
		rrd.Generation,
		rrd.Spec.ConstrainedImpersonation,
		rrd.Spec.RestrictedVerbs,
		r.capabilityDetector,
	)
	if rrd.Spec.ConstrainedImpersonation == nil || result.State == capabilities.StateEnabled {
		return
	}
	r.recorder.Eventf(rrd, nil, corev1.EventTypeWarning,
		authorizationv1alpha1.EventReasonCreation, authorizationv1alpha1.EventActionReconcile,
		"Constrained impersonation grant may not be effective: %s", result.Detail)
}
