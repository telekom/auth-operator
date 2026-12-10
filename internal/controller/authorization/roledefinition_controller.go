package authorization

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/ssa"
	webhookv1alpha1 "github.com/telekom/auth-operator/internal/webhook/authorization/v1alpha1"
	conditions "github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/discovery"
	"github.com/telekom/auth-operator/pkg/metrics"
	"github.com/telekom/auth-operator/pkg/policy"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
	"github.com/telekom/auth-operator/pkg/tracing"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=roledefinitions,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=roledefinitions/finalizers,verbs=update
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=roledefinitions/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=get;list;watch;create;patch;delete;escalate;bind
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles,verbs=get;list;watch;create;patch;delete;escalate;bind
// +kubebuilder:rbac:groups=apiextensions.k8s.io,resources=customresourcedefinitions,verbs=get;list;watch
// Note: The controller requires broad object read access for dynamic role generation
// and namespace-termination cleanup checks. This exposes object metadata/specs to
// the controller and is part of the deployment trust boundary.
// +kubebuilder:rbac:groups=*,resources=*,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch;update
// +kubebuilder:rbac:groups="coordination.k8s.io",resources=leases,verbs=get;list;update;create;delete
// +kubebuilder:rbac:groups="events.k8s.io",resources=events,verbs=create;patch;update
// Read the API server's own /metrics endpoint to detect whether the
// ConstrainedImpersonation (KEP-5284) feature gate is enabled, via the
// kubernetes_feature_enabled gauge. This is read-only and non-sensitive; without
// it the operator falls back to a server-version comparison and reports the
// capability as Unknown when even that is unavailable.
// +kubebuilder:rbac:urls=/metrics,verbs=get

// queueAllTimeout is the maximum time spent listing all resources when
// re-queuing reconciliations after a tracker event (e.g. CRD discovery change).
const queueAllTimeout = 10 * time.Second

// RoleDefinitionReconciler reconciles a RoleDefinition object.
type RoleDefinitionReconciler struct {
	client          client.Client
	reader          client.Reader
	scheme          *runtime.Scheme
	recorder        events.EventRecorder
	resourceTracker *discovery.ResourceTracker
	trackerEvents   chan event.TypedGenericEvent[client.Object]
	tracer          trace.Tracer

	// capabilityDetector probes the API server for constrained impersonation
	// support so an inert grant is surfaced rather than silently reported as
	// reconciled. Optional: when nil the condition is set to Unknown.
	capabilityDetector capabilityDetector
}

// setCapabilityDetector implements capabilityDetectorSetter.
func (r *RoleDefinitionReconciler) setCapabilityDetector(d capabilityDetector) {
	r.capabilityDetector = d
}

type apiResourceAccess struct {
	apiGroup string
	name     string
	verbs    map[string]struct{}
}

// setTracer implements tracerSetter.
func (r *RoleDefinitionReconciler) setTracer(t trace.Tracer) { r.tracer = t }

// NewRoleDefinitionReconciler creates a new RoleDefinition reconciler.
// Uses the manager's cached client for improved performance.
func NewRoleDefinitionReconciler(cachedClient client.Client, scheme *runtime.Scheme, recorder events.EventRecorder, resourceTracker *discovery.ResourceTracker, opts ...ReconcilerOption) (*RoleDefinitionReconciler, error) {
	if resourceTracker == nil {
		return nil, fmt.Errorf("resourceTracker cannot be nil")
	}
	trackerEvents := make(chan event.TypedGenericEvent[client.Object], 100)
	trackerCallback := func() error {
		return notifyDiscoveryChange(trackerEvents)
	}
	resourceTracker.AddSignalFunc(trackerCallback)

	r := &RoleDefinitionReconciler{
		client:          cachedClient,
		reader:          cachedClient,
		scheme:          scheme,
		recorder:        recorder,
		resourceTracker: resourceTracker,
		trackerEvents:   trackerEvents,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r, nil
}

func notifyDiscoveryChange(notifications chan event.TypedGenericEvent[client.Object]) error {
	// Pending events already queue all definitions against the latest snapshot.
	select {
	case notifications <- event.TypedGenericEvent[client.Object]{}:
	default:
	}
	return nil
}

// SetupWithManager sets up the controller with the Manager.
// Used to watch for CRD creation events https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.19.0/pkg/handler#example-EnqueueRequestsFromMapFunc
// Used a predicate to ignore deletes of CRD, as this can be done in a regular
// reconcile requeue and does not require immediate action from controller.
func (r *RoleDefinitionReconciler) SetupWithManager(ctx context.Context, mgr ctrl.Manager, concurrency int) error {
	if r.reader == nil || r.reader == r.client {
		r.reader = mgr.GetAPIReader()
	}

	// Channel to watch for CRD events to trigger re-reconcile of all RoleDefinitions
	crdTrackerChannel := source.Channel(r.trackerEvents, handler.EnqueueRequestsFromMapFunc(r.queueAll()))

	return ctrl.NewControllerManagedBy(mgr).
		// Watch RoleDefinitions with generation predicate (skip status-only updates)
		For(&authorizationv1alpha1.RoleDefinition{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// Watch owned ClusterRoles and Roles to detect external drift.
		// Note: GenerationChangedPredicate is NOT applied here because RBAC
		// resources do not increment metadata.generation on spec changes.
		Owns(&rbacv1.ClusterRole{}).
		Owns(&rbacv1.Role{}).
		WatchesRawSource(crdTrackerChannel).
		WithOptions(controller.TypedOptions[reconcile.Request]{MaxConcurrentReconciles: concurrency}).
		Complete(r)
}

func (r *RoleDefinitionReconciler) queueAll() handler.MapFunc {
	return func(ctx context.Context, obj client.Object) []reconcile.Request {
		logger := log.FromContext(ctx).WithName("roleDefinitionReconciler.queueAll")

		// List all RoleDefinition resources
		roleDefList := &authorizationv1alpha1.RoleDefinitionList{}
		listCtx, cancel := context.WithTimeout(ctx, queueAllTimeout)
		defer cancel()
		err := r.client.List(listCtx, roleDefList)
		if err != nil {
			logger.Error(err, "failed to list RoleDefinition resources")
			return nil
		}

		logger.V(3).Info("found RoleDefinitions", "roleDefinitionCount", len(roleDefList.Items))

		requests := make([]reconcile.Request, len(roleDefList.Items))
		for i, roleDef := range roleDefList.Items {
			logger.V(3).Info("enqueuing RoleDefinition reconciliation", "roleDefinition", roleDef.Name, "index", i)
			requests[i] = reconcile.Request{
				NamespacedName: types.NamespacedName{
					Name:      roleDef.Name,
					Namespace: roleDef.Namespace,
				},
			}
		}
		logger.V(2).Info("returning reconciliation requests", "requestCount", len(requests))
		return requests
	}
}

// Reconcile handles the reconciliation loop for RoleDefinition resources.
// It manages the lifecycle of cluster roles and roles based on the RoleDefinition spec.
// Status updates are batched and applied using Server-Side Apply (SSA) to avoid race conditions.
//
// The reconciliation flow follows these steps:
//  1. Fetch resource (return early if not found)
//  2. Handle deletion (if marked for deletion)
//  3. Ensure finalizer exists
//  4. Discover and filter API resources to build policy rules
//  5. Ensure the target role exists with computed rules
//  6. Apply final status
func (r *RoleDefinitionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, retErr error) {
	startTime := time.Now()
	logger := log.FromContext(ctx)

	// Start tracing span
	if r.tracer != nil {
		var span trace.Span
		ctx, span = r.tracer.Start(ctx, "reconcile.RoleDefinition",
			trace.WithAttributes(
				tracing.AttrController.String("RoleDefinition"),
				tracing.AttrResource.String(req.Name),
				tracing.AttrNamespace.String(req.Namespace),
			))
		defer func() {
			if retErr != nil {
				span.RecordError(retErr)
				span.SetStatus(codes.Error, retErr.Error())
			}
			span.End()
		}()
	}

	// === RECONCILE START ===
	logger.V(1).Info("=== Reconcile START ===",
		"roleDefinition", req.Name,
		"namespace", req.Namespace)

	// Track reconcile duration on exit
	defer func() {
		duration := time.Since(startTime)
		metrics.ReconcileDuration.WithLabelValues(metrics.ControllerRoleDefinition).Observe(duration.Seconds())
		logger.V(1).Info("=== Reconcile END ===",
			"roleDefinition", req.Name,
			"duration", duration.String())
	}()

	// Step 1: Fetch the RoleDefinition
	logger.V(2).Info("Fetching RoleDefinition from API",
		"roleDefinition", req.Name)
	roleDefinition, err := r.fetchRoleDefinition(ctx, req.NamespacedName)
	if err != nil || roleDefinition == nil {
		if err != nil {
			logger.Error(err, "Failed to fetch RoleDefinition",
				"roleDefinition", req.Name)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeAPI).Inc()
		} else {
			logger.V(1).Info("RoleDefinition not found (deleted), skipping reconcile",
				"roleDefinition", req.Name)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultSkipped).Inc()
		}
		return ctrl.Result{}, err
	}

	logger.V(2).Info("RoleDefinition fetched successfully",
		"roleDefinition", roleDefinition.Name,
		"generation", roleDefinition.Generation,
		"resourceVersion", roleDefinition.ResourceVersion,
		"isDeleting", !roleDefinition.DeletionTimestamp.IsZero(),
		"targetName", roleDefinition.Spec.TargetName)

	// Initialize status for reconciliation
	conditions.MarkReconciling(roleDefinition, roleDefinition.Generation,
		authorizationv1alpha1.ReconcilingReasonProgressing, authorizationv1alpha1.ReconcilingMessageProgressing)
	roleDefinition.Status.ObservedGeneration = roleDefinition.Generation

	// Build initial role object for validation and deletion handling
	logger.V(2).Info("Building role object",
		"roleDefinition", roleDefinition.Name)
	role, err := r.buildRoleObject(roleDefinition)
	if err != nil {
		logger.Error(err, "invalid RoleDefinition spec", "roleDefinitionName", roleDefinition.Name)
		r.markStalled(ctx, roleDefinition, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeValidation).Inc()
		return ctrl.Result{}, err
	}

	// Step 2: Handle deletion
	if !roleDefinition.DeletionTimestamp.IsZero() {
		logger.V(1).Info("RoleDefinition marked for deletion, starting delete reconcile",
			"roleDefinition", roleDefinition.Name,
			"deletionTimestamp", roleDefinition.DeletionTimestamp.Time)
		result, err := r.handleDeletion(ctx, roleDefinition, role)
		if err != nil {
			logger.Error(err, "Delete reconcile failed",
				"roleDefinition", roleDefinition.Name)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeAPI).Inc()
		} else {
			logger.V(1).Info("Delete reconcile completed successfully",
				"roleDefinition", roleDefinition.Name)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultFinalized).Inc()
		}
		return result, err
	}

	// Step 3: Ensure finalizer
	logger.V(2).Info("Ensuring finalizer",
		"roleDefinition", roleDefinition.Name)
	if err := r.ensureFinalizer(ctx, roleDefinition); err != nil {
		logger.Error(err, "Failed to ensure finalizer",
			"roleDefinition", roleDefinition.Name)
		r.markStalled(ctx, roleDefinition, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, err
	}
	conditions.MarkTrue(roleDefinition, authorizationv1alpha1.FinalizerCondition, roleDefinition.Generation,
		authorizationv1alpha1.FinalizerReason, authorizationv1alpha1.FinalizerMessage)

	if roleDefinition.Spec.AggregateFrom != nil {
		if err := webhookv1alpha1.ValidateRoleDefinitionAggregateFrom(roleDefinition); err != nil {
			logger.Error(err, "invalid stored aggregateFrom selector", "roleDefinitionName", roleDefinition.Name)
			if cleanupErr := r.cleanupInvalidAggregateFromTarget(ctx, roleDefinition); cleanupErr != nil {
				logger.Error(cleanupErr, "failed to clean up invalid aggregateFrom target", "roleDefinitionName", roleDefinition.Name)
				r.markStalled(ctx, roleDefinition, err)
				metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
				metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeAPI).Inc()
				return ctrl.Result{}, cleanupErr
			}
			r.markStalled(ctx, roleDefinition, err)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeValidation).Inc()
			return ctrl.Result{}, nil
		}
	}

	// Step 4: Discover and filter resources, or skip for aggregating roles
	var finalRules []rbacv1.PolicyRule
	if roleDefinition.Spec.AggregateFrom != nil {
		// Aggregating ClusterRole: skip discovery — rules are managed by the K8s aggregation controller
		logger.V(2).Info("Skipping discovery for aggregating ClusterRole",
			"roleDefinition", roleDefinition.Name,
			"selectorCount", len(roleDefinition.Spec.AggregateFrom.ClusterRoleSelectors))
	} else {
		logger.V(2).Info("Discovering and filtering resources",
			"roleDefinition", roleDefinition.Name)
		var result ctrl.Result
		finalRules, result, err = r.discoverAndFilterResources(ctx, roleDefinition)
		if err != nil || result.RequeueAfter > 0 {
			logger.V(2).Info("Discovery phase returned early",
				"roleDefinition", roleDefinition.Name,
				"error", err,
				"requeueAfter", result.RequeueAfter)
			return result, err
		}
		logger.V(2).Info("Discovery complete",
			"roleDefinition", roleDefinition.Name,
			"ruleCount", len(finalRules))
	}

	// Step 4.5: Append the typed constrained-impersonation grant, if any. This is a
	// no-op when spec.constrainedImpersonation is unset, so pre-existing
	// RoleDefinitions produce byte-identical rules.
	finalRules, err = appendConstrainedImpersonationRules(roleDefinition.Spec.ConstrainedImpersonation, finalRules)
	if err != nil {
		logger.Error(err, "Failed to build constrained impersonation rules", "roleDefinition", roleDefinition.Name)
		r.markStalled(ctx, roleDefinition, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeValidation).Inc()
		return ctrl.Result{}, err
	}
	r.recordConstrainedImpersonationState(ctx, roleDefinition)

	// Step 5: Ensure the target role exists with computed rules (or aggregation rule)
	logger.V(2).Info("Ensuring role",
		"roleDefinition", roleDefinition.Name,
		"ruleCount", len(finalRules),
		"isAggregating", roleDefinition.Spec.AggregateFrom != nil)
	if err := r.ensureRole(ctx, roleDefinition, finalRules); err != nil {
		logger.Error(err, "Failed to ensure role",
			"roleDefinition", roleDefinition.Name)
		r.markStalled(ctx, roleDefinition, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, err
	}
	logger.V(2).Info("Role ensured successfully",
		"roleDefinition", roleDefinition.Name)

	// Step 6: Apply final status
	logger.V(2).Info("Applying final status",
		"roleDefinition", roleDefinition.Name,
		"generation", roleDefinition.Generation)
	roleDefinition.Status.RoleReconciled = true
	if err := r.applyStatus(ctx, roleDefinition); err != nil {
		logger.Error(err, "failed to apply final status", "roleDefinitionName", roleDefinition.Name)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, err
	}

	logger.V(1).Info("Reconcile completed successfully",
		"roleDefinition", roleDefinition.Name,
		"requeueAfter", DefaultRequeueInterval)
	metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultSuccess).Inc()
	return ctrl.Result{RequeueAfter: DefaultRequeueInterval}, nil
}

// fetchRoleDefinition retrieves a RoleDefinition by name.
// Returns nil (without error) if the resource was not found (already deleted).
func (r *RoleDefinitionReconciler) fetchRoleDefinition(
	ctx context.Context,
	namespacedName types.NamespacedName,
) (*authorizationv1alpha1.RoleDefinition, error) {
	logger := log.FromContext(ctx)

	roleDefinition := &authorizationv1alpha1.RoleDefinition{}
	if err := r.client.Get(ctx, namespacedName, roleDefinition); err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(2).Info("RoleDefinition not found - already deleted", "roleDefinitionName", namespacedName.Name)
			return nil, nil //nolint:nilnil // Standard K8s pattern: nil,nil signals resource not found (already deleted)
		}
		logger.Error(err, "unable to fetch RoleDefinition", "roleDefinitionName", namespacedName.Name)
		return nil, err
	}

	logger.V(2).Info("RoleDefinition retrieved",
		"roleDefinitionName", roleDefinition.Name,
		"targetRole", roleDefinition.Spec.TargetRole,
		"targetName", roleDefinition.Spec.TargetName)

	return roleDefinition, nil
}

// discoverAndFilterResources performs API discovery, filters resources based on the
// RoleDefinition spec, and builds the final sorted policy rules.
//
// This function encapsulates:
//   - Getting API resources from the resource tracker
//   - Filtering based on RestrictedAPIs, RestrictedResources, and RestrictedVerbs
//   - Building and sorting the final policy rules
//
// Returns the policy rules, a requeue result (if the tracker is not ready), and any error.
func (r *RoleDefinitionReconciler) discoverAndFilterResources(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) ([]rbacv1.PolicyRule, ctrl.Result, error) {
	logger := log.FromContext(ctx)

	// Set API discovery condition
	conditions.MarkTrue(roleDefinition, authorizationv1alpha1.APIDiscoveryCondition, roleDefinition.Generation,
		authorizationv1alpha1.APIDiscoveryReason, authorizationv1alpha1.APIDiscoveryMessage)

	// Get API resources from tracker
	apiResources, err := r.resourceTracker.GetAPIResources()
	if errors.Is(err, discovery.ErrResourceTrackerNotStarted) {
		logger.V(1).Info("ResourceTracker not started yet - requeuing", "roleDefinitionName", roleDefinition.Name)
		if statusErr := r.applyStatus(ctx, roleDefinition); statusErr != nil {
			logger.Error(statusErr, "failed to apply status before requeue", "roleDefinitionName", roleDefinition.Name)
		}
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultRequeue).Inc()
		return nil, ctrl.Result{RequeueAfter: 10 * time.Second}, nil
	}
	if err != nil {
		logger.Error(err, "failed to get API resources", "roleDefinitionName", roleDefinition.Name)
		r.markStalled(ctx, roleDefinition, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeAPI).Inc()
		return nil, ctrl.Result{}, err
	}

	// Filter API resources based on RoleDefinition spec
	rulesByAPIGroupAndVerbs, err := r.filterAPIResourcesForRoleDefinition(ctx, roleDefinition, apiResources)
	if err != nil {
		logger.Error(err, "failed to filter API resources", "roleDefinitionName", roleDefinition.Name)
		r.markStalled(ctx, roleDefinition, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerRoleDefinition, metrics.ErrorTypeInternal).Inc()
		return nil, ctrl.Result{}, err
	}

	// Build sorted final rules
	finalRules := r.buildFinalRules(roleDefinition, rulesByAPIGroupAndVerbs)

	// Mark discovery and filtering conditions as complete
	conditions.MarkTrue(roleDefinition, authorizationv1alpha1.APIFilteredCondition, roleDefinition.Generation,
		authorizationv1alpha1.APIFilteredReason, authorizationv1alpha1.APIFilteredMessage)
	conditions.MarkTrue(roleDefinition, authorizationv1alpha1.ResourceDiscoveryCondition, roleDefinition.Generation,
		authorizationv1alpha1.ResourceDiscoveryReason, authorizationv1alpha1.ResourceDiscoveryMessage)
	conditions.MarkTrue(roleDefinition, authorizationv1alpha1.ResourceFilteredCondition, roleDefinition.Generation,
		authorizationv1alpha1.ResourceFilteredReason, authorizationv1alpha1.ResourceFilteredMessage)

	logger.V(2).Info("resource discovery and filtering completed",
		"roleDefinitionName", roleDefinition.Name, "rulesCount", len(finalRules))

	return finalRules, ctrl.Result{}, nil
}

// applyStatus applies status updates using Server-Side Apply (SSA).
// It compares the desired status against the informer cache and skips the
// API call when nothing has changed, reducing API-server load.
func (r *RoleDefinitionReconciler) applyStatus(ctx context.Context, roleDefinition *authorizationv1alpha1.RoleDefinition) error {
	result, err := ssa.PatchApplyRoleDefinitionStatus(ctx, r.client, roleDefinition)
	if err != nil {
		return err
	}
	if result == pkgssa.PatchApplyResultSkipped {
		metrics.StatusResourcesSkipped.WithLabelValues("RoleDefinition").Inc()
	}
	return nil
}

func (r *RoleDefinitionReconciler) filterAPIResourcesForRoleDefinition(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
	apiResources discovery.APIResourcesByGroupVersion,
) (map[string]*rbacv1.PolicyRule, error) {
	logger := log.FromContext(ctx)
	logger.V(3).Info("filtering API resources for RoleDefinition",
		"roleDefinition", roleDefinition.Name, "apiGroupCount", len(apiResources))
	resourcesByAPIGroupAndName := make(map[string]*apiResourceAccess)

	// Filter API Resources based on RoleDefinition spec.
	//
	// NOTE: K8s RBAC PolicyRules are version-agnostic (they use apiGroups,
	// not apiVersions). Version-specific filtering here controls which API
	// versions are used for resource discovery. If multiple versions of a
	// group expose the same resource, restricting one version has no effect
	// on RBAC enforcement — the generated PolicyRule will still grant
	// access to that resource across all versions of the group.
	for gv, apiResources := range apiResources {
		groupVersion, err := schema.ParseGroupVersion(gv)
		if err != nil {
			return nil, fmt.Errorf("failed to parse GroupVersion %q: %w", gv, err)
		}

		apiGroupRestrictedVerbs, apiIsRestricted := restrictedVerbsForGroupVersion(roleDefinition, groupVersion)
		if apiIsRestricted && len(apiGroupRestrictedVerbs) == 0 {
			continue
		}

		for _, res := range apiResources {
			verbs := allowedVerbsForAPIResource(roleDefinition, groupVersion.Group, res, apiGroupRestrictedVerbs)
			if len(verbs) == 0 {
				continue
			}
			addAPIResourceAccess(resourcesByAPIGroupAndName, groupVersion.Group, res.Name, verbs)
		}
	}

	return buildPolicyRulesByAPIGroupAndVerbs(resourcesByAPIGroupAndName), nil
}

func restrictedVerbsForGroupVersion(roleDefinition *authorizationv1alpha1.RoleDefinition, groupVersion schema.GroupVersion) ([]string, bool) {
	for _, apiGroup := range roleDefinition.Spec.RestrictedAPIs {
		if !policy.MatchesAPIGroup(apiGroup.Name, groupVersion.Group) {
			continue
		}
		if len(apiGroup.Versions) > 0 && !slices.ContainsFunc(apiGroup.Versions, func(v metav1.GroupVersionForDiscovery) bool {
			return v.Version == groupVersion.Version
		}) {
			continue
		}
		return apiGroup.Verbs, true
	}
	return nil, false
}

func allowedVerbsForAPIResource(
	roleDefinition *authorizationv1alpha1.RoleDefinition,
	apiGroup string,
	resource metav1.APIResource,
	apiGroupRestrictedVerbs []string,
) []string {
	if isRestrictedAPIResource(roleDefinition, apiGroup, resource) ||
		resource.Namespaced != roleDefinition.Spec.ScopeNamespaced {
		return nil
	}

	verbs := make([]string, 0, len(resource.Verbs))
	for _, verb := range resource.Verbs {
		if policy.ContainsStringOrWildcard(roleDefinition.Spec.RestrictedVerbs, verb) ||
			policy.ContainsStringOrWildcard(apiGroupRestrictedVerbs, verb) {
			continue
		}
		verbs = append(verbs, verb)
	}
	return verbs
}

func isRestrictedAPIResource(roleDefinition *authorizationv1alpha1.RoleDefinition, apiGroup string, resource metav1.APIResource) bool {
	return slices.ContainsFunc(roleDefinition.Spec.RestrictedResources, func(rule metav1.APIResource) bool {
		return restrictedAPIResourceMatches(resource.Name, apiGroup, rule, false)
	})
}

func addAPIResourceAccess(resourcesByAPIGroupAndName map[string]*apiResourceAccess, apiGroup, resourceName string, verbs []string) {
	key := fmt.Sprintf("%s|%s", apiGroup, resourceName)
	access, exists := resourcesByAPIGroupAndName[key]
	if !exists {
		access = &apiResourceAccess{
			apiGroup: apiGroup,
			name:     resourceName,
			verbs:    make(map[string]struct{}, len(verbs)),
		}
		resourcesByAPIGroupAndName[key] = access
	}
	for _, verb := range verbs {
		access.verbs[verb] = struct{}{}
	}
}

func buildPolicyRulesByAPIGroupAndVerbs(resourcesByAPIGroupAndName map[string]*apiResourceAccess) map[string]*rbacv1.PolicyRule {
	rulesByAPIGroupAndVerbs := make(map[string]*rbacv1.PolicyRule)
	for _, access := range resourcesByAPIGroupAndName {
		verbs := make([]string, 0, len(access.verbs))
		for verb := range access.verbs {
			verbs = append(verbs, verb)
		}
		slices.Sort(verbs)

		key := fmt.Sprintf("%s|%v", access.apiGroup, verbs)
		existingRule, exists := rulesByAPIGroupAndVerbs[key]
		if !exists {
			existingRule = &rbacv1.PolicyRule{
				APIGroups: []string{access.apiGroup},
				Verbs:     verbs,
			}
			rulesByAPIGroupAndVerbs[key] = existingRule
		}
		existingRule.Resources = append(existingRule.Resources, access.name)
	}
	return rulesByAPIGroupAndVerbs
}
