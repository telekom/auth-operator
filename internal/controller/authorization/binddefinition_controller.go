package authorization

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	librarypatch "github.com/telekom/t-caas-go-library/pkg/patch"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/ssa"
	conditions "github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/discovery"
	"github.com/telekom/auth-operator/pkg/helpers"
	"github.com/telekom/auth-operator/pkg/indexer"
	"github.com/telekom/auth-operator/pkg/metrics"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
	"github.com/telekom/auth-operator/pkg/tracing"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

const (
	// DefaultRequeueInterval is the interval at which resources are re-reconciled
	// to ensure drift from manual modifications is corrected.
	//
	// This interval serves multiple purposes:
	// 1. Drift Correction: If someone manually modifies a managed RBAC resource,
	//    the next reconciliation will restore the desired state.
	// 2. Namespace Discovery: New namespaces matching selectors will be picked up
	//    within this interval, creating the appropriate bindings.
	// 3. Resilience: Acts as a safety net in case watch events are missed due to
	//    temporary network issues or API server restarts.
	//
	// The 60-second interval balances responsiveness with API server load. For clusters
	// with many resources, this can be tuned via the operator's configuration.
	//
	// Used by: RoleDefinitionReconciler, BindDefinitionReconciler.
	DefaultRequeueInterval = 60 * time.Second

	// RoleRefRequeueInterval is exported for backwards compatibility and tests.
	//
	// Deprecated: The controller now uses exponential backoff via
	// calculateMissingRoleRefBackoff() instead of a fixed interval.
	RoleRefRequeueInterval = 10 * time.Second

	// roleRefRequeueBase is the initial requeue interval when role references
	// are missing. The interval grows exponentially until roleRefRequeueMax.
	roleRefRequeueBase = 10 * time.Second

	// roleRefRequeueMax caps the exponential backoff at 5 minutes so that
	// permanently missing roles don't spin-loop endlessly yet still
	// self-heal within a reasonable window once they appear.
	roleRefRequeueMax = 5 * time.Minute

	// roleBindingRecreateRequeueInterval is used after deleting a RoleBinding
	// whose immutable roleRef must change. The next pass should wait for the
	// old binding to disappear before applying the replacement.
	roleBindingRecreateRequeueInterval = 2 * time.Second

	// handoverRequeueInterval and handoverTimeout limit how often and how long a BindDefinition that
	// gives up a shared ServiceAccount looks whether another one owns it. The time covers two
	// periodic reconciles of the other one.
	handoverRequeueInterval = 5 * time.Second
	handoverTimeout         = 2 * DefaultRequeueInterval

	// maxActiveNamespaceNamesToLog bounds namespace-name logging to avoid
	// oversized log lines that include large namespace sets.
	maxActiveNamespaceNamesToLog = 20
)

func summarizeNamespaceNames(namespaces []corev1.Namespace, limit int) []string {
	names := make([]string, 0, len(namespaces))
	for _, ns := range namespaces {
		names = append(names, ns.Name)
	}

	if limit <= 0 || len(names) <= limit {
		slices.Sort(names)
		return names
	}

	summary := append([]string{}, names[:limit]...)
	summary = append(summary, fmt.Sprintf("... +%d more", len(names)-limit))
	return summary
}

// ErrMissingRoleRefs indicates that one or more referenced roles do not exist in the cluster.
var ErrMissingRoleRefs = errors.New("missing role references")

var errRoleBindingRecreatePending = errors.New("role binding recreate pending")

var errServiceAccountHandoverPending = errors.New("ServiceAccount handover pending")

// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=binddefinitions,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=binddefinitions/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=binddefinitions/finalizers,verbs=update
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterrolebindings,verbs=get;list;watch;create;patch;delete
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=rolebindings,verbs=get;list;watch;create;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch;update
// +kubebuilder:rbac:groups="events.k8s.io",resources=events,verbs=create;patch;update
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=create;delete;get;list;patch;watch

// BindDefinitionReconciler defines the reconciler for BindDefinition and reconciles a BindDefinition object.
type BindDefinitionReconciler struct {
	client                client.Client
	reader                client.Reader
	scheme                *runtime.Scheme
	RoleBindingTerminator *RoleBindingTerminator
	recorder              events.EventRecorder
	tracer                trace.Tracer
	handovers             sync.Map // handoverKey -> start of the wait
}

// setTracer implements tracerSetter.
func (r *BindDefinitionReconciler) setTracer(t trace.Tracer) { r.tracer = t }

// NewBindDefinitionReconciler creates a new BindDefinition reconciler.
// Uses the manager's cached client for improved performance.
func NewBindDefinitionReconciler(
	cachedClient client.Client,
	config *rest.Config,
	scheme *runtime.Scheme,
	recorder events.EventRecorder,
	resourceTracker *discovery.ResourceTracker,
	opts ...ReconcilerOption,
) (*BindDefinitionReconciler, error) {
	rbTerminator, err := NewRoleBindingTerminator(cachedClient, config, scheme, recorder, resourceTracker)
	if err != nil {
		return nil, fmt.Errorf("unable to create rolebinding terminator: %w", err)
	}

	r := &BindDefinitionReconciler{
		client:                cachedClient,
		reader:                cachedClient,
		scheme:                scheme,
		recorder:              recorder,
		RoleBindingTerminator: rbTerminator,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r, nil
}

// SetupWithManager sets up the controller with the Manager.
// Watches namespaces with a predicate that filters out annotation-only updates,
// passing through label changes, phase transitions, and deletes for finalizer cleanup.
func (r *BindDefinitionReconciler) SetupWithManager(mgr ctrl.Manager, concurrency int) error {
	if r.RoleBindingTerminator == nil {
		return fmt.Errorf("RoleBindingTerminator is nil - use NewBindDefinitionReconciler to create the reconciler")
	}
	if err := r.RoleBindingTerminator.SetupWithManager(mgr, concurrency); err != nil {
		return fmt.Errorf("unable to set up RoleBinding terminator: %w", err)
	}
	if r.reader == nil || r.reader == r.client {
		r.reader = mgr.GetAPIReader()
	}
	return ctrl.NewControllerManagedBy(mgr).
		// Skip status-only updates: our own status writes would trigger the next attempt at once and bypass the
		// backoff. Labels are copied to the bindings and annotations hold settings such as missing-role-policy,
		// but neither changes the generation. A deletion request does.
		For(&authorizationv1alpha1.BindDefinition{}, builder.WithPredicates(predicate.Or(
			predicate.GenerationChangedPredicate{},
			predicate.LabelChangedPredicate{},
			predicate.AnnotationChangedPredicate{},
		))).
		WithOptions(controllerOptions(concurrency)).
		// watch namespaces to:
		// - refresh bindings when labels change
		// - remove finalizers of owned resources during termination
		// The predicate filters out annotation-only and non-phase status updates
		// to avoid O(N×M) fan-out on events that cannot affect namespace matching.
		// Phase transitions (e.g. Active → Terminating) are the primary signal
		// for finalizer cleanup. Delete events are also passed through as a
		// safety net, although by the time a namespace delete event fires the
		// object is typically already gone from the API server.
		Watches(&corev1.Namespace{},
			handler.EnqueueRequestsFromMapFunc(r.namespaceToBindDefinitionRequests),
			builder.WithPredicates(namespaceLabelOrPhaseChangePredicate()),
		).

		// watch owned ClusterRoleBindings to detect external drift
		Owns(&rbacv1.ClusterRoleBinding{}).

		// watch owned ServiceAccounts to detect external drift
		Owns(&corev1.ServiceAccount{}).

		// watch RoleBindings and enqueue BindDefinition owner
		Watches(
			&rbacv1.RoleBinding{},
			handler.EnqueueRequestForOwner(mgr.GetScheme(), mgr.GetRESTMapper(), &authorizationv1alpha1.BindDefinition{}, handler.OnlyControllerOwner())).
		Complete(r)
}

// namespaceToBindDefinitionRequests maps a Namespace event to reconcile
// requests for all BindDefinitions whose namespace selectors or explicit
// namespace references match the changed namespace.
func (r *BindDefinitionReconciler) namespaceToBindDefinitionRequests(ctx context.Context, obj client.Object) []reconcile.Request {
	logger := log.FromContext(ctx)
	logger.V(2).Info("namespaceToBindDefinitionRequests triggered", "objectName", obj.GetName(), "objectNamespace", obj.GetNamespace())

	// Type assertion to ensure obj is a Namespace.
	namespace, ok := obj.(*corev1.Namespace)
	if !ok {
		logger.Error(fmt.Errorf("unexpected type"), "Expected *Namespace", "got", fmt.Sprintf("%T", obj))
		return nil
	}

	logger.V(2).Info("processing namespace event", "namespace", namespace.Name, "phase", namespace.Status.Phase)

	// List only BindDefinitions with at least one RoleBinding — cluster-only
	// BindDefinitions (no RoleBindings) never need reconciliation on namespace
	// events because they produce no namespace-scoped RBAC objects.
	bindDefList := &authorizationv1alpha1.BindDefinitionList{}
	err := r.client.List(ctx, bindDefList,
		client.MatchingFields{indexer.BindDefinitionHasRoleBindingsField: indexer.BindDefinitionHasRoleBindingsTrue},
	)
	if err != nil {
		logger.Error(err, "failed to list BindDefinition resources", "namespace", namespace.Name)
		return nil
	}

	logger.V(3).Info("found BindDefinitions", "namespace", namespace.Name, "bindDefinitionCount", len(bindDefList.Items))

	// Filter BindDefinitions to only those whose namespace selectors could
	// match this namespace, reducing unnecessary reconciliations.
	requests := make([]reconcile.Request, 0, len(bindDefList.Items))
	for i := range bindDefList.Items {
		bindDef := &bindDefList.Items[i]
		if !bindDefinitionMatchesNamespace(bindDef, namespace) {
			logger.V(3).Info("skipping BindDefinition (no matching namespace routing criteria)",
				"namespace", namespace.Name, "bindDefinition", bindDef.Name)
			metrics.NamespaceFanoutSkipped.Inc()
			continue
		}
		logger.V(3).Info("enqueuing BindDefinition reconciliation",
			"namespace", namespace.Name, "bindDefinition", bindDef.Name)
		metrics.NamespaceFanoutEnqueued.Inc()
		requests = append(requests, reconcile.Request{
			NamespacedName: types.NamespacedName{
				Name:      bindDef.Name,
				Namespace: bindDef.Namespace,
			},
		})
	}

	logger.V(2).Info("returning reconciliation requests",
		"namespace", namespace.Name,
		"requestCount", len(requests),
		"totalBindDefinitions", len(bindDefList.Items))
	return requests
}

// namespaceLabelOrPhaseChangePredicate returns a predicate that passes namespace
// events only when labels change or the namespace phase transitions (e.g. to
// Terminating). Annotation-only and status-only updates are filtered out,
// avoiding expensive O(N×M) fan-out for events that cannot affect namespace
// selector matching.
func namespaceLabelOrPhaseChangePredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(_ event.CreateEvent) bool { return true },
		DeleteFunc: func(_ event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectOld == nil || e.ObjectNew == nil {
				return true
			}
			// Trigger on label changes (affects namespace selector matching).
			// maps.Equal treats nil and empty maps as equal, so we only trigger
			// on real label changes, not on "no labels" vs empty-map differences.
			if !maps.Equal(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels()) {
				return true
			}
			// Trigger on phase changes (e.g. Active → Terminating).
			oldNS, ok1 := e.ObjectOld.(*corev1.Namespace)
			newNS, ok2 := e.ObjectNew.(*corev1.Namespace)
			if ok1 && ok2 && oldNS.Status.Phase != newNS.Status.Phase {
				return true
			}
			return false
		},
		GenericFunc: func(_ event.GenericEvent) bool { return false },
	}
}

// bindDefinitionMatchesNamespace reports whether a Namespace event can affect a
// BindDefinition's desired RoleBindings. Selector-backed bindings must
// reconcile on namespace label events even when the current labels no longer
// match, because label removals need immediate stale RoleBinding cleanup.
// BindDefinitions with no roleBindings (cluster-only) are skipped. During
// namespace termination, all BDs with roleBindings are matched to ensure
// finalizer cleanup.
func bindDefinitionMatchesNamespace(bd *authorizationv1alpha1.BindDefinition, ns *corev1.Namespace) bool {
	if len(bd.Spec.RoleBindings) == 0 {
		// Cluster-only BD — no namespace-scoped work needed.
		return false
	}

	// During namespace termination, match all BDs with roleBindings to
	// ensure owned resources are cleaned up via finalizers.
	if conditions.IsNamespaceTerminating(ns) {
		return true
	}

	for _, rb := range bd.Spec.RoleBindings {
		// Explicit namespace takes precedence over selectors for the same binding.
		if rb.Namespace != "" {
			if rb.Namespace == ns.Name {
				return true
			}
			continue
		}
		// Any selector can be affected by label changes on this namespace.
		if len(rb.NamespaceSelector) > 0 {
			return true
		}
	}
	return false
}

// serviceAccountUse says how far the other BindDefinitions are with a ServiceAccount. A higher value wins.
type serviceAccountUse int

const (
	serviceAccountUnused   serviceAccountUse = iota // no other live BindDefinition lists the account.
	serviceAccountWanted                            // one lists it, but has no owner reference on it yet.
	serviceAccountAdopting                          // one has an owner reference, but not the account in its status yet.
	serviceAccountOwned                             // one has both. Without the status it would treat the account as external.
)

// serviceAccountUseByOthers reports the use of sa by live BindDefinitions other than currentBindDefName.
func (r *BindDefinitionReconciler) serviceAccountUseByOthers(
	ctx context.Context,
	currentBindDefName string,
	sa *corev1.ServiceAccount,
) (serviceAccountUse, error) {
	bindDefList := &authorizationv1alpha1.BindDefinitionList{}
	if err := r.ownershipReader().List(ctx, bindDefList); err != nil {
		return serviceAccountUnused, fmt.Errorf("list BindDefinitions: %w", err)
	}
	use := serviceAccountUnused
	for i := range bindDefList.Items {
		bindDef := &bindDefList.Items[i]
		if bindDef.Name == currentBindDefName || !bindDef.DeletionTimestamp.IsZero() ||
			!containsServiceAccount(bindDef.Spec.Subjects, sa) {
			continue
		}
		switch {
		case hasOwnerRef(sa, bindDef) && containsServiceAccount(bindDef.Status.GeneratedServiceAccounts, sa):
			return serviceAccountOwned, nil
		case hasOwnerRef(sa, bindDef):
			use = serviceAccountAdopting
		case !slices.Contains(bindDef.Spec.ExternalServiceAccountRefs, authorizationv1alpha1.SARef{Namespace: sa.Namespace, Name: sa.Name}):
			use = max(use, serviceAccountWanted)
		}
	}
	return use, nil
}

func containsServiceAccount(subjects []rbacv1.Subject, sa *corev1.ServiceAccount) bool {
	return slices.ContainsFunc(subjects, func(subject rbacv1.Subject) bool {
		return subject.Kind == authorizationv1alpha1.BindSubjectServiceAccount &&
			subject.Name == sa.Name && subject.Namespace == sa.Namespace
	})
}

// waitForHandover reports whether bindDef must keep sa for now, because another BindDefinition is
// about to become its owner. The other one accepts the account as managed only while bindDef exists,
// owns the account and lists it in its status. The start of the wait is in memory on purpose: after
// a restart the other BindDefinition gets the full time again.
func (r *BindDefinitionReconciler) waitForHandover(
	bindDef *authorizationv1alpha1.BindDefinition,
	sa *corev1.ServiceAccount,
	use serviceAccountUse,
) bool {
	key := handoverKey(bindDef, sa.Namespace, sa.Name)
	if use != serviceAccountWanted && use != serviceAccountAdopting ||
		!hasOwnerRef(sa, bindDef) || !containsServiceAccount(bindDef.Status.GeneratedServiceAccounts, sa) {
		r.handovers.Delete(key)
		return false
	}
	start, waiting := r.handovers.LoadOrStore(key, time.Now())
	if !waiting {
		r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal,
			authorizationv1alpha1.EventReasonServiceAccountRetained, authorizationv1alpha1.EventActionDelete,
			"Keeping ServiceAccount %s/%s for up to %s until another BindDefinition that lists it owns it",
			sa.Namespace, sa.Name, handoverTimeout)
	}
	// The entry stays until the account is deleted or released. A failed delete must not start a new wait.
	return time.Since(start.(time.Time)) < handoverTimeout
}

func handoverKey(bindDef *authorizationv1alpha1.BindDefinition, saNamespace, saName string) string {
	return string(bindDef.UID) + "/" + saNamespace + "/" + saName
}

// requeueForHandover shortens the requeue while bindDef waits for a handover.
func (r *BindDefinitionReconciler) requeueForHandover(bindDef *authorizationv1alpha1.BindDefinition, result ctrl.Result) ctrl.Result {
	pending := slices.ContainsFunc(bindDef.Status.GeneratedServiceAccounts, func(subject rbacv1.Subject) bool {
		_, waiting := r.handovers.Load(handoverKey(bindDef, subject.Namespace, subject.Name))
		return waiting
	})
	if pending && result.RequeueAfter > handoverRequeueInterval {
		result.RequeueAfter = handoverRequeueInterval
	}
	return result
}

// Reconcile handles the reconciliation loop for BindDefinition resources.
// It manages the lifecycle of role bindings based on the BindDefinition spec.
// Status updates use Server-Side Apply (SSA) to avoid race conditions.
func (r *BindDefinitionReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, retErr error) {
	startTime := time.Now()
	logger := log.FromContext(ctx)

	// Start tracing span
	if r.tracer != nil {
		var span trace.Span
		ctx, span = r.tracer.Start(ctx, "reconcile.BindDefinition",
			trace.WithAttributes(
				tracing.AttrController.String("BindDefinition"),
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
		"bindDefinition", req.Name,
		"namespace", req.Namespace)

	// Track reconcile duration on exit
	defer func() {
		duration := time.Since(startTime)
		metrics.ReconcileDuration.WithLabelValues(metrics.ControllerBindDefinition).Observe(duration.Seconds())
		logger.V(1).Info("=== Reconcile END ===",
			"bindDefinition", req.Name,
			"duration", duration.String())
	}()

	// Fetching the BindDefinition custom resource from Kubernetes API
	logger.V(2).Info("Fetching BindDefinition from API",
		"bindDefinition", req.Name)
	bindDefinition := &authorizationv1alpha1.BindDefinition{}
	err := r.client.Get(ctx, req.NamespacedName, bindDefinition)
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(1).Info("BindDefinition not found (deleted), skipping reconcile",
				"bindDefinition", req.Name)
			deleteBindDefinitionMetricSeries(req.Name)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultSkipped).Inc()
			return ctrl.Result{}, nil
		}
		logger.Error(err, "Failed to fetch BindDefinition",
			"bindDefinition", req.Name)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("fetch BindDefinition %s: %w", req.NamespacedName, err)
	}

	logger.V(2).Info("BindDefinition fetched successfully",
		"bindDefinition", bindDefinition.Name,
		"generation", bindDefinition.Generation,
		"resourceVersion", bindDefinition.ResourceVersion,
		"isDeleting", !bindDefinition.DeletionTimestamp.IsZero(),
		"subjectCount", len(bindDefinition.Spec.Subjects),
		"clusterRoleRefCount", len(bindDefinition.Spec.ClusterRoleBindings.ClusterRoleRefs),
		"roleBindingCount", len(bindDefinition.Spec.RoleBindings))

	// Check if controller should reconcile BindDefinition delete
	if !bindDefinition.DeletionTimestamp.IsZero() {
		logger.V(1).Info("BindDefinition marked for deletion, starting delete reconcile",
			"bindDefinition", bindDefinition.Name,
			"deletionTimestamp", bindDefinition.DeletionTimestamp.Time)
		result, err := r.reconcileDelete(ctx, bindDefinition)
		switch {
		case err != nil:
			logger.Error(err, "Delete reconcile failed",
				"bindDefinition", bindDefinition.Name)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
		case result.RequeueAfter > 0:
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultDegraded).Inc()
		default:
			logger.V(1).Info("Delete reconcile completed successfully",
				"bindDefinition", bindDefinition.Name)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultFinalized).Inc()
			deleteBindDefinitionMetricSeries(bindDefinition.Name)
		}
		return result, err
	}

	defer func() { result = r.requeueForHandover(bindDefinition, result) }()

	// Mark as Reconciling (kstatus) - this will be batched with final status update via SSA
	logger.V(2).Info("Marking BindDefinition as Reconciling",
		"bindDefinition", bindDefinition.Name,
		"generation", bindDefinition.Generation)
	conditions.MarkReconciling(bindDefinition, bindDefinition.Generation,
		authorizationv1alpha1.ReconcilingReasonProgressing, authorizationv1alpha1.ReconcilingMessageProgressing)
	bindDefinition.Status.ObservedGeneration = bindDefinition.Generation

	if !controllerutil.ContainsFinalizer(bindDefinition, authorizationv1alpha1.BindDefinitionFinalizer) {
		logger.V(2).Info("Adding finalizer to BindDefinition",
			"bindDefinition", bindDefinition.Name)
		if _, err := librarypatch.EnsureFinalizer(ctx, r.client, bindDefinition, authorizationv1alpha1.BindDefinitionFinalizer); err != nil {
			logger.Error(err, "Failed to add finalizer",
				"bindDefinition", bindDefinition.Name)
			r.markFailed(ctx, bindDefinition, err)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
			return ctrl.Result{}, fmt.Errorf("add finalizer to BindDefinition %s: %w", bindDefinition.Name, err)
		}
		r.recorder.Eventf(bindDefinition, nil, corev1.EventTypeNormal, authorizationv1alpha1.EventReasonFinalizer, authorizationv1alpha1.EventActionFinalizerAdd, "Adding finalizer to BindDefinition %s", bindDefinition.Name)
	}

	// Batch condition - finalizer set
	conditions.MarkTrue(bindDefinition, authorizationv1alpha1.FinalizerCondition, bindDefinition.Generation, authorizationv1alpha1.FinalizerReason, authorizationv1alpha1.FinalizerMessage)

	// Collect namespaces once for both create and update paths.
	// This avoids duplicate API calls to list namespaces.
	logger.V(2).Info("Collecting namespaces for BindDefinition",
		"bindDefinition", bindDefinition.Name)
	namespaceSet, perRoleBindingNamespaces, missingTargetNamespaces, err := r.collectNamespaces(ctx, bindDefinition)
	if err != nil {
		logger.Error(err, "Unable to collect namespaces", "bindDefinitionName", bindDefinition.Name)
		r.markFailed(ctx, bindDefinition, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("collect namespaces for BindDefinition %s: %w", bindDefinition.Name, err)
	}
	logger.V(2).Info("Namespaces collected",
		"bindDefinition", bindDefinition.Name,
		"totalNamespaces", len(namespaceSet))

	activeNamespaces := r.filterActiveNamespaces(ctx, bindDefinition, namespaceSet)
	if logger.V(2).Enabled() {
		logger.V(2).Info("Active namespaces filtered",
			"bindDefinition", bindDefinition.Name,
			"activeNamespaceCount", len(activeNamespaces),
			"activeNamespaceNames", summarizeNamespaceNames(activeNamespaces, maxActiveNamespaceNamesToLog))
	}
	metrics.NamespacesActive.WithLabelValues(bindDefinition.Name).Set(float64(len(activeNamespaces)))

	// Reconcile all resources using ensure pattern (create-or-update via SSA)
	logger.V(2).Info("Starting resource reconciliation",
		"bindDefinition", bindDefinition.Name,
		"subjects", len(bindDefinition.Spec.Subjects),
		"clusterRoleRefs", len(bindDefinition.Spec.ClusterRoleBindings.ClusterRoleRefs),
		"roleBindings", len(bindDefinition.Spec.RoleBindings))
	missingRoleRefCount, err := r.reconcileResources(ctx, bindDefinition, activeNamespaces, perRoleBindingNamespaces)
	if err != nil {
		err = r.pruneAfterReconcileError(ctx, bindDefinition, perRoleBindingNamespaces, err)
		return r.handleReconcileResourcesError(ctx, bindDefinition, missingRoleRefCount, err)
	}
	logger.V(2).Info("Resource reconciliation completed",
		"bindDefinition", bindDefinition.Name,
		"missingRoleRefCount", missingRoleRefCount)

	desiredCRBs, desiredRBs, err := bindDefinitionDesiredBindingKeys(bindDefinition, perRoleBindingNamespaces)
	if err != nil {
		logger.Error(err, "Failed to compute desired BindDefinition resource keys",
			"bindDefinition", bindDefinition.Name)
		r.markFailed(ctx, bindDefinition, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, err
	}
	if err := r.pruneStaleBindingResources(ctx, bindDefinition, desiredCRBs, desiredRBs, r.client); err != nil {
		logger.Error(err, "Failed to prune stale BindDefinition resources",
			"bindDefinition", bindDefinition.Name)
		r.markFailed(ctx, bindDefinition, err)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, err
	}
	if len(missingTargetNamespaces) > 0 {
		requeueAfter := DefaultRequeueInterval
		markRoleRefsInvalid := missingRoleRefCount == 0
		if missingRoleRefCount > 0 {
			requeueAfter = calculateMissingRoleRefBackoff(bindDefinition)
		}
		return r.handleMissingTargetNamespaces(ctx, bindDefinition, missingTargetNamespaces, markRoleRefsInvalid, requeueAfter)
	}

	// External ServiceAccounts belong to another controller. Their absence is
	// reported by ServiceAccountRefsReady, but does not block applied bindings.
	if len(bindDefinition.Status.SkippedServiceAccounts) > 0 {
		r.recorder.Eventf(bindDefinition, nil, corev1.EventTypeWarning,
			authorizationv1alpha1.EventReasonServiceAccountSkipped, authorizationv1alpha1.EventActionValidate,
			"ServiceAccount subjects were skipped and not created: %v", bindDefinition.Status.SkippedServiceAccounts)
	}

	// Mark Ready and apply final status via SSA (kstatus)
	logger.V(2).Info("Marking BindDefinition as Ready and applying status",
		"bindDefinition", bindDefinition.Name,
		"generation", bindDefinition.Generation,
		"missingRoleRefCount", missingRoleRefCount)
	bindDefinition.Status.BindReconciled = true
	r.markReady(ctx, bindDefinition)

	// Apply status via SSA and surface errors so the controller retries if status patch fails
	if err := r.applyStatus(ctx, bindDefinition); err != nil {
		logger.Error(err, "Failed to apply BindDefinition status",
			"bindDefinition", bindDefinition.Name)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, err
	}
	logger.V(2).Info("Status applied successfully",
		"bindDefinition", bindDefinition.Name,
		"observedGeneration", bindDefinition.Status.ObservedGeneration)

	// Use exponential backoff when role references are missing so the condition
	// self-heals quickly on first occurrence but doesn't waste API calls when
	// references stay missing for a long time (e.g. misconfiguration).
	if missingRoleRefCount > 0 {
		backoff := calculateMissingRoleRefBackoff(bindDefinition)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultDegraded).Inc()
		logger.Info("Requeuing with backoff due to missing role references",
			"bindDefinition", bindDefinition.Name,
			"missingCount", missingRoleRefCount,
			"requeueAfter", backoff)
		return ctrl.Result{RequeueAfter: backoff}, nil
	}

	logger.V(1).Info("Reconcile completed successfully",
		"bindDefinition", bindDefinition.Name,
		"requeueAfter", DefaultRequeueInterval)
	metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultSuccess).Inc()
	return ctrl.Result{RequeueAfter: DefaultRequeueInterval}, nil
}

// pruneAfterReconcileError removes outdated bindings although reconcileErr stopped the reconcile, so that a lasting
// error in one binding does not keep access alive that the spec no longer grants. It returns the error to report.
func (r *BindDefinitionReconciler) pruneAfterReconcileError(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
	perRoleBindingNamespaces [][]corev1.Namespace,
	reconcileErr error,
) error {
	if errors.Is(reconcileErr, ErrMissingRoleRefs) {
		return reconcileErr // handleMissingRoleRefsError removes all bindings
	}
	desiredCRBs, desiredRBs, err := bindDefinitionDesiredBindingKeys(bindDefinition, perRoleBindingNamespaces)
	if err != nil {
		return errors.Join(reconcileErr, err)
	}
	if err := r.pruneStaleBindingResources(ctx, bindDefinition, desiredCRBs, desiredRBs, r.client); err != nil {
		err = fmt.Errorf("prune stale bindings after reconcile error: %w", err)
		if errors.Is(reconcileErr, errRoleBindingRecreatePending) {
			return err // waiting for the recreation is no failure and would hide this one
		}
		return errors.Join(reconcileErr, err)
	}
	return reconcileErr
}

func (r *BindDefinitionReconciler) handleReconcileResourcesError(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
	missingRoleRefCount int,
	err error,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	if errors.Is(err, errRoleBindingRecreatePending) {
		logger.Info("Requeuing after deleting RoleBinding before immutable roleRef change",
			"bindDefinition", bindDefinition.Name,
			"requeueAfter", roleBindingRecreateRequeueInterval)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultDegraded).Inc()
		return ctrl.Result{RequeueAfter: roleBindingRecreateRequeueInterval}, nil
	}

	if errors.Is(err, ErrMissingRoleRefs) {
		return r.handleMissingRoleRefsError(ctx, bindDefinition, missingRoleRefCount)
	}

	logger.Error(err, "Error occurred in reconcileResources",
		"bindDefinition", bindDefinition.Name)
	r.markFailed(ctx, bindDefinition, err)
	metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
	metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
	return ctrl.Result{}, err
}

func (r *BindDefinitionReconciler) handleMissingRoleRefsError(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
	missingRoleRefCount int,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	logger.Info("Reconciliation blocked by missing-role-policy=error",
		"bindDefinition", bindDefinition.Name,
		"missingCount", missingRoleRefCount)

	if pruneErr := r.pruneStaleBindingResources(ctx, bindDefinition, map[string]struct{}{}, map[string]struct{}{}, r.client); pruneErr != nil {
		logger.Error(pruneErr, "Failed to prune BindDefinition bindings after missing-role-policy=error",
			"bindDefinition", bindDefinition.Name)
		r.markFailed(ctx, bindDefinition, pruneErr)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("prune BindDefinition %s bindings after missing role refs: %w", bindDefinition.Name, pruneErr)
	}

	metrics.DeleteManagedResourceSeries(metrics.ControllerBindDefinition, bindDefinition.Name)
	r.markFailed(ctx, bindDefinition, ErrMissingRoleRefs)
	metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultDegraded).Inc()
	return ctrl.Result{RequeueAfter: RoleRefRequeueInterval}, nil
}

// calculateMissingRoleRefBackoff returns an exponential backoff duration for
// missing role references. It derives the interval from how long the
// RoleRefsValid condition has been False — the longer it's been False, the
// longer the next retry. This avoids wasting API calls on permanently
// misconfigured BindDefinitions while still self-healing quickly on transient
// ordering issues.
//
// Formula: min(roleRefRequeueBase << floor(elapsed/60s), roleRefRequeueMax)
// Examples: 0-59s → 10s, 60-119s → 20s, 120-179s → 40s, 180-239s → 80s, >~5min → 5min cap.
func calculateMissingRoleRefBackoff(bd *authorizationv1alpha1.BindDefinition) time.Duration {
	cond := conditions.Get(bd, authorizationv1alpha1.RoleRefValidCondition)
	if cond == nil || cond.Status != metav1.ConditionFalse {
		// First time condition goes False — use base interval.
		return roleRefRequeueBase
	}

	elapsed := time.Since(cond.LastTransitionTime.Time)
	if elapsed < 0 {
		elapsed = 0
	}

	// Number of doublings: one per 60 s elapsed, capped to prevent overflow.
	doublings := int(elapsed.Seconds() / 60)
	const maxDoublings = 5 // 2^5 * 10 s = 320 s > roleRefRequeueMax
	if doublings > maxDoublings {
		return roleRefRequeueMax
	}

	interval := roleRefRequeueBase << doublings
	if interval > roleRefRequeueMax {
		return roleRefRequeueMax
	}
	if interval < roleRefRequeueBase {
		return roleRefRequeueBase
	}
	return interval
}

// reconcileResources ensures all resources managed by the BindDefinition exist
// and are up-to-date.  It returns the number of role references that could not
// be resolved (0 = all valid).  The caller uses this to choose a shorter
// requeue interval so the RoleRefsValid condition self-heals.
func (r *BindDefinitionReconciler) reconcileResources(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
	activeNamespaces []corev1.Namespace,
	perRoleBindingNamespaces [][]corev1.Namespace,
) (int, error) {
	logger := log.FromContext(ctx)

	logger.V(2).Info("reconcileResources: Starting",
		"bindDefinition", bindDefinition.Name,
		"activeNamespaceCount", len(activeNamespaces))

	// Determine the missing-role-ref policy from the annotation.
	policy := bindDefinition.GetMissingRolePolicy()
	logger.V(2).Info("reconcileResources: Using missing-role policy",
		"bindDefinition", bindDefinition.Name,
		"policy", string(policy))

	// Validate role references exist - behaviour depends on the configured policy.
	missingCount := 0
	if policy != authorizationv1alpha1.MissingRolePolicyIgnore {
		logger.V(3).Info("reconcileResources: Validating role references",
			"bindDefinition", bindDefinition.Name)
		missingRoles, err := r.validateRoleReferences(ctx, bindDefinition)
		if err != nil {
			return 0, fmt.Errorf("validate role references for %s: %w", bindDefinition.Name, err)
		}
		missingCount = len(missingRoles)
		metrics.RoleRefsMissing.WithLabelValues(bindDefinition.Name).Set(float64(missingCount))
		bindDefinition.Status.MissingRoleRefs = missingRoles // Store names in status
		logger.V(2).Info("reconcileResources: Role reference validation complete",
			"bindDefinition", bindDefinition.Name,
			"missingCount", missingCount,
			"missingRoles", missingRoles)
		if missingCount > 0 {
			conditions.MarkFalse(bindDefinition, authorizationv1alpha1.RoleRefValidCondition, bindDefinition.Generation,
				authorizationv1alpha1.RoleRefInvalidReason, authorizationv1alpha1.RoleRefInvalidMessage, missingRoles)

			if policy == authorizationv1alpha1.MissingRolePolicyError {
				// Error mode: block reconciliation entirely.
				r.recorder.Eventf(bindDefinition, nil, corev1.EventTypeWarning, authorizationv1alpha1.EventReasonRoleRefNotFound, authorizationv1alpha1.EventActionValidate,
					"Reconciliation blocked (missing-role-policy=error): referenced roles not found: %v. Will retry in %s.", missingRoles, RoleRefRequeueInterval)
				return missingCount, fmt.Errorf("%w (policy=error): %v", ErrMissingRoleRefs, missingRoles)
			}

			// Warn mode (default): log, emit event, and continue creating bindings.
			logger.Info("Some referenced roles do not exist - bindings will be created but may not be effective",
				"bindDefinitionName", bindDefinition.Name, "missingRoles", missingRoles)
			r.recorder.Eventf(bindDefinition, nil, corev1.EventTypeWarning, authorizationv1alpha1.EventReasonRoleRefNotFound, authorizationv1alpha1.EventActionValidate,
				"Referenced roles not found: %v. Bindings will be created but ineffective until roles exist. Will requeue with backoff.", missingRoles)
		} else {
			conditions.MarkTrue(bindDefinition, authorizationv1alpha1.RoleRefValidCondition, bindDefinition.Generation,
				authorizationv1alpha1.RoleRefValidReason, authorizationv1alpha1.RoleRefValidMessage)
		}
	} else {
		// Ignore mode: skip validation, clear status, and report that validation
		// was intentionally skipped.
		logger.V(2).Info("reconcileResources: Skipping role reference validation (policy=ignore)",
			"bindDefinition", bindDefinition.Name)
		bindDefinition.Status.MissingRoleRefs = nil
		metrics.RoleRefsMissing.WithLabelValues(bindDefinition.Name).Set(0)
		conditions.MarkUnknown(bindDefinition, authorizationv1alpha1.RoleRefValidCondition, bindDefinition.Generation,
			authorizationv1alpha1.RoleRefValidationSkippedReason, authorizationv1alpha1.RoleRefValidationSkippedMessage)
	}

	// Ensure ServiceAccounts
	logger.V(2).Info("reconcileResources: Ensuring ServiceAccounts",
		"bindDefinition", bindDefinition.Name,
		"subjectCount", len(bindDefinition.Spec.Subjects))
	previousGeneratedSAs := append([]rbacv1.Subject(nil), bindDefinition.Status.GeneratedServiceAccounts...)
	generatedSAs, externalSAs, err := r.ensureServiceAccounts(ctx, bindDefinition)
	if err != nil {
		return 0, fmt.Errorf("ensure ServiceAccounts: %w", err)
	}
	logger.V(2).Info("reconcileResources: ServiceAccounts ensured",
		"bindDefinition", bindDefinition.Name,
		"generatedCount", len(generatedSAs),
		"externalCount", len(externalSAs))
	desiredSAs := bindDefinitionDesiredServiceAccountsWithExternalRefs(generatedSAs, bindDefinition.Spec.ExternalServiceAccountRefs)
	// Ownership transfer may not have reached the informer cache before pruning.
	for _, externalSA := range externalSAs {
		desiredSAs[externalSA] = struct{}{}
	}
	keptSAs, err := r.pruneStaleServiceAccounts(
		ctx,
		bindDefinition,
		desiredSAs,
		previousGeneratedSAs,
	)
	if err != nil {
		return 0, fmt.Errorf("prune stale ServiceAccounts: %w", err)
	}
	bindDefinition.Status.GeneratedServiceAccounts = slices.Concat(generatedSAs, keptSAs)
	// Update status with external (pre-existing) ServiceAccounts
	bindDefinition.Status.ExternalServiceAccounts = externalSAs
	if len(bindDefinition.Status.SkippedServiceAccounts) > 0 {
		conditions.MarkFalse(bindDefinition, authorizationv1alpha1.ServiceAccountRefsReadyCondition, bindDefinition.Generation,
			authorizationv1alpha1.ServiceAccountRefsSkippedReason,
			authorizationv1alpha1.ServiceAccountRefsSkippedMessage, bindDefinition.Status.SkippedServiceAccounts)
	} else {
		conditions.MarkTrue(bindDefinition, authorizationv1alpha1.ServiceAccountRefsReadyCondition, bindDefinition.Generation,
			authorizationv1alpha1.ServiceAccountRefsReadyReason, authorizationv1alpha1.ServiceAccountRefsReadyMessage)
	}
	// Update metric for external SAs count
	metrics.ExternalSAsReferenced.WithLabelValues(bindDefinition.Name).Set(float64(len(externalSAs)))

	// Ensure ClusterRoleBindings (uses SSA - handles both create and update)
	logger.V(2).Info("reconcileResources: Ensuring ClusterRoleBindings",
		"bindDefinition", bindDefinition.Name,
		"clusterRoleRefCount", len(bindDefinition.Spec.ClusterRoleBindings.ClusterRoleRefs))
	if err := r.ensureClusterRoleBindings(ctx, bindDefinition); err != nil {
		return 0, fmt.Errorf("ensure ClusterRoleBindings: %w", err)
	}
	logger.V(2).Info("reconcileResources: ClusterRoleBindings ensured",
		"bindDefinition", bindDefinition.Name)

	// Ensure RoleBindings (uses SSA - handles both create and update)
	logger.V(2).Info("reconcileResources: Ensuring RoleBindings",
		"bindDefinition", bindDefinition.Name,
		"roleBindingSpecCount", len(bindDefinition.Spec.RoleBindings))
	if err := r.ensureRoleBindings(ctx, bindDefinition, perRoleBindingNamespaces); err != nil {
		return 0, fmt.Errorf("ensure RoleBindings: %w", err)
	}
	logger.V(2).Info("reconcileResources: RoleBindings ensured",
		"bindDefinition", bindDefinition.Name)

	conditions.MarkTrue(bindDefinition, authorizationv1alpha1.CreateCondition, bindDefinition.Generation,
		authorizationv1alpha1.CreateReason, authorizationv1alpha1.CreateMessage)

	// Update managed resource gauges. These counts reflect the spec-declared
	// resources that were applied during this reconciliation, not a live count.
	crbCount := len(bindDefinition.Spec.ClusterRoleBindings.ClusterRoleRefs)
	var rbCount int
	for _, rb := range bindDefinition.Spec.RoleBindings {
		rbCount += (len(rb.ClusterRoleRefs) + len(rb.RoleRefs)) * len(activeNamespaces)
	}
	metrics.ManagedResources.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResourceClusterRoleBinding, bindDefinition.Name).Set(float64(crbCount))
	logger.V(2).Info("reconcileResources: Complete",
		"bindDefinition", bindDefinition.Name,
		"crbCount", crbCount,
		"rbCount", rbCount,
		"generatedSACount", len(generatedSAs),
		"missingRoleRefCount", missingCount)
	metrics.ManagedResources.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResourceRoleBinding, bindDefinition.Name).Set(float64(rbCount))
	metrics.ManagedResources.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResourceServiceAccount, bindDefinition.Name).Set(float64(len(generatedSAs)))

	return missingCount, nil
}

// ensureClusterRoleBindings ensures all ClusterRoleBindings for the BindDefinition exist and are up-to-date.
// Uses Server-Side Apply (SSA) to create or update bindings in a single operation.
// This replaces the separate createClusterRoleBindings and updateClusterRoleBindings functions.
func (r *BindDefinitionReconciler) ensureClusterRoleBindings(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) error {
	logger := log.FromContext(ctx)

	for _, clusterRoleRef := range bindDef.Spec.ClusterRoleBindings.ClusterRoleRefs {
		crbName := helpers.BuildBindingName(bindDef.Spec.TargetName, clusterRoleRef)
		if err := r.checkBindingOwnership(ctx, bindDef, "ClusterRoleBinding", crbName, ""); err != nil {
			conditions.MarkFalse(bindDef, authorizationv1alpha1.CreateCondition, bindDef.Generation,
				authorizationv1alpha1.CreateReason, authorizationv1alpha1.CreateMessage)
			return err
		}

		// Build the ClusterRoleBinding using SSA ApplyConfiguration
		ac := pkgssa.ClusterRoleBindingWithSubjectsAndRoleRef(
			crbName,
			helpers.BuildResourceLabels(bindDef.Labels),
			bindDef.Spec.Subjects,
			rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "ClusterRole",
				Name:     clusterRoleRef,
			},
		)

		// Add owner reference and source-tracing annotations
		ac.WithOwnerReferences(ownerRefForBindDefinition(bindDef)).
			WithAnnotations(helpers.BuildResourceAnnotations("BindDefinition", bindDef.Name))

		// Apply using SSA with cache-aware diffing — skip if unchanged.
		result, err := pkgssa.PatchApplyClusterRoleBinding(ctx, r.client, ac, client.ForceOwnership)
		if err != nil {
			logger.Error(err, "Failed to ensure ClusterRoleBinding",
				"bindDefinitionName", bindDef.Name, "clusterRoleBindingName", crbName)
			conditions.MarkFalse(bindDef, authorizationv1alpha1.CreateCondition, bindDef.Generation,
				authorizationv1alpha1.CreateReason, authorizationv1alpha1.CreateMessage)
			return fmt.Errorf("ensure ClusterRoleBinding %s: %w", crbName, err)
		}

		logger.V(2).Info("Ensured ClusterRoleBinding",
			"bindDefinitionName", bindDef.Name, "clusterRoleBindingName", crbName, "result", result)
		if result == pkgssa.PatchApplyResultSkipped {
			metrics.RBACResourcesSkipped.WithLabelValues(metrics.ResourceClusterRoleBinding).Inc()
		} else {
			metrics.RBACResourcesApplied.WithLabelValues(metrics.ResourceClusterRoleBinding).Inc()
		}
	}

	return nil
}

// ensureRoleBindings ensures all RoleBindings for the BindDefinition exist and are up-to-date.
// Uses Server-Side Apply (SSA) to create or update bindings in a single operation.
// perRoleBindingNamespaces contains pre-resolved namespaces for each roleBinding (by index),
// avoiding redundant namespace resolution that was already done in collectNamespaces.
func (r *BindDefinitionReconciler) ensureRoleBindings(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	perRoleBindingNamespaces [][]corev1.Namespace,
) error {
	logger := log.FromContext(ctx)

	if len(perRoleBindingNamespaces) != len(bindDef.Spec.RoleBindings) {
		return intervention(detailInternal, fmt.Errorf("perRoleBindingNamespaces length (%d) does not match RoleBindings length (%d)",
			len(perRoleBindingNamespaces), len(bindDef.Spec.RoleBindings)))
	}

	for i, roleBinding := range bindDef.Spec.RoleBindings {
		targetNamespaces := perRoleBindingNamespaces[i] // #nosec G602 -- Length equality is checked above and guarded before this parallel-slice access.

		for _, ns := range targetNamespaces {
			// Skip terminating namespaces
			if conditions.IsNamespaceTerminating(&ns) {
				logger.V(1).Info("Skipping RoleBinding in terminating namespace",
					"bindDefinitionName", bindDef.Name, "namespace", ns.Name)
				continue
			}

			// Create RoleBindings for ClusterRoleRefs
			for _, clusterRoleRef := range roleBinding.ClusterRoleRefs {
				if err := r.ensureSingleRoleBinding(ctx, bindDef, ns.Name, clusterRoleRef, "ClusterRole"); err != nil {
					return fmt.Errorf("ensure RoleBinding for ClusterRole %s in namespace %s: %w", clusterRoleRef, ns.Name, err)
				}
			}

			// Create RoleBindings for RoleRefs
			for _, roleRef := range roleBinding.RoleRefs {
				if err := r.ensureSingleRoleBinding(ctx, bindDef, ns.Name, roleRef, "Role"); err != nil {
					return fmt.Errorf("ensure RoleBinding for Role %s in namespace %s: %w", roleRef, ns.Name, err)
				}
			}
		}
	}

	logger.V(2).Info("RoleBindings reconciliation completed", "bindDefinitionName", bindDef.Name)
	return nil
}

// ensureSingleRoleBinding ensures a single RoleBinding exists and is up-to-date.
func (r *BindDefinitionReconciler) ensureSingleRoleBinding(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	namespace, roleRef, roleKind string,
) error {
	logger := log.FromContext(ctx)
	rbName := helpers.BuildBindingName(bindDef.Spec.TargetName, roleRef)
	desiredRoleRef := rbacv1.RoleRef{
		APIGroup: rbacv1.GroupName,
		Kind:     roleKind,
		Name:     roleRef,
	}

	roleRefChangePending, err := r.deleteOwnedRoleBindingOnRoleRefChange(ctx, bindDef, namespace, rbName, desiredRoleRef)
	if err != nil {
		conditions.MarkFalse(bindDef, authorizationv1alpha1.CreateCondition, bindDef.Generation,
			authorizationv1alpha1.CreateReason, authorizationv1alpha1.CreateMessage)
		return err
	}
	if roleRefChangePending {
		return errRoleBindingRecreatePending
	}
	if err := r.checkBindingOwnership(ctx, bindDef, "RoleBinding", rbName, namespace); err != nil {
		conditions.MarkFalse(bindDef, authorizationv1alpha1.CreateCondition, bindDef.Generation,
			authorizationv1alpha1.CreateReason, authorizationv1alpha1.CreateMessage)
		return err
	}

	// Build the RoleBinding using SSA ApplyConfiguration
	ac := pkgssa.RoleBindingWithSubjectsAndRoleRef(
		rbName,
		namespace,
		helpers.BuildResourceLabels(bindDef.Labels),
		bindDef.Spec.Subjects,
		desiredRoleRef,
	)

	// Add owner reference and source-tracing annotations
	ac.WithOwnerReferences(ownerRefForBindDefinition(bindDef)).
		WithAnnotations(helpers.BuildResourceAnnotations("BindDefinition", bindDef.Name))

	// Apply using SSA with cache-aware diffing — skip if unchanged.
	result, err := pkgssa.PatchApplyRoleBinding(ctx, r.client, ac, client.ForceOwnership)
	if err != nil {
		logger.Error(err, "Failed to ensure RoleBinding",
			"bindDefinitionName", bindDef.Name, "roleBindingName", rbName, "namespace", namespace)
		conditions.MarkFalse(bindDef, authorizationv1alpha1.CreateCondition, bindDef.Generation,
			authorizationv1alpha1.CreateReason, authorizationv1alpha1.CreateMessage)
		return fmt.Errorf("ensure RoleBinding %s/%s: %w", namespace, rbName, err)
	}

	logger.V(2).Info("Ensured RoleBinding",
		"bindDefinitionName", bindDef.Name, "roleBindingName", rbName, "namespace", namespace, "result", result)
	if result == pkgssa.PatchApplyResultSkipped {
		metrics.RBACResourcesSkipped.WithLabelValues(metrics.ResourceRoleBinding).Inc()
	} else {
		metrics.RBACResourcesApplied.WithLabelValues(metrics.ResourceRoleBinding).Inc()
	}
	return nil
}

func (r *BindDefinitionReconciler) checkBindingOwnership(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	targetKind string,
	targetName string,
	targetNamespace string,
) error {
	logger := log.FromContext(ctx)

	var existing client.Object
	key := client.ObjectKey{Name: targetName}
	switch targetKind {
	case "ClusterRoleBinding":
		existing = &rbacv1.ClusterRoleBinding{}
	case "RoleBinding":
		existing = &rbacv1.RoleBinding{}
		key.Namespace = targetNamespace
	default:
		return fmt.Errorf("unknown target binding kind %q", targetKind)
	}

	if err := r.ownershipReader().Get(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("check existing %s %v: %w", targetKind, key, err)
	}
	if ownedOrRestored(existing, bindDef) {
		return nil
	}

	logger.Info("Target binding already exists without this BindDefinition owner",
		"bindingKind", targetKind,
		"bindingName", targetName,
		"bindingNamespace", targetNamespace,
		"owner", bindDef.GetName(),
		"ownerUID", bindDef.GetUID())
	r.recorder.Eventf(bindDef, nil, corev1.EventTypeWarning,
		authorizationv1alpha1.EventReasonOwnership, authorizationv1alpha1.EventActionReconcile,
		"Target %s %s already exists and is not owned by BindDefinition %s (UID: %s)",
		targetKind, targetName, bindDef.GetName(), bindDef.GetUID())
	return intervention(detailOwnershipConflict, fmt.Errorf("target %s %s already exists and is not owned by BindDefinition %s (UID: %s)",
		targetKind, targetName, bindDef.GetName(), bindDef.GetUID()))
}

func (r *BindDefinitionReconciler) deleteOwnedRoleBindingOnRoleRefChange(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	namespace string,
	name string,
	desiredRoleRef rbacv1.RoleRef,
) (bool, error) {
	existing := &rbacv1.RoleBinding{}
	if err := r.ownershipReader().Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, existing); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	mustRecreate := func() bool {
		return ownedOrRestored(existing, bindDef) && existing.RoleRef != desiredRoleRef
	}
	if mustRecreate() && !existing.DeletionTimestamp.IsZero() {
		return true, nil
	}
	deleted, err := deleteWhile(ctx, r.client, r.ownershipReader(), existing, mustRecreate)
	if client.IgnoreNotFound(err) != nil {
		return false, fmt.Errorf("delete RoleBinding %s/%s before roleRef change: %w", namespace, name, err)
	}
	if !deleted {
		return false, nil
	}
	metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceRoleBinding).Inc()
	return true, nil
}

func (r *BindDefinitionReconciler) ownershipReader() client.Reader {
	if r.reader != nil {
		return r.reader
	}
	return r.client
}

func bindDefinitionDesiredBindingKeys(
	bindDef *authorizationv1alpha1.BindDefinition,
	perRoleBindingNamespaces [][]corev1.Namespace,
) (desiredCRBs, desiredRBs map[string]struct{}, err error) {
	desiredCRBs = make(map[string]struct{})
	for _, clusterRoleRef := range bindDef.Spec.ClusterRoleBindings.ClusterRoleRefs {
		desiredCRBs[helpers.BuildBindingName(bindDef.Spec.TargetName, clusterRoleRef)] = struct{}{}
	}

	desiredRBs = make(map[string]struct{})
	if len(perRoleBindingNamespaces) != len(bindDef.Spec.RoleBindings) {
		return desiredCRBs, desiredRBs, intervention(detailInternal, fmt.Errorf("perRoleBindingNamespaces length (%d) does not match RoleBindings length (%d)",
			len(perRoleBindingNamespaces), len(bindDef.Spec.RoleBindings)))
	}

	for i, roleBinding := range bindDef.Spec.RoleBindings {
		if i >= len(perRoleBindingNamespaces) {
			return desiredCRBs, desiredRBs, intervention(detailInternal, fmt.Errorf("perRoleBindingNamespaces length (%d) does not match RoleBindings length (%d)",
				len(perRoleBindingNamespaces), len(bindDef.Spec.RoleBindings)))
		}
		targetNamespaces := perRoleBindingNamespaces[i] // #nosec G602 -- Length equality is checked above and guarded before this parallel-slice access.
		for _, ns := range targetNamespaces {
			if conditions.IsNamespaceTerminating(&ns) {
				continue
			}
			for _, clusterRoleRef := range roleBinding.ClusterRoleRefs {
				key := ns.Name + "/" + helpers.BuildBindingName(bindDef.Spec.TargetName, clusterRoleRef)
				desiredRBs[key] = struct{}{}
			}
			for _, roleRef := range roleBinding.RoleRefs {
				key := ns.Name + "/" + helpers.BuildBindingName(bindDef.Spec.TargetName, roleRef)
				desiredRBs[key] = struct{}{}
			}
		}
	}

	return desiredCRBs, desiredRBs, nil
}

func (r *BindDefinitionReconciler) listOwnedClusterRoleBindings(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) ([]rbacv1.ClusterRoleBinding, error) {
	crbList := &rbacv1.ClusterRoleBindingList{}
	if err := r.ownershipReader().List(ctx, crbList); err != nil {
		return nil, fmt.Errorf("list ClusterRoleBindings for ownerRef cleanup: %w", err)
	}
	owned := make([]rbacv1.ClusterRoleBinding, 0, len(crbList.Items))
	for i := range crbList.Items {
		if canDeleteBinding(&crbList.Items[i], bindDef, bindDef.Spec.TargetName, crbList.Items[i].RoleRef.Name) {
			owned = append(owned, crbList.Items[i])
		}
	}
	return owned, nil
}

func (r *BindDefinitionReconciler) listOwnedRoleBindings(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) ([]rbacv1.RoleBinding, error) {
	rbList := &rbacv1.RoleBindingList{}
	if err := r.ownershipReader().List(ctx, rbList); err != nil {
		return nil, fmt.Errorf("list RoleBindings for ownerRef cleanup: %w", err)
	}
	owned := make([]rbacv1.RoleBinding, 0, len(rbList.Items))
	for i := range rbList.Items {
		if canDeleteBinding(&rbList.Items[i], bindDef, bindDef.Spec.TargetName, rbList.Items[i].RoleRef.Name) {
			owned = append(owned, rbList.Items[i])
		}
	}
	return owned, nil
}

func (r *BindDefinitionReconciler) pruneStaleBindingResources(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	desiredCRBs map[string]struct{},
	desiredRBs map[string]struct{},
	deleteClient client.Client,
) error {
	logger := log.FromContext(ctx)
	if deleteClient == nil {
		deleteClient = r.client
	}

	var pruneErrors []error
	crbs, err := r.listOwnedClusterRoleBindings(ctx, bindDef)
	if err != nil {
		return fmt.Errorf("list owned ClusterRoleBindings for pruning: %w", err)
	}
	for i := range crbs {
		crb := &crbs[i]
		if _, ok := desiredCRBs[crb.Name]; ok || !crb.DeletionTimestamp.IsZero() {
			continue
		}
		logger.Info("pruning stale ClusterRoleBinding", "name", crb.Name, "bindDefinition", bindDef.Name)
		deleted, err := deleteWhile(ctx, deleteClient, r.ownershipReader(), crb, func() bool {
			return canDeleteBinding(crb, bindDef, bindDef.Spec.TargetName, crb.RoleRef.Name)
		})
		if client.IgnoreNotFound(err) != nil {
			pruneErrors = append(pruneErrors, fmt.Errorf("delete stale ClusterRoleBinding %s: %w", crb.Name, err))
			continue
		}
		if deleted {
			metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceClusterRoleBinding).Inc()
		}
	}

	rbs, err := r.listOwnedRoleBindings(ctx, bindDef)
	if err != nil {
		return fmt.Errorf("list owned RoleBindings for pruning: %w", err)
	}
	for i := range rbs {
		rb := &rbs[i]
		key := rb.Namespace + "/" + rb.Name
		if _, ok := desiredRBs[key]; ok || !rb.DeletionTimestamp.IsZero() {
			continue
		}
		logger.Info("pruning stale RoleBinding", "namespace", rb.Namespace, "name", rb.Name, "bindDefinition", bindDef.Name)
		deleted, err := deleteWhile(ctx, deleteClient, r.ownershipReader(), rb, func() bool {
			return canDeleteBinding(rb, bindDef, bindDef.Spec.TargetName, rb.RoleRef.Name)
		})
		if client.IgnoreNotFound(err) != nil {
			pruneErrors = append(pruneErrors, fmt.Errorf("delete stale RoleBinding %s/%s: %w", rb.Namespace, rb.Name, err))
			continue
		}
		if deleted {
			metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceRoleBinding).Inc()
		}
	}

	return errors.Join(pruneErrors...)
}

func bindDefinitionDesiredServiceAccounts(subjects []rbacv1.Subject) map[string]struct{} {
	desired := make(map[string]struct{}, len(subjects))
	for _, subject := range subjects {
		if subject.Kind != authorizationv1alpha1.BindSubjectServiceAccount {
			continue
		}
		if subject.Namespace == "" || subject.Name == "" {
			continue
		}
		desired[subject.Namespace+"/"+subject.Name] = struct{}{}
	}
	return desired
}

func bindDefinitionDesiredServiceAccountsWithExternalRefs(
	subjects []rbacv1.Subject,
	externalRefs []authorizationv1alpha1.SARef,
) map[string]struct{} {
	desired := bindDefinitionDesiredServiceAccounts(subjects)
	for _, ref := range externalRefs {
		if ref.Namespace == "" || ref.Name == "" {
			continue
		}
		desired[ref.Namespace+"/"+ref.Name] = struct{}{}
	}
	return desired
}

// pruneStaleServiceAccounts gives up the generated ServiceAccounts that are not desired any more. It
// returns those that it still keeps for a handover. They must stay in the status.
func (r *BindDefinitionReconciler) pruneStaleServiceAccounts(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	desiredSAs map[string]struct{},
	trustedGeneratedSAs []rbacv1.Subject,
) ([]rbacv1.Subject, error) {
	logger := log.FromContext(ctx)

	var kept []rbacv1.Subject
	var pruneErrors []error
	seen := make(map[string]struct{}, len(trustedGeneratedSAs))
	for _, subject := range trustedGeneratedSAs {
		if subject.Kind != authorizationv1alpha1.BindSubjectServiceAccount {
			continue
		}
		if subject.Namespace == "" || subject.Name == "" {
			continue
		}
		key := subject.Namespace + "/" + subject.Name
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		if _, ok := desiredSAs[key]; ok {
			r.handovers.Delete(handoverKey(bindDef, subject.Namespace, subject.Name))
			continue
		}

		sa := &corev1.ServiceAccount{}
		err := r.client.Get(ctx, types.NamespacedName{Namespace: subject.Namespace, Name: subject.Name}, sa)
		if apierrors.IsNotFound(err) {
			r.handovers.Delete(handoverKey(bindDef, subject.Namespace, subject.Name))
			continue
		}
		if err != nil {
			pruneErrors = append(pruneErrors, fmt.Errorf("get stale ServiceAccount candidate %s: %w", key, err))
			continue
		}
		if !hasOwnerRef(sa, bindDef) {
			r.handovers.Delete(handoverKey(bindDef, subject.Namespace, subject.Name))
			logger.V(1).Info("skipping previously generated ServiceAccount without current ownerRef",
				"namespace", sa.Namespace, "name", sa.Name, "bindDefinition", bindDef.Name)
			continue
		}
		logger.Info("pruning stale ServiceAccount", "namespace", sa.Namespace, "name", sa.Name, "bindDefinition", bindDef.Name)
		result, err := r.deleteServiceAccount(ctx, bindDef, sa.Name, sa.Namespace)
		if err != nil {
			pruneErrors = append(pruneErrors, fmt.Errorf("delete stale ServiceAccount %s: %w", key, err))
			continue
		}
		if result == deleteResultPending {
			kept = append(kept, subject)
		}
	}

	return kept, errors.Join(pruneErrors...)
}

// validateServiceAccountNamespace checks if the namespace exists and is not terminating.
// Returns the namespace if valid, nil if not found or terminating (with appropriate logging).
func (r *BindDefinitionReconciler) validateServiceAccountNamespace(
	ctx context.Context,
	bindDefName string,
	namespace string,
) (*corev1.Namespace, error) {
	logger := log.FromContext(ctx)

	ns := &corev1.Namespace{}
	err := r.client.Get(ctx, types.NamespacedName{Name: namespace}, ns)
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(2).Info("ServiceAccount target namespace not found",
				"bindDefinitionName", bindDefName, "namespace", namespace)
			return nil, nil //nolint:nilnil // nil,nil indicates namespace not found (skip condition)
		}
		return nil, fmt.Errorf("get namespace %s: %w", namespace, err)
	}

	if conditions.IsNamespaceTerminating(ns) {
		logger.V(1).Info("Skipping ServiceAccount in terminating namespace",
			"bindDefinitionName", bindDefName, "namespace", namespace)
		return nil, nil //nolint:nilnil // nil,nil indicates namespace terminating (skip condition)
	}

	return ns, nil
}

// applyServiceAccount applies a ServiceAccount using SSA, creating or updating it declaratively.
// Uses per-BD FieldOwner to ensure multiple BDs can independently manage ownerReferences
// on shared ServiceAccounts without overwriting each other's entries.
// The source-names annotation tracks all BDs managing this SA (comma-separated).
// It is patched separately from SSA so multiple BindDefinitions do not conflict
// over the same scalar annotation field.
func (r *BindDefinitionReconciler) applyServiceAccount(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	subject rbacv1.Subject,
	automountToken bool,
) error {
	logger := log.FromContext(ctx)

	existingSA := &corev1.ServiceAccount{}
	err := r.client.Get(ctx, types.NamespacedName{Name: subject.Name, Namespace: subject.Namespace}, existingSA)
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("get existing ServiceAccount %s/%s: %w", subject.Namespace, subject.Name, err)
	}

	ac := pkgssa.ServiceAccountWith(subject.Name, subject.Namespace,
		helpers.BuildResourceLabels(bindDef.Labels), automountToken).
		WithOwnerReferences(saOwnerRefForBindDefinition(bindDef)).
		WithAnnotations(map[string]string{
			helpers.SourceKindAnnotation: authorizationv1alpha1.BindDefinitionKind,
		})

	// Derive the SSA field manager via the shared FieldOwnerFor helper, scoped
	// by this BindDefinition's kind/name so separate owners do not take
	// ownership of each other's managed fields when they reconcile the same
	// ServiceAccount.
	fieldOwner := pkgssa.FieldOwnerFor(bindDef.Name, authorizationv1alpha1.BindDefinitionKind)
	result, patchErr := pkgssa.PatchApplyServiceAccount(ctx, r.client, ac, fieldOwner)
	if patchErr != nil {
		logger.Error(patchErr, "Failed to apply ServiceAccount",
			"bindDefinitionName", bindDef.Name, "serviceAccount", subject.Name)
		if apierrors.IsConflict(patchErr) {
			return fmt.Errorf("%w: apply ServiceAccount %s/%s: %w",
				errServiceAccountSSAConflict, subject.Namespace, subject.Name, patchErr)
		}
		return fmt.Errorf("apply ServiceAccount %s/%s: %w", subject.Namespace, subject.Name, patchErr)
	}

	logger.V(1).Info("Ensured ServiceAccount",
		"bindDefinitionName", bindDef.Name, "serviceAccount", subject.Name, "namespace", subject.Namespace,
		"result", result)
	if result == pkgssa.PatchApplyResultSkipped {
		metrics.RBACResourcesSkipped.WithLabelValues(metrics.ResourceServiceAccount).Inc()
	} else {
		metrics.RBACResourcesApplied.WithLabelValues(metrics.ResourceServiceAccount).Inc()
		r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal, authorizationv1alpha1.EventReasonUpdate, authorizationv1alpha1.EventActionReconcile,
			"Applied resource ServiceAccount/%s in namespace %s", subject.Name, subject.Namespace)
	}

	if err := r.addManagedSAReference(ctx, subject.Namespace, subject.Name, bindDef.Name); err != nil {
		logger.Error(err, "Failed to update managed ServiceAccount source names",
			"bindDefinitionName", bindDef.Name, "serviceAccount", subject.Name, "namespace", subject.Namespace)
		return err
	}

	return nil
}

// ensureServiceAccounts ensures all ServiceAccounts for the BindDefinition exist and are up-to-date.
// Uses Server-Side Apply (SSA) so that create-or-update is handled declaratively.
// Pre-existing ServiceAccounts (those not owned by any BindDefinition) are left
// untouched — the controller will NOT add an OwnerReference to them.
// SAs already owned by another BindDefinition ARE updated via SSA to add this BD's
// ownerRef, enabling shared ownership so that the SA survives individual BD deletions.
// Returns the list of generated/managed SAs and the list of external (pre-existing) SAs.
//
//nolint:gocyclo // service-account classification and ownership transitions are one atomic workflow.
func (r *BindDefinitionReconciler) ensureServiceAccounts(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) ([]rbacv1.Subject, []string, error) {
	logger := log.FromContext(ctx)
	var generatedSAs []rbacv1.Subject
	var externalSAs []string
	bindDef.Status.SkippedServiceAccounts = nil
	externalRefs := make(map[string]struct{}, len(bindDef.Spec.ExternalServiceAccountRefs))
	for _, ref := range bindDef.Spec.ExternalServiceAccountRefs {
		externalRefs[ref.Namespace+"/"+ref.Name] = struct{}{}
	}
	var ownershipTakeovers []string

	// Use the configured value from spec, defaulting to true for backward compatibility
	automountToken := ptr.Deref(bindDef.Spec.AutomountServiceAccountToken, true)

	for _, subject := range bindDef.Spec.Subjects {
		if subject.Kind != authorizationv1alpha1.BindSubjectServiceAccount {
			continue
		}

		// Validate namespace
		ns, err := r.validateServiceAccountNamespace(ctx, bindDef.Name, subject.Namespace)
		if err != nil {
			return nil, nil, err
		}
		if ns == nil {
			if _, explicitlyExternal := externalRefs[subject.Namespace+"/"+subject.Name]; explicitlyExternal {
				bindDef.Status.SkippedServiceAccounts = append(bindDef.Status.SkippedServiceAccounts,
					fmt.Sprintf("%s/%s: namespace unavailable (creation opted out)", subject.Namespace, subject.Name))
			}
			continue // Namespace not found or terminating, logged in validateServiceAccountNamespace
		}

		// Check if the ServiceAccount already exists and whether any BindDefinition owns it.
		// Pre-existing SAs (created outside of any BindDefinition) must NOT be
		// adopted — we skip SSA so we never add an OwnerReference to them.
		// SAs owned by another BindDefinition are updated via SSA to add this BD's
		// ownerRef, enabling shared ownership for proper GC lifecycle.
		existing := &corev1.ServiceAccount{}
		saExists, err := r.getServiceAccount(ctx, subject, existing)
		if err != nil {
			return nil, nil, err
		}

		saKey := subject.Namespace + "/" + subject.Name
		if _, explicitlyExternal := externalRefs[saKey]; explicitlyExternal {
			handled, err := r.handleExplicitlyExternalServiceAccount(ctx, bindDef, subject, existing, saExists)
			if err != nil {
				return nil, nil, err
			}
			if handled {
				externalSAs = append(externalSAs, saKey)
			}
			continue
		}
		isLegit := false
		if saExists {
			var legitErr error
			isLegit, legitErr = r.isLegitimatelyOwnedByBindDefinition(ctx, existing, bindDef)
			if legitErr != nil {
				return nil, nil, legitErr
			}
		}

		if saExists && !isLegit {
			// SA exists but is not owned by any BD — do not adopt it.
			saRef := fmt.Sprintf("%s/%s", subject.Namespace, subject.Name)
			externalSAs = append(externalSAs, saRef)
			if managers := existing.Annotations[authorizationv1alpha1.AnnotationKeyExternalFieldManagers]; managers != "" {
				ownershipTakeovers = append(ownershipTakeovers, fmt.Sprintf("%s -> %s", saRef, managers))
			}
			logger.V(1).Info("Skipping pre-existing ServiceAccount (not owned by any BindDefinition)",
				"bindDefinitionName", bindDef.Name,
				"serviceAccount", subject.Name, "namespace", subject.Namespace)
			metrics.ServiceAccountSkippedPreExisting.WithLabelValues(bindDef.Name).Inc()
			r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal,
				authorizationv1alpha1.EventReasonServiceAccountPreExisting, authorizationv1alpha1.EventActionReconcile,
				"Using pre-existing ServiceAccount %s/%s (not managed by any BindDefinition)",
				subject.Namespace, subject.Name)
			// Add tracking annotation to external SA
			if err := r.addExternalSAReference(ctx, existing, bindDef.Name); err != nil {
				logger.Error(err, "Failed to add tracking annotation to external ServiceAccount",
					"serviceAccount", subject.Name, "namespace", subject.Namespace)
				// Non-fatal: continue reconciliation even if annotation update fails
			}
			continue
		}

		// If SA exists and is owned by another BD, emit a shared-ownership event
		if saExists && !hasOwnerRef(existing, bindDef) {
			logger.V(1).Info("ServiceAccount is owned by another BindDefinition, adding shared ownership",
				"bindDefinitionName", bindDef.Name,
				"serviceAccount", subject.Name, "namespace", subject.Namespace)
			r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal,
				authorizationv1alpha1.EventReasonServiceAccountShared, authorizationv1alpha1.EventActionReconcile,
				"Adding shared ownership to ServiceAccount %s/%s (already owned by another BindDefinition)",
				subject.Namespace, subject.Name)
		}

		// Apply ServiceAccount via SSA — creates or updates declaratively
		if err := r.applyServiceAccount(ctx, bindDef, subject, automountToken); err != nil {
			managers, labelConflict := serviceAccountSSAConflictDetails(err)
			if saExists && errors.Is(err, errServiceAccountSSAConflict) && labelConflict {
				saRef := fmt.Sprintf("%s/%s", subject.Namespace, subject.Name)
				if reclassifyErr := r.reclassifyServiceAccountAsExternal(ctx, subject.Namespace, subject.Name, bindDef, managers); reclassifyErr != nil {
					return nil, nil, fmt.Errorf("reclassify conflicting ServiceAccount %s as external: %w", saRef, reclassifyErr)
				}
				externalSAs = append(externalSAs, saRef)
				managerNames := strings.Join(managers, ",")
				ownershipTakeovers = append(ownershipTakeovers, fmt.Sprintf("%s -> %s", saRef, managerNames))
				logger.Info("Using externally managed ServiceAccount after SSA ownership conflict",
					"bindDefinitionName", bindDef.Name,
					"serviceAccount", subject.Name, "namespace", subject.Namespace,
					"fieldManagers", managers)
				metrics.ServiceAccountOwnershipTakeovers.WithLabelValues(bindDef.Name).Inc()
				r.recorder.Eventf(bindDef, nil, corev1.EventTypeWarning,
					authorizationv1alpha1.EventReasonServiceAccountOwnershipTransferred, authorizationv1alpha1.EventActionReconcile,
					"Relinquished lifecycle ownership of ServiceAccount %s/%s; external field manager(s) %s retained label ownership",
					subject.Namespace, subject.Name, managerNames)
				continue
			}
			return nil, nil, err
		}

		if !slices.Contains(generatedSAs, subject) {
			generatedSAs = append(generatedSAs, subject)
		}
	}

	if len(ownershipTakeovers) > 0 {
		conditions.MarkTrue(bindDef, authorizationv1alpha1.ServiceAccountOwnershipTransferredCondition, bindDef.Generation,
			authorizationv1alpha1.ServiceAccountOwnershipTransferredReason,
			authorizationv1alpha1.ServiceAccountOwnershipTransferredMessage, ownershipTakeovers)
	} else {
		conditions.Delete(bindDef, authorizationv1alpha1.ServiceAccountOwnershipTransferredCondition)
	}

	logger.V(1).Info("ServiceAccount reconciliation complete",
		"bindDefinitionName", bindDef.Name, "generatedSAs", len(generatedSAs), "externalSAs", len(externalSAs))

	return generatedSAs, externalSAs, nil
}

func (r *BindDefinitionReconciler) getServiceAccount(
	ctx context.Context,
	subject rbacv1.Subject,
	existing *corev1.ServiceAccount,
) (bool, error) {
	err := r.client.Get(ctx, types.NamespacedName{Name: subject.Name, Namespace: subject.Namespace}, existing)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("get ServiceAccount %s/%s: %w", subject.Namespace, subject.Name, err)
	}
	return true, nil
}

// handleExplicitlyExternalServiceAccount applies the per-subject lifecycle
// opt-out. It returns handled=true for an existing external ServiceAccount;
// missing references are recorded in status and return handled=false.
func (r *BindDefinitionReconciler) handleExplicitlyExternalServiceAccount(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	subject rbacv1.Subject,
	existing *corev1.ServiceAccount,
	saExists bool,
) (bool, error) {
	logger := log.FromContext(ctx)
	saKey := subject.Namespace + "/" + subject.Name
	if !saExists {
		bindDef.Status.SkippedServiceAccounts = append(bindDef.Status.SkippedServiceAccounts,
			fmt.Sprintf("%s: not found (creation opted out)", saKey))
		logger.Info("Skipping explicitly external ServiceAccount because it does not exist",
			"bindDefinitionName", bindDef.Name, "serviceAccount", subject.Name,
			"namespace", subject.Namespace)
		return false, nil
	}

	// An older reconciliation may have added this BD's owner/source metadata
	// before the reference was opted out. Remove only metadata that identifies
	// this BD, then leave all provider-owned fields alone.
	if err := r.detachServiceAccountFromBindDefinition(ctx, existing, bindDef); err != nil {
		return false, fmt.Errorf("detach opted-out ServiceAccount %s/%s: %w", subject.Namespace, subject.Name, err)
	}
	r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal,
		authorizationv1alpha1.EventReasonExternalSATracked, authorizationv1alpha1.EventActionReconcile,
		"Using explicitly external ServiceAccount %s/%s; creation and ownership are delegated to another controller",
		subject.Namespace, subject.Name)
	return true, nil
}

// applyStatus applies status updates using Server-Side Apply (SSA).
// It compares the desired status against the informer cache and skips the
// API call when nothing has changed, reducing API-server load.
func (r *BindDefinitionReconciler) applyStatus(ctx context.Context, bindDefinition *authorizationv1alpha1.BindDefinition) error {
	result, err := ssa.PatchApplyBindDefinitionStatus(ctx, r.client, bindDefinition)
	if err != nil {
		return err
	}
	// GeneratedServiceAccounts is represented as a slice in generated apply
	// configurations. controller-gen adds omitempty, so an empty slice is absent
	// from the SSA payload and cannot clear stale generated-SA status. Follow the
	// normal status apply with an optimistic merge patch only when a populated
	// live list must become empty.
	if len(bindDefinition.Status.GeneratedServiceAccounts) == 0 {
		if err := r.clearGeneratedServiceAccountsStatus(ctx, bindDefinition); err != nil {
			return err
		}
	}
	if result == pkgssa.PatchApplyResultSkipped {
		metrics.StatusResourcesSkipped.WithLabelValues("BindDefinition").Inc()
	}
	return nil
}

func (r *BindDefinitionReconciler) clearGeneratedServiceAccountsStatus(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
) error {
	_, err := librarypatch.Status(ctx, r.client, r.ownershipReader(), retry.DefaultRetry,
		client.ObjectKeyFromObject(bindDefinition),
		func() *authorizationv1alpha1.BindDefinition { return &authorizationv1alpha1.BindDefinition{} },
		func(fresh *authorizationv1alpha1.BindDefinition) (bool, error) {
			if len(fresh.Status.GeneratedServiceAccounts) == 0 {
				return false, nil
			}
			// Use a non-nil empty slice so the merge patch serializes `[]`, not
			// `null`/field deletion. This keeps the status shape valid for the CRD's
			// non-nullable array field.
			fresh.Status.GeneratedServiceAccounts = make([]rbacv1.Subject, 0)
			return true, nil
		})
	// Cleanup is moot when a fresh read observes the resource already gone.
	return client.IgnoreNotFound(err)
}

func (r *BindDefinitionReconciler) reconcileDelete(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	logger.V(1).Info("starting reconcileDelete",
		"bindDefinition", bindDefinition.Name, "namespace", bindDefinition.Namespace)

	// RoleDefinition is marked to be deleted.
	logger.V(1).Info("BindDefinition marked for deletion - cleaning up resources",
		"bindDefinitionName", bindDefinition.Name)

	deleteBindDefinitionMetricSeries(bindDefinition.Name)

	// A retry keeps the reason why the last attempt failed.
	if conditions.Get(bindDefinition, authorizationv1alpha1.DeleteCondition) == nil {
		conditions.MarkTrue(bindDefinition, authorizationv1alpha1.DeleteCondition, bindDefinition.Generation,
			authorizationv1alpha1.DeleteReason, authorizationv1alpha1.DeleteMessage)
		if err := r.applyStatus(ctx, bindDefinition); err != nil {
			return ctrl.Result{}, fmt.Errorf("apply delete condition for BindDefinition %s: %w", bindDefinition.Name, err)
		}
	}

	err := r.deleteSpecResources(ctx, bindDefinition)
	handoverPending := errors.Is(err, errServiceAccountHandoverPending)
	if handoverPending {
		err = nil // waiting is no failure, and the prune below removes all bindings
	}
	// Remaining bindings still grant access: outdated ones, and all others if a step failed.
	if pruneErr := r.pruneStaleBindingResources(ctx, bindDefinition, nil, nil, r.client); pruneErr != nil {
		err = errors.Join(err, fmt.Errorf("delete remaining bindings of BindDefinition %s: %w", bindDefinition.Name, pruneErr))
	}
	if err != nil {
		conditions.MarkFalse(bindDefinition, authorizationv1alpha1.DeleteCondition, bindDefinition.Generation,
			authorizationv1alpha1.DeleteReason, "failed to clean up managed resource: %s", failureDetail(err))
		if statusErr := r.applyStatus(ctx, bindDefinition); statusErr != nil {
			err = errors.Join(err, fmt.Errorf("apply failed deletion status for BindDefinition %s: %w", bindDefinition.Name, statusErr))
		}
		return ctrl.Result{}, err
	}

	if handoverPending {
		// The bindings are gone. The finalizer keeps this owner until another one has the ServiceAccount.
		conditions.MarkTrue(bindDefinition, authorizationv1alpha1.DeleteCondition, bindDefinition.Generation,
			authorizationv1alpha1.DeleteReason, "waiting until another BindDefinition owns a shared ServiceAccount")
		if err := r.applyStatus(ctx, bindDefinition); err != nil {
			return ctrl.Result{}, fmt.Errorf("apply handover status for BindDefinition %s: %w", bindDefinition.Name, err)
		}
		return ctrl.Result{RequeueAfter: handoverRequeueInterval}, nil
	}

	// The cleanup is done, also if an earlier attempt failed. Another finalizer can still keep the object.
	conditions.MarkTrue(bindDefinition, authorizationv1alpha1.DeleteCondition, bindDefinition.Generation,
		authorizationv1alpha1.DeleteReason, authorizationv1alpha1.DeleteMessage)
	conditions.MarkFalse(bindDefinition, authorizationv1alpha1.FinalizerCondition, bindDefinition.Generation,
		authorizationv1alpha1.FinalizerReason, authorizationv1alpha1.FinalizerMessage)
	if err := r.applyStatus(ctx, bindDefinition); err != nil {
		return ctrl.Result{}, fmt.Errorf("apply status after cleanup for BindDefinition %s: %w", bindDefinition.Name, err)
	}

	logger.V(2).Info("removing BindDefinition finalizer", "bindDefinitionName", bindDefinition.Name)

	// Re-fetch to get the latest ResourceVersion after SSA status updates
	if err := r.client.Get(ctx, client.ObjectKeyFromObject(bindDefinition), bindDefinition); err != nil {
		return ctrl.Result{}, fmt.Errorf("re-fetch BindDefinition %s before finalizer removal: %w", bindDefinition.Name, err)
	}
	if _, err := librarypatch.RemoveFinalizer(ctx, r.client, bindDefinition, authorizationv1alpha1.BindDefinitionFinalizer); err != nil {
		return ctrl.Result{}, fmt.Errorf("remove finalizer from BindDefinition %s: %w", bindDefinition.Name, err)
	}
	logger.V(1).Info("reconcileDelete completed successfully", "bindDefinitionName", bindDefinition.Name)

	return ctrl.Result{}, nil
}

// deleteSpecResources releases external ServiceAccounts and deletes the resources that the spec describes.
func (r *BindDefinitionReconciler) deleteSpecResources(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
) error {
	// Clean up tracking annotations from external ServiceAccounts
	if err := r.cleanupExternalSAReferences(ctx, bindDefinition); err != nil {
		return fmt.Errorf("cleanup external ServiceAccount references for BindDefinition %s: %w", bindDefinition.Name, err)
	}

	// An opt-out may have been added after this BindDefinition last reconciled.
	// Detach historical owner/source metadata before excluding explicit refs from
	// deletion cleanup, otherwise garbage collection could delete an externally
	// managed ServiceAccount when the finalizer is removed.
	if err := r.detachExplicitExternalServiceAccounts(ctx, bindDefinition); err != nil {
		return fmt.Errorf("detach explicitly external ServiceAccounts for BindDefinition %s: %w", bindDefinition.Name, err)
	}

	// Delete ServiceAccounts
	if err := r.deleteSubjectServiceAccounts(ctx, bindDefinition); err != nil {
		return fmt.Errorf("delete ServiceAccounts for BindDefinition %s: %w", bindDefinition.Name, err)
	}

	// Delete ClusterRoleBindings
	if err := r.deleteAllClusterRoleBindings(ctx, bindDefinition); err != nil {
		return fmt.Errorf("delete ClusterRoleBindings for BindDefinition %s: %w", bindDefinition.Name, err)
	}

	// Delete RoleBindings
	if err := r.deleteAllRoleBindings(ctx, bindDefinition); err != nil {
		return fmt.Errorf("delete RoleBindings for BindDefinition %s: %w", bindDefinition.Name, err)
	}
	return nil
}

func deleteBindDefinitionMetricSeries(name string) {
	metrics.DeleteManagedResourceSeries(metrics.ControllerBindDefinition, name)
	metrics.RoleRefsMissing.DeleteLabelValues(name)
	metrics.NamespacesActive.DeleteLabelValues(name)
	metrics.ExternalSAsReferenced.DeleteLabelValues(name)
	metrics.ServiceAccountSkippedPreExisting.DeleteLabelValues(name)
	metrics.ServiceAccountOwnershipTakeovers.DeleteLabelValues(name)
	metrics.ManagedResources.DeleteLabelValues(metrics.ControllerBindDefinition, metrics.ResourceClusterRoleBinding, name)
	metrics.ManagedResources.DeleteLabelValues(metrics.ControllerBindDefinition, metrics.ResourceRoleBinding, name)
	metrics.ManagedResources.DeleteLabelValues(metrics.ControllerBindDefinition, metrics.ResourceServiceAccount, name)
}

// deleteSubjectServiceAccounts deletes ServiceAccounts specified in current
// subjects or previously recorded as generated by this BindDefinition. It returns
// errServiceAccountHandoverPending if one of them must wait for another owner.
func (r *BindDefinitionReconciler) deleteSubjectServiceAccounts(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) error {
	logger := log.FromContext(ctx)
	subjects := bindDefinitionServiceAccountsForDeletion(bindDef)
	var pending error
	logger.V(2).Info("processing subjects for deletion",
		"bindDefinitionName", bindDef.Name, "subjectCount", len(subjects))

	for idx, subject := range subjects {
		logger.V(3).Info("processing subject",
			"bindDefinitionName", bindDef.Name, "index", idx,
			"kind", subject.Kind, "name", subject.Name, "namespace", subject.Namespace)

		if subject.Kind == authorizationv1alpha1.BindSubjectServiceAccount {
			result, err := r.deleteServiceAccount(ctx, bindDef, subject.Name, subject.Namespace)
			if err != nil {
				return fmt.Errorf("deleteSubjectServiceAccounts: %w", err)
			}
			if result == deleteResultPending {
				pending = errServiceAccountHandoverPending
			}
		}
	}
	return pending
}

func (r *BindDefinitionReconciler) detachExplicitExternalServiceAccounts(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) error {
	var detachErrors []error
	seen := make(map[string]struct{}, len(bindDef.Spec.ExternalServiceAccountRefs))
	reader := r.reader
	if reader == nil {
		reader = r.client
	}
	for _, ref := range bindDef.Spec.ExternalServiceAccountRefs {
		if ref.Namespace == "" || ref.Name == "" {
			continue
		}
		key := ref.Namespace + "/" + ref.Name
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}

		sa := &corev1.ServiceAccount{}
		if err := reader.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, sa); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			detachErrors = append(detachErrors, fmt.Errorf("get ServiceAccount %s: %w", key, err))
			continue
		}
		if err := r.detachServiceAccountFromBindDefinition(ctx, sa, bindDef); err != nil {
			detachErrors = append(detachErrors, fmt.Errorf("detach ServiceAccount %s: %w", key, err))
		}
	}
	return errors.Join(detachErrors...)
}

func bindDefinitionServiceAccountsForDeletion(bindDef *authorizationv1alpha1.BindDefinition) []rbacv1.Subject {
	subjects := make([]rbacv1.Subject, 0, len(bindDef.Spec.Subjects)+len(bindDef.Status.GeneratedServiceAccounts))
	seen := make(map[string]struct{}, len(bindDef.Spec.Subjects)+len(bindDef.Status.GeneratedServiceAccounts))
	externalRefs := make(map[string]struct{}, len(bindDef.Spec.ExternalServiceAccountRefs))
	for _, ref := range bindDef.Spec.ExternalServiceAccountRefs {
		externalRefs[ref.Namespace+"/"+ref.Name] = struct{}{}
	}
	add := func(subject rbacv1.Subject) {
		if subject.Kind != authorizationv1alpha1.BindSubjectServiceAccount {
			return
		}
		if subject.Namespace == "" || subject.Name == "" {
			return
		}
		key := subject.Namespace + "/" + subject.Name
		if _, explicitlyExternal := externalRefs[key]; explicitlyExternal {
			return
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		subjects = append(subjects, subject)
	}
	for _, subject := range bindDef.Spec.Subjects {
		add(subject)
	}
	for _, subject := range bindDef.Status.GeneratedServiceAccounts {
		add(subject)
	}
	return subjects
}

// deleteAllClusterRoleBindings deletes all ClusterRoleBindings for the BindDefinition.
func (r *BindDefinitionReconciler) deleteAllClusterRoleBindings(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) error {
	logger := log.FromContext(ctx)
	logger.V(2).Info("processing ClusterRoleBindings for deletion",
		"bindDefinitionName", bindDef.Name,
		"clusterRoleRefCount", len(bindDef.Spec.ClusterRoleBindings.ClusterRoleRefs))

	for idx, clusterRoleRef := range bindDef.Spec.ClusterRoleBindings.ClusterRoleRefs {
		logger.V(3).Info("looking up ClusterRoleBinding",
			"bindDefinitionName", bindDef.Name, "index", idx, "clusterRoleRef", clusterRoleRef)

		result, err := r.deleteClusterRoleBinding(ctx, bindDef, clusterRoleRef)
		if err != nil {
			return fmt.Errorf("deleteAllClusterRoleBindings: %w", err)
		}
		logger.V(3).Info("ClusterRoleBinding delete result",
			"bindDefinitionName", bindDef.Name, "clusterRoleRef", clusterRoleRef, "result", result)
	}
	return nil
}

// deleteAllRoleBindings deletes all RoleBindings for the BindDefinition across all matching namespaces.
func (r *BindDefinitionReconciler) deleteAllRoleBindings(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) error {
	logger := log.FromContext(ctx)

	namespaceSet, _, _, err := r.collectNamespaces(ctx, bindDef)
	if err != nil {
		logger.Error(err, "failed to collect namespaces for RoleBinding cleanup",
			"bindDefinitionName", bindDef.Name)
		return fmt.Errorf("deleteAllRoleBindings: collect namespaces: %w", err)
	}

	logger.V(2).Info("processing namespaces for RoleBinding cleanup",
		"bindDefinitionName", bindDef.Name, "namespaceCount", len(namespaceSet))

	for nsIdx, ns := range namespaceSet {
		logger.V(2).Info("processing namespace for RoleBinding cleanup",
			"bindDefinitionName", bindDef.Name, "namespace", ns.Name, "index", nsIdx)

		for rbIdx, roleBinding := range bindDef.Spec.RoleBindings {
			logger.V(3).Info("processing RoleBinding spec",
				"bindDefinitionName", bindDef.Name, "namespace", ns.Name, "rbIndex", rbIdx)

			// Delete RoleBindings for ClusterRoleRefs
			for _, clusterRoleRef := range roleBinding.ClusterRoleRefs {
				if _, err := r.deleteRoleBinding(ctx, bindDef, clusterRoleRef, ns.Name); err != nil {
					return fmt.Errorf("deleteAllRoleBindings: namespace %s, clusterRoleRef %s: %w", ns.Name, clusterRoleRef, err)
				}
			}

			// Delete RoleBindings for RoleRefs
			for _, roleRef := range roleBinding.RoleRefs {
				if _, err := r.deleteRoleBinding(ctx, bindDef, roleRef, ns.Name); err != nil {
					return fmt.Errorf("deleteAllRoleBindings: namespace %s, roleRef %s: %w", ns.Name, roleRef, err)
				}
			}
		}
	}
	return nil
}

// validateRoleReferences checks if all referenced ClusterRoles and Roles exist.
// Returns a list of missing role names and an error if namespace resolution fails.
func (r *BindDefinitionReconciler) validateRoleReferences(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) ([]string, error) {
	logger := log.FromContext(ctx)
	var missingRoles []string

	// Check ClusterRoleRefs in ClusterRoleBindings
	for _, clusterRoleRef := range bindDef.Spec.ClusterRoleBindings.ClusterRoleRefs {
		clusterRole := &rbacv1.ClusterRole{}
		if err := r.client.Get(ctx, types.NamespacedName{Name: clusterRoleRef}, clusterRole); err != nil {
			if apierrors.IsNotFound(err) {
				roleName := fmt.Sprintf("ClusterRole/%s", clusterRoleRef)
				if !slices.Contains(missingRoles, roleName) {
					logger.V(1).Info("ClusterRole not found", "clusterRole", clusterRoleRef)
					missingRoles = append(missingRoles, roleName)
				}
			} else {
				return missingRoles, fmt.Errorf("check ClusterRole %q existence: %w", clusterRoleRef, err)
			}
		}
	}

	// Check ClusterRoleRefs and RoleRefs in RoleBindings.
	// Resolve namespaces per-roleBinding so that RoleRefs are only validated
	// in the namespaces that the specific binding targets, not the union of
	// all namespaces across all roleBindings.
	for _, roleBinding := range bindDef.Spec.RoleBindings {
		// Check ClusterRoleRefs
		for _, clusterRoleRef := range roleBinding.ClusterRoleRefs {
			clusterRole := &rbacv1.ClusterRole{}
			if err := r.client.Get(ctx, types.NamespacedName{Name: clusterRoleRef}, clusterRole); err != nil {
				if apierrors.IsNotFound(err) {
					// Only add if not already in the list
					roleName := fmt.Sprintf("ClusterRole/%s", clusterRoleRef)
					if !slices.Contains(missingRoles, roleName) {
						logger.V(1).Info("ClusterRole not found", "clusterRole", clusterRoleRef)
						missingRoles = append(missingRoles, roleName)
					}
				} else {
					return missingRoles, fmt.Errorf("check ClusterRole %q existence: %w", clusterRoleRef, err)
				}
			}
		}

		// Resolve namespaces for this specific roleBinding (same logic as ensureRoleBindings).
		targetNamespaces, err := r.resolveRoleBindingNamespaces(ctx, roleBinding)
		if err != nil {
			return missingRoles, fmt.Errorf("resolve namespaces for roleBinding during validation: %w", err)
		}

		// Check RoleRefs only in the resolved namespaces for this roleBinding.
		// Skip terminating namespaces to match ensureRoleBindings behavior,
		// which also skips them — otherwise we'd report false-positive
		// missing roles in namespaces where bindings intentionally aren't created.
		for _, roleRef := range roleBinding.RoleRefs {
			for _, ns := range targetNamespaces {
				if conditions.IsNamespaceTerminating(&ns) {
					continue
				}
				role := &rbacv1.Role{}
				if err := r.client.Get(ctx, types.NamespacedName{Name: roleRef, Namespace: ns.Name}, role); err != nil {
					if apierrors.IsNotFound(err) {
						roleName := fmt.Sprintf("Role/%s/%s", ns.Name, roleRef)
						if !slices.Contains(missingRoles, roleName) {
							logger.V(1).Info("Role not found", "role", roleRef, "namespace", ns.Name)
							missingRoles = append(missingRoles, roleName)
						}
					} else {
						return missingRoles, fmt.Errorf("check Role %s/%s existence: %w", ns.Name, roleRef, err)
					}
				}
			}
		}
	}

	slices.Sort(missingRoles)

	return missingRoles, nil
}

// collectNamespaces resolves namespaces for each roleBinding and returns both an
// aggregated set (for filtering/metrics) and a per-roleBinding slice (for ensureRoleBindings).
// This avoids resolving namespaces twice per reconcile — once here and once in ensureRoleBindings.
func (r *BindDefinitionReconciler) collectNamespaces(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
) (
	namespaceSet map[string]corev1.Namespace,
	perRoleBinding [][]corev1.Namespace,
	missingTargetNamespaces []string,
	err error,
) {
	roleBindings := bindDefinition.Spec.RoleBindings
	perRoleBinding = make([][]corev1.Namespace, len(roleBindings))
	namespaceSet = make(map[string]corev1.Namespace)
	missingTargetNamespaceSet := make(map[string]struct{})

	for i, roleBinding := range roleBindings {
		resolved, err := r.resolveRoleBindingNamespaces(ctx, roleBinding)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("collect namespaces for roleBinding: %w", err)
		}
		perRoleBinding[i] = resolved
		if roleBinding.Namespace != "" && len(resolved) == 0 && roleBindingHasRefs(roleBinding) {
			missingTargetNamespaceSet[roleBinding.Namespace] = struct{}{}
		}
		for _, ns := range resolved {
			namespaceSet[ns.Name] = ns
		}
	}

	missingTargetNamespaces = make([]string, 0, len(missingTargetNamespaceSet))
	for namespace := range missingTargetNamespaceSet {
		missingTargetNamespaces = append(missingTargetNamespaces, namespace)
	}
	slices.Sort(missingTargetNamespaces)

	return namespaceSet, perRoleBinding, missingTargetNamespaces, nil
}

func roleBindingHasRefs(roleBinding authorizationv1alpha1.NamespaceBinding) bool {
	return len(roleBinding.ClusterRoleRefs) > 0 || len(roleBinding.RoleRefs) > 0
}

func (r *BindDefinitionReconciler) handleMissingTargetNamespaces(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
	missingNamespaces []string,
	markRoleRefsInvalid bool,
	requeueAfter time.Duration,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	if markRoleRefsInvalid {
		conditions.MarkFalse(bindDefinition, authorizationv1alpha1.RoleRefValidCondition, bindDefinition.Generation,
			authorizationv1alpha1.TargetNamespaceNotFoundReason,
			authorizationv1alpha1.TargetNamespaceNotFoundMessage, missingNamespaces)
	}
	conditions.MarkNotReady(bindDefinition, bindDefinition.Generation,
		authorizationv1alpha1.TargetNamespaceNotFoundReason,
		authorizationv1alpha1.TargetNamespaceNotFoundMessage, missingNamespaces)
	bindDefinition.Status.BindReconciled = false
	r.recorder.Eventf(bindDefinition, nil, corev1.EventTypeWarning,
		authorizationv1alpha1.EventReasonTargetNamespaceNotFound, authorizationv1alpha1.EventActionValidate,
		"Explicit target namespaces not found: %v. RoleBindings were not created for missing namespaces.", missingNamespaces)
	if err := r.applyStatus(ctx, bindDefinition); err != nil {
		logger.Error(err, "failed to apply BindDefinition status", "name", bindDefinition.Name)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerBindDefinition, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("apply BindDefinition %s status: %w", bindDefinition.Name, err)
	}
	metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, metrics.ResultDegraded).Inc()
	return ctrl.Result{RequeueAfter: requeueAfter}, nil
}

// isLegitimatelyOwnedByBindDefinition checks whether the given ServiceAccount is
// legitimately owned by a BindDefinition. It prevents spoofed OwnerReferences
// from tricking the controller into adopting pre-existing ServiceAccounts.
func (r *BindDefinitionReconciler) isLegitimatelyOwnedByBindDefinition(ctx context.Context, sa *corev1.ServiceAccount, _ *authorizationv1alpha1.BindDefinition) (bool, error) {
	for _, ownerRef := range sa.OwnerReferences {
		if ownerRef.Kind == authorizationv1alpha1.BindDefinitionKind &&
			ownerRef.APIVersion == authorizationv1alpha1.GroupVersion.String() &&
			ownerRef.Name != "" &&
			ownerRef.UID != "" {
			var bd authorizationv1alpha1.BindDefinition
			if err := r.ownershipReader().Get(ctx, types.NamespacedName{Name: ownerRef.Name}, &bd); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return false, fmt.Errorf("failed to get BindDefinition %s: %w", ownerRef.Name, err)
			}

			if bd.UID == ownerRef.UID {
				// Verify the BD actually generated and owns THIS SA
				for _, genSA := range bd.Status.GeneratedServiceAccounts {
					if genSA.Name == sa.Name && genSA.Namespace == sa.Namespace {
						return true, nil
					}
				}
			}
		}
	}
	return false, nil
}
