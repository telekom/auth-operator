/*
Copyright © 2025 Deutsche Telekom AG.
*/

// Package metrics provides Prometheus metrics for the auth-operator.
// It exposes custom metrics for reconciliation performance, error tracking,
// and operational insights.
package metrics

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

const (
	// Namespace is the Prometheus metrics namespace for auth-operator.
	Namespace = "auth_operator"

	labelBindDefinition = "binddefinition"
	labelAuthorizer     = "authorizer"
	labelController     = "controller"
	labelDecision       = "decision"
	labelErrorType      = "error_type"
	labelName           = "name"
	labelOperation      = "operation"
	labelResourceType   = "resource_type"
	labelResult         = "result"
	labelWebhook        = "webhook"
)

var (
	// ReconcileTotal counts the total number of reconciliations per controller.
	ReconcileTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "reconcile_total",
			Help:      "Total number of reconciliations per controller",
		},
		[]string{labelController, labelResult},
	)

	// ReconcileDuration measures the duration of reconciliations in seconds.
	ReconcileDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: Namespace,
			Name:      "reconcile_duration_seconds",
			Help:      "Duration of reconciliations per controller in seconds",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{labelController},
	)

	// ReconcileErrors counts the total number of reconciliation errors per controller.
	ReconcileErrors = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "reconcile_errors_total",
			Help:      "Total number of reconciliation errors per controller",
		},
		[]string{labelController, labelErrorType},
	)

	// APIDiscoveryDuration measures the duration of API discovery operations in seconds.
	APIDiscoveryDuration = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Namespace: Namespace,
			Name:      "api_discovery_duration_seconds",
			Help:      "Duration of API discovery operations in seconds",
			Buckets:   prometheus.DefBuckets,
		},
	)

	// APIDiscoveryErrors counts the total number of API discovery errors.
	APIDiscoveryErrors = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "api_discovery_errors_total",
			Help:      "Total number of API discovery errors",
		},
	)

	// RBACResourcesDeleted counts the total number of RBAC resources deleted.
	RBACResourcesDeleted = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "rbac_resources_deleted_total",
			Help:      "Total number of RBAC resources deleted",
		},
		[]string{labelResourceType},
	)

	// RBACResourcesApplied counts the total number of RBAC resources applied (created or updated)
	// via Server-Side Apply (SSA). SSA merges desired state declaratively, so create and update
	// are a single operation.
	RBACResourcesApplied = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "rbac_resources_applied_total",
			Help:      "Total number of RBAC resources applied (created or updated via SSA)",
		},
		[]string{labelResourceType},
	)

	// RBACResourcesSkipped counts the total number of RBAC resources where SSA
	// was skipped because the cache already contained the desired state. This
	// metric quantifies how much API-server load the patchhelper saves.
	RBACResourcesSkipped = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "rbac_resources_skipped_total",
			Help:      "Total number of RBAC resources skipped (already up-to-date, no SSA patch sent)",
		},
		[]string{labelResourceType},
	)

	// StatusResourcesSkipped counts the total number of status subresource
	// updates where SSA was skipped because the cached status already
	// matched the desired state. This metric quantifies how much
	// API-server load the status patchhelper saves.
	StatusResourcesSkipped = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "status_resources_skipped_total",
			Help:      "Total number of status updates skipped (already up-to-date, no SSA patch sent)",
		},
		[]string{labelResourceType},
	)

	// RoleRefsMissing tracks the number of BindDefinition or RestrictedBindDefinition
	// referenced Roles or ClusterRoles that do not yet exist. The gauge is set to
	// the count of missing references per source resource during each reconciliation.
	// A non-zero value triggers a faster requeue so the condition self-heals
	// once the referenced roles are created.
	RoleRefsMissing = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "role_refs_missing",
			Help:      "Number of missing role references per binding source resource (0 = all refs valid)",
		},
		[]string{labelBindDefinition},
	)

	// NamespacesActive tracks the number of active (non-terminating) namespaces
	// that matched a BindDefinition's namespace selectors during the last
	// reconciliation. Useful for detecting selector misconfiguration or
	// namespace churn.
	NamespacesActive = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "namespaces_active",
			Help:      "Number of active namespaces matching selectors per BindDefinition",
		},
		[]string{labelBindDefinition},
	)

	// ManagedResources tracks the desired/applied count of RBAC resources per
	// source resource (BindDefinition) from the last reconciliation. This reflects
	// the number of resources the controller intends to manage based on the spec,
	// not a live inventory from the cluster. Each reconciliation updates the gauge.
	// Call DeleteManagedResourceSeries on resource deletion to avoid stale series.
	ManagedResources = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "managed_resources",
			Help:      "Desired/applied count of RBAC resources from last reconciliation, by controller, type, and source resource name",
		},
		[]string{labelController, labelResourceType, labelName},
	)

	// WebhookRequestsTotal counts the total number of webhook admission requests.
	WebhookRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "webhook_requests_total",
			Help:      "Total number of webhook admission requests",
		},
		[]string{labelWebhook, labelOperation, labelResult},
	)

	// ServiceAccountSkippedPreExisting counts ServiceAccounts that were
	// not adopted because they already existed without an OwnerReference
	// from the BindDefinition. Useful for auditing pre-existing SA usage.
	ServiceAccountSkippedPreExisting = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "serviceaccount_skipped_preexisting_total",
			Help:      "Total number of pre-existing ServiceAccounts skipped (not adopted) per BindDefinition",
		},
		[]string{labelBindDefinition},
	)

	// ServiceAccountOwnershipTakeovers counts generated ServiceAccounts that
	// auth-operator reclassified as external after an SSA ownership conflict.
	ServiceAccountOwnershipTakeovers = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "serviceaccount_ownership_takeovers_total",
			Help:      "Total number of generated ServiceAccounts transferred to external SSA managers per BindDefinition",
		},
		[]string{labelBindDefinition},
	)

	// ExternalSAsReferenced tracks the number of external (pre-existing) ServiceAccounts
	// referenced by each BindDefinition. These SAs are used but not managed by the operator.
	ExternalSAsReferenced = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "external_serviceaccounts_referenced",
			Help:      "Number of external ServiceAccounts referenced per BindDefinition",
		},
		[]string{labelBindDefinition},
	)

	// AuthorizerRequestsTotal counts the total number of SubjectAccessReview
	// requests processed by the WebhookAuthorizer, labeled by decision and
	// authorizer name.
	AuthorizerRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "authorizer_requests_total",
			Help:      "Total SubjectAccessReview requests processed by the WebhookAuthorizer",
		},
		[]string{labelDecision, labelAuthorizer},
	)

	// AuthorizerBridgedAllowsTotal counts requests granted through opted-in
	// BindDefinition RoleBindings before reconciliation creates the binding.
	AuthorizerBridgedAllowsTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: Namespace,
		Name:      "authorizer_bridged_allows_total",
		Help:      "SubjectAccessReview allow decisions from BindDefinition RoleBinding bridging",
	})

	// AuthorizerRequestDuration measures the end-to-end latency of
	// SubjectAccessReview evaluations in seconds, labeled by decision.
	AuthorizerRequestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: Namespace,
			Name:      "authorizer_request_duration_seconds",
			Help:      "Duration of SubjectAccessReview evaluations in seconds",
			// Tuned for sub-ms in-memory evaluations (informer cache, not apiserver round-trips).
			Buckets: []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 5},
		},
		[]string{labelDecision},
	)

	// AuthorizerActiveRules is a gauge tracking the total number of active
	// resource and non-resource rules across all WebhookAuthorizer resources.
	// NOTE: This counts individual ResourceRules + NonResourceRules entries
	// (not the number of WebhookAuthorizer CRs). The metric name says
	// "rules" intentionally — use AuthorizerRequestsTotal for CR-level
	// visibility.
	AuthorizerActiveRules = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "authorizer_active_rules",
			Help:      "Total number of individual resource and non-resource rule entries across all WebhookAuthorizer resources",
		},
	)

	// AuthorizerDeniedPrincipalHitsTotal counts the number of times a request
	// was denied because the subject matched a DeniedPrincipals entry.
	// NOTE: The authorizer label is set to the WebhookAuthorizer CR name.
	// Cardinality is bounded because the expected number of WebhookAuthorizer
	// CRs is small and stable (single-digit, cluster-scoped). If CRs are
	// deleted, call DeleteAuthorizerSeries to prune stale series.
	AuthorizerDeniedPrincipalHitsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "authorizer_denied_principal_hits_total",
			Help:      "Total requests denied due to DeniedPrincipals match",
		},
		[]string{labelAuthorizer},
	)

	// AuthorizerRateLimitedTotal counts the number of SubjectAccessReview
	// requests rejected because the rate limiter's token bucket was exhausted.
	// A sustained non-zero rate indicates the /authorize endpoint is receiving
	// more traffic than the configured --authorize-rate-limit allows.
	AuthorizerRateLimitedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "authorizer_rate_limited_total",
			Help:      "Total SubjectAccessReview requests rejected due to rate limiting",
		},
	)

	// NamespaceFanoutSkipped counts how many rolebinding-scoped BindDefinitions
	// were filtered out (not enqueued) during namespace-event fan-out because
	// their namespace routing criteria did not match the changed namespace.
	NamespaceFanoutSkipped = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "namespace_fanout_skipped_total",
			Help:      "Total rolebinding-scoped BindDefinitions skipped during namespace-event fan-out because no namespace field or selector matched",
		},
	)

	// NamespaceFanoutEnqueued counts how many BindDefinitions were enqueued
	// for reconciliation during namespace-event fan-out.
	NamespaceFanoutEnqueued = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: Namespace,
			Name:      "namespace_fanout_enqueued_total",
			Help:      "Total BindDefinitions enqueued during namespace-event fan-out (selector match)",
		},
	)

	// PolicyViolationsActive tracks the number of active policy violations
	// across all restricted resources per controller.
	// A non-zero value indicates at least one managed restricted resource is
	// non-compliant with its referenced RBACPolicy; the controller will attempt
	// deprovisioning. Values are aggregated in-memory by resource name and
	// exported as a single bounded-cardinality series per controller.
	PolicyViolationsActive = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: Namespace,
			Name:      "policy_violations_active",
			Help:      "Total number of active policy violations across restricted resources, per controller (0 = compliant)",
		},
		[]string{labelController},
	)

	policyViolationsMu sync.Mutex
	// policyViolationsByResource tracks per-resource violation counts so the
	// exported metric can publish a controller-level aggregate with bounded
	// label cardinality.
	policyViolationsByResource = make(map[string]map[string]int)
)

// allCollectors returns the full list of prometheus.Collector instances
// managed by this package. Used by both init() and RegisterMetrics().
func allCollectors() []prometheus.Collector {
	return []prometheus.Collector{
		ReconcileTotal,
		ReconcileDuration,
		ReconcileErrors,
		APIDiscoveryDuration,
		APIDiscoveryErrors,
		RBACResourcesApplied,
		RBACResourcesSkipped,
		RBACResourcesDeleted,
		StatusResourcesSkipped,
		RoleRefsMissing,
		NamespacesActive,
		ManagedResources,
		WebhookRequestsTotal,
		ServiceAccountSkippedPreExisting,
		ServiceAccountOwnershipTakeovers,
		ExternalSAsReferenced,
		AuthorizerRequestsTotal,
		AuthorizerBridgedAllowsTotal,
		AuthorizerRequestDuration,
		AuthorizerActiveRules,
		AuthorizerDeniedPrincipalHitsTotal,
		AuthorizerRateLimitedTotal,
		NamespaceFanoutSkipped,
		NamespaceFanoutEnqueued,
		PolicyViolationsActive,
	}
}

func init() {
	// Register all metrics with controller-runtime's registry.
	metrics.Registry.MustRegister(allCollectors()...)
}

// RegisterMetrics registers all auth-operator metrics with the given
// registerer. This is useful in tests where a custom (non-global) registry
// is preferred over the default controller-runtime registry used by init().
func RegisterMetrics(registerer prometheus.Registerer) {
	registerer.MustRegister(allCollectors()...)
}

// ReconcileResult constants for labeling reconcile outcomes.
const (
	ResultSuccess   = "success"
	ResultError     = "error"
	ResultRequeue   = "requeue"
	ResultSkipped   = "skipped"
	ResultFinalized = "finalized"
	ResultDegraded  = "degraded"
)

// ErrorType constants for categorizing reconciliation errors.
const (
	ErrorTypeAPI        = "api"
	ErrorTypeValidation = "validation"
	ErrorTypeInternal   = "internal"
)

// ControllerName constants.
const (
	ControllerRoleDefinition           = "RoleDefinition"
	ControllerBindDefinition           = "BindDefinition"
	ControllerRoleBindingTerminator    = "RoleBindingTerminator"
	ControllerWebhookAuthorizer        = "WebhookAuthorizer"
	ControllerRBACPolicy               = "RBACPolicy"
	ControllerRestrictedBindDefinition = "RestrictedBindDefinition"
	ControllerRestrictedRoleDefinition = "RestrictedRoleDefinition"
	ControllerNamespaceStatus          = "NamespaceStatus"
)

// ResourceType constants.
const (
	ResourceClusterRole        = "ClusterRole"
	ResourceRole               = "Role"
	ResourceClusterRoleBinding = "ClusterRoleBinding"
	ResourceRoleBinding        = "RoleBinding"
	ResourceServiceAccount     = "ServiceAccount"
)

// WebhookName constants.
const (
	WebhookNamespaceValidator = "namespace_validator"
	WebhookNamespaceMutator   = "namespace_mutator"
	WebhookPodDeletionGuard   = "pod_deletion_guard"
)

// WebhookResult constants.
const (
	WebhookResultAllowed = "allowed"
	WebhookResultDenied  = "denied"
	WebhookResultErrored = "errored"
)

// AuthorizerDecision constants for labeling authorizer request outcomes.
const (
	AuthorizerDecisionAllowed   = "allowed"
	AuthorizerDecisionDenied    = "denied"
	AuthorizerDecisionNoOpinion = "no-opinion"
	AuthorizerDecisionError     = "error"
)

// AuthorizerNameNone is the fallback label value when no specific authorizer matched.
const AuthorizerNameNone = "none"

// DeleteManagedResourceSeries removes all ManagedResources gauge series for a
// specific source resource (e.g. a BindDefinition being deleted). This prevents
// stale zero-value series from lingering after the resource is removed.
func DeleteManagedResourceSeries(controller, name string) {
	for _, rt := range []string{ResourceClusterRoleBinding, ResourceRoleBinding, ResourceServiceAccount} {
		ManagedResources.DeleteLabelValues(controller, rt, name)
	}
}

// DeleteAuthorizerSeries removes all metrics series for a deleted
// WebhookAuthorizer CR to prevent stale zero-value series from lingering.
func DeleteAuthorizerSeries(authorizerName string) {
	for _, decision := range []string{AuthorizerDecisionAllowed, AuthorizerDecisionDenied, AuthorizerDecisionNoOpinion, AuthorizerDecisionError} {
		AuthorizerRequestsTotal.DeleteLabelValues(decision, authorizerName)
	}
	AuthorizerDeniedPrincipalHitsTotal.DeleteLabelValues(authorizerName)
}

// SetPolicyViolationsActive updates the active violation count for a specific
// restricted resource and exports the aggregate total per controller.
func SetPolicyViolationsActive(controller, name string, violations int) {
	policyViolationsMu.Lock()
	defer policyViolationsMu.Unlock()

	resourceCounts, ok := policyViolationsByResource[controller]
	if !ok {
		resourceCounts = make(map[string]int)
		policyViolationsByResource[controller] = resourceCounts
	}

	if violations <= 0 {
		delete(resourceCounts, name)
	} else {
		resourceCounts[name] = violations
	}

	setPolicyViolationsAggregateLocked(controller, resourceCounts)
}

// DeletePolicyViolationContribution removes the in-memory contribution for a
// deleted restricted resource and updates the controller-level aggregate gauge.
func DeletePolicyViolationContribution(controller, name string) {
	policyViolationsMu.Lock()
	defer policyViolationsMu.Unlock()

	resourceCounts, ok := policyViolationsByResource[controller]
	if !ok {
		return
	}

	delete(resourceCounts, name)
	setPolicyViolationsAggregateLocked(controller, resourceCounts)
}

func setPolicyViolationsAggregateLocked(controller string, resourceCounts map[string]int) {
	if len(resourceCounts) == 0 {
		delete(policyViolationsByResource, controller)
		PolicyViolationsActive.WithLabelValues(controller).Set(0)
		return
	}

	total := 0
	for _, count := range resourceCounts {
		total += count
	}
	PolicyViolationsActive.WithLabelValues(controller).Set(float64(total))
}
