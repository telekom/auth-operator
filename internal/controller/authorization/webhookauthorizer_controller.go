// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"fmt"
	"time"

	libraryssa "github.com/telekom/t-caas-go-library/pkg/ssa"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	ac "github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/authorization/v1alpha1"
	"github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/ssa"
	webhookv1alpha1 "github.com/telekom/auth-operator/internal/webhook/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/metrics"
	"github.com/telekom/auth-operator/pkg/tracing"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// NamespaceSelectorValidationError indicates that a WebhookAuthorizer's
// NamespaceSelector contains a permanent parse error that will not self-heal.
// Callers use errors.As to distinguish permanent validation failures from
// transient errors (API failures, network issues).
type NamespaceSelectorValidationError struct {
	// Err is the underlying parse error from metav1.LabelSelectorAsSelector.
	Err error
}

func (e *NamespaceSelectorValidationError) Error() string {
	return fmt.Sprintf("invalid NamespaceSelector: %v", e.Err)
}

func (e *NamespaceSelectorValidationError) Unwrap() error {
	return e.Err
}

// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=webhookauthorizers,verbs=get;list;watch
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=webhookauthorizers/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=list
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// WebhookAuthorizerReconciler reconciles a WebhookAuthorizer object.
// It validates the spec, updates status.observedGeneration, sets
// status.authorizerConfigured, and manages Ready/Stalled conditions.
type WebhookAuthorizerReconciler struct {
	client   client.Client
	scheme   *runtime.Scheme
	recorder events.EventRecorder
	tracer   trace.Tracer
}

// setTracer implements tracerSetter.
func (r *WebhookAuthorizerReconciler) setTracer(t trace.Tracer) { r.tracer = t }

// NewWebhookAuthorizerReconciler creates a new WebhookAuthorizer reconciler.
func NewWebhookAuthorizerReconciler(
	c client.Client,
	scheme *runtime.Scheme,
	recorder events.EventRecorder,
	opts ...ReconcilerOption,
) *WebhookAuthorizerReconciler {
	r := &WebhookAuthorizerReconciler{
		client:   c,
		scheme:   scheme,
		recorder: recorder,
	}
	for _, opt := range opts {
		opt(r)
	}
	return r
}

// SetupWithManager sets up the controller with the Manager.
func (r *WebhookAuthorizerReconciler) SetupWithManager(mgr ctrl.Manager, concurrency int) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&authorizationv1alpha1.WebhookAuthorizer{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		WithOptions(controller.TypedOptions[reconcile.Request]{MaxConcurrentReconciles: concurrency}).
		Complete(r)
}

// Reconcile handles the reconciliation loop for WebhookAuthorizer resources.
//
// The reconciliation flow:
//  1. Fetch the WebhookAuthorizer (return early if not found)
//  2. Validate semantic spec constraints (stall on error)
//  3. Mark as Reconciling and set status.observedGeneration, unless already
//     Ready for the current generation
//  4. Validate NamespaceSelector can be parsed (stall on error)
//  5. Set status.authorizerConfigured = true and mark Ready
//  6. Apply status via SSA
func (r *WebhookAuthorizerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (result ctrl.Result, retErr error) {
	startTime := time.Now()
	logger := log.FromContext(ctx)

	if r.tracer != nil {
		var span trace.Span
		ctx, span = r.tracer.Start(ctx, "reconcile.WebhookAuthorizer",
			trace.WithAttributes(
				tracing.AttrController.String("WebhookAuthorizer"),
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

	logger.V(1).Info("=== Reconcile START ===",
		"webhookAuthorizer", req.Name)

	defer func() {
		duration := time.Since(startTime)
		metrics.ReconcileDuration.WithLabelValues(metrics.ControllerWebhookAuthorizer).Observe(duration.Seconds())
		logger.V(1).Info("=== Reconcile END ===",
			"webhookAuthorizer", req.Name,
			"duration", duration.String())
	}()

	// Step 1: Fetch the WebhookAuthorizer
	wa := &authorizationv1alpha1.WebhookAuthorizer{}
	if err := r.client.Get(ctx, req.NamespacedName, wa); err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(1).Info("WebhookAuthorizer not found (deleted), cleaning up metrics",
				"webhookAuthorizer", req.Name)
			metrics.DeleteAuthorizerSeries(req.Name)
			if metricErr := r.refreshAuthorizerActiveRulesMetric(ctx); metricErr != nil {
				logger.Error(metricErr, "failed to refresh active rules metric after WebhookAuthorizer deletion",
					"webhookAuthorizer", req.Name)
				metrics.ReconcileErrors.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ErrorTypeAPI).Inc()
			}
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ResultSkipped).Inc()
			return ctrl.Result{}, nil
		}
		logger.Error(err, "failed to fetch WebhookAuthorizer",
			"webhookAuthorizer", req.Name)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("fetch WebhookAuthorizer %s: %w", req.Name, err)
	}
	defer func() {
		if err := r.refreshAuthorizerActiveRulesMetric(ctx); err != nil {
			logger.Error(err, "failed to refresh active rules metric",
				"webhookAuthorizer", wa.Name)
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ErrorTypeAPI).Inc()
		}
	}()

	// Step 2: Validate the same semantic contract enforced by admission so
	// legacy or webhook-bypassed objects cannot be reported as configured.
	if _, err := webhookv1alpha1.ValidateWebhookAuthorizer(wa); err != nil {
		if ssaErr := r.markStalled(ctx, wa, err); ssaErr != nil {
			return ctrl.Result{}, fmt.Errorf("mark stalled after spec validation error: %w", ssaErr)
		}
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ErrorTypeValidation).Inc()
		logger.Error(err, "webhook authorizer spec validation failed",
			"webhookAuthorizer", wa.Name)
		return ctrl.Result{}, nil
	}

	// Step 3: Unless this generation is already Ready, mark as Reconciling and
	// persist via SSA so that users see progress even when subsequent steps fail
	// transiently (e.g. API errors during namespace listing). The authorization
	// webhook reads this status live and skips authorizers that are not Ready, so
	// a periodic pass must not take a validated generation out of service.
	if !wa.Status.AuthorizerConfigured || wa.Status.ObservedGeneration != wa.Generation || !conditions.IsReady(wa) {
		conditions.MarkReconciling(wa, wa.Generation,
			authorizationv1alpha1.ReconcilingReasonProgressing, authorizationv1alpha1.ReconcilingMessageProgressing)
		wa.Status.ObservedGeneration = wa.Generation
		if err := ssa.ApplyWebhookAuthorizerStatus(ctx, r.client, wa); err != nil {
			logger.Error(err, "failed to apply Reconciling status via SSA",
				"webhookAuthorizer", wa.Name)
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ErrorTypeAPI).Inc()
			return ctrl.Result{}, fmt.Errorf("apply reconciling status for %s: %w", wa.Name, err)
		}
	}

	// Step 4: Validate NamespaceSelector against live namespaces for diagnostics.
	if err := r.validateNamespaceSelector(ctx, wa); err != nil {
		// Distinguish between permanent validation errors and transient errors.
		// Only label selector parse errors are permanent user mistakes —
		// mark stalled and do not retry. All other errors (API failures,
		// network issues, context cancellation) are treated as transient.
		var validationErr *NamespaceSelectorValidationError
		if errors.As(err, &validationErr) {
			if ssaErr := r.markStalled(ctx, wa, err); ssaErr != nil {
				return ctrl.Result{}, fmt.Errorf("mark stalled after validation error: %w", ssaErr)
			}
			metrics.ReconcileTotal.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ResultError).Inc()
			metrics.ReconcileErrors.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ErrorTypeValidation).Inc()
			// Return nil — this is a permanent user error that
			// will not self-heal. GenerationChangedPredicate ensures we re-reconcile
			// only when the user fixes the spec.
			logger.Error(err, "namespace selector validation failed",
				"webhookAuthorizer", wa.Name)
			return ctrl.Result{}, nil
		}
		// All other errors (API, network, context) are transient — retry.
		logger.Error(err, "transient error during namespace selector validation, will retry",
			"webhookAuthorizer", wa.Name)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("validate namespace selector for %s: %w", wa.Name, err)
	}

	// Step 5: Mark as configured and ready
	wa.Status.AuthorizerConfigured = true
	conditions.MarkReady(wa, wa.Generation,
		authorizationv1alpha1.ReadyReasonReconciled, authorizationv1alpha1.ReadyMessageReconciled)

	// Step 6: Apply status via SSA. Do not use the cache-aware skip here: a cache
	// that still holds an older Ready status would drop this write and leave the
	// authorizer out of service. An unchanged apply is a no-op on the API server.
	if err := libraryssa.ApplyStatus(ctx, r.client,
		ac.WebhookAuthorizer(wa.Name).WithStatus(ssa.WebhookAuthorizerStatusFrom(&wa.Status)), ssa.FieldOwner); err != nil {
		logger.Error(err, "failed to apply status via SSA",
			"webhookAuthorizer", wa.Name)
		metrics.ReconcileTotal.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ResultError).Inc()
		metrics.ReconcileErrors.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ErrorTypeAPI).Inc()
		return ctrl.Result{}, fmt.Errorf("reconcile WebhookAuthorizer %s: %w", wa.Name, err)
	}

	r.recorder.Eventf(wa, nil, corev1.EventTypeNormal,
		authorizationv1alpha1.EventReasonReconciled, authorizationv1alpha1.EventActionReconcile,
		"WebhookAuthorizer %s reconciled successfully", wa.Name)

	metrics.ReconcileTotal.WithLabelValues(metrics.ControllerWebhookAuthorizer, metrics.ResultSuccess).Inc()
	logger.V(1).Info("WebhookAuthorizer reconciled successfully",
		"webhookAuthorizer", wa.Name,
		"generation", wa.Generation,
		"requeueAfter", DefaultRequeueInterval)

	return ctrl.Result{RequeueAfter: DefaultRequeueInterval}, nil
}

// validateNamespaceSelector validates that the NamespaceSelector can be parsed
// and lists matching namespaces for diagnostics (logged at V(2)).
func (r *WebhookAuthorizerReconciler) validateNamespaceSelector(
	ctx context.Context,
	wa *authorizationv1alpha1.WebhookAuthorizer,
) error {
	logger := log.FromContext(ctx)

	// An empty selector matches everything — valid, skip further validation.
	if len(wa.Spec.NamespaceSelector.MatchLabels) == 0 && len(wa.Spec.NamespaceSelector.MatchExpressions) == 0 {
		logger.V(2).Info("NamespaceSelector is empty, matches all namespaces")
		return nil
	}

	// Parse the LabelSelector
	selector, err := convertLabelSelector(&wa.Spec.NamespaceSelector)
	if err != nil {
		return &NamespaceSelectorValidationError{Err: err}
	}

	// List namespaces matching the selector
	nsList := &corev1.NamespaceList{}
	if err := r.client.List(ctx, nsList, &client.ListOptions{
		LabelSelector: selector,
	}); err != nil {
		return fmt.Errorf("list namespaces for selector validation: %w", err)
	}

	logger.V(2).Info("NamespaceSelector validation",
		"matchingNamespaces", len(nsList.Items),
		"selector", selector.String())

	return nil
}

// convertLabelSelector converts a metav1.LabelSelector to a labels.Selector.
func convertLabelSelector(ls *metav1.LabelSelector) (labels.Selector, error) {
	return metav1.LabelSelectorAsSelector(ls)
}

func (r *WebhookAuthorizerReconciler) refreshAuthorizerActiveRulesMetric(ctx context.Context) error {
	list := &authorizationv1alpha1.WebhookAuthorizerList{}
	if err := r.client.List(ctx, list); err != nil {
		return fmt.Errorf("list WebhookAuthorizers for active rules metric: %w", err)
	}

	total := 0
	for i := range list.Items {
		if !webhookAuthorizerReadyForActiveRulesMetric(list.Items[i]) {
			continue
		}
		total += len(list.Items[i].Spec.ResourceRules) + len(list.Items[i].Spec.NonResourceRules)
	}
	metrics.AuthorizerActiveRules.Set(float64(total))
	return nil
}

func webhookAuthorizerReadyForActiveRulesMetric(item authorizationv1alpha1.WebhookAuthorizer) bool {
	if item.Status.ObservedGeneration == 0 && len(item.Status.Conditions) == 0 {
		return true
	}
	if item.Generation > 0 && item.Status.ObservedGeneration > 0 && item.Status.ObservedGeneration != item.Generation {
		return false
	}
	if len(item.Status.Conditions) > 0 && !conditions.IsReady(&item) {
		return false
	}
	return item.Status.AuthorizerConfigured
}

// markStalled marks the WebhookAuthorizer as stalled with the given error.
// The error is logged at debug level; callers log at the appropriate severity.
func (r *WebhookAuthorizerReconciler) markStalled(
	ctx context.Context,
	wa *authorizationv1alpha1.WebhookAuthorizer,
	err error,
) error {
	logger := log.FromContext(ctx)
	logger.V(1).Info("marking WebhookAuthorizer as stalled", "webhookAuthorizer", wa.Name, "error", err)
	conditions.MarkStalled(wa, wa.Generation,
		authorizationv1alpha1.StalledReasonError, authorizationv1alpha1.StalledMessageError, "check operator logs for details")
	wa.Status.ObservedGeneration = wa.Generation
	wa.Status.AuthorizerConfigured = false
	if updateErr := ssa.ApplyWebhookAuthorizerStatus(ctx, r.client, wa); updateErr != nil {
		logger.Error(updateErr, "failed to apply Stalled status via SSA",
			"webhookAuthorizer", wa.Name)
		return fmt.Errorf("mark stalled for WebhookAuthorizer %s: %w", wa.Name, updateErr)
	}
	return nil
}
