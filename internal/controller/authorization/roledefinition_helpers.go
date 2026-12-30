package authorization

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	librarypatch "github.com/telekom/t-caas-go-library/pkg/patch"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	metav1ac "k8s.io/client-go/applyconfigurations/meta/v1"
	rbacv1ac "k8s.io/client-go/applyconfigurations/rbac/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/ssa"
	"github.com/telekom/auth-operator/pkg/capabilities"
	"github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/helpers"
	"github.com/telekom/auth-operator/pkg/metrics"
	"github.com/telekom/auth-operator/pkg/policy"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
)

// ErrInvalidTargetRole is returned when the target role type is not valid.
var ErrInvalidTargetRole = fmt.Errorf("invalid target role type: must be ClusterRole or Role")

// ownerRefForRoleDefinition creates an OwnerReference ApplyConfiguration for a RoleDefinition.
// This centralizes owner reference construction for consistency across create/update paths.
func ownerRefForRoleDefinition(roleDefinition *authorizationv1alpha1.RoleDefinition) *metav1ac.OwnerReferenceApplyConfiguration {
	return pkgssa.OwnerReference(
		authorizationv1alpha1.GroupVersion.String(),
		"RoleDefinition",
		roleDefinition.Name,
		roleDefinition.UID,
		true,  // controller
		false, // blockOwnerDeletion — the finalizer orders the cleanup, and `true` makes the API server look up the kind
	)
}

func buildRoleDefinitionResourceLabels(roleDefinition *authorizationv1alpha1.RoleDefinition) map[string]string {
	sourceLabels := make(map[string]string, len(roleDefinition.Labels))
	for k, v := range roleDefinition.Labels {
		if k == authorizationv1alpha1.BreakglassCompatibleLabel || isForbiddenRoleDefinitionAggregationLabel(k) {
			continue
		}
		sourceLabels[k] = v
	}
	return helpers.BuildResourceLabels(sourceLabels)
}

// markFailed reports the given error in the RoleDefinition status, see setFailureConditions.
// The error is logged at debug level; callers log at the appropriate severity.
func (r *RoleDefinitionReconciler) markFailed(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
	err error,
) {
	logger := log.FromContext(ctx)
	logger.V(1).Info("marking RoleDefinition as failed",
		"roleDefinitionName", roleDefinition.Name, "stalled", needsIntervention(err), "error", err)
	setFailureConditions(roleDefinition, roleDefinition.Generation, err)
	roleDefinition.Status.RoleReconciled = false
	roleDefinition.Status.ObservedGeneration = roleDefinition.Generation
	if updateErr := ssa.ApplyRoleDefinitionStatus(ctx, r.client, roleDefinition); updateErr != nil {
		logger.Error(updateErr, "failed to apply failure status via SSA", "roleDefinitionName", roleDefinition.Name)
	}
}

// buildRoleObject creates the initial role object (ClusterRole or Role) based on spec.
// Returns an error if the target role type is not valid.
func (r *RoleDefinitionReconciler) buildRoleObject(
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) (client.Object, error) {
	labels := buildRoleDefinitionResourceLabels(roleDefinition)
	annotations := helpers.BuildResourceAnnotations("RoleDefinition", roleDefinition.Name)

	switch roleDefinition.Spec.TargetRole {
	case authorizationv1alpha1.DefinitionClusterRole:
		// Always include breakglass label for ClusterRoles so SSA retains
		// ownership. When toggled false→true→false, omitting the key would
		// leave the stale "true" value on the resource.
		if roleDefinition.Spec.BreakglassAllowed {
			labels[authorizationv1alpha1.BreakglassCompatibleLabel] = "true"
		} else {
			labels[authorizationv1alpha1.BreakglassCompatibleLabel] = "false"
		}
		return &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{
				Name:        roleDefinition.Spec.TargetName,
				Labels:      labels,
				Annotations: annotations,
			},
		}, nil
	case authorizationv1alpha1.DefinitionNamespacedRole:
		return &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{
				Name:        roleDefinition.Spec.TargetName,
				Namespace:   roleDefinition.Spec.TargetNamespace,
				Labels:      labels,
				Annotations: annotations,
			},
		}, nil
	default:
		return nil, fmt.Errorf("%w: got %q", ErrInvalidTargetRole, roleDefinition.Spec.TargetRole)
	}
}

// ensureFinalizer ensures the RoleDefinition has a finalizer.
func (r *RoleDefinitionReconciler) ensureFinalizer(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) error {
	logger := log.FromContext(ctx)

	if controllerutil.ContainsFinalizer(roleDefinition, authorizationv1alpha1.RoleDefinitionFinalizer) {
		return nil
	}

	logger.V(2).Info("Adding finalizer to RoleDefinition", "roleDefinitionName", roleDefinition.Name)
	if _, err := librarypatch.EnsureFinalizer(ctx, r.client, roleDefinition, authorizationv1alpha1.RoleDefinitionFinalizer); err != nil {
		logger.Error(err, "Failed to add finalizer", "roleDefinitionName", roleDefinition.Name)
		return fmt.Errorf("add finalizer to RoleDefinition %s: %w", roleDefinition.Name, err)
	}
	r.recorder.Eventf(roleDefinition, nil, corev1.EventTypeNormal, authorizationv1alpha1.EventReasonFinalizer, authorizationv1alpha1.EventActionFinalizerAdd,
		"Adding finalizer to RoleDefinition %s", roleDefinition.Name)
	return nil
}

// handleDeletion handles the deletion of the RoleDefinition and its associated role.
// Returns the reconcile result and any error.
// Status updates use Server-Side Apply (SSA) to avoid race conditions.
func (r *RoleDefinitionReconciler) handleDeletion(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
	role client.Object,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx)

	logger.V(1).Info("RoleDefinition marked for deletion - cleaning up resources",
		"roleDefinitionName", roleDefinition.Name, "targetRole", roleDefinition.Spec.TargetRole,
		"targetName", roleDefinition.Spec.TargetName)

	// A retry keeps the reason why the last attempt failed.
	if conditions.Get(roleDefinition, authorizationv1alpha1.DeleteCondition) == nil {
		if err := r.applyDeletedCondition(ctx, roleDefinition); err != nil {
			return ctrl.Result{}, err
		}
	}

	r.recorder.Eventf(roleDefinition, nil, corev1.EventTypeWarning, authorizationv1alpha1.EventReasonDeletion, authorizationv1alpha1.EventActionDelete,
		"Deleting target resource %s %s", roleDefinition.Spec.TargetRole, roleDefinition.Spec.TargetName)

	role.SetName(roleDefinition.Spec.TargetName)
	role.SetNamespace(roleDefinition.Spec.TargetNamespace)

	logger.V(2).Info("Attempting to delete role",
		"roleDefinitionName", roleDefinition.Name, "roleName", roleDefinition.Spec.TargetName)

	mayDelete := func() bool { return canDelete(role, roleDefinition) }
	err := r.ownershipReader().Get(ctx, client.ObjectKeyFromObject(role), role)
	switch {
	case apierrors.IsNotFound(err):
		logger.V(2).Info("Role not found - removing finalizer",
			"roleDefinitionName", roleDefinition.Name, "roleName", roleDefinition.Spec.TargetName)
	case err != nil:
		logger.Error(err, "Failed to get role before deletion",
			"roleDefinitionName", roleDefinition.Name, "roleName", roleDefinition.Spec.TargetName)
		return r.markDeletionFailed(ctx, roleDefinition, err)
	case !mayDelete():
		logger.Info("Skipping deletion of target role because it is not owned by this RoleDefinition",
			"roleDefinitionName", roleDefinition.Name,
			"roleName", roleDefinition.Spec.TargetName,
			"targetRole", roleDefinition.Spec.TargetRole)
		r.recorder.Eventf(roleDefinition, nil, corev1.EventTypeWarning,
			authorizationv1alpha1.EventReasonOwnership, authorizationv1alpha1.EventActionDelete,
			"Skipping deletion of target %s %s because it is not owned by RoleDefinition %s (UID: %s)",
			roleDefinition.Spec.TargetRole, roleDefinition.Spec.TargetName, roleDefinition.GetName(), roleDefinition.GetUID())
	default:
		deleted, err := deleteWhile(ctx, r.client, r.ownershipReader(), role, mayDelete)
		if apierrors.IsNotFound(err) {
			logger.V(2).Info("Role disappeared before deletion - removing finalizer",
				"roleDefinitionName", roleDefinition.Name, "roleName", roleDefinition.Spec.TargetName)
		} else if err != nil {
			logger.Error(err, "Failed to delete role",
				"roleDefinitionName", roleDefinition.Name, "roleName", roleDefinition.Spec.TargetName)
			return r.markDeletionFailed(ctx, roleDefinition, err)
		} else if deleted {
			if err := r.applyDeletedCondition(ctx, roleDefinition); err != nil {
				return ctrl.Result{}, err
			}
			logger.V(2).Info("Requeuing RoleDefinition deletion", "roleDefinitionName", roleDefinition.Name)
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
	}

	// Another finalizer can still keep the object, so the reason of an earlier failure must go.
	if err := r.applyDeletedCondition(ctx, roleDefinition); err != nil {
		return ctrl.Result{}, err
	}
	return r.removeRoleDefinitionFinalizer(ctx, roleDefinition)
}

// applyDeletedCondition reports that the deletion makes progress. An unchanged status is not written again.
func (r *RoleDefinitionReconciler) applyDeletedCondition(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) error {
	conditions.MarkTrue(roleDefinition, authorizationv1alpha1.DeleteCondition, roleDefinition.Generation,
		authorizationv1alpha1.DeleteReason, authorizationv1alpha1.DeleteMessage)
	if err := ssa.ApplyRoleDefinitionStatus(ctx, r.client, roleDefinition); err != nil {
		log.FromContext(ctx).Error(err, "Failed to apply DeleteCondition status", "roleDefinitionName", roleDefinition.Name)
		return fmt.Errorf("apply delete condition for RoleDefinition %s: %w", roleDefinition.Name, err)
	}
	return nil
}

func (r *RoleDefinitionReconciler) markDeletionFailed(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
	err error,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	// Name only the kind of error in the condition to avoid leaking internal
	// error details (e.g. server responses, resource paths) to CRD
	// consumers who may not have elevated RBAC. The full error is
	// logged by the caller for operator administrators.
	conditions.MarkFalse(roleDefinition, authorizationv1alpha1.DeleteCondition, roleDefinition.Generation,
		authorizationv1alpha1.DeleteReason, "failed to clean up managed resource: %s", failureDetail(err))
	if updateErr := ssa.ApplyRoleDefinitionStatus(ctx, r.client, roleDefinition); updateErr != nil {
		logger.Error(updateErr, "Failed to apply status after deletion error",
			"roleDefinitionName", roleDefinition.Name)
		return ctrl.Result{}, fmt.Errorf("apply status after role cleanup failure: %w", errors.Join(err, updateErr))
	}
	return ctrl.Result{}, err
}

func (r *RoleDefinitionReconciler) removeRoleDefinitionFinalizer(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) (ctrl.Result, error) {
	logger := log.FromContext(ctx)
	// Re-fetch to get the latest ResourceVersion after SSA status updates.
	if err := r.client.Get(ctx, client.ObjectKeyFromObject(roleDefinition), roleDefinition); err != nil {
		return ctrl.Result{}, fmt.Errorf("re-fetch RoleDefinition %s before finalizer removal: %w", roleDefinition.Name, err)
	}
	if _, err := librarypatch.RemoveFinalizer(ctx, r.client, roleDefinition, authorizationv1alpha1.RoleDefinitionFinalizer); err != nil {
		logger.Error(err, "Failed to remove finalizer", "roleDefinitionName", roleDefinition.Name)
		return ctrl.Result{}, err
	}
	logger.V(1).Info("RoleDefinition deletion completed successfully", "roleDefinitionName", roleDefinition.Name)
	return ctrl.Result{}, nil
}

// buildFinalRules builds the final policy rules from the filtered API resources.
func (r *RoleDefinitionReconciler) buildFinalRules(
	roleDefinition *authorizationv1alpha1.RoleDefinition,
	rulesByAPIGroupAndVerbs map[string]*rbacv1.PolicyRule,
) []rbacv1.PolicyRule {
	finalRules := make([]rbacv1.PolicyRule, 0, len(rulesByAPIGroupAndVerbs))
	for _, rule := range rulesByAPIGroupAndVerbs {
		finalRules = append(finalRules, *rule)
	}

	// /metrics is a non-resource URL, so only ClusterRoles can carry it. Keep
	// metrics access opt-in and respect get restrictions.
	if roleDefinition.Spec.MetricsAccessAllowed &&
		roleDefinition.Spec.TargetRole == authorizationv1alpha1.DefinitionClusterRole &&
		!policy.ContainsStringOrWildcard(roleDefinition.Spec.RestrictedVerbs, "get") {
		finalRules = append(finalRules, rbacv1.PolicyRule{
			NonResourceURLs: []string{"/metrics"},
			Verbs:           []string{"get"},
		})
	}

	// Sort resources within each rule for deterministic output
	for i := range finalRules {
		slices.Sort(finalRules[i].APIGroups)
		slices.Sort(finalRules[i].Resources)
		slices.Sort(finalRules[i].ResourceNames)
		slices.Sort(finalRules[i].Verbs)
		slices.Sort(finalRules[i].NonResourceURLs)
	}

	// Sort rules for consistent ordering:
	// 1. NonResourceURLs rules come last (they have no APIGroups/Resources)
	// 2. Then sort by APIGroups, then Resources, then Verbs
	slices.SortFunc(finalRules, func(a, b rbacv1.PolicyRule) int {
		// NonResourceURLs rules should come last
		aHasNonResource := len(a.NonResourceURLs) > 0
		bHasNonResource := len(b.NonResourceURLs) > 0
		if aHasNonResource != bHasNonResource {
			if aHasNonResource {
				return 1
			}
			return -1
		}

		// Sort by APIGroups
		if c := strings.Compare(strings.Join(a.APIGroups, ","), strings.Join(b.APIGroups, ",")); c != 0 {
			return c
		}

		// Sort by Resources
		if c := strings.Compare(strings.Join(a.Resources, ","), strings.Join(b.Resources, ",")); c != 0 {
			return c
		}

		// Sort by Verbs
		return strings.Compare(strings.Join(a.Verbs, ","), strings.Join(b.Verbs, ","))
	})

	return finalRules
}

// ensureRole ensures the role (ClusterRole or Role) exists and is up-to-date using Server-Side Apply (SSA).
// This unified function replaces the separate createRole and updateRole functions.
// SSA handles both creation (if not exists) and update (if different) in a single operation.
// Before applying, it checks whether the target role is already controlled by a different owner
// to avoid silently taking over roles managed by other controllers.
func (r *RoleDefinitionReconciler) ensureRole(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
	finalRules []rbacv1.PolicyRule,
) error {
	logger := log.FromContext(ctx)

	// Pre-flight ownership check: verify the target role is not already controlled
	// by a different owner. Kubernetes rejects multiple controller ownerReferences,
	// and this check produces a clearer error/event than the raw API rejection.
	if err := r.checkRoleOwnership(ctx, roleDefinition); err != nil {
		conditions.MarkFalse(roleDefinition, authorizationv1alpha1.OwnerRefCondition, roleDefinition.Generation,
			authorizationv1alpha1.OwnerRefReason, "ownership conflict (check operator logs for details)")
		return err
	}

	ownerRef := ownerRefForRoleDefinition(roleDefinition)
	annotations := helpers.BuildResourceAnnotations("RoleDefinition", roleDefinition.Name)

	// Build labels: start with metadata + operator identification labels,
	// then apply aggregation labels (ClusterRole-only) on top, and finally
	// re-set operator identification labels so aggregationLabels can never
	// overwrite them.
	mergedLabels := buildRoleDefinitionResourceLabels(roleDefinition)
	if roleDefinition.Spec.TargetRole == authorizationv1alpha1.DefinitionClusterRole {
		for k, v := range roleDefinition.Spec.AggregationLabels {
			if isForbiddenRoleDefinitionAggregationLabel(k) {
				continue
			}
			mergedLabels[k] = v
		}
	}
	// Ensure operator-managed identification labels are never overwritten.
	mergedLabels[helpers.ManagedByLabelStandard] = helpers.ManagedByValue
	mergedLabels[helpers.AppNameLabel] = helpers.ManagedByValue

	// Ensure the breakglass-compatible label is always managed via SSA for
	// ClusterRoles so that toggling the flag false→true→false correctly
	// sets the label to "false" (SSA retains field ownership).
	if roleDefinition.Spec.TargetRole == authorizationv1alpha1.DefinitionClusterRole {
		if roleDefinition.Spec.BreakglassAllowed {
			mergedLabels[authorizationv1alpha1.BreakglassCompatibleLabel] = "true"
		} else {
			mergedLabels[authorizationv1alpha1.BreakglassCompatibleLabel] = "false"
		}
	}

	// Apply the role using SSA with cache-aware diffing — skip if unchanged.
	switch roleDefinition.Spec.TargetRole {
	case authorizationv1alpha1.DefinitionClusterRole:
		var ac *rbacv1ac.ClusterRoleApplyConfiguration
		if roleDefinition.Spec.AggregateFrom != nil {
			// Aggregating ClusterRole: use aggregation rule instead of policy rules
			ac = pkgssa.ClusterRoleWithAggregation(
				roleDefinition.Spec.TargetName,
				mergedLabels,
				roleDefinition.Spec.AggregateFrom,
			).WithOwnerReferences(ownerRef).WithAnnotations(annotations)

			// Clear any leftover .rules from a previous rule-based reconciliation.
			// SSA cannot clear omitempty fields, so a merge patch is needed for
			// the transition from rule-based to aggregation-based.
			if err := r.clearRulesOnAggregationTransition(ctx, roleDefinition); err != nil {
				return err
			}
		} else {
			ac = pkgssa.ClusterRoleWithLabelsAndRules(
				roleDefinition.Spec.TargetName,
				mergedLabels,
				finalRules,
			).WithOwnerReferences(ownerRef).WithAnnotations(annotations)

			// Clear any leftover aggregation rule from a previous aggregation-based
			// reconciliation. SSA cannot remove the field because
			// AggregationRule uses omitempty, so a merge patch is needed for the
			// transition back to rule-based.
			if err := r.clearAggregationRuleIfSet(ctx, roleDefinition); err != nil {
				return err
			}
			if err := r.clearClusterRoleRulesIfEmpty(ctx, roleDefinition, finalRules); err != nil {
				return err
			}
		}
		// RoleDefinitions own their generated RBAC resources end-to-end. Force
		// ownership here so drift correction can reclaim fields modified by
		// external managers while shared SSA helpers remain non-forcing by default.
		result, err := pkgssa.PatchApplyClusterRolePruningLabels(ctx, r.client, ac, isForbiddenRoleDefinitionAggregationLabel, client.ForceOwnership)
		if err != nil {
			logger.Error(err, "Failed to apply ClusterRole via SSA",
				"roleDefinitionName", roleDefinition.Name, "roleName", roleDefinition.Spec.TargetName)
			return err
		}
		if result == pkgssa.PatchApplyResultSkipped {
			metrics.RBACResourcesSkipped.WithLabelValues(metrics.ResourceClusterRole).Inc()
		} else {
			metrics.RBACResourcesApplied.WithLabelValues(metrics.ResourceClusterRole).Inc()
		}
	case authorizationv1alpha1.DefinitionNamespacedRole:
		ac := pkgssa.RoleWithLabelsAndRules(
			roleDefinition.Spec.TargetName,
			roleDefinition.Spec.TargetNamespace,
			mergedLabels,
			finalRules,
		).WithOwnerReferences(ownerRef).WithAnnotations(annotations)
		if err := r.clearRoleRulesIfEmpty(ctx, roleDefinition, finalRules); err != nil {
			return err
		}
		// RoleDefinitions own their generated RBAC resources end-to-end. Force
		// ownership here so drift correction can reclaim fields modified by
		// external managers while shared SSA helpers remain non-forcing by default.
		result, err := pkgssa.PatchApplyRole(ctx, r.client, ac, client.ForceOwnership)
		if err != nil {
			logger.Error(err, "Failed to apply Role via SSA",
				"roleDefinitionName", roleDefinition.Name, "roleName", roleDefinition.Spec.TargetName)
			return err
		}
		if result == pkgssa.PatchApplyResultSkipped {
			metrics.RBACResourcesSkipped.WithLabelValues(metrics.ResourceRole).Inc()
		} else {
			metrics.RBACResourcesApplied.WithLabelValues(metrics.ResourceRole).Inc()
		}
	default:
		return fmt.Errorf("%w: got %q", ErrInvalidTargetRole, roleDefinition.Spec.TargetRole)
	}

	logger.V(1).Info("Role ensured successfully",
		"roleDefinitionName", roleDefinition.Name, "roleName", roleDefinition.Spec.TargetName)

	// Set conditions - SSA applied successfully
	conditions.MarkTrue(roleDefinition, authorizationv1alpha1.OwnerRefCondition, roleDefinition.Generation,
		authorizationv1alpha1.OwnerRefReason, authorizationv1alpha1.OwnerRefMessage)
	conditions.MarkTrue(roleDefinition, authorizationv1alpha1.CreateCondition, roleDefinition.Generation,
		authorizationv1alpha1.CreateReason, authorizationv1alpha1.CreateMessage)
	conditions.MarkReady(roleDefinition, roleDefinition.Generation,
		authorizationv1alpha1.ReadyReasonReconciled, authorizationv1alpha1.ReadyMessageReconciled)

	r.recorder.Eventf(roleDefinition, nil, corev1.EventTypeNormal, authorizationv1alpha1.EventReasonCreation, authorizationv1alpha1.EventActionReconcile,
		"Ensured target resource %s %s", roleDefinition.Spec.TargetRole, roleDefinition.Spec.TargetName)

	return nil
}

func isForbiddenRoleDefinitionAggregationLabel(key string) bool {
	return strings.HasPrefix(key, rbacv1.GroupName+"/aggregate-to-")
}

func (r *RoleDefinitionReconciler) ownershipReader() client.Reader {
	if r.reader != nil {
		return r.reader
	}
	return r.client
}

// checkRoleOwnership verifies that the target role (if it already exists) is not controlled
// by a different owner. This prevents silently taking over roles managed by other controllers,
// which would fail at the API level (Kubernetes rejects multiple controller ownerReferences)
// or cause unexpected behavior. If the role does not exist yet, this is a no-op.
func (r *RoleDefinitionReconciler) checkRoleOwnership(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) error {
	logger := log.FromContext(ctx)

	var existing client.Object
	key := client.ObjectKey{Name: roleDefinition.Spec.TargetName}

	switch roleDefinition.Spec.TargetRole {
	case authorizationv1alpha1.DefinitionClusterRole:
		existing = &rbacv1.ClusterRole{}
	case authorizationv1alpha1.DefinitionNamespacedRole:
		existing = &rbacv1.Role{}
		key.Namespace = roleDefinition.Spec.TargetNamespace
	default:
		return nil
	}

	if err := r.ownershipReader().Get(ctx, key, existing); err != nil {
		if apierrors.IsNotFound(err) {
			return nil // Target doesn't exist yet — will be created by SSA.
		}
		return fmt.Errorf("check existing %s %s: %w", roleDefinition.Spec.TargetRole, key, err)
	}

	if ownedOrRestored(existing, roleDefinition) {
		return nil
	}

	for _, ref := range existing.GetOwnerReferences() {
		if ref.Controller != nil && *ref.Controller && ref.UID != roleDefinition.UID {
			logger.Info("Target role is already controlled by a different owner",
				"roleName", roleDefinition.Spec.TargetName,
				"existingOwnerKind", ref.Kind, "existingOwner", ref.Name, "existingOwnerUID", ref.UID)
			r.recorder.Eventf(roleDefinition, nil, corev1.EventTypeWarning,
				authorizationv1alpha1.EventReasonOwnership, authorizationv1alpha1.EventActionReconcile,
				"Target %s %s is already controlled by %s %s (UID: %s)",
				roleDefinition.Spec.TargetRole, roleDefinition.Spec.TargetName, ref.Kind, ref.Name, ref.UID)
			return intervention(detailOwnershipConflict, fmt.Errorf("target %s %s is already controlled by %s %s (UID: %s)",
				roleDefinition.Spec.TargetRole, roleDefinition.Spec.TargetName, ref.Kind, ref.Name, ref.UID))
		}
	}

	logger.Info("Target role already exists without this RoleDefinition owner",
		"roleName", roleDefinition.Spec.TargetName,
		"targetRole", roleDefinition.Spec.TargetRole,
		"owner", roleDefinition.GetName(),
		"ownerUID", roleDefinition.GetUID())
	r.recorder.Eventf(roleDefinition, nil, corev1.EventTypeWarning,
		authorizationv1alpha1.EventReasonOwnership, authorizationv1alpha1.EventActionReconcile,
		"Target %s %s already exists and is not owned by RoleDefinition %s (UID: %s)",
		roleDefinition.Spec.TargetRole, roleDefinition.Spec.TargetName, roleDefinition.GetName(), roleDefinition.GetUID())
	return intervention(detailOwnershipConflict, fmt.Errorf("target %s %s already exists and is not owned by RoleDefinition %s (UID: %s)",
		roleDefinition.Spec.TargetRole, roleDefinition.Spec.TargetName, roleDefinition.GetName(), roleDefinition.GetUID()))
}

// cleanupInvalidAggregateFromTarget removes a previously generated aggregating
// ClusterRole when a stored RoleDefinition now fails aggregateFrom validation.
func (r *RoleDefinitionReconciler) cleanupInvalidAggregateFromTarget(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) error {
	if roleDefinition.Spec.TargetRole != authorizationv1alpha1.DefinitionClusterRole {
		return nil
	}

	existing := &rbacv1.ClusterRole{}
	if err := r.ownershipReader().Get(ctx, client.ObjectKey{Name: roleDefinition.Spec.TargetName}, existing); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !canDelete(existing, roleDefinition) {
		log.FromContext(ctx).Info("Skipping cleanup of invalid aggregateFrom target because it is not owned by this RoleDefinition",
			"roleDefinitionName", roleDefinition.Name,
			"clusterRole", roleDefinition.Spec.TargetName)
		r.recorder.Eventf(roleDefinition, nil, corev1.EventTypeWarning,
			authorizationv1alpha1.EventReasonOwnership, authorizationv1alpha1.EventActionDelete,
			"Skipping cleanup of target ClusterRole %s because it is not owned by RoleDefinition %s (UID: %s)",
			roleDefinition.Spec.TargetName, roleDefinition.GetName(), roleDefinition.GetUID())
		return nil
	}

	_, err := deleteWhile(ctx, r.client, r.ownershipReader(), existing, func() bool { return canDelete(existing, roleDefinition) })
	if client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("deleting invalid aggregateFrom target ClusterRole %s: %w", roleDefinition.Spec.TargetName, err)
	}
	return nil
}

// clearAggregationRuleIfSet removes the aggregationRule from an existing ClusterRole using a
// JSON merge patch. This is necessary when a RoleDefinition transitions from aggregation-based
// to rule-based because SSA cannot clear the field (its ApplyConfiguration uses omitempty,
// so a nil value simply releases field ownership without deleting the stale data).
//
// The GET reads live, like the ownership check: a cache that does not show the role yet would skip
// the patch, and the apply does not clear the field. The merge patch is only sent when the aggregation rule is actually present, i.e. during the
// one-time transition from aggregation-based back to rule-based.
func (r *RoleDefinitionReconciler) clearAggregationRuleIfSet(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) error {
	existing := &rbacv1.ClusterRole{}
	if err := r.ownershipReader().Get(ctx, client.ObjectKey{Name: roleDefinition.Spec.TargetName}, existing); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !ownedOrRestored(existing, roleDefinition) {
		return nil
	}
	if existing.AggregationRule != nil {
		patch := client.RawPatch(types.MergePatchType, []byte(`{"aggregationRule":null}`))
		if err := r.client.Patch(ctx, existing, patch); err != nil {
			return fmt.Errorf("clearing aggregation rule on transition to rule-based: %w", err)
		}
	}
	return nil
}

// clearRulesOnAggregationTransition removes the .rules field from an existing
// ClusterRole using a JSON merge patch.  This is necessary when a RoleDefinition
// transitions from rule-based to aggregation-based because SSA cannot clear
// .rules (the ApplyConfiguration uses omitempty, so WithRules() with zero args
// is a no-op and an empty slice is omitted from the JSON payload).
//
// Like in clearAggregationRuleIfSet, the GET reads live.  The merge patch is only sent
// when .rules is non-empty and .aggregationRule is nil (i.e. during the one-time
// transition from rule-based to aggregation-based).
func (r *RoleDefinitionReconciler) clearRulesOnAggregationTransition(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) error {
	existing := &rbacv1.ClusterRole{}
	if err := r.ownershipReader().Get(ctx, client.ObjectKey{Name: roleDefinition.Spec.TargetName}, existing); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !ownedOrRestored(existing, roleDefinition) {
		return nil
	}
	// Only clear if the role currently has rules but no aggregation rule yet
	// (transition in progress). Once the aggregation controller takes over, we
	// stop touching .rules entirely.
	if len(existing.Rules) > 0 && existing.AggregationRule == nil {
		patch := client.RawPatch(types.MergePatchType, []byte(`{"rules":null}`))
		if err := r.client.Patch(ctx, existing, patch); err != nil {
			return fmt.Errorf("clearing rules on transition to aggregation-based: %w", err)
		}
	}
	return nil
}

func (r *RoleDefinitionReconciler) clearClusterRoleRulesIfEmpty(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
	finalRules []rbacv1.PolicyRule,
) error {
	if len(finalRules) > 0 {
		return nil
	}
	existing := &rbacv1.ClusterRole{}
	if err := r.ownershipReader().Get(ctx, client.ObjectKey{Name: roleDefinition.Spec.TargetName}, existing); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !ownedOrRestored(existing, roleDefinition) {
		return nil
	}
	if len(existing.Rules) == 0 {
		return nil
	}
	patch := client.RawPatch(types.MergePatchType, []byte(`{"rules":null}`))
	if err := r.client.Patch(ctx, existing, patch); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("clearing empty desired ClusterRole rules: %w", err)
	}
	return nil
}

func (r *RoleDefinitionReconciler) clearRoleRulesIfEmpty(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
	finalRules []rbacv1.PolicyRule,
) error {
	if len(finalRules) > 0 {
		return nil
	}
	existing := &rbacv1.Role{}
	key := client.ObjectKey{
		Namespace: roleDefinition.Spec.TargetNamespace,
		Name:      roleDefinition.Spec.TargetName,
	}
	if err := r.ownershipReader().Get(ctx, key, existing); err != nil {
		return client.IgnoreNotFound(err)
	}
	if !ownedOrRestored(existing, roleDefinition) {
		return nil
	}
	if len(existing.Rules) == 0 {
		return nil
	}
	patch := client.RawPatch(types.MergePatchType, []byte(`{"rules":null}`))
	if err := r.client.Patch(ctx, existing, patch); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("clearing empty desired Role rules: %w", err)
	}
	return nil
}

// recordConstrainedImpersonationState sets the ConstrainedImpersonationEffective
// condition and emits a Warning event when the generated grant would be inert.
//
// Backwards compatibility: a ClusterRole carrying impersonate:<mode> verbs is
// accepted by every API server version, but only an API server with the
// ConstrainedImpersonation feature gate ever matches it. Without this signal the
// RoleDefinition would report Ready=true while granting nothing at all.
func (r *RoleDefinitionReconciler) recordConstrainedImpersonationState(
	ctx context.Context,
	roleDefinition *authorizationv1alpha1.RoleDefinition,
) {
	result := setConstrainedImpersonationCondition(
		ctx,
		roleDefinition,
		roleDefinition.Generation,
		roleDefinition.Spec.ConstrainedImpersonation,
		roleDefinition.Spec.RestrictedVerbs,
		r.capabilityDetector,
	)
	if roleDefinition.Spec.ConstrainedImpersonation == nil || result.State == capabilities.StateEnabled {
		return
	}
	r.recorder.Eventf(roleDefinition, nil, corev1.EventTypeWarning,
		authorizationv1alpha1.EventReasonCreation, authorizationv1alpha1.EventActionReconcile,
		"Constrained impersonation grant may not be effective: %s", result.Detail)
}
