package authorization

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"

	librarypatch "github.com/telekom/t-caas-go-library/pkg/patch"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	metav1ac "k8s.io/client-go/applyconfigurations/meta/v1"
	"k8s.io/client-go/util/retry"
	sigs_client "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/ssa"
	"github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/helpers"
	"github.com/telekom/auth-operator/pkg/metrics"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
)

// ownerRefForBindDefinition creates an OwnerReference ApplyConfiguration for a BindDefinition.
// Uses hardcoded GVK to avoid empty APIVersion/Kind after client.Get() (TypeMeta is not populated by the API server).
// This creates a controller ownerRef — used for CRBs and RBs where each binding is owned by exactly one BD.
func ownerRefForBindDefinition(bindDef *authorizationv1alpha1.BindDefinition) *metav1ac.OwnerReferenceApplyConfiguration {
	return pkgssa.OwnerReference(
		authorizationv1alpha1.GroupVersion.String(),
		"BindDefinition",
		bindDef.Name,
		bindDef.UID,
		true,  // controller
		false, // blockOwnerDeletion — the finalizer orders the cleanup, and `true` makes the API server look up the kind
	)
}

// saOwnerRefForBindDefinition creates a non-controller OwnerReference for ServiceAccounts.
// Multiple BindDefinitions may reference the same SA, so we use controller=false to allow
// shared ownership. With non-controller ownerRefs, Kubernetes GC only deletes the SA when
// ALL owner BDs are gone — preventing premature deletion when one of several owners is removed.
func saOwnerRefForBindDefinition(bindDef *authorizationv1alpha1.BindDefinition) *metav1ac.OwnerReferenceApplyConfiguration {
	return pkgssa.OwnerReference(
		authorizationv1alpha1.GroupVersion.String(),
		"BindDefinition",
		bindDef.Name,
		bindDef.UID,
		false, // controller — shared ownership, no single controller
		false, // blockOwnerDeletion — let GC handle lifecycle naturally
	)
}

// hasOwnerRef checks if the object has an ownerReference pointing to the given owner.
// Unlike metav1.IsControlledBy, this matches any ownerRef regardless of the
// controller flag, but it still requires the full owner identity. UID-only
// matching is too weak for privileged cleanup/adoption checks because ownerRefs
// are user-writable metadata.
func hasOwnerRef(obj, owner metav1.Object) bool {
	return hasOwnerRefMatching(obj, owner, false)
}

func hasControllerOwnerRef(obj, owner metav1.Object) bool {
	return hasOwnerRefMatching(obj, owner, true)
}

// lostOwnerRef reports whether obj was generated for owner and only its ownerReferences are gone.
// A restore from a backup does this: Velero keeps labels and annotations but not ownerReferences.
// The label and the annotations are user-writable, so this is a hint and not a proof. Do not use
// it for ServiceAccounts: without an owner reference they count as external.
func lostOwnerRef(obj, owner metav1.Object) bool {
	_, kind := ownerReferenceIdentity(owner)
	return len(obj.GetOwnerReferences()) == 0 &&
		kind != "" && owner.GetName() != "" &&
		obj.GetLabels()[helpers.ManagedByLabelStandard] == helpers.ManagedByValue &&
		obj.GetAnnotations()[helpers.SourceKindAnnotation] == kind &&
		obj.GetAnnotations()[helpers.SourceNameAnnotation] == owner.GetName()
}

// ownedOrRestored reports whether the operator may write obj for owner: owner controls it, or it
// lost its owner references. The ownership checks and the helpers that prepare the apply must use
// the same predicate. The apply alone does not take an object over completely: it cannot change a
// roleRef or remove an aggregationRule, and it does not clear rules or subjects that are empty in
// the desired state.
func ownedOrRestored(obj, owner metav1.Object) bool {
	return hasControllerOwnerRef(obj, owner) || lostOwnerRef(obj, owner)
}

// deleteWhile deletes obj while mayDelete accepts it and reports whether it did. obj must be read
// before. The delete is valid only for the version that was checked. If obj changed or was replaced
// in between, deleteWhile reads it live and asks mayDelete again. If obj changes before each
// attempt, the last delete is valid for every version of the object that was checked.
func deleteWhile(ctx context.Context, c sigs_client.Client, reader sigs_client.Reader, obj sigs_client.Object, mayDelete func() bool) (bool, error) {
	key := sigs_client.ObjectKeyFromObject(obj)
	deleted := false
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		if !mayDelete() {
			return nil
		}
		uid, resourceVersion := obj.GetUID(), obj.GetResourceVersion()
		err := c.Delete(ctx, obj, sigs_client.Preconditions{UID: &uid, ResourceVersion: &resourceVersion})
		if apierrors.IsConflict(err) {
			// Get does not remove map entries that obj already has.
			reflect.ValueOf(obj).Elem().SetZero()
			obj.SetName(key.Name)
			obj.SetNamespace(key.Namespace)
			if getErr := reader.Get(ctx, key, obj); getErr != nil {
				return getErr
			}
		}
		deleted = err == nil
		return err
	})
	if !apierrors.IsConflict(err) {
		return deleted, err
	}
	// The last attempt already read obj again. A replaced object has another UID and stays.
	if !mayDelete() {
		return false, nil
	}
	uid := obj.GetUID()
	err = c.Delete(ctx, obj, sigs_client.Preconditions{UID: &uid})
	return err == nil, err
}

// canDelete reports whether the operator may delete obj for owner: owner controls it, or obj came
// back from a restore. To write a restored object, ownedOrRestored is enough. To delete it, the
// operator must also have applied it before, so a hand-made copy of a generated object stays.
func canDelete(obj, owner metav1.Object) bool {
	fieldOwner := pkgssa.FieldOwner
	if _, ok := owner.(*authorizationv1alpha1.RestrictedBindDefinition); ok {
		fieldOwner = pkgssa.FieldOwnerFor(owner.GetName())
	}
	return hasControllerOwnerRef(obj, owner) || lostOwnerRef(obj, owner) && wasAppliedBy(obj, fieldOwner)
}

// canDeleteBinding is canDelete for bindings found by a list. The name of a binding that lost its
// owner references must also be the one the operator generates for its roleRef.
func canDeleteBinding(binding, owner metav1.Object, targetName, roleRef string) bool {
	return canDelete(binding, owner) &&
		(hasControllerOwnerRef(binding, owner) || binding.GetName() == helpers.BuildBindingName(targetName, roleRef))
}

// wasAppliedBy reports whether fieldOwner wrote obj with server-side apply.
func wasAppliedBy(obj metav1.Object, fieldOwner string) bool {
	return slices.ContainsFunc(obj.GetManagedFields(), func(entry metav1.ManagedFieldsEntry) bool {
		return entry.Manager == fieldOwner && entry.Operation == metav1.ManagedFieldsOperationApply
	})
}

func removeOwnerRef(obj, owner metav1.Object) bool {
	ownerUID := owner.GetUID()
	ownerAPIVersion, ownerKind := ownerReferenceIdentity(owner)
	if ownerUID == "" || ownerAPIVersion == "" || ownerKind == "" || owner.GetName() == "" {
		return false
	}
	originalLen := len(obj.GetOwnerReferences())
	ownerRefs := slices.DeleteFunc(obj.GetOwnerReferences(), func(ref metav1.OwnerReference) bool {
		return ref.APIVersion == ownerAPIVersion &&
			ref.Kind == ownerKind &&
			ref.Name == owner.GetName() &&
			ref.UID == ownerUID
	})
	if len(ownerRefs) == originalLen {
		return false
	}
	obj.SetOwnerReferences(ownerRefs)
	return true
}

func hasOwnerRefMatching(obj, owner metav1.Object, requireController bool) bool {
	ownerUID := owner.GetUID()
	ownerAPIVersion, ownerKind := ownerReferenceIdentity(owner)
	if ownerUID == "" || ownerAPIVersion == "" || ownerKind == "" || owner.GetName() == "" {
		return false
	}
	for _, ref := range obj.GetOwnerReferences() {
		if ref.APIVersion != ownerAPIVersion ||
			ref.Kind != ownerKind ||
			ref.Name != owner.GetName() ||
			ref.UID != ownerUID {
			continue
		}
		if requireController {
			if ref.Controller == nil || !*ref.Controller {
				continue
			}
		}
		return true
	}
	return false
}

func ownerReferenceIdentity(owner metav1.Object) (apiVersion, kind string) {
	if runtimeOwner, ok := owner.(runtime.Object); ok {
		apiVersion, kind = runtimeOwner.GetObjectKind().GroupVersionKind().ToAPIVersionAndKind()
		if apiVersion != "" && kind != "" {
			return apiVersion, kind
		}
	}
	apiVersion = authorizationv1alpha1.GroupVersion.String()
	switch owner.(type) {
	case *authorizationv1alpha1.BindDefinition:
		return apiVersion, "BindDefinition"
	case *authorizationv1alpha1.RoleDefinition:
		return apiVersion, "RoleDefinition"
	case *authorizationv1alpha1.RestrictedBindDefinition:
		return apiVersion, authorizationv1alpha1.RestrictedBindDefinitionKind
	case *authorizationv1alpha1.RestrictedRoleDefinition:
		return apiVersion, authorizationv1alpha1.RestrictedRoleDefinitionKind
	}
	return "", ""
}

// markFailed reports the given error in the BindDefinition status, see setFailureConditions.
// The error is logged at debug level; callers log at the appropriate severity.
func (r *BindDefinitionReconciler) markFailed(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
	err error,
) {
	log.FromContext(ctx).V(1).Info("marking BindDefinition as failed",
		"bindDefinitionName", bindDefinition.Name, "stalled", needsIntervention(err), "error", err)
	setFailureConditions(bindDefinition, bindDefinition.Generation, err)
	bindDefinition.Status.ObservedGeneration = bindDefinition.Generation
	bindDefinition.Status.BindReconciled = false
	if err := ssa.ApplyBindDefinitionStatus(ctx, r.client, bindDefinition); err != nil {
		log.FromContext(ctx).Error(err, "failed to apply failure status via SSA", "bindDefinitionName", bindDefinition.Name)
	}
}

// markReady marks the BindDefinition as ready (kstatus pattern).
// This only mutates conditions/fields; caller is responsible for applying status via SSA.
func (r *BindDefinitionReconciler) markReady(
	ctx context.Context,
	bindDefinition *authorizationv1alpha1.BindDefinition,
) {
	log.FromContext(ctx).V(3).Info("marking BindDefinition as ready", "bindDefinitionName", bindDefinition.Name)
	conditions.MarkReady(bindDefinition, bindDefinition.Generation,
		authorizationv1alpha1.ReadyReasonReconciled, authorizationv1alpha1.ReadyMessageReconciled)
	bindDefinition.Status.ObservedGeneration = bindDefinition.Generation
	bindDefinition.Status.BindReconciled = true
}

// deleteResult represents the outcome of a resource deletion attempt.
type deleteResult int

const (
	deleteResultUnknown    deleteResult = iota // zero value — returned on error paths when the outcome is indeterminate.
	deleteResultDeleted                        // resource was successfully deleted.
	deleteResultNotFound                       // resource was already gone.
	deleteResultNoOwnerRef                     // resource exists but is not owned by this BindDefinition.
	deleteResultPending                        // resource stays until another BindDefinition owns it; try again later.
)

var errServiceAccountSSAConflict = errors.New("serviceaccount server-side apply ownership conflict")

var fieldManagerConflictPattern = regexp.MustCompile(`conflicts? with "([^"]+)"`)

func serviceAccountSSAConflictDetails(err error) ([]string, bool) {
	var statusErr *apierrors.StatusError
	if !errors.As(err, &statusErr) || statusErr.ErrStatus.Details == nil {
		return nil, false
	}

	managerSet := make(map[string]struct{})
	conflictCount := 0
	for _, cause := range statusErr.ErrStatus.Details.Causes {
		if string(cause.Type) != "FieldManagerConflict" {
			continue
		}
		conflictCount++
		if !strings.Contains(cause.Field, "metadata.labels") {
			return nil, false
		}
		matches := fieldManagerConflictPattern.FindStringSubmatch(cause.Message)
		if len(matches) == 2 {
			managerSet[matches[1]] = struct{}{}
		}
	}
	if conflictCount == 0 {
		return nil, false
	}

	managers := make([]string, 0, len(managerSet))
	for manager := range managerSet {
		managers = append(managers, manager)
	}
	if len(managers) == 0 {
		managers = append(managers, "unknown")
	}
	slices.Sort(managers)
	return managers, true
}

// deleteServiceAccount attempts to delete a service account if it has an ownerReference.
// Returns the result of the deletion and any error encountered.
func (r *BindDefinitionReconciler) deleteServiceAccount(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	saName, saNamespace string,
) (deleteResult, error) {
	logger := log.FromContext(ctx)

	sa := &corev1.ServiceAccount{}
	err := r.client.Get(ctx, types.NamespacedName{Name: saName, Namespace: saNamespace}, sa)
	if err != nil {
		if apierrors.IsNotFound(err) {
			r.handovers.Delete(handoverKey(bindDef, saNamespace, saName))
			logger.V(2).Info("ServiceAccount not found (already deleted)",
				"bindDefinitionName", bindDef.Name, "serviceAccount", saName, "namespace", saNamespace)
			return deleteResultNotFound, nil
		}
		logger.Error(err, "Unable to fetch ServiceAccount from Kubernetes API",
			"bindDefinitionName", bindDef.Name, "serviceAccount", saName, "namespace", saNamespace)
		return deleteResultUnknown, fmt.Errorf("get ServiceAccount %s/%s: %w", saNamespace, saName, err)
	}

	// The delete makes the tokens of the account invalid, so each attempt checks everything again.
	var use serviceAccountUse
	var wait bool
	var checkErr error
	deleted, err := deleteWhile(ctx, r.client, r.ownershipReader(), sa, func() bool {
		use, checkErr = r.serviceAccountUseByOthers(ctx, bindDef.Name, sa)
		if checkErr != nil {
			return false
		}
		wait = r.waitForHandover(bindDef, sa, use)
		return !wait && use < serviceAccountAdopting && hasOwnerRef(sa, bindDef)
	})
	if checkErr != nil {
		logger.Error(checkErr, "Failed to check if ServiceAccount is referenced by other BindDefinitions",
			"bindDefinitionName", bindDef.Name, "serviceAccount", sa.Name, "namespace", sa.Namespace)
		return deleteResultUnknown, fmt.Errorf("check ServiceAccount %s/%s references: %w", sa.Namespace, sa.Name, checkErr)
	}
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(2).Info("ServiceAccount already deleted during deletion attempt",
				"bindDefinitionName", bindDef.Name, "serviceAccount", sa.Name, "namespace", sa.Namespace)
			return deleteResultNotFound, nil
		}
		logger.Error(err, "Failed to delete ServiceAccount",
			"bindDefinitionName", bindDef.Name, "serviceAccount", sa.Name, "namespace", sa.Namespace)
		return deleteResultUnknown, fmt.Errorf("delete ServiceAccount %s/%s: %w", sa.Namespace, sa.Name, err)
	}

	if wait {
		logger.V(1).Info("Keeping ServiceAccount until another BindDefinition owns it",
			"bindDefinitionName", bindDef.Name, "serviceAccount", sa.Name, "namespace", sa.Namespace)
		return deleteResultPending, nil
	}
	r.handovers.Delete(handoverKey(bindDef, saNamespace, saName))

	if use >= serviceAccountAdopting {
		logger.V(2).Info("ServiceAccount is referenced by other BindDefinitions - NOT deleting, updating source-names",
			"bindDefinitionName", bindDef.Name, "serviceAccount", sa.Name, "namespace", sa.Namespace)

		patched := false
		_, patchErr := librarypatch.Object(ctx, r.client, r.client, retry.DefaultRetry,
			sigs_client.ObjectKeyFromObject(sa), func() *corev1.ServiceAccount { return &corev1.ServiceAccount{} },
			func(fresh *corev1.ServiceAccount) (bool, error) {
				sourceNamesChanged := false
				newSourceNames := ""
				if fresh.Annotations != nil {
					oldSourceNames := fresh.Annotations[helpers.SourceNamesAnnotation]
					newSourceNames = helpers.RemoveSourceName(oldSourceNames, bindDef.Name)
					if newSourceNames != oldSourceNames {
						sourceNamesChanged = true
					}
				}
				ownerRefChanged := hasOwnerRef(fresh, bindDef)
				if !sourceNamesChanged && !ownerRefChanged {
					patched = false
					return false, nil
				}
				if sourceNamesChanged {
					fresh.Annotations[helpers.SourceNamesAnnotation] = newSourceNames
				}
				if ownerRefChanged {
					removeOwnerRef(fresh, bindDef)
				}
				patched = true
				return true, nil
			})
		if patchErr != nil {
			logger.Error(patchErr, "Failed to update metadata on retained ServiceAccount",
				"bindDefinitionName", bindDef.Name, "serviceAccount", sa.Name, "namespace", sa.Namespace)
			// Non-fatal - continue with deletion cleanup
		} else if patched {
			logger.V(2).Info("Updated metadata on retained ServiceAccount",
				"bindDefinitionName", bindDef.Name, "serviceAccount", sa.Name)
		}

		r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal,
			authorizationv1alpha1.EventReasonServiceAccountRetained, authorizationv1alpha1.EventActionDelete,
			"Retained ServiceAccount %s/%s (still referenced by other BindDefinitions)",
			sa.Namespace, sa.Name)
		return deleteResultNoOwnerRef, nil
	}

	if !deleted {
		r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal, authorizationv1alpha1.EventReasonDeletion, authorizationv1alpha1.EventActionDelete,
			"Not deleting target resource ServiceAccount/%s in namespace %s because we do not have OwnerRef",
			saName, saNamespace)
		logger.V(1).Info("Cannot delete ServiceAccount - no OwnerRef",
			"bindDefinitionName", bindDef.Name, "serviceAccount", sa.Name, "namespace", sa.Namespace)
		return deleteResultNoOwnerRef, nil
	}

	r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal, authorizationv1alpha1.EventReasonDeletion, authorizationv1alpha1.EventActionDelete,
		"Deleting target resource ServiceAccount/%s in namespace %s", saName, saNamespace)
	logger.V(1).Info("Successfully deleted ServiceAccount",
		"bindDefinitionName", bindDef.Name, "serviceAccount", sa.Name, "namespace", sa.Namespace)
	metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceServiceAccount).Inc()
	return deleteResultDeleted, nil
}

// deleteClusterRoleBinding attempts to delete a cluster role binding if it has a controller reference.
func (r *BindDefinitionReconciler) deleteClusterRoleBinding(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	clusterRoleRef string,
) (deleteResult, error) {
	logger := log.FromContext(ctx)

	crb := &rbacv1.ClusterRoleBinding{}
	crbName := helpers.BuildBindingName(bindDef.Spec.TargetName, clusterRoleRef)

	err := r.ownershipReader().Get(ctx, types.NamespacedName{Name: crbName}, crb)
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(2).Info("ClusterRoleBinding not found (already deleted)",
				"bindDefinitionName", bindDef.Name, "clusterRoleBindingName", crbName)
			return deleteResultNotFound, nil
		}
		logger.Error(err, "Unable to fetch ClusterRoleBinding from Kubernetes API",
			"bindDefinitionName", bindDef.Name, "clusterRoleBindingName", crbName)
		return deleteResultUnknown, fmt.Errorf("get ClusterRoleBinding %s: %w", crbName, err)
	}

	mayDelete := func() bool { return metav1.IsControlledBy(crb, bindDef) || canDelete(crb, bindDef) }
	if !mayDelete() {
		r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal, authorizationv1alpha1.EventReasonDeletion, authorizationv1alpha1.EventActionDelete,
			"Not deleting target resource ClusterRoleBinding/%s because we do not have OwnerRef", crbName)
		logger.V(1).Info("Cannot delete ClusterRoleBinding - no OwnerRef",
			"bindDefinitionName", bindDef.Name, "clusterRoleBindingName", crbName)
		return deleteResultNoOwnerRef, nil
	}

	r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal, authorizationv1alpha1.EventReasonDeletion, authorizationv1alpha1.EventActionDelete,
		"Deleting target resource ClusterRoleBinding %s", crbName)
	logger.V(1).Info("Cleanup ClusterRoleBinding",
		"bindDefinitionName", bindDef.Name, "clusterRoleBindingName", crbName)

	deleted, err := deleteWhile(ctx, r.client, r.ownershipReader(), crb, mayDelete)
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(2).Info("ClusterRoleBinding already deleted",
				"bindDefinitionName", bindDef.Name, "clusterRoleBindingName", crbName)
			return deleteResultNotFound, nil
		}
		logger.Error(err, "Failed to delete ClusterRoleBinding",
			"bindDefinitionName", bindDef.Name, "clusterRoleBindingName", crbName)
		return deleteResultUnknown, fmt.Errorf("delete ClusterRoleBinding %s: %w", crbName, err)
	}
	if !deleted {
		return deleteResultNoOwnerRef, nil
	}

	metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceClusterRoleBinding).Inc()
	logger.V(1).Info("Successfully deleted ClusterRoleBinding",
		"bindDefinitionName", bindDef.Name, "clusterRoleBindingName", crbName)
	return deleteResultDeleted, nil
}

// deleteRoleBinding attempts to delete a role binding if it has a controller reference.
func (r *BindDefinitionReconciler) deleteRoleBinding(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	roleRef, namespace string,
) (deleteResult, error) {
	logger := log.FromContext(ctx)

	rb := &rbacv1.RoleBinding{}
	rbName := helpers.BuildBindingName(bindDef.Spec.TargetName, roleRef)

	err := r.ownershipReader().Get(ctx, types.NamespacedName{Name: rbName, Namespace: namespace}, rb)
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(2).Info("RoleBinding not found (already deleted)",
				"bindDefinitionName", bindDef.Name, "namespace", namespace, "roleBindingName", rbName)
			return deleteResultNotFound, nil
		}
		logger.Error(err, "Unable to fetch RoleBinding from Kubernetes API",
			"bindDefinitionName", bindDef.Name, "namespace", namespace, "roleBindingName", rbName)
		return deleteResultUnknown, fmt.Errorf("get RoleBinding %s/%s: %w", namespace, rbName, err)
	}

	mayDelete := func() bool { return metav1.IsControlledBy(rb, bindDef) || canDelete(rb, bindDef) }
	if !mayDelete() {
		r.recorder.Eventf(bindDef, nil, corev1.EventTypeNormal, authorizationv1alpha1.EventReasonDeletion, authorizationv1alpha1.EventActionDelete,
			"Not deleting target resource RoleBinding/%s in namespace %s because we do not have OwnerRef",
			rbName, namespace)
		logger.V(1).Info("Cannot delete RoleBinding - no OwnerRef",
			"bindDefinitionName", bindDef.Name, "roleBindingName", rbName, "namespace", namespace)
		return deleteResultNoOwnerRef, nil
	}

	r.recorder.Eventf(bindDef, nil, corev1.EventTypeWarning, authorizationv1alpha1.EventReasonDeletion, authorizationv1alpha1.EventActionDelete,
		"Deleting target resource RoleBinding/%s in namespace %s", rbName, namespace)
	logger.V(1).Info("Cleanup RoleBinding",
		"bindDefinitionName", bindDef.Name, "roleBindingName", rbName, "namespace", namespace)

	deleted, err := deleteWhile(ctx, r.client, r.ownershipReader(), rb, mayDelete)
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(2).Info("RoleBinding already deleted during deletion attempt",
				"bindDefinitionName", bindDef.Name, "roleBindingName", rbName, "namespace", namespace)
			return deleteResultNotFound, nil
		}
		logger.Error(err, "Failed to delete RoleBinding",
			"bindDefinitionName", bindDef.Name, "roleBindingName", rbName, "namespace", namespace)
		return deleteResultUnknown, fmt.Errorf("delete RoleBinding %s/%s: %w", namespace, rbName, err)
	}
	if !deleted {
		return deleteResultNoOwnerRef, nil
	}

	metrics.RBACResourcesDeleted.WithLabelValues(metrics.ResourceRoleBinding).Inc()
	logger.V(1).Info("Successfully deleted RoleBinding",
		"bindDefinitionName", bindDef.Name, "roleBindingName", rbName, "namespace", namespace)
	return deleteResultDeleted, nil
}

// filterActiveNamespaces returns namespaces that are not in terminating phase.
func (r *BindDefinitionReconciler) filterActiveNamespaces(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
	namespaceSet map[string]corev1.Namespace,
) []corev1.Namespace {
	logger := log.FromContext(ctx)
	activeNamespaces := []corev1.Namespace{}

	for _, ns := range namespaceSet {
		if conditions.IsNamespaceActive(&ns) {
			activeNamespaces = append(activeNamespaces, ns)
		} else {
			logger.V(1).Info("Skipping update in terminating namespace",
				"bindDefinitionName", bindDef.Name, "namespace", ns.Name)
			nsObj := &corev1.Namespace{}
			if err := r.client.Get(ctx, types.NamespacedName{Name: ns.Name}, nsObj); err == nil {
				r.recorder.Eventf(nsObj, nil, corev1.EventTypeWarning, authorizationv1alpha1.EventReasonDeletionPending, authorizationv1alpha1.EventActionReconcile,
					"Namespace deletion is waiting for resources to be deleted before auth-operator can complete cleanup")
			}
		}
	}
	return activeNamespaces
}

// resolveRoleBindingNamespaces returns the namespaces that match the roleBinding's selection criteria.
// When an explicit Namespace is set it takes precedence; NamespaceSelector entries are only evaluated
// when Namespace is empty. An empty LabelSelector ({}) matches all namespaces per Kubernetes semantics.
func (r *BindDefinitionReconciler) resolveRoleBindingNamespaces(
	ctx context.Context,
	roleBinding authorizationv1alpha1.NamespaceBinding,
) ([]corev1.Namespace, error) {
	var namespaces []corev1.Namespace

	// If explicit namespace is specified, use that (takes precedence over selectors).
	if roleBinding.Namespace != "" {
		ns := &corev1.Namespace{}
		err := r.client.Get(ctx, types.NamespacedName{Name: roleBinding.Namespace}, ns)
		if err != nil {
			if apierrors.IsNotFound(err) {
				return nil, nil // Namespace doesn't exist, skip
			}
			return nil, fmt.Errorf("get namespace %s: %w", roleBinding.Namespace, err)
		}
		return []corev1.Namespace{*ns}, nil
	}

	// Otherwise, use namespace selectors.
	// An empty LabelSelector ({}) matches all namespaces per Kubernetes semantics,
	// consistent with the BindDefinition validating webhook behavior.
	seen := make(map[string]bool)
	selectors, err := roleBinding.Selectors()
	if err != nil {
		return nil, intervention(detailInvalidSpec, fmt.Errorf("parse namespace selector: %w", err))
	}
	for _, selector := range selectors {
		namespaceList := &corev1.NamespaceList{}
		listOpts := []sigs_client.ListOption{
			&sigs_client.ListOptions{LabelSelector: selector},
		}
		if err := r.client.List(ctx, namespaceList, listOpts...); err != nil {
			return nil, fmt.Errorf("list namespaces with selector %s: %w", selector.String(), err)
		}
		for _, ns := range namespaceList.Items {
			if !seen[ns.Name] {
				seen[ns.Name] = true
				namespaces = append(namespaces, ns)
			}
		}
	}

	return namespaces, nil
}

// addExternalSAReference adds the BindDefinition name to the referenced-by annotation
// on an external ServiceAccount. This tracks which BDs reference pre-existing SAs.
func (r *BindDefinitionReconciler) addExternalSAReference(
	ctx context.Context,
	sa *corev1.ServiceAccount,
	bdName string,
) error {
	logger := log.FromContext(ctx)

	// Get current annotation value
	current := ""
	if sa.Annotations != nil {
		current = sa.Annotations[authorizationv1alpha1.AnnotationKeyReferencedBy]
	}

	// Parse existing references and check if already present
	refs := parseReferencedBy(current)
	for _, ref := range refs {
		if ref == bdName {
			// Already referenced, nothing to do
			return nil
		}
	}

	// Add our reference and sort for stable annotation output
	refs = append(refs, bdName)
	slices.Sort(refs)
	newValue := strings.Join(refs, ",")

	// Patch the ServiceAccount to add/update the annotation
	old := sa.DeepCopy()
	if sa.Annotations == nil {
		sa.Annotations = make(map[string]string)
	}
	sa.Annotations[authorizationv1alpha1.AnnotationKeyReferencedBy] = newValue

	if err := r.client.Patch(ctx, sa, sigs_client.MergeFrom(old)); err != nil {
		return fmt.Errorf("patch ServiceAccount %s/%s to add referenced-by annotation: %w",
			sa.Namespace, sa.Name, err)
	}

	logger.V(1).Info("Added referenced-by annotation to external ServiceAccount",
		"serviceAccount", sa.Name, "namespace", sa.Namespace, "bindDefinition", bdName)
	r.recorder.Eventf(sa, nil, corev1.EventTypeNormal,
		authorizationv1alpha1.EventReasonExternalSATracked, authorizationv1alpha1.EventActionReconcile,
		"BindDefinition %s now references this ServiceAccount", bdName)

	return nil
}

// detachServiceAccountFromBindDefinition removes only this BindDefinition's
// historical ownership and source metadata. Provider-owned labels, annotations,
// and managed fields are intentionally untouched.
func (r *BindDefinitionReconciler) detachServiceAccountFromBindDefinition(
	ctx context.Context,
	sa *corev1.ServiceAccount,
	bindDef *authorizationv1alpha1.BindDefinition,
) error {
	if sa == nil || bindDef == nil {
		return nil
	}
	reader := r.reader
	if reader == nil {
		reader = r.client
	}
	_, err := librarypatch.Object(ctx, r.client, reader, retry.DefaultRetry,
		sigs_client.ObjectKeyFromObject(sa), func() *corev1.ServiceAccount { return &corev1.ServiceAccount{} },
		func(fresh *corev1.ServiceAccount) (bool, error) {
			ownerChanged := removeOwnerRef(fresh, bindDef)
			sourceNamesChanged := false
			sourceKindChanged := false
			if fresh.Annotations != nil {
				oldSourceNames := fresh.Annotations[helpers.SourceNamesAnnotation]
				newSourceNames := helpers.RemoveSourceName(oldSourceNames, bindDef.Name)
				sourceNamesChanged = newSourceNames != oldSourceNames
				if sourceNamesChanged {
					if newSourceNames == "" {
						delete(fresh.Annotations, helpers.SourceNamesAnnotation)
					} else {
						fresh.Annotations[helpers.SourceNamesAnnotation] = newSourceNames
					}
					if fresh.Annotations[helpers.SourceKindAnnotation] == authorizationv1alpha1.BindDefinitionKind && newSourceNames == "" {
						delete(fresh.Annotations, helpers.SourceKindAnnotation)
						sourceKindChanged = true
					}
				}
			}
			return ownerChanged || sourceNamesChanged || sourceKindChanged, nil
		})
	return err
}

// reclassifyServiceAccountAsExternal drops this BindDefinition's historical
// management metadata after another field manager rejects its SSA update. The
// ServiceAccount remains available to bindings, but is no longer eligible for
// pruning or garbage collection through this BindDefinition.
func (r *BindDefinitionReconciler) reclassifyServiceAccountAsExternal(
	ctx context.Context,
	saNamespace, saName string,
	bindDef *authorizationv1alpha1.BindDefinition,
	fieldManagers []string,
) error {
	_, err := librarypatch.Object(ctx, r.client, r.client, retry.DefaultRetry,
		sigs_client.ObjectKey{Name: saName, Namespace: saNamespace}, func() *corev1.ServiceAccount { return &corev1.ServiceAccount{} },
		func(fresh *corev1.ServiceAccount) (bool, error) {
			removeOwnerRef(fresh, bindDef)
			if fresh.Annotations == nil {
				fresh.Annotations = make(map[string]string)
			}

			remainingSources := helpers.RemoveSourceName(fresh.Annotations[helpers.SourceNamesAnnotation], bindDef.Name)
			if remainingSources == "" {
				delete(fresh.Annotations, helpers.SourceNamesAnnotation)
				if fresh.Annotations[helpers.SourceKindAnnotation] == authorizationv1alpha1.BindDefinitionKind {
					delete(fresh.Annotations, helpers.SourceKindAnnotation)
				}
			} else {
				fresh.Annotations[helpers.SourceNamesAnnotation] = remainingSources
			}

			refs := parseReferencedBy(fresh.Annotations[authorizationv1alpha1.AnnotationKeyReferencedBy])
			if !slices.Contains(refs, bindDef.Name) {
				refs = append(refs, bindDef.Name)
				slices.Sort(refs)
				fresh.Annotations[authorizationv1alpha1.AnnotationKeyReferencedBy] = strings.Join(refs, ",")
			}
			fresh.Annotations[authorizationv1alpha1.AnnotationKeyExternalFieldManagers] = strings.Join(fieldManagers, ",")

			return true, nil
		})
	return err
}

// addManagedSAReference merges the BindDefinition name into the managed
// ServiceAccount source-names annotation without taking SSA ownership of that
// shared scalar field.
func (r *BindDefinitionReconciler) addManagedSAReference(
	ctx context.Context,
	saNamespace, saName, bdName string,
) error {
	logger := log.FromContext(ctx)
	patched := false
	reader := r.reader
	if reader == nil {
		reader = r.client
	}

	_, err := librarypatch.Object(ctx, r.client, reader, retry.DefaultRetry,
		sigs_client.ObjectKey{Name: saName, Namespace: saNamespace}, func() *corev1.ServiceAccount { return &corev1.ServiceAccount{} },
		func(fresh *corev1.ServiceAccount) (bool, error) {
			if fresh.Annotations == nil {
				fresh.Annotations = make(map[string]string)
			}

			oldSourceNames := fresh.Annotations[helpers.SourceNamesAnnotation]
			newSourceNames := helpers.MergeSourceNames(oldSourceNames, bdName)
			if newSourceNames == oldSourceNames &&
				fresh.Annotations[helpers.SourceKindAnnotation] == authorizationv1alpha1.BindDefinitionKind {
				patched = false
				return false, nil
			}

			fresh.Annotations[helpers.SourceKindAnnotation] = authorizationv1alpha1.BindDefinitionKind
			fresh.Annotations[helpers.SourceNamesAnnotation] = newSourceNames
			patched = true
			return true, nil
		})
	if err != nil {
		return fmt.Errorf("patch ServiceAccount %s/%s source-names annotation: %w", saNamespace, saName, err)
	}

	if patched {
		logger.V(2).Info("Updated managed ServiceAccount source-names annotation",
			"serviceAccount", saName, "namespace", saNamespace, "bindDefinition", bdName)
	}
	return nil
}

// removeExternalSAReference removes the BindDefinition name from the referenced-by annotation
// on an external ServiceAccount. If no references remain, the annotation is removed entirely.
func (r *BindDefinitionReconciler) removeExternalSAReference(
	ctx context.Context,
	saNamespace, saName, bdName string,
) error {
	logger := log.FromContext(ctx)

	sa := &corev1.ServiceAccount{}
	err := r.client.Get(ctx, types.NamespacedName{Name: saName, Namespace: saNamespace}, sa)
	if err != nil {
		if apierrors.IsNotFound(err) {
			// SA no longer exists, nothing to clean up
			return nil
		}
		return fmt.Errorf("get ServiceAccount %s/%s: %w", saNamespace, saName, err)
	}

	// Check if annotation exists
	if sa.Annotations == nil {
		return nil // No annotations, nothing to remove
	}
	current, exists := sa.Annotations[authorizationv1alpha1.AnnotationKeyReferencedBy]
	if !exists {
		return nil // Annotation doesn't exist
	}

	// Parse and remove our reference
	refs := parseReferencedBy(current)
	newRefs := make([]string, 0, len(refs))
	found := false
	for _, ref := range refs {
		if ref == bdName {
			found = true
			continue
		}
		newRefs = append(newRefs, ref)
	}

	if !found {
		return nil // We weren't in the list anyway
	}

	// Patch the ServiceAccount to update/remove the annotation
	old := sa.DeepCopy()
	if len(newRefs) == 0 {
		delete(sa.Annotations, authorizationv1alpha1.AnnotationKeyReferencedBy)
		// The field-manager provenance is meaningful only while this SA is
		// tracked as externally referenced. Remove it with the final reference
		// so a later BindDefinition cannot misattribute an old takeover.
		delete(sa.Annotations, authorizationv1alpha1.AnnotationKeyExternalFieldManagers)
	} else {
		slices.Sort(newRefs)
		sa.Annotations[authorizationv1alpha1.AnnotationKeyReferencedBy] = strings.Join(newRefs, ",")
	}

	if err := r.client.Patch(ctx, sa, sigs_client.MergeFrom(old)); err != nil {
		return fmt.Errorf("patch ServiceAccount %s/%s to remove referenced-by annotation: %w",
			saNamespace, saName, err)
	}

	logger.V(1).Info("Removed referenced-by annotation from external ServiceAccount",
		"serviceAccount", saName, "namespace", saNamespace, "bindDefinition", bdName)
	r.recorder.Eventf(sa, nil, corev1.EventTypeNormal,
		authorizationv1alpha1.EventReasonExternalSAUntracked, authorizationv1alpha1.EventActionDelete,
		"BindDefinition %s no longer references this ServiceAccount", bdName)

	return nil
}

// parseReferencedBy parses a comma-separated referenced-by annotation value into a slice.
// It trims whitespace from each entry.
func parseReferencedBy(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

// cleanupExternalSAReferences removes the BindDefinition's tracking annotations
// from all external ServiceAccounts it references. This is called during deletion.
func (r *BindDefinitionReconciler) cleanupExternalSAReferences(
	ctx context.Context,
	bindDef *authorizationv1alpha1.BindDefinition,
) error {
	logger := log.FromContext(ctx)
	var errs []error

	// Clean up based on current status (which tracks what we've been referencing)
	for _, saRef := range bindDef.Status.ExternalServiceAccounts {
		parts := strings.SplitN(saRef, "/", 2)
		if len(parts) != 2 {
			logger.V(1).Info("Invalid external SA reference format, skipping cleanup",
				"reference", saRef)
			continue
		}
		ns, name := parts[0], parts[1]
		if err := r.removeExternalSAReference(ctx, ns, name, bindDef.Name); err != nil {
			logger.Error(err, "Failed to remove tracking annotation from external ServiceAccount",
				"serviceAccount", name, "namespace", ns)
			errs = append(errs, err)
		}
	}

	// Also scan spec subjects in case status is out of date
	for _, subject := range bindDef.Spec.Subjects {
		if subject.Kind != authorizationv1alpha1.BindSubjectServiceAccount {
			continue
		}
		// Check if this SA is external (not owned by any BD)
		sa := &corev1.ServiceAccount{}
		err := r.client.Get(ctx, types.NamespacedName{Name: subject.Name, Namespace: subject.Namespace}, sa)
		if err != nil {
			if !apierrors.IsNotFound(err) {
				logger.Error(err, "Failed to get external ServiceAccount during cleanup",
					"serviceAccount", subject.Name, "namespace", subject.Namespace)
				errs = append(errs, err)
			}
			continue
		}
		if !isOwnedByBindDefinition(sa.OwnerReferences) {
			// External SA - remove our reference
			if err := r.removeExternalSAReference(ctx, subject.Namespace, subject.Name, bindDef.Name); err != nil {
				logger.Error(err, "Failed to remove tracking annotation from external ServiceAccount",
					"serviceAccount", subject.Name, "namespace", subject.Namespace)
				errs = append(errs, err)
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("failed to clean up tracking annotations from external ServiceAccounts: %w", errors.Join(errs...))
	}
	return nil
}
