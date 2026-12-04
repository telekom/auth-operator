package authorization

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	libraryssa "github.com/telekom/t-caas-go-library/pkg/ssa"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	conditions "github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/helpers"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
)

const (
	// namespaceStatusPendingRequeueInterval rechecks pending namespaces whose missing roles produce no watch event.
	namespaceStatusPendingRequeueInterval = 10 * time.Second
	// maxNamesInNamespaceConditionMessage bounds condition messages for namespaces with many bindings.
	maxNamesInNamespaceConditionMessage = 5
)

// namespaceStatusFieldOwner differs from pkgssa.FieldOwner so SSA does not prune the terminator's condition.
var namespaceStatusFieldOwner = pkgssa.FieldOwnerFor("namespace-status")

// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=binddefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups=authorization.t-caas.telekom.com,resources=restrictedbinddefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=rolebindings,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=clusterroles,verbs=get;list;watch
// +kubebuilder:rbac:groups=rbac.authorization.k8s.io,resources=roles,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces/status,verbs=get;patch

// NamespaceStatusReconciler reports on opted-in Namespaces whether all RoleBindings
// that BindDefinitions and RestrictedBindDefinitions require there exist.
type NamespaceStatusReconciler struct {
	client            client.Client
	includeRestricted bool
}

// NewNamespaceStatusReconciler creates a NamespaceStatusReconciler. includeRestricted
// must only be true when the RestrictedBindDefinition CRD is installed.
func NewNamespaceStatusReconciler(cachedClient client.Client, includeRestricted bool) *NamespaceStatusReconciler {
	return &NamespaceStatusReconciler{client: cachedClient, includeRestricted: includeRestricted}
}

// SetupWithManager sets up the controller with the Manager.
func (r *NamespaceStatusReconciler) SetupWithManager(mgr ctrl.Manager, concurrency int) error {
	b := ctrl.NewControllerManagedBy(mgr).
		Named("namespacestatus").
		WithOptions(controller.TypedOptions[reconcile.Request]{MaxConcurrentReconciles: concurrency}).
		// Reuse the label/phase predicate so our own status writes don't retrigger us.
		For(&corev1.Namespace{}, builder.WithPredicates(namespaceLabelOrPhaseChangePredicate())).
		Watches(&rbacv1.RoleBinding{},
			handler.EnqueueRequestsFromMapFunc(roleBindingToNamespace),
			builder.WithPredicates(predicate.NewPredicateFuncs(isControlledByBindDefinitionKind))).
		Watches(&authorizationv1alpha1.BindDefinition{},
			handler.EnqueueRequestsFromMapFunc(r.bindDefinitionToNamespaces))
	if r.includeRestricted {
		b = b.Watches(&authorizationv1alpha1.RestrictedBindDefinition{},
			handler.EnqueueRequestsFromMapFunc(r.restrictedBindDefinitionToNamespaces))
	}
	return b.Complete(r)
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

// roleBindingToNamespace enqueues the namespace of a created, updated or deleted RoleBinding.
func roleBindingToNamespace(_ context.Context, obj client.Object) []reconcile.Request {
	return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: obj.GetNamespace()}}}
}

// bindDefinitionToNamespaces enqueues the opted-in namespaces a BindDefinition selects.
func (r *NamespaceStatusReconciler) bindDefinitionToNamespaces(ctx context.Context, obj client.Object) []reconcile.Request {
	bd, ok := obj.(*authorizationv1alpha1.BindDefinition)
	if !ok {
		return nil
	}
	nsList, err := getNamespacesWithOwnerLabel(ctx, r.client)
	if err != nil {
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
		return nil
	}
	rbs := rbd.Spec.RoleBindings
	// filter namespaces based on the restricted bind definition's role bindings
	filteredNamespaces := filterNamespacesByBindings(nsList, rbs)
	return toReconcileRequests(filteredNamespaces)
}

// Reconcile computes the RoleBindings required in the Namespace and reports them in its status.
func (r *NamespaceStatusReconciler) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	logger := log.FromContext(ctx)

	ns := &corev1.Namespace{}
	if err := r.client.Get(ctx, req.NamespacedName, ns); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	if _, ok := ns.Labels[authorizationv1alpha1.LabelKeyOwner]; !ok {
		return reconcile.Result{}, r.removeCondition(ctx, ns)
	}
	if conditions.IsNamespaceTerminating(ns) {
		return reconcile.Result{}, nil
	}

	expected, failed, err := r.expectedRoleBindings(ctx, ns) // BD + RBD
	if err != nil {
		return reconcile.Result{}, err
	}
	missing, err := r.unsatisfiedRoleBindings(ctx, ns.Name, expected)
	if err != nil {
		return reconcile.Result{}, err
	}
	cond := buildRoleBindingsReadyCondition(expected, missing, failed)
	if err := r.applyConditionIfChanged(ctx, ns, cond); err != nil {
		return reconcile.Result{}, err
	}
	logger.V(2).Info("namespace RoleBindings evaluated",
		"namespace", ns.Name, "reason", cond.Reason,
		"expectedCount", len(expected), "missingCount", len(missing), "failedCount", len(failed))

	if len(failed) == 0 && len(missing) > 0 {
		return reconcile.Result{RequeueAfter: namespaceStatusPendingRequeueInterval}, nil
	}
	return reconcile.Result{}, nil
}

func (r *NamespaceStatusReconciler) expectedRoleBindings(ctx context.Context, ns *corev1.Namespace) (
	expected map[string]expectedRoleBinding, failed []string, err error,
) {
	expected = map[string]expectedRoleBinding{}

	bdList := &authorizationv1alpha1.BindDefinitionList{}
	if err := r.client.List(ctx, bdList); err != nil {
		return nil, nil, fmt.Errorf("list BindDefinitions: %w", err)
	}
	for i := range bdList.Items {
		bd := &bdList.Items[i]
		if !bd.DeletionTimestamp.IsZero() {
			continue
		}
		upToDate := bd.Status.ObservedGeneration == bd.Generation
		if expandNamespaceBindings(bd, bd.Spec.TargetName, upToDate, bd.Spec.RoleBindings, ns, expected) &&
			conditions.IsStalled(bd) {
			failed = append(failed, "BindDefinition/"+bd.Name)
		}
	}

	if !r.includeRestricted {
		return expected, failed, nil
	}
	rbdList := &authorizationv1alpha1.RestrictedBindDefinitionList{}
	if err := r.client.List(ctx, rbdList); err != nil {
		return nil, nil, fmt.Errorf("list RestrictedBindDefinitions: %w", err)
	}
	for i := range rbdList.Items {
		rbd := &rbdList.Items[i]
		if !rbd.DeletionTimestamp.IsZero() {
			continue
		}
		upToDate := rbd.Status.ObservedGeneration == rbd.Generation
		if expandNamespaceBindings(rbd, rbd.Spec.TargetName, upToDate, rbd.Spec.RoleBindings, ns, expected) &&
			(len(rbd.Status.PolicyViolations) > 0 || conditions.IsStalled(rbd)) {
			failed = append(failed, "RestrictedBindDefinition/"+rbd.Namespace+"/"+rbd.Name)
		}
	}
	return expected, failed, nil
}

func (r *NamespaceStatusReconciler) unsatisfiedRoleBindings(ctx context.Context, nsName string, expected map[string]expectedRoleBinding) ([]string, error) {
	rbList := &rbacv1.RoleBindingList{}
	if err := r.client.List(ctx, rbList, client.InNamespace(nsName)); err != nil {
		return nil, fmt.Errorf("list RoleBindings in %s: %w", nsName, err)
	}
	existing := make(map[string]*rbacv1.RoleBinding, len(rbList.Items))
	for i := range rbList.Items {
		existing[rbList.Items[i].Name] = &rbList.Items[i]
	}

	var missing []string
	for name, exp := range expected {
		if rb, ok := existing[name]; !ok || !roleBindingSatisfies(rb, exp) {
			missing = append(missing, name)
			continue
		}
		// A binding to a not-yet-existing role grants nothing, so it is not ready yet.
		roleExists, err := r.roleExists(ctx, nsName, exp.RoleRef)
		if err != nil {
			return nil, err
		}
		if !roleExists {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	return missing, nil
}

func (r *NamespaceStatusReconciler) roleExists(ctx context.Context, nsName string, roleRef rbacv1.RoleRef) (bool, error) {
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
	return true, nil
}

func (r *NamespaceStatusReconciler) applyConditionIfChanged(ctx context.Context, ns *corev1.Namespace, cond *metav1.Condition) error {
	nsSetter := conditions.NewNamespaceWrapper(ns)
	if current := conditions.Get(nsSetter, authorizationv1alpha1.RoleBindingsReadyCondition); current != nil &&
		current.Status == cond.Status && current.Reason == cond.Reason && current.Message == cond.Message {
		return nil
	}
	conditions.Set(nsSetter, cond)

	condAC := extractNamespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
	if condAC == nil {
		return nil
	}
	ac := corev1ac.Namespace(ns.Name).WithStatus(corev1ac.NamespaceStatus().WithConditions(condAC))
	if err := libraryssa.ApplyStatus(ctx, r.client, ac, namespaceStatusFieldOwner); err != nil {
		return fmt.Errorf("apply Namespace %s status: %w", ns.Name, err)
	}
	return nil
}

// removeCondition drops the condition by applying a status without it under our field manager.
func (r *NamespaceStatusReconciler) removeCondition(ctx context.Context, ns *corev1.Namespace) error {
	if conditions.Get(conditions.NewNamespaceWrapper(ns), authorizationv1alpha1.RoleBindingsReadyCondition) == nil {
		return nil
	}
	ac := corev1ac.Namespace(ns.Name).WithStatus(corev1ac.NamespaceStatus())
	if err := libraryssa.ApplyStatus(ctx, r.client, ac, namespaceStatusFieldOwner); err != nil {
		return fmt.Errorf("remove condition from Namespace %s: %w", ns.Name, err)
	}
	return nil
}

// buildRoleBindingsReadyCondition evaluates Failed, Pending, NotRequired and Reconciled in that order.
func buildRoleBindingsReadyCondition(expected map[string]expectedRoleBinding, missing, failed []string) *metav1.Condition {
	cond := &metav1.Condition{
		Type:   string(authorizationv1alpha1.RoleBindingsReadyCondition),
		Status: metav1.ConditionFalse,
	}
	switch {
	case len(failed) > 0:
		cond.Reason = string(authorizationv1alpha1.RoleBindingsFailedReason)
		cond.Message = fmt.Sprintf(string(authorizationv1alpha1.RoleBindingsFailedMessage), summarizeNames(failed))
	case len(missing) > 0:
		cond.Reason = string(authorizationv1alpha1.RoleBindingsPendingReason)
		cond.Message = fmt.Sprintf(string(authorizationv1alpha1.RoleBindingsPendingMessage), summarizeNames(missing))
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
	if len(sorted) <= maxNamesInNamespaceConditionMessage {
		return strings.Join(sorted, ", ")
	}
	return fmt.Sprintf("%s, ... +%d more",
		strings.Join(sorted[:maxNamesInNamespaceConditionMessage], ", "),
		len(sorted)-maxNamesInNamespaceConditionMessage)
}

// namespaceBindingsSelectNamespace reports whether any binding currently targets ns, mirroring the controllers' resolve logic.
func namespaceBindingsSelectNamespace(bindings []authorizationv1alpha1.NamespaceBinding, ns *corev1.Namespace) bool {
	for _, b := range bindings {
		if len(b.ClusterRoleRefs) == 0 && len(b.RoleRefs) == 0 {
			continue
		}
		if b.Namespace != "" {
			if b.Namespace == ns.Name {
				return true
			}
			continue
		}
		for i := range b.NamespaceSelector {
			selector, err := metav1.LabelSelectorAsSelector(&b.NamespaceSelector[i])
			if err != nil {
				continue
			}
			if selector.Matches(labels.Set(ns.Labels)) {
				return true
			}
		}
	}
	return false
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
	var filtered corev1.NamespaceList
	for _, ns := range nsList.Items {
		if namespaceBindingsSelectNamespace(bindings, &ns) {
			filtered.Items = append(filtered.Items, ns)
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

// expectedRoleBinding is one concrete RoleBinding the operator must create in a namespace.
type expectedRoleBinding struct {
	Name          string
	RoleRef       rbacv1.RoleRef
	Owner         client.Object // *BindDefinition or *RestrictedBindDefinition
	OwnerUpToDate bool          // owner's status.observedGeneration == generation
}

func namespaceBindingSelectsNamespace(b authorizationv1alpha1.NamespaceBinding, ns *corev1.Namespace) bool {
	return namespaceBindingsSelectNamespace([]authorizationv1alpha1.NamespaceBinding{b}, ns)
}

// expandNamespaceBindings adds the RoleBindings that bindings produce in ns and reports whether any were added.
func expandNamespaceBindings(owner client.Object, targetName string, upToDate bool,
	bindings []authorizationv1alpha1.NamespaceBinding, ns *corev1.Namespace,
	out map[string]expectedRoleBinding,
) bool {
	added := false
	add := func(kind, ref string) {
		name := helpers.BuildBindingName(targetName, ref)
		out[name] = expectedRoleBinding{
			Name:          name,
			RoleRef:       rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: kind, Name: ref},
			Owner:         owner,
			OwnerUpToDate: upToDate,
		}
		added = true
	}
	for _, b := range bindings {
		if !namespaceBindingSelectsNamespace(b, ns) {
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
		exp.OwnerUpToDate // subjects reflect the current spec
}
