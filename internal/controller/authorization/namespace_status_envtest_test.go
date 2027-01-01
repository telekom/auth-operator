// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"fmt"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	libraryssa "github.com/telekom/t-caas-go-library/pkg/ssa"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/helpers"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
)

// specAndStatus returns the parts of a definition the NamespaceStatus controller reads.
func specAndStatus(obj client.Object) []any {
	switch def := obj.(type) {
	case *authorizationv1alpha1.BindDefinition:
		return []any{def.Spec, def.Status}
	case *authorizationv1alpha1.RestrictedBindDefinition:
		return []any{def.Spec, def.Status}
	}
	return nil
}

// laggingCacheLabel marks namespaces for which laggingCacheClient never returns the RoleBindings condition.
const laggingCacheLabel = "namespace-status-envtest-lagging-cache"

// laggingCacheClient acts like a cache that has not received the controller's own status write yet.
type laggingCacheClient struct{ client.Client }

func (c laggingCacheClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if err := c.Client.Get(ctx, key, obj, opts...); err != nil {
		return err
	}
	if ns, ok := obj.(*corev1.Namespace); ok && metav1.HasLabel(ns.ObjectMeta, laggingCacheLabel) {
		ns.Status.Conditions = slices.DeleteFunc(ns.Status.Conditions, func(c corev1.NamespaceCondition) bool {
			return string(c.Type) == string(authorizationv1alpha1.RoleBindingsReadyCondition)
		})
	}
	return nil
}

// These specs run only the NamespaceStatus controller so that the BindDefinition
// controller cannot reconcile objects created by other specs in the shared envtest.
var _ = Describe("NamespaceStatus controller", Ordered, Label("namespace-status"), func() {
	const (
		eventuallyTimeout = 30 * time.Second
		selectorKey       = "namespace-status-envtest"
	)
	var (
		ctx          context.Context
		cachedClient client.Client
	)

	BeforeAll(func() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(context.Background())

		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme:                 scheme.Scheme,
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
			Controller:             config.Controller{SkipNameValidation: ptr.To(true)},
		})
		Expect(err).NotTo(HaveOccurred())
		cachedClient = mgr.GetClient()
		Expect(NewNamespaceStatusReconciler(laggingCacheClient{mgr.GetClient()}, events.NewFakeRecorder(100), true).SetupWithManager(mgr, 1)).To(Succeed())

		done := make(chan error, 1)
		go func() { done <- mgr.Start(ctx) }()
		DeferCleanup(func() {
			cancel()
			Eventually(done).WithTimeout(20 * time.Second).Should(Receive(Succeed()))
		})
		Expect(mgr.GetCache().WaitForCacheSync(ctx)).To(BeTrue())
	})

	uniqueName := func(prefix string) string {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}

	createNamespace := func(labels map[string]string) *corev1.Namespace {
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: "namespace-status-", Labels: labels}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), ns))).To(Succeed()) })
		return ns
	}

	// createObservedBindDefinition mimics a BindDefinition the BindDefinition controller has already processed.
	createObservedBindDefinition := func(selectorValue, clusterRole string) *authorizationv1alpha1.BindDefinition {
		bd := &authorizationv1alpha1.BindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueName("namespace-status")},
			Spec: authorizationv1alpha1.BindDefinitionSpec{
				TargetName: uniqueName("namespace-status"),
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "tenant-user"}},
				RoleBindings: []authorizationv1alpha1.NamespaceBinding{{
					ClusterRoleRefs:   []string{clusterRole},
					NamespaceSelector: []metav1.LabelSelector{{MatchLabels: map[string]string{selectorKey: selectorValue}}},
				}},
			},
		}
		Expect(k8sClient.Create(ctx, bd)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), bd))).To(Succeed()) })
		bd.Status.ObservedGeneration = bd.Generation
		Expect(k8sClient.Status().Update(ctx, bd)).To(Succeed())
		return bd
	}

	createOwnedRoleBinding := func(bd *authorizationv1alpha1.BindDefinition, namespace, clusterRole string) *rbacv1.RoleBinding {
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:            helpers.BuildBindingName(bd.Spec.TargetName, clusterRole),
				Namespace:       namespace,
				OwnerReferences: []metav1.OwnerReference{testBindDefinitionControllerOwnerRef(bd.Name, bd.UID)},
			},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
			Subjects: bd.Spec.Subjects,
		}
		Expect(k8sClient.Create(ctx, rb)).To(Succeed())
		return rb
	}

	readCondition := func(name string) func() *corev1.NamespaceCondition {
		return func() *corev1.NamespaceCondition {
			ns := &corev1.Namespace{}
			if err := k8sClient.Get(ctx, client.ObjectKey{Name: name}, ns); err != nil {
				return nil
			}
			return namespaceCondition(ns, authorizationv1alpha1.RoleBindingsReadyCondition)
		}
	}

	haveReason := func(status corev1.ConditionStatus, reason authorizationv1alpha1.AuthZConditionReason) OmegaMatcher {
		return And(Not(BeNil()), HaveField("Status", status), HaveField("Reason", string(reason)))
	}

	It("stays Pending until the RoleBinding and its ClusterRole exist, then becomes Reconciled", func() {
		selectorValue := uniqueName("gated")
		clusterRole := uniqueName("namespace-status-writer")
		bd := createObservedBindDefinition(selectorValue, clusterRole)
		ns := createNamespace(map[string]string{
			authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant,
			selectorKey:                         selectorValue,
		})

		By("reporting Pending before the RoleBinding exists")
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(And(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsPendingReason),
			HaveField("Message", Equal("Waiting for 1 of 1 required RoleBindings")),
		))

		By("staying Pending while the referenced ClusterRole is missing")
		rb := createOwnedRoleBinding(bd, ns.Name, clusterRole)
		Consistently(readCondition(ns.Name)).WithTimeout(3 * time.Second).Should(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsPendingReason))

		By("becoming Reconciled once the ClusterRole exists")
		role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: clusterRole}}
		Expect(k8sClient.Create(ctx, role)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), role))).To(Succeed()) })
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsReconciledReason))

		By("owning the condition with the dedicated status field manager")
		current := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), current)).To(Succeed())
		Expect(current.ManagedFields).To(ContainElement(And(
			HaveField("Manager", namespaceStatusFieldOwner),
			HaveField("Subresource", "status"),
			HaveField("Operation", metav1.ManagedFieldsOperationApply),
		)))

		// Both steps must finish well before the 10-minute resync, so they prove the watches.
		By("returning to Pending when the RoleBinding loses its subject")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rb), rb)).To(Succeed())
		rb.Subjects = []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "someone-else"}}
		Expect(k8sClient.Update(ctx, rb)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsPendingReason))
		rb.Subjects = bd.Spec.Subjects
		Expect(k8sClient.Update(ctx, rb)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsReconciledReason))

		By("returning to Pending when the ClusterRole is deleted")
		Expect(k8sClient.Delete(ctx, role)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsPendingReason))

		By("staying Pending after the namespace stops matching the selector, while the RoleBinding still grants access")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), current)).To(Succeed())
		patch := client.MergeFrom(current.DeepCopy())
		delete(current.Labels, selectorKey)
		Expect(k8sClient.Patch(ctx, current, patch)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			HaveField("Message", Equal("Waiting for the removal of 1 RoleBindings that are no longer required")))

		By("reporting NotRequired once the RoleBinding is gone")
		Expect(k8sClient.Delete(ctx, rb)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsNotRequiredReason))
	})

	It("re-evaluates the namespace when a selecting BindDefinition is deleted", func() {
		selectorValue := uniqueName("deleted")
		bd := createObservedBindDefinition(selectorValue, uniqueName("namespace-status-missing"))
		ns := createNamespace(map[string]string{
			authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant,
			selectorKey:                         selectorValue,
		})
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsPendingReason))

		Expect(k8sClient.Delete(ctx, bd)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsNotRequiredReason))
	})

	It("returns to Pending when a fragment appears for an aggregated ClusterRole created before it", func() {
		selectorValue := uniqueName("aggregated")
		aggregateLabels := map[string]string{"namespace-status-envtest/aggregate-to": selectorValue}
		aggregate := &rbacv1.ClusterRole{
			ObjectMeta:      metav1.ObjectMeta{Name: uniqueName("namespace-status-aggregate")},
			AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: []metav1.LabelSelector{{MatchLabels: aggregateLabels}}},
		}
		Expect(k8sClient.Create(ctx, aggregate)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), aggregate))).To(Succeed()) })
		bd := createObservedBindDefinition(selectorValue, aggregate.Name)
		ns := createNamespace(map[string]string{
			authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant,
			selectorKey:                         selectorValue,
		})
		createOwnedRoleBinding(bd, ns.Name, aggregate.Name)

		By("reporting Reconciled while no fragment grants anything")
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsReconciledReason))

		// envtest runs no kube-controller-manager, so the aggregate stays empty until the test fills it.
		By("reporting Pending once a fragment with rules appears")
		rules := []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get"}}}
		fragment := &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueName("namespace-status-fragment"), Labels: aggregateLabels},
			Rules:      rules,
		}
		Expect(k8sClient.Create(ctx, fragment)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), fragment))).To(Succeed()) })
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsPendingReason))

		By("reporting Reconciled once the rules are aggregated")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(aggregate), aggregate)).To(Succeed())
		aggregate.Rules = rules
		Expect(k8sClient.Update(ctx, aggregate)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsReconciledReason))
	})

	It("reports Failed for a RestrictedBindDefinition with policy violations once its policy covers the namespace", func() {
		ns := createNamespace(map[string]string{authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant})
		rbacPolicy := &authorizationv1alpha1.RBACPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueName("namespace-status-policy")},
			Spec: authorizationv1alpha1.RBACPolicySpec{
				AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{"namespace-status-elsewhere"}},
			},
		}
		Expect(k8sClient.Create(ctx, rbacPolicy)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), rbacPolicy))).To(Succeed())
		})
		rbd := &authorizationv1alpha1.RestrictedBindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueName("namespace-status")},
			Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
				PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: rbacPolicy.Name},
				TargetName: uniqueName("namespace-status"),
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "tenant-user"}},
				RoleBindings: []authorizationv1alpha1.NamespaceBinding{{
					ClusterRoleRefs: []string{"edit"}, Namespace: ns.Name,
				}},
			},
		}
		Expect(k8sClient.Create(ctx, rbd)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), rbd))).To(Succeed()) })
		rbd.Status.ObservedGeneration = rbd.Generation
		rbd.Status.PolicyViolations = []string{"ClusterRole edit is forbidden"}
		Expect(k8sClient.Status().Update(ctx, rbd)).To(Succeed())

		By("ignoring the definition while its policy does not cover the namespace")
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsNotRequiredReason))

		// The definition's status does not change, so only the RBACPolicy watch can re-evaluate the namespace.
		By("reporting Failed once the policy scope is widened")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rbacPolicy), rbacPolicy)).To(Succeed())
		rbacPolicy.Spec.AppliesTo.Namespaces = append(rbacPolicy.Spec.AppliesTo.Namespaces, ns.Name)
		Expect(k8sClient.Update(ctx, rbacPolicy)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(And(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsFailedReason),
			HaveField("Message", Equal("1 definition(s) selecting this namespace failed to reconcile")),
		))

		// The definition's recorded violations stay, as before its controller re-evaluates the edited policy.
		By("reporting Pending once the policy allows the definition")
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(rbacPolicy), rbacPolicy)).To(Succeed())
		rbacPolicy.Spec.BindingLimits = &authorizationv1alpha1.BindingLimits{
			ClusterRoleBindingLimits: &authorizationv1alpha1.RoleRefLimits{AllowedRoleRefs: []string{"edit"}},
		}
		rbacPolicy.Spec.SubjectLimits = &authorizationv1alpha1.SubjectLimits{AllowedKinds: []string{rbacv1.UserKind}}
		Expect(k8sClient.Update(ctx, rbacPolicy)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsPendingReason))
	})

	It("preserves the termination condition written by the shared auth-operator field manager", func() {
		ns := createNamespace(map[string]string{authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant})
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsNotRequiredReason))

		terminatorCondition := corev1ac.Namespace(ns.Name).WithStatus(corev1ac.NamespaceStatus().WithConditions(
			corev1ac.NamespaceCondition().
				WithType(corev1.NamespaceConditionType(authorizationv1alpha1.NamespaceTerminationBlockedCondition)).
				WithStatus(corev1.ConditionFalse).
				WithReason(string(authorizationv1alpha1.NamespaceTerminationAllowedReason)).
				WithMessage(string(authorizationv1alpha1.NamespaceTerminationAllowedMessage)).
				WithLastTransitionTime(metav1.Now())))
		Expect(libraryssa.ApplyStatus(ctx, k8sClient, terminatorCondition, pkgssa.FieldOwner)).To(Succeed())

		By("changing the RoleBindings condition after the terminator applied its condition")
		selectorValue := uniqueName("coexist")
		current := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), current)).To(Succeed())
		patch := client.MergeFrom(current.DeepCopy())
		current.Labels[selectorKey] = selectorValue
		Expect(k8sClient.Patch(ctx, current, patch)).To(Succeed())
		createObservedBindDefinition(selectorValue, uniqueName("namespace-status-missing"))
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsPendingReason))

		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), current)).To(Succeed())
		Expect(namespaceCondition(current, authorizationv1alpha1.NamespaceTerminationBlockedCondition)).NotTo(BeNil())
	})

	It("removes the condition when the owner label is removed and keeps the termination condition", func() {
		ns := createNamespace(map[string]string{authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant})
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsNotRequiredReason))

		terminatorCondition := corev1ac.Namespace(ns.Name).WithStatus(corev1ac.NamespaceStatus().WithConditions(
			corev1ac.NamespaceCondition().
				WithType(corev1.NamespaceConditionType(authorizationv1alpha1.NamespaceTerminationBlockedCondition)).
				WithStatus(corev1.ConditionFalse).
				WithReason(string(authorizationv1alpha1.NamespaceTerminationAllowedReason)).
				WithMessage(string(authorizationv1alpha1.NamespaceTerminationAllowedMessage)).
				WithLastTransitionTime(metav1.Now())))
		Expect(libraryssa.ApplyStatus(ctx, k8sClient, terminatorCondition, pkgssa.FieldOwner)).To(Succeed())

		By("letting another field manager co-own the RoleBindings condition")
		cond := readCondition(ns.Name)()
		Expect(cond).NotTo(BeNil())
		coOwned := corev1ac.Namespace(ns.Name).WithStatus(corev1ac.NamespaceStatus().WithConditions(
			corev1ac.NamespaceCondition().
				WithType(cond.Type).WithStatus(cond.Status).WithReason(cond.Reason).
				WithMessage(cond.Message).WithLastTransitionTime(cond.LastTransitionTime)))
		Expect(libraryssa.ApplyStatus(ctx, k8sClient, coOwned, "namespace-status-envtest-foreign")).To(Succeed())

		current := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), current)).To(Succeed())
		patch := client.MergeFrom(current.DeepCopy())
		delete(current.Labels, authorizationv1alpha1.LabelKeyOwner)
		Expect(k8sClient.Patch(ctx, current, patch)).To(Succeed())

		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(BeNil())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), current)).To(Succeed())
		Expect(namespaceCondition(current, authorizationv1alpha1.NamespaceTerminationBlockedCondition)).NotTo(BeNil())
	})

	It("removes the condition when the cache does not show it while the owner label is removed", func() {
		ns := createNamespace(map[string]string{
			authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant,
			laggingCacheLabel:                   "true",
		})
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionTrue, authorizationv1alpha1.RoleBindingsNotRequiredReason))

		current := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), current)).To(Succeed())
		patch := client.MergeFrom(current.DeepCopy())
		delete(current.Labels, authorizationv1alpha1.LabelKeyOwner)
		Expect(k8sClient.Patch(ctx, current, patch)).To(Succeed())

		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(BeNil())
	})

	It("leaves the definitions it reads without deep copies unchanged in the informer cache", func() {
		selectorValue := uniqueName("cache-safety")
		ns := createNamespace(map[string]string{
			authorizationv1alpha1.LabelKeyOwner: authorizationv1alpha1.OwnerTenant,
			selectorKey:                         selectorValue,
		})
		bd := createObservedBindDefinition(selectorValue, uniqueName("namespace-status-missing"))
		rbacPolicy := &authorizationv1alpha1.RBACPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueName("namespace-status-policy")},
			Spec:       authorizationv1alpha1.RBACPolicySpec{AppliesTo: authorizationv1alpha1.PolicyScope{Namespaces: []string{ns.Name}}},
		}
		Expect(k8sClient.Create(ctx, rbacPolicy)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), rbacPolicy))).To(Succeed())
		})
		rbd := &authorizationv1alpha1.RestrictedBindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: uniqueName("namespace-status")},
			Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
				PolicyRef:    authorizationv1alpha1.RBACPolicyReference{Name: rbacPolicy.Name},
				TargetName:   uniqueName("namespace-status"),
				Subjects:     []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "tenant-user"}},
				RoleBindings: []authorizationv1alpha1.NamespaceBinding{{ClusterRoleRefs: []string{"edit"}, Namespace: ns.Name}},
			},
		}
		Expect(k8sClient.Create(ctx, rbd)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(context.Background(), rbd))).To(Succeed()) })
		rbd.Status.ObservedGeneration = rbd.Generation
		rbd.Status.PolicyViolations = []string{"ClusterRole edit is forbidden"}
		Expect(k8sClient.Status().Update(ctx, rbd)).To(Succeed())
		Eventually(readCondition(ns.Name)).WithTimeout(eventuallyTimeout).Should(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsFailedReason))

		By("triggering more reconciles that list the definitions from the cache")
		for i := range 3 {
			current := &corev1.Namespace{}
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(ns), current)).To(Succeed())
			patch := client.MergeFrom(current.DeepCopy())
			current.Labels["namespace-status-envtest-touch"] = fmt.Sprint(i)
			Expect(k8sClient.Patch(ctx, current, patch)).To(Succeed())
		}
		Consistently(readCondition(ns.Name)).WithTimeout(3 * time.Second).Should(
			haveReason(corev1.ConditionFalse, authorizationv1alpha1.RoleBindingsFailedReason))

		// A modified cached object would never match the API server again.
		By("comparing the cached definitions with the API server")
		for _, obj := range []client.Object{bd, rbd} {
			fromAPI := obj.DeepCopyObject().(client.Object)
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), fromAPI)).To(Succeed())
			Eventually(func(g Gomega) {
				fromCache := obj.DeepCopyObject().(client.Object)
				g.Expect(cachedClient.Get(ctx, client.ObjectKeyFromObject(obj), fromCache)).To(Succeed())
				g.Expect(equality.Semantic.DeepEqual(fromCache.(metav1.ObjectMetaAccessor).GetObjectMeta(),
					fromAPI.(metav1.ObjectMetaAccessor).GetObjectMeta())).To(BeTrue(), "metadata of %T", obj)
				g.Expect(equality.Semantic.DeepEqual(specAndStatus(fromCache), specAndStatus(fromAPI))).To(BeTrue(),
					"spec and status of %T", obj)
			}).WithTimeout(eventuallyTimeout).Should(Succeed())
		}
	})

	It("never writes the condition on namespaces without the owner label", func() {
		ns := createNamespace(map[string]string{selectorKey: uniqueName("not-opted-in")})
		Consistently(readCondition(ns.Name)).WithTimeout(3 * time.Second).Should(BeNil())
	})
})
