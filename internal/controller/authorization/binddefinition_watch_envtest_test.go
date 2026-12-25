// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/prometheus/client_golang/prometheus/testutil"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/helpers"
	"github.com/telekom/auth-operator/pkg/indexer"
	"github.com/telekom/auth-operator/pkg/metrics"
)

var _ = Describe("BindDefinition controller watches", Label("binddefinition-watches"), func() {
	const (
		timeout  = 30 * time.Second // below DefaultRequeueInterval, so a periodic reconcile cannot hide a lost event
		roleName = "watched-role"
	)

	It("backs off while a BindDefinition fails and still reacts to relevant changes", func() {
		ctx, cancel := context.WithCancel(context.Background())
		name := fmt.Sprintf("watched-%d", time.Now().UnixNano())

		role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: roleName}}
		Expect(k8sClient.Create(ctx, role)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(context.Background(), role)).To(Succeed()) })

		// A binding of somebody else makes every attempt fail.
		foreign := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: helpers.BuildBindingName(name, roleName)},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: roleName},
		}
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
		bd := &authorizationv1alpha1.BindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authorizationv1alpha1.BindDefinitionSpec{
				TargetName:          name,
				Subjects:            []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "tenant-user"}},
				ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{ClusterRoleRefs: []string{roleName}},
			},
		}
		Expect(k8sClient.Create(ctx, bd)).To(Succeed())

		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme:                 scheme.Scheme,
			Metrics:                metricsserver.Options{BindAddress: "0"},
			HealthProbeBindAddress: "0",
			Controller:             config.Controller{SkipNameValidation: ptr.To(true)},
			// Leave the BindDefinitions of other specs alone.
			Cache: cache.Options{ByObject: map[client.Object]cache.ByObject{
				&authorizationv1alpha1.BindDefinition{}: {Field: fields.OneTermEqualSelector("metadata.name", name)},
			}},
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.BindDefinition{},
			indexer.BindDefinitionHasRoleBindingsField, indexer.BindDefinitionHasRoleBindingsFunc)).To(Succeed())
		r, err := NewBindDefinitionReconciler(mgr.GetClient(), cfg, scheme.Scheme, events.NewFakeRecorder(10000), nil)
		Expect(err).NotTo(HaveOccurred())
		Expect(r.SetupWithManager(mgr, 1)).To(Succeed())

		attempts := func(result string) float64 {
			return testutil.ToFloat64(metrics.ReconcileTotal.WithLabelValues(metrics.ControllerBindDefinition, result))
		}
		failedBefore := attempts(metrics.ResultError)
		done := make(chan error, 1)
		go func() { done <- mgr.Start(ctx) }()
		DeferCleanup(func() {
			cancel()
			Eventually(done).WithTimeout(20 * time.Second).Should(Receive(Succeed()))
		})

		By("retrying with backoff")
		failed := func() float64 { return attempts(metrics.ResultError) - failedBefore }
		Eventually(failed).WithTimeout(timeout).Should(BeNumerically(">=", 5))
		// The backoff allows about 11 attempts in this time; without it there are hundreds.
		Consistently(failed).WithTimeout(4 * time.Second).Should(BeNumerically("<", 50))

		By("succeeding once the conflict is gone")
		Expect(k8sClient.Delete(ctx, foreign)).To(Succeed())
		binding := &rbacv1.ClusterRoleBinding{}
		getBinding := func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(foreign), binding)).To(Succeed())
			g.Expect(metav1.IsControlledBy(binding, bd)).To(BeTrue())
		}
		Eventually(getBinding).WithTimeout(timeout).Should(Succeed())

		// settled waits until no reconcile is left over from earlier changes.
		settled := func() float64 {
			var last float64
			Eventually(func(g Gomega) {
				last = attempts(metrics.ResultSuccess)
				g.Expect(last).To(BeNumerically(">", 0))
				g.Consistently(func() float64 { return attempts(metrics.ResultSuccess) }).WithTimeout(2 * time.Second).Should(Equal(last))
			}).WithTimeout(timeout).Should(Succeed())
			return last
		}
		change := func(mutate func()) {
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bd), bd)).To(Succeed())
			base := bd.DeepCopy()
			mutate()
			Expect(k8sClient.Patch(ctx, bd, client.MergeFrom(base))).To(Succeed())
		}

		By("ignoring a status change")
		before := settled()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bd), bd)).To(Succeed())
		base := bd.DeepCopy()
		bd.Status.BindReconciled = !bd.Status.BindReconciled
		Expect(k8sClient.Status().Patch(ctx, bd, client.MergeFrom(base))).To(Succeed())
		Consistently(func() float64 { return attempts(metrics.ResultSuccess) }).WithTimeout(2 * time.Second).Should(Equal(before))

		By("handling an annotation change")
		change(func() {
			bd.Annotations = map[string]string{authorizationv1alpha1.MissingRolePolicyAnnotation: string(authorizationv1alpha1.MissingRolePolicyIgnore)}
		})
		Eventually(func() float64 { return attempts(metrics.ResultSuccess) }).WithTimeout(timeout).Should(BeNumerically(">", before))

		By("handling a label change")
		settled()
		change(func() { bd.Labels = map[string]string{"team": "a"} })
		Eventually(func(g Gomega) {
			getBinding(g)
			g.Expect(binding.Labels).To(HaveKeyWithValue("team", "a"))
		}).WithTimeout(timeout).Should(Succeed())

		By("handling a spec change")
		settled()
		change(func() { bd.Spec.Subjects[0].Name = "other-user" })
		Eventually(func(g Gomega) {
			getBinding(g)
			g.Expect(binding.Subjects).To(ConsistOf(HaveField("Name", "other-user")))
		}).WithTimeout(timeout).Should(Succeed())

		By("restoring a deleted ClusterRoleBinding")
		settled()
		Expect(k8sClient.Delete(ctx, binding)).To(Succeed())
		Eventually(getBinding).WithTimeout(timeout).Should(Succeed())

		By("cleaning up on deletion")
		settled()
		Expect(k8sClient.Delete(ctx, bd)).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(bd), &authorizationv1alpha1.BindDefinition{})) &&
				apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(foreign), &rbacv1.ClusterRoleBinding{}))
		}).WithTimeout(timeout).Should(BeTrue())
	})
})
