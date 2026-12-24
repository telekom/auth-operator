// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/conditions"
)

// The authorization webhook reads WebhookAuthorizers live and skips any that is
// not Ready, so every persisted Ready=False takes the authorizer out of service.
var _ = Describe("WebhookAuthorizer readiness", func() {
	var (
		ctx        context.Context
		wa         *authorizationv1alpha1.WebhookAuthorizer
		reconciler *WebhookAuthorizerReconciler
		// cached, when set, is what the reconciler reads instead of the live object.
		cached *authorizationv1alpha1.WebhookAuthorizer
		// readyWrites holds the live Ready state after each status write.
		readyWrites []bool
	)

	live := func() *authorizationv1alpha1.WebhookAuthorizer {
		GinkgoHelper()
		obj := &authorizationv1alpha1.WebhookAuthorizer{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(wa), obj)).To(Succeed())
		return obj
	}
	reconcileOnce := func() {
		GinkgoHelper()
		_, err := reconciler.Reconcile(ctx, reconcileRequest(wa.Name))
		Expect(err).NotTo(HaveOccurred())
	}

	BeforeEach(func() {
		ctx = context.Background()
		cached = nil
		wa = &authorizationv1alpha1.WebhookAuthorizer{
			ObjectMeta: metav1.ObjectMeta{GenerateName: "readiness-"},
			Spec:       validWebhookAuthorizerSpec(),
		}
		Expect(k8sClient.Create(ctx, wa)).To(Succeed())
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, wa)).To(Succeed()) })

		c := interceptor.NewClient(k8sClient, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if target, ok := obj.(*authorizationv1alpha1.WebhookAuthorizer); ok && cached != nil {
					cached.DeepCopyInto(target)
					return nil
				}
				return c.Get(ctx, key, obj, opts...)
			},
			SubResourceApply: func(ctx context.Context, c client.Client, subResource string, obj runtime.ApplyConfiguration, opts ...client.SubResourceApplyOption) error {
				if err := c.SubResource(subResource).Apply(ctx, obj, opts...); err != nil {
					return err
				}
				readyWrites = append(readyWrites, conditions.IsReady(live()))
				return nil
			},
		})
		reconciler = NewWebhookAuthorizerReconciler(c, scheme.Scheme, events.NewFakeRecorder(100))

		reconcileOnce()
		Expect(conditions.IsReady(live())).To(BeTrue())
		readyWrites = nil
	})

	It("stays Ready across periodic passes that change nothing", func() {
		before := live()
		cached = before.DeepCopy()
		for range 3 {
			reconcileOnce()
		}
		Expect(readyWrites).NotTo(ContainElement(false), "an unchanged authorizer was written Ready=False")
		Expect(live().ResourceVersion).To(Equal(before.ResourceVersion))
	})

	It("persists the final Ready status when the cache still holds an older Ready=True", func() {
		cached = live()
		notReady := live()
		conditions.MarkReconciling(notReady, notReady.Generation,
			authorizationv1alpha1.ReconcilingReasonProgressing, authorizationv1alpha1.ReconcilingMessageProgressing)
		Expect(k8sClient.Status().Update(ctx, notReady)).To(Succeed())

		reconcileOnce()
		Expect(conditions.IsReady(live())).To(BeTrue(), "the final Ready write was lost")
	})

	It("is not Ready for a changed generation until that generation is validated", func() {
		changed := live()
		changed.Spec.AllowedPrincipals[0].User = "other-admin"
		Expect(k8sClient.Update(ctx, changed)).To(Succeed())
		reconcileOnce()
		Expect(readyWrites).To(Equal([]bool{false, true}))
		Expect(live().Status.ObservedGeneration).To(Equal(changed.Generation))

		changed = live()
		changed.Spec.NamespaceSelector.MatchExpressions = []metav1.LabelSelectorRequirement{{Key: "tier", Operator: "Unknown"}}
		Expect(k8sClient.Update(ctx, changed)).To(Succeed())
		reconcileOnce()
		invalid := live()
		Expect(conditions.IsReady(invalid)).To(BeFalse())
		Expect(conditions.IsStalled(invalid)).To(BeTrue())
		Expect(invalid.Status.AuthorizerConfigured).To(BeFalse())
	})
})
