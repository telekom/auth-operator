// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"fmt"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/retry"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

var _ = Describe("ServiceAccount that changes right before its delete", func() {
	var (
		ctx  context.Context
		name string
	)
	BeforeEach(func() {
		ctx = context.Background()
		name = fmt.Sprintf("sa-delete-%d", time.Now().UnixNano())
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
	})

	ownerRef := func(kind string, owner client.Object) metav1.OwnerReference {
		return metav1.OwnerReference{
			APIVersion: authorizationv1alpha1.GroupVersion.String(), Kind: kind, Name: owner.GetName(), UID: owner.GetUID(),
			Controller: ptr.To(kind == "RestrictedBindDefinition"),
		}
	}
	bindDefinition := func(name string, finalizers ...string) *authorizationv1alpha1.BindDefinition {
		return &authorizationv1alpha1.BindDefinition{
			ObjectMeta: metav1.ObjectMeta{Name: name, Finalizers: finalizers},
			Spec: authorizationv1alpha1.BindDefinitionSpec{
				TargetName: name, ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{ClusterRoleRefs: []string{"view"}},
			},
		}
	}

	// deleteDefinition creates a definition with its ServiceAccount, deletes the definition and
	// reconciles it. race changes the live account right before the first delete. The cached
	// client does not show any BindDefinition in a list. It returns the first and the current account.
	deleteDefinition := func(kind string, race func(*corev1.ServiceAccount)) (before, after *corev1.ServiceAccount, err error) {
		GinkgoHelper()
		subjects := []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "app", Namespace: name}}
		sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: name}}
		raced := false
		c := interceptor.NewClient(k8sClient, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if _, ok := obj.(*corev1.ServiceAccount); ok && !raced {
					raced = true
					live := &corev1.ServiceAccount{}
					Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sa), live)).To(Succeed())
					race(live)
				}
				return c.Delete(ctx, obj, opts...)
			},
			List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
				if _, ok := list.(*authorizationv1alpha1.BindDefinitionList); ok {
					return nil
				}
				return c.List(ctx, list, opts...)
			},
		})

		var definition client.Object
		var reconciler reconcile.Reconciler
		if kind == "BindDefinition" {
			bd := bindDefinition(name, authorizationv1alpha1.BindDefinitionFinalizer)
			bd.Spec.Subjects = subjects
			Expect(k8sClient.Create(ctx, bd)).To(Succeed())
			definition = bd
			reconciler = &BindDefinitionReconciler{
				client: c, reader: k8sClient, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(100),
			}
		} else {
			rbd := &authorizationv1alpha1.RestrictedBindDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: name, Finalizers: []string{authorizationv1alpha1.RestrictedBindDefinitionFinalizer}},
				Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
					PolicyRef:  authorizationv1alpha1.RBACPolicyReference{Name: "absent"},
					TargetName: name, Subjects: subjects,
					ClusterRoleBindings: &authorizationv1alpha1.ClusterBinding{ClusterRoleRefs: []string{"view"}},
				},
			}
			Expect(k8sClient.Create(ctx, rbd)).To(Succeed())
			rbd.Status.GeneratedServiceAccounts = subjects
			Expect(k8sClient.Status().Update(ctx, rbd)).To(Succeed())
			definition = rbd
			reconciler = &RestrictedBindDefinitionReconciler{
				client: c, reader: k8sClient, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(100),
			}
		}
		sa.OwnerReferences = []metav1.OwnerReference{ownerRef(kind, definition)}
		Expect(k8sClient.Create(ctx, sa)).To(Succeed())
		Expect(k8sClient.Delete(ctx, definition)).To(Succeed())

		_, err = reconciler.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKey{Name: name}})
		Expect(err).NotTo(HaveOccurred())
		Expect(raced).To(BeTrue(), "no delete of the ServiceAccount")
		after = &corev1.ServiceAccount{}
		return sa, after, k8sClient.Get(ctx, client.ObjectKeyFromObject(sa), after)
	}

	for _, kind := range []string{"BindDefinition", "RestrictedBindDefinition"} {
		It("stays when its owner was removed: "+kind, func() {
			before, after, err := deleteDefinition(kind, func(sa *corev1.ServiceAccount) {
				sa.OwnerReferences = nil
				Expect(k8sClient.Update(ctx, sa)).To(Succeed())
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(after.UID).To(Equal(before.UID))
		})
		It("stays when it was replaced: "+kind, func() {
			_, after, err := deleteDefinition(kind, func(sa *corev1.ServiceAccount) {
				Expect(k8sClient.Delete(ctx, sa)).To(Succeed())
				Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{
					ObjectMeta: metav1.ObjectMeta{Name: sa.Name, Namespace: sa.Namespace},
				})).To(Succeed())
			})
			Expect(err).NotTo(HaveOccurred())
			Expect(after.OwnerReferences).To(BeEmpty())
		})
		It("is deleted after a change that does not matter: "+kind, func() {
			_, _, err := deleteDefinition(kind, func(sa *corev1.ServiceAccount) {
				sa.Labels = map[string]string{"example.com/note": "changed"}
				Expect(k8sClient.Update(ctx, sa)).To(Succeed())
			})
			Expect(client.IgnoreNotFound(err)).To(Succeed())
			Expect(err).To(HaveOccurred())
		})
	}

	It("stays when another BindDefinition started to use it", func() {
		other := bindDefinition(name + "-other")
		before, after, err := deleteDefinition("BindDefinition", func(sa *corev1.ServiceAccount) {
			other.Spec.Subjects = []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: sa.Name, Namespace: sa.Namespace}}
			Expect(k8sClient.Create(ctx, other)).To(Succeed())
			sa.OwnerReferences = append(sa.OwnerReferences, ownerRef("BindDefinition", other))
			Expect(k8sClient.Update(ctx, sa)).To(Succeed())
		})
		DeferCleanup(func() { Expect(k8sClient.Delete(ctx, other)).To(Succeed()) })
		Expect(err).NotTo(HaveOccurred())
		Expect(after.UID).To(Equal(before.UID))
		Expect(after.OwnerReferences).To(HaveLen(1))
		Expect(after.OwnerReferences[0].Name).To(Equal(other.Name))
	})

	It("stays when the check for other BindDefinitions fails", func() {
		bd := bindDefinition(name)
		bd.UID = "uid"
		sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
			Name: "app", Namespace: name, OwnerReferences: []metav1.OwnerReference{ownerRef("BindDefinition", bd)},
		}}
		Expect(k8sClient.Create(ctx, sa)).To(Succeed())
		r := &BindDefinitionReconciler{
			client: k8sClient, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(100),
			reader: interceptor.NewClient(k8sClient, interceptor.Funcs{
				List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
					return errors.New("list failed")
				},
			}),
		}
		_, err := r.deleteServiceAccount(ctx, bd, sa.Name, sa.Namespace)
		Expect(err).To(MatchError(ContainSubstring("list failed")))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sa), sa)).To(Succeed())
	})
})

var _ = Describe("deleteWhile when the object changes before each attempt", func() {
	const checked = "example.com/checked"
	var (
		ctx context.Context
		sa  *corev1.ServiceAccount
	)
	BeforeEach(func() {
		ctx = context.Background()
		sa = &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
			Name: fmt.Sprintf("changes-%d", time.Now().UnixNano()), Namespace: "default", Labels: map[string]string{checked: "yes"},
		}}
		Expect(k8sClient.Create(ctx, sa)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, sa))).To(Succeed()) })
	})

	// run deletes sa while it has the label. change gets the live object right before each attempt.
	run := func(change func(attempt int, live *corev1.ServiceAccount)) (bool, error) {
		attempt := 0
		c := interceptor.NewClient(k8sClient, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				attempt++
				live := &corev1.ServiceAccount{}
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(sa), live)).To(Succeed())
				change(attempt, live)
				return c.Delete(ctx, obj, opts...)
			},
		})
		obj := sa.DeepCopy()
		return deleteWhile(ctx, c, k8sClient, obj, func() bool { return obj.Labels[checked] == "yes" })
	}
	update := func(live *corev1.ServiceAccount, label string) {
		live.Labels[checked] = label
		live.Annotations = map[string]string{"example.com/note": fmt.Sprint(time.Now().UnixNano())}
		Expect(k8sClient.Update(ctx, live)).To(Succeed())
	}
	replace := func(live *corev1.ServiceAccount) {
		Expect(k8sClient.Delete(ctx, live)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{Name: sa.Name, Namespace: sa.Namespace},
		})).To(Succeed())
	}
	get := func() error { return k8sClient.Get(ctx, client.ObjectKeyFromObject(sa), &corev1.ServiceAccount{}) }
	lastRetry := retry.DefaultRetry.Steps

	It("deletes the object in the end", func() {
		deleted, err := run(func(_ int, live *corev1.ServiceAccount) { update(live, "yes") })
		Expect(err).NotTo(HaveOccurred())
		Expect(deleted).To(BeTrue())
		Expect(apierrors.IsNotFound(get())).To(BeTrue())
	})

	It("keeps the object when the last check does not accept it", func() {
		deleted, err := run(func(attempt int, live *corev1.ServiceAccount) {
			if attempt == lastRetry {
				update(live, "no")
				return
			}
			update(live, "yes")
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(deleted).To(BeFalse())
		Expect(get()).To(Succeed())
	})

	It("keeps a new object that was created before the last check", func() {
		deleted, err := run(func(attempt int, live *corev1.ServiceAccount) {
			if attempt == lastRetry {
				replace(live)
				return
			}
			update(live, "yes")
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(deleted).To(BeFalse())
		Expect(get()).To(Succeed())
	})

	It("keeps a new object that was created after the last check", func() {
		deleted, err := run(func(attempt int, live *corev1.ServiceAccount) {
			if attempt > lastRetry {
				replace(live)
				return
			}
			update(live, "yes")
		})
		Expect(apierrors.IsConflict(err)).To(BeTrue(), "%v", err)
		Expect(deleted).To(BeFalse())
		Expect(get()).To(Succeed())
	})
})
