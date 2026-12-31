// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/conditions"
	"github.com/telekom/auth-operator/pkg/helpers"
)

var _ = Describe("Handover of a ServiceAccount between BindDefinitions", func() {
	var (
		ctx  context.Context
		name string
		defs []*authorizationv1alpha1.BindDefinition
		uid  types.UID
	)
	account := func() (*corev1.ServiceAccount, error) {
		sa := &corev1.ServiceAccount{}
		return sa, k8sClient.Get(ctx, client.ObjectKey{Namespace: name, Name: "app"}, sa)
	}
	expectOwners := func(owners ...*authorizationv1alpha1.BindDefinition) {
		GinkgoHelper()
		sa, err := account()
		Expect(err).NotTo(HaveOccurred())
		Expect(sa.UID).To(Equal(uid), "the ServiceAccount was replaced")
		names := make([]string, 0, len(sa.OwnerReferences))
		for _, ref := range sa.OwnerReferences {
			names = append(names, ref.Name)
		}
		want := make([]string, 0, len(owners))
		for _, owner := range owners {
			want = append(want, owner.Name)
		}
		Expect(names).To(ConsistOf(want))
	}
	expectGone := func(obj client.Object, namespace, name string) {
		GinkgoHelper()
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, obj)
		Expect(apierrors.IsNotFound(err)).To(BeTrue(), "%T %s still exists: %v", obj, name, err)
	}
	newReconciler := func(c client.Client) *BindDefinitionReconciler {
		return &BindDefinitionReconciler{client: c, reader: k8sClient, scheme: scheme.Scheme, recorder: events.NewFakeRecorder(1000)}
	}
	reconcileWith := func(r *BindDefinitionReconciler, bd *authorizationv1alpha1.BindDefinition) (ctrl.Result, error) {
		return r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(bd)})
	}
	// run reconciles with a new reconciler, like after a restart.
	run := func(bd *authorizationv1alpha1.BindDefinition) ctrl.Result {
		GinkgoHelper()
		result, err := reconcileWith(newReconciler(k8sClient), bd)
		Expect(err).NotTo(HaveOccurred())
		return result
	}
	remove := func(bd *authorizationv1alpha1.BindDefinition) {
		GinkgoHelper()
		Expect(k8sClient.Delete(ctx, bd)).To(Succeed())
	}
	expectWaiting := func(bd *authorizationv1alpha1.BindDefinition) {
		GinkgoHelper()
		Expect(run(bd).RequeueAfter).To(Equal(handoverRequeueInterval))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bd), bd)).To(Succeed())
	}
	expectBindingGone := func(bd *authorizationv1alpha1.BindDefinition) {
		GinkgoHelper()
		expectGone(&rbacv1.ClusterRoleBinding{}, "", helpers.BuildBindingName(bd.Name, "view"))
		expectGone(&rbacv1.RoleBinding{}, name, helpers.BuildBindingName(bd.Name, "view"))
	}

	// Three definitions list the same account. Only the first one is reconciled and owns it.
	BeforeEach(func() {
		ctx = context.Background()
		name = fmt.Sprintf("handover-%d", time.Now().UnixNano())
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})).To(Succeed())
		defs = make([]*authorizationv1alpha1.BindDefinition, 0, 3)
		for i := range 3 {
			bd := &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("%s-%d", name, i)},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName:          fmt.Sprintf("%s-%d", name, i),
					Subjects:            []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "app", Namespace: name}},
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{ClusterRoleRefs: []string{"view"}},
					RoleBindings:        []authorizationv1alpha1.NamespaceBinding{{Namespace: name, ClusterRoleRefs: []string{"view"}}},
				},
			}
			Expect(k8sClient.Create(ctx, bd)).To(Succeed())
			defs = append(defs, bd)
			DeferCleanup(func() {
				_ = k8sClient.Delete(ctx, bd)
				_, _ = reconcileWith(newReconciler(k8sClient), bd)
			})
		}
		run(defs[0])
		sa, err := account()
		Expect(err).NotTo(HaveOccurred())
		uid = sa.UID
		expectOwners(defs[0])
	})

	for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		It(fmt.Sprintf("keeps the account until the last definition is deleted, order %v", order), func() {
			owners := []*authorizationv1alpha1.BindDefinition{defs[0]}
			for i, index := range order {
				bd := defs[index]
				owners = slices.DeleteFunc(owners, func(owner *authorizationv1alpha1.BindDefinition) bool { return owner == bd })
				remove(bd)
				run(bd)
				expectBindingGone(bd)
				if i == len(order)-1 {
					break
				}
				next := defs[order[i+1]] // The one after that is not reconciled yet.
				sa, err := account()
				Expect(err).NotTo(HaveOccurred())
				Expect(sa.UID).To(Equal(uid))
				run(next)
				run(bd)
				expectGone(&authorizationv1alpha1.BindDefinition{}, "", bd.Name)
				if !slices.Contains(owners, next) {
					owners = append(owners, next)
				}
				expectOwners(owners...)
			}
			expectGone(&corev1.ServiceAccount{}, name, "app")
			expectGone(&authorizationv1alpha1.BindDefinition{}, "", defs[order[2]].Name)
		})
	}

	It("deletes the account when all definitions are deleted during the handover", func() {
		run(defs[1])
		expectOwners(defs[0], defs[1])
		Expect(k8sClient.Status().Patch(ctx, defs[1].DeepCopy(), client.RawPatch(types.MergePatchType,
			[]byte(`{"status":{"generatedServiceAccounts":[]}}`)))).To(Succeed())
		remove(defs[0])
		expectWaiting(defs[0])
		remove(defs[1])
		remove(defs[2])
		for _, bd := range defs {
			run(bd)
			expectBindingGone(bd)
			expectGone(&authorizationv1alpha1.BindDefinition{}, "", bd.Name)
		}
		expectGone(&corev1.ServiceAccount{}, name, "app")
	})

	It("waits until the new owner has the account in its status", func() {
		remove(defs[2])
		remove(defs[0])
		expectWaiting(defs[0])
		expectBindingGone(defs[0])

		By("the new owner stops between its owner reference and its status")
		broken := newReconciler(interceptor.NewClient(k8sClient, interceptor.Funcs{
			SubResourcePatch: func(context.Context, client.Client, string, client.Object, client.Patch, ...client.SubResourcePatchOption) error {
				return errors.New("no status")
			},
			SubResourceApply: func(context.Context, client.Client, string, runtime.ApplyConfiguration, ...client.SubResourceApplyOption) error {
				return errors.New("no status")
			},
		}))
		_, err := reconcileWith(broken, defs[1])
		Expect(err).To(HaveOccurred())
		expectOwners(defs[0], defs[1])
		expectWaiting(defs[0])
		expectOwners(defs[0], defs[1])

		By("the old owner stops between its release and the removal of its finalizer")
		run(defs[1])
		broken = newReconciler(interceptor.NewClient(k8sClient, interceptor.Funcs{
			Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
				if _, ok := obj.(*authorizationv1alpha1.BindDefinition); ok {
					return errors.New("no finalizer patch")
				}
				return c.Patch(ctx, obj, patch, opts...)
			},
		}))
		_, err = reconcileWith(broken, defs[0])
		Expect(err).To(HaveOccurred())
		expectOwners(defs[1])
		run(defs[0])
		expectGone(&authorizationv1alpha1.BindDefinition{}, "", defs[0].Name)
		expectOwners(defs[1])

		By("the new owner manages the account and deletes it at the end")
		remove(defs[1])
		run(defs[1])
		expectGone(&corev1.ServiceAccount{}, name, "app")
	})

	It("hands the account over when the old owner does not list it any more", func() {
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(defs[0]), defs[0])).To(Succeed())
		defs[0].Spec.Subjects = []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "team"}}
		Expect(k8sClient.Update(ctx, defs[0])).To(Succeed())
		expectWaiting(defs[0])
		expectOwners(defs[0])
		Expect(defs[0].Status.GeneratedServiceAccounts).To(HaveLen(1))
		crb := &rbacv1.ClusterRoleBinding{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: helpers.BuildBindingName(defs[0].Name, "view")}, crb)).To(Succeed())
		Expect(crb.Subjects).To(HaveLen(1))
		Expect(crb.Subjects[0].Name).To(Equal("team"))

		run(defs[1])
		Expect(run(defs[0]).RequeueAfter).To(Equal(DefaultRequeueInterval))
		expectOwners(defs[1])
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(defs[0]), defs[0])).To(Succeed())
		Expect(defs[0].Status.GeneratedServiceAccounts).To(BeEmpty())
	})

	It("does not wait longer than the timeout", func() {
		remove(defs[0])
		expectWaiting(defs[0])
		r := newReconciler(k8sClient)
		r.handovers.Store(handoverKey(defs[0], name, "app"), time.Now().Add(-handoverTimeout))
		_, err := reconcileWith(r, defs[0])
		Expect(err).NotTo(HaveOccurred())
		expectGone(&corev1.ServiceAccount{}, name, "app")
		expectGone(&authorizationv1alpha1.BindDefinition{}, "", defs[0].Name)
		_, waiting := r.handovers.Load(handoverKey(defs[0], name, "app"))
		Expect(waiting).To(BeFalse())
	})

	It("does not wait for a definition that leaves the account to another controller", func() {
		remove(defs[2])
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(defs[1]), defs[1])).To(Succeed())
		defs[1].Spec.ExternalServiceAccountRefs = []authorizationv1alpha1.SARef{{Name: "app", Namespace: name}}
		Expect(k8sClient.Update(ctx, defs[1])).To(Succeed())
		remove(defs[0])
		run(defs[0])
		expectGone(&authorizationv1alpha1.BindDefinition{}, "", defs[0].Name)
		expectGone(&corev1.ServiceAccount{}, name, "app")
	})
	// expired is a reconciler whose wait is over. onDelete runs before each delete of the account.
	expired := func(onDelete func(attempt int) error) *BindDefinitionReconciler {
		attempt := 0
		r := newReconciler(interceptor.NewClient(k8sClient, interceptor.Funcs{
			Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if _, ok := obj.(*corev1.ServiceAccount); ok {
					attempt++
					if err := onDelete(attempt); err != nil {
						return err
					}
				}
				return c.Delete(ctx, obj, opts...)
			},
		}))
		r.handovers.Store(handoverKey(defs[0], name, "app"), time.Now().Add(-handoverTimeout))
		return r
	}
	stopListing := func(bd *authorizationv1alpha1.BindDefinition) {
		GinkgoHelper()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(bd), bd)).To(Succeed())
		bd.Spec.Subjects = []rbacv1.Subject{{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "team"}}
	}

	It("does not wait again when the account changes at the timeout", func() {
		remove(defs[0])
		expectWaiting(defs[0])
		_, err := reconcileWith(expired(func(attempt int) error {
			if attempt > 1 {
				return nil
			}
			sa, err := account()
			Expect(err).NotTo(HaveOccurred())
			sa.Labels["example.com/note"] = "changed"
			return k8sClient.Update(ctx, sa)
		}), defs[0])
		Expect(err).NotTo(HaveOccurred())
		expectGone(&corev1.ServiceAccount{}, name, "app")
	})

	It("does not wait again when the delete fails at the timeout", func() {
		remove(defs[0])
		expectWaiting(defs[0])
		r := expired(func(attempt int) error {
			if attempt == 1 {
				return errors.New("no delete")
			}
			return nil
		})
		_, err := reconcileWith(r, defs[0])
		Expect(err).To(HaveOccurred())
		_, err = reconcileWith(r, defs[0])
		Expect(err).NotTo(HaveOccurred())
		expectGone(&corev1.ServiceAccount{}, name, "app")
	})

	It("releases the account at the timeout when one definition adopts it and a later one only lists it", func() {
		run(defs[1])
		Expect(k8sClient.Status().Patch(ctx, defs[1].DeepCopy(), client.RawPatch(types.MergePatchType,
			[]byte(`{"status":{"generatedServiceAccounts":[]}}`)))).To(Succeed())
		remove(defs[0])
		expectWaiting(defs[0])
		_, err := reconcileWith(expired(func(int) error { return nil }), defs[0])
		Expect(err).NotTo(HaveOccurred())
		expectOwners(defs[1])
		expectGone(&authorizationv1alpha1.BindDefinition{}, "", defs[0].Name)
	})

	It("keeps the usual interval of a blocked definition that does not wait", func() {
		stopListing(defs[0])
		defs[0].Annotations = map[string]string{authorizationv1alpha1.MissingRolePolicyAnnotation: "error"}
		defs[0].Spec.ClusterRoleBindings.ClusterRoleRefs = []string{"absent-" + name}
		Expect(k8sClient.Update(ctx, defs[0])).To(Succeed())
		Expect(run(defs[0]).RequeueAfter).To(Equal(RoleRefRequeueInterval))
	})

	It("forgets the wait when the old owner lost its reference", func() {
		stopListing(defs[0])
		Expect(k8sClient.Update(ctx, defs[0])).To(Succeed())
		r := newReconciler(k8sClient)
		_, err := reconcileWith(r, defs[0])
		Expect(err).NotTo(HaveOccurred())
		key := handoverKey(defs[0], name, "app")
		_, waiting := r.handovers.Load(key)
		Expect(waiting).To(BeTrue())
		sa, err := account()
		Expect(err).NotTo(HaveOccurred())
		sa.OwnerReferences = nil
		Expect(k8sClient.Update(ctx, sa)).To(Succeed())
		_, err = reconcileWith(r, defs[0])
		Expect(err).NotTo(HaveOccurred())
		_, waiting = r.handovers.Load(key)
		Expect(waiting).To(BeFalse())
	})

	It("shows the wait instead of an earlier failure in the status", func() {
		remove(defs[0])
		_, err := reconcileWith(newReconciler(interceptor.NewClient(k8sClient, interceptor.Funcs{
			Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
				return errors.New("no delete")
			},
		})), defs[0])
		Expect(err).To(HaveOccurred())
		expectWaiting(defs[0])
		condition := conditions.Get(defs[0], authorizationv1alpha1.DeleteCondition)
		Expect(condition.Status).To(Equal(metav1.ConditionTrue))
		Expect(condition.Message).To(ContainSubstring("waiting until another BindDefinition owns"))
	})
})
