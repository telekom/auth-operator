// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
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
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/helpers"
	pkgssa "github.com/telekom/auth-operator/pkg/ssa"
)

var _ = Describe("Owner references of generated RBAC", func() {
	ctx := context.Background()

	// The user may write RBAC but has no right on */finalizers of the owner. The API server
	// then only accepts owner references that do not set blockOwnerDeletion, the same check
	// that fails while the API server does not know a new CRD yet.
	It("needs no owner lookup by the API server and updates objects of earlier releases", func() {
		name := fmt.Sprintf("owner-ref-%d", time.Now().UnixNano())
		ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
		Expect(k8sClient.Create(ctx, ns)).To(Succeed())
		writer := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name + "-writer"}, Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{rbacv1.GroupName},
			Resources: []string{"clusterroles", "clusterrolebindings", "rolebindings"},
			Verbs:     []string{"get", "list", "create", "patch", "update", "delete", "bind", "escalate"},
		}}}
		Expect(k8sClient.Create(ctx, writer)).To(Succeed())
		grant := &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: writer.Name},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: writer.Name},
			Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: rbacv1.UserKind, Name: writer.Name}},
		}
		Expect(k8sClient.Create(ctx, grant)).To(Succeed())

		bd := migrationObject("BindDefinition", name).(*authorizationv1alpha1.BindDefinition)
		bd.Spec.RoleBindings = []authorizationv1alpha1.NamespaceBinding{{Namespace: name, ClusterRoleRefs: []string{"migration-role"}}}
		rd := migrationObject("RoleDefinition", name).(*authorizationv1alpha1.RoleDefinition)
		Expect(k8sClient.Create(ctx, bd)).To(Succeed())
		Expect(k8sClient.Create(ctx, rd)).To(Succeed())
		bindingName := helpers.BuildBindingName(name, "migration-role")
		crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: bindingName}}
		rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: bindingName, Namespace: name}}
		role := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}}
		DeferCleanup(func() {
			for _, obj := range []client.Object{crb, rb, role, bd, rd, grant, writer, ns} {
				Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, obj))).To(Succeed())
			}
		})

		user, err := testEnv.AddUser(envtest.User{Name: writer.Name, Groups: []string{"system:authenticated"}}, nil)
		Expect(err).NotTo(HaveOccurred())
		c, err := client.New(user.Config(), client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())

		subjects := bd.Spec.Subjects
		roleRef := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "migration-role"}
		// applyOld writes the objects the way earlier releases did.
		applyOld := func(c client.Client) []error {
			_, crbErr := pkgssa.PatchApplyClusterRoleBinding(ctx, c, pkgssa.ClusterRoleBindingWithSubjectsAndRoleRef(
				bindingName, helpers.BuildResourceLabels(nil), subjects, roleRef,
			).WithOwnerReferences(ownerRefForBindDefinition(bd).WithBlockOwnerDeletion(true)), client.ForceOwnership)
			_, rbErr := pkgssa.PatchApplyRoleBinding(ctx, c, pkgssa.RoleBindingWithSubjectsAndRoleRef(
				bindingName, name, helpers.BuildResourceLabels(nil), subjects, roleRef,
			).WithOwnerReferences(ownerRefForBindDefinition(bd).WithBlockOwnerDeletion(true)), client.ForceOwnership)
			_, roleErr := pkgssa.PatchApplyClusterRole(ctx, c, pkgssa.ClusterRoleWithLabelsAndRules(
				name, helpers.BuildResourceLabels(nil), nil,
			).WithOwnerReferences(ownerRefForRoleDefinition(rd).WithBlockOwnerDeletion(true)), client.ForceOwnership)
			return []error{crbErr, rbErr, roleErr}
		}
		// The RBAC grant reaches the authorizer cache with a delay.
		Eventually(func() error { return c.List(ctx, &rbacv1.ClusterRoleBindingList{}) }).Should(Succeed())
		for _, applyErr := range applyOld(c) {
			Expect(apierrors.IsForbidden(applyErr)).To(BeTrue(), "%v", applyErr)
			Expect(applyErr).To(MatchError(ContainSubstring("blockOwnerDeletion")))
		}

		By("creating the objects without the right on the finalizers of the owner")
		binder := &BindDefinitionReconciler{client: c, recorder: events.NewFakeRecorder(100)}
		roles := &RoleDefinitionReconciler{client: c, recorder: events.NewFakeRecorder(100)}
		ensure := func() {
			GinkgoHelper()
			Expect(binder.ensureClusterRoleBindings(ctx, bd)).To(Succeed())
			Expect(binder.ensureRoleBindings(ctx, bd, [][]corev1.Namespace{{*ns}})).To(Succeed())
			Expect(roles.ensureRole(ctx, rd, nil)).To(Succeed())
		}
		expectOwner := func(blocks bool) {
			GinkgoHelper()
			for _, obj := range []client.Object{crb, rb, role} {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
				Expect(obj.GetOwnerReferences()).To(HaveLen(1))
				Expect(obj.GetOwnerReferences()[0].Controller).To(Equal(ptr.To(true)))
				Expect(obj.GetOwnerReferences()[0].BlockOwnerDeletion).To(Equal(ptr.To(blocks)))
			}
		}
		ensure()
		expectOwner(false)

		By("changing objects that an earlier release wrote")
		for _, applyErr := range applyOld(k8sClient) {
			Expect(applyErr).NotTo(HaveOccurred())
		}
		expectOwner(true)
		ensure()
		expectOwner(false)
	})
})
