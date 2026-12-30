// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"testing"

	. "github.com/onsi/gomega"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/helpers"
)

// restoredMeta is the metadata that a Velero restore leaves on a generated object.
func restoredMeta(name, namespace, kind, owner string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:        name,
		Namespace:   namespace,
		Labels:      helpers.BuildResourceLabels(nil),
		Annotations: helpers.BuildResourceAnnotations(kind, owner),
	}
}

func TestLostOwnerRef(t *testing.T) {
	owner := &authorizationv1alpha1.BindDefinition{ObjectMeta: metav1.ObjectMeta{Name: "bd", UID: "bd-uid"}}
	for name, tc := range map[string]struct {
		change func(*metav1.ObjectMeta)
		want   bool
	}{
		"restored":                    {func(*metav1.ObjectMeta) {}, true},
		"generated for another name":  {func(m *metav1.ObjectMeta) { m.Annotations[helpers.SourceNameAnnotation] = "other" }, false},
		"generated for another kind":  {func(m *metav1.ObjectMeta) { m.Annotations[helpers.SourceKindAnnotation] = "RestrictedBindDefinition" }, false},
		"not managed by the operator": {func(m *metav1.ObjectMeta) { m.Labels = nil }, false},
		"no metadata":                 {func(m *metav1.ObjectMeta) { m.Labels, m.Annotations = nil, nil }, false},
		"has another owner": {func(m *metav1.ObjectMeta) {
			m.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "x", UID: "x"}}
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			rb := &rbacv1.RoleBinding{ObjectMeta: restoredMeta("rb", "ns", "BindDefinition", "bd")}
			tc.change(&rb.ObjectMeta)
			NewWithT(t).Expect(lostOwnerRef(rb, owner)).To(Equal(tc.want))
		})
	}
}

// A binding that comes back from a backup must not block its BindDefinition. The apply also
// replaces subjects that are out of date or were changed in the meantime.
func TestEnsureBindings_RestoredBindingIsOwnedAgain(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	s := runtime.NewScheme()
	g.Expect(authorizationv1alpha1.AddToScheme(s)).To(Succeed())
	g.Expect(rbacv1.AddToScheme(s)).To(Succeed())

	want := rbacv1.Subject{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "team"}
	bd := &authorizationv1alpha1.BindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "bd", UID: "bd-uid"},
		Spec: authorizationv1alpha1.BindDefinitionSpec{
			TargetName:          "target",
			Subjects:            []rbacv1.Subject{want},
			ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{ClusterRoleRefs: []string{"edit"}},
		},
	}
	name := helpers.BuildBindingName("target", "edit")
	roleRef := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "edit"}
	old := []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "somebody-else"}}
	rb := &rbacv1.RoleBinding{ObjectMeta: restoredMeta(name, "ns", "BindDefinition", "bd"), RoleRef: roleRef, Subjects: old}
	crb := &rbacv1.ClusterRoleBinding{ObjectMeta: restoredMeta(name, "", "BindDefinition", "bd"), RoleRef: roleRef, Subjects: old}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(bd, rb, crb).Build()
	recorder := events.NewFakeRecorder(10)
	r := &BindDefinitionReconciler{client: c, scheme: s, recorder: recorder}

	g.Expect(r.ensureSingleRoleBinding(ctx, bd, "ns", "edit", "ClusterRole")).To(Succeed())
	g.Expect(r.ensureClusterRoleBindings(ctx, bd)).To(Succeed())

	g.Expect(c.Get(ctx, client.ObjectKeyFromObject(rb), rb)).To(Succeed())
	g.Expect(hasControllerOwnerRef(rb, bd)).To(BeTrue())
	g.Expect(rb.Subjects).To(ConsistOf(want))
	g.Expect(c.Get(ctx, client.ObjectKeyFromObject(crb), crb)).To(Succeed())
	g.Expect(hasControllerOwnerRef(crb, bd)).To(BeTrue())
	g.Expect(crb.Subjects).To(ConsistOf(want))
	g.Expect(recorder.Events).To(BeEmpty())
}

func TestOwnershipChecks_AcceptRestoredObjects(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	s := runtime.NewScheme()
	g.Expect(authorizationv1alpha1.AddToScheme(s)).To(Succeed())
	g.Expect(rbacv1.AddToScheme(s)).To(Succeed())
	recorder := events.NewFakeRecorder(10)

	rd := &authorizationv1alpha1.RoleDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "rd", UID: "rd-uid"},
		Spec:       authorizationv1alpha1.RoleDefinitionSpec{TargetRole: authorizationv1alpha1.DefinitionClusterRole, TargetName: "role"},
	}
	rrd := &authorizationv1alpha1.RestrictedRoleDefinition{ObjectMeta: metav1.ObjectMeta{Name: "rrd", UID: "rrd-uid"}}
	rbd := &authorizationv1alpha1.RestrictedBindDefinition{ObjectMeta: metav1.ObjectMeta{Name: "rbd", UID: "rbd-uid"}}
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(
		&rbacv1.ClusterRole{ObjectMeta: restoredMeta("role", "", "RoleDefinition", "rd")},
		&rbacv1.Role{ObjectMeta: restoredMeta("restricted", "ns", "RestrictedRoleDefinition", "rrd")},
		&rbacv1.RoleBinding{ObjectMeta: restoredMeta("restricted", "ns", "RestrictedBindDefinition", "rbd")},
	).Build()

	r := &RoleDefinitionReconciler{client: c, scheme: s, recorder: recorder}
	g.Expect(r.checkRoleOwnership(ctx, rd)).To(Succeed())
	g.Expect(checkRestrictedRoleOwnership(ctx, c, recorder, rrd, authorizationv1alpha1.DefinitionNamespacedRole, "restricted", "ns")).To(Succeed())
	g.Expect(checkRestrictedBindingOwnership(ctx, c, recorder, rbd, "RoleBinding", "restricted", "ns")).To(Succeed())
	g.Expect(recorder.Events).To(BeEmpty())
}
