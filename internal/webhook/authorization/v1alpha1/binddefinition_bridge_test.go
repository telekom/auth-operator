// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

func TestAuthorizeBeforeBindingValidation(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := authorizationv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := rbacv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	validator := &BindDefinitionValidator{Client: fake.NewClientBuilder().WithScheme(scheme).
		WithIndex(&authorizationv1alpha1.BindDefinition{}, authorizationv1alpha1.TargetNameField, func(obj client.Object) []string {
			return []string{obj.(*authorizationv1alpha1.BindDefinition).Spec.TargetName}
		}).
		WithIndex(&authorizationv1alpha1.RestrictedBindDefinition{}, authorizationv1alpha1.TargetNameField, func(obj client.Object) []string {
			return []string{obj.(*authorizationv1alpha1.RestrictedBindDefinition).Spec.TargetName}
		}).Build()}
	selector := []metav1.LabelSelector{{MatchLabels: map[string]string{authorizationv1alpha1.LabelKeyTenant: "team-a"}}}
	for _, tc := range []struct {
		name    string
		binding authorizationv1alpha1.NamespaceBinding
		valid   bool
	}{
		{"selector with ClusterRole", authorizationv1alpha1.NamespaceBinding{AuthorizeBeforeBinding: true, NamespaceSelector: selector, ClusterRoleRefs: []string{"reader"}}, true},
		{"selector with Role", authorizationv1alpha1.NamespaceBinding{AuthorizeBeforeBinding: true, NamespaceSelector: selector, RoleRefs: []string{"reader"}}, true},
		{"disabled with explicit namespace", authorizationv1alpha1.NamespaceBinding{Namespace: "team-a", RoleRefs: []string{"reader"}}, true},
		{"enabled with explicit namespace", authorizationv1alpha1.NamespaceBinding{AuthorizeBeforeBinding: true, Namespace: "team-a", RoleRefs: []string{"reader"}}, false},
		{"enabled with namespace and selector", authorizationv1alpha1.NamespaceBinding{AuthorizeBeforeBinding: true, Namespace: "team-a", NamespaceSelector: selector, RoleRefs: []string{"reader"}}, false},
		{"enabled without selector", authorizationv1alpha1.NamespaceBinding{AuthorizeBeforeBinding: true, ClusterRoleRefs: []string{"reader"}}, false},
		{"enabled without role refs", authorizationv1alpha1.NamespaceBinding{AuthorizeBeforeBinding: true, NamespaceSelector: selector}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validator.ValidateCreate(context.Background(), &authorizationv1alpha1.BindDefinition{
				ObjectMeta: metav1.ObjectMeta{Name: "bridge", Annotations: map[string]string{authorizationv1alpha1.MissingRolePolicyAnnotation: string(authorizationv1alpha1.MissingRolePolicyIgnore)}},
				Spec: authorizationv1alpha1.BindDefinitionSpec{
					TargetName:          "bridge",
					Subjects:            []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: "alice"}},
					ClusterRoleBindings: authorizationv1alpha1.ClusterBinding{ClusterRoleRefs: []string{"reader"}},
					RoleBindings:        []authorizationv1alpha1.NamespaceBinding{tc.binding},
				},
			})
			if tc.valid && err != nil {
				t.Fatalf("unexpected rejection: %v", err)
			}
			if !tc.valid && (err == nil || !strings.Contains(err.Error(), "spec.roleBindings[0].authorizeBeforeBinding")) {
				t.Fatalf("expected authorizeBeforeBinding validation error, got %v", err)
			}
		})
	}
}

func TestRestrictedBindDefinitionRejectsBridge(t *testing.T) {
	obj := &authorizationv1alpha1.RestrictedBindDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "restricted-bridge"},
		Spec: authorizationv1alpha1.RestrictedBindDefinitionSpec{
			RoleBindings: []authorizationv1alpha1.NamespaceBinding{{
				AuthorizeBeforeBinding: true,
				NamespaceSelector:      []metav1.LabelSelector{{MatchLabels: map[string]string{authorizationv1alpha1.LabelKeyTenant: "team-a"}}},
				ClusterRoleRefs:        []string{"reader"},
			}},
		},
	}
	err := (&RestrictedBindDefinitionValidator{}).validateRestrictedBindDefinitionSpec(context.Background(), obj)
	if err == nil || !strings.Contains(err.Error(), "spec.roleBindings[0].authorizeBeforeBinding") {
		t.Fatalf("expected restricted bridge validation error, got %v", err)
	}
}
