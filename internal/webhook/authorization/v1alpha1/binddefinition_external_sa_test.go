// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

func TestValidateExternalServiceAccountRefs(t *testing.T) {
	kind := schema.GroupKind{Group: authorizationv1alpha1.GroupVersion.Group, Kind: authorizationv1alpha1.BindDefinitionKind}
	base := authorizationv1alpha1.BindDefinitionSpec{
		Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: "controller", Namespace: "system"}},
	}

	tests := []struct {
		name      string
		refs      []authorizationv1alpha1.SARef
		wantErr   bool
		errSubstr string
	}{
		{
			name: "valid reference",
			refs: []authorizationv1alpha1.SARef{{Name: "controller", Namespace: "system"}},
		},
		{
			name:      "namespace required",
			refs:      []authorizationv1alpha1.SARef{{Name: "controller"}},
			wantErr:   true,
			errSubstr: "namespace is required",
		},
		{
			name:      "name required",
			refs:      []authorizationv1alpha1.SARef{{Namespace: "system"}},
			wantErr:   true,
			errSubstr: "name is required",
		},
		{
			name:      "duplicate reference",
			refs:      []authorizationv1alpha1.SARef{{Name: "controller", Namespace: "system"}, {Name: "controller", Namespace: "system"}},
			wantErr:   true,
			errSubstr: "Duplicate value",
		},
		{
			name:      "subject is required",
			refs:      []authorizationv1alpha1.SARef{{Name: "other", Namespace: "system"}},
			wantErr:   true,
			errSubstr: "must reference a ServiceAccount listed in spec.subjects",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := base
			spec.ExternalServiceAccountRefs = tt.refs
			err := validateExternalServiceAccountRefs(kind, "test", spec)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected validation error")
				}
				if tt.errSubstr != "" && !strings.Contains(err.Error(), tt.errSubstr) {
					t.Fatalf("expected error containing %q, got %v", tt.errSubstr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}
}
