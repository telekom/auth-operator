// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"strings"
	"testing"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

func TestValidateRestrictedRoleDefinitionTargetFields(t *testing.T) {
	tests := []struct {
		name    string
		rrd     *authorizationv1alpha1.RestrictedRoleDefinition
		wantErr string
	}{
		{
			name: "reject missing target fields",
			rrd: &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{},
			},
			wantErr: "targetRole is required",
		},
		{
			name: "reject invalid targetRole",
			rrd: &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole: "InvalidRole",
					TargetName: "tenant-role",
				},
			},
			wantErr: "supported values: \"ClusterRole\", \"Role\"",
		},
		{
			name: "reject invalid targetNamespace",
			rrd: &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName:      "tenant-role",
					TargetNamespace: "Bad/Name",
				},
			},
			wantErr: "spec.targetNamespace",
		},
		{
			name: "reject Role without targetNamespace",
			rrd: &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole: authorizationv1alpha1.DefinitionNamespacedRole,
					TargetName: "tenant-role",
				},
			},
			wantErr: "targetNamespace is required when targetRole is 'Role'",
		},
		{
			name: "reject ClusterRole with targetNamespace",
			rrd: &authorizationv1alpha1.RestrictedRoleDefinition{
				Spec: authorizationv1alpha1.RestrictedRoleDefinitionSpec{
					TargetRole:      authorizationv1alpha1.DefinitionClusterRole,
					TargetName:      "tenant-role",
					TargetNamespace: "tenant-a",
				},
			},
			wantErr: "targetNamespace must be empty when targetRole is 'ClusterRole'",
		},
	}

	validator := &RestrictedRoleDefinitionValidator{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validator.validateRestrictedRoleDefinitionSpec(context.Background(), tt.rrd)
			if err == nil {
				t.Fatalf("expected error containing %q", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}
