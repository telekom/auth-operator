// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/validation/field"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

func TestValidateImpersonationConfig(t *testing.T) {
	t.Parallel()

	fldPath := field.NewPath("spec", "impersonation")

	tests := []struct {
		name         string
		ic           *authorizationv1alpha1.ImpersonationConfig
		wantErrs     int
		wantContains string
	}{
		{name: "nil config is valid", ic: nil},
		{name: "disabled empty config is valid", ic: &authorizationv1alpha1.ImpersonationConfig{}},
		{
			name: "enabled with a serviceAccountRef is valid (existing behaviour preserved)",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:           true,
				ServiceAccountRef: &authorizationv1alpha1.SARef{Namespace: "team-a", Name: "applier"},
			},
		},
		{
			name:         "enabled without any identity is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Enabled: true},
			wantErrs:     1,
			wantContains: "exactly one of serviceAccountRef or userName is required",
		},
		{
			name: "enabled serviceAccountRef missing name and namespace",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:           true,
				ServiceAccountRef: &authorizationv1alpha1.SARef{},
			},
			wantErrs:     2,
			wantContains: "name is required when impersonation is enabled",
		},
		// The header-mixing trap. All three variants must be rejected.
		{
			name: "serviceAccountRef plus uid is rejected",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:           true,
				ServiceAccountRef: &authorizationv1alpha1.SARef{Namespace: "team-a", Name: "applier"},
				UID:               "uid-1",
			},
			wantErrs:     1,
			wantContains: "silently fall back to legacy impersonation",
		},
		{
			name: "serviceAccountRef plus groups is rejected",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:           true,
				ServiceAccountRef: &authorizationv1alpha1.SARef{Namespace: "team-a", Name: "applier"},
				Groups:            []string{"dev"},
			},
			wantErrs:     1,
			wantContains: "silently fall back to legacy impersonation",
		},
		{
			name: "serviceAccountRef plus extra is rejected",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:           true,
				ServiceAccountRef: &authorizationv1alpha1.SARef{Namespace: "team-a", Name: "applier"},
				Extra:             []authorizationv1alpha1.ImpersonationExtra{{Key: "example.com/a", Values: []string{"1"}}},
			},
			wantErrs:     1,
			wantContains: "silently fall back to legacy impersonation",
		},
		{
			name: "serviceAccountRef plus all three is rejected three times",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:           true,
				ServiceAccountRef: &authorizationv1alpha1.SARef{Namespace: "team-a", Name: "applier"},
				UID:               "uid-1",
				Groups:            []string{"dev"},
				Extra:             []authorizationv1alpha1.ImpersonationExtra{{Key: "example.com/a", Values: []string{"1"}}},
			},
			wantErrs:     3,
			wantContains: "silently fall back to legacy impersonation",
		},
		{
			name: "serviceAccountRef plus userName is rejected",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:           true,
				ServiceAccountRef: &authorizationv1alpha1.SARef{Namespace: "team-a", Name: "applier"},
				UserName:          "jane",
			},
			wantErrs:     1,
			wantContains: "mutually exclusive",
		},
		{
			name:         "uid without a userName is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{UID: "uid-1"},
			wantErrs:     1,
			wantContains: "userName is required when uid is set",
		},
		{
			name:         "groups without a userName is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Groups: []string{"dev"}},
			wantErrs:     1,
			wantContains: "userName is required when groups are set",
		},
		{
			name:         "extra without a userName is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Extra: []authorizationv1alpha1.ImpersonationExtra{{Key: "example.com/a", Values: []string{"1"}}}},
			wantErrs:     1,
			wantContains: "userName is required when extra is set",
		},
		{
			name:         "node username as an apply identity is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "system:node:worker-1"},
			wantErrs:     1,
			wantContains: "node usernames",
		},
		{
			name:         "ServiceAccount spelled as a raw userName is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "system:serviceaccount:team-a:applier"},
			wantErrs:     1,
			wantContains: "use serviceAccountRef",
		},
		{
			name:         "system:masters group is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "jane", Groups: []string{authorizationv1alpha1.SystemMastersGroup}},
			wantErrs:     1,
			wantContains: "system:masters",
		},
		{
			name:         "empty group is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "jane", Groups: []string{""}},
			wantErrs:     1,
			wantContains: "empty string group",
		},
		// Extra key validation mirrors the apiserver's validateExtra().
		{
			name:         "empty extra key is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "jane", Extra: []authorizationv1alpha1.ImpersonationExtra{{Key: "", Values: []string{"v"}}}},
			wantErrs:     1,
			wantContains: "empty string key in extra",
		},
		{
			name:         "non-lowercase extra key is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "jane", Extra: []authorizationv1alpha1.ImpersonationExtra{{Key: "Example.com/a", Values: []string{"v"}}}},
			wantErrs:     1,
			wantContains: "non-lowercase key in extra",
		},
		{
			name:     "extra key that is not domain-prefixed is rejected",
			ic:       &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "jane", Extra: []authorizationv1alpha1.ImpersonationExtra{{Key: "notadomain", Values: []string{"v"}}}},
			wantErrs: 1,
		},
		{
			name:         "empty extra values slice is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "jane", Extra: []authorizationv1alpha1.ImpersonationExtra{{Key: "example.com/a"}}},
			wantErrs:     1,
			wantContains: "empty values in extra",
		},
		{
			name:         "empty-string extra value is rejected",
			ic:           &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "jane", Extra: []authorizationv1alpha1.ImpersonationExtra{{Key: "example.com/a", Values: []string{""}}}},
			wantErrs:     1,
			wantContains: "empty string value in extra",
		},
		{
			name: "duplicate extra keys are rejected",
			ic: &authorizationv1alpha1.ImpersonationConfig{Enabled: true, UserName: "jane", Extra: []authorizationv1alpha1.ImpersonationExtra{
				{Key: "example.com/a", Values: []string{"1"}},
				{Key: "example.com/a", Values: []string{"2"}},
			}},
			wantErrs:     1,
			wantContains: "Duplicate value",
		},
		{
			name: "valid full user-info identity",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:  true,
				UserName: "jane@example.com",
				UID:      "uid-1",
				Groups:   []string{"dev", "ops"},
				Extra:    []authorizationv1alpha1.ImpersonationExtra{{Key: "example.com/scopes", Values: []string{"read", "write"}}},
				Mode:     authorizationv1alpha1.ImpersonationModeUserInfo,
			},
		},
		// The declared mode must match what the apiserver will actually pick.
		{
			name: "declared mode mismatch is rejected",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:           true,
				ServiceAccountRef: &authorizationv1alpha1.SARef{Namespace: "team-a", Name: "applier"},
				Mode:              authorizationv1alpha1.ImpersonationModeUserInfo,
			},
			wantErrs:     1,
			wantContains: `selects mode "serviceaccount", not "user-info"`,
		},
		{
			name: "declared mode matching the serviceaccount identity is accepted",
			ic: &authorizationv1alpha1.ImpersonationConfig{
				Enabled:           true,
				ServiceAccountRef: &authorizationv1alpha1.SARef{Namespace: "team-a", Name: "applier"},
				Mode:              authorizationv1alpha1.ImpersonationModeServiceAccount,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			errs := validateImpersonationConfig(tt.ic, fldPath)
			if len(errs) != tt.wantErrs {
				t.Fatalf("got %d errors, want %d: %v", len(errs), tt.wantErrs, errs)
			}
			if tt.wantContains == "" {
				return
			}
			if !strings.Contains(errs.ToAggregate().Error(), tt.wantContains) {
				t.Errorf("errors %q do not contain %q", errs.ToAggregate().Error(), tt.wantContains)
			}
		})
	}
}

func TestValidateConstrainedImpersonationLimits(t *testing.T) {
	t.Parallel()

	fldPath := field.NewPath("spec", "roleLimits", "constrainedImpersonation")

	tests := []struct {
		name         string
		limits       *authorizationv1alpha1.ConstrainedImpersonationLimits
		wantErrs     int
		wantContains string
	}{
		{name: "nil limits are valid", limits: nil},
		{name: "allowed with no further limits is valid", limits: &authorizationv1alpha1.ConstrainedImpersonationLimits{Allowed: true}},
		{
			name: "valid full limits",
			limits: &authorizationv1alpha1.ConstrainedImpersonationLimits{
				Allowed:                  true,
				AllowedModes:             []authorizationv1alpha1.ImpersonationMode{authorizationv1alpha1.ImpersonationModeUserInfo},
				AllowedIdentityResources: []authorizationv1alpha1.ImpersonationIdentityResource{authorizationv1alpha1.ImpersonationResourceUsers},
				ForbiddenActionVerbs:     []string{"delete"},
				ForbidLegacyFallback:     true,
			},
		},
		{
			name:         "unknown mode",
			limits:       &authorizationv1alpha1.ConstrainedImpersonationLimits{Allowed: true, AllowedModes: []authorizationv1alpha1.ImpersonationMode{"bogus"}},
			wantErrs:     1,
			wantContains: "Unsupported value",
		},
		{
			name:         "unknown identity resource",
			limits:       &authorizationv1alpha1.ConstrainedImpersonationLimits{Allowed: true, AllowedIdentityResources: []authorizationv1alpha1.ImpersonationIdentityResource{"bogus"}},
			wantErrs:     1,
			wantContains: "Unsupported value",
		},
		{
			name:         "pre-encoded forbidden action verb is rejected",
			limits:       &authorizationv1alpha1.ConstrainedImpersonationLimits{Allowed: true, ForbiddenActionVerbs: []string{"impersonate-on:user-info:list"}},
			wantErrs:     1,
			wantContains: "must be the bare underlying verb",
		},
		{
			name:         "allowedModes with allowed=false is contradictory",
			limits:       &authorizationv1alpha1.ConstrainedImpersonationLimits{Allowed: false, AllowedModes: []authorizationv1alpha1.ImpersonationMode{authorizationv1alpha1.ImpersonationModeUserInfo}},
			wantErrs:     1,
			wantContains: "have no effect while allowed is false",
		},
		{
			name: "empty forbidden prefix in identityNameLimits is rejected",
			limits: &authorizationv1alpha1.ConstrainedImpersonationLimits{
				Allowed:            true,
				IdentityNameLimits: &authorizationv1alpha1.NameMatchLimits{ForbiddenPrefixes: []string{""}},
			},
			wantErrs:     1,
			wantContains: "must not be empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			errs := validateConstrainedImpersonationLimits(tt.limits, fldPath)
			if len(errs) != tt.wantErrs {
				t.Fatalf("got %d errors, want %d: %v", len(errs), tt.wantErrs, errs)
			}
			if tt.wantContains == "" {
				return
			}
			if !strings.Contains(errs.ToAggregate().Error(), tt.wantContains) {
				t.Errorf("errors %q do not contain %q", errs.ToAggregate().Error(), tt.wantContains)
			}
		})
	}
}
