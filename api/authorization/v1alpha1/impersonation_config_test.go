// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"testing"
)

func TestImpersonationConfigEffectiveUsername(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		ic   *ImpersonationConfig
		want string
	}{
		{name: "nil config", ic: nil, want: ""},
		{name: "empty config", ic: &ImpersonationConfig{}, want: ""},
		{
			name: "serviceAccountRef renders the full username",
			ic:   &ImpersonationConfig{ServiceAccountRef: &SARef{Namespace: "team-a", Name: "applier"}},
			want: "system:serviceaccount:team-a:applier",
		},
		{
			name: "serviceAccountRef missing namespace falls through to userName",
			ic:   &ImpersonationConfig{ServiceAccountRef: &SARef{Name: "applier"}, UserName: "jane"},
			want: "jane",
		},
		{
			name: "raw userName",
			ic:   &ImpersonationConfig{UserName: "jane@example.com"},
			want: "jane@example.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.ic.EffectiveUsername(); got != tt.want {
				t.Errorf("EffectiveUsername() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestImpersonationConfigSelectedMode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		ic   *ImpersonationConfig
		want ImpersonationMode
	}{
		{name: "nil config selects nothing", ic: nil, want: ""},
		{name: "no identity selects nothing", ic: &ImpersonationConfig{}, want: ""},
		{
			name: "bare ServiceAccount username selects the serviceaccount mode",
			ic:   &ImpersonationConfig{ServiceAccountRef: &SARef{Namespace: "team-a", Name: "applier"}},
			want: ImpersonationModeServiceAccount,
		},
		{
			// The KEP trap: adding a UID header makes onlyUsernameSet() false, so the
			// apiserver skips the serviceaccount mode and falls through to legacy.
			name: "ServiceAccount username plus UID falls back to legacy",
			ic: &ImpersonationConfig{
				ServiceAccountRef: &SARef{Namespace: "team-a", Name: "applier"},
				UID:               "uid-1",
			},
			want: "",
		},
		{
			name: "ServiceAccount username plus groups falls back to legacy",
			ic: &ImpersonationConfig{
				ServiceAccountRef: &SARef{Namespace: "team-a", Name: "applier"},
				Groups:            []string{"dev"},
			},
			want: "",
		},
		{
			name: "ServiceAccount username plus extra falls back to legacy",
			ic: &ImpersonationConfig{
				ServiceAccountRef: &SARef{Namespace: "team-a", Name: "applier"},
				Extra:             []ImpersonationExtra{{Key: "example.com/a", Values: []string{"1"}}},
			},
			want: "",
		},
		{
			name: "bare node username selects the arbitrary-node mode",
			ic:   &ImpersonationConfig{UserName: "system:node:worker-1"},
			want: ImpersonationModeArbitraryNode,
		},
		{
			name: "node username plus groups falls back to legacy",
			ic:   &ImpersonationConfig{UserName: "system:node:worker-1", Groups: []string{"system:nodes"}},
			want: "",
		},
		{
			name: "generic username selects the user-info mode",
			ic:   &ImpersonationConfig{UserName: "jane@example.com"},
			want: ImpersonationModeUserInfo,
		},
		{
			name: "generic username with uid, groups and extra still selects user-info",
			ic: &ImpersonationConfig{
				UserName: "jane@example.com",
				UID:      "uid-1",
				Groups:   []string{"dev"},
				Extra:    []ImpersonationExtra{{Key: "example.com/a", Values: []string{"1"}}},
			},
			want: ImpersonationModeUserInfo,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.ic.SelectedMode(); got != tt.want {
				t.Errorf("SelectedMode() = %q, want %q", got, tt.want)
			}
		})
	}
}
