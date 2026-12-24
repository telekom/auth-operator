//go:build e2e

// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package e2e

import "testing"

func TestImageReferenceParsingWithRegistryPort(t *testing.T) {
	originalImage := projectImage
	projectImage = "localhost:5000/auth-operator:e2e-test"
	t.Cleanup(func() {
		projectImage = originalImage
	})

	if got, want := getImageRepo(), "localhost:5000/auth-operator"; got != want {
		t.Errorf("getImageRepo() = %q, want %q", got, want)
	}
	if got, want := getImageTag(), "e2e-test"; got != want {
		t.Errorf("getImageTag() = %q, want %q", got, want)
	}
}
