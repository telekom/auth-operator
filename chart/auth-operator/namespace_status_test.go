// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package authoperator_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

func TestNamespaceStatusConcurrencySchemaDefault(t *testing.T) {
	raw, err := os.ReadFile("values.schema.json")
	if err != nil {
		t.Fatalf("read values schema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatalf("parse values schema: %v", err)
	}

	prop := nestedMap(t, schema, "properties", "controller", "properties", "namespaceStatusConcurrency")
	if got, ok := prop["default"].(float64); !ok || got != 1 {
		t.Fatalf("controller.namespaceStatusConcurrency default = %v, want 1", prop["default"])
	}
	if got, ok := prop["minimum"].(float64); !ok || got != 0 {
		t.Fatalf("controller.namespaceStatusConcurrency minimum = %v, want 0", prop["minimum"])
	}
}

func TestControllerDeploymentNamespaceStatusConcurrencyRendering(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skipf("helm not installed: %v", err)
	}

	assertContains(t, helmTemplate(t), "--namespacestatus-concurrency=1")
	assertContains(t, helmTemplate(t, "--set", "controller.namespaceStatusConcurrency=0"), "--namespacestatus-concurrency=0")
	assertHelmTemplateFails(t, "minimum", "--set", "controller.namespaceStatusConcurrency=-1")
}
