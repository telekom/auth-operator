// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"encoding/json"
	"testing"
)

const maxFuzzInputBytes = 64 * 1024

func skipLargeFuzzInput(t *testing.T, data []byte) {
	t.Helper()
	if len(data) > maxFuzzInputBytes {
		t.Skip("fuzz input is too large for smoke runs")
	}
}

func FuzzBindDefinitionSpecUnmarshal(f *testing.F) {
	for _, seed := range []string{
		`null`,
		`{}`,
		`{"targetName":"team-access","subjects":[{"kind":"Group","apiGroup":"rbac.authorization.k8s.io","name":"team-a"}],"roleBindings":{"clusterRoleRefs":["view"],"namespace":"default"}}`,
		`{"targetName":"team-access","subjects":[{"kind":"ServiceAccount","name":"robot","namespace":"default"}],"roleBindings":[{"roleRefs":["editor"],"namespace":"default"}]}`,
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		skipLargeFuzzInput(t, data)

		var spec BindDefinitionSpec
		if err := json.Unmarshal(data, &spec); err != nil {
			return
		}
		if _, err := json.Marshal(&spec); err != nil {
			t.Fatalf("marshal unmarshaled BindDefinitionSpec: %v", err)
		}
	})
}
