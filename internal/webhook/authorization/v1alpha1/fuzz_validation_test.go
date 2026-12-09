// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"encoding/json"
	"testing"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

const maxFuzzInputBytes = 64 * 1024

func skipLargeFuzzInput(t *testing.T, data []byte) {
	t.Helper()
	if len(data) > maxFuzzInputBytes {
		t.Skip("fuzz input is too large for smoke runs")
	}
}

func FuzzRoleDefinitionSpecValidation(f *testing.F) {
	for _, seed := range []string{
		`{"metadata":{"name":"team-reader"},"spec":{"targetRole":"ClusterRole","targetName":"team-reader","scopeNamespaced":false}}`,
		`{"metadata":{"name":"tenant-reader"},"spec":{"targetRole":"Role","targetName":"tenant-reader","targetNamespace":"default","scopeNamespaced":true}}`,
		`{"metadata":{"name":"bad-version"},"spec":{"targetRole":"ClusterRole","targetName":"bad-version","restrictedApis":[{"name":"apps","versions":[{"groupVersion":"apps/notv1","version":"notv1"}]}]}}`,
		`{"metadata":{"name":"aggregate"},"spec":{"targetRole":"ClusterRole","targetName":"aggregate","aggregateFrom":{"clusterRoleSelectors":[{"matchLabels":{"t-caas.telekom.com/rbac-fragment":"true","t-caas.telekom.com/aggregate-scope":"team"}}]}}}`,
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		skipLargeFuzzInput(t, data)

		var roleDefinition authorizationv1alpha1.RoleDefinition
		if err := json.Unmarshal(data, &roleDefinition); err != nil {
			return
		}
		_ = validateRoleDefinitionSpec(&roleDefinition)
	})
}

func FuzzWebhookAuthorizerValidation(f *testing.F) {
	for _, seed := range []string{
		`{"metadata":{"name":"allow-pods"},"spec":{"resourceRules":[{"verbs":["get"],"apiGroups":[""],"resources":["pods"]}],"allowedPrincipals":[{"user":"alice"}]}}`,
		`{"metadata":{"name":"deny-healthz"},"spec":{"nonResourceRules":[{"verbs":["get"],"nonResourceURLs":["/healthz"]}],"deniedPrincipals":[{"groups":["blocked"]}]}}`,
		`{"metadata":{"name":"selector"},"spec":{"namespaceSelector":{"matchLabels":{"environment":"prod"}},"resourceRules":[{"verbs":["list"],"apiGroups":["apps"],"resources":["deployments"]}],"allowedPrincipals":[{"namespace":"default"}]}}`,
		`{"metadata":{"name":"invalid-rule"},"spec":{"resourceRules":[{"apiGroups":[""],"resources":["pods"]}],"allowedPrincipals":[{"user":"alice"}],"deniedPrincipals":[{"user":"alice"}]}}`,
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		skipLargeFuzzInput(t, data)

		var webhookAuthorizer authorizationv1alpha1.WebhookAuthorizer
		if err := json.Unmarshal(data, &webhookAuthorizer); err != nil {
			return
		}
		_, _ = ValidateWebhookAuthorizer(&webhookAuthorizer)
	})
}
