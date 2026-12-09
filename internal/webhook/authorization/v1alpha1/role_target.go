// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"

// maxVersionLength is the upper bound for API version strings (e.g. "v1beta2").
// Shared by RoleDefinition and RestrictedRoleDefinition validation.
const maxVersionLength = 20

// roleTargetCollision reports whether two role targets collide after the caller
// has already matched candidates by spec.targetName. ClusterRole targets always
// collide (cluster-scoped names are unique); Role targets only collide when
// targetNamespace also matches.
func roleTargetCollision(targetRole, targetNamespace, existingRole, existingNamespace string) bool {
	if targetRole != existingRole {
		return false
	}

	if targetRole == authorizationv1alpha1.DefinitionClusterRole {
		return true
	}

	return targetNamespace == existingNamespace
}
