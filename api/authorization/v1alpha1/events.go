// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

// Event reason constants for Kubernetes events emitted by the auth-operator controllers.
// These follow the convention of using PascalCase for event reasons.
// See: https://github.com/kubernetes/community/blob/master/contributors/devel/sig-instrumentation/events.md
const (
	// EventReasonFinalizer indicates a finalizer operation.
	EventReasonFinalizer = "Finalizer"

	// EventReasonFinalizerRemoved indicates a finalizer was removed.
	EventReasonFinalizerRemoved = "FinalizerRemoved"

	// EventReasonCreate indicates a resource was created.
	EventReasonCreate = "Create"

	// EventReasonCreation indicates a resource creation event (alias for Create).
	EventReasonCreation = EventReasonCreate

	// EventReasonUpdate indicates a resource was updated.
	EventReasonUpdate = "Update"

	// EventReasonDeletion indicates a resource deletion operation.
	EventReasonDeletion = "Deletion"

	// EventReasonDeletionPending indicates deletion is waiting for dependent resources.
	EventReasonDeletionPending = "DeletionPending"

	// EventReasonOwnership indicates an ownership-related event (e.g., missing owner reference).
	EventReasonOwnership = "Ownership"

	// EventReasonRoleRefNotFound indicates a referenced role was not found.
	EventReasonRoleRefNotFound = "RoleRefNotFound"

	// EventReasonTargetNamespaceNotFound indicates an explicit target namespace was not found.
	EventReasonTargetNamespaceNotFound = "TargetNamespaceNotFound"

	// EventReasonServiceAccountPreExisting indicates a ServiceAccount already exists
	// and is not owned by any BindDefinition, so it will not be adopted.
	EventReasonServiceAccountPreExisting = "ServiceAccountPreExisting"

	// EventReasonServiceAccountShared indicates a ServiceAccount is shared between
	// multiple BindDefinitions (co-owned via non-controller ownerRefs).
	EventReasonServiceAccountShared = "ServiceAccountShared"

	// EventReasonServiceAccountSkipped indicates a ServiceAccount subject was skipped
	// and not bound.
	EventReasonServiceAccountSkipped = "ServiceAccountSkipped"

	// EventReasonServiceAccountRetained indicates a ServiceAccount was not deleted
	// because other BindDefinitions still reference it, or that it is kept for a limited
	// time until another BindDefinition owns it.
	EventReasonServiceAccountRetained = "ServiceAccountRetained"

	// EventReasonServiceAccountOwnershipTransferred indicates auth-operator
	// relinquished a generated ServiceAccount after an external SSA takeover.
	EventReasonServiceAccountOwnershipTransferred = "ServiceAccountOwnershipTransferred"

	// EventReasonReconciled indicates a resource was successfully reconciled.
	EventReasonReconciled = "Reconciled"

	// EventReasonExternalSATracked indicates a BindDefinition now references
	// an external (pre-existing) ServiceAccount.
	EventReasonExternalSATracked = "ExternalSATracked"

	// EventReasonExternalSAUntracked indicates a BindDefinition no longer references
	// an external (pre-existing) ServiceAccount.
	EventReasonExternalSAUntracked = "ExternalSAUntracked"

	// EventReasonPolicyViolation indicates a policy violation was detected.
	EventReasonPolicyViolation = "PolicyViolation"

	// EventReasonPolicyCompliance indicates all policy checks passed.
	EventReasonPolicyCompliance = "PolicyCompliance"

	// EventReasonPolicyNotFound indicates the referenced RBACPolicy was not found.
	EventReasonPolicyNotFound = "PolicyNotFound"

	// EventReasonDeprovisioned indicates resources were deprovisioned due to policy violation.
	EventReasonDeprovisioned = "Deprovisioned"
)

// Event action constants for the events.k8s.io/v1 API.
// These describe the controller action that generated the event.
const (
	// EventActionReconcile indicates a reconciliation action.
	EventActionReconcile = "Reconcile"

	// EventActionCreate indicates a resource creation action.
	//
	// Deprecated: use EventActionCreateResource.
	EventActionCreate = "CreateResource"

	// EventActionUpdate indicates a resource update action.
	//
	// Deprecated: use EventActionUpdateResource.
	EventActionUpdate = "UpdateResource"

	// EventActionCreateResource indicates a resource creation action.
	EventActionCreateResource = EventActionCreate

	// EventActionUpdateResource indicates a resource update action.
	EventActionUpdateResource = EventActionUpdate

	// EventActionDelete indicates a resource deletion action.
	EventActionDelete = "DeleteResource"

	// EventActionFinalizerAdd indicates adding a finalizer.
	EventActionFinalizerAdd = "AddFinalizer"

	// EventActionFinalizerRemove indicates removing a finalizer.
	EventActionFinalizerRemove = "RemoveFinalizer"

	// EventActionValidate indicates a validation check.
	EventActionValidate = "Validate"
)
