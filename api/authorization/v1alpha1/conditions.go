// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

// AuthZConditionType represents authorization-related condition types.
type AuthZConditionType string

// AuthZConditionReason represents authorization-related condition reasons.
type AuthZConditionReason string

// AuthZConditionMessage represents authorization-related condition messages.
type AuthZConditionMessage string

// Ready condition reasons.
const (
	// ReadyReasonReconciled indicates the resource is fully reconciled.
	ReadyReasonReconciled AuthZConditionReason = "Reconciled"
)

// Ready condition messages.
const (
	// ReadyMessageReconciled is the message when the resource is fully reconciled.
	ReadyMessageReconciled AuthZConditionMessage = "Resource is fully reconciled"
)

// Reconciling condition reasons.
const (
	// ReconcilingReasonProgressing indicates the controller is making progress.
	ReconcilingReasonProgressing AuthZConditionReason = "Progressing"
	// ReconcilingReasonRetrying indicates the last reconciliation failed and the controller retries it.
	ReconcilingReasonRetrying AuthZConditionReason = "Retrying"
)

// Reconciling condition messages.
const (
	// ReconcilingMessageProgressing is the message when the controller is progressing.
	ReconcilingMessageProgressing AuthZConditionMessage = "Controller is reconciling the resource"
	// ReconcilingMessageRetrying is the message format when a failed reconciliation is retried.
	ReconcilingMessageRetrying AuthZConditionMessage = "Reconciliation failed and is being retried: %s"
)

// Stalled condition reasons.
const (
	// StalledReasonError indicates an error that a retry cannot fix.
	StalledReasonError AuthZConditionReason = "Error"
	// StalledReasonMissingRoleRefs indicates missing-role-policy=error blocks reconciliation until the roles exist.
	StalledReasonMissingRoleRefs AuthZConditionReason = "MissingRoleRefs"
)

// Stalled condition messages.
const (
	// StalledMessageError is the message format when an error occurred.
	StalledMessageError AuthZConditionMessage = "Error during reconciliation: %s"
	// StalledMessageMissingRoleRefs is the message when missing-role-policy=error blocks reconciliation.
	StalledMessageMissingRoleRefs AuthZConditionMessage = "Referenced roles are missing and missing-role-policy is error: %s"
)

// Finalizer-related condition constants.
const (
	// FinalizerCondition indicates whether the finalizer has been set.
	FinalizerCondition AuthZConditionType = "Finalizer"
	// FinalizerReason is the reason for finalizer condition.
	FinalizerReason AuthZConditionReason = "OrphanPrevention"
	// FinalizerMessage is the message for finalizer condition.
	FinalizerMessage AuthZConditionMessage = "Set finalizer to prevent orphaned resources"
)

// Namespace termination related condition constants.
const (
	// NamespaceTerminationBlockedCondition indicates namespace termination is blocked.
	NamespaceTerminationBlockedCondition AuthZConditionType = "AuthOperatorNamespaceTerminationBlocked"
	// NamespaceTerminationBlockedReason is the reason for blocking namespace termination.
	NamespaceTerminationBlockedReason AuthZConditionReason = "AuthOperatorPreventedTermination"
	// NamespaceTerminationBlockedMessage is the message when termination is blocked.
	NamespaceTerminationBlockedMessage AuthZConditionMessage = "Auth-operator blocked role bindings termination due to remaining resources"

	// NamespaceTerminationAllowedReason is the reason when termination is allowed.
	NamespaceTerminationAllowedReason AuthZConditionReason = "AuthOperatorResourcesCleanedUp"
	// NamespaceTerminationAllowedMessage is the message when termination is allowed.
	NamespaceTerminationAllowedMessage AuthZConditionMessage = "All role bindings created by auth-operator have been cleaned up"
)

// Namespace status related condition constants.
const (
	// RoleBindingsReadyCondition indicates whether all RoleBindings required in the namespace exist.
	RoleBindingsReadyCondition AuthZConditionType = "AuthOperatorRoleBindingsReady"
	// RoleBindingsFailedReason is used when an owning definition cannot reconcile without intervention.
	RoleBindingsFailedReason AuthZConditionReason = "AuthOperatorRoleBindingsFailed"
	// RoleBindingsFailedMessage is the message format with the number of definitions that failed.
	RoleBindingsFailedMessage AuthZConditionMessage = "%d definition(s) selecting this namespace failed to reconcile"
	// RoleBindingsPendingReason is used while required RoleBindings or their roles do not exist yet, or while
	// RoleBindings that no definition requires any more still exist.
	RoleBindingsPendingReason AuthZConditionReason = "AuthOperatorRoleBindingsPending"
	// RoleBindingsPendingMessage is the message format with the number of awaited and required RoleBindings.
	RoleBindingsPendingMessage AuthZConditionMessage = "Waiting for %d of %d required RoleBindings"
	// RoleBindingsRemovalPendingMessage is the message format with the number of RoleBindings awaiting removal.
	RoleBindingsRemovalPendingMessage AuthZConditionMessage = "Waiting for the removal of %d RoleBindings that are no longer required"
	// RoleBindingsNotRequiredReason is used when no definition selects the namespace.
	RoleBindingsNotRequiredReason AuthZConditionReason = "AuthOperatorRoleBindingsNotRequired"
	// RoleBindingsNotRequiredMessage is the message when no definition selects the namespace.
	RoleBindingsNotRequiredMessage AuthZConditionMessage = "No RoleBindings are required for this namespace"
	// RoleBindingsReconciledReason is used when all required RoleBindings exist.
	RoleBindingsReconciledReason AuthZConditionReason = "AuthOperatorRoleBindingsReconciled"
	// RoleBindingsReconciledMessage is the message when all required RoleBindings exist.
	RoleBindingsReconciledMessage AuthZConditionMessage = "All required RoleBindings exist"
)

// Owner reference related condition constants.
const (
	// OwnerRefCondition indicates owner reference status.
	OwnerRefCondition AuthZConditionType = "OwnerRef"
	// OwnerRefReason is the reason for owner reference condition.
	OwnerRefReason AuthZConditionReason = "ResourceOwnership"
	// OwnerRefMessage is the message for owner reference condition.
	OwnerRefMessage AuthZConditionMessage = "Set owner reference to child resource"
)

// Delete related condition constants.
const (
	// DeleteCondition indicates deletion status.
	DeleteCondition AuthZConditionType = "Deleted"
	// DeleteReason is the reason for deletion condition.
	DeleteReason AuthZConditionReason = "TriggeredDelete"
	// DeleteMessage is the message for deletion condition.
	DeleteMessage AuthZConditionMessage = "Reconciling deletion request"
)

// API discovery related condition constants.
const (
	// APIDiscoveryCondition indicates API group discovery status.
	APIDiscoveryCondition AuthZConditionType = "APIGroupDiscovered"
	// APIDiscoveryReason is the reason for API discovery condition.
	APIDiscoveryReason AuthZConditionReason = "Discovery"
	// APIDiscoveryMessage is the message for API discovery condition.
	APIDiscoveryMessage AuthZConditionMessage = "Fetching all available API groups"
)

// Resource discovery related condition constants.
const (
	// ResourceDiscoveryCondition indicates resource discovery status.
	ResourceDiscoveryCondition AuthZConditionType = "ResourceDiscovered"
	// ResourceDiscoveryReason is the reason for resource discovery condition.
	ResourceDiscoveryReason AuthZConditionReason = "Discovery"
	// ResourceDiscoveryMessage is the message for resource discovery condition.
	ResourceDiscoveryMessage AuthZConditionMessage = "Fetching all available API resources"
)

// API filtering related condition constants.
const (
	// APIFilteredCondition indicates API group filtering status.
	APIFilteredCondition AuthZConditionType = "APIGroupFiltered"
	// APIFilteredReason is the reason for API filtering condition.
	APIFilteredReason AuthZConditionReason = "Filtering"
	// APIFilteredMessage is the message for API filtering condition.
	APIFilteredMessage AuthZConditionMessage = "Filtering API groups via denylist"
)

// Resource filtering related condition constants.
const (
	// ResourceFilteredCondition indicates resource filtering status.
	ResourceFilteredCondition AuthZConditionType = "ResourceFiltered"
	// ResourceFilteredReason is the reason for resource filtering condition.
	ResourceFilteredReason AuthZConditionReason = "Filtering"
	// ResourceFilteredMessage is the message for resource filtering condition.
	ResourceFilteredMessage AuthZConditionMessage = "Filtering API resources via denylist"
)

// Create related condition constants.
const (
	// CreateCondition indicates creation status.
	CreateCondition AuthZConditionType = "Created"
	// CreateReason is the reason for creation condition.
	CreateReason AuthZConditionReason = "TriggeredCreate"
	// CreateMessage is the message for creation condition.
	CreateMessage AuthZConditionMessage = "Reconciling creation request"
)

// Role reference validation related condition constants.
const (
	// RoleRefValidCondition indicates whether all referenced roles exist.
	RoleRefValidCondition AuthZConditionType = "RoleRefsValid"
	// RoleRefValidReason is the reason for valid role reference condition.
	RoleRefValidReason AuthZConditionReason = "RoleRefValidation"
	// RoleRefValidMessage is the message for valid role reference condition.
	RoleRefValidMessage AuthZConditionMessage = "All referenced roles exist"

	// RoleRefInvalidReason is used when one or more referenced roles don't exist.
	RoleRefInvalidReason AuthZConditionReason = "RoleRefNotFound"
	// RoleRefInvalidMessage is the format string when role references are missing.
	// Use with the list of missing role names (accepts any type via %v).
	RoleRefInvalidMessage AuthZConditionMessage = "Missing role references: %v"

	// TargetNamespaceNotFoundReason is used when explicit RoleBinding target namespaces do not exist.
	TargetNamespaceNotFoundReason AuthZConditionReason = "TargetNamespaceNotFound"
	// TargetNamespaceNotFoundMessage is the format string when explicit target namespaces are missing.
	TargetNamespaceNotFoundMessage AuthZConditionMessage = "Missing target namespaces: %v"

	// RoleRefValidationSkippedReason is used when role reference validation is
	// skipped because the missing-role-policy is set to "ignore".
	RoleRefValidationSkippedReason AuthZConditionReason = "RoleRefValidationSkipped"
	// RoleRefValidationSkippedMessage is the message when role reference
	// validation is skipped by policy.
	RoleRefValidationSkippedMessage AuthZConditionMessage = "Role reference validation skipped (missing-role-policy=ignore)"
)

// ServiceAccount reference validation related condition constants.
const (
	// ServiceAccountRefsReadyCondition indicates whether ServiceAccount subjects
	// that need controller action are present and bound.
	ServiceAccountRefsReadyCondition AuthZConditionType = "ServiceAccountRefsReady"
	// ServiceAccountRefsReadyReason is used when all ServiceAccount subjects are
	// present and safe to bind.
	ServiceAccountRefsReadyReason AuthZConditionReason = "ServiceAccountRefsReady"
	// ServiceAccountRefsReadyMessage is the message for valid ServiceAccount references.
	ServiceAccountRefsReadyMessage AuthZConditionMessage = "All ServiceAccount subjects are present"

	// ServiceAccountRefsSkippedReason is used when one or more ServiceAccount subjects
	// could not be created or bound.
	ServiceAccountRefsSkippedReason AuthZConditionReason = "ServiceAccountRefsSkipped"
	// ServiceAccountRefsSkippedMessage is the format string for skipped ServiceAccounts.
	ServiceAccountRefsSkippedMessage AuthZConditionMessage = "Skipped ServiceAccount subjects: %v"

	// ServiceAccountOwnershipTransferredCondition records that auth-operator
	// relinquished a generated ServiceAccount after an external SSA manager took
	// ownership of fields on it. The BindDefinition can remain Ready because the
	// ServiceAccount is retained and treated as an external reference.
	ServiceAccountOwnershipTransferredCondition AuthZConditionType = "ServiceAccountOwnershipTransferred"
	// ServiceAccountOwnershipTransferredReason identifies an SSA-driven takeover.
	ServiceAccountOwnershipTransferredReason AuthZConditionReason = "ExternalManagerTakeover"
	// ServiceAccountOwnershipTransferredMessage lists the transferred ServiceAccounts.
	ServiceAccountOwnershipTransferredMessage AuthZConditionMessage = "ServiceAccount lifecycle ownership relinquished after external managers retained label fields: %v"
)

// ReadyCondition is the generic Ready condition type shared by all CRD controllers.
// It uses the kstatus "Ready" convention.
const ReadyCondition AuthZConditionType = "Ready"

// WebhookAuthorizer condition types.
const (
	// WebhookAuthorizerReadyCondition indicates overall readiness of the WebhookAuthorizer.
	//
	// Deprecated: Use ReadyCondition for new code. Kept for backwards compatibility.
	WebhookAuthorizerReadyCondition AuthZConditionType = "Ready"
	// WebhookAuthorizerRulesValidCondition indicates whether resource and non-resource rules are valid.
	WebhookAuthorizerRulesValidCondition AuthZConditionType = "RulesValid"
	// WebhookAuthorizerNamespaceSelectorValidCondition indicates whether the namespace selector is parseable.
	WebhookAuthorizerNamespaceSelectorValidCondition AuthZConditionType = "NamespaceSelectorValid"
	// WebhookAuthorizerPrincipalConfiguredCondition indicates whether principals are defined.
	WebhookAuthorizerPrincipalConfiguredCondition AuthZConditionType = "PrincipalConfigured"
)

// WebhookAuthorizer Ready condition reasons.
const (
	// WAReadyReasonAuthorizerReady indicates the authorizer is processing requests.
	WAReadyReasonAuthorizerReady AuthZConditionReason = "AuthorizerReady"
	// WAReadyReasonInvalidRules indicates one or more rules are malformed.
	WAReadyReasonInvalidRules AuthZConditionReason = "InvalidRules"
	// WAReadyReasonInvalidNamespaceSelector indicates the namespace selector cannot be parsed.
	WAReadyReasonInvalidNamespaceSelector AuthZConditionReason = "InvalidNamespaceSelector"
	// WAReadyReasonNoPrincipals indicates neither allowed nor denied principals are defined.
	WAReadyReasonNoPrincipals AuthZConditionReason = "NoPrincipals"
)

// WebhookAuthorizer Ready condition messages.
const (
	// WAReadyMessageAuthorizerReady is the message when the authorizer is healthy.
	WAReadyMessageAuthorizerReady AuthZConditionMessage = "All rules are valid and the authorizer is actively processing requests"
	// WAReadyMessageInvalidRules is the message when rules are invalid.
	WAReadyMessageInvalidRules AuthZConditionMessage = "One or more resource/non-resource rules are malformed: %s"
	// WAReadyMessageInvalidSelector is the message when the namespace selector is invalid.
	WAReadyMessageInvalidSelector AuthZConditionMessage = "The namespace selector cannot be parsed: %s"
	// WAReadyMessageNoPrincipals is the message when no principals are defined.
	WAReadyMessageNoPrincipals AuthZConditionMessage = "Neither allowedPrincipals nor deniedPrincipals are defined"
)

// WebhookAuthorizer RulesValid condition reasons.
const (
	// WARulesValidReasonAllValid indicates all rules are syntactically valid.
	WARulesValidReasonAllValid AuthZConditionReason = "AllRulesValid"
	// WARulesValidReasonInvalidResourceRule indicates a resourceRule is invalid.
	WARulesValidReasonInvalidResourceRule AuthZConditionReason = "InvalidResourceRule"
	// WARulesValidReasonInvalidNonResourceRule indicates a nonResourceRule is invalid.
	WARulesValidReasonInvalidNonResourceRule AuthZConditionReason = "InvalidNonResourceRule"
)

// WebhookAuthorizer RulesValid condition messages.
const (
	// WARulesValidMessageAllValid is the message when all rules are valid.
	WARulesValidMessageAllValid AuthZConditionMessage = "All resourceRules and nonResourceRules are syntactically valid"
	// WARulesValidMessageInvalidResource is the message when a resource rule is invalid.
	WARulesValidMessageInvalidResource AuthZConditionMessage = "A resourceRule contains invalid API groups, resources, or verbs: %s"
	// WARulesValidMessageInvalidNonResource is the message when a non-resource rule is invalid.
	WARulesValidMessageInvalidNonResource AuthZConditionMessage = "A nonResourceRule contains invalid paths or verbs: %s"
)

// WebhookAuthorizer NamespaceSelectorValid condition reasons.
const (
	// WANSSelectorValidReasonValid indicates the namespace selector is parseable.
	WANSSelectorValidReasonValid AuthZConditionReason = "SelectorValid"
	// WANSSelectorValidReasonEmpty indicates no namespace selector is defined.
	WANSSelectorValidReasonEmpty AuthZConditionReason = "SelectorEmpty"
	// WANSSelectorValidReasonInvalid indicates the namespace selector cannot be parsed.
	WANSSelectorValidReasonInvalid AuthZConditionReason = "SelectorInvalid"
)

// WebhookAuthorizer NamespaceSelectorValid condition messages.
const (
	// WANSSelectorValidMessageValid is the message when the selector is valid.
	WANSSelectorValidMessageValid AuthZConditionMessage = "Namespace selector is parseable and matches namespaces"
	// WANSSelectorValidMessageEmpty is the message when no selector is defined.
	WANSSelectorValidMessageEmpty AuthZConditionMessage = "No namespace selector defined (matches all namespaces)"
	// WANSSelectorValidMessageInvalid is the message when the selector is invalid.
	WANSSelectorValidMessageInvalid AuthZConditionMessage = "Namespace selector cannot be parsed: %s"
)

// WebhookAuthorizer PrincipalConfigured condition reasons.
const (
	// WAPrincipalReasonConfigured indicates principals are defined.
	WAPrincipalReasonConfigured AuthZConditionReason = "PrincipalsConfigured"
	// WAPrincipalReasonNotConfigured indicates no principals are defined.
	WAPrincipalReasonNotConfigured AuthZConditionReason = "NoPrincipalsConfigured"
	// WAPrincipalReasonOverlap indicates a principal appears in both allowed and denied lists.
	// Expected status: metav1.ConditionUnknown (warning — authorizer will still function).
	WAPrincipalReasonOverlap AuthZConditionReason = "PrincipalOverlap"
)

// WebhookAuthorizer PrincipalConfigured condition messages.
const (
	// WAPrincipalMessageConfigured is the message when principals are defined.
	WAPrincipalMessageConfigured AuthZConditionMessage = "AllowedPrincipals and/or DeniedPrincipals are defined"
	// WAPrincipalMessageNotConfigured is the message when no principals are defined.
	WAPrincipalMessageNotConfigured AuthZConditionMessage = "No principals defined — authorizer will never match"
	// WAPrincipalMessageOverlap is the message when principals overlap.
	WAPrincipalMessageOverlap AuthZConditionMessage = "A principal appears in both allowed and denied lists: %s"
)

// RBACPolicy compliance condition constants.
const (
	// PolicyCompliantCondition indicates whether the resource complies with its RBACPolicy.
	PolicyCompliantCondition AuthZConditionType = "PolicyCompliant"

	// PolicyCompliantReasonAllChecksPass is the reason when all policy checks pass.
	PolicyCompliantReasonAllChecksPass AuthZConditionReason = "AllChecksPass"
	// PolicyCompliantMessageAllChecksPass is the message when all policy checks pass.
	PolicyCompliantMessageAllChecksPass AuthZConditionMessage = "All policy checks pass"

	// PolicyCompliantReasonViolationsDetected is the reason when policy violations are found.
	PolicyCompliantReasonViolationsDetected AuthZConditionReason = "ViolationsDetected"
	// PolicyCompliantMessageViolationsDetected is the format message for policy violations.
	PolicyCompliantMessageViolationsDetected AuthZConditionMessage = "Policy violations detected: %s"

	// PolicyCompliantReasonPolicyNotFound is the reason when the referenced policy does not exist.
	PolicyCompliantReasonPolicyNotFound AuthZConditionReason = "PolicyNotFound"
	// PolicyCompliantMessagePolicyNotFound is the format message when the referenced policy is missing.
	PolicyCompliantMessagePolicyNotFound AuthZConditionMessage = "Referenced RBACPolicy %q not found"
	// PolicyCompliantReasonPolicyDeleting is the reason when the referenced policy is deleting.
	PolicyCompliantReasonPolicyDeleting AuthZConditionReason = "PolicyDeleting"
	// PolicyCompliantMessagePolicyDeleting is the format message when the referenced policy is deleting.
	PolicyCompliantMessagePolicyDeleting AuthZConditionMessage = "Referenced RBACPolicy %q is being deleted"

	// PolicyCompliantReasonPolicyScopeNotMatched is the reason when the policy scope does not match.
	PolicyCompliantReasonPolicyScopeNotMatched AuthZConditionReason = "PolicyScopeNotMatched"
	// PolicyCompliantMessagePolicyScopeNotMatched is the message when policy scope doesn't match target namespaces.
	PolicyCompliantMessagePolicyScopeNotMatched AuthZConditionMessage = "Target namespaces are outside policy scope"
)

// Deprovisioned condition constants for restricted resources.
const (
	// DeprovisionedReason is the reason when resources are deprovisioned due to policy violations.
	DeprovisionedReason AuthZConditionReason = "Deprovisioned"
)

// ConstrainedImpersonation condition constants.
//
// The condition exists because a constrained-impersonation grant is a
// silent-no-privilege failure mode: an API server without the
// ConstrainedImpersonation feature gate happily accepts a ClusterRole containing
// `impersonate:user-info` verbs and `authentication.k8s.io` identity resources,
// but never matches them. Reconciliation would otherwise report success while
// granting nothing.
const (
	// ConstrainedImpersonationCondition reports whether a generated
	// constrained-impersonation grant is actually effective on this cluster.
	ConstrainedImpersonationCondition AuthZConditionType = "ConstrainedImpersonationEffective"

	// ConstrainedImpersonationReasonEffective indicates the feature gate is enabled
	// and the generated grants are live.
	ConstrainedImpersonationReasonEffective AuthZConditionReason = "FeatureGateEnabled"
	// ConstrainedImpersonationMessageEffective is the message when grants are live.
	ConstrainedImpersonationMessageEffective AuthZConditionMessage = "Constrained impersonation grants are effective: %s"

	// ConstrainedImpersonationReasonInert indicates the generated grants exist but
	// are never matched because the API server does not have the feature enabled.
	ConstrainedImpersonationReasonInert AuthZConditionReason = "FeatureGateDisabled"
	// ConstrainedImpersonationMessageInert is the message when grants are inert.
	ConstrainedImpersonationMessageInert AuthZConditionMessage = "Constrained impersonation grants are INERT and grant nothing: %s"

	// ConstrainedImpersonationReasonUnknown indicates the operator could not
	// determine whether the feature is enabled.
	ConstrainedImpersonationReasonUnknown AuthZConditionReason = "FeatureStateUnknown"
	// ConstrainedImpersonationMessageUnknown is the message when the state is unknown.
	ConstrainedImpersonationMessageUnknown AuthZConditionMessage = "Constrained impersonation support could not be determined: %s"

	// ConstrainedImpersonationReasonLegacyFallback indicates the definition also
	// grants the legacy blanket "impersonate" verb, which wins by fallback and
	// silently defeats every constraint expressed by the grant.
	ConstrainedImpersonationReasonLegacyFallback AuthZConditionReason = "LegacyFallbackReachable"
	// ConstrainedImpersonationMessageLegacyFallback is the message for a reachable legacy fallback.
	ConstrainedImpersonationMessageLegacyFallback AuthZConditionMessage = "The legacy blanket \"impersonate\" verb is not restricted, so it wins by fallback and silently defeats the constrained impersonation grant: %s"
)
