package conditions

import authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"

// ConditionType represents aggregated condition types. It aliases the API
// type so the API package does not import this package.
type ConditionType = authorizationv1alpha1.AuthZConditionType

// ConditionReason represents aggregated condition reasons.
type ConditionReason = authorizationv1alpha1.AuthZConditionReason

// ConditionMessage represents aggregated condition messages.
type ConditionMessage = authorizationv1alpha1.AuthZConditionMessage
