// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"errors"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/conditions"
)

// interventionError marks an error that a retry cannot fix: a person has to change
// a spec or an object in the cluster first.
type interventionError struct{ error }

func (e interventionError) Unwrap() error { return e.error }

func needsIntervention(err error) bool {
	var marked interventionError
	return errors.As(err, &marked) || errors.Is(err, ErrInvalidTargetRole) || apierrors.IsInvalid(err) || apierrors.IsBadRequest(err)
}

// classifyApplyError marks a denied request of an impersonated ServiceAccount: somebody has to
// grant the ServiceAccount the missing permissions. A terminating namespace is also reported as
// Forbidden, but is skipped by the next attempt.
func classifyApplyError(err error, impersonatedUser string) error {
	if impersonatedUser != "" && apierrors.IsForbidden(err) &&
		!apierrors.HasStatusCause(err, corev1.NamespaceTerminatingCause) {
		return interventionError{err}
	}
	return err
}

// setFailureConditions reports a failed reconcile. Tools that use kstatus, such as Helm and
// Flux, stop waiting as soon as a resource is Stalled. Only errors that need a person are
// therefore Stalled; all others stay Reconciling, because the controller retries them.
func setFailureConditions(obj conditions.Setter, generation int64, err error) {
	if needsIntervention(err) {
		conditions.MarkStalled(obj, generation,
			authorizationv1alpha1.StalledReasonError, authorizationv1alpha1.StalledMessageError, failureDetail(err))
		return
	}
	conditions.MarkReconciling(obj, generation,
		authorizationv1alpha1.ReconcilingReasonRetrying, authorizationv1alpha1.ReconcilingMessageRetrying, failureDetail(err))
}
