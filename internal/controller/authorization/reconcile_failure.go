// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/conditions"
)

// Details for condition messages. They name the kind of error only: names and server
// responses stay in the operator log, because tenants can read the status.
const (
	detailAuthorizationDenied = "authorization denied"
	detailInvalidSpec         = "invalid spec"
	detailOwnershipConflict   = "target is owned by someone else"
	detailNameCollision       = "two entries generate the same RoleBinding name"
	detailImpersonationConfig = "impersonation client cannot be configured"
	detailInternal            = "internal error"
)

// interventionError marks an error that a retry cannot fix: a person has to change
// a spec or an object in the cluster first.
type interventionError struct {
	error
	detail string
}

func (e interventionError) Unwrap() error { return e.error }

func intervention(detail string, err error) error {
	return interventionError{error: err, detail: detail}
}

// failureKinds lists the recognized errors, worst first.
var failureKinds = []struct {
	detail      string
	needsPerson bool
	matches     func(error) bool
}{
	{detailInvalidSpec, true, func(err error) bool { return errors.Is(err, ErrInvalidTargetRole) }},
	{"API server rejected an invalid object", true, apierrors.IsInvalid},
	{"API server rejected a malformed request", true, apierrors.IsBadRequest},
	{"referenced roles are missing", false, func(err error) bool { return errors.Is(err, ErrMissingRoleRefs) }},
	{detailAuthorizationDenied, false, apierrors.IsForbidden},
	{"required resource not found", false, apierrors.IsNotFound},
	{"resource update conflict", false, apierrors.IsConflict},
	{"too many API requests", false, apierrors.IsTooManyRequests},
	{"reconciliation timed out", false, func(err error) bool { return errors.Is(err, context.DeadlineExceeded) }},
	{"reconciliation canceled", false, func(err error) bool { return errors.Is(err, context.Canceled) }},
	{"API request timed out", false, func(err error) bool { return apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err) }},
	{"API server error", false, func(err error) bool {
		var status apierrors.APIStatus
		return errors.As(err, &status) && status.Status().Code >= http.StatusInternalServerError
	}},
	{"API server not reachable", false, func(err error) bool {
		var netErr net.Error
		return errors.As(err, &netErr)
	}},
}

// classifyFailure names the kind of err and reports whether a person has to act. The worst of
// several joined errors decides, whatever their order.
func classifyFailure(err error) (detail string, needsPerson bool) {
	var marked interventionError
	if errors.As(err, &marked) {
		return marked.detail, true
	}
	parts := splitJoined(err)
	for _, kind := range failureKinds {
		if slices.ContainsFunc(parts, kind.matches) {
			return kind.detail, kind.needsPerson
		}
	}
	return "unexpected error", false
}

// splitJoined returns the errors joined in err, or err itself. The apierrors helpers look only
// at the first API error they find.
func splitJoined(err error) []error {
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) {
		return []error{err}
	}
	var parts []error
	for _, part := range joined.Unwrap() {
		parts = append(parts, splitJoined(part)...)
	}
	return parts
}

func needsIntervention(err error) bool {
	_, needsPerson := classifyFailure(err)
	return needsPerson
}

func failureDetail(err error) string {
	const hint = "check operator logs for details"
	if err == nil {
		return hint
	}
	detail, _ := classifyFailure(err)
	return detail + " (" + hint + ")"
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

// isRetrying reports whether the last reconcile failed and is retried. Reconciling alone also
// covers definitions that wait for a namespace.
func isRetrying(obj conditions.Getter) bool {
	return conditions.GetReason(obj, conditions.ReconcilingConditionType) == string(authorizationv1alpha1.ReconcilingReasonRetrying)
}

// impersonatedClient marks denied requests: somebody has to grant the impersonated
// ServiceAccount the missing permissions. Marking them here keeps them apart from denied
// requests of the operator itself, which are retried.
type impersonatedClient struct{ client.Client }

// markDeniedRequests wraps an apply client that impersonates user; without a user it returns c.
func markDeniedRequests(c client.Client, user string) client.Client {
	if user == "" {
		return c
	}
	return impersonatedClient{c}
}

// markDenied leaves out terminating namespaces: they are also reported as Forbidden, but the
// next attempt skips them.
func markDenied(err error) error {
	if apierrors.IsForbidden(err) && !apierrors.HasStatusCause(err, corev1.NamespaceTerminatingCause) {
		return intervention(detailAuthorizationDenied, err)
	}
	return err
}

// Get implements client.Client.
func (c impersonatedClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return markDenied(c.Client.Get(ctx, key, obj, opts...))
}

// Apply implements client.Client.
func (c impersonatedClient) Apply(ctx context.Context, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
	return markDenied(c.Client.Apply(ctx, obj, opts...))
}

// Patch implements client.Client.
func (c impersonatedClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	return markDenied(c.Client.Patch(ctx, obj, patch, opts...))
}

// Delete implements client.Client.
func (c impersonatedClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	return markDenied(c.Client.Delete(ctx, obj, opts...))
}
