// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package v1alpha1

import (
	"context"
	"fmt"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

// WebhookAuthorizerValidator implements admission.Validator for WebhookAuthorizer.
// +kubebuilder:object:generate=false
type WebhookAuthorizerValidator struct{}

var _ admission.Validator[*authorizationv1alpha1.WebhookAuthorizer] = &WebhookAuthorizerValidator{}

// SetupWebhookAuthorizerWebhookWithManager registers the WebhookAuthorizer validating webhook with the manager.
func SetupWebhookAuthorizerWebhookWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &authorizationv1alpha1.WebhookAuthorizer{}).
		WithValidator(&WebhookAuthorizerValidator{}).
		Complete()
}

// +kubebuilder:webhook:path=/validate-authorization-t-caas-telekom-com-v1alpha1-webhookauthorizer,mutating=false,failurePolicy=fail,sideEffects=None,groups=authorization.t-caas.telekom.com,resources=webhookauthorizers,verbs=create;update,versions=v1alpha1,name=webhookauthorizer.validating.webhook.auth.t-caas.telekom.de,admissionReviewVersions=v1

// ValidateCreate implements admission.Validator for WebhookAuthorizer.
func (v *WebhookAuthorizerValidator) ValidateCreate(ctx context.Context, obj *authorizationv1alpha1.WebhookAuthorizer) (admission.Warnings, error) {
	logger := log.FromContext(ctx).WithName("webhookauthorizer-webhook")
	logger.V(1).Info("validating create", "name", obj.Name)
	return ValidateWebhookAuthorizer(obj)
}

// ValidateUpdate implements admission.Validator for WebhookAuthorizer.
// NOTE: We always validate on update because Kubernetes increments Generation
// after admission webhooks run, so old and new generations are always equal
// during the admission call.
func (v *WebhookAuthorizerValidator) ValidateUpdate(ctx context.Context, oldObj, newObj *authorizationv1alpha1.WebhookAuthorizer) (admission.Warnings, error) {
	logger := log.FromContext(ctx).WithName("webhookauthorizer-webhook")
	logger.V(1).Info("validating update", "name", newObj.Name)
	return ValidateWebhookAuthorizer(newObj)
}

// ValidateDelete implements admission.Validator for WebhookAuthorizer.
func (v *WebhookAuthorizerValidator) ValidateDelete(ctx context.Context, obj *authorizationv1alpha1.WebhookAuthorizer) (admission.Warnings, error) {
	logger := log.FromContext(ctx).WithName("webhookauthorizer-webhook")
	logger.V(1).Info("validating delete", "name", obj.Name)
	return nil, nil
}

// ValidateWebhookAuthorizer performs semantic validation on the spec.
func ValidateWebhookAuthorizer(wa *authorizationv1alpha1.WebhookAuthorizer) (admission.Warnings, error) {
	// Validate NamespaceSelector is parseable.
	if !isLabelSelectorEmpty(&wa.Spec.NamespaceSelector) {
		if _, err := metav1.LabelSelectorAsSelector(&wa.Spec.NamespaceSelector); err != nil {
			return nil, apierrors.NewBadRequest(
				fmt.Sprintf("invalid namespaceSelector: %v", err))
		}
	}

	if err := validateWebhookAuthorizerRules(wa); err != nil {
		return nil, err
	}
	return validateWebhookAuthorizerPrincipals(wa)
}

func validateWebhookAuthorizerRules(wa *authorizationv1alpha1.WebhookAuthorizer) error {
	// At least one of resourceRules or nonResourceRules must be defined.
	if len(wa.Spec.ResourceRules) == 0 && len(wa.Spec.NonResourceRules) == 0 {
		return apierrors.NewBadRequest(
			"at least one of spec.resourceRules or spec.nonResourceRules must be non-empty")
	}
	if !isLabelSelectorEmpty(&wa.Spec.NamespaceSelector) && len(wa.Spec.NonResourceRules) > 0 {
		return apierrors.NewBadRequest(
			"spec.namespaceSelector cannot be combined with spec.nonResourceRules because non-resource requests have no namespace")
	}

	// Validate each resourceRule has at least one verb, apiGroup, and resource.
	for i, rule := range wa.Spec.ResourceRules {
		if len(rule.Verbs) == 0 {
			return apierrors.NewBadRequest(
				fmt.Sprintf("spec.resourceRules[%d] must have at least one verb", i))
		}
		if len(rule.APIGroups) == 0 {
			return apierrors.NewBadRequest(
				fmt.Sprintf("spec.resourceRules[%d] must have at least one apiGroup (use \"\" for core API group)", i))
		}
		if len(rule.Resources) == 0 {
			return apierrors.NewBadRequest(
				fmt.Sprintf("spec.resourceRules[%d] must have at least one resource", i))
		}
	}

	// Validate each nonResourceRule has at least one verb and one URL path.
	for i, rule := range wa.Spec.NonResourceRules {
		if len(rule.Verbs) == 0 {
			return apierrors.NewBadRequest(
				fmt.Sprintf("spec.nonResourceRules[%d] must have at least one verb", i))
		}
		if len(rule.NonResourceURLs) == 0 {
			return apierrors.NewBadRequest(
				fmt.Sprintf("spec.nonResourceRules[%d] must have at least one URL path", i))
		}
	}

	return nil
}

func validateWebhookAuthorizerPrincipals(wa *authorizationv1alpha1.WebhookAuthorizer) (admission.Warnings, error) {
	var warnings admission.Warnings

	if len(wa.Spec.AllowedPrincipals) == 0 && len(wa.Spec.DeniedPrincipals) == 0 {
		return nil, apierrors.NewBadRequest(
			"at least one of spec.allowedPrincipals or spec.deniedPrincipals must be non-empty")
	}

	// Warn if allowed principals are empty but denied principals are configured.
	if len(wa.Spec.AllowedPrincipals) == 0 {
		warnings = append(warnings,
			"spec.allowedPrincipals is empty; no requests will be allowed by this authorizer")
	}

	if err := validatePrincipalScopes("allowedPrincipals", wa.Spec.AllowedPrincipals); err != nil {
		return nil, err
	}
	if err := validatePrincipalScopes("deniedPrincipals", wa.Spec.DeniedPrincipals); err != nil {
		return nil, err
	}

	// Warn if denied and allowed principals overlap.
	if overlaps := findPrincipalOverlaps(wa.Spec.AllowedPrincipals, wa.Spec.DeniedPrincipals); len(overlaps) > 0 {
		for _, overlap := range overlaps {
			warnings = append(warnings,
				fmt.Sprintf("principal %q appears in both allowedPrincipals and deniedPrincipals; denied takes precedence", overlap))
		}
	}

	// Warn about never-matching principals: Namespace set but User and Groups
	// are both empty, so the principal can never match any request.
	warnings = append(warnings, findNeverMatchingPrincipals("allowedPrincipals", wa.Spec.AllowedPrincipals)...)
	warnings = append(warnings, findNeverMatchingPrincipals("deniedPrincipals", wa.Spec.DeniedPrincipals)...)

	// Note on spec.allowedPrincipals[].namespace (see Issue #96):
	// The Namespace field scopes a principal to a ServiceAccount identity.
	// User may be either the short ServiceAccount name or the full
	// system:serviceaccount:<namespace>:<name> username; when the full username
	// is used, its namespace must match Principal.Namespace.

	return warnings, nil
}

func validatePrincipalScopes(fieldName string, principals []authorizationv1alpha1.Principal) error {
	for i, p := range principals {
		if p.Namespace == "" {
			// A principal must carry at least one matcher, otherwise it matches every
			// request. UID and extra matchers count: they let a principal be pinned to a
			// specific identity instance or to a requester attribute such as
			// authentication.kubernetes.io/node-name, which is what makes constrained
			// impersonation decisions expressible.
			if p.User == "" && len(p.Groups) == 0 && p.UID == "" && len(p.Extra) == 0 {
				return apierrors.NewBadRequest(
					fmt.Sprintf("spec.%s[%d] must specify user, uid, at least one group, or at least one extra matcher", fieldName, i))
			}
			continue
		}
		if len(p.Groups) > 0 {
			return apierrors.NewBadRequest(
				fmt.Sprintf("spec.%s[%d].namespace cannot be combined with groups because groups are not namespaced", fieldName, i))
		}
		if p.User == "" {
			return apierrors.NewBadRequest(
				fmt.Sprintf("spec.%s[%d].namespace requires spec.%s[%d].user because namespace-scoped principals only match ServiceAccounts", fieldName, i, fieldName, i))
		}
		if saNamespace, _, ok := parseServiceAccountPrincipalUser(p.User); ok {
			if saNamespace != p.Namespace {
				return apierrors.NewBadRequest(
					fmt.Sprintf("spec.%s[%d].namespace %q must match ServiceAccount user namespace %q", fieldName, i, p.Namespace, saNamespace))
			}
			continue
		}
		if strings.HasPrefix(p.User, "system:serviceaccount:") {
			return apierrors.NewBadRequest(
				fmt.Sprintf("spec.%s[%d].user must be a ServiceAccount name or system:serviceaccount:<namespace>:<name>", fieldName, i))
		}
	}
	return nil
}

func serviceAccountPrincipalKey(p authorizationv1alpha1.Principal) (string, bool) {
	if p.Namespace == "" || p.User == "" || len(p.Groups) > 0 {
		return "", false
	}
	if namespace, name, ok := parseServiceAccountPrincipalUser(p.User); ok {
		return namespace + "/" + name, true
	}
	return p.Namespace + "/" + p.User, true
}

func parseServiceAccountPrincipalUser(user string) (namespace, name string, ok bool) {
	parts := strings.Split(user, ":")
	if len(parts) != 4 || parts[0] != "system" || parts[1] != "serviceaccount" || parts[2] == "" || parts[3] == "" {
		return "", "", false
	}
	return parts[2], parts[3], true
}

// findNeverMatchingPrincipals returns warnings for principals that specify a
// Namespace but have empty User and Groups — they can never match any request.
func findNeverMatchingPrincipals(fieldName string, principals []authorizationv1alpha1.Principal) admission.Warnings {
	var warnings admission.Warnings
	for i, p := range principals {
		if p.Namespace != "" && p.User == "" && len(p.Groups) == 0 {
			warnings = append(warnings,
				fmt.Sprintf("spec.%s[%d] has namespace %q but empty user and groups; it can never match", fieldName, i, p.Namespace))
		}
	}
	return warnings
}

// findPrincipalOverlaps returns all overlapping users or groups between
// allowed and denied principal lists. Namespace-scoped principals are treated
// as ServiceAccount identities and are separate from plain users and groups.
func findPrincipalOverlaps(allowed, denied []authorizationv1alpha1.Principal) []string {
	allowedUsers := make(map[string]struct{})
	allowedGroups := make(map[string]struct{})
	allowedServiceAccounts := make(map[string]struct{})

	for _, p := range allowed {
		if p.Namespace != "" {
			if key, ok := serviceAccountPrincipalKey(p); ok {
				allowedServiceAccounts[key] = struct{}{}
			}
			continue
		}
		if p.User != "" {
			allowedUsers[p.User] = struct{}{}
		}
		for _, g := range p.Groups {
			allowedGroups[g] = struct{}{}
		}
	}

	seenUsers := make(map[string]struct{})
	seenGroups := make(map[string]struct{})
	seenServiceAccounts := make(map[string]struct{})
	var overlaps []string
	for _, p := range denied {
		if p.Namespace != "" {
			if key, keyOK := serviceAccountPrincipalKey(p); keyOK {
				if _, ok := allowedServiceAccounts[key]; ok {
					if _, dup := seenServiceAccounts[key]; !dup {
						seenServiceAccounts[key] = struct{}{}
						overlaps = append(overlaps, "serviceaccount:"+key)
					}
				}
			}
			continue
		}
		if p.User != "" {
			if _, ok := allowedUsers[p.User]; ok {
				if _, dup := seenUsers[p.User]; !dup {
					seenUsers[p.User] = struct{}{}
					overlaps = append(overlaps, "user:"+p.User)
				}
			}
		}
		for _, g := range p.Groups {
			if _, ok := allowedGroups[g]; ok {
				if _, dup := seenGroups[g]; !dup {
					seenGroups[g] = struct{}{}
					overlaps = append(overlaps, "group:"+g)
				}
			}
		}
	}
	return overlaps
}
