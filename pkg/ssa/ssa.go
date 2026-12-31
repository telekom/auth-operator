// SPDX-FileCopyrightText: 2025 Deutsche Telekom IT GmbH
//
// SPDX-License-Identifier: Apache-2.0

package ssa

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	corev1ac "k8s.io/client-go/applyconfigurations/core/v1"
	metav1ac "k8s.io/client-go/applyconfigurations/meta/v1"
	rbacv1ac "k8s.io/client-go/applyconfigurations/rbac/v1"

	acssa "github.com/telekom/auth-operator/api/authorization/v1alpha1/applyconfiguration/ssa"
)

// FieldOwner is the field manager name for the auth-operator. It is stored in the managedFields of
// every object that the operator applies, and the delete of a restored object checks it. After a
// rename the old name must stay accepted there.
const FieldOwner = acssa.FieldOwner

// maxFieldManagerLength is the Kubernetes API server limit for fieldManager.
const maxFieldManagerLength = 128

// FieldOwnerFor returns a per-resource field owner for SSA.
// This allows multiple resources (BindDefinitions, RestrictedBindDefinitions)
// to independently manage ownerReferences on shared ServiceAccounts.
// Each resource's ownerRef is tracked separately so one resource's apply
// doesn't remove another's.
// Optional ownerScope entries, such as an owner kind, are included before the
// resource name to avoid collisions between different resource kinds that share
// a name.
// If the resulting field owner would exceed 128 characters (K8s limit), the
// name is truncated and suffixed with a short hash to ensure uniqueness.
func FieldOwnerFor(resourceName string, ownerScope ...string) string {
	ownerKey := resourceName
	if len(ownerScope) > 0 {
		ownerKey = strings.Join(append(ownerScope, resourceName), "/")
	}
	prefix := FieldOwner + "/"
	fullOwner := prefix + ownerKey

	if len(fullOwner) <= maxFieldManagerLength {
		return fullOwner
	}

	// Hash the full name for uniqueness
	hash := sha256.Sum256([]byte(ownerKey))
	hashSuffix := hex.EncodeToString(hash[:4]) // 8 hex chars

	// Truncate name to fit: prefix + truncated + "-" + hash <= 128
	maxNameLen := maxFieldManagerLength - len(prefix) - 1 - len(hashSuffix)
	truncatedName := ownerKey[:maxNameLen]

	return prefix + truncatedName + "-" + hashSuffix
}

// OwnerReference creates an OwnerReference ApplyConfiguration for use with SSA.
func OwnerReference(
	apiVersion, kind, name string,
	uid types.UID,
	controller, blockOwnerDeletion bool,
) *metav1ac.OwnerReferenceApplyConfiguration {
	return metav1ac.OwnerReference().
		WithAPIVersion(apiVersion).
		WithKind(kind).
		WithName(name).
		WithUID(uid).
		WithController(controller).
		WithBlockOwnerDeletion(blockOwnerDeletion)
}

// ServiceAccountWith creates a ServiceAccount ApplyConfiguration with labels
// and automountServiceAccountToken. Attach owner references via the returned AC.
func ServiceAccountWith(
	name, namespace string,
	labels map[string]string,
	automountToken bool,
) *corev1ac.ServiceAccountApplyConfiguration {
	ac := corev1ac.ServiceAccount(name, namespace).
		WithAutomountServiceAccountToken(automountToken)

	if len(labels) > 0 {
		ac.WithLabels(labels)
	}

	return ac
}

// ClusterRoleWithLabelsAndRules creates a ClusterRole ApplyConfiguration with the specified
// labels and rules. This is the starting point for building a ClusterRole for SSA.
func ClusterRoleWithLabelsAndRules(
	name string,
	labels map[string]string,
	rules []rbacv1.PolicyRule,
) *rbacv1ac.ClusterRoleApplyConfiguration {
	ac := rbacv1ac.ClusterRole(name)

	if len(labels) > 0 {
		ac.WithLabels(labels)
	}

	for _, rule := range rules {
		ruleAC := PolicyRuleFrom(&rule)
		ac.WithRules(ruleAC)
	}

	return ac
}

// ClusterRoleWithAggregation creates a ClusterRole ApplyConfiguration with an aggregation rule
// and optional labels. The generated ClusterRole carries an aggregationRule; its rules[] are
// populated by the RBAC aggregation controller.
func ClusterRoleWithAggregation(
	name string,
	labels map[string]string,
	aggregationRule *rbacv1.AggregationRule,
) *rbacv1ac.ClusterRoleApplyConfiguration {
	ac := rbacv1ac.ClusterRole(name)

	if len(labels) > 0 {
		ac.WithLabels(labels)
	}

	// NOTE: WithRules() with zero arguments is a no-op (append over empty
	// range), and even an explicit empty slice is omitted by omitempty during
	// JSON marshaling.  Therefore SSA cannot clear previously-applied rules
	// through the ApplyConfiguration alone.  Instead, the controller must
	// send a merge patch to null-out .rules during the rule→aggregation
	// transition (see clearRulesOnAggregationTransition in roledefinition_helpers.go).

	if aggregationRule != nil {
		aggAC := rbacv1ac.AggregationRule()
		for i := range aggregationRule.ClusterRoleSelectors {
			sel := &aggregationRule.ClusterRoleSelectors[i]
			selAC := LabelSelectorFrom(sel)
			aggAC.WithClusterRoleSelectors(selAC)
		}
		ac.WithAggregationRule(aggAC)
	}

	return ac
}

// LabelSelectorFrom converts a metav1.LabelSelector to its ApplyConfiguration.
func LabelSelectorFrom(sel *metav1.LabelSelector) *metav1ac.LabelSelectorApplyConfiguration {
	if sel == nil {
		return nil
	}
	selAC := metav1ac.LabelSelector()
	if len(sel.MatchLabels) > 0 {
		selAC.WithMatchLabels(sel.MatchLabels)
	}
	for i := range sel.MatchExpressions {
		expr := &sel.MatchExpressions[i]
		exprAC := metav1ac.LabelSelectorRequirement().
			WithKey(expr.Key).
			WithOperator(expr.Operator).
			WithValues(expr.Values...)
		selAC.WithMatchExpressions(exprAC)
	}
	return selAC
}

// RoleWithLabelsAndRules creates a Role ApplyConfiguration with the specified
// labels and rules. This is the starting point for building a Role for SSA.
func RoleWithLabelsAndRules(
	name, namespace string,
	labels map[string]string,
	rules []rbacv1.PolicyRule,
) *rbacv1ac.RoleApplyConfiguration {
	ac := rbacv1ac.Role(name, namespace)

	if len(labels) > 0 {
		ac.WithLabels(labels)
	}

	for _, rule := range rules {
		ruleAC := PolicyRuleFrom(&rule)
		ac.WithRules(ruleAC)
	}

	return ac
}

// PolicyRuleFrom converts a PolicyRule to its ApplyConfiguration.
func PolicyRuleFrom(rule *rbacv1.PolicyRule) *rbacv1ac.PolicyRuleApplyConfiguration {
	if rule == nil {
		return nil
	}

	ac := rbacv1ac.PolicyRule()

	if len(rule.Verbs) > 0 {
		ac.WithVerbs(rule.Verbs...)
	}
	if len(rule.APIGroups) > 0 {
		ac.WithAPIGroups(rule.APIGroups...)
	}
	if len(rule.Resources) > 0 {
		ac.WithResources(rule.Resources...)
	}
	if len(rule.ResourceNames) > 0 {
		ac.WithResourceNames(rule.ResourceNames...)
	}
	if len(rule.NonResourceURLs) > 0 {
		ac.WithNonResourceURLs(rule.NonResourceURLs...)
	}

	return ac
}

// ClusterRoleBindingWithSubjectsAndRoleRef creates a ClusterRoleBinding ApplyConfiguration.
func ClusterRoleBindingWithSubjectsAndRoleRef(
	name string,
	labels map[string]string,
	subjects []rbacv1.Subject,
	roleRef rbacv1.RoleRef,
) *rbacv1ac.ClusterRoleBindingApplyConfiguration {
	ac := rbacv1ac.ClusterRoleBinding(name)

	if len(labels) > 0 {
		ac.WithLabels(labels)
	}

	for _, subject := range subjects {
		subjectAC := SubjectFrom(&subject)
		ac.WithSubjects(subjectAC)
	}

	roleRefAC := RoleRefFrom(&roleRef)
	ac.WithRoleRef(roleRefAC)

	return ac
}

// RoleBindingWithSubjectsAndRoleRef creates a RoleBinding ApplyConfiguration.
func RoleBindingWithSubjectsAndRoleRef(
	name, namespace string,
	labels map[string]string,
	subjects []rbacv1.Subject,
	roleRef rbacv1.RoleRef,
) *rbacv1ac.RoleBindingApplyConfiguration {
	ac := rbacv1ac.RoleBinding(name, namespace)

	if len(labels) > 0 {
		ac.WithLabels(labels)
	}

	for _, subject := range subjects {
		subjectAC := SubjectFrom(&subject)
		ac.WithSubjects(subjectAC)
	}

	roleRefAC := RoleRefFrom(&roleRef)
	ac.WithRoleRef(roleRefAC)

	return ac
}

// SubjectFrom converts a Subject to its ApplyConfiguration.
func SubjectFrom(subject *rbacv1.Subject) *rbacv1ac.SubjectApplyConfiguration {
	if subject == nil {
		return nil
	}

	ac := rbacv1ac.Subject().
		WithKind(subject.Kind).
		WithName(subject.Name)

	if subject.APIGroup != "" {
		ac.WithAPIGroup(subject.APIGroup)
	}
	if subject.Namespace != "" {
		ac.WithNamespace(subject.Namespace)
	}

	return ac
}

// RoleRefFrom converts a RoleRef to its ApplyConfiguration.
func RoleRefFrom(roleRef *rbacv1.RoleRef) *rbacv1ac.RoleRefApplyConfiguration {
	if roleRef == nil {
		return nil
	}

	return rbacv1ac.RoleRef().
		WithAPIGroup(roleRef.APIGroup).
		WithKind(roleRef.Kind).
		WithName(roleRef.Name)
}
