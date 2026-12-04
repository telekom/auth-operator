//go:build e2e

// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"encoding/json"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/helpers"
	"github.com/telekom/auth-operator/test/utils"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Own the release so the gate is verified against the chart defaults.
var _ = Describe("Namespace RoleBindings readiness condition", Ordered, Label("helm", "namespace-status"), func() {
	const (
		release     = "auth-operator-nsstatus-e2e"
		bdName      = "nsstatus-e2e"
		clusterRole = "nsstatus-e2e-secret-writer"
		user        = "nsstatus-e2e-user"
		gatedNS     = "t-nsstatus-gated"
		unselected  = "t-nsstatus-unselected"
		notOptedIn  = "t-nsstatus-not-opted-in"
		gatedTenant = "nsstatus-gated"
		condition   = string(authorizationv1alpha1.RoleBindingsReadyCondition)
	)
	impersonate := "--as=" + user

	run := func(args ...string) (string, error) {
		out, err := utils.Run(utils.CommandContext(context.Background(), "kubectl", args...))
		return string(out), err
	}
	create := func(object any) {
		data, err := json.Marshal(object)
		Expect(err).NotTo(HaveOccurred())
		cmd := utils.CommandContext(context.Background(), "kubectl", "create", "-f", "-")
		cmd.Stdin = strings.NewReader(string(data))
		out, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred(), "%s", out)
	}
	namespace := func(name string, labels map[string]string) *corev1.Namespace {
		return &corev1.Namespace{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
	}
	conditionField := func(name, field string) func() string {
		return func() string {
			out, _ := run("get", "namespace", name, "-o",
				`jsonpath={.status.conditions[?(@.type=="`+condition+`")].`+field+`}`)
			return strings.TrimSpace(out)
		}
	}

	BeforeAll(func() {
		setSuiteOutputDir("namespace-status")
		Expect(utils.LoadImageToKindClusterWithName(projectImage)).To(Succeed())
		args := append([]string{"upgrade", "--install", release, "chart/auth-operator", "-n", release, "--create-namespace"}, imageSetArgs()...)
		args = append(args, "--set", "controller.replicas=1", "--set", "webhookServer.replicas=1", "--wait", "--timeout", "5m")
		output, err := utils.Run(utils.CommandContext(context.Background(), "helm", args...))
		Expect(err).NotTo(HaveOccurred(), "%s", output)
		Expect(utils.WaitForWebhookReady(deployTimeout)).To(Succeed())

		create(&authorizationv1alpha1.BindDefinition{
			TypeMeta:   metav1.TypeMeta{APIVersion: authorizationv1alpha1.GroupVersion.String(), Kind: "BindDefinition"},
			ObjectMeta: metav1.ObjectMeta{Name: bdName},
			Spec: authorizationv1alpha1.BindDefinitionSpec{
				TargetName: bdName,
				Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: user}},
				RoleBindings: []authorizationv1alpha1.NamespaceBinding{{
					ClusterRoleRefs: []string{clusterRole},
					// The BindDefinition webhook only admits selectors on built-in ownership labels.
					NamespaceSelector: []metav1.LabelSelector{{MatchLabels: map[string]string{
						authorizationv1alpha1.LabelKeyTenant: gatedTenant,
					}}},
				}},
			},
		})
	})

	AfterAll(func() {
		if CurrentSpecReport().Failed() {
			utils.CollectOperatorLogs(release, 200)
		}
		// Keep the controller running until binding finalizers have completed.
		output, err := run("delete", "binddefinition", bdName, "--ignore-not-found", "--timeout=60s")
		Expect(err).NotTo(HaveOccurred(), "%s", output)
		output, err = run("delete", "clusterrole", clusterRole, "--ignore-not-found")
		Expect(err).NotTo(HaveOccurred(), "%s", output)
		for _, name := range []string{gatedNS, unselected, notOptedIn} {
			utils.CleanupNamespace(name)
		}
		helmOutput, err := utils.Run(utils.CommandContext(context.Background(), "helm", "uninstall", release, "-n", release, "--wait", "--timeout", "2m"))
		Expect(err).NotTo(HaveOccurred(), "%s", helmOutput)
		utils.CleanupNamespace(release)
	})

	It("gates the namespace until the RoleBinding grants its ClusterRole", func() {
		create(namespace(gatedNS, map[string]string{
			authorizationv1alpha1.LabelKeyOwner:  authorizationv1alpha1.OwnerTenant,
			authorizationv1alpha1.LabelKeyTenant: gatedTenant,
		}))

		By("reporting Pending while the referenced ClusterRole does not exist")
		bindingName := helpers.BuildBindingName(bdName, clusterRole)
		Eventually(func() error {
			_, err := run("get", "rolebinding", bindingName, "-n", gatedNS)
			return err
		}, reconcileTimeout, pollingInterval).Should(Succeed())
		Eventually(conditionField(gatedNS, "reason"), reconcileTimeout, pollingInterval).
			Should(Equal(string(authorizationv1alpha1.RoleBindingsPendingReason)))
		Expect(conditionField(gatedNS, "status")()).To(Equal(string(metav1.ConditionFalse)))
		output, _ := run("auth", "can-i", "create", "secrets", "-n", gatedNS, impersonate)
		// kubectl appends the RBAC reason, e.g. "no - RBAC: clusterrole ... not found".
		Expect(strings.TrimSpace(output)).To(HavePrefix("no"))

		By("becoming Ready once the ClusterRole exists")
		output, err := run("create", "clusterrole", clusterRole, "--verb=create,get", "--resource=secrets")
		Expect(err).NotTo(HaveOccurred(), "%s", output)
		output, err = run("wait", "namespace/"+gatedNS, "--for=condition="+condition, "--timeout=2m")
		Expect(err).NotTo(HaveOccurred(), "%s", output)
		Expect(conditionField(gatedNS, "reason")()).To(Equal(string(authorizationv1alpha1.RoleBindingsReconciledReason)))

		By("allowing the gated subject to create namespaced resources")
		Eventually(func() error {
			_, err := run("create", "secret", "generic", "poc-secret", "-n", gatedNS, "--from-literal=hello=world", impersonate)
			return err
		}, reconcileTimeout, pollingInterval).Should(Succeed())
	})

	It("reports NotRequired for an opted-in namespace no definition selects", func() {
		create(namespace(unselected, map[string]string{
			authorizationv1alpha1.LabelKeyOwner:  authorizationv1alpha1.OwnerTenant,
			authorizationv1alpha1.LabelKeyTenant: "nsstatus-other",
		}))
		Eventually(conditionField(unselected, "reason"), reconcileTimeout, pollingInterval).
			Should(Equal(string(authorizationv1alpha1.RoleBindingsNotRequiredReason)))
		Expect(conditionField(unselected, "status")()).To(Equal(string(metav1.ConditionTrue)))
	})

	It("leaves namespaces without the owner label untouched", func() {
		create(namespace(notOptedIn, map[string]string{authorizationv1alpha1.LabelKeyTenant: gatedTenant}))
		Eventually(func() error {
			_, err := run("get", "rolebinding", helpers.BuildBindingName(bdName, clusterRole), "-n", notOptedIn)
			return err
		}, reconcileTimeout, pollingInterval).Should(Succeed())
		Consistently(conditionField(notOptedIn, "type"), "10s", pollingInterval).Should(BeEmpty())
	})
})
