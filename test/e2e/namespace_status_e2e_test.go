//go:build e2e

// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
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
		disabledNS  = "t-nsstatus-disabled"
		gatedTenant = "nsstatus-gated"
		condition   = string(authorizationv1alpha1.RoleBindingsReadyCondition)
		// A condition owned by another field manager that the controller and the cleanup script must keep.
		otherCondition = "E2EUnrelatedCondition"

		pending     = string(authorizationv1alpha1.RoleBindingsPendingReason)
		failed      = string(authorizationv1alpha1.RoleBindingsFailedReason)
		notRequired = string(authorizationv1alpha1.RoleBindingsNotRequiredReason)
		reconciled  = string(authorizationv1alpha1.RoleBindingsReconciledReason)
	)
	impersonate := "--as=" + user

	run := func(args ...string) (string, error) {
		out, err := utils.Run(utils.CommandContext(context.Background(), "kubectl", args...))
		return string(out), err
	}
	mustRun := func(args ...string) string {
		out, err := run(args...)
		ExpectWithOffset(1, err).NotTo(HaveOccurred(), "%s", out)
		return out
	}
	stdin := func(manifest string, args ...string) error {
		cmd := utils.CommandContext(context.Background(), "kubectl", args...)
		cmd.Stdin = strings.NewReader(manifest)
		out, err := utils.Run(cmd)
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	tryCreate := func(object any) error {
		data, err := json.Marshal(object)
		if err != nil {
			return err
		}
		return stdin(string(data), "create", "-f", "-")
	}
	create := func(object any) {
		ExpectWithOffset(1, tryCreate(object)).To(Succeed())
	}
	apply := func(manifest string) {
		ExpectWithOffset(1, stdin(manifest, "apply", "-f", "-")).To(Succeed())
	}
	namespace := func(name string, labels map[string]string) *corev1.Namespace {
		return &corev1.Namespace{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
			ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}
	}
	tenantNamespace := func(name, tenant string) *corev1.Namespace {
		return namespace(name, map[string]string{
			authorizationv1alpha1.LabelKeyOwner:  authorizationv1alpha1.OwnerTenant,
			authorizationv1alpha1.LabelKeyTenant: tenant,
		})
	}
	field := func(args ...string) func() string {
		return func() string {
			out, _ := run(args...)
			return strings.TrimSpace(out)
		}
	}
	namespaceConditionField := func(name, conditionType, field string) func() string {
		return func() string {
			out, _ := run("get", "namespace", name, "-o",
				`jsonpath={.status.conditions[?(@.type=="`+conditionType+`")].`+field+`}`)
			return strings.TrimSpace(out)
		}
	}
	conditionField := func(name, field string) func() string {
		return namespaceConditionField(name, condition, field)
	}
	reasonOf := func(name string) func() string { return conditionField(name, "reason") }
	// resourceCondition reads one field of a status condition on a cluster-scoped resource.
	resourceCondition := func(resource, name, conditionType, field string) func() string {
		return func() string {
			out, _ := run("get", resource, name, "-o", `jsonpath={.status.conditions[?(@.type=="`+conditionType+`")].`+field+`}`)
			return strings.TrimSpace(out)
		}
	}
	bindDefinition := func(name, tenant string, roles []string, subjects ...rbacv1.Subject) *authorizationv1alpha1.BindDefinition {
		return &authorizationv1alpha1.BindDefinition{
			TypeMeta:   metav1.TypeMeta{APIVersion: authorizationv1alpha1.GroupVersion.String(), Kind: "BindDefinition"},
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: authorizationv1alpha1.BindDefinitionSpec{
				TargetName: name,
				Subjects:   subjects,
				RoleBindings: []authorizationv1alpha1.NamespaceBinding{{
					ClusterRoleRefs: roles,
					// The BindDefinition webhook only admits selectors on built-in ownership labels.
					NamespaceSelector: []metav1.LabelSelector{{MatchLabels: map[string]string{
						authorizationv1alpha1.LabelKeyTenant: tenant,
					}}},
				}},
			},
		}
	}
	userSubject := func(name string) rbacv1.Subject {
		return rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: name}
	}
	// rbacPolicy allows only RoleBindings to nsstatus-e2e-* ClusterRoles for User and ServiceAccount subjects in the listed namespaces.
	rbacPolicy := func(name string, namespaces ...string) string {
		return fmt.Sprintf(`apiVersion: authorization.t-caas.telekom.com/v1alpha1
kind: RBACPolicy
metadata:
  name: %s
spec:
  appliesTo:
    namespaces: [%s]
  bindingLimits:
    allowClusterRoleBindings: false
    # Limits ClusterRole references, including those in RoleBindings.
    clusterRoleBindingLimits:
      allowedRoleRefs: ["nsstatus-e2e-*"]
  subjectLimits:
    allowedKinds: [User, ServiceAccount]
`, name, strings.Join(namespaces, ", "))
	}
	restrictedBindDefinition := func(name, policyName, ns, role string) string {
		return fmt.Sprintf(`apiVersion: authorization.t-caas.telekom.com/v1alpha1
kind: RestrictedBindDefinition
metadata:
  name: %[1]s
spec:
  policyRef:
    name: %[2]s
  targetName: %[1]s
  subjects:
    - kind: User
      apiGroup: rbac.authorization.k8s.io
      name: %[1]s-user
  roleBindings:
    - namespace: %[3]s
      clusterRoleRefs: [%[4]s]
`, name, policyName, ns, role)
	}
	deleteAll := func(resource string, names ...string) {
		args := append([]string{"delete", resource, "--ignore-not-found", "--timeout=60s"}, names...)
		out, err := run(args...)
		ExpectWithOffset(1, err).NotTo(HaveOccurred(), "%s", out)
	}
	createClusterRole := func(name, resource string) {
		mustRun("create", "clusterrole", name, "--verb=get,list,watch,create,update,patch,delete", "--resource="+resource)
	}

	BeforeAll(func() {
		setSuiteOutputDir("namespace-status")
		Expect(utils.LoadImageToKindClusterWithName(projectImage)).To(Succeed())
		args := append([]string{"upgrade", "--install", release, "chart/auth-operator", "-n", release, "--create-namespace"}, imageSetArgs()...)
		args = append(args, "--set", "controller.replicas=1", "--set", "webhookServer.replicas=1", "--wait", "--timeout", "5m")
		output, err := utils.Run(utils.CommandContext(context.Background(), "helm", args...))
		Expect(err).NotTo(HaveOccurred(), "%s", output)
		Expect(utils.WaitForWebhookReady(deployTimeout)).To(Succeed())

		create(bindDefinition(bdName, gatedTenant, []string{clusterRole}, userSubject(user)))
	})

	AfterAll(func() {
		if CurrentSpecReport().Failed() {
			utils.CollectOperatorLogs(release, 200)
		}
		// Keep the controller running until binding finalizers have completed.
		deleteAll("binddefinition", bdName)
		deleteAll("clusterrole", clusterRole)
		for _, name := range []string{gatedNS, unselected, notOptedIn, disabledNS} {
			utils.CleanupNamespace(name)
		}
		helmOutput, err := utils.Run(utils.CommandContext(context.Background(), "helm", "uninstall", release, "-n", release, "--wait", "--timeout", "2m"))
		Expect(err).NotTo(HaveOccurred(), "%s", helmOutput)
		utils.CleanupNamespace(release)
	})

	It("gates the namespace until the RoleBinding grants its ClusterRole", func() {
		create(tenantNamespace(gatedNS, gatedTenant))

		By("reporting Pending while the referenced ClusterRole does not exist")
		bindingName := helpers.BuildBindingName(bdName, clusterRole)
		Eventually(func() error {
			_, err := run("get", "rolebinding", bindingName, "-n", gatedNS)
			return err
		}, reconcileTimeout, pollingInterval).Should(Succeed())
		Eventually(reasonOf(gatedNS), reconcileTimeout, pollingInterval).Should(Equal(pending))
		Expect(conditionField(gatedNS, "status")()).To(Equal(string(metav1.ConditionFalse)))
		output, _ := run("auth", "can-i", "create", "secrets", "-n", gatedNS, impersonate)
		// kubectl appends the RBAC reason, e.g. "no - RBAC: clusterrole ... not found".
		Expect(strings.TrimSpace(output)).To(HavePrefix("no"))

		By("becoming Ready once the ClusterRole exists")
		output, err := run("create", "clusterrole", clusterRole, "--verb=create,get", "--resource=secrets")
		Expect(err).NotTo(HaveOccurred(), "%s", output)
		output, err = run("wait", "namespace/"+gatedNS, "--for=condition="+condition, "--timeout=2m")
		Expect(err).NotTo(HaveOccurred(), "%s", output)
		Expect(reasonOf(gatedNS)()).To(Equal(reconciled))

		By("allowing the gated subject to create namespaced resources")
		Eventually(func() error {
			_, err := run("create", "secret", "generic", "poc-secret", "-n", gatedNS, "--from-literal=hello=world", impersonate)
			return err
		}, reconcileTimeout, pollingInterval).Should(Succeed())

		By("recording both transitions as events regarding the namespace in the default namespace")
		Eventually(field("events", "-n", "default", "--for", "namespace/"+gatedNS), reconcileTimeout, pollingInterval).
			Should(And(ContainSubstring(pending), ContainSubstring(reconciled)))
	})

	It("reports NotRequired for an opted-in namespace no definition selects", func() {
		create(tenantNamespace(unselected, "nsstatus-other"))
		Eventually(reasonOf(unselected), reconcileTimeout, pollingInterval).Should(Equal(notRequired))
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

	It("returns to Pending when a ClusterRole is deleted and stays Pending while missing-role-policy=error is retried", func() {
		const (
			strictBD     = "nsstatus-e2e-strict"
			strictRole   = "nsstatus-e2e-strict-role"
			strictNS     = "t-nsstatus-strict"
			strictTenant = "nsstatus-strict"
		)
		DeferCleanup(func() {
			deleteAll("binddefinition", strictBD)
			deleteAll("clusterrole", strictRole)
			utils.CleanupNamespace(strictNS)
		})

		By("reconciling a BindDefinition with missing-role-policy=error while its ClusterRole exists")
		createClusterRole(strictRole, "configmaps")
		// The webhook rejects the definition while it cannot see the ClusterRole yet.
		strict := bindDefinition(strictBD, strictTenant, []string{strictRole}, userSubject(strictBD+"-user"))
		strict.Annotations = map[string]string{
			authorizationv1alpha1.MissingRolePolicyAnnotation: string(authorizationv1alpha1.MissingRolePolicyError),
		}
		Eventually(func() error { return tryCreate(strict) }, reconcileTimeout, pollingInterval).Should(Succeed())
		create(tenantNamespace(strictNS, strictTenant))
		Eventually(reasonOf(strictNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))

		By("reporting Pending as soon as the referenced ClusterRole is deleted")
		deleteAll("clusterrole", strictRole)
		// Well below the 10 minute resync: only the ClusterRole watch can trigger this.
		Eventually(reasonOf(strictNS), "1m", pollingInterval).Should(Equal(pending))

		By("staying Pending while the BindDefinition is retried because of the missing role")
		// Deleting the owned RoleBinding makes the BindDefinition reconcile; it does not watch ClusterRoles.
		deleteAll("rolebinding", "-n", strictNS, helpers.BuildBindingName(strictBD, strictRole))
		Eventually(resourceCondition("binddefinition", strictBD, "Reconciling", "reason"), reconcileTimeout, pollingInterval).
			Should(Equal(string(authorizationv1alpha1.ReconcilingReasonRetrying)))
		Consistently(reasonOf(strictNS), "15s", pollingInterval).Should(Equal(pending))

		By("becoming Ready once the ClusterRole is recreated")
		createClusterRole(strictRole, "configmaps")
		Eventually(reasonOf(strictNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))
	})

	It("counts RestrictedBindDefinitions only inside their RBACPolicy scope and reports violations as Failed", func() {
		const (
			policyName = "nsstatus-e2e-policy"
			rbdRole    = "nsstatus-e2e-rbd-reader"
			rbdIn      = "nsstatus-e2e-rbd"
			rbdOut     = "nsstatus-e2e-rbd-out"
			inNS       = "t-nsstatus-rbd"
			outNS      = "t-nsstatus-rbd-out"
		)
		DeferCleanup(func() {
			deleteAll("restrictedbinddefinition", rbdIn, rbdOut)
			deleteAll("rbacpolicy", policyName)
			deleteAll("clusterrole", rbdRole)
			utils.CleanupNamespace(inNS)
			utils.CleanupNamespace(outNS)
		})

		createClusterRole(rbdRole, "configmaps")
		create(tenantNamespace(inNS, "nsstatus-rbd"))
		create(tenantNamespace(outNS, "nsstatus-rbd-out"))
		apply(rbacPolicy(policyName, inNS))
		Eventually(resourceCondition("rbacpolicy", policyName, "Ready", "status"), reconcileTimeout, pollingInterval).
			Should(Equal(string(metav1.ConditionTrue)))

		By("reporting Reconciled once a compliant RestrictedBindDefinition binds the namespace")
		apply(restrictedBindDefinition(rbdIn, policyName, inNS, rbdRole))
		Eventually(reasonOf(inNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))

		By("ignoring a RestrictedBindDefinition that targets a namespace outside its policy scope")
		apply(restrictedBindDefinition(rbdOut, policyName, outNS, rbdRole))
		Eventually(resourceCondition("restrictedbinddefinition", rbdOut, "PolicyCompliant", "status"), reconcileTimeout, pollingInterval).
			Should(Equal(string(metav1.ConditionFalse)))
		Consistently(reasonOf(outNS), "10s", pollingInterval).Should(Equal(notRequired))

		By("reporting Failed while a RestrictedBindDefinition in scope violates its policy")
		apply(restrictedBindDefinition(rbdIn, policyName, inNS, "admin"))
		Eventually(reasonOf(inNS), reconcileTimeout, pollingInterval).Should(Equal(failed))
		Expect(conditionField(inNS, "status")()).To(Equal(string(metav1.ConditionFalse)))
		Eventually(field("events", "-n", "default", "--for", "namespace/"+inNS, "--types=Warning"), reconcileTimeout, pollingInterval).
			Should(ContainSubstring(failed))

		By("recovering once the violation is fixed")
		apply(restrictedBindDefinition(rbdIn, policyName, inNS, rbdRole))
		Eventually(reasonOf(inNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))

		By("counting the other RestrictedBindDefinition once the policy scope covers its namespace")
		apply(rbacPolicy(policyName, inNS, outNS))
		Eventually(reasonOf(outNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))
	})

	It("stays Pending while a RestrictedBindDefinition skips a missing ServiceAccount subject", func() {
		const (
			policyName = "nsstatus-e2e-sa-policy"
			rbdName    = "nsstatus-e2e-sa"
			rbdRole    = "nsstatus-e2e-sa-reader"
			saNS       = "t-nsstatus-sa"
			saName     = "nsstatus-e2e-deployer"
		)
		DeferCleanup(func() {
			deleteAll("restrictedbinddefinition", rbdName)
			deleteAll("rbacpolicy", policyName)
			deleteAll("clusterrole", rbdRole)
			utils.CleanupNamespace(saNS)
		})
		createClusterRole(rbdRole, "configmaps")
		create(tenantNamespace(saNS, "nsstatus-sa"))
		apply(rbacPolicy(policyName, saNS))
		Eventually(resourceCondition("rbacpolicy", policyName, "Ready", "status"), reconcileTimeout, pollingInterval).
			Should(Equal(string(metav1.ConditionTrue)))

		By("reporting Pending while the RoleBinding lacks the ServiceAccount that does not exist yet")
		// The policy does not allow creating ServiceAccounts, so the controller binds only the User.
		apply(strings.Replace(restrictedBindDefinition(rbdName, policyName, saNS, rbdRole), "  roleBindings:", fmt.Sprintf(`    - kind: ServiceAccount
      name: %s
      namespace: %s
  roleBindings:`, saName, saNS), 1))
		Eventually(func() error {
			_, err := run("get", "rolebinding", helpers.BuildBindingName(rbdName, rbdRole), "-n", saNS)
			return err
		}, reconcileTimeout, pollingInterval).Should(Succeed())
		Eventually(resourceCondition("restrictedbinddefinition", rbdName, "ServiceAccountRefsReady", "status"), reconcileTimeout, pollingInterval).
			Should(Equal(string(metav1.ConditionFalse)))
		Eventually(reasonOf(saNS), reconcileTimeout, pollingInterval).Should(Equal(pending))
		Consistently(reasonOf(saNS), "10s", pollingInterval).Should(Equal(pending))

		By("becoming Ready once the ServiceAccount exists and is bound")
		mustRun("create", "serviceaccount", saName, "-n", saNS)
		Eventually(reasonOf(saNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))
	})

	It("follows namespaced Roles, namespace selection changes and definition deletion", func() {
		const (
			roleBD     = "nsstatus-e2e-role"
			roleName   = "nsstatus-e2e-ns-role"
			roleNS     = "t-nsstatus-role"
			roleTenant = "nsstatus-role"
		)
		DeferCleanup(func() {
			deleteAll("binddefinition", roleBD)
			utils.CleanupNamespace(roleNS)
		})
		createRole := func() {
			mustRun("create", "role", roleName, "-n", roleNS, "--verb=get,list", "--resource=configmaps")
		}
		create(tenantNamespace(roleNS, roleTenant))
		def := bindDefinition(roleBD, roleTenant, nil, userSubject(roleBD+"-user"))
		def.Spec.RoleBindings[0].RoleRefs = []string{roleName}
		create(def)

		By("reporting Pending while the referenced Role does not exist in the namespace")
		Eventually(func() error {
			_, err := run("get", "rolebinding", helpers.BuildBindingName(roleBD, roleName), "-n", roleNS)
			return err
		}, reconcileTimeout, pollingInterval).Should(Succeed())
		Eventually(reasonOf(roleNS), reconcileTimeout, pollingInterval).Should(Equal(pending))

		By("following creation and deletion of the Role")
		createRole()
		Eventually(reasonOf(roleNS), "1m", pollingInterval).Should(Equal(reconciled))
		deleteAll("role", "-n", roleNS, roleName)
		Eventually(reasonOf(roleNS), "1m", pollingInterval).Should(Equal(pending))
		createRole()
		Eventually(reasonOf(roleNS), "1m", pollingInterval).Should(Equal(reconciled))

		By("reporting NotRequired once a label change deselects the namespace, and Reconciled once it is selected again")
		mustRun("label", "namespace", roleNS, "--overwrite", authorizationv1alpha1.LabelKeyTenant+"=nsstatus-role-other")
		Eventually(reasonOf(roleNS), "1m", pollingInterval).Should(Equal(notRequired))
		mustRun("label", "namespace", roleNS, "--overwrite", authorizationv1alpha1.LabelKeyTenant+"="+roleTenant)
		Eventually(reasonOf(roleNS), "1m", pollingInterval).Should(Equal(reconciled))

		By("reporting NotRequired once the only selecting definition is deleted")
		deleteAll("binddefinition", roleBD)
		Eventually(reasonOf(roleNS), "1m", pollingInterval).Should(Equal(notRequired))
	})

	It("reports Reconciled for an aggregated ClusterRole only once it contains its fragment rules", func() {
		const (
			aggBD     = "nsstatus-e2e-agg"
			aggRole   = "nsstatus-e2e-aggregated"
			fragment  = "nsstatus-e2e-agg-fragment"
			aggNS     = "t-nsstatus-agg"
			aggTenant = "nsstatus-agg"
			aggLabel  = "e2e.t-caas.telekom.com/nsstatus-aggregate"
		)
		DeferCleanup(func() {
			deleteAll("binddefinition", aggBD)
			deleteAll("clusterrole", aggRole, fragment)
			utils.CleanupNamespace(aggNS)
		})
		create(tenantNamespace(aggNS, aggTenant))
		create(bindDefinition(aggBD, aggTenant, []string{aggRole}, userSubject(aggBD+"-user")))
		Eventually(reasonOf(aggNS), reconcileTimeout, pollingInterval).Should(Equal(pending))

		// The fragment comes first, so the empty aggregate never looks complete; a RoleDefinition with aggregateFrom
		// also creates its aggregate after the fragments exist.
		By("creating a fragment and then the empty aggregated ClusterRole that selects it")
		apply(fmt.Sprintf(`apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: %[2]s
  labels: {%[3]s: "true"}
rules:
  - apiGroups: [""]
    resources: [configmaps]
    verbs: [create, get]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: %[1]s
aggregationRule:
  clusterRoleSelectors:
    - matchLabels: {%[3]s: "true"}
rules: []
`, aggRole, fragment, aggLabel))
		Eventually(reasonOf(aggNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))
		// No retry: Reconciled must not be reported before kube-controller-manager copied the fragment rules.
		Expect(field("get", "clusterrole", aggRole, "-o", "jsonpath={.rules[*].resources}")()).To(ContainSubstring("configmaps"))
		// The API server authorizes from its own RBAC cache, which may lag behind for a moment.
		Eventually(field("auth", "can-i", "create", "configmaps", "-n", aggNS, "--as="+aggBD+"-user"), reconcileTimeout, pollingInterval).
			Should(Equal("yes"))
	})

	It("reports Failed while two definitions generate the same RoleBinding name with different roles", func() {
		const (
			dupTenant = "nsstatus-dup"
			dupNS     = "t-nsstatus-dup"
			// "nsstatus-e2e-dup-x" + "nsstatus-e2e-dup-role" and "nsstatus-e2e-dup" + "x-nsstatus-e2e-dup-role"
			// both produce the RoleBinding "nsstatus-e2e-dup-x-nsstatus-e2e-dup-role-binding".
			firstBD, firstRole   = "nsstatus-e2e-dup-x", "nsstatus-e2e-dup-role"
			secondBD, secondRole = "nsstatus-e2e-dup", "x-nsstatus-e2e-dup-role"
		)
		Expect(helpers.BuildBindingName(firstBD, firstRole)).To(Equal(helpers.BuildBindingName(secondBD, secondRole)))
		DeferCleanup(func() {
			deleteAll("binddefinition", firstBD, secondBD)
			deleteAll("clusterrole", firstRole, secondRole)
			utils.CleanupNamespace(dupNS)
		})
		createClusterRole(firstRole, "configmaps")
		createClusterRole(secondRole, "secrets")
		create(tenantNamespace(dupNS, dupTenant))
		create(bindDefinition(firstBD, dupTenant, []string{firstRole}, userSubject(firstBD+"-user")))
		Eventually(reasonOf(dupNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))

		By("reporting Failed once a second definition claims the same RoleBinding name")
		create(bindDefinition(secondBD, dupTenant, []string{secondRole}, userSubject(secondBD+"-user")))
		Eventually(reasonOf(dupNS), reconcileTimeout, pollingInterval).Should(Equal(failed))
		Expect(conditionField(dupNS, "message")()).To(HavePrefix("2 definition(s)"))
		Consistently(reasonOf(dupNS), "10s", pollingInterval).Should(Equal(failed))
		Eventually(field("events", "-n", "default", "--for", "namespace/"+dupNS, "--types=Warning"), reconcileTimeout, pollingInterval).
			Should(ContainSubstring(failed))

		By("reporting Reconciled once the conflicting definition is deleted")
		deleteAll("binddefinition", secondBD)
		Eventually(reasonOf(dupNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))
	})

	It("keeps the last condition while the namespace terminates", func() {
		const (
			terminatingNS = "t-nsstatus-terminating"
			hold          = "e2e.t-caas.telekom.com/hold"
		)
		releaseHold := func() {
			_, _ = run("patch", "namespace", terminatingNS, "--type=merge", "-p", `{"metadata":{"finalizers":null}}`)
		}
		DeferCleanup(func() {
			releaseHold()
			utils.CleanupNamespace(terminatingNS)
		})
		ns := tenantNamespace(terminatingNS, gatedTenant)
		ns.Finalizers = []string{hold}
		create(ns)
		bindingName := helpers.BuildBindingName(bdName, clusterRole)
		Eventually(reasonOf(terminatingNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))

		By("not reporting Pending when deletion removes the RoleBindings")
		mustRun("delete", "namespace", terminatingNS, "--wait=false")
		Eventually(field("get", "namespace", terminatingNS, "-o", "jsonpath={.status.phase}"), reconcileTimeout, pollingInterval).
			Should(Equal(string(corev1.NamespaceTerminating)))
		Eventually(func() string {
			out, _ := run("get", "rolebinding", bindingName, "-n", terminatingNS, "--ignore-not-found", "-o", "name")
			return strings.TrimSpace(out)
		}, reconcileTimeout, pollingInterval).Should(BeEmpty())
		Consistently(reasonOf(terminatingNS), "15s", pollingInterval).Should(Equal(reconciled))
	})

	It("removes the condition with the owner label even when another field manager co-owns it", func() {
		// The first spec left gatedNS Reconciled.
		Expect(reasonOf(gatedNS)()).To(Equal(reconciled))

		By("letting another field manager co-own the condition and add an unrelated one")
		coOwned := map[string]string{"type": condition}
		for _, key := range []string{"status", "reason", "message", "lastTransitionTime"} {
			coOwned[key] = conditionField(gatedNS, key)()
		}
		status, err := json.Marshal(map[string]any{
			"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]string{"name": gatedNS},
			"status": map[string]any{"conditions": []map[string]string{coOwned, {
				"type": otherCondition, "status": "True", "reason": "E2E",
				"message": "owned by another field manager", "lastTransitionTime": "2026-01-01T00:00:00Z",
			}}},
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(stdin(string(status), "apply", "--server-side", "--subresource=status",
			"--field-manager=nsstatus-e2e-co-owner", "-f", "-")).To(Succeed())
		Expect(field("get", "namespace", gatedNS, "--show-managed-fields", "-o", "jsonpath={.metadata.managedFields[*].manager}")()).
			To(And(ContainSubstring("nsstatus-e2e-co-owner"), ContainSubstring("auth-operator/namespace-status")))

		By("removing the condition, and only that condition, when the owner label is removed")
		mustRun("label", "namespace", gatedNS, authorizationv1alpha1.LabelKeyOwner+"-")
		Eventually(conditionField(gatedNS, "type"), reconcileTimeout, pollingInterval).Should(BeEmpty())
		Expect(namespaceConditionField(gatedNS, otherCondition, "status")()).To(Equal("True"))

		By("reporting the condition again once the owner label is restored")
		mustRun("label", "namespace", gatedNS, authorizationv1alpha1.LabelKeyOwner+"="+authorizationv1alpha1.OwnerTenant)
		Eventually(reasonOf(gatedNS), reconcileTimeout, pollingInterval).Should(Equal(reconciled))
	})

	Context("with Flux", Ordered, Label("flux"), func() {
		const (
			fluxNS        = "flux-system"
			registryNS    = "nsstatus-e2e-registry"
			fluxBD        = "nsstatus-e2e-flux"
			fluxRole      = "nsstatus-e2e-flux-configmaps"
			tenantSA      = "nsstatus-e2e-tenant"
			fluxNSName    = "t-nsstatus-flux"
			fluxTenant    = "nsstatus-flux"
			failedNSName  = "t-nsstatus-flux-failed"
			failedTenant  = "nsstatus-flux-failed"
			failedPolicy  = "nsstatus-e2e-flux-policy"
			failedRBD     = "nsstatus-e2e-flux-violation"
			source        = "nsstatus-e2e"
			ksNamespaces  = "nsstatus-e2e-namespaces"
			ksApps        = "nsstatus-e2e-apps"
			ksFailed      = "nsstatus-e2e-failed"
			appConfigMap  = "nsstatus-e2e-app"
			artifactRepo  = "nsstatus-e2e"
			artifactTag   = "v1"
			fluxReadyPath = `jsonpath={.status.conditions[?(@.type=="Ready")].%s}`
		)
		// The health check documented for this condition (PR #682).
		const healthCheckExprs = `
  healthCheckExprs:
    - apiVersion: v1
      kind: Namespace
      inProgress: >-
        !has(status.conditions) ||
        !status.conditions.exists(c, c.type == 'AuthOperatorRoleBindingsReady')
      failed: >-
        status.conditions.exists(c, c.type == 'AuthOperatorRoleBindingsReady' &&
        c.reason == 'AuthOperatorRoleBindingsFailed')
      current: >-
        status.conditions.exists(c, c.type == 'AuthOperatorRoleBindingsReady' &&
        c.status == 'True')`
		kustomization := func(name, path, extra string) string {
			return fmt.Sprintf(`apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata:
  name: %s
  namespace: %s
spec:
  interval: 10m
  retryInterval: 15s
  timeout: 5m
  prune: false
  path: ./%s
  sourceRef:
    kind: OCIRepository
    name: %s
%s
`, name, fluxNS, path, source, extra)
		}
		ksReady := func(name, field string) func() string {
			return func() string {
				out, _ := run("get", "kustomization", name, "-n", fluxNS, "-o", fmt.Sprintf(fluxReadyPath, field))
				return strings.TrimSpace(out)
			}
		}
		tenantNamespaceYAML := func(name, tenant string) string {
			return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %s
  labels:
    %s: %s
    %s: %s
`, name, authorizationv1alpha1.LabelKeyOwner, authorizationv1alpha1.OwnerTenant, authorizationv1alpha1.LabelKeyTenant, tenant)
		}

		BeforeAll(func() {
			dir, err := os.MkdirTemp("", "nsstatus-flux-")
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(os.RemoveAll, dir)

			By("installing source-controller and kustomize-controller from the pinned Flux release")
			manifest := downloadFluxInstall(dir)
			DeferCleanup(func() {
				_, _ = run("delete", "-f", manifest, "--ignore-not-found", "--timeout=2m")
			})
			installFlux(manifest)

			By("serving the Kustomization sources from an in-cluster OCI registry")
			DeferCleanup(utils.CleanupNamespace, registryNS)
			apply(registryManifest(registryNS))
			mustRun("rollout", "status", "deployment/registry", "-n", registryNS, "--timeout=3m")
			port := freeLocalPort()
			stop := startPortForward(registryNS, "svc/registry", port, 5000)
			defer stop()
			artifact := fluxArtifact(map[string]string{
				"namespaces/namespace.yaml": tenantNamespaceYAML(fluxNSName, fluxTenant),
				"apps/configmap.yaml": fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata:
  name: %s
  namespace: %s
data:
  hello: world
`, appConfigMap, fluxNSName),
				"failed/namespace.yaml": tenantNamespaceYAML(failedNSName, failedTenant),
			})
			Eventually(func() error {
				return pushOCIArtifact(fmt.Sprintf("127.0.0.1:%d", port), artifactRepo, artifactTag, artifact)
			}, reconcileTimeout, pollingInterval).Should(Succeed())

			By("granting kustomize-controller namespace creation and the tenant ServiceAccount the gated ClusterRole")
			mustRun("create", "serviceaccount", tenantSA, "-n", fluxNS)
			DeferCleanup(func() {
				deleteAll("binddefinition", fluxBD)
				deleteAll("clusterrole", fluxRole)
				for _, name := range []string{fluxNSName, failedNSName} {
					utils.CleanupNamespace(name)
				}
			})
			// Since #617, kustomize-controller needs a BindDefinition grant to create tenant namespaces.
			flux := bindDefinition(fluxBD, fluxTenant, []string{fluxRole},
				rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: "kustomize-controller", Namespace: fluxNS},
				rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: tenantSA, Namespace: fluxNS})
			flux.Spec.ExternalServiceAccountRefs = []authorizationv1alpha1.SARef{
				{Name: "kustomize-controller", Namespace: fluxNS}, {Name: tenantSA, Namespace: fluxNS},
			}
			flux.Spec.RoleBindings[0].NamespaceSelector = append(flux.Spec.RoleBindings[0].NamespaceSelector,
				metav1.LabelSelector{MatchLabels: map[string]string{authorizationv1alpha1.LabelKeyTenant: failedTenant}})
			create(flux)

			DeferCleanup(func() {
				deleteAll("kustomization", "-n", fluxNS, ksApps, ksNamespaces, ksFailed)
				deleteAll("ocirepository", "-n", fluxNS, source)
			})
			apply(fmt.Sprintf(`apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata:
  name: %s
  namespace: %s
spec:
  interval: 10m
  insecure: true
  url: oci://registry.%s.svc.cluster.local:5000/%s
  ref:
    tag: %s
`, source, fluxNS, registryNS, artifactRepo, artifactTag))
			Eventually(func() string {
				out, _ := run("get", "ocirepository", source, "-n", fluxNS, "-o", fmt.Sprintf(fluxReadyPath, "status"))
				return strings.TrimSpace(out)
			}, reconcileTimeout, pollingInterval).Should(Equal("True"))
		})

		AfterAll(func() {
			if CurrentSpecReport().Failed() {
				for _, args := range [][]string{
					{"get", "kustomizations,ocirepositories", "-n", fluxNS, "-o", "yaml"},
					{"logs", "-n", fluxNS, "deployment/kustomize-controller", "--tail=200"},
				} {
					out, _ := run(args...)
					GinkgoWriter.Printf("$ kubectl %s\n%s\n", strings.Join(args, " "), out)
				}
			}
		})

		It("holds a dependent Kustomization until auth-operator reports the namespace RoleBindings", func() {
			impersonateTenant := "--as=system:serviceaccount:" + fluxNS + ":" + tenantSA
			apply(kustomization(ksNamespaces, "namespaces", "  wait: true"+healthCheckExprs))
			apply(kustomization(ksApps, "apps", fmt.Sprintf("  serviceAccountName: %s\n  dependsOn:\n    - name: %s", tenantSA, ksNamespaces)))

			By("keeping the namespace Kustomization in progress while the namespace is Pending")
			Eventually(reasonOf(fluxNSName), reconcileTimeout, pollingInterval).Should(Equal(pending))
			Consistently(ksReady(ksNamespaces, "status"), "20s", pollingInterval).ShouldNot(Equal("True"))
			Eventually(ksReady(ksApps, "reason"), reconcileTimeout, pollingInterval).Should(Equal("DependencyNotReady"))
			output, _ := run("auth", "can-i", "create", "configmaps", "-n", fluxNSName, impersonateTenant)
			Expect(strings.TrimSpace(output)).To(HavePrefix("no"))
			_, err := run("get", "configmap", appConfigMap, "-n", fluxNSName)
			Expect(err).To(HaveOccurred(), "the dependent Kustomization must not apply before the gate opens")

			By("applying the dependent Kustomization as the tenant once the ClusterRole exists")
			createClusterRole(fluxRole, "configmaps")
			Eventually(ksReady(ksNamespaces, "status"), "3m", pollingInterval).Should(Equal("True"))
			Eventually(ksReady(ksApps, "status"), "3m", pollingInterval).Should(Equal("True"))
			mustRun("get", "configmap", appConfigMap, "-n", fluxNSName)
		})

		It("fails the namespace Kustomization early when a selecting definition fails", func() {
			DeferCleanup(func() {
				deleteAll("restrictedbinddefinition", failedRBD)
				deleteAll("rbacpolicy", failedPolicy)
			})
			apply(rbacPolicy(failedPolicy, failedNSName))
			Eventually(resourceCondition("rbacpolicy", failedPolicy, "Ready", "status"), reconcileTimeout, pollingInterval).
				Should(Equal(string(metav1.ConditionTrue)))
			// admin is outside the policy's allowed role references.
			apply(restrictedBindDefinition(failedRBD, failedPolicy, failedNSName, "admin"))
			Eventually(resourceCondition("restrictedbinddefinition", failedRBD, "PolicyCompliant", "status"), reconcileTimeout, pollingInterval).
				Should(Equal(string(metav1.ConditionFalse)))

			apply(kustomization(ksFailed, "failed", "  wait: true"+healthCheckExprs))
			Eventually(reasonOf(failedNSName), reconcileTimeout, pollingInterval).Should(Equal(failed))
			// The timeout is 5m; the failed expression must end the health check well before that.
			// Every retry resets Ready to Progressing for a moment, so read status and message together.
			ready := `{.status.conditions[?(@.type=="Ready")]`
			Eventually(field("get", "kustomization", ksFailed, "-n", fluxNS, "-o", "jsonpath="+ready+".status}: "+ready+".message}"), "2m", pollingInterval).
				Should(And(HavePrefix("False: failed early due to stalled resources"),
					ContainSubstring("Namespace/"+failedNSName+" status: 'Failed'")))
		})
	})

	It("exports NamespaceStatus reconcile results as metrics", func() {
		const scraper = "nsstatus-e2e-metrics"
		DeferCleanup(func() {
			deleteAll("clusterrolebinding", scraper)
			deleteAll("clusterrole", scraper)
			_, _ = run("delete", "serviceaccount", scraper, "-n", release, "--ignore-not-found")
		})
		mustRun("create", "serviceaccount", scraper, "-n", release)
		mustRun("create", "clusterrole", scraper, "--verb=get", "--non-resource-url=/metrics")
		mustRun("create", "clusterrolebinding", scraper, "--clusterrole="+scraper, "--serviceaccount="+release+":"+scraper)
		token := strings.TrimSpace(mustRun("create", "token", scraper, "-n", release, "--duration=10m"))

		port := freeLocalPort()
		stop := startPortForward(release, "svc/"+release+"-metrics", port, 8080)
		defer stop()
		// Earlier specs produced Pending (requeue), Failed (degraded), settled (success) and not opted-in (skipped) namespaces.
		Eventually(func() (string, error) {
			status, body, err := requestMetrics(context.Background(), "https", port, token)
			if err != nil {
				return "", err
			}
			if status != http.StatusOK {
				return "", fmt.Errorf("metrics returned HTTP %d", status)
			}
			return body, nil
		}, reconcileTimeout, pollingInterval).Should(And(
			ContainSubstring(`auth_operator_reconcile_total{controller="NamespaceStatus",result="requeue"}`),
			ContainSubstring(`auth_operator_reconcile_total{controller="NamespaceStatus",result="degraded"}`),
			ContainSubstring(`auth_operator_reconcile_total{controller="NamespaceStatus",result="success"}`),
			ContainSubstring(`auth_operator_reconcile_total{controller="NamespaceStatus",result="skipped"}`),
			ContainSubstring(`auth_operator_reconcile_duration_seconds_count{controller="NamespaceStatus"}`),
		))
	})

	It("stops reporting when disabled, and the cleanup script removes only the stale condition", func() {
		By("disabling the controller with namespaceStatusConcurrency=0")
		args := []string{"upgrade", release, "chart/auth-operator", "-n", release, "--reuse-values",
			"--set", "controller.namespaceStatusConcurrency=0", "--wait", "--timeout", "5m"}
		output, err := utils.Run(utils.CommandContext(context.Background(), "helm", args...))
		Expect(err).NotTo(HaveOccurred(), "%s", output)
		Expect(field("get", "deployment", "-n", release, "-l", "control-plane=controller-manager",
			"-o", "jsonpath={.items[0].spec.template.spec.containers[0].args}")()).
			To(ContainSubstring("--namespacestatus-concurrency=0"))
		// helm --wait waited for the new pod; the old one must be gone before it could still report.
		Eventually(field("get", "pods", "-n", release, "-l", "control-plane=controller-manager", "-o", "name"), deployTimeout, pollingInterval).
			Should(Not(ContainSubstring("\n")))

		create(tenantNamespace(disabledNS, gatedTenant))
		Eventually(func() error {
			_, err := run("get", "rolebinding", helpers.BuildBindingName(bdName, clusterRole), "-n", disabledNS)
			return err
		}, reconcileTimeout, pollingInterval).Should(Succeed())
		Consistently(conditionField(disabledNS, "type"), "15s", pollingInterval).Should(BeEmpty())

		script := func(dryRun string) string {
			out, err := utils.Run(utils.CommandContext(context.Background(), "env", "DRY_RUN="+dryRun,
				"bash", "hack/remove-namespace-rolebindings-condition.sh"))
			Expect(err).NotTo(HaveOccurred(), "%s", out)
			return string(out)
		}
		By("listing the stale conditions with DRY_RUN=true")
		Expect(script("true")).To(And(
			ContainSubstring("would remove "+condition+" from namespace "+gatedNS),
			ContainSubstring("would remove "+condition+" from namespace "+unselected)))
		Expect(reasonOf(gatedNS)()).To(Equal(reconciled))

		By("removing them and keeping other conditions")
		Expect(script("false")).To(ContainSubstring("removed " + condition + " from namespace " + gatedNS))
		Expect(conditionField(gatedNS, "type")()).To(BeEmpty())
		Expect(conditionField(unselected, "type")()).To(BeEmpty())
		Expect(namespaceConditionField(gatedNS, otherCondition, "status")()).To(Equal("True"))
	})
})
