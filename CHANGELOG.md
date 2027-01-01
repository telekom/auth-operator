# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Publish the CRD Go types as the separate module
  `github.com/telekom/auth-operator/api`, so consumers of the types no longer
  inherit the operator's dependencies. The release workflow tags
  `api/vX.Y.Z` for every release tag `vX.Y.Z`. Consumers that switch to the
  module must upgrade or drop their requirement on the root module to a
  version without `api/` to avoid `ambiguous import` errors. The root module
  is not meant to be imported by other modules; releases need only the tag.
- Add the webhook flags `--webhook-ca-validity`, `--webhook-cert-validity`,
  `--webhook-cert-renew-before` and `--webhook-cert-check-interval`, and the
  matching Helm values under `webhookServer.certificates`, to set the
  lifetimes of the certificates the webhook cert rotator generates. Unset,
  they keep cert-controller's defaults (CA 10 years, serving certificate
  1 year, renewal 90 days before expiry, check every 12 hours). The webhook
  server refuses to start unless check interval < renew before < certificate
  validity <= CA validity. The CA validity does not apply to a CA provided in
  `webhookServer.certificateAuthority` (#661).
- Add the optional Helm values `webhookServer.certificateAuthority.certificate`
  and `webhookServer.certificateAuthority.privateKey`. The webhook cert rotator
  keeps the provided CA instead of generating one, so the CA can be part of the
  API server authorization webhook kubeconfig before the cluster is bootstrapped.
  The private key must be a PKCS#1 RSA key; the chart rejects other key formats (#642).
- Add the optional Helm value
  `webhookServer.certificateAuthority.additionalTrustedCertificates`. The
  admission webhooks trust these CA certificates in addition to the provided
  CA, so a staged CA rotation keeps admission working while webhook replicas
  still serve a certificate from the old CA (#658).
- Optional node-scoped pod deletion guard for delegated identities
  (`podDeletionGuard`, `--pod-deletion-guard`, default off): a Pod DELETE by an
  identity selected by the webhook's `matchConditions` is allowed only on the
  node and for the user named in a target ConfigMap; a missing or unreadable
  ConfigMap denies (fail closed). Other identities never reach the webhook.
- Every binary takes `--log-format` (`text`, the default, or `json` with one
  JSON object per line), `--log-level` (`error`, `warn`, `info`, `debug`)
  next to `--verbosity`, and the `LOG_FORMAT`, `LOG_LEVEL` and
  `LOG_VERBOSITY` environment variables. Helm: `global.logFormat`, and
  `global.logLevel` now also accepts a level name. Defaults are unchanged.
- [Logging Reference](docs/logging-reference.md): every log message by binary,
  component and level, the authorization decision fields, personal data and
  verbosity guidance, kept in sync with the code by `go test ./hack/logref`.
- The controller reports an `AuthOperatorRoleBindingsReady` condition on
  Namespaces labelled `t-caas.telekom.com/owner`. It is `True` once every
  RoleBinding that BindDefinitions and RestrictedBindDefinitions require in the
  namespace exists with the expected owner, roleRef and subjects and the
  referenced Role/ClusterRole exists, aggregated ClusterRoles with the rules of
  their fragments (`AuthOperatorRoleBindingsReconciled`), or
  when no definition selects the namespace
  (`AuthOperatorRoleBindingsNotRequired`). It is `False` with
  `AuthOperatorRoleBindingsPending` while bindings, subjects or roles are still
  missing, and with `AuthOperatorRoleBindingsFailed` when an owning definition
  is stalled, violates its
  RBACPolicy, or collides with another definition's RoleBinding name. Messages
  carry counts only; the controller logs the names. RestrictedBindDefinitions
  only count inside their RBACPolicy's `appliesTo` scope, and their policy
  violations only while the current RBACPolicy still rejects them. `True`
  confirms the RBAC objects auth-operator observed; each API server authorizes
  from its own RBAC cache, so dependent applies must retry a short-lived
  `Forbidden`.
  Pending namespaces are rechecked with backoff (10 s to 5 minutes), settled
  ones every 10 minutes, and creating or deleting a referenced role
  re-evaluates them immediately. GitOps tools can gate
  namespaced resources on it, for example with a Flux Kustomization
  `healthCheckExprs` entry for `v1/Namespace` and `dependsOn`. Removing the
  owner label removes the condition; after disabling the controller or rolling
  back, `hack/remove-namespace-rolebindings-condition.sh` removes stale
  conditions. Changes are recorded as events regarding the namespace, stored in
  the `default` namespace. Reconciles are reported with
  `controller="NamespaceStatus"` in the reconcile metrics. The new
  `--namespacestatus-concurrency` flag (Helm:
  `controller.namespaceStatusConcurrency`, default `1`, `0` disables) controls
  the reconciler; `helm upgrade --reuse-values` from older releases omits it
  and keeps the default.

### Changed

- **The operator now also deletes roles and bindings from a restore.** It deletes
  a binding when its definition does not contain it any more, and a role or
  binding when its definition is deleted or blocked. The object must have the
  managed-by label, the source annotations and the generated name for this
  definition, and a `managedFields` entry of the operator. An object that has an
  owner is not affected.

  **Upgrade note:** the deletion starts right after the update and also applies
  after every later restore. Whoever still needs such access must add it to the
  definition **before** the update. List the restored objects first and compare
  them with the definition in the last two columns. Compare the subjects and
  rules too: an object that the definition contains gets its owner back and the
  subjects and rules of the definition. Also check that the roles and the
  RBACPolicy that a definition needs exist. The operator removes the bindings
  and roles of a definition that is blocked, now also restored ones. Until the
  update, a definition with a new entry can report an ownership conflict.

  ```bash
  kubectl get clusterroles,roles,clusterrolebindings,rolebindings -A \
    -l app.kubernetes.io/managed-by=auth-operator -o json | jq -r '
    .items[] | select(.metadata.ownerReferences == null)
    | [.kind, .metadata.namespace // "-", .metadata.name,
       .metadata.annotations["authorization.t-caas.telekom.com/source-kind"] // "-",
       .metadata.annotations["authorization.t-caas.telekom.com/source-name"] // "-"]
    | @tsv'
  ```

- **BREAKING:** RoleDefinition, BindDefinition, RBACPolicy,
  RestrictedRoleDefinition and RestrictedBindDefinition are no longer
  `Stalled` after an error that the controller retries, such as a forbidden,
  conflicting or timed out API request. They report `Reconciling=True` with the
  new reason `Retrying` and stay `Ready=False`. Helm and Flux therefore keep
  waiting instead of failing at once, and the namespace condition
  `AuthOperatorRoleBindingsReady` reports `AuthOperatorRoleBindingsPending`
  instead of `AuthOperatorRoleBindingsFailed` for such errors. `Stalled` remains for errors
  that need a person, such as ownership conflicts, invalid specs and missing
  permissions of an impersonated ServiceAccount. Alerts that match `Stalled`
  for API errors must also match the reason `Retrying`, or use
  `auth_operator_reconcile_total{result="error"}`, which is unchanged.
  The condition message names the kind of error, also for ownership conflicts,
  rate limiting and API server errors.
- **BREAKING:** A BindDefinition blocked by `missing-role-policy: error`, and a
  RestrictedRoleDefinition or RestrictedBindDefinition whose RBACPolicy is
  missing or being deleted, report `Reconciling=True` with reason `Retrying`
  instead of `Stalled`. They recover without a change once the roles or the
  policy exist. Helm and Flux therefore wait for them and report a role or
  policy that never arrives only when their timeout ends. As before, the
  bindings and roles of these definitions are removed meanwhile. Alerts that
  match `Stalled` for these cases must also match `Retrying`. The Stalled reason
  `MissingRoleRefs`, which only release candidates of v0.5.0 had, is no longer
  set.
- `auth-operator` reports command errors (for example a missing kubeconfig)
  as an error log line, `command failed`, instead of cobra's `Error:` text
  and usage.
- `hack/verify-rendered-rbac.go` and `hack/benchmark` report failures as klog
  error lines (`E<date> ... "rendered RBAC verification failed" err="..."`,
  `"creator-tracking benchmark failed"`) instead of the bare error text;
  `verify-rendered-rbac` logs a missing argument as `invalid arguments` and
  exits with status 2. Use `--log-format=json` for machine-readable output.
- **BREAKING (Go API):** the CRD admission webhooks moved from
  `api/authorization/v1alpha1` to `internal/webhook/authorization/v1alpha1`,
  so the API package no longer imports operator packages. The
  `(*T).SetupWebhookWithManager` methods, the `*Validator` types and the
  validation helpers (`ValidateWebhookAuthorizer`,
  `ValidateRoleDefinitionAggregateFrom`, `AddonNamespaceSelectorIsScoped`,
  `ValidateNamespaceAdmissionSelectorLabelGroups`) now live under `internal/`
  and cannot be imported from outside this module; there is no public
  replacement. `AuthZConditionType`, `AuthZConditionReason` and
  `AuthZConditionMessage` are now defined in the API package and
  `pkg/conditions` aliases them. Webhook paths, manifests and admission
  behavior are unchanged.

### Fixed

- A definition owns its generated ClusterRoles, Roles, ClusterRoleBindings and
  RoleBindings again after a restore from a backup. Velero restores them without
  owner references. The operator then reported an ownership conflict that did
  not end, and each attempt stopped at the first such RoleBinding, so bindings
  in other namespaces came late. The operator now takes over an object that has
  no owner and carries its own label and source annotations for this definition.
  It recreates a RoleBinding that has another `roleRef`. Other existing objects
  are still refused, and restored ServiceAccounts without an owner count as
  external.
- The operator no longer deletes a ServiceAccount that is still needed when the
  account changes right before the delete: its owner was removed, another
  BindDefinition started to use it, or it was replaced by a new account. The
  delete is now valid only for the version that was checked. If the account
  changed, the operator reads it again and decides again. It also finishes when
  the account changes before each attempt.
- A ServiceAccount keeps its UID and its tokens when it moves from one
  BindDefinition to another one that is not reconciled yet. The old
  BindDefinition, also a deleted one, now keeps the account for up to 2 minutes
  until the new one owns it. Its bindings are removed at once. The deletion of
  such a BindDefinition can therefore take up to 2 minutes, and longer if the
  operator restarts in that time.
- Creating a BindDefinition or RoleDefinition right after its CRD no longer
  fails for up to 30 seconds with `cannot set blockOwnerDeletion in this case
  because cannot find RESTMapping` on API servers that run the
  `OwnerReferencesPermissionEnforcement` admission plugin. The owner references
  on generated ClusterRoles, Roles, ClusterRoleBindings and RoleBindings now set
  `blockOwnerDeletion: false`, as those of the restricted kinds already do. The
  first reconcile after the upgrade updates each existing object once.
- A healthy, unchanged WebhookAuthorizer no longer stops matching for up to 60
  seconds at a time. The periodic reconcile wrote `Ready=False` and could lose
  the following `Ready=True` write to a stale cache; meanwhile the authorization
  webhook skipped the authorizer, including its `deniedPrincipals` and
  `impersonationVerbPolicy: Deny`. An authorizer that is Ready for its current
  generation now stays Ready while it is re-validated.
- A BindDefinition that keeps failing is retried with exponential backoff. The
  controller reacted to its own status writes, so it started the next attempt at
  once and sent hundreds of requests per second. Changes of the spec, labels and
  annotations, deletion, and changes of generated ClusterRoleBindings and
  RoleBindings are still handled at once. ServiceAccounts are corrected at the
  next periodic reconcile, as before, and now so is a status or finalizer edited
  by hand: within 60 seconds, or up to 5 minutes while referenced roles are
  missing.
- All RBAC controllers retry a failed object at least every 60 seconds. The
  backoff grew to 1000 seconds, so a refused removal of access could stay in
  place for up to 17 minutes after the cause was gone.
- The namespace condition `AuthOperatorRoleBindingsReady` no longer reports
  `True` while a RoleBinding that no definition requires any more still exists,
  for example because the API server refused to delete it after the namespace
  left a BindDefinition or the BindDefinition was deleted. It now reports
  `AuthOperatorRoleBindingsPending` until the RoleBinding is gone. During a
  normal removal the condition can be `False` for a moment. If the
  RestrictedBindDefinition controller is disabled, leftover RoleBindings of its
  definitions keep the condition `False` until they are deleted by hand.
- The namespace condition `AuthOperatorRoleBindingsReady` is removed after the
  owner label is removed, also when the controller's cache is far behind. The
  condition could stay if it was written shortly before the label was removed.
- A lasting error in one binding of a BindDefinition, for example a name that
  somebody else owns, no longer prevents the removal of its outdated bindings,
  also while the BindDefinition is being deleted. The same now applies to a
  RestrictedBindDefinition with a ServiceAccount error. After a rename the old
  binding is therefore removed even if the new one cannot be created yet.
- A deleted BindDefinition no longer disappears while the API server refuses to
  delete one of its outdated bindings. It stays until the API server
  has accepted the deletion of all its bindings.
- The `Deleted` condition of a BindDefinition or RoleDefinition says why the
  cleanup does not finish. If the cleanup fails, it is `False` and the message
  names the kind of error, for example `authorization denied`. A refused outdated
  binding left it `True` before, and a refused binding of the spec gave `False`
  without a reason. The condition stays `False` during retries instead of
  changing twice per attempt, and is `True` again once the cleanup has succeeded.

### Security

- **BREAKING:** RoleDefinition and RestrictedRoleDefinition now honor
  `restrictedResources[].verbs` instead of excluding every matching resource
  regardless of its verbs (#671). Valid explicit lists retain unlisted
  permissions, including non-connect subresource permissions. As a safety
  exception, any matching resource restriction fully excludes `exec`, `attach`,
  `portforward` and `proxy` subresources, even for partial verb lists.

  **Upgrade note:** audit resource restrictions before upgrading. Use
  `verbs: ["*"]` where full exclusion is intended. Matching resource restrictions
  can remove intended connect access; audit generated roles and other RBAC grants.
  The schema requires `verbs`; do not omit it.
  Discovery adds `bind` and `escalate` to `roles` and `clusterroles`, even
  though `kubectl api-resources` does not show them. Read-only RBAC restrictions
  must exclude these verbs as well as ordinary writes, or use `["*"]` for full
  exclusion. `bind` plus permission to create ClusterRoleBindings can allow
  binding `cluster-admin`.
  RestrictedRoleDefinitions using valid explicit verb lists to satisfy a policy's
  `forbiddenResources` become noncompliant and have their owned RBAC deleted;
  replace those lists with `["*"]` before upgrading. Partial restrictions can
  also violate `forbiddenResourceVerbs` and cause owned RBAC deletion; ensure
  applicable restrictions cover every forbidden verb, or use `["*"]` for full
  exclusion. Partial restrictions can also increase the generated rule count
  beyond `roleLimits.maxRulesPerRole`, making the RestrictedRoleDefinition
  noncompliant and deleting its owned role. Check affected definitions against
  their policy limits in staging with comparable API discovery before upgrading.
  Use `["*"]` where full exclusion is intended, or review limits and permissions
  with the policy owner. Admission validates resource
  restriction verbs against the `restrictedVerbs` grammar and 63-character limit,
  and warns about partial read restrictions, about entries that may leave `bind` or
  `escalate`, and about verbs that Kubernetes does not use. A list such as `[read]`
  no longer excludes anything. Existing entries containing invalid verbs
  exclude the entire matching resource and generate a warning on update. A
  discovered `"*"` verb is omitted when any matching verb restriction applies.

- **BREAKING:** emergency namespace authorization (`use` on
  `escalationguards.breakglass.t-caas.telekom.com/platform-emergency`, #616)
  now admits only namespaces of the cluster's own tenant, set with
  `--emergency-namespace-tenant` (Helm `webhookServer.emergencyNamespaceTenant`).
  Since v0.5.0-rc.22 it admitted CREATE, UPDATE and DELETE of every tenant's
  namespaces, and `cluster-admin` satisfies the review through its wildcard
  rule, so any cluster-admin binding could change or delete other tenants'
  namespaces regardless of its BindDefinition scope (#640).

  **Upgrade note:** emergency authorization admits nothing until
  `webhookServer.emergencyNamespaceTenant` is set; the webhook logs a startup
  warning while it is unset and refuses to start when the value is not a valid
  label value. BindDefinition grants are unaffected. Set `webhookServer.emergencyNamespaceCrossTenant: "true"`
  (`--emergency-namespace-cross-tenant=true`) to restore the cluster-wide
  scope; this is a transitional escape hatch and may be removed in a future
  release.

- **BREAKING:** on Namespace CREATE, a ServiceAccount is authorized only by
  namespace grants in non-restricted BindDefinitions with RoleBindings; it no
  longer inherits ownership from its hosting namespace, **including when it
  has no BindDefinition grant at all**. Previously a ServiceAccount without
  grants inherited, so removing its last grant widened its access. A match
  includes group subjects such as `system:serviceaccounts:<namespace>`;
  `*-namespaced-reader-restricted` and `clusterRoleBindings`-only
  BindDefinitions do not count. UPDATE keeps the exact-match hosting-namespace
  fallback, and the privileged and `tdgMigration` bypasses are unchanged
  (#617).

  **Upgrade note:** every namespace-creating ServiceAccount without a
  BindDefinition grant loses inheritance and its namespace CREATEs are denied.
  This includes platform controllers such as
  `flux-system/kustomize-controller` and `flux-system/helm-controller` unless
  `tdgMigration` bypasses them. Before upgrading, for each affected
  ServiceAccount do one of the following:

  - Add an explicit BindDefinition grant for every owner it creates namespaces
    for, for example:

    ```yaml
    apiVersion: authorization.t-caas.telekom.com/v1alpha1
    kind: BindDefinition
    metadata:
      name: flux-platform-namespaces
    spec:
      targetName: flux-platform-namespaces
      subjects:
        - kind: ServiceAccount
          name: kustomize-controller
          namespace: flux-system
        - kind: ServiceAccount
          name: helm-controller
          namespace: flux-system
      # Flux owns these ServiceAccounts; without this list auth-operator
      # would create and own them if they do not exist yet.
      externalServiceAccountRefs:
        - name: kustomize-controller
          namespace: flux-system
        - name: helm-controller
          namespace: flux-system
      roleBindings:
        - clusterRoleRefs: ["view"]
          namespaceSelector:
            - matchLabels:
                t-caas.telekom.com/owner: platform
    ```

    This also creates a `view` RoleBinding for both controllers in every
    platform-owned namespace.

  - Or have a cluster administrator annotate it with
    `t-caas.telekom.com/inherit-hosting-namespace-ownership: "true"`.
  - Or, temporarily for all ServiceAccounts, set
    `--strict-sa-namespace-ownership=false` (Helm
    `webhookServer.strictSANamespaceOwnership: "false"`).

  The annotation and the flag are transitional escape hatches and may be
  removed in a future release. To find affected ServiceAccounts, search the
  API server audit log for namespace `create` requests by
  `system:serviceaccount:*` users, or list ServiceAccounts that may create
  namespaces but are not a ServiceAccount subject of any grant (group
  subjects need a manual check):

  ```sh
  kubectl get binddefinitions -o json | jq -r '.items[]
    | select(.metadata.name | endswith("-namespaced-reader-restricted") | not)
    | select((.spec.roleBindings // []) | length > 0)
    | .spec.subjects[] | select(.kind == "ServiceAccount")
    | "\(.namespace):\(.name)"' | sort -u > granted.txt
  kubectl get serviceaccounts -A \
    -o jsonpath='{range .items[*]}{.metadata.namespace}:{.metadata.name}{"\n"}{end}' |
    while read -r sa; do
      grep -qx "$sa" granted.txt && continue
      [ "$(kubectl auth can-i create namespaces --as="system:serviceaccount:$sa" 2>/dev/null)" = yes ] && echo "$sa"
    done
  ```

  A new ValidatingAdmissionPolicy
  (Kubernetes 1.30+) lets only `kubernetes-admin` and `system:masters` set,
  change or remove the annotation. It is on by default: Helm
  `webhookServer.inheritHostingNamespaceOwnershipGuard` (`auto` renders it
  when the cluster serves the v1 VAP API, `disabled` turns it off) and
  kustomize `config/webhook/serviceaccount_ownership_annotation_vap.yaml`
  (remove it on clusters older than 1.30). **RBAC:** the webhook ClusterRole now needs `get` on
  ServiceAccounts; the Helm chart grants it when `namespaceAdmission.enabled`
  and kustomize in `config/webhook/rbac.yaml`. Custom ClusterRoles must add it,
  otherwise ServiceAccount namespace CREATEs fail closed with HTTP 500.
- The webhook server requires TLS 1.2 or later. For TLS 1.2 it accepts only
  ECDHE cipher suites with AES-GCM or ChaCha20-Poly1305; TLS 1.3 keeps Go's
  defaults. Opt out with `--webhook-tls-go-defaults=true` (Helm:
  `webhookServer.tlsGoDefaults: true`). Transitional; may be removed in a
  future release.
- `/authorize` accepts only `POST` (else `405` with `Allow: POST`) with
  `Content-Type: application/json` (else `415`). Opt out with
  `--disable-authorize-request-checks=true` (Helm:
  `webhookServer.disableAuthorizeRequestChecks: true`). Transitional; may be
  removed in a future release.
- `/authorize` access log at verbosity 2: caller address, method, status code
  and latency. The SubjectAccessReview body and tokens are not logged.
- A wildcard resource (`*` or `*/<subresource>`) in a RestrictedRoleDefinition's
  `spec.constrainedImpersonation.actions` no longer bypasses RBACPolicy
  `roleLimits.forbiddenResourceVerbs`. Previously `resources: ["*"]` passed a
  policy that forbade, for example, `impersonate-on:user-info:get` on
  `secrets`, although the generated role grants it. Such
  RestrictedRoleDefinitions now report `PolicyCompliant=False` and their
  generated role is deprovisioned; list the permitted resources explicitly.

### CI

- New E2E job "E2E Provided Webhook CA": installs the chart with a CA generated
  beforehand through a real API server authorization chain, checks the rotator
  keeps it and every webhook trusts it, and rotates to a new CA without TLS
  failures of admission requests (#658).
- Fix a race in the benchmark lifecycle static checks: the signal test read the
  build child PID before the Docker shim had written it. Failing static checks
  now name the failing line.
- Output Delta Comment runs on `workflow_run` after Output Delta completes,
  instead of on `pull_request_target`, which GitHub blocks by default since
  2026-12-02 and which made the workflow fail with `startup_failure` on every
  PR. It runs from main without PR code, looks the PR up through the GitHub
  API and reads only allow-listed values and at most 1 MiB of diff from the
  artifacts. Output Delta now starts on every PR so the comment is still
  posted when no output-delta input changed; its jobs skip in that case.

## [0.5.0-rc.21] — Pre-release

### CI

- Security scanner findings and errors are now advisory: they produce warnings
  and one current-head PR comment instead of failing CI. Build, test, lint,
  REUSE and license gates stay blocking. Dependency tracking uses native GitHub
  Dependabot only; issue auto-close is disabled (#609).

## [0.5.0-rc.20] — Pre-release

### Security

- Build with Go 1.26.10. Go 1.26.9 is affected by CVE-2026-111943 in the
  crypto/x509 standard library package (fixed in 1.26.10) (#608).

## [0.5.0-rc.19] — Pre-release

No GitHub release was published for this tag: the release image scan failed.
rc.20 (Go 1.26.10, CVE-2026-111943) passed it.

### Security

- Build with Go 1.26.9 and golang.org/x/net 0.61.0. Go 1.26.6 is affected by
  standard library vulnerabilities in net/http, html/template, net/textproto
  and crypto/tls (GO-2026-6617 and others, fixed in 1.26.9); x/net 0.59.0 is
  affected by GO-2026-6617 (fixed in 0.60.0) (#606).

### Changed

- Dependency and GitHub Actions bumps (#602, #604, #607).

## [0.5.0-rc.18] — Pre-release

### Documentation

- Removed internal deployment references, the architecture diagrams and an
  unreferenced requirements document from the public repository; examples use
  reserved domains. The release workflow reads the Artifactory location from
  repository secrets (#597, #598).

### Refactored

- Reuse standard library and apimachinery helpers for collections and
  conditions; remove test-only adapters and obsolete benchmark checks; use
  native `actions/setup-go` Go version detection. No behavior change (#594,
  #595, #596).

## [0.5.0-rc.17] — Pre-release

### Refactored

- Adopt `t-caas-go-library/certrotation` for webhook certificate rotation (#589).
- Remove redundant SSA tests and forwarding helpers left after the library
  adoption (#593).

## [0.5.0-rc.16] — Pre-release

### Added

- Add `addon` namespace ownership with the `t-caas.telekom.com/addon` identity
  label, selector-derived ownership and ServiceAccount inheritance. Authorized
  updates preserve immutable ownership; add-on namespaces are not implicitly
  deletion-protected (#592).

### Fixed

- Select compatible namespace ownership on CREATE using the request name and
  submitted labels instead of merging alternative selector grants. Reject
  ambiguous derivation so multiple pinned add-on terms cannot choose the wrong
  add-on identity based on selector order (#592).
- Preserve exact-ownership ServiceAccount namespace UPDATE fallback when a
  subject-matching BindDefinition only contains unrelated namespace selectors.
  Unchanged updates no longer derive labels from selectors that do not match
  (#592).
- Give add-on ownership the same non-platform migration behavior as third-party
  ownership: protected-label bypass principals with TDG migration enabled can
  reclassify among tenant, third-party and add-on categories, replacing identity
  labels. Legacy non-platform namespaces can be adopted as add-ons; platform
  transitions and ordinary-user reclassification remain denied (#592).
- Require BindDefinition and RestrictedBindDefinition namespace-selector terms
  targeting add-ons to pin a single non-empty add-on name. Broad owner
  `Exists`/`NotIn` terms must pin an identity or explicitly exclude add-ons.
  Namespace webhooks independently block unpinned selectors for add-on
  operations, including legacy BindDefinitions and unchanged ownership updates.
  **Security tightening:** replace broad add-on grants with separate pinned
  terms before upgrading; metadata-only spec-validation fast paths remain (#592).

### Refactored

- Adopt the `t-caas-go-library` SSA, patch, rate-limit, namespace-selector and
  discovery-tracker packages (#580, #590).

## [0.5.0-rc.15] — Pre-release

### Changed

- Go dependency bumps (#591).

## [0.5.0-rc.14] — Pre-release

### Tests

- Characterization tests for SSA, webhook/discovery and the certificate,
  condition and tracing platform code ahead of the library migration (#586,
  #587, #588).

## [0.5.0-rc.13] — Pre-release

### Refactored

- Remove unused E2E, benchmark and cleanup helpers and prefer the standard
  library (#581).

### Changed

- Dependency and GitHub Actions bumps (#583, #584, #585).

### Documentation

- Contributor guidance requires reuse of upstream libraries before writing
  helpers (#582).

## [0.5.0-rc.12] — Pre-release

### Fixed

- Let BindDefinitions become ready after applying bindings for explicitly external
  ServiceAccounts, even before their provider creates them. Missing external
  subjects remain visible in status without deadlocking providers that depend on
  their RBAC being ready (#570).
- Skip unchanged RoleBinding and ClusterRoleBinding applies when the
  auth-operator field manager already owns the desired fields, so a steady-state
  reconciliation sends no writes (#577).

### Changed

- Dependency and GitHub Actions bumps (#572, #573, #578, #579).

## [0.5.0-rc.11] — Pre-release

### Added

- Authorization webhook bridge for BindDefinition RoleBindings opted in with
  `spec.roleBindings[].authorizeBeforeBinding: true`: `/authorize` grants the
  access before the RoleBinding exists. Opt-in CRD field and new metric; the
  API-server authorization webhook must be configured separately (#567).

### Security

- Remove the vulnerable runtime tzdata layer, provide a writable metrics
  directory for the scratch runtime image, and run release and security scans
  with the current Trivy engine (#571).

## [0.5.0-rc.10] — Pre-release

No GitHub release was published for this tag; rc.11 repairs the release image
and scans.

### Changed

- Dependency and GitHub Actions bumps, including `google.golang.org/grpc`
  1.84.0 and `k8s.io/streaming` 0.37.1 (#560, #561, #562, #565).

### Tests

- End-to-end test for protected namespace admission and access with a custom
  allowed label domain (#564).

## [0.5.0-rc.9] — Pre-release

### Added

- Opt-in creator tracking through Kubernetes `MutatingAdmissionPolicy`, with
  creator and contributor annotations, protected update behavior, and native
  Kubernetes and Kyverno examples. Performance measurements and the default
  decision remain pending; see `docs/creator-tracking.md` (#536, #541, #542,
  #544).
- Namespace deletion protection: platform-owned namespaces
  (`t-caas.telekom.com/owner=platform`) and namespaces opted in via the
  `t-caas.telekom.com/deletion-protection=enabled` label can only be deleted
  after setting the `t-caas.telekom.com/allow-deletion="true"` annotation
  (deliberate two-step); removing the protection labels from a protected
  namespace requires the same annotation, so protection cannot be sidestepped
  by stripping the label first. `kube-system`, `kube-public`, `kube-node-lease`,
  `default`, and any names in `namespaceDeletionProtection.extraProtectedNamespaces`
  are never deletable. Enforced by a ValidatingAdmissionPolicy (Kubernetes
  >= 1.30, primary) and the namespace validating webhook (fallback), plus a
  standalone manifest at `docs/examples/namespace-deletion-protection-vap.yaml`
  for clusters without auth-operator. **Behavior change:** bypass principals
  (`kubernetes-admin`, `system:masters`, bypass ServiceAccounts) can no longer
  delete protected namespaces without the annotation, and the annotation never
  unlocks system namespaces; disable via
  `namespaceDeletionProtection.enabled=false` for emergency rollback (#535).

### Fixed

- Accept the built-in `t-caas.telekom.com/protected` selector key even when
  custom namespace-selector label domains replace the default (#563).
- API discovery reports errors and empty results as unchanged, keeps the
  previous cache on an empty refresh, and no longer duplicates core `v1`
  entries (#549).

### Changed

- Dependency and GitHub Actions bumps (#537, #538, #539, #540, #545, #546,
  #547, #548, #550, #551, #553, #555, #556, #558).

### CI

- Fix the scheduled tool update check for digest-pinned images, enable
  indirect Go dependency updates, and keep `github.com/google/cel-go` below
  0.32.0, which moved to the `cel.dev/cel-go` module path (#557, #559).

## [0.5.0-rc.8] — Pre-release

### Added

- `spec.externalServiceAccountRefs` on BindDefinition: listed ServiceAccounts
  are used as binding subjects but never created, adopted, updated or deleted
  (#533).
- Configurable namespace-selector label groups for BindDefinition and
  RestrictedBindDefinition admission (webhook flag and Helm value), defaulting
  to `t-caas.telekom.com` (#531).

### Fixed

- Keep BindDefinitions ready when an external SSA manager (for example Flux)
  takes over label fields of a generated ServiceAccount: the ServiceAccount is
  reclassified as external and the takeover is reported through a condition,
  event, annotation and metric (#532).
- Allow `t-caas.telekom.com/*` keys in BindDefinition namespace selectors so
  releases using `t-caas.telekom.com/protected` can be rolled back (#530).
- Evaluate `t-caas.telekom.com/protected` from the submitted Namespace on
  CREATE, keep `DoesNotExist` selectors from authorizing protected namespaces,
  and make the protected classification immutable for non-bypass identities
  (#534).

### Security

- Build with Go 1.26.6 and golang.org/x/mod 0.40.0 for standard library
  advisories and CVE-2026-56864/CVE-2026-56865 (#529).

### Changed

- Dependency, base image and GitHub Actions bumps (#524, #525, #526, #527, #528).

## [0.5.0-rc.7] — Pre-release

### CI

- Closed a Dependabot blind spot: the `github-actions` ecosystem was only
  configured for the repo root, so actions pinned inside
  `.github/actions/*/action.yml` composite actions (`actions/setup-go`,
  `docker/setup-buildx-action`, `docker/login-action`) never got scanned and
  had silently drifted behind versions already used elsewhere in the repo.
  Bumped all three and added a `dependabot.yml` entry per composite-action
  directory to prevent recurrence.

## [0.5.0-rc.6] — Pre-release

### Documentation

- Added `docs/flux-impersonation-rbac.md`, documenting the RBAC an authorization
  layer must grant a Flux `Kustomization`/`HelmRelease` reconciling under an
  impersonated ServiceAccount, the `nonResourceURLs` API-discovery requirement a
  namespaced `Role` cannot express, and the opaque `failed to get server groups:
  unknown` failure mode when a grant is missing.

## [0.5.0-rc.5] — Pre-release

### Changed

- Forced the remaining transitive Go dependencies (grpc, k8s.io/apiserver-adjacent
  packages, OPA/cert-controller-adjacent packages, golang.org/x/{crypto,exp,telemetry},
  go.etcd.io/*, go.opentelemetry.io/contrib/*, and others) to their latest published
  releases via `replace` directives, since upstream modules still declare older
  minimum versions in their own `go.mod`. None of these packages are imported by
  this module directly; `go list -m -u all` now reports zero outdated modules.

## [0.5.0-rc.4] — Pre-release

### Changed

- Refreshed direct Go modules, Helm, security scanners, and E2E fixture
  dependencies to their latest available releases (#519).

## [0.5.0-rc.3] — Pre-release

### Changed

- Bumped the `distroless/static-debian12` container base image digest and the `actions-minor-patch` GitHub Actions group to their latest patched releases (#517, #518).

## [0.5.0-rc.2] — Pre-release

### Changed

- RestrictedRoleDefinition enforces immutable `spec.policyRef`, `spec.targetRole`, `spec.targetName`, and `spec.targetNamespace` after creation. RestrictedBindDefinition enforces immutable `spec.policyRef` and `spec.targetName` after creation. RoleDefinition now also enforces immutable `spec.targetNamespace`. To change these fields, recreate the resource with the desired values.
- BindDefinition and RestrictedBindDefinition now reject a single `roleBindings[]` entry that references the same name through both `roleRefs` and `clusterRoleRefs`, because both would target the same generated RoleBinding name with different immutable `roleRef.kind` values.
- RestrictedRoleDefinition now requires explicit `RBACPolicy.spec.roleLimits`: set `allowRoles: true` for namespaced `Role` targets and `allowClusterRoles: true` for `ClusterRole` targets. Existing policies that omit `roleLimits` must be updated before creating or reconciling restricted role resources.
- RBACPolicy `defaultAssignment` matches are exclusive per requester. Users, groups, or ServiceAccounts that match more than one default policy are rejected until assignments are made non-overlapping.
- RBACPolicy ServiceAccount auto-create now requires a bounded creation scope. When `subjectLimits.serviceAccountLimits.creation.allowAutoCreate=true`, set either `allowedCreationNamespaces` or `allowedCreationNamespaceSelector`.

### Fixed

- RestrictedBindDefinition and RestrictedRoleDefinition now deprovision owned RBAC resources when their referenced RBACPolicy is missing, preventing stale access after policy deletion or drift.
- RestrictedBindDefinition and RestrictedRoleDefinition cleanup now discovers owned resources from fresh API state instead of relying on potentially stale controller cache indexes.
- Namespace webhooks now return a generic internal admission error to clients while logging detailed API and selector failures server-side.
- RestrictedBindDefinition now prunes generated ServiceAccounts that are no longer desired, preserves same-owner generated ServiceAccounts when adoption is disabled, cleans ServiceAccounts by owner reference, and clears stale generated/external ServiceAccount and missing-role status when deprovisioned.
- RestrictedBindDefinition now immediately reconciles selector-based RoleBindings on namespace label changes so label removals prune stale RoleBindings without waiting for the periodic resync.
- Restricted owner references no longer request `blockOwnerDeletion`, avoiding unnecessary finalizer-update permissions for impersonated apply identities.
- Impersonated apply client caching is bounded to prevent unbounded controller lifetime growth from distinct policy identities.
- The Helm chart no longer grants ConfigMap access for leader election; controller-runtime uses the `coordination.k8s.io` Lease lock.

### CI

- Security scans now fail on gosec and high/critical/medium Helm-template Trivy findings instead of reporting them as green advisory output.
- Helm-template Trivy scans now use a documented `.trivyignore` allowlist for the operator's intentional privileged RBAC findings, keeping new unsuppressed findings blocking.
- Output delta now fails PR feedback generation when expected-ready samples do not become Ready, expected missing-role samples do not report the exact missing ref, expected policy-denied samples do not report the exact policy violation, or expected authorization-denied impersonation samples do not stall with authorization-denied status.

## [0.4.0-rc.13] — Pre-release

### Added

- ServiceAccount namespace label inheritance: when no BindDefinition matches, SAs can create/update namespaces inheriting ownership labels from their source namespace as a last-resort fallback (#202, #213)
- `MaxItems` validation on `RestrictedResources` and `RestrictedVerbs` fields to enforce bounded input sizes (#218)

### Fixed

- WebhookAuthorizer metrics now cleaned up on CR deletion, preventing stale metric series (#215)
- Namespace mutating webhook now registers the UPDATE operation, fixing label inheritance on namespace updates (#216)
- Periodic drift-correction requeue added to WebhookAuthorizer controller to self-heal configuration drift (#214)
- Repeated label key checks in `getLabelsFromNamespaceSelector()` replaced with set-based lookup (#156)
- Stale resource defaults in kustomize base configs (#199)
- Incorrect `OTEL_EXPORTER_OTLP_ENDPOINT` environment variable documentation (#217)
- `--namespace` flag default documentation corrected in README (#222)

### Documentation

- End-user documentation improvements for operator guide (#221)
- Missing BindDefinition status fields added to API reference (#220)
- Documentation drift in `docs/operator-guide.md` — Helm Values section now matches current chart defaults (#199)

### CI

- `govulncheck` and `gosec` pinned to specific versions for reproducible builds (#219)
- `anchore/sbom-action` bumped from 0.23.0 to 0.23.1 (#200)
- `sigstore/cosign-installer` bumped from 4.0.0 to 4.1.0 (#201)
- Release workflow: `helm-release` job now depends on `release` job to prevent upload-before-creation race

## [0.4.0-rc.12] — Pre-release

### Added

- OpenSSF Scorecard workflow for security posture tracking (#77)
- `gosec` static security analysis in CI (#80)
- `dependency-review-action` workflow for supply-chain integrity (#80)
- Copilot reusable prompt for Helm chart changes (#81)
- Package-level `doc.go` documentation for all packages (#82)
- CEL `XValidation` rules for `BindDefinitionSpec`, `RoleDefinitionSpec`, and `WebhookAuthorizerSpec` for server-side schema validation (#50, #111)
- OpenAPI `MaxLength`, `MaxItems` constraints on `Principal`, `BindDefinitionSpec`, `WebhookAuthorizerSpec`, `ClusterBinding`, and `NamespaceBinding` fields (#111)
- WebhookAuthorizer condition types and controller for status management (#116, #123)
- Validating admission webhook for WebhookAuthorizer (#125)
- Informer-based caching and field index for WebhookAuthorizer (#126)
- WebhookAuthorizer integration and E2E tests (#127)
- Prometheus metrics for WebhookAuthorizer handler (#119)
- Structured audit logging for WebhookAuthorizer (#120)
- Breakglass-compatibility label (`t-caas.telekom.com/breakglass-compatible`) to generated ClusterRoles (#118)
- Version-specific filtering for RestrictedAPIs (#117)
- OpenTelemetry tracing support (#124)
- Configurable missing-role-ref validation policy for BindDefinition (#121)
- ClusterRole aggregation labels and `aggregateFrom` for RoleDefinition (#122)
- Parallel reconciliation with configurable concurrency (#128)
- Cache-aware SSA patchhelper to reduce API server load (#165)
- NetworkPolicies in Helm chart (#115)
- Webhook validation for subject kinds and field immutability (#170)
- Rate limiting for `/authorize` endpoint (`authorizeRateLimit`, `authorizeRateBurst`) (#174)
- Metrics authentication and safe leader election defaults (#173)
- Helm `values.schema.json` for strict input validation (#180)
- Multi-persona review prompts and AGENTS.md (#130, #136)
- Test coverage for metrics, cert rotator, cmd, and namespace webhook (#112)

### Changed

- **Breaking:** `BindDefinition` now requires at least one `clusterRoleBindings` or `roleBindings` with a referenced role and at least one `subject` — enforced by CEL validation on create/update (#111)
- **Breaking:** Webhook server defaults to 2 replicas with PDB enabled (#178)
- **Breaking:** Memory limits increased from 128Mi to 256Mi for both controller and webhook (#178)
- `Principal.Groups` `MaxItems` increased from 64 to 256 to accommodate corporate OIDC/LDAP providers (#111)
- `terminationGracePeriodSeconds` increased from 10 to 35 (#178)
- RBAC hardened: split ServiceAccounts, least-privilege ClusterRole (#179)

### Fixed

- Race condition in webhook ready flag using `atomic.Bool` (#76)
- Bare TODO comments now reference tracking issues (#82)
- Cache-backed client in integration test suite for field-indexed queries (#129)
- Error handling and code quality in controller helpers (#169)
- Terminator controller memory leak with cache improvements (#168)
- Legacy single-object `roleBindings` format during unmarshal (#197)
- Google patent license allowed in dependency review; fix GO-2026-4559 (#188)
- Security hardening and documentation improvements (#177)
- Cert rotation TOCTOU race via atomic rename (#178)

### Performance

- Optimized namespace fan-out in BindDefinition controller (#176)

### Refactored

- Extract `Handle()` into focused helpers in webhook handlers (#114)
- Centralize webhook bypass logic and denial messages (#171)
- Remove deprecated `InjectDecoder` and improve code docs (#175)
- Deduplicate namespace resolution in BindDefinition controller (#172)

## [0.4.0-rc.5] — Pre-release

### Added

- Helm chart with additional configuration options
- CRD resource preservation in discovery roles until fully deleted
- EditorConfig and standardized ignore files

### Fixed

- CI release workflows for SBOM attestation and image signature verification

[Unreleased]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.21...HEAD
[0.5.0-rc.21]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.20...v0.5.0-rc.21
[0.5.0-rc.20]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.19...v0.5.0-rc.20
[0.5.0-rc.19]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.18...v0.5.0-rc.19
[0.5.0-rc.18]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.17...v0.5.0-rc.18
[0.5.0-rc.17]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.16...v0.5.0-rc.17
[0.5.0-rc.16]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.15...v0.5.0-rc.16
[0.5.0-rc.15]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.14...v0.5.0-rc.15
[0.5.0-rc.14]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.13...v0.5.0-rc.14
[0.5.0-rc.13]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.12...v0.5.0-rc.13
[0.5.0-rc.12]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.11...v0.5.0-rc.12
[0.5.0-rc.11]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.10...v0.5.0-rc.11
[0.5.0-rc.10]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.9...v0.5.0-rc.10
[0.5.0-rc.9]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.8...v0.5.0-rc.9
[0.5.0-rc.8]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.7...v0.5.0-rc.8
[0.5.0-rc.7]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.6...v0.5.0-rc.7
[0.5.0-rc.6]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.5...v0.5.0-rc.6
[0.5.0-rc.5]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.4...v0.5.0-rc.5
[0.5.0-rc.4]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.3...v0.5.0-rc.4
[0.5.0-rc.3]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.2...v0.5.0-rc.3
[0.5.0-rc.2]: https://github.com/telekom/auth-operator/compare/v0.5.0-rc.1...v0.5.0-rc.2
[0.4.0-rc.12]: https://github.com/telekom/auth-operator/compare/v0.4.0-rc.5...v0.4.0-rc.12
[0.4.0-rc.5]: https://github.com/telekom/auth-operator/releases/tag/v0.4.0-rc.5
