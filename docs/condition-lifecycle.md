<!--
SPDX-FileCopyrightText: 2026 Deutsche Telekom AG

SPDX-License-Identifier: Apache-2.0
-->

# Condition Lifecycle

This document describes every condition type used by auth-operator CRDs,
when each condition is set, and what state transitions to expect.

---

## Compatibility contract for condition helpers

All six CRDs use `pkg/conditions`. Their status arrays are sorted alphabetically
by condition type, **not** with `Ready` first. An unchanged condition preserves
`LastTransitionTime`; a change to **any** of status, reason, message, or
`observedGeneration` resets it to the current UTC time, truncated to seconds.
For newly inserted conditions, an explicitly supplied transition time is kept.
`observedGeneration` is the generation passed by the controller, not a value
inferred by the helper. A spec update does not itself advance a condition's
observed generation.

These are observable status semantics, not merely implementation details.
`platform_conditions_test.go` exercises the shared helpers through real
API-server status subresources for RoleDefinition, BindDefinition,
WebhookAuthorizer, RBACPolicy, RestrictedRoleDefinition, and
RestrictedBindDefinition; the existing controller tests separately exercise
reconciliation decisions.

Do not replace these helpers with Flux conditions or
`apimachinery/pkg/api/meta.SetStatusCondition` without preserving this contract.
Flux's default ordering and transition-time rules differ; apimachinery advances
transition time only on a status change. kstatus compatibility alone does not
make those replacements behaviorally equivalent. Any intentional status change
needs explicit tests and upgrade documentation; conservative upstream adoption
must leave the local helpers in place until equivalence is established.

---

## kstatus Standard Conditions

The operator follows [kstatus](https://github.com/kubernetes-sigs/cli-utils/blob/master/pkg/kstatus/README.md)
conventions. Three top-level conditions drive tooling compatibility (e.g., `kubectl wait`,
Argo CD health checks):

### Ready

Indicates whether the resource's actual state matches its desired state.

| Status | Reason | Meaning |
|--------|--------|---------|
| `True` | `Reconciled` | All managed resources are up-to-date |
| `False` | `Reconciling` | Reconciliation is in progress |
| `False` | `Failed` | An error prevented reconciliation |

**Lifecycle**: Set to `False` at the start of every reconciliation
(`MarkReconciling`). Promoted to `True` at the end if all steps succeed
(`MarkReady`). Remains `False` if any step fails.

A WebhookAuthorizer that is already Ready for its current generation stays
`True` while it is re-validated, because the authorization webhook skips
authorizers that are not Ready. `Reconciling` is not set then either.

### Reconciling

Abnormal-true condition — **present and True** when the controller is actively
working or about to retry; **absent** when idle.

| Status | Reason | Meaning |
|--------|--------|---------|
| `True` | `Progressing` | Controller is reconciling the resource |
| `True` | `Retrying` | The last reconciliation failed and the controller retries it; the message names the kind of error |
| *(deleted)* | — | Reconciliation complete or stalled |

**Lifecycle**: Set via `MarkReconciling()` at the start of reconciliation, and
again with reason `Retrying` when it fails with an error that can go away.
Deleted when `MarkReady()` or `MarkStalled()` is called.

### Stalled

Abnormal-true condition — **present and True** when the controller has
encountered an error that a person has to fix; **absent** otherwise.

| Status | Reason | Meaning |
|--------|--------|---------|
| `True` | `Error` | Reconciliation failed and a retry cannot fix it |
| *(deleted)* | — | Reconciliation succeeded or progressing |

**Lifecycle**: Set via `MarkStalled()` on unrecoverable errors. Deleted when
`MarkReady()` or `MarkReconciling()` is called.

Tools that use kstatus, such as Helm and Flux, stop waiting for a resource as
soon as it is `Stalled`. RoleDefinition, BindDefinition, RBACPolicy and the
restricted kinds are therefore only `Stalled` when somebody has to act:

| Error | Condition |
|-------|-----------|
| A role or binding with the target name belongs to someone else | `Stalled` |
| Two entries of a RestrictedBindDefinition generate the same RoleBinding name | `Stalled` |
| Invalid spec: selector, target role, `aggregateFrom`, constrained impersonation rules | `Stalled` |
| The impersonation client for a restricted kind cannot be configured | `Stalled` |
| The impersonated ServiceAccount of a restricted kind lacks permissions (`Forbidden`) | `Stalled` |
| The API server answers `Invalid` or `BadRequest` | `Stalled` |
| The referenced RBACPolicy is missing or being deleted | `Reconciling` (`Retrying`) |
| Missing roles with `missing-role-policy: error` | `Reconciling` (`Retrying`) |
| Any other API error: `Forbidden`, `Conflict`, `TooManyRequests`, 5xx, timeout, connection or discovery failure | `Reconciling` (`Retrying`) |

For the operator's own requests, `Forbidden` is retried because admission plugins also return it for a short time
after a CRD was installed. If it persists, the resource stays `Retrying` and the
message says `authorization denied`.

A missing role or RBACPolicy can still arrive, for example when a role is deleted
and created again, and the definition then recovers without a change to it. The
admission webhooks reject a new definition in this state. The operator
has removed the bindings or the role of the definition by then. If the role or
the RBACPolicy never arrives, Helm and Flux report the failure when their
timeout ends, not at once.

If several requests fail in one attempt, the worst error decides. The message
names the kind of error, for example `target is owned by someone else`,
`too many API requests` or `API server error`; names and server responses are
only in the operator log. `lastTransitionTime` stays the same while the status does
not change, but any other change in the status can renew it, so an alert on a lasting
`Retrying` needs its own waiting time (`for:` in Prometheus).

An invalid selector in a restricted kind is reported as a policy violation, not
as `Stalled`.

### State Machine

```
    ┌─────────────────────────────────────┐
    │         Reconcile triggered          │
    └───────────────┬─────────────────────┘
                    ▼
         ┌──────────────────┐
         │   Reconciling    │  Ready=False, Reconciling=True
         └────────┬─────────┘
                  │
           ┌──────┴──────┐
           ▼             ▼
    ┌────────────┐ ┌───────────┐
    │   Ready    │ │  Stalled  │  Ready=False, Stalled=True
    │ Ready=True │ │           │
    └────────────┘ └───────────┘
```

`MarkReady`, `MarkReconciling`, and `MarkStalled` are **mutually exclusive** —
each one clears the other abnormal-true conditions.

---

## Domain-Specific Conditions

These conditions report progress through individual reconciliation steps.
They use the standard `True`/`False` status pattern.

### Finalizer

Set when the operator adds its finalizer to a CRD resource.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `OrphanPrevention` | Set finalizer to prevent orphaned resources |

**Applies to**: RoleDefinition, BindDefinition

### Deleted

Set when the operator detects a deletion timestamp and begins cleanup.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `TriggeredDelete` | Reconciling deletion request |
| `False` | `TriggeredDelete` | failed to clean up managed resource: *\<kind of error\>* (check operator logs for details) |

The condition becomes `False` when the cleanup fails, for example because the API
server refuses to delete a binding. It stays `False` while the operator retries, and
the object keeps its finalizer. It is `True` again once the cleanup has succeeded.
The restricted kinds do not have this condition.

**Applies to**: RoleDefinition, BindDefinition

### Created

Set when the operator applies managed resources for a new CRD object.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `TriggeredCreate` | Reconciling creation request |

**Applies to**: RoleDefinition, BindDefinition

### Updated

Set when the operator detects a spec change (generation bump) and re-applies.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `TriggeredUpdate` | Reconciling update request |

**Applies to**: RoleDefinition, BindDefinition

### OwnerRef

Set when owner references are established on child resources.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `ResourceOwnership` | Set owner reference to child resource |

**Applies to**: BindDefinition (ServiceAccount ownership)

---

## RoleDefinition-Specific Conditions

### APIGroupDiscovered

Set after the operator fetches the cluster's API group list.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `Discovery` | Fetching all available API groups |

### ResourceDiscovered

Set after the operator fetches API resources for each group.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `Discovery` | Fetching all available API resources |

### APIGroupFiltered

Set after applying the denylist filter to API groups.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `Filtering` | Filtering API groups via denylist |

### ResourceFiltered

Set after applying the denylist filter to individual resources.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `Filtering` | Filtering API resources via denylist |

### Reconciliation Sequence (RoleDefinition)

```
Finalizer → APIGroupDiscovered → ResourceDiscovered →
APIGroupFiltered → ResourceFiltered → Created/Updated → Ready
```

---

## BindDefinition-Specific Conditions

### RoleRefsValid

Reports whether all referenced ClusterRoles and Roles exist in the cluster.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `RoleRefValidation` | All referenced roles exist |
| `False` | `RoleRefNotFound` | One or more referenced roles do not exist |
| `Unknown` | `RoleRefValidationSkipped` | Role reference validation skipped (missing-role-policy=ignore) |

**Behavior**: When `False` and the `missing-role-policy` annotation is `warn`
(the default), the operator still creates bindings but marks the resource as
not fully healthy. This allows partial progress while surfacing the missing
dependency. When the policy is set to `error`, reconciliation is blocked,
existing bindings are removed, none are created until the missing roles exist,
and the BindDefinition reports `Reconciling` with reason `Retrying`. When the policy
is set to `ignore`, validation is skipped entirely and the condition is set
to `Unknown`.

### ServiceAccountRefsReady

Reports whether every ServiceAccount listed in `spec.externalServiceAccountRefs`
exists in an active namespace. The operator never creates these ServiceAccounts.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `ServiceAccountRefsReady` | All ServiceAccount subjects are present |
| `False` | `ServiceAccountRefsSkipped` | Skipped ServiceAccount subjects: *\<details\>* |

Missing references are listed in `status.skippedServiceAccounts` as
`<namespace>/<name>: <reason>` and a `ServiceAccountSkipped` warning event is
emitted. This condition is diagnostic for BindDefinition: bindings are still
applied, and the BindDefinition can become `Ready=True` while an external
ServiceAccount (or its namespace) is absent, so a provider can wait for its
RBAC before creating the account. External ServiceAccounts are not watched;
the condition turns `True` on the next periodic reconciliation (every 60
seconds, or the missing-role backoff interval) after the account appears.

### ServiceAccountOwnershipTransferred

An abnormal-true condition recording that a generated ServiceAccount was
handed over after an external SSA manager took ownership of one or more label
fields. The condition message lists each `namespace/name` and the reported
field manager. The ServiceAccount remains usable as an external reference, so
the BindDefinition can still become `Ready=True`.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `ExternalManagerTakeover` | ServiceAccount lifecycle ownership relinquished after external managers retained label fields: `[<namespace/name -> manager>]` |

### Reconciliation Sequence (BindDefinition)

```
Finalizer → RoleRefsValid → OwnerRef (if SAs) →
ServiceAccountRefsReady → Created/Updated → Ready
```

---

## BindDefinition — Namespace Termination Conditions

These conditions are set on **RoleBinding** resources managed by the
RoleBinding Terminator controller, not on the BindDefinition itself.

### AuthOperatorNamespaceTerminationBlocked

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `AuthOperatorPreventedTermination` | Auth-operator blocked role bindings termination due to remaining resources |
| `False` | `AuthOperatorResourcesCleanedUp` | All role bindings created by auth-operator have been cleaned up |

**Purpose**: Prevents namespace deletion from removing RoleBindings before
the operator has cleaned up dependent resources.

---

## Namespace — RoleBinding Readiness Condition

The NamespaceStatus controller sets this condition on **Namespaces** that carry
the `t-caas.telekom.com/owner` label. Removing the label removes the condition;
other namespace conditions are kept. Terminating namespaces keep their last
value. Disable it with `--namespacestatus-concurrency=0`.

The condition covers the RoleBindings that definitions select for the
namespace's current labels. It does not validate the ownership label shape
(see [namespace ownership](api-reference/namespace-ownership.md)): without
namespace admission, a namespace with `owner: tenant` but no `tenant` label
reports only the bindings its labels select and updates once the label is added.

RestrictedBindDefinitions count whenever the RBACPolicy and
RestrictedBindDefinition APIs are served, even if their controllers are
disabled. If those CRDs are installed after the controller started, it exits
within about two minutes so that the restarted pod watches them.

### AuthOperatorRoleBindingsReady

| Status | Reason | Message |
|--------|--------|---------|
| `False` | `AuthOperatorRoleBindingsFailed` | *\<n\>* definition(s) selecting this namespace failed to reconcile |
| `False` | `AuthOperatorRoleBindingsPending` | Waiting for *\<missing\>* of *\<required\>* required RoleBindings |
| `False` | `AuthOperatorRoleBindingsPending` | Waiting for the removal of *\<n\>* RoleBindings that are no longer required |
| `True` | `AuthOperatorRoleBindingsNotRequired` | No RoleBindings are required for this namespace |
| `True` | `AuthOperatorRoleBindingsReconciled` | All required RoleBindings exist |

Reasons are evaluated in the order above. **Failed** means an owning
BindDefinition or RestrictedBindDefinition is `Stalled` (not `Retrying`), a
RestrictedBindDefinition reports policy violations, or two definitions generate
the same RoleBinding name with different roles (for example target `team-edit`
with role `view` and target `team` with role `edit-view`); it needs human
action. Stalls and policy violations only count once the definition has
observed its current generation; until then its RoleBindings are Pending, so
correcting a failed definition does not fail a gate again. Recorded policy
violations also only count while the current RBACPolicy still rejects the
definition, so relaxing the policy does not fail a gate before the definition
re-evaluates it. A
RestrictedBindDefinition only counts for namespaces inside its
RBACPolicy's `appliesTo` scope, and not at all while that policy is missing or
being deleted, so a tenant cannot block another tenant's namespace. A
BindDefinition blocked by `missing-role-policy: error`, because referenced roles
do not exist yet, is `Retrying` and counts
as **Pending**, since the roles can still be created. **Pending** means a
required RoleBinding is missing, has the wrong roleRef or owner, lacks one of
the definition's subjects (including ServiceAccounts a RestrictedBindDefinition
skipped because they do not exist), its owner has not observed its latest
generation, the owner failed and is `Retrying` (the RoleBinding may then still
grant access to a removed subject), or the referenced Role/ClusterRole does not
exist yet. It also means that a RoleBinding of a definition still exists although
no definition requires it any more, for example because the API server refused to
delete it: it grants access until it is gone. **Pending** resolves on its own once
the API server accepts the requests. If the RestrictedBindDefinition controller is
disabled (`--restrictedbinddefinition-concurrency=0`), nothing creates or removes its
RoleBindings, so the namespace stays **Pending** until you enable the controller or
delete the leftover RoleBinding yourself. An aggregated ClusterRole (for example from a RoleDefinition with
`aggregateFrom`) also counts as missing while it has no rules but its fragments
do, until Kubernetes has copied them. Creating or deleting a referenced Role or
ClusterRole, an aggregated ClusterRole receiving or losing its rules or
changing its aggregation rule, a fragment of it appearing, gaining its first
rules or changing its labels, and
changing or deleting an RBACPolicy re-evaluate the affected namespaces
immediately.
Pending namespaces are also rechecked after 10 s, doubling for every minute
they stay pending, up to 5 minutes.
Settled namespaces are rechecked every 10 minutes, which also restores a
condition that was edited by hand.

Messages contain counts only, because tenants choose the names of
RestrictedBindDefinitions and their RoleBindings. Each change of the condition
is recorded as an event regarding the namespace (`Warning` for Failed) and
logged by the controller as `namespace RoleBindings condition changed` with the
missing RoleBindings, outdated RoleBindings and failing definitions (at most 5
each). Namespaces are
cluster-scoped, so these events are stored in the `default` namespace, not in
the namespace itself:

```bash
kubectl events -n default --for namespace/<name>
```

**Purpose**: Lets GitOps tools wait until tenant permissions exist before
applying namespaced resources, e.g. a Flux Kustomization `healthCheckExprs`
entry on `v1/Namespace` that a dependent Kustomization `dependsOn`.

**RBAC propagation**: The condition confirms the RBAC objects auth-operator
observed, not that every API server already authorizes with them. Each API
server authorizes from its own RBAC cache, so a dependent apply can still get a
short-lived `Forbidden` right after the condition becomes `True`. Consumers
must retry; Flux retries a failed Kustomization after its `retryInterval`.

**Label changes on existing namespaces**: A new namespace has no condition
until it is evaluated, so a gate waits for it. When the labels of an existing
namespace change, its previous condition stays visible until the controller
re-evaluates it, usually within a second. Namespace conditions have no
`observedGeneration`, and label changes do not change `metadata.generation`, so
a gate cannot tell whether the condition already reflects the new labels.
Create namespaces with their final ownership labels, or let a dependent apply
retry, when a label change grants new permissions.

**Relation to `authorizeBeforeBinding`**: The
[authorization bridge](operator-guide.md#authorization-before-binding) closes
the same gap inside a single apply, but it needs an API-server authorization
webhook, covers only opted-in BindDefinition entries and no
RestrictedBindDefinitions. This condition needs no API-server configuration
and covers every selecting definition, at the cost of a separate, dependent
apply step. Bridged entries still produce RoleBindings, so they are counted
here as usual.

**Disabling or rolling back**: Once the controller no longer runs, nothing
updates or removes the condition, so a stale `True` would still pass a gate.
After setting `--namespacestatus-concurrency=0` or rolling back to a release
without this controller, remove it from all namespaces:

```bash
DRY_RUN=true hack/remove-namespace-rolebindings-condition.sh  # list affected namespaces
hack/remove-namespace-rolebindings-condition.sh
```

---

## WebhookAuthorizer-Specific Conditions

The WebhookAuthorizer controller (see issue #49) uses these conditions to
report the health and validity of each WebhookAuthorizer resource.

### Ready

Overall readiness of the WebhookAuthorizer.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `AuthorizerReady` | All rules are valid and the authorizer is actively processing requests |
| `False` | `InvalidRules` | One or more resource/non-resource rules are malformed: *\<detail\>* |
| `False` | `InvalidNamespaceSelector` | The namespace selector cannot be parsed: *\<detail\>* |
| `False` | `NoPrincipals` | Neither allowedPrincipals nor deniedPrincipals are defined |

### RulesValid

Validation status of resource and non-resource rules.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `AllRulesValid` | All resourceRules and nonResourceRules are syntactically valid |
| `False` | `InvalidResourceRule` | A resourceRule contains invalid API groups, resources, or verbs: *\<detail\>* |
| `False` | `InvalidNonResourceRule` | A nonResourceRule contains invalid paths or verbs: *\<detail\>* |

### NamespaceSelectorValid

Status of the namespace selector.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `SelectorValid` | Namespace selector is parseable and matches namespaces |
| `True` | `SelectorEmpty` | No namespace selector defined (matches all namespaces) |
| `False` | `SelectorInvalid` | Namespace selector cannot be parsed: *\<detail\>* |

### PrincipalConfigured

Status of principal configuration.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `PrincipalsConfigured` | AllowedPrincipals and/or DeniedPrincipals are defined |
| `False` | `NoPrincipalsConfigured` | No principals defined — authorizer will never match |
| `Unknown` | `PrincipalOverlap` | A principal appears in both allowed and denied lists: *\<detail\>* |

### Reconciliation Sequence (WebhookAuthorizer)

```
NamespaceSelectorValid → RulesValid → PrincipalConfigured → Ready
```

---

## RBACPolicy Conditions

RBACPolicy uses the standard kstatus conditions (`Ready`, `Reconciling`,
`Stalled`).

### Ready

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `Reconciled` | Reconciled successfully |
| `False` | — | Set implicitly when Reconciling or Stalled is True |

### Stalled

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `Error` | An error occurred; check operator logs for details |

**Lifecycle**: Set when the API server rejects a request of the controller as
invalid. Other failures to list restricted resources set `Reconciling` with
reason `Retrying`. Cleared on the next successful reconciliation.

---

## Restricted CRD Conditions

RestrictedRoleDefinition and RestrictedBindDefinition use the standard kstatus
conditions (`Ready`, `Reconciling`, `Stalled`) plus these domain-specific
conditions.

### PolicyCompliant

Reports whether the resource complies with its referenced RBACPolicy.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `AllChecksPass` | All policy checks pass |
| `False` | `ViolationsDetected` | Policy violations detected: *\<details\>* |
| `False` | `PolicyNotFound` | Referenced RBACPolicy %q not found |
| `False` | `PolicyScopeNotMatched` | Target namespaces are outside policy scope |

**Lifecycle**: Evaluated on every reconciliation after fetching the referenced
RBACPolicy. When violations are detected, the controller triggers
deprovisioning of managed RBAC resources.

### RoleRefsValid

RestrictedBindDefinition reports whether all referenced Roles and ClusterRoles
exist after binding resources have been reconciled.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `RoleRefValidation` | All referenced roles exist |
| `False` | `RoleRefNotFound` | Referenced roles not found: *\<details\>* |

Missing references are also listed in `status.missingRoleRefs`.

### ServiceAccountRefsReady

RestrictedBindDefinition reports whether all ServiceAccount subjects are present
or could be safely created before they are included in generated bindings.

| Status | Reason | Message |
|--------|--------|---------|
| `True` | `ServiceAccountRefsReady` | All ServiceAccount subjects are present |
| `False` | `ServiceAccountRefsSkipped` | Skipped ServiceAccount subjects: *\<details\>* |

Skipped subjects are listed in `status.skippedServiceAccounts` as
`<namespace>/<name>: <reason>`. The controller sets this condition independently
from `RoleRefsValid`, so both missing role refs and skipped ServiceAccounts can
be reported in the same reconciliation.

### Deprovisioned (Policy Violation)

When policy violations are detected, the controller deprovisions all managed
RBAC resources and marks the resource as non-ready:

| Condition | Status | Reason | Message |
|-----------|--------|--------|---------|
| `PolicyCompliant` | `False` | `ViolationsDetected` | violation details (up to 10) |
| `Ready` | `False` | `Deprovisioned` | deprovisioned due to policy violations |

If deprovision itself fails, the controller retries it and sets
`Reconciling=True` with reason `Retrying`, or `Stalled=True` if the error needs
a person.

### Reconciliation Sequence (RestrictedRoleDefinition)

```
PolicyCompliant → Discover APIs → Filter APIs → EnsureRole → Ready
    │
    └─ (violations) → Deprovision → Ready=False (Deprovisioned)
```

### Reconciliation Sequence (RestrictedBindDefinition)

```
Reconciling → Finalizer → FetchPolicy → PolicyCompliant
  │
  └─ (compliant) → EnsureServiceAccounts → EnsureBindings → ValidateRoles → Ready
    │
    ├─ (missing roles) → RoleRefsValid=False → Ready=False
    ├─ (skipped ServiceAccounts) → ServiceAccountRefsReady=False → Ready=False
    └─ (violations) → Deprovision → Ready=False (Deprovisioned)
```

---

## Condition Utilities

The `pkg/conditions` package provides helpers for managing conditions:

| Function | Effect |
|----------|--------|
| `MarkReady(obj, gen, reason, msg)` | `Ready=True`, deletes `Reconciling` and `Stalled` |
| `MarkNotReady(obj, gen, reason, msg)` | `Ready=False` |
| `MarkReconciling(obj, gen, reason, msg)` | `Reconciling=True`, `Ready=False`, deletes `Stalled` |
| `MarkStalled(obj, gen, reason, msg)` | `Stalled=True`, `Ready=False`, deletes `Reconciling` |
| `Set(obj, condition)` | Sets an individual condition (preserves `LastTransitionTime` if status unchanged) |
| `Delete(obj, type)` | Removes a condition by type |
| `Get(obj, type)` | Retrieves a condition by type |
| `IsReady(obj)` / `IsStalled(obj)` / `IsReconciling(obj)` | Boolean checks |

### ObservedGeneration

Every condition carries `ObservedGeneration` matching the resource's
`metadata.generation` at the time the condition was evaluated. This allows
clients to detect stale conditions after a spec change.

Status objects also carry a top-level `ObservedGeneration` field for kstatus
compatibility.

---

## Observing Conditions

```bash
# Check if a RoleDefinition is ready
kubectl get roledefinition <name> -o jsonpath='{.status.conditions}'

# Wait for ready state
kubectl wait roledefinition <name> --for=condition=Ready --timeout=30s

# Check for stalled resources
kubectl get roledefinitions -o json | \
  jq '.items[] | select(.status.conditions[]? | select(.type=="Stalled" and .status=="True")) | .metadata.name'
```

---

## Operational Guidance

### What to Do When a Condition Is False

| Condition | When False | Recommended Action |
|-----------|-----------|-------------------|
| `Ready` | Resource not fully reconciled | Check `Stalled` and `Reconciling` conditions for details |
| `PolicyCompliant` | Policy violations detected | Fix the spec to comply with the referenced RBACPolicy, or update the policy |
| `RoleRefsValid` | Referenced roles missing | Create the missing ClusterRole/Role, or remove the reference from the BindDefinition |
| `RulesValid` | Invalid resource/non-resource rules | Fix the rule syntax in the WebhookAuthorizer spec |
| `NamespaceSelectorValid` | Unparseable label selector | Fix the label selector expression in the spec |
| `PrincipalConfigured` | No principals defined | Add `allowedPrincipals` or `deniedPrincipals` to the WebhookAuthorizer |

Admission rejection indicates invalid WebhookAuthorizer rules, missing
principals, or invalid restricted-resource policy input. Fix the rejected field
from the API error and apply the resource again.

### What to Do When a Condition Is True (Abnormal-True)

| Condition | When True | Recommended Action |
|-----------|----------|-------------------|
| `Stalled` | Error that needs a person | Read the condition's `message` field for error details; fix the root cause and the operator will retry |
| `Reconciling` | Active reconciliation, or a retry (reason `Retrying`) | Normal — wait for completion; if stuck for >5 minutes, check the `message` field and the controller logs |
| `ServiceAccountOwnershipTransferred` | A generated ServiceAccount is now externally managed | Verify the named field manager is expected; do not restore the BindDefinition owner reference while that manager owns the account |

### Monitoring Conditions via Metrics

The operator exposes a `auth_operator_reconcile_total` counter with a `result`
label. Possible values are `success`, `error`, `requeue`, `skipped`, `finalized`,
and `degraded`. A rising `error` count correlates with `Stalled=True` conditions and
with `Reconciling=True` conditions with reason `Retrying`:

```bash
curl -s http://localhost:8080/metrics | grep auth_operator_reconcile_total
```

### Condition Staleness Check

If `status.observedGeneration` is **less than** `metadata.generation`,
the status is stale — the resource has been modified since the last
reconciliation. Wait for the controller to re-evaluate:

```bash
kubectl get roledefinition <name> -o json | \
  jq '{generation: .metadata.generation, observedGeneration: .status.observedGeneration}'
```
