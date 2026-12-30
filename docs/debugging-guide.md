<!--
SPDX-FileCopyrightText: 2026 Deutsche Telekom AG

SPDX-License-Identifier: Apache-2.0
-->

# Debugging Guide

This guide provides comprehensive troubleshooting procedures for the
auth-operator, including common issues, diagnostic commands, and resolution
steps.

---

## Table of Contents

- [Quick Diagnostics](#quick-diagnostics)
- [Understanding Status Conditions](#understanding-status-conditions)
- [Controller Issues](#controller-issues)
- [Webhook Issues](#webhook-issues)
- [RoleDefinition Troubleshooting](#roledefinition-troubleshooting)
- [BindDefinition Troubleshooting](#binddefinition-troubleshooting)
- [Certificate Issues](#certificate-issues)
- [Performance Issues](#performance-issues)
- [Log Analysis](#log-analysis)
- [Collecting Debug Information](#collecting-debug-information)
- [FAQ — Common Error Messages](#faq--common-error-messages)

---

## Quick Diagnostics

Run these commands first when investigating issues:

```bash
# Check operator pods health
kubectl get pods -n auth-operator-system -o wide

# Check for recent events
kubectl get events -n auth-operator-system --sort-by='.lastTimestamp' | tail -20

# View controller logs (last 100 lines)
kubectl logs -n auth-operator-system -l control-plane=controller-manager --tail=100

# View webhook logs (last 100 lines)
kubectl logs -n auth-operator-system -l control-plane=webhook-server --tail=100

# Check CRD status summary
kubectl get roledefinitions -A -o custom-columns='NAME:.metadata.name,READY:.status.conditions[?(@.type=="Ready")].status,REASON:.status.conditions[?(@.type=="Ready")].reason'
kubectl get binddefinitions -A -o custom-columns='NAME:.metadata.name,READY:.status.conditions[?(@.type=="Ready")].status,REASON:.status.conditions[?(@.type=="Ready")].reason'
kubectl get restrictedroledefinitions -A -o custom-columns='NAME:.metadata.name,READY:.status.conditions[?(@.type=="Ready")].status,POLICY:.status.conditions[?(@.type=="PolicyCompliant")].status,REASON:.status.conditions[?(@.type=="Ready")].reason'
kubectl get restrictedbinddefinitions -A -o custom-columns='NAME:.metadata.name,READY:.status.conditions[?(@.type=="Ready")].status,POLICY:.status.conditions[?(@.type=="PolicyCompliant")].status,REASON:.status.conditions[?(@.type=="Ready")].reason'
```

---

## Understanding Status Conditions

Each CRD resource has status conditions indicating its health state.

### Ready Condition

| Status | Reason | Meaning |
|--------|--------|---------|
| `True` | `Reconciled` | Resource fully reconciled |
| `False` | `Reconciling` | Reconciliation in progress |
| `False` | `Failed` | Error prevented reconciliation |

### Reconciling Condition (Abnormal-True)

| Status | Reason | Meaning |
|--------|--------|---------|
| `True` | `Progressing` | Reconciliation in progress |
| `True` | `Retrying` | Last attempt failed, for example with an API error or a missing role or RBACPolicy, and is retried |

### Stalled Condition (Abnormal-True)

| Status | Reason | Meaning |
|--------|--------|---------|
| `True` | `Error` | Error that a retry cannot fix |

### Check Conditions

```bash
# Detailed condition view
kubectl get roledefinition <name> -o jsonpath='{.status.conditions}' | jq .

# Find resources whose last attempt failed and is retried
kubectl get roledefinitions,binddefinitions,rbacpolicies,restrictedroledefinitions,restrictedbinddefinitions -A -o json | \
  jq '.items[] | select(.status.conditions[]? | select(.type=="Reconciling" and .reason=="Retrying")) | .kind + "/" + .metadata.name'

# Find stalled resources
kubectl get roledefinitions -A -o json | \
  jq '.items[] | select(.status.conditions[]? | select(.type=="Stalled" and .status=="True")) | .metadata.name'

kubectl get binddefinitions -A -o json | \
  jq '.items[] | select(.status.conditions[]? | select(.type=="Stalled" and .status=="True")) | .metadata.name'

kubectl get restrictedroledefinitions,restrictedbinddefinitions -A -o json | \
  jq '.items[] | select(.status.conditions[]? | select(.type=="Stalled" and .status=="True")) | .kind + "/" + .metadata.name'
```

---

## Controller Issues

### Controller Not Starting

**Symptoms:**
- Pod in CrashLoopBackOff or Error state
- Repeated restarts

**Diagnostics:**

```bash
# Check pod status
kubectl describe pod -n auth-operator-system -l control-plane=controller-manager

# Check previous logs (if restarted)
kubectl logs -n auth-operator-system -l control-plane=controller-manager --previous

# Check resource constraints
kubectl top pod -n auth-operator-system
```

**Common Causes:**

| Issue | Solution |
|-------|----------|
| OOMKilled | Increase memory limits |
| Missing RBAC | Verify ClusterRole permissions |
| Invalid config | Check environment variables |
| CRD not installed | Apply CRDs: `make deploy-crds` |

### Controller Not Reconciling

**Symptoms:**
- Resources not being created/updated
- Status not changing

**Diagnostics:**

```bash
# Check if controller is leader (HA mode)
kubectl get lease -n auth-operator-system auth.t-caas.telekom.com -o yaml

# Check work queue metrics
curl -s http://localhost:8080/metrics | grep workqueue

# For Helm-managed installs, enable verbose logging temporarily
helm upgrade auth-operator <chart-ref> -n auth-operator-system --reuse-values --set global.logLevel=4
```

**Common Causes:**

| Issue | Solution |
|-------|----------|
| Not leader | Wait for election or check other replica |
| Rate limited | Check API server audit logs |
| Watch disconnected | Restart controller pod |

---

## Webhook Issues

### Namespace Operations Failing

**Symptoms:**
- `Error from server (InternalError)` on namespace create/update
- Namespace stuck in Terminating

**Diagnostics:**

```bash
# Check webhook configuration
kubectl get validatingwebhookconfiguration auth-operator-validating-webhook-configuration -o yaml

# Check webhook service
kubectl get svc -n auth-operator-system auth-operator-webhook-service

# Test webhook connectivity
kubectl run test-curl --image=curlimages/curl --rm -it --restart=Never -- \
  curl -k https://auth-operator-webhook-service.auth-operator-system.svc:443/healthz

# Check webhook pod logs
kubectl logs -n auth-operator-system -l control-plane=webhook-server --tail=100
```

**Common Causes:**

| Issue | Solution |
|-------|----------|
| Webhook pod not ready | Check pod status and logs |
| Certificate expired | Restart webhook pod (auto-rotates) |
| Network policy blocking | Allow traffic on port 9443 |
| Service not found | Verify service exists |

### Emergency Webhook Disable

If the webhook is blocking all namespace operations:

```bash
# Option 1: Scale down webhook
kubectl scale deployment auth-operator-webhook-server -n auth-operator-system --replicas=0

# Option 2: Remove webhook configuration (allows all operations)
kubectl delete validatingwebhookconfiguration auth-operator-validating-webhook-configuration

# Re-enable after fix
kubectl scale deployment auth-operator-webhook-server -n auth-operator-system --replicas=1
```

---

## RoleDefinition Troubleshooting

### ClusterRole Not Created

**Symptoms:**
- RoleDefinition shows `Ready=False`
- Target ClusterRole doesn't exist

**Diagnostics:**

```bash
# Check RoleDefinition status
kubectl get roledefinition <name> -o yaml

# Look for error conditions
kubectl get roledefinition <name> -o jsonpath='{.status.conditions[?(@.status=="True")]}' | jq .

# Check controller logs for this resource
kubectl logs -n auth-operator-system -l control-plane=controller-manager | grep <name>
```

**Common Causes:**

| Issue | Solution |
|-------|----------|
| Invalid targetName | Must be valid DNS name, 5-63 chars |
| API discovery failed | Check API server connectivity |
| SSA conflict | Check `kubectl get clusterrole <name> -o json \| jq '.metadata.managedFields'` |

### ClusterRole Has Wrong Permissions

**Symptoms:**
- Generated ClusterRole missing expected permissions
- Too many or too few rules

**Diagnostics:**

```bash
# Compare spec vs generated role
kubectl get roledefinition <name> -o yaml
kubectl get clusterrole <target-name> -o yaml

# Check API discovery
kubectl api-resources --verbs=list -o wide

# Verify restricted APIs are being filtered
kubectl get roledefinition <name> -o jsonpath='{.spec.restrictedApis}' | jq .
```

**Common Causes:**

| Issue | Solution |
|-------|----------|
| New CRD not discovered | Wait for 60s reconciliation cycle |
| restrictedApis typo | Verify API group names exactly match |
| scopeNamespaced wrong | Check `kubectl api-resources --namespaced=true/false` |

---

## BindDefinition Troubleshooting

### Bindings Not Created

**Symptoms:**
- BindDefinition shows `Ready=False`
- No ClusterRoleBindings or RoleBindings exist

**Diagnostics:**

```bash
# Check BindDefinition status
kubectl get binddefinition <name> -o yaml

# Check RoleRefsValid condition
kubectl get binddefinition <name> -o jsonpath='{.status.conditions[?(@.type=="RoleRefsValid")]}' | jq .

# List managed bindings
kubectl get clusterrolebindings,rolebindings -A -l app.kubernetes.io/managed-by=auth-operator
```

**Common Causes:**

| Issue | Solution |
|-------|----------|
| Referenced role doesn't exist | Create the ClusterRole/Role first |
| Invalid subject | Verify subject kind, name, namespace |
| Namespace selector matches nothing | Check label selectors |

### Missing Role References

**Symptoms:**
- `RoleRefsValid=False` condition
- Warning events about missing roles
- Faster requeue (10s instead of 60s)

**Diagnostics:**

```bash
# Find missing roles
kubectl get binddefinition <name> -o jsonpath='{.status.conditions[?(@.type=="RoleRefsValid")].message}'

# Check if role exists
kubectl get clusterrole <role-name>
kubectl get role <role-name> -n <namespace>

# Check metrics
curl -s http://localhost:8080/metrics | grep auth_operator_role_refs_missing
```

**Resolution:**

1. Create the missing role (e.g., via RoleDefinition)
2. Or remove the reference from the BindDefinition

### Target Is Owned by Someone Else

The definition is `Stalled` with `target is owned by someone else`, and the
operator emits the Warning event `Ownership`: a role or binding with the
generated name exists, but another definition, another controller or nobody owns
it. Each attempt stops at the first such object, and the order of namespaces is
not fixed, so bindings in other namespaces can come late. The event names the
object.

- **After a restore from a backup** the operator takes over a role or binding
  that the definition still generates. The restored object has no owner
  reference, but still has the label
  `app.kubernetes.io/managed-by=auth-operator` and the `source-kind` and
  `source-name` annotations of the definition. The operator sets rules, subjects
  and owner reference again, and recreates a RoleBinding that has another
  `roleRef`. When the definition is deleted or no longer contains the object,
  the operator deletes it. For this the `managedFields` must also show that the
  operator applied it, so a hand-made copy stays, and after a restore without
  `managedFields` there is no cleanup. To keep an object, remove the annotations
  from it before. After a change of `targetName`, restored bindings with the old
  name are not found. If the definition itself does not exist any more, delete
  its restored objects by hand. Restored ServiceAccounts without an owner count
  as external, so the operator does not manage them.
- **In all other cases** find out who created the object, then delete or rename
  it, or change `targetName`. The operator retries at least every 60 seconds.

### ServiceAccount Ownership Transferred to an External Controller

This can happen after a namespace is deleted and recreated. Auth-operator may
recreate a ServiceAccount from a BindDefinition before Flux reconciles the Helm
release. When an external controller subsequently owns labels on that ServiceAccount,
auth-operator does not force an SSA takeover or fail the BindDefinition. It
removes only its own owner reference, records the ServiceAccount as external,
and leaves the BindDefinition Ready.

The expected recovery sequence is: namespace deletion, auth-operator SA
creation, Flux/Helm label apply, label ownership conflict, removal of the
BindDefinition owner reference, and external-SA status tracking. No manual
takeover or forced apply is required.

**Signals:**

- `ServiceAccountOwnershipTransferred=True` on the BindDefinition; its message
  includes the ServiceAccount and external field manager.
- Warning event reason `ServiceAccountOwnershipTransferred`.
- `auth_operator_serviceaccount_ownership_takeovers_total` increments with the
  `binddefinition` label. Inspect the condition or event for the exact manager.

```bash
# Show the transfer, including the external manager (for example helm-controller)
kubectl get binddefinition <name> \
  -o jsonpath='{.status.conditions[?(@.type=="ServiceAccountOwnershipTransferred")]}' | jq .

# Confirm the SA is external and the BindDefinition remains Ready
kubectl get binddefinition <name> \
  -o jsonpath='{.status.externalServiceAccounts}{"\n"}{.status.conditions[?(@.type=="Ready")]}{"\n"}'

# Inspect ownership and SSA managers without changing the object
kubectl get serviceaccount <sa> -n <namespace> -o yaml
kubectl events --for binddefinition/<name> --types=Warning
```

Do not restore the BindDefinition owner reference while an external controller
manages the ServiceAccount. Doing so makes the ServiceAccount eligible for garbage
collection or pruning when the BindDefinition is removed.

If the reported manager is unexpected, identify the workload applying the
listed labels before changing the object. Once the expected controller owns the
ServiceAccount, trigger a normal reconciliation by annotating the
BindDefinition; do not use server-side apply with force ownership:

```bash
kubectl annotate binddefinition <name> auth-operator.t-caas.telekom.com/reconcile-at="$(date +%s)" --overwrite
```

### Namespace Selector Issues

**Symptoms:**
- RoleBindings not created in expected namespaces
- Bindings exist in wrong namespaces

**Diagnostics:**

```bash
# Check which namespaces match
kubectl get namespaces -l <your-label-selector>

# Check active namespaces metric
curl -s http://localhost:8080/metrics | grep auth_operator_namespaces_active

# Verify namespace labels
kubectl get namespace <ns> --show-labels
```

---

## Restricted CRD Troubleshooting

### PolicyCompliance Failures (RestrictedRoleDefinition / RestrictedBindDefinition)

**Symptoms:**
- `PolicyCompliant=False`
- `Ready=False` with deprovisioning message
- `status.policyViolations` contains violation entries

**Diagnostics:**

```bash
# Inspect policy compliance condition and violation details
kubectl get restrictedroledefinition <name> -o jsonpath='{.status.conditions[?(@.type=="PolicyCompliant")]}' | jq .
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.conditions[?(@.type=="PolicyCompliant")]}' | jq .

kubectl get restrictedroledefinition <name> -o jsonpath='{.status.policyViolations}' | jq .
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.policyViolations}' | jq .

# Confirm referenced policy exists
kubectl get rbacpolicy <policy-name>
```

**Common Causes:**

| Issue | Solution |
|-------|----------|
| Forbidden verbs/resources configured in policy | Remove violating refs in restricted resource or update policy |
| Target namespace outside policy scope | Adjust `roleBindings.namespace` / `namespaceSelector` or update policy scope |
| ServiceAccount subject namespace outside policy scope | Move the ServiceAccount subject into the policy scope or add that namespace to `spec.appliesTo` |
| Referenced policy missing | Recreate policy or update `spec.policyRef.name` (requires recreating resource due to immutability) |

**Important:** `RBACPolicy.spec.appliesTo` scopes both target namespaces and
ServiceAccount subject namespaces. A central CI ServiceAccount bound into a
tenant namespace must be covered by the same policy scope, otherwise the
RestrictedBindDefinition is deprovisioned.

### Restricted Status and Events

Restricted resources expose status fields that help distinguish generated,
external, skipped, and policy-blocked objects:

```bash
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.generatedServiceAccounts}' | jq .
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.externalServiceAccounts}' | jq .
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.skippedServiceAccounts}' | jq .
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.policyViolations}' | jq .
kubectl describe restrictedbinddefinition <name>
kubectl describe restrictedroledefinition <name>
```

Common event reasons include `PolicyViolation`, `PolicyNotFound`,
`Deprovisioned`, `Ownership`, and `ServiceAccountSkipped`. Treat warning events
as breadcrumbs; the durable source of truth is still `status.conditions` and
`status.policyViolations`.

### RBACPolicy Deletion Blocked

**Symptoms:**
- `kubectl delete rbacpolicy <name>` returns forbidden error

**Diagnostics:**

```bash
# Find restricted resources still referencing the policy
kubectl get restrictedbinddefinitions,restrictedroledefinitions -o json | \
  jq '.items[] | select(.spec.policyRef.name=="<policy-name>") | .kind + "/" + .metadata.name'
```

**Resolution:**

1. Delete or migrate all referencing restricted resources.
2. Retry deleting the policy.

---

## Certificate Issues

### TLS Certificate Errors

**Symptoms:**
- Webhook returning `x509: certificate` errors
- `connection refused` to webhook

**Diagnostics:**

```bash
# Check cert-controller rotation
kubectl logs -n auth-operator-system -l control-plane=webhook-server | grep -i cert

# Verify certificate secret exists
# Note: secret name depends on your installation method:
# - Kustomize: auth-operator-webhook-certs
# - Helm: <release-name>-webhook-certs (e.g. auth-operator-webhook-certs)
kubectl get secret -n auth-operator-system auth-operator-webhook-certs

# Check certificate expiry
kubectl get secret -n auth-operator-system auth-operator-webhook-certs -o jsonpath='{.data.tls\.crt}' | \
  base64 -d | openssl x509 -noout -dates

# Verify CA bundle in webhook config
kubectl get validatingwebhookconfiguration auth-operator-validating-webhook-configuration \
  -o jsonpath='{.webhooks[0].clientConfig.caBundle}' | base64 -d | openssl x509 -noout -text
```

**Resolution:**

Most certificate issues resolve by restarting the webhook pod:

```bash
kubectl rollout restart deployment/auth-operator-webhook-server -n auth-operator-system
```

---

## Performance Issues

### High Reconciliation Latency

**Symptoms:**
- Slow status updates
- High `auth_operator_reconcile_duration_seconds` metric

**Diagnostics:**

```bash
# Check reconciliation duration
curl -s http://localhost:8080/metrics | grep auth_operator_reconcile_duration

# Check API server latency
curl -s http://localhost:8080/metrics | grep rest_client_request_duration

# Check work queue depth
curl -s http://localhost:8080/metrics | grep workqueue_depth

# Monitor resource usage
kubectl top pod -n auth-operator-system
```

**Common Causes:**

| Issue | Solution |
|-------|----------|
| Too many namespaces matching selector | Narrow namespace selectors |
| API server throttling | Check API server audit logs |
| CPU/memory limits too low | Increase resource limits |
| Large number of CRDs | Expected; discovery takes time |

### High API Server Load

**Symptoms:**
- API server CPU high
- Throttling errors in controller logs

**Diagnostics:**

```bash
# Check API request rate
curl -s http://localhost:8080/metrics | grep rest_client_requests_total

# Look for throttling
kubectl logs -n auth-operator-system -l control-plane=controller-manager | grep -i throttl
```

**Tuning:**

The operator uses Server-Side Apply which minimizes unnecessary writes.
If load is still high, consider reducing the number of RoleDefinitions
or BindDefinitions.

---

## Log Analysis

### Enable Debug Logging

```bash
# Temporarily increase log verbosity
helm upgrade auth-operator <chart-ref> \
  -n auth-operator-system \
  --reuse-values \
  --set global.logLevel=4

# Revert to normal logging
helm upgrade auth-operator <chart-ref> \
  -n auth-operator-system \
  --reuse-values \
  --set global.logLevel=2
```

### Common Log Patterns

| Pattern | Meaning |
|---------|---------|
| `Starting reconciliation` | Normal reconcile cycle |
| `Reconciliation complete` | Successful reconcile |
| `Requeuing after error` | Transient error, will retry |
| `SSA apply failed` | Server-Side Apply conflict |
| `API discovery failed` | Cannot reach API server |
| `Role ref not found` | Referenced role doesn't exist |
| `Finalizer added` | Resource acquired finalizer |
| `Cleanup complete` | Deletion finalizer finished |

### JSON Log Format

Both components log klog text by default. Set `global.logFormat: json`
(`--log-format=json`) to emit one JSON object per line on stderr. The
[Logging Reference](logging-reference.md) lists every message, its level and
its keys, including the `authorization decision` fields for SIEM parsers.

```bash
# Denied requests per user
kubectl logs -n auth-operator-system -l control-plane=webhook-server | \
  jq -c 'select(.msg == "authorization decision" and .decision == "denied") | {ts, user, verb, resource, namespace, authorizer}'
```

### Structured Log Query

The queries below need `global.logFormat: json`.

```bash
# Find errors
kubectl logs -n auth-operator-system -l control-plane=controller-manager | \
  grep '"level":"error"'

# Find specific resource
kubectl logs -n auth-operator-system -l control-plane=controller-manager | \
  grep '"name":"my-roledefinition"'

# Find reconciliation times
kubectl logs -n auth-operator-system -l control-plane=controller-manager | \
  grep 'Reconciliation complete' | jq -r '.duration'
```

---

## Collecting Debug Information

### Debug Bundle Script

Save this script as `collect-debug.sh`:

```bash
#!/bin/bash
set -e

NAMESPACE=${NAMESPACE:-auth-operator-system}
OUTPUT_DIR="auth-operator-debug-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUTPUT_DIR"

echo "Collecting debug information to $OUTPUT_DIR..."

# Cluster info
kubectl cluster-info > "$OUTPUT_DIR/cluster-info.txt" 2>&1
kubectl version > "$OUTPUT_DIR/k8s-version.txt" 2>&1

# Operator resources
kubectl get all -n "$NAMESPACE" -o wide > "$OUTPUT_DIR/operator-resources.txt" 2>&1
kubectl describe pods -n "$NAMESPACE" > "$OUTPUT_DIR/pod-describe.txt" 2>&1

# Logs
kubectl logs -n "$NAMESPACE" -l control-plane=controller-manager --tail=1000 > "$OUTPUT_DIR/controller-logs.txt" 2>&1 || true
kubectl logs -n "$NAMESPACE" -l control-plane=webhook-server --tail=1000 > "$OUTPUT_DIR/webhook-logs.txt" 2>&1 || true

# CRD status
kubectl get roledefinitions -A -o yaml > "$OUTPUT_DIR/roledefinitions.yaml" 2>&1 || true
kubectl get binddefinitions -A -o yaml > "$OUTPUT_DIR/binddefinitions.yaml" 2>&1 || true
kubectl get rbacpolicies -A -o yaml > "$OUTPUT_DIR/rbacpolicies.yaml" 2>&1 || true
kubectl get restrictedroledefinitions -A -o yaml > "$OUTPUT_DIR/restrictedroledefinitions.yaml" 2>&1 || true
kubectl get restrictedbinddefinitions -A -o yaml > "$OUTPUT_DIR/restrictedbinddefinitions.yaml" 2>&1 || true
kubectl get webhookauthorizers -A -o yaml > "$OUTPUT_DIR/webhookauthorizers.yaml" 2>&1 || true

# Events
kubectl get events -n "$NAMESPACE" --sort-by='.lastTimestamp' > "$OUTPUT_DIR/events.txt" 2>&1

# Managed resources
kubectl get clusterroles -l app.kubernetes.io/managed-by=auth-operator -o yaml > "$OUTPUT_DIR/managed-clusterroles.yaml" 2>&1 || true
kubectl get clusterrolebindings -l app.kubernetes.io/managed-by=auth-operator -o yaml > "$OUTPUT_DIR/managed-clusterrolebindings.yaml" 2>&1 || true
kubectl get rolebindings -A -l app.kubernetes.io/managed-by=auth-operator -o yaml > "$OUTPUT_DIR/managed-rolebindings.yaml" 2>&1 || true

# Webhook config
kubectl get validatingwebhookconfiguration auth-operator-validating-webhook-configuration -o yaml > "$OUTPUT_DIR/webhook-config.yaml" 2>&1 || true

echo "Debug information collected in $OUTPUT_DIR"
tar -czf "${OUTPUT_DIR}.tar.gz" "$OUTPUT_DIR"
echo "Archive created: ${OUTPUT_DIR}.tar.gz"
```

### Using the Script

```bash
chmod +x collect-debug.sh
./collect-debug.sh

# With custom namespace
NAMESPACE=my-namespace ./collect-debug.sh
```

---

## FAQ — Common Error Messages

### "Error from server (InternalError): Internal error occurred: failed calling webhook"

The validating or mutating webhook is unreachable. Common causes:

1. Webhook pod not running — check `kubectl get pods -n auth-operator-system`
2. Certificate expired — restart the webhook pod to trigger cert rotation
3. Network policy blocking port 9443 — ensure ingress is allowed

### "unable to get resource: clusterroles.rbac.authorization.k8s.io ... not found"

A BindDefinition references a ClusterRole that does not exist. Check the
`RoleRefsValid` condition on the BindDefinition:

```bash
kubectl get binddefinition <name> -o jsonpath='{.status.conditions[?(@.type=="RoleRefsValid")]}'
```

The `missingRoleRefs` status field lists exactly which roles are unresolved:

```bash
kubectl get binddefinition <name> -o jsonpath='{.status.missingRoleRefs}'
```

Create the missing role (e.g., via RoleDefinition) or remove the reference.

### RestrictedBindDefinition shows ServiceAccountRefsReady=False

One or more ServiceAccount subjects were not included in generated bindings
because they do not currently exist and could not be created safely. Check the
condition and skipped subject list:

```bash
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.conditions[?(@.type=="ServiceAccountRefsReady")]}'
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.skippedServiceAccounts}'
```

Each skipped entry is reported as `<namespace>/<name>: <reason>`, for example
`auto-create disabled`, `namespace not found`, `namespace is terminating`, or
`namespace not allowed by policy`. Enable ServiceAccount auto-creation in the
referenced RBACPolicy, create the ServiceAccount yourself, or adjust the
creation namespace policy.

### "SSA apply failed" / "conflict with field manager"

Another controller or manual edit is competing for ownership of a field
managed by auth-operator via Server-Side Apply. Identify the conflicting
manager:

```bash
kubectl get clusterrole <name> -o json | jq '.metadata.managedFields[] | {manager, fieldsV1}'
```

Remove the conflicting manager's ownership or ensure only auth-operator
manages the resource.

### "API discovery failed" / "unable to retrieve the complete list of server APIs"

The operator cannot reach the Kubernetes API server or an aggregated API
service is unavailable. Check:

```bash
kubectl get apiservices | grep -v Available
```

Fix or remove unavailable API services.

### RoleDefinition shows Ready=True but ClusterRole permissions look wrong

The generated ClusterRole reflects the deny-list at the time of last
reconciliation. Verify:

1. The `restrictedApis` / `restrictedResources` / `restrictedVerbs` in the
   spec match your intent
2. Run `kubectl api-resources --verbs=list` to see what the cluster exposes
3. The operator re-discovers APIs every 5 minutes — wait for the next cycle

### BindDefinition Ready=True but RoleRefsValid=False

This is expected behavior. The operator creates bindings regardless of whether
all referenced roles exist (`missing-role-policy=warn` by default). Users
bound to missing roles simply have no permissions from those roles. The
`missingRoleRefs` status field lists the unresolved references.

### RestrictedBindDefinition Ready=False with missingRoleRefs and skippedServiceAccounts

RestrictedBindDefinition reports role-reference and ServiceAccount readiness
independently. Inspect both fields:

```bash
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.missingRoleRefs}'
kubectl get restrictedbinddefinition <name> -o jsonpath='{.status.skippedServiceAccounts}'
```

### Namespace labels changed but RoleBindings not updated

The operator reconciles BindDefinitions every 60 seconds. After changing
namespace labels, wait up to one minute for the RoleBindings to be updated.
You can also trigger immediate reconciliation by annotating the
BindDefinition:

```bash
kubectl annotate binddefinition <name> reconcile-trigger=$(date +%s) --overwrite
```

### How do I interpret the `externalServiceAccounts` status field?

This field lists ServiceAccounts referenced by a BindDefinition that were
**not created** by the operator — they already existed. The operator uses
these SAs in bindings but does not manage their lifecycle (create/delete).

### How do I delegate creation of one ServiceAccount?

Add the ServiceAccount to both `spec.subjects` and
`spec.externalServiceAccountRefs`:

```yaml
spec:
  subjects:
    - kind: ServiceAccount
      name: flux-controller
      namespace: flux-system
  externalServiceAccountRefs:
    - name: flux-controller
      namespace: flux-system
```

The operator will not create or update this ServiceAccount. If it already
exists, it removes only this BindDefinition's historical owner/source metadata
and records it as external. If it does not exist, the binding definition keeps
reconciling its other resources but reports
`status.conditions[?(@.type=="ServiceAccountRefsReady")]` as `False` and lists
the reference in `status.skippedServiceAccounts`. The bindings are still
applied and the BindDefinition can be `Ready=True`, so the provider is not
blocked on its own RBAC. Check that field and the `ServiceAccountSkipped` event
while waiting for the provisioning controller.
Admission rejects references that omit a namespace, are duplicated, or do not
match a ServiceAccount subject.

### How do I move a ServiceAccount to another BindDefinition?

First add it to `spec.subjects` of the new BindDefinition, then remove it from
the old one, or delete the old one. You do not have to wait in between. The old
BindDefinition keeps the ServiceAccount until the new one owns it and lists it
in `status.generatedServiceAccounts`. The bindings of the old BindDefinition do
not wait.

While it waits, the old BindDefinition has the event `ServiceAccountRetained`
and looks again every 5 seconds. A deleted BindDefinition keeps its finalizer
for that time, and its `Deleted` condition names the wait. The wait ends after 2 minutes, for example when the new
BindDefinition cannot be reconciled because of `missing-role-policy=error`. The
ServiceAccount is then deleted, and the new BindDefinition creates it again
later. Existing tokens are then invalid. A restart of the operator starts the
2 minutes again.

The wait does not work with foreground deletion, for example
`kubectl delete --cascade=foreground`. The Kubernetes garbage collector then
deletes the ServiceAccount, unless another owner is already set, and does not
wait for the finalizer of the operator. Argo CD prunes in the foreground by
default. Use the sync option `PrunePropagationPolicy=background`, or wait until
the new BindDefinition is `Ready`.

The order matters: if no other BindDefinition lists the ServiceAccount when the
old one gives it up, the operator deletes it. One `kubectl apply` for both
objects can change the old one first. To be sure, wait until the new
BindDefinition is `Ready` for its current generation before you change the old
one.

The operator does not wait for a RestrictedBindDefinition, or for a
BindDefinition that lists the ServiceAccount in
`spec.externalServiceAccountRefs`. They never own it.

---

## See Also

- [Operator Guide](operator-guide.md) — Installation and configuration
- [Metrics and Alerting](metrics-and-alerting.md) — Metric reference
- [Logging Reference](logging-reference.md) — Log levels, messages and fields
- [Condition Lifecycle](condition-lifecycle.md) — Status condition details
- [SSA Architecture](ssa-architecture.md) — Server-Side Apply internals
- [E2E Testing Guide](../test/e2e/README.md) — Test suite debugging
