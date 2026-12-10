<!--
SPDX-FileCopyrightText: 2025 Deutsche Telekom AG

SPDX-License-Identifier: Apache-2.0
-->

# Metrics and Alerting

Auth Operator exposes Prometheus metrics at `:8080/metrics` on the controller-manager
pod. This document lists every custom metric, explains what it measures, and
provides recommended alerting rules.

## Enabling Metrics Scraping

### Helm Chart

The Helm chart ships a **metrics Service** (enabled by default) and an optional
**ServiceMonitor** for the Prometheus Operator:

```yaml
# values.yaml
metrics:
  auth:
    enabled: true    # Secure-by-default HTTPS metrics with Kubernetes authn/authz
  service:
    enabled: true   # Dedicated ClusterIP Service on port 8080
    port: 8080
  serviceMonitor:
    enabled: false   # Set true when Prometheus Operator is installed
    interval: ""     # Uses Prometheus global scrape_interval if empty
    scrapeTimeout: ""
    additionalLabels: {}
    tlsConfig:
      insecureSkipVerify: false
```

Enable the ServiceMonitor:

```bash
helm upgrade auth-operator chart/auth-operator \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.serviceMonitor.tlsConfig.insecureSkipVerify=true
```

Helm installs set `metrics.auth.enabled=true` by default. The ServiceMonitor
therefore scrapes over HTTPS, and TLS verification stays enabled by default.
Helm rendering fails unless you set `metrics.serviceMonitor.tlsConfig.caFile`
for the metrics serving certificate, or explicitly opt into
`insecureSkipVerify=true` only for an accepted self-signed endpoint. Set
`metrics.serviceMonitor.tlsConfig.serverName` when Prometheus needs an SNI or
verification name override.

### Kustomize

The `config/prometheus/monitor.yaml` defines a ServiceMonitor. To include it,
add `../../prometheus` to your overlay's `resources:` list:

> **Note:** The Kustomize `ServiceMonitor` currently hard-codes `scheme: http` and only supports insecure metrics. If you enable `--metrics-secure`, you must patch the ServiceMonitor to use `https` and provide appropriate `tlsConfig`, or use the Helm chart.

```yaml
# In config/overlays/dev/kustomization.yaml or config/overlays/production/kustomization.yaml
resources:
- ../../base
- ../../prometheus  # Add this line to enable ServiceMonitor
```

Alternatively, you can add the ServiceMonitor directly to your overlay:

```yaml
# In your overlay's kustomization.yaml
resources:
- ../../base
- ../../prometheus/monitor.yaml
```

---

## Metric Reference

### Reconciliation

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `auth_operator_reconcile_total` | Counter | `controller`, `result` | Total reconciliations. `result` is one of `success`, `error`, `requeue`, `skipped`, `finalized`, `degraded`. |
| `auth_operator_reconcile_duration_seconds` | Histogram | `controller` | Wall-clock duration of each reconciliation. |
| `auth_operator_reconcile_errors_total` | Counter | `controller`, `error_type` | Error count categorised by type: `api`, `validation`, `internal`. |

The `controller` label is one of `RoleDefinition`, `BindDefinition`,
`RoleBindingTerminator`, `WebhookAuthorizer`, `RBACPolicy`,
`RestrictedBindDefinition`, `RestrictedRoleDefinition` and `NamespaceStatus`.
For `NamespaceStatus`, `result` is `requeue` while a namespace is Pending,
`degraded` while it is Failed and `skipped` for namespaces without the owner
label, terminating namespaces and deleted namespaces.

### RBAC Resource Operations

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `auth_operator_rbac_resources_applied_total` | Counter | `resource_type` | Resources created or updated via SSA. Types: `ClusterRole`, `Role`, `ClusterRoleBinding`, `RoleBinding`, `ServiceAccount`. |
| `auth_operator_rbac_resources_skipped_total` | Counter | `resource_type` | RBAC resources where SSA was skipped because the cached object already matched desired state. |
| `auth_operator_rbac_resources_deleted_total` | Counter | `resource_type` | Resources deleted during finalizer cleanup. |
| `auth_operator_status_resources_skipped_total` | Counter | `resource_type` | Status updates skipped because the cached status already matched desired state. |
| `auth_operator_managed_resources` | Gauge | `controller`, `resource_type`, `name` | Current number of managed resources per source resource. Use `sum by (resource_type)(…)` for cluster-wide totals. |

### Binding Health

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `auth_operator_role_refs_missing` | Gauge | `binddefinition` | Number of referenced Roles/ClusterRoles that do not exist for a BindDefinition or RestrictedBindDefinition. Non-zero triggers a faster 10 s requeue. |
| `auth_operator_namespaces_active` | Gauge | `binddefinition` | Number of active (non-terminating) namespaces matching selectors. |
| `auth_operator_serviceaccount_skipped_preexisting_total` | Counter | `binddefinition` | Pre-existing ServiceAccounts that were intentionally not adopted (no OwnerRef added). |
| `auth_operator_serviceaccount_ownership_takeovers_total` | Counter | `binddefinition` | Generated ServiceAccounts externalized after label ownership conflicts. The exact manager is recorded in the condition, event, and controller log. |
| `auth_operator_external_serviceaccounts_referenced` | Gauge | `binddefinition` | External pre-existing ServiceAccounts referenced by each BindDefinition. These ServiceAccounts are used but not managed by the operator. |
| `auth_operator_namespace_fanout_skipped_total` | Counter | — | BindDefinitions filtered out during namespace-event fan-out because no namespace field or selector matched. |
| `auth_operator_namespace_fanout_enqueued_total` | Counter | — | BindDefinitions enqueued during namespace-event fan-out because namespace routing matched. |

### Policy Compliance (Restricted CRDs)

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `auth_operator_policy_violations_active` | Gauge | `controller` | Total number of active policy violations aggregated across all restricted resources managed by a controller. The per-resource violation counts are tracked internally and summed to produce this gauge (0 = all resources compliant). Non-zero indicates at least one resource is non-compliant and may be deprovisioned. |

### API Discovery

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `auth_operator_api_discovery_duration_seconds` | Histogram | — | Duration of API resource discovery operations. |
| `auth_operator_api_discovery_errors_total` | Counter | — | Errors during API resource discovery. |

### Webhook Admission

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `auth_operator_webhook_requests_total` | Counter | `webhook`, `operation`, `result` | Total webhook admission requests. `webhook`: `namespace_validator`, `namespace_mutator`, `pod_deletion_guard`. `operation`: `CREATE`, `UPDATE`, `DELETE`. `result`: `allowed`, `denied`, `errored`. |

### WebhookAuthorizer (Authorization Webhook)

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `auth_operator_authorizer_requests_total` | Counter | `decision`, `authorizer` | Total SubjectAccessReview evaluations. `decision`: `allowed`, `denied`, `no-opinion`, `error`. `authorizer`: WebhookAuthorizer or bridged BindDefinition name, or `none`. |
| `auth_operator_authorizer_bridged_allows_total` | Counter | — | Allow decisions from opted-in BindDefinition namespaced RoleBindings before reconciliation. Counted separately from ordinary WebhookAuthorizer rules; also included in `authorizer_requests_total`. |
| `auth_operator_authorizer_request_duration_seconds` | Histogram | `decision` | Duration of SAR evaluation (seconds). |
| `auth_operator_authorizer_active_rules` | Gauge | — | Total resource and non-resource rule entries across all WebhookAuthorizer resources. Includes global and namespace-scoped authorizers, even when a scoped authorizer is not evaluated for the current request. Updated on every request. |
| `auth_operator_authorizer_denied_principal_hits_total` | Counter | `authorizer` | Number of SAR denials due to denied-principal matching. |
| `auth_operator_authorizer_rate_limited_total` | Counter | — | SubjectAccessReview requests rejected due to rate limiting on the `/authorize` endpoint. A sustained non-zero rate indicates traffic exceeds `--authorize-rate-limit`. |

The `authorizer` and `binddefinition` labels intentionally identify policy
objects for operations dashboards. In clusters where tenants can create many
policy objects, restrict that write access or aggregate these series at scrape
or query time to avoid unbounded active cardinality.

---

## Recommended Alert Rules

Below are PromQL expressions for common alerting scenarios. Adapt
thresholds and `for` durations to your environment.

### Reconciliation Errors

```yaml
- alert: AuthOperatorReconcileErrorRate
  expr: |
    (
      rate(auth_operator_reconcile_errors_total[5m])
      / on(controller) rate(auth_operator_reconcile_total[5m])
    ) > 0.1
  for: 10m
  labels:
    severity: warning
  annotations:
    summary: "Auth-operator {{ $labels.controller }} error rate >10%"
    description: "{{ $value | humanizePercentage }} of reconciliations are failing."
```

### Reconciliation Latency

```yaml
- alert: AuthOperatorReconcileLatencyHigh
  expr: |
    histogram_quantile(0.99,
      rate(auth_operator_reconcile_duration_seconds_bucket[5m])
    ) > 10
  for: 10m
  labels:
    severity: warning
  annotations:
    summary: "Auth-operator {{ $labels.controller }} p99 latency >10 s"
```

### ServiceAccount Ownership Takeover

Alert immediately when a generated ServiceAccount is transferred to an
external manager. This is expected during recovery races such as a recreated
namespace where auth-operator creates the account before Helm, but it should be
reviewed because future lifecycle ownership has changed.

```yaml
- alert: AuthOperatorServiceAccountOwnershipTransferred
  expr: increase(auth_operator_serviceaccount_ownership_takeovers_total[10m]) > 0
  labels:
    severity: warning
  annotations:
    summary: "BindDefinition {{ $labels.binddefinition }} relinquished ServiceAccount lifecycle ownership"
    description: "Inspect the ServiceAccountOwnershipTransferred condition or warning event for the external SSA manager."
```

### Missing Role References

```yaml
- alert: AuthOperatorMissingRoleRefs
  expr: auth_operator_role_refs_missing > 0
  for: 15m
  labels:
    severity: warning
  annotations:
    summary: "Binding source {{ $labels.binddefinition }} has missing role references"
    description: "{{ $value }} role refs are unresolved for >15 min. Check if the referenced RoleDefinition exists."
```

### No Active Namespaces

```yaml
- alert: AuthOperatorNoActiveNamespaces
  expr: auth_operator_namespaces_active == 0
  for: 30m
  labels:
    severity: info
  annotations:
    summary: "BindDefinition {{ $labels.binddefinition }} matches 0 namespaces"
    description: "Namespace selectors may be misconfigured or all matching namespaces have been deleted."
```

### Webhook Denial Spike

```yaml
- alert: AuthOperatorWebhookDenialSpike
  expr: |
    rate(auth_operator_webhook_requests_total{result="denied"}[5m]) > 1
  for: 10m
  labels:
    severity: warning
  annotations:
    summary: "Auth-operator {{ $labels.webhook }} is denying >1 req/s"
    description: "Sustained webhook denials may indicate misconfigured BindDefinitions or an attack."
```

### Webhook Errors

```yaml
- alert: AuthOperatorWebhookErrors
  expr: |
    rate(auth_operator_webhook_requests_total{result="errored"}[5m]) > 0
  for: 5m
  labels:
    severity: critical
  annotations:
    summary: "Auth-operator {{ $labels.webhook }} is returning errors"
    description: "Webhook internal errors can cause namespace operations to fail cluster-wide."
```

### API Discovery Failures

```yaml
- alert: AuthOperatorAPIDiscoveryErrors
  expr: rate(auth_operator_api_discovery_errors_total[5m]) > 0
  for: 10m
  labels:
    severity: warning
  annotations:
    summary: "Auth-operator API discovery is failing"
    description: "RoleDefinition rules may be stale. Check API server connectivity."
```

### Managed Resource Count Drop

```yaml
- alert: AuthOperatorManagedResourceDrop
  expr: |
    delta(sum by (controller, resource_type)(auth_operator_managed_resources)[10m:]) < -5
  for: 5m
  labels:
    severity: warning
  annotations:
    summary: "Managed {{ $labels.resource_type }} count dropped significantly"
    description: "A sudden decrease in managed resources may indicate mass deletion or drift."
```

---

## Grafana Dashboard

A basic dashboard can be built from the metrics above. Key panels:

1. **Reconcile rate** — `rate(auth_operator_reconcile_total[5m])` by controller and result
2. **Reconcile duration heatmap** — `auth_operator_reconcile_duration_seconds_bucket`
3. **Error rate** — `rate(auth_operator_reconcile_errors_total[5m])` by error_type
4. **Missing role refs** — `auth_operator_role_refs_missing` table
5. **Active namespaces** — `auth_operator_namespaces_active` table
6. **RBAC operations** — `rate(auth_operator_rbac_resources_applied_total[5m])` stacked by type
7. **Webhook traffic** — `rate(auth_operator_webhook_requests_total[5m])` by result
8. **Pre-existing SA skips** — `rate(auth_operator_serviceaccount_skipped_preexisting_total[5m])`

## Controller-Runtime Built-in Metrics

In addition to the custom metrics above, controller-runtime automatically
exposes standard Go and controller metrics including:

- `controller_runtime_reconcile_total` — built-in reconcile counter
- `controller_runtime_reconcile_time_seconds` — built-in reconcile duration
- `workqueue_depth` — current reconcile queue depth
- `workqueue_adds_total` — total items added to the work queue
- `rest_client_requests_total` — Kubernetes API client request count
- `go_goroutines` — current goroutine count
- `process_resident_memory_bytes` — RSS memory usage

These are available without any additional configuration.
