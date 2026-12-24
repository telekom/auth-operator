# Auth Operator

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![REUSE Compliance](https://github.com/telekom/auth-operator/actions/workflows/reuse-compliance.yml/badge.svg)](https://github.com/telekom/auth-operator/actions/workflows/reuse-compliance.yml)
[![CI](https://github.com/telekom/auth-operator/actions/workflows/ci.yml/badge.svg)](https://github.com/telekom/auth-operator/actions/workflows/ci.yml)

A Kubernetes operator for managing dynamic RBAC through Custom Resource Definitions. Auth Operator simplifies multi-tenant authorization by providing declarative APIs for generating roles and bindings based on deny-list patterns and dynamic namespace selection.

## Key Features

- 🔐 **Dynamic Role Generation** — Create ClusterRoles/Roles using a deny-list pattern instead of explicit permissions
- 🔗 **Flexible Bindings** — Bind subjects to roles with dynamic namespace selection via label selectors
- 🏷️ **Namespace Ownership** — Admission supports `platform`, `tenant`, `thirdparty`,
  and `addon` ownership; see the [namespace label contract](docs/api-reference/namespace-ownership.md).
- 🔄 **Auto-Discovery** — Automatically discovers new CRDs and updates roles accordingly
- 🛡️ **Drift Protection** — Periodically reconciles to prevent unauthorized manual changes
- 📜 **Self-Signed TLS** — No cert-manager required; uses [cert-controller](https://github.com/open-policy-agent/cert-controller) for automatic certificate rotation
- 🚫 **Namespace Deletion Protection** — Platform and opted-in namespaces require an explicit allow-deletion annotation before deletion; system namespaces are never deletable, with no admin bypass (ValidatingAdmissionPolicy + webhook fallback)
- 🧾 **Creator Tracking** — Optionally records effective creator and contributor identities
  with Kubernetes MutatingAdmissionPolicy. The native path requires Kubernetes
  1.34+. On 1.34/1.35, set kube-apiserver
  `--feature-gates=MutatingAdmissionPolicy=true` and
  `--runtime-config=admissionregistration.k8s.io/v1beta1=true`. Older clusters
  can use the [Kyverno alternatives](./docs/kyverno-creator-tracking.md). See
  the [creator tracking guide](./docs/creator-tracking.md).

---

## Table of Contents

- [Installation](#installation)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [CRD Reference](#crd-reference)
  - [Go API module](#go-api-module)
- [Architecture](#architecture)
- [Development](#development)
- [Additional Documentation](#additional-documentation)
- [License](#license)

---

## Installation

### Prerequisites

- Kubernetes 1.28+
- Helm 3.17+ (for Helm installation)
- kubectl configured with cluster access

> **Note:** cert-manager is **NOT required**. The operator uses [cert-controller](https://github.com/open-policy-agent/cert-controller) for automatic TLS certificate management.

### Using Helm (Recommended)

```bash
helm install auth-operator oci://ghcr.io/telekom/charts/auth-operator \
  --version <chart-version> \
  --namespace auth-operator-system \
  --create-namespace
```

> **Note:** Published charts use `image.digest` for immutable, digest-pinned images by default. If digest is empty, falls back to `image.tag`, then `Chart.AppVersion`. See [values.yaml](./chart/auth-operator/values.yaml) for details.

For configuration options, see the [Helm Chart README](./chart/auth-operator/README.md).

Release images and charts are signed with cosign. To verify them before
installing, see [Verify Release Signatures](docs/operator-guide.md#verify-release-signatures).

### Using Kustomize

```bash
git clone https://github.com/telekom/auth-operator.git
cd auth-operator
make deploy OVERLAY=default

> **⚠️ WARNING:** The Kustomize `default` overlay provides a basic installation but does **not** include the production-hardening primitives (split ServiceAccounts, NetworkPolicies, PodDisruptionBudgets, secure-metrics) provided by the Helm chart. For production environments, the Helm chart is the **only** recommended and fully hardened installation path.
```

### Verify Installation

```bash
kubectl get pods -n auth-operator-system
kubectl get crds | grep t-caas.telekom.com
```

---

## Quick Start

Auth Operator provides six CRDs for managing RBAC:

| CRD | Purpose |
|-----|---------|
| **RoleDefinition** | Generates ClusterRoles/Roles using deny-list pattern |
| **BindDefinition** | Creates ClusterRoleBindings/RoleBindings for subjects |
| **WebhookAuthorizer** | Configures webhook-based SubjectAccessReview authorization |
| **RBACPolicy** | Defines policy constraints for restricted CRDs |
| **RestrictedRoleDefinition** | Policy-governed variant of RoleDefinition |
| **RestrictedBindDefinition** | Policy-governed variant of BindDefinition |

> **Trust boundary:** Plain `RoleDefinition` and `BindDefinition` write access is
> for platform-admin or trusted-admin workflows. Writers can cause the operator
> to create or bind real Kubernetes RBAC. For delegated or self-service RBAC,
> use `RBACPolicy` with `RestrictedRoleDefinition` and
> `RestrictedBindDefinition`.

### 1. Create a RoleDefinition

Generate a ClusterRole that includes all resources *except* those in the deny list:

```yaml
apiVersion: authorization.t-caas.telekom.com/v1alpha1
kind: RoleDefinition
metadata:
  name: tenant-developer
spec:
  targetRole: ClusterRole
  targetName: tenant-developer
  scopeNamespaced: true
  # Deny list - excluded from generated role
  restrictedApis:
    - name: authorization.t-caas.telekom.com
    - name: cert-manager.io
  restrictedResources:
    - {name: secrets, singularName: secret, kind: Secret, namespaced: true, verbs: ["*"]}
    - {name: nodes, singularName: node, kind: Node, namespaced: false, verbs: ["*"]}
  restrictedVerbs:
    - deletecollection
```

```bash
kubectl apply -f roledefinition.yaml
kubectl get clusterrole tenant-developer -o yaml
```

### 2. Create a BindDefinition

Bind subjects to roles with dynamic namespace selection:

```yaml
apiVersion: authorization.t-caas.telekom.com/v1alpha1
kind: BindDefinition
metadata:
  name: tenant-developers
spec:
  targetName: tenant
  subjects:
    - apiGroup: rbac.authorization.k8s.io
      kind: Group
      name: developers@example.com
    - kind: ServiceAccount
      name: ci-runner
      namespace: ci-system
  clusterRoleBindings:
    clusterRoleRefs:
      - view
      - tenant-developer
  roleBindings:
    - clusterRoleRefs:
        - edit
      namespaceSelector:
        - matchLabels:
            team: alpha
```

```bash
kubectl apply -f binddefinition.yaml
kubectl get rolebindings -A -l app.kubernetes.io/managed-by=auth-operator
```

---

## Configuration

### Environment Variables and CLI Flags

The operator uses CLI flags (not environment variables) for most settings.
See the [Operator Guide](docs/operator-guide.md) for the full reference.

| Flag | Default | Description |
|------|---------|-------------|
| `--namespace` | `$POD_NAMESPACE` | Operator namespace (value of `POD_NAMESPACE` env var; empty if unset) |
| `--health-probe-bind-address` | `:8081` | Health probe bind address |
| `--metrics-bind-address` | `:8080` | Metrics bind address |
| `--leader-elect` | `true` | Enable leader election for HA |

### Helm Values

| Parameter | Description | Default |
|-----------|-------------|---------|
| `controller.replicas` | Controller replica count | `1` |
| `webhookServer.replicas` | Webhook server replica count | `2` |
| `controller.podDisruptionBudget.enabled` | Enable PDB | `false` |

See [values.yaml](./chart/auth-operator/values.yaml) for all options.

RBACPolicy impersonation RBAC is not granted by default. Enable
`controller.impersonation.enabled` with either explicit `serviceAccounts` entries
or `clusterWide=true` only when RBACPolicy writers are platform-admin trusted.
Kustomize deployments can opt in by adding the optional
`config/rbac/impersonation_clusterrole*.yaml` resources.

---

## CRD Reference

### RoleDefinition

Dynamically generates ClusterRoles or Roles by discovering all available API resources and subtracting a deny list.

**How it works:**
1. Discovers all API groups and resources in the cluster
2. Removes what `restrictedApis`, `restrictedResources` (per resource, only the listed `verbs`; `"*"` removes all) and `restrictedVerbs` match
3. Creates/updates the target ClusterRole or Role with the remaining permissions

**Reconciliation triggers:**
- Changes to RoleDefinition resources
- New CRD registrations (to include new resource types)
- Periodic sync every 60 seconds (drift protection)

**Example:** See [config/samples/authorization_v1alpha1_roledefinition.yaml](config/samples/authorization_v1alpha1_roledefinition.yaml)

---

### BindDefinition

Creates ClusterRoleBindings and RoleBindings to bind subjects (Users, Groups, ServiceAccounts) to roles.

**Key capabilities:**
- **Dynamic namespace selection** — Use label selectors to automatically bind to matching namespaces
- **ServiceAccount auto-creation** — Creates ServiceAccounts if they don't exist
- **Mixed bindings** — Combine ClusterRoleBindings and RoleBindings in one resource

**Naming convention:**
Bindings are named as: `{targetName}-{roleName}-binding`

**Reconciliation triggers:**
- Changes to BindDefinition resources
- New Namespace creation (to apply bindings)
- Periodic sync every 60 seconds (drift protection)

**Example:** See [config/samples/authorization_v1alpha1_binddefinition.yaml](config/samples/authorization_v1alpha1_binddefinition.yaml)

---

### WebhookAuthorizer

Configures fine-grained SubjectAccessReview decisions for the webhook server.
The Kubernetes API server must be configured with an authorization webhook that
calls the auth-operator `/authorize` endpoint before these resources affect live
API authorization.
Within a WebhookAuthorizer, denied principals are rejected before allow rules
are evaluated. Allowed principals must also match a resource or non-resource
rule. When multiple authorizers match, they are evaluated deterministically by
name; the first allow or deny decision is returned. A request with no matching
authorizer returns no opinion, so the API server can continue evaluating later
authorizers in its chain.

**Key capabilities:**
- **Resource and non-resource rules** - Match Kubernetes API requests or paths such as `/healthz`
- **Allow and deny principals** - Match users, groups, or ServiceAccount identities
- **Namespace scoping** - Use `namespaceSelector` to limit resource requests to matching namespaces
- **Status reporting** - Sets `status.authorizerConfigured=true` and `Ready=True` after reconciliation

**Example:** See [config/samples/authorization_v1alpha1_webhookauthorizer.yaml](config/samples/authorization_v1alpha1_webhookauthorizer.yaml)

---

### Go API module

The CRD Go types (`api/authorization/v1alpha1`) and their generated
ApplyConfigurations are a separate Go module, so consumers don't inherit the
operator's dependencies:

```sh
go get github.com/telekom/auth-operator/api@vX.Y.Z
```

The release workflow tags `api/vX.Y.Z` on the commit of every release tag
`vX.Y.Z`. The module is available from the first release after it was split
out; until then use `github.com/telekom/auth-operator/api@main` (a
pseudo-version).

If you switch from importing `github.com/telekom/auth-operator/api/...`
through the root module, upgrade the root module requirement to a version
that no longer contains `api/`, or drop it. Otherwise both modules provide the
same packages and Go reports `ambiguous import`.

The root module `github.com/telekom/auth-operator` is not meant to be
imported by other modules: its `go.mod` requires the api module as `v0.0.0`
and builds against `./api` through a `replace`, which Go ignores in
dependencies. Import the api module instead.

---

## Architecture

```mermaid
flowchart LR
    RD[RoleDefinition] --> RC[Role controllers]
    RRD[RestrictedRoleDefinition] --> RC
    BD[BindDefinition] --> BC[Binding controllers]
    RBD[RestrictedBindDefinition] --> BC
    P[RBACPolicy] --> RC
    P --> BC
    API[Kubernetes API discovery] --> RC
    RC --> R[Roles and ClusterRoles]
    BC --> B[RoleBindings and ClusterRoleBindings]
    WA[WebhookAuthorizer] --> WC[Authorizer controller]
    WC --> S[Authorizer status]
    WA --> W[Webhook server]
    K[Kubernetes API server] -->|Admission requests| W
    K -->|SubjectAccessReview at /authorize| W
```

Controllers reconcile the six CRDs into RBAC resources and status. Restricted
definitions are checked against their referenced RBACPolicy. The webhook server
validates custom resources, optionally manages namespace admission, and evaluates
authorization requests against WebhookAuthorizer rules. The API server must be
configured to call `/authorize` for webhook authorization; identity-provider
configuration remains outside this operator.

---

## Development

Before adding helpers, follow the [upstream-first guidance](AGENTS.md#reuse-upstream-libraries-before-writing-helpers).
Auth Operator uses [`t-caas-go-library`](https://github.com/telekom/t-caas-go-library)
packages `ssa`, `patch`, `discovery/tracker`, `namespaceselector`, `ratelimit`,
and `certrotation`; operator-specific policy stays local. See
[the integration points](AGENTS.md#reuse-upstream-libraries-before-writing-helpers)
before replacing or extending these adapters.

### Prerequisites

- Go version specified in [`go.mod`](go.mod)
- Docker
- kubectl
- kind v0.31.0+
- Helm v3.17.0+

### Common Commands

```bash
# Build and test
make build              # Build binary
make test               # Run unit tests
make lint               # Run linter
make manifests generate # Generate code (after editing *_types.go)

# Local development
make deploy OVERLAY=dev # Deploy to current cluster
make run-ctrl           # Run controller locally

# E2E tests
make test-e2e-full      # Full E2E suite
make test-e2e-helm-full # Helm E2E suite
make test-e2e-ha        # HA/leader-election tests
```

### Running E2E Tests

E2E tests use [kind](https://kind.sigs.k8s.io/) for local Kubernetes clusters:

```bash
make test-e2e-full

# Keep cluster for debugging
SKIP_E2E_CLEANUP=true make test-e2e-full

# View test artifacts
ls test/e2e/output/
```

**Troubleshooting:**

```bash
# Export cluster logs
kind export logs ./kind-logs --name auth-operator-e2e

# Check operator logs
kubectl logs -n auth-operator-system -l control-plane=controller-manager
```

For detailed development instructions, see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Additional Documentation

### Operations
- **[Protected Namespaces](./docs/operator-guide.md#protected-namespaces-canonical-access-classification)** — Canonical access classification, selector contract, lifecycle, and upgrade guidance
- **[Operator Guide](./docs/operator-guide.md)** — Installation, configuration, HA, upgrades, and day-to-day operations
- **[Debugging Guide](./docs/debugging-guide.md)** — Troubleshooting, diagnostics, and log analysis
- **[Logging Reference](./docs/logging-reference.md)** — Log levels, messages, fields, JSON format and PII
- **[Metrics and Alerting](./docs/metrics-and-alerting.md)** — Prometheus metrics and recommended alert rules

### Reference
- **[API Reference](./docs/api-reference/authorization.t-caas.telekom.com.md)** — Full CRD specification
- **[Constrained Impersonation](./docs/constrained-impersonation.md)** — Kubernetes KEP-5284 support: typed API, modes, guardrails, and the version compatibility matrix
- **[Flux Impersonation and API Discovery RBAC](./docs/flux-impersonation-rbac.md)** — what Flux needs from an authorization layer, the nonResourceURLs discovery trap, and the opaque `failed to get server groups` failure
- **[Creator Tracking](./docs/creator-tracking.md)** — Native creator/contributor annotations, modes, trust boundaries, API availability, and benchmark status
- **[SSA Architecture](./docs/ssa-architecture.md)** — Server-Side Apply patterns, field ownership, and conflict resolution
- **[Condition Lifecycle](./docs/condition-lifecycle.md)** — Condition types, state transitions, and kstatus compliance
- **[Helm Chart](./chart/auth-operator/README.md)** — Helm installation and configuration

### Platform
- **[Multi-tenant Integration](./docs/t-caas-integration.md)** — Namespace ownership and policy-backed RBAC examples
- **[k8s-breakglass Integration](./docs/breakglass-integration.md)** — Integration with temporary privilege escalation system
- **[Security Policy](.github/SECURITY.md)** — Vulnerability reporting

### Related Projects
- **[k8s-breakglass](https://github.com/telekom/k8s-breakglass)** — Temporary privilege escalation system for Kubernetes

---

## License

Apache 2.0 — See [LICENSE](LICENSE) for details.
