<!--
SPDX-FileCopyrightText: 2026 Deutsche Telekom AG

SPDX-License-Identifier: Apache-2.0
-->

# Operator Guide

This guide covers the installation, configuration, and day-to-day operation
of the auth-operator in production Kubernetes environments.

---

## Table of Contents

- [Installation](#installation)
- [Architecture Overview](#architecture-overview)
- [Configuration](#configuration)
  - [Creator Tracking](#creator-tracking)
  - [Authorization Before Binding](#authorization-before-binding)
- [High Availability](#high-availability)
- [Monitoring](#monitoring)
- [Security Considerations](#security-considerations)
  - [Webhook Certificate Rotation](#webhook-certificate-rotation)
  - [Client Features We Don't Enable](#client-features-we-dont-enable)
- [Upgrades](#upgrades)
- [Backup and Recovery](#backup-and-recovery)
- [Understanding ScopeNamespaced](#understanding-scopenamespaced)
- [Common Operations](#common-operations)

---

## Installation

### Prerequisites

- Kubernetes 1.28 or later
- Helm 3.17+ (for Helm installation)
- `kubectl` configured with cluster-admin access

> **Note:** cert-manager is **NOT required**. The operator uses
> [cert-controller](https://github.com/open-policy-agent/cert-controller)
> for automatic TLS certificate management.

### Installation Methods

#### Helm (Recommended)

```bash
helm install auth-operator oci://ghcr.io/telekom/charts/auth-operator \
  --namespace auth-operator-system \
  --create-namespace \
  --version <chart-version>
```

#### Kustomize

```bash
git clone https://github.com/telekom/auth-operator.git
cd auth-operator
make deploy OVERLAY=default

> **⚠️ WARNING:** The Kustomize `default` overlay provides a basic installation but does **not** include the production-hardening primitives (split ServiceAccounts, NetworkPolicies, PodDisruptionBudgets, secure-metrics) provided by the Helm chart. For production environments, the Helm chart is the **only** recommended and fully hardened installation path.
```

### Verify Release Signatures

The release workflow signs the operator image and the OCI Helm chart keyless
with [cosign](https://github.com/sigstore/cosign), using the workflow's GitHub
OIDC identity. It also publishes an SPDX SBOM attestation (cosign) and SLSA
build provenance (GitHub artifact attestations) for the image, and provenance
for `install.yaml` and `crds.yaml`. Branch and pull request builds are not
signed.

Every signature names the signing workflow and tag as certificate identity,
for example
`https://github.com/telekom/auth-operator/.github/workflows/release.yml@refs/tags/v0.5.0-rc.26`.
Pin both the identity and the issuer. The anchored expression below accepts
only release tags of `release.yml` in this repository:

```bash
VERSION=0.5.0-rc.26   # release tag without the leading "v"
ISSUER=https://token.actions.githubusercontent.com
IDENTITY='^https://github\.com/telekom/auth-operator/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
```

The commands need cosign v3 and, for provenance, the GitHub CLI (`gh`).

```bash
# Image signature
cosign verify "ghcr.io/telekom/auth-operator:${VERSION}" \
  --certificate-identity-regexp "${IDENTITY}" \
  --certificate-oidc-issuer "${ISSUER}"

# Helm chart signature
cosign verify "ghcr.io/telekom/charts/auth-operator:${VERSION}" \
  --certificate-identity-regexp "${IDENTITY}" \
  --certificate-oidc-issuer "${ISSUER}"

# SBOM attestation of the image
cosign verify-attestation "ghcr.io/telekom/auth-operator:${VERSION}" \
  --type spdxjson \
  --certificate-identity-regexp "${IDENTITY}" \
  --certificate-oidc-issuer "${ISSUER}" > /dev/null

# SLSA build provenance of the image
gh attestation verify "oci://ghcr.io/telekom/auth-operator:${VERSION}" \
  --repo telekom/auth-operator \
  --cert-identity-regex "${IDENTITY}" \
  --deny-self-hosted-runners

# Provenance of the release manifests
gh release download "v${VERSION}" -R telekom/auth-operator -p install.yaml -p crds.yaml
gh attestation verify install.yaml --repo telekom/auth-operator --cert-identity-regex "${IDENTITY}"
gh attestation verify crds.yaml --repo telekom/auth-operator --cert-identity-regex "${IDENTITY}"
```

Each command exits non-zero if the artifact is unsigned, for example a branch
build, or signed by another identity. Tags are mutable, so deploy the
verified digest: the release notes list it, and published charts pin
`image.digest` by default.

To enforce the signature in the cluster, use an admission policy with the same
identity. Example for Kyverno 1.13 or later (`type: SigstoreBundle` is required
because the signatures are stored as Sigstore bundles):

```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-auth-operator-image
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
    - name: verify-release-signature
      match:
        any:
          - resources:
              kinds:
                - Pod
      verifyImages:
        - type: SigstoreBundle
          imageReferences:
            - "ghcr.io/telekom/auth-operator:*"
            - "ghcr.io/telekom/auth-operator@*"
          mutateDigest: true
          attestors:
            - entries:
                - keyless:
                    issuer: "https://token.actions.githubusercontent.com"
                    subjectRegExp: '^https://github\.com/telekom/auth-operator/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
                    rekor:
                      url: https://rekor.sigstore.dev
```

Kyverno 1.19 marks `ClusterPolicy` as deprecated in favour of
`ImageValidatingPolicy`; the identity and issuer stay the same.

### Verify Installation

```bash
# Check pods are running
kubectl get pods -n auth-operator-system

# Verify CRDs are installed
kubectl get crds | grep t-caas.telekom.com

# Check controller logs
kubectl logs -n auth-operator-system -l control-plane=controller-manager -f
```

---

## Architecture Overview

The auth-operator consists of two main components:

| Component | Purpose | Replicas |
|-----------|---------|----------|
| **Controller Manager** | Reconciles RoleDefinitions, BindDefinitions, RestrictedRoleDefinitions, RestrictedBindDefinitions, RBACPolicies | 1 (HA: 2+) |
| **Webhook Server** | Validates CRD operations, namespace admission | 1 (HA: 2+) |

### Component Interaction

```
┌────────────────────────────────────────────────────────────┐
│                    Kubernetes API Server                    │
└───────────┬──────────────────────────────────┬─────────────┘
            │                                  │
            ▼                                  ▼
┌───────────────────────┐        ┌────────────────────────────┐
│   Controller Manager  │        │     Webhook Server         │
│   ─────────────────   │        │     ───────────────        │
│   • RoleDefinition    │        │   • CRD validation         │
│   • BindDefinition    │        │   • Namespace admission    │
│   • Restricted CRDs   │        │   • Label injection        │
│   • RBACPolicy        │        │   • Legacy migration       │
│   • API Discovery     │        │                            │
└───────────────────────┘        └────────────────────────────┘
            │                                  │
            ▼                                  ▼
┌────────────────────────────────────────────────────────────┐
│   ClusterRoles, Roles, ClusterRoleBindings, RoleBindings   │
│                     ServiceAccounts                          │
└────────────────────────────────────────────────────────────┘
```

### Reconciliation Intervals

| Resource | Default Interval | Purpose |
|----------|------------------|---------|
| RoleDefinition | 60 seconds | Drift protection, CRD discovery |
| BindDefinition | 60 seconds | Drift protection |
| BindDefinition (missing refs) | 10s → 5min (exponential backoff) | Recovery with reduced API load |
| BindDefinition (missing refs, `missing-role-policy: error`) | 10s | Create the removed bindings soon after the roles exist |
| Any resource after an error | 5ms → 60s (exponential backoff) | Retry, for example of a refused change |

Changes of a BindDefinition's spec, labels or annotations, its deletion, and
changes of its ClusterRoleBindings and RoleBindings are handled at once. Changes
of its ServiceAccounts, and a status or finalizer edited by hand, are corrected
at the next interval: within 60 seconds, or up to 5 minutes while referenced
roles are missing.

### Using Restricted CRDs

Use the restricted CRD family when tenant-managed RBAC must stay inside
platform guardrails.

| Use Case | Recommended CRD |
|----------|-----------------|
| Single-team or trusted admin-managed RBAC without policy guardrails | `RoleDefinition` / `BindDefinition` |
| Multi-tenant RBAC where role verbs/resources/subjects/namespaces must be constrained | `RBACPolicy` + `RestrictedRoleDefinition` / `RestrictedBindDefinition` |

Restricted workflow:

1. Platform admin creates an `RBACPolicy` that defines limits.
2. Tenant creates `RestrictedRoleDefinition`/`RestrictedBindDefinition` with `spec.policyRef.name`.
3. Admission webhook checks referenced policy existence and immutable fields.
4. Controller enforces policy on every reconciliation and deprovisions managed RBAC resources on violations.

Note: `spec.policyRef` on restricted resources is immutable after creation.
`RestrictedRoleDefinition` requires an explicit policy `spec.roleLimits` block:
set `roleLimits.allowRoles: true` for namespaced `Role` targets and
`roleLimits.allowClusterRoles: true` for `ClusterRole` targets. Missing
`roleLimits` denies role generation by default.

### RBACPolicy Trust Boundaries

`RBACPolicy` write access is a platform-admin privilege. A policy can select the
ServiceAccount used for impersonated apply operations, and admission validates
only that the configured `spec.impersonation.serviceAccountRef` name and
namespace are present. Kubernetes RBAC on that impersonated ServiceAccount is the
runtime permission boundary for generated Role, ClusterRole, RoleBinding, and
ClusterRoleBinding apply operations and policy-backed cleanup. If the referenced
policy no longer exists, or a restricted resource is already deleting, final
owned-resource cleanup uses the controller identity so finalizers can complete.

Grant tenants access to `RestrictedRoleDefinition` and `RestrictedBindDefinition`
instead of granting them write access to `RBACPolicy`. Keep the impersonated
ServiceAccount grants narrow and review them as part of the cluster-level
authorization boundary.

The default Helm chart does not grant `serviceaccounts/impersonate`. Enable
`controller.impersonation.enabled` and prefer explicit
`controller.impersonation.serviceAccounts` entries for the ServiceAccounts that
policies may use. `controller.impersonation.clusterWide=true` grants
cluster-wide ServiceAccount impersonation and should be used only when
`RBACPolicy` writers are trusted platform administrators.

For Kustomize deployments, the generated manager ClusterRole also omits
`serviceaccounts/impersonate` by default. Add
`config/rbac/impersonation_clusterrole.yaml` and
`config/rbac/impersonation_clusterrolebinding.yaml` to
`config/rbac/kustomization.yaml` only for installations that intentionally allow
RBACPolicy impersonation.

When `subjectLimits.serviceAccountLimits.creation.allowAutoCreate` is enabled,
the policy must also set `allowedCreationNamespaces` or
`allowedCreationNamespaceSelector`; an unbounded auto-create setting is rejected
by admission. Existing unowned ServiceAccounts and ServiceAccounts owned by
another RestrictedBindDefinition are treated as external subjects and are not
adopted or modified, regardless of `disableAdoption`. Setting
`disableAdoption: true` makes that conservative intent explicit;
ServiceAccounts already owned by the same RestrictedBindDefinition continue to be
reconciled.

For ordinary `BindDefinition` resources, individual ServiceAccount creation can
be delegated with `spec.externalServiceAccountRefs`. Each entry must name a
ServiceAccount subject in the same BindDefinition. The auth operator then uses
that subject in bindings but does not create, adopt, or reconcile it. If an
existing SA still has this BindDefinition's historical owner/source metadata,
that metadata is removed without changing provider-owned labels; the SA is
reported in `status.externalServiceAccounts`. A missing delegated SA is never
created and is reported in `status.skippedServiceAccounts`, with
`ServiceAccountRefsReady=False` until the other controller provisions it. This
is diagnostic: once the declared bindings have been applied, the BindDefinition
can be `Ready=True` even while an explicitly external ServiceAccount (or its
namespace) is absent. Kubernetes bindings refer to subjects by name and namespace;
they can be installed before the subject exists. This permits the provider to
depend on its RBAC being ready before creating the ServiceAccount. Missing target
namespaces, strict missing-role validation, and reconciliation errors still block
readiness. Managed ServiceAccounts retain their normal creation and ownership
behavior.

`spec.defaultAssignment` is exclusive per requester. If a user, group, or
ServiceAccount matches multiple default policies, restricted resource admission
fails closed until the policy assignments are made non-overlapping. Requesters
covered by a default assignment must use that policy unless they no longer match
the assignment.

### BindDefinition Annotations

| Annotation | Values | Default | Description |
|-----------|--------|---------|-------------|
| `authorization.t-caas.telekom.com/missing-role-policy` | `warn`, `error`, `ignore` | `warn` | Controls behavior when referenced roles don't exist. `warn`: create bindings, surface warning in status. `error`: remove existing bindings, create none and retry until the roles exist, set condition False. `ignore`: skip validation entirely, set condition Unknown. |

### Authorization Before Binding

`BindDefinition` can bridge the short interval between namespace creation and
RoleBinding reconciliation. Set `authorizeBeforeBinding: true` **on an individual
`spec.roleBindings[]` entry** to let the `/authorize` webhook grant that entry's
referenced Role/ClusterRole rules to its matching User, Group, or ServiceAccount
subjects in a *live*, matching namespace. Omitted or `false` entries do not
participate. `RestrictedBindDefinition` rejects this field: its policy checks
cannot be bypassed with authorization bridging. This is an authorization decision, not an early RoleBinding: it
requires a configured API-server authorization webhook and does not create
RBAC objects, grant access to create the Namespace itself, or apply to
`spec.clusterRoleBindings` / cluster-scoped requests.

For example, if the ClusterRole already exists with only `create` on core
`secrets`, this binding can bridge a newly created labeled namespace:

```yaml
apiVersion: authorization.t-caas.telekom.com/v1alpha1
kind: BindDefinition
metadata:
  name: namespace-bootstrap
spec:
  targetName: namespace-bootstrap
  subjects:
    - apiGroup: rbac.authorization.k8s.io
      kind: User
      name: namespace-bootstrapper
  roleBindings:
    - clusterRoleRefs: ["bootstrap-secret-creator"]
      namespaceSelector:
        - matchLabels:
            example.com/bootstrap: "enabled"
      authorizeBeforeBinding: true
```

Configure `webhookServer.bindDefinitionNamespaceSelectorLabelGroups` to
permit `example.com` if using this example selector; use your own approved
label domain in production.

An independently authorized namespace creator can then submit a Namespace and
Secret in one ordered `kubectl apply --server-side -f` containing both documents
(Namespace **first**, Secret second). The namespace must exist and its labels
must match when the Secret request is authorized. Grant namespace creation
separately and carefully: this bridge does not confer it, and Kubernetes RBAC
cannot constrain a `create namespaces` grant by `resourceNames`. A
unordered GitOps execution does not guarantee the
namespace is visible before the Secret is checked. Where the API server cannot
be configured, or for RestrictedBindDefinitions, gate the dependent apply on
the namespace's
[`AuthOperatorRoleBindingsReady` condition](condition-lifecycle.md#authoperatorrolebindingsready)
instead, and let the dependent apply retry: API servers can authorize with the
new RoleBindings a moment after the condition becomes `True`.

The API server needs an `AuthorizationConfiguration` (Kubernetes 1.32+;
earlier versions require checking version-specific support) with **Node,
RBAC, Webhook** in that order. For example, with an API-server-readable
kubeconfig pointing to the TLS-protected auth-operator `/authorize` endpoint:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
  - type: Node
    name: node
  - type: RBAC
    name: rbac
  - type: Webhook
    name: auth-operator
    webhook:
      authorizedTTL: 0s
      unauthorizedTTL: 0s
      cacheAuthorizedRequests: false
      cacheUnauthorizedRequests: false
      timeout: 3s
      subjectAccessReviewVersion: v1
      matchConditionSubjectAccessReviewVersion: v1
      failurePolicy: NoOpinion
      connectionInfo:
        type: KubeConfigFile
        kubeConfigFile: /etc/kubernetes/auth-operator-authorize.kubeconfig
```

Pass the mounted configuration path to kube-apiserver as
`--authorization-config=/etc/kubernetes/auth-operator-authorization.yaml`;
do **not** combine it with `--authorization-mode`. The webhook kubeconfig
must specify the `/authorize` URL, trusted CA, and a bearer token matching
`webhookServer.authorizeAuth.tokenSecretName`. Secure the token and restrict
access to the endpoint; never enable unauthenticated `/authorize` in production.
The chart installs neither this API-server configuration nor the token in the
API server. The API server must be able to reach the webhook Service.

#### Providing the Webhook CA

The webhook cert rotator generates its CA after the chart is installed, so it
is not known when the API server starts. If the API server must trust the
webhook from its first start, for example when the authorization configuration
is part of the node bootstrap data, generate the CA beforehand and pass it to
the chart:

```yaml
webhookServer:
  certificateAuthority:
    certificate: |
      -----BEGIN CERTIFICATE-----
      ...
    privateKey: |
      -----BEGIN RSA PRIVATE KEY-----
      ...
```

Put the same certificate, base64-encoded, into `certificate-authority-data` of
the webhook kubeconfig. The chart writes the CA into the webhook certificate
Secret and into the `caBundle` of the webhook configurations. The rotator keeps
it and only issues the serving certificate. Set both values or neither.

The rotator only keeps a CA that meets all of these requirements, otherwise it
silently replaces it with a self-generated CA that the API server does not trust:

- self-signed CA certificate with the DNS name `cert`
- valid for longer than `webhookServer.certificates.renewBefore` (default 90
  days, see [Webhook Certificate Rotation](#webhook-certificate-rotation))

The provided certificate fixes the CA's validity:
`webhookServer.certificates.caValidity` only applies to a CA the rotator
generates, not to a provided one.

The private key must be an RSA key in PKCS#1 encoding (`BEGIN RSA PRIVATE KEY`).
The rotator keeps a CA with any other key format, but cannot sign the serving
certificate with it, so the webhook would never become ready. The chart therefore
rejects other key formats, such as PKCS#8 (`BEGIN PRIVATE KEY`) or EC keys, when
it renders. Convert a PKCS#8 RSA key with
`openssl rsa -in key.pem -out key-pkcs1.pem -traditional` (OpenSSL 3).

Treat the private key like any other Secret: pass it from a Secret, for example
with Flux `valuesFrom`, instead of committing it to a values file.

To replace the CA without failing requests, rotate in stages. Two clients
must trust the serving certificate: the API servers calling `/authorize`
through their webhook kubeconfig, and the admission webhooks through the
`caBundle` of their webhook configurations. Webhook replicas only load a new
serving certificate after the kubelet has updated their mounted certificate
Secret, which can take a minute or more, so both clients must trust the old
and the new CA until every replica serves the new certificate. Otherwise
`/authorize` calls fail TLS and fall through as `NoOpinion`, and admission
requests fail TLS and are rejected, because the admission webhooks use
`failurePolicy: Fail`.

1. Trust both CAs in the API servers: put the old and the new CA certificate
   into one PEM bundle and use it in the webhook kubeconfig of every API
   server.
2. Trust the new CA in the admission webhooks before any replica serves a
   certificate from it: keep `certificate` and `privateKey`, and set
   `additionalTrustedCertificates` to the new CA. The rotator keeps signing
   with the old CA. Wait until the `caBundle` of every webhook configuration
   contains both CAs.
3. Switch the chart values to the new CA, and keep trusting the old one in the
   admission webhooks:

   ```yaml
   webhookServer:
     certificateAuthority:
       certificate: |    # new CA
         -----BEGIN CERTIFICATE-----
         ...
       privateKey: |     # key of the new CA
         -----BEGIN RSA PRIVATE KEY-----
         ...
       additionalTrustedCertificates: |   # old CA
         -----BEGIN CERTIFICATE-----
         ...
   ```

   The chart writes both certificates, the new CA first, into `ca.crt` of the
   webhook certificate Secret and into the `caBundle` of the webhook
   configurations. The rotator signs a new serving certificate with the first
   certificate, keeps the bundle and injects it into the webhook
   configurations.
4. Once all webhook replicas serve the new certificate, remove
   `additionalTrustedCertificates` and the old CA from the kubeconfig of every
   API server.

An API server reads inline `certificate-authority-data` only at startup, so
restart or re-bootstrap it after steps 1 and 4. A kubeconfig that references a
file with `certificate-authority` is reread at runtime from Kubernetes 1.36 on
(feature `ClientsAllowCARotation`, beta), within about five minutes.

To move an installation from a self-generated CA to a provided one, use the
same steps with `ca.crt` and `ca.key` of the webhook certificate Secret as the
old CA and its key; step 2 sets them as `certificate` and `privateKey`. The
same overlap does not exist when the rotator renews a CA it generated itself,
`renewBefore` (default 90 days) before it expires: it replaces `ca.crt` and the `caBundle` with the new
CA at once, so admission requests can fail until all replicas serve the new
certificate. Provide the CA and rotate it in stages to avoid this.

Do not remove the values once API servers trust the CA: Helm then deletes
`ca.crt` and `ca.key` from the Secret, and the rotator silently generates a new
CA that the API servers do not trust.

The rotator writes `ca.crt`, `ca.key` and the `caBundle` fields with ordinary
updates, not server-side apply, but the API server still records it as the
field manager of every value it changes. It injects a changed `ca.crt` into the
`caBundle` fields as soon as Helm has updated the Secret, usually before Helm
applies the webhook configurations, and then owns these fields. A Helm 4
upgrade with server-side apply that changes `certificateAuthority` afterwards,
for example steps 3 and 4 of the staged rotation, or any change once the
rotator has generated or replaced a CA, then conflicts with the rotator. Run
`helm upgrade` with `--force-conflicts` in this case. Flux helm-controller
forces these conflicts with server-side apply by default.

The first definitive allow/deny in the chain wins: Node/RBAC allows bypass
the bridge, and an earlier explicit deny cannot be overridden by it.
`failurePolicy: NoOpinion` makes transport errors fall through, **not**
allow; if no other authorizer grants access, the request remains forbidden.
The bridge returns no opinion for absent namespaces, mismatched subjects or
selectors, missing referenced roles, and rules outside the referenced
permissions. Only resources discovered as namespaced can be bridged; unknown
resources receive no opinion. An indexed informer cache nominates matching
opt-in definitions; the selected BindDefinition, namespace labels and
referenced roles are re-read from the API server before an allow. Explicit-deny
WebhookAuthorizers are also checked against live specs, regardless of cache
classification or controller readiness, so newly added denies take precedence
even before status observes the update. A failed bridge deny check produces no
opinion, never a bridge allow or definitive deny. Resource scope discovery is
cached for at most five seconds to limit API-server calls, then refreshed so scope changes
cannot remain stale indefinitely. Cache lag can delay new grants but cannot
prolong grants after a definition changes or deletion begins. To bound API-server
work, requests exceeding 64 groups, 64 candidate definitions, 128 role
reads or 256 live WebhookAuthorizers receive no opinion. Live deny checks page
through at most 64 WebhookAuthorizers at a time. Avoid permissive wildcard roles or broad selectors. Limit who
can write BindDefinitions and referenced Roles/ClusterRoles, as either can
expand effective access immediately, before reconciliation or status updates.
When disabling the bridge, revoke the opt-in; existing RoleBindings must also be removed separately if access
must end.

---

## Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `POD_NAMESPACE` | Operator namespace (used as default for `--namespace` flag) | — |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP collector endpoint (alternative to `--tracing-endpoint` flag) | — |

### CLI Flags (Global)

| Flag | Description | Default |
|------|-------------|---------|
| `--namespace` | Operator namespace | value of `POD_NAMESPACE` (empty if unset) |
| `--health-probe-bind-address` | Health probe address | `:8081` |
| `--metrics-bind-address` | Prometheus metrics address (set to `0` to disable serving) | `:8080` |
| `--metrics-secure` | Require authn/authz for metrics endpoint | `false` |
| `--verbosity` / `-v` | Log level (0-9) | `2` |
| `--tracing-*` | See [OpenTelemetry Tracing](#opentelemetry-tracing) for tracing-related flags and defaults | — |

### CLI Flags (controller subcommand)

| Flag | Description | Default |
|------|-------------|---------|
| `--leader-elect` | Enable HA leader election | `true` |
| `--binddefinition-concurrency` | Max concurrent BindDefinition reconciliations | `5` |
| `--roledefinition-concurrency` | Max concurrent RoleDefinition reconciliations | `5` |
| `--webhookauthorizer-concurrency` | Max concurrent WebhookAuthorizer reconciliations | `1` |
| `--rbacpolicy-concurrency` | Max concurrent RBACPolicy reconciliations | `5` |
| `--restrictedbinddefinition-concurrency` | Max concurrent RestrictedBindDefinition reconciliations | `5` |
| `--restrictedroledefinition-concurrency` | Max concurrent RestrictedRoleDefinition reconciliations | `5` |
| `--namespacestatus-concurrency` | Max concurrent reconciliations of the `AuthOperatorRoleBindingsReady` condition on namespaces with the owner label (0 to disable) | `1` |
| `--cache-sync-timeout` | Timeout for waiting for CRDs to become available | `2m0s` |
| `--graceful-shutdown-timeout` | Timeout for graceful shutdown of the manager | `30s` |
| `--wait-for-crds` | Wait for required CRDs before starting controllers | `true` |

### CLI Flags (webhook subcommand)

| Flag | Description | Default |
|------|-------------|---------|
| `--port` | Webhook server port | `9443` |
| `--leader-elect` | Enable HA leader election | `false` |
| `--certs-dir` | Directory for HTTPS certificates | `""` |
| `--disable-cert-rotation` | Disable automatic cert rotation | `false` |
| `--enable-http2` | Enable HTTP/2 on the webhook server | `false` |
| `--cert-rotation-dns-name` | DNS name for the generated TLS certificate | `""` |
| `--cert-rotation-secret-name` | Secret name for the rotated certificate | `""` |
| `--cert-rotation-mutating-webhook` | Mutating webhook names to patch with CA bundle | `[]` |
| `--cert-rotation-validating-webhook` | Validating webhook names to patch with CA bundle | `[]` |
| `--webhook-ca-validity` | Lifetime of a CA the cert rotator generates; does not change a provided CA (see [Webhook Certificate Rotation](#webhook-certificate-rotation)) | `87600h0m0s` |
| `--webhook-cert-validity` | Lifetime of the serving certificate the cert rotator generates | `8760h0m0s` |
| `--webhook-cert-renew-before` | Renew the CA and the serving certificate this long before they expire; startup fails unless check interval < renew before < cert validity <= CA validity | `2160h0m0s` |
| `--webhook-cert-check-interval` | How often the cert rotator checks the certificates | `12h0m0s` |
| `--tdg-migration` | Enable legacy namespace ownership migration mode | `false` |
| `--binddefinition-namespace-selector-label-group` | DNS label key domain allowed in BindDefinition namespace admission selectors; repeat or comma-separate for multiple domains | `[t-caas.telekom.com]` |
| `--authorize-rate-limit` | Per-subject sustained requests/second per pod for the authorize endpoint; `0` disables limiting, enabled rates must be finite and at most `1e9` | `0` |
| `--authorize-rate-burst` | Burst size for authorize endpoint rate limiter | `200` |
| `--authorize-auth-token-file` | Bearer-token file required by `/authorize` callers | `""` |
| `--allow-unauthenticated-authorize` | Explicit insecure opt-out for unauthenticated `/authorize` callers when no token file is configured | `false` |
| `--disable-authorize-request-checks` | Disable the POST-only (405 with `Allow: POST`) and `application/json` Content-Type (415) checks on `/authorize`. Transitional; may be removed in a future release | `false` |
| `--webhook-tls-go-defaults` | Use Go's default TLS settings instead of TLS 1.2+ with the pinned cipher suites (see below). Transitional; may be removed in a future release | `false` |
| `--namespace-deletion-protection` | Enable namespace deletion protection (no admin bypass; see [Namespace Deletion Protection](#namespace-deletion-protection)) | `true` |
| `--protected-namespaces` | Additional namespace names unconditionally protected from deletion, on top of `kube-system`, `kube-public`, `kube-node-lease`, `default` | `[]` |

The webhook server accepts TLS 1.2 and TLS 1.3. For TLS 1.2 it accepts only
ECDHE key exchange with AES-GCM or ChaCha20-Poly1305
(`TLS_ECDHE_{ECDSA,RSA}_WITH_AES_128_GCM_SHA256`,
`TLS_ECDHE_{ECDSA,RSA}_WITH_AES_256_GCM_SHA384`,
`TLS_ECDHE_{ECDSA,RSA}_WITH_CHACHA20_POLY1305_SHA256`). TLS 1.3 cipher suites
keep Go's defaults.

`/authorize` accepts only `POST` requests with `Content-Type: application/json`
(parameters such as `charset` are allowed). Other methods get `405 Method Not
Allowed` with `Allow: POST`; other content types get `415 Unsupported Media
Type`. At verbosity 2 (`--verbosity=2`), each `/authorize` request is logged
with the caller address, method, status code and latency. The access log never
contains the SubjectAccessReview body or tokens. The caller address is the TCP
peer (`RemoteAddr`); `X-Forwarded-For` is not trusted. When the API server
reaches the webhook through a proxy (for example a Konnectivity egress
selector or a mesh sidecar), the logged address is the proxy's, not the API
server's.

Authorization uses the tagged `t-caas-go-library` keyed rate limiter and
request-local namespace selector cache. Subject keys remain the user plus
canonical groups; each bucket retains its configured burst, with at most 4096
cached subjects and an idle TTL no shorter than the full-bucket refill time.
Eviction resets the evicted subject's budget, so rate limiting still requires
authenticated callers. Namespace selection uses the uncached API reader:
label/error snapshots last only for the current request, and failed reads deny
authorization rather than reuse stale grants.

Discovery uses the shared snapshot tracker with local RBAC augmentation
(finalizers, node metrics, `bind` and `escalate`). Leader-only execution and both
configured refresh intervals are retained. CRD list/watch reconnects use
resource versions and trailing-edge debounce. Pending CRD refreshes survive
watch closure/errors and serialize behind overlapping discovery collections,
so the final establishment update is not dropped. Partial discovery retains failed
group/version snapshots while updating healthy groups. Empty discovery never
clears a usable snapshot, and returned snapshots isolate nested slices.
Handled empty responses do not increment the API-discovery error counter;
actual upstream discovery errors still do.
CRD establishment waits continue to use Kubernetes' context-aware backoff.
See the [upstream-first guide](https://github.com/telekom/t-caas-go-library/blob/main/docs/upstream-libraries.md).

### Add-on Namespace Ownership

Namespace admission recognizes `platform`, `tenant`, `thirdparty`, and `addon`.
Add-on namespaces require `t-caas.telekom.com/owner=addon` and a non-empty
`t-caas.telekom.com/addon` identity, with neither tenant nor third-party labels.
Both labels are immutable on ordinary updates. The add-on identity is a built-in
BindDefinition selector key even with custom allowed label domains, and can
derive `owner=addon` during namespace creation. ServiceAccount namespace ownership
inheritance includes it. Ordinary users require matching BindDefinition
authorization. ServiceAccounts may also UPDATE without a matching
BindDefinition when their source namespace has valid, non-empty tracked ownership
labels that exactly match the target; this fallback does not authorize DELETE.
CREATE uses it only for ServiceAccounts opted in by an administrator or with
strict ownership disabled (see the
[namespace label contract](api-reference/namespace-ownership.md)).
Kubernetes RBAC authorization still applies to every request.

With `--tdg-migration`, protected-label migration bypass principals may reclassify
among `tenant`, `thirdparty` and `addon` in every direction, replacing the old
identity label with the new category's identity. The same principals may adopt
legacy non-platform namespaces as add-ons. Platform ownership cannot be
reclassified or adopted as an add-on, and ordinary users cannot reclassify.
Identity changes without owner reclassification remain denied.

BindDefinition and RestrictedBindDefinition admission require each selector term
targeting add-ons to pin one non-empty `t-caas.telekom.com/addon` value, via
`matchLabels` or one single-value `In` expression, without conflicting add-on
expressions. Owner-only add-on selectors and add-on `Exists`, `NotIn` or
multi-value `In` are rejected. Owner `Exists`/`NotIn` selectors must pin an add-on
or explicitly exclude add-ons (`owner NotIn [addon]` or `addon DoesNotExist`).
Unrelated selectors remain admissible but cannot authorize add-on namespace
operations without a pin. Before upgrading, replace broad add-on selectors
with one pinned term per permitted add-on. Existing metadata-only spec validation
fast paths remain; namespace webhooks independently block unpinned legacy
selectors on CREATE, unchanged UPDATE and DELETE. A pin for add-on `a` never
authorizes add-on `b`.

Add-on namespaces are not implicitly deletion-protected; their controller owns
their lifecycle. Explicit opt-in protection and hard-protected names still
apply. See the [namespace label contract](api-reference/namespace-ownership.md).
The [Kind E2E suite](../test/e2e/README.md#add-on-namespace-ownership) verifies
admission, per-add-on RBAC isolation, ServiceAccount inheritance, migration
and deletion against the deployed operator.

### Protected Namespaces: Canonical Access Classification

`t-caas.telekom.com/protected` is the canonical namespace label for separating
ordinary access from the protected persona. Preserve this classification in
namespace selectors, including breakglass and restricted RBAC configurations.
Removing an exclusion to work around an admission rejection broadens the set of
namespaces that receive bindings.

For the T-CaaS tenant model, use the tenant identifier as the label value:

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: tenant-a-sensitive
  labels:
    t-caas.telekom.com/owner: tenant
    t-caas.telekom.com/tenant: tenant-a
    t-caas.telekom.com/protected: tenant-a
```

A protected-persona binding selects all three labels with their exact values.
Ordinary tenant **write and secret-read** bindings select the ownership pair and
exclude the protected label:

```yaml
namespaceSelector:
  - matchLabels:
      t-caas.telekom.com/owner: tenant
      t-caas.telekom.com/tenant: tenant-a
    matchExpressions:
      - key: t-caas.telekom.com/protected
        operator: DoesNotExist
```

Apply the exclusion to **every** alternative selector in an ordinary privileged binding:
selectors in the list are ORed, while requirements within each selector are
ANDed. Platform and third-party personas must retain their ownership constraints
and the same exclusion, including selectors for named system namespaces.
`DoesNotExist` excludes any present value, including `"false"` or an empty value;
the marker is not a boolean switch. An exact tenant-valued protected selector
will not match another tenant's marker.

The T-CaaS protected-namespace model retains baseline non-secret read access for
ordinary tenant readers. Protection reserves writes and secret reads for the
approved protected persona; it does not make namespace contents invisible.
Keep that baseline read-only ClusterRoleBinding separate from the privileged
selector-scoped RoleBindings above. Platform emergency administrators and other
explicit cluster-wide grants remain additive.

The protected persona does not itself imply namespace CREATE or DELETE rights.
T-CaaS grants it namespace get/list; lifecycle operations described below also
require independently granted Kubernetes RBAC permissions. A protected
breakglass binding similarly grants only its configured scope. Access to both
ordinary and protected namespaces requires bindings covering both scopes; group
membership or the marker alone cannot supply the missing grant.

The label alone does not revoke arbitrary Kubernetes RBAC grants. The controller
uses the selectors to create and reconcile RoleBindings; other RoleBindings,
ClusterRoleBindings, and authorization paths must be scoped separately.
`RestrictedBindDefinition` remains subject to its RBACPolicy and impersonation
constraints. The namespace lifecycle webhook authorizes against
`BindDefinition` subjects and selectors.

Namespace lifecycle behavior:

- **CREATE:** validation uses the submitted protected marker. The mutator may
  derive ownership labels, but never synthesizes the protected marker from a
  binding. An ordinary persona cannot create a protected namespace through an
  ordinary selector.
- **UPDATE:** authorization uses the existing classification. Ordinary and
  protected personas cannot add, remove, or change the marker. Explicit
  administrative and migration bypasses retain their documented scope.
- **DELETE:** authorization uses the existing classification; a matching protected
  persona still has to satisfy any separate deletion-protection policy.

#### Selector Compatibility and Upgrades

`BindDefinition` and `RestrictedBindDefinition` accept the protected key as a
built-in selector key, alongside ownership labels and
`kubernetes.io/metadata.name`. Replacing
`webhookServer.bindDefinitionNamespaceSelectorLabelGroups` (CLI:
`--binddefinition-namespace-selector-label-group`) only changes the additional
allowed domains; it must not disable the protected-namespace contract.

The default-domain selector support and lifecycle fixes are available in
`v0.5.0-rc.8`. That release still requires `t-caas.telekom.com` in a custom domain
list to accept the protected key; unconditional built-in support is available in
`v0.5.0-rc.9`. Until upgrading, retain that domain when supplying
a custom list. If admission rejects the key with default settings, check the
running webhook image and arguments against the intended release. Keep the
selectors intact and fix or upgrade the upstream operator; do not remove the
protection as a compatibility workaround.

Access classification is separate from **namespace deletion protection** below.
The `t-caas.telekom.com/deletion-protection=enabled` label, `--protected-namespaces`
flag, and `namespaceDeletionProtection.extraProtectedNamespaces` setting guard
deletion. They do not grant protected-persona access, and an `allow-deletion`
annotation does not bypass access classification.

### Namespace Deletion Protection

Protects critical namespaces from accidental deletion. Three protection tiers:

1. **System namespaces** — `kube-system`, `kube-public`, `kube-node-lease`,
   `default`, plus any names listed in `--protected-namespaces` /
   `namespaceDeletionProtection.extraProtectedNamespaces` — can **never** be
   deleted while the feature is enabled. No annotation unlocks them.
2. **Platform namespaces** — carrying `t-caas.telekom.com/owner=platform` (or,
   with `--tdg-migration`, legacy `schiff.telekom.de/owner` in
   `platform`/`schiff`) — are protected by default.
3. **Opt-in namespaces** — any other namespace can opt in with the label
   `t-caas.telekom.com/deletion-protection=enabled`.

Deleting a tier-2/3 namespace is a deliberate two-step operation:

```bash
kubectl annotate namespace my-protected-ns t-caas.telekom.com/allow-deletion="true"
kubectl delete namespace my-protected-ns
```

The annotation only lifts *protection* — normal BindDefinition DELETE
authorization still applies afterwards.

Protection cannot be sidestepped by stripping the labels: removing the
protection labels (including the platform owner label) from a protected
namespace is denied unless the same allow-deletion annotation is present on
the updated namespace.

**There is no admin bypass.** Unlike the other namespace webhook checks,
deletion protection binds `kubernetes-admin`, `system:masters`, and all
hardcoded bypass ServiceAccounts as well. Break-glass for system namespaces is
deploying with `namespaceDeletionProtection.enabled=false`
(`--namespace-deletion-protection=false`).

Enforcement is layered:

- **ValidatingAdmissionPolicy** (primary, Kubernetes ≥ 1.30): rendered by the
  Helm chart (`namespaceDeletionProtection.vap: auto|enabled|disabled`), runs
  in-process in the API server with no webhook availability dependency.
- **Namespace validating webhook** (fallback): enforces the same rules on
  clusters without VAP support; requires `namespaceAdmission.enabled=true`.

Note: admission runs before deletion starts; it cannot rescue a namespace that
is already in `Terminating` phase.

#### Standalone usage on any cluster

The protection also ships as a self-contained manifest that works on any
Kubernetes ≥ 1.30 cluster without installing auth-operator:

```bash
kubectl apply -f docs/examples/namespace-deletion-protection-vap.yaml
```

### Creator Tracking

Creator tracking records the effective Kubernetes request identity as object
annotations through native `MutatingAdmissionPolicy` resources. It is disabled
by default. See the [Creator Tracking guide](creator-tracking.md) for the
annotation semantics, modes, API-version requirements, and Kyverno
alternatives. The [Helm chart README](../chart/auth-operator/README.md) lists
the available values.

The native `MutatingAdmissionPolicy` path requires Kubernetes 1.34 or later.
Kubernetes 1.34 and 1.35 require the beta API, with kube-apiserver flags
`--feature-gates=MutatingAdmissionPolicy=true` and
`--runtime-config=admissionregistration.k8s.io/v1beta1=true`; Kubernetes 1.36
provides the stable API. On older Kubernetes versions, use the documented
[Kyverno alternatives](kyverno-creator-tracking.md), which use the webhook path
and have reduced behavior compared with native policies.

Creator tracking provides best-effort operational context. It does not prove the
original caller when impersonation is used, and `failurePolicy: Ignore` plus
Kubernetes's total annotation size limit (the sum of annotation keys and
values) can leave an object unstamped or leave protected creator values
unrestored.

When disabling or uninstalling the feature, first remove or disable the
creator and contributor policies and verify that their policy resources and
bindings are gone. Existing annotations remain on objects after policy removal;
clean them only after admission is inactive. Changes to mode, resource scope,
and exclusions apply only to future matching requests.

### Helm Values

Key configuration options in `values.yaml`:

```yaml
# Controller configuration
controller:
  replicas: 1
  resources:
    limits:
      cpu: 500m
      memory: 256Mi
    requests:
      cpu: 10m
      memory: 128Mi
  terminationGracePeriodSeconds: 35
  startupProbe:
    failureThreshold: 30
    periodSeconds: 2
  podDisruptionBudget:
    enabled: false
    minAvailable: 1

# Webhook server configuration
webhookServer:
  replicas: 2
  tdgMigration: "false"  # Enable for legacy namespace ownership migration
  bindDefinitionNamespaceSelectorLabelGroups:  # Allowed BindDefinition namespace selector domains
    - t-caas.telekom.com
  authorizeRateLimit: 0     # Per-pod sustained requests/second; 0 disables
  authorizeRateBurst: 200   # Burst size for rate limiter
  allowUnauthenticatedAuthorize: false
  authorizeAuth:
    tokenSecretName: ""     # Existing Secret with the /authorize bearer token
    tokenSecretKey: token
  certificateAuthority:     # Optional CA for the webhook serving certificate
    certificate: ""         # PEM CA certificate
    privateKey: ""          # PEM PKCS#1 RSA private key
    additionalTrustedCertificates: ""  # PEM CAs also trusted, e.g. the old CA in a rotation
  certificates:             # Rotator lifetimes as Go durations; empty keeps the default
    caValidity: ""          # 87600h; generated CAs only, not a provided CA
    certValidity: ""        # 8760h
    renewBefore: ""         # 2160h
    checkInterval: ""       # 12h
  resources:
    limits:
      cpu: 150m
      memory: 256Mi
    requests:
      cpu: 50m
      memory: 128Mi
  terminationGracePeriodSeconds: 35
  startupProbe:
    path: /healthz
    port: 8081
    failureThreshold: 60
    periodSeconds: 2
  affinity:
    podAntiAffinity:
      preferredDuringSchedulingIgnoredDuringExecution:
        - weight: 100
          podAffinityTerm:
            labelSelector:
              matchLabels:
                control-plane: webhook-server
            topologyKey: kubernetes.io/hostname
  podDisruptionBudget:
    enabled: true
    minAvailable: 1

# Metrics and monitoring
metrics:
  auth:
    enabled: true   # Require auth for /metrics endpoint by default
  service:
    enabled: true
    port: 8080
  serviceMonitor:
    enabled: false
    interval: ""
    additionalLabels: {}
    tlsConfig:
      insecureSkipVerify: false
```

---

## High Availability

For production environments, deploy multiple replicas with leader election:

### Helm Configuration

The webhook server defaults to **2 replicas** with pod anti-affinity and PDB
enabled. To also enable HA for the controller:

```bash
helm upgrade auth-operator oci://ghcr.io/telekom/charts/auth-operator \
  --namespace auth-operator-system \
  --set controller.replicas=2 \
  --set controller.podDisruptionBudget.enabled=true \
  --set controller.podDisruptionBudget.minAvailable=1
```

### Leader Election

Leader election is **enabled by default** in the Go binary (`--leader-elect=true`).
The Helm chart automatically disables it when `controller.replicas` is 1 (single
replica). For multi-replica deployments, leader election ensures only one
controller actively reconciles resources; standby replicas wait to acquire
leadership if the leader fails.

> **Warning:** If you initially deployed with `--leader-elect=false` (e.g.,
> the Helm chart's single-replica default) and later scale the deployment
> without adding `--leader-elect=true`, multiple controllers can run
> simultaneously, causing conflicting RBAC reconciliations.

**Verify leader election:**

```bash
kubectl get lease -n auth-operator-system auth.t-caas.telekom.com -o yaml
```

### Pod Anti-Affinity

For zone/node distribution, add pod anti-affinity rules:

```yaml
controller:
  affinity:
    podAntiAffinity:
      preferredDuringSchedulingIgnoredDuringExecution:
        - weight: 100
          podAffinityTerm:
            labelSelector:
              matchLabels:
                control-plane: controller-manager
            topologyKey: kubernetes.io/hostname
```

---

## Monitoring

### Prometheus Metrics

The operator exposes metrics at `:8080/metrics`. Helm installs set
`metrics.auth.enabled=true` by default, so the endpoint requires a valid
Kubernetes bearer token with permission to GET the non-resource URL `/metrics`.
Set `metrics.auth.enabled=false` only for trusted opt-out environments that
require unauthenticated HTTP metrics.

**RBAC prerequisites**: The operator pods use `WithAuthenticationAndAuthorization`
to validate metrics requests via the Kubernetes API. This requires both the
controller-manager and webhook-server ServiceAccounts to have
`system:auth-delegator` permissions for TokenReview and SubjectAccessReview
API calls. The Helm chart creates a `ClusterRoleBinding` to
`system:auth-delegator` for both ServiceAccounts automatically when
`metrics.auth.enabled` is `true`.

To allow Prometheus to scrape metrics, the monitoring ServiceAccount needs
the following RBAC:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: auth-operator-metrics-reader
rules:
  - nonResourceURLs: ["/metrics"]
    verbs: ["get"]
```

Bind this ClusterRole to the Prometheus ServiceAccount:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: auth-operator-metrics-binding
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: auth-operator-metrics-reader
subjects:
  - kind: ServiceAccount
    name: prometheus
    namespace: monitoring
```

Key metrics:

| Metric | Type | Description |
|--------|------|-------------|
| `auth_operator_reconcile_total` | Counter | Reconciliations by result |
| `auth_operator_reconcile_duration_seconds` | Histogram | Reconciliation latency |
| `auth_operator_reconcile_errors_total` | Counter | Errors by type |
| `auth_operator_rbac_resources_applied_total` | Counter | RBAC resources created/updated |
| `auth_operator_role_refs_missing` | Gauge | Missing role references for BindDefinition and RestrictedBindDefinition |
| `auth_operator_namespaces_active` | Gauge | Namespaces matching selectors |
| `auth_operator_authorizer_requests_total` | Counter | WebhookAuthorizer SubjectAccessReview decisions by result and authorizer |
| `auth_operator_authorizer_active_rules` | Gauge | Active WebhookAuthorizer resource and non-resource rule entries |
| `auth_operator_authorizer_rate_limited_total` | Counter | SubjectAccessReview requests rejected by the `/authorize` rate limiter |

### Enable ServiceMonitor

When `metrics.auth.enabled` is `true`, the metrics endpoint requires
authentication. The ServiceMonitor must include a bearer token for
Prometheus to authenticate. The Helm chart configures bearer token
authentication via the in-pod ServiceAccount token (`bearerTokenFile`)
when `metrics.auth.enabled` is set.

```bash
helm upgrade auth-operator oci://ghcr.io/telekom/charts/auth-operator \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.serviceMonitor.tlsConfig.insecureSkipVerify=true \
  --set metrics.serviceMonitor.additionalLabels.release=prometheus
```

For authenticated metrics, the ServiceMonitor verifies the metrics endpoint TLS
certificate by default. Helm rendering fails unless you configure
`metrics.serviceMonitor.tlsConfig.caFile` for your Prometheus setup or
explicitly set `metrics.serviceMonitor.tlsConfig.insecureSkipVerify=true` only
for an accepted self-signed scrape endpoint. Set
`metrics.serviceMonitor.tlsConfig.serverName` when Prometheus needs an SNI or
verification name override.

### Health Checks

| Endpoint | Port | Purpose |
|----------|------|---------|
| `/healthz` | 8081 | Liveness probe |
| `/readyz` | 8081 | Readiness probe |

For the webhook process, `/readyz` returns HTTP 500 until certificate-gated
webhook registration completes, then HTTP 200. With automatic rotation enabled,
the TLS Secret must already exist (it may initially be empty). Certificate
bootstrap and renewal update that Secret and exit the process successfully so
Kubernetes can restart the pod. Both mutating and validating webhook
configurations receive the CA bundle.

Non-leader replicas can become ready from the mounted `tls.crt` and `tls.key`
without acquiring the rotation lease. Certificate setup uses
[`t-caas-go-library/pkg/certrotation` v0.1.0](https://github.com/telekom/t-caas-go-library/tree/v0.1.0/pkg/certrotation).
Unlike the previous non-empty-file gate, mounted readiness now requires a
matching TLS certificate/key pair with a currently valid leaf certificate.
Malformed, mismatched, expired, or not-yet-valid pairs keep the replica unready.
This is a one-time startup gate, not continuous certificate health monitoring.
`/readyz` also checks that the webhook server has started after handler
registration. Mounted readiness does not verify the certificate's DNS names or
trust chain and does not guarantee that CA injection has completed on that
replica. With `--disable-cert-rotation`, registration proceeds immediately using
externally managed certificates; readiness still waits for the webhook server
to start. Rotation requires an explicit `--certs-dir`, namespace, Secret name,
DNS name and non-empty webhook configuration names when supplied; incomplete
rotation configuration, or certificate lifetimes that violate
`checkInterval < renewBefore < certValidity <= caValidity`, fail startup
before the manager starts rather than waiting indefinitely.
`TestPlatformCertificateLifecycle` runs the
real webhook command against envtest to characterize bootstrap, serving/CA
renewal, CA injection, readiness gating, disabled rotation, and non-leader
startup. It remains unchanged across the migration.
`TestPlatformMountedCertificateValidation` covers the stronger mounted
readiness contract against envtest, including an actual TLS request after the
replica becomes ready.

For the adoption policy, see the library's
[upstream alternatives guide](https://github.com/telekom/t-caas-go-library/blob/main/docs/upstream-libraries.md).
Condition helpers retain the tested transition-time and ordering semantics
described in [Condition Lifecycle](condition-lifecycle.md); replacing them with
Flux/apimachinery setters would change status behavior. Tracing and metrics
already use OpenTelemetry and Prometheus/controller-runtime APIs directly.
Their application-specific configuration, attributes, collectors and lifecycle
policy remain local.

See [Metrics and Alerting](metrics-and-alerting.md) for detailed metric
descriptions and alerting rules.

---

## Security Considerations

### RBAC Permissions

The operator requires cluster-admin equivalent permissions to manage RBAC
resources. Review the generated `ClusterRole` in:

```bash
kubectl get clusterrole auth-operator-manager-role -o yaml
```

### Webhook Security

- Webhooks use TLS certificates auto-rotated by cert-controller; see
  [Webhook Certificate Rotation](#webhook-certificate-rotation)
- Certificates are stored in a Secret in the operator namespace
- Namespace admission webhooks are disabled by default in Helm; when enabled,
  their `failurePolicy` is `Fail` to prevent unauthorized namespace changes

`WebhookAuthorizer` resources affect live Kubernetes authorization only after
the API server authorization chain calls the auth-operator `/authorize`
endpoint through an `AuthorizationConfiguration` webhook entry. Matching
authorizers are evaluated by name order. Explicit deny decisions and rate-limit
responses deny the request; no matching authorizer returns no opinion so later
API server authorizers may still allow the request.

### Webhook Certificate Rotation

The webhook server generates its own CA and serving certificate with
[cert-controller](https://github.com/open-policy-agent/cert-controller). Both
are stored in the Secret `<fullname>-webhook-certs` in the release namespace.
`<fullname>` is the chart's full name: `fullnameOverride` if set, otherwise
the release name if it contains `auth-operator`, otherwise
`<release>-auth-operator`. The release `auth-operator` and the Kustomize
installation both use `auth-operator-webhook-certs`.

| Key | Content |
|-----|---------|
| `ca.crt` / `ca.key` | Self-signed CA (`CN=cert`, `O=t-caas`) and its private key |
| `tls.crt` / `tls.key` | Serving certificate for `<fullname>-webhook-service.<namespace>.svc` and its private key |

The rotator runs on the elected webhook-server replica. It uses
cert-controller's defaults unless you set the flags or chart values:

| Setting | Default | Flag | Chart value |
|---------|---------|------|-------------|
| CA validity | 10 years (`87600h`) | `--webhook-ca-validity` | `webhookServer.certificates.caValidity` |
| Serving certificate validity | 1 year (`8760h`) | `--webhook-cert-validity` | `webhookServer.certificates.certValidity` |
| Renewal | 90 days (`2160h`) before expiry (CA and serving certificate) | `--webhook-cert-renew-before` | `webhookServer.certificates.renewBefore` |
| Check interval | 12 hours (`12h`), and on every change to the Secret | `--webhook-cert-check-interval` | `webhookServer.certificates.checkInterval` |

Values are Go durations, such as `720h` or `90m`; Go durations have no day
unit. An empty chart value renders no flag, so the default applies. Each value
must be at least one second, and the webhook server refuses to start unless
`checkInterval < renewBefore < certValidity <= caValidity`. Shortening only
the serving certificate validity below 90 days therefore also needs a shorter
renewal window, for example:

```yaml
webhookServer:
  certificates:
    certValidity: 720h   # 30 days
    renewBefore: 168h    # 7 days
```

New lifetimes apply to the next certificate the rotator generates. Existing
certificates keep their validity until they are renewed; remove the Secret
data as in [Planned Rotation](#planned-rotation) to apply them at once. Every
renewal restarts the replica that wrote the Secret and changes `tls.crt` on
all replicas, and a CA renewal changes `caBundle` (see
[Planned Rotation](#planned-rotation) for the outage windows), so do not
shorten the lifetimes further than needed.

With a CA provided in `webhookServer.certificateAuthority` (see
[Providing the Webhook CA](#providing-the-webhook-ca)), the provided
certificate fixes the CA's validity; `caValidity` does not change it and only
applies to a CA the rotator generates itself. `certValidity`, `renewBefore` and
`checkInterval` apply to the serving certificate signed by the provided CA as
usual. The webhook server still checks `certValidity <= caValidity` against
the configured `caValidity`, not against the provided CA. The rotator
replaces a provided CA that expires within `renewBefore` with a CA it
generates, valid for `caValidity`, which the API servers do not trust; rotate
the provided CA in stages before that.

When it writes new certificates, the rotator injects `ca.crt` as `caBundle`
into every webhook configuration passed with `--cert-rotation-*-webhook`: the
binder validating webhook, and the namespace validating and mutating webhooks
and the pod deletion guard when enabled. The replica that wrote the Secret
then restarts to load the new files. The other replicas reload them once the
kubelet updates the mounted Secret.

The API server's `/authorize` kubeconfig (see
[Authorization Before Binding](#authorization-before-binding)) is not updated
by the rotator. Whenever the CA changes, put the new `ca.crt` into its
`certificate-authority-data` and reload the API servers. Until then, the
webhook authorizer fails with a TLS error and returns no opinion.

#### Who Can Read the Keys

Anyone who can read the Secret holds the CA key and can issue certificates
that the API server trusts for these webhooks. With the chart defaults, this
includes:

- the webhook-server ServiceAccount, through the Role
  `<fullname>-webhook-secrets` (`get`, `patch`, `update` on this Secret, and
  `list`/`watch` on Secrets in the namespace for the informer);
- the controller-manager ServiceAccount, whose ClusterRole grants `get`,
  `list` and `watch` on all resources;
- every user or ServiceAccount allowed to `get`, `list` or `watch` Secrets in
  the release namespace or cluster-wide.

Check a subject with `kubectl auth can-i`:

```bash
NS=auth-operator-system
SECRET=auth-operator-webhook-certs
kubectl auth can-i get "secrets/${SECRET}" -n "${NS}" --as="<user>"
kubectl auth can-i list secrets -n "${NS}" --as="system:serviceaccount:<namespace>:<name>"
```

#### Inspect the Certificates

```bash
NS=auth-operator-system
RELEASE=auth-operator            # Helm release name
FULLNAME=auth-operator           # chart full name, see above
SECRET="${FULLNAME}-webhook-certs"

# CA and serving certificate: subject, issuer, validity, fingerprint
kubectl -n "${NS}" get secret "${SECRET}" -o jsonpath='{.data.ca\.crt}' | base64 -d | \
  openssl x509 -noout -subject -dates -fingerprint -sha256
kubectl -n "${NS}" get secret "${SECRET}" -o jsonpath='{.data.tls\.crt}' | base64 -d | \
  openssl x509 -noout -subject -issuer -dates

# Every webhook configuration of the release must carry the current CA.
# Expect one line per configuration; anything but "ok" needs attention.
CA=$(kubectl -n "${NS}" get secret "${SECRET}" -o jsonpath='{.data.ca\.crt}')
[ -n "${CA}" ] || echo "ERROR ${SECRET} has no ca.crt"
for c in $(kubectl get validatingwebhookconfigurations,mutatingwebhookconfigurations \
    -l app.kubernetes.io/instance="${RELEASE}" -o name); do
  if ! bundles=$(kubectl get "${c}" \
      -o jsonpath='{range .webhooks[*]}{.clientConfig.caBundle}{"\n"}{end}'); then
    echo "ERROR ${c}"
  elif [ -n "${CA}" ] && [ -n "${bundles}" ] && \
      ! printf '%s\n' "${bundles}" | grep -qvxF "${CA}"; then
    echo "ok    ${c}"
  else
    echo "STALE ${c}"
  fi
done
```

No output means that the selector matched no webhook configuration. The
Kustomize installation sets no `app.kubernetes.io/instance` label; select its
webhook configurations with `-l app.kubernetes.io/name=auth-operator`
instead.

To check the certificate the webhook Service serves, run
`kubectl -n "${NS}" port-forward "svc/${FULLNAME}-webhook-service" 9443:443` in a
second shell, save `ca.crt` to a file, and run:

```bash
openssl s_client -connect 127.0.0.1:9443 \
  -servername "${FULLNAME}-webhook-service.${NS}.svc" \
  -CAfile ca.crt -verify_return_error </dev/null | grep 'Verify return code'
```

#### Planned Rotation

Rotate the CA and the serving certificate before the scheduled renewal, for
example after a change of personnel with Secret access:

1. Remove the certificates from the Secret. The chart creates the Secret
   without data, so this is its initial state:

   ```bash
   kubectl -n "${NS}" patch secret "${SECRET}" --type=json \
     -p='[{"op":"remove","path":"/data"}]'
   ```

2. The leader generates a new CA and serving certificate within seconds,
   restarts, and injects the new `caBundle` after it is elected again (about
   30 seconds with the default lease settings). Restart all replicas so that
   none serves the old certificate:

   ```bash
   kubectl -n "${NS}" rollout restart "deployment/${FULLNAME}-webhook-server"
   kubectl -n "${NS}" rollout status "deployment/${FULLNAME}-webhook-server"
   ```

3. Run the inspection commands above: the CA fingerprint changed, and every
   webhook configuration reports `ok`.
4. If the API servers use `/authorize`, update their kubeconfig with the new
   `ca.crt`.

The rotation has two windows in which admission calls fail. Until the new
`caBundle` is injected, the API server still trusts only the old CA and
rejects replicas that already serve the new certificate, starting with the
restarted leader. After the injection, it rejects replicas that still serve
the old certificate, until they reload or restart. The outage ends when the
rollout in step 2 has finished. The webhooks use `failurePolicy: Fail`, so
writes to auth-operator resources, and to Namespaces when namespace admission
is enabled, can fail in both windows. Rotate in a maintenance window.

With a CA provided in `webhookServer.certificateAuthority`, do not remove the
Secret data: the rotator would replace the provided CA with a generated one.
Rotate in stages instead, as described in
[Providing the Webhook CA](#providing-the-webhook-ca), which avoids both
windows.

#### Suspected Key Compromise

Treat a leak of `ca.key` or `tls.key` like a leak of any credential that the
API server trusts:

1. Find and remove the access path first. Review who can read the Secret (see
   above), revoke unexpected RoleBindings and ClusterRoleBindings, and rotate
   the credentials of the subject that leaked the key.
2. Rotate as in [Planned Rotation](#planned-rotation). Replacing `caBundle`
   removes the API server's trust in the old CA and in every certificate it
   signed.
3. If the `/authorize` bearer token Secret
   (`webhookServer.authorizeAuth.tokenSecretName`) lives in the same
   namespace, the same access path usually exposes it. Rotate it: write the
   new token into the Secret and into the authorization webhook kubeconfig of
   every API server, reload the API servers, and confirm that authorization
   works once all webhook replicas have picked up the new token. The webhook
   denies requests that carry the old token.
4. Search the API server audit logs for reads of the Secret before the
   rotation: `get` on `secrets/<fullname>-webhook-certs`, and `list` or `watch`
   on `secrets` in the release namespace or cluster-wide. Include the two
   operator ServiceAccounts: stolen tokens or a compromised operator pod read
   as these identities. Tell their regular informer traffic apart from
   unusual reads by source IP, user agent and time. A copy of the old key
   cannot be revoked, only made worthless by the rotation, so the audit trail
   decides how far back to investigate.

### Network Policies

The Helm chart includes `NetworkPolicy` resources that restrict ingress
traffic to the operator pods. Set `networkPolicy.enabled: true` in your
Helm values to create them.

> **Note:** The generated NetworkPolicy uses the built-in
> `kubernetes.io/metadata.name` namespace label for namespace selectors.
> This label is automatically set by the API server (available since Kubernetes 1.21;
> this operator requires Kubernetes 1.28+).

### Rate Limiting

The `/authorize` webhook endpoint supports optional bearer-token caller
authentication and token-bucket rate limiting. Caller authentication is
disabled by default. Rate limiting is also disabled by default because it must
only be enabled for trusted callers; otherwise, any pod that can reach the
Service could spoof a SubjectAccessReview for another user and consume that
user's limiter bucket.

Create a shared token Secret in the release namespace and configure the API
server authorization webhook kubeconfig to send the same bearer token. Then set
the Helm values:

```yaml
webhookServer:
  authorizeAuth:
    tokenSecretName: auth-operator-authorize-token
    tokenSecretKey: token
  allowUnauthenticatedAuthorize: false
  authorizeRateLimit: 100   # sustained requests per second per pod
  authorizeRateBurst: 200   # burst capacity
```

When `authorizeAuth.tokenSecretName` is set, requests to `/authorize` must
include `Authorization: Bearer <token>` before the request body is decoded.
When it is empty, `/authorize` callers are denied by default. Existing local or
development installations that intentionally relied on unauthenticated callers
must set `webhookServer.allowUnauthenticatedAuthorize: true` while they migrate
the API server authorization webhook kubeconfig to send a bearer token. Keep the
opt-out disabled in production.
Setting `authorizeRateLimit` above zero without `authorizeAuth.tokenSecretName`
causes the webhook server to fail startup.

When rate limiting is active and the token bucket is exhausted, the webhook
returns a valid `SubjectAccessReview` response with `Allowed: false` and
reason `"rate limit exceeded"`. The `authorizer_rate_limited_total` Prometheus
metric tracks how often this occurs.

> **HA Note:** The rate limit is **per pod**. In deployments with multiple
> replicas, the effective cluster-wide limit is `replicas × authorizeRateLimit`.

Set `authorizeRateLimit: 0` to disable rate limiting entirely.

**Webhook server** — Only allows ingress on port 9443 (webhook) from all
namespaces (required for kube-apiserver on host network) and port 8081
(health probes).

**Controller manager** — Only allows ingress on port 8080 (metrics) from
the monitoring namespace and port 8081 (health probes).

Configure via `values.yaml`:

```yaml
networkPolicy:
  enabled: true               # Toggle NetworkPolicy creation
  metricsNamespace: monitoring # Namespace allowed to scrape metrics
  webhookServer:
    ingressFrom: []            # Override webhook-server ingress rules
  controllerManager:
    ingressFrom: []            # Override controller-manager ingress rules
```

Network policies are **disabled by default** (`networkPolicy.enabled: false`).
To explicitly disable them after previously enabling:

```bash
helm upgrade auth-operator oci://ghcr.io/telekom/charts/auth-operator \
  --set networkPolicy.enabled=false
```

To allow a custom CIDR for the webhook (e.g., restricting to a known
kube-apiserver range):

```yaml
networkPolicy:
  webhookServer:
    ingressFrom:
      - ipBlock:
          cidr: 10.0.0.0/8
```

> **Security note:** The default webhook ingress rule uses `namespaceSelector: {}`
> (all namespaces). When kube-apiserver runs on the host network, its traffic
> typically bypasses NetworkPolicy enforcement altogether (most CNIs do not
> intercept host-network traffic). The broad selector ensures compatibility
> with CNIs that **do** enforce policies on host-network pods. If your network
> plugin supports host-network policies, override `webhookServer.ingressFrom`
> with an `ipBlock` rule scoped to the API server's CIDR instead.

#### Egress Rules

When deploying into a namespace with a default-deny egress policy, enable
egress rules so the operator can reach DNS and the Kubernetes API server:

```yaml
networkPolicy:
  egress:
    enabled: true
    dnsNamespace: kube-system        # Namespace where CoreDNS runs
    apiServerCIDR: "10.96.0.1/32"    # Restrict API server egress by CIDR
    additionalRules: []              # Custom egress rules (e.g., cert-manager)
```

When `networkPolicy.egress.enabled=true`, set `apiServerCIDR` to your cluster's
API server IP or provide an equivalent API-server `additionalRules` entry. Helm
rendering fails without one of these API-server egress paths so the operator is
not installed into a namespace where it can resolve DNS but cannot reach the
Kubernetes API.

### Client Features We Don't Enable

The operator serves an authorization webhook (`/authorize`) and talks to the
API server through client-go. The operator does not opt into the client-go
features below and must not depend on them. The same applies to any other
component that calls an authorization or token-authentication webhook.

- **CBOR (`ClientsPreferCBOR`, `ClientsAllowCBOR`): never enable.** Before
  Kubernetes 1.35, an API server with `ClientsPreferCBOR` enabled sent an
  inappropriate `Content-Type` to authorization, token authentication,
  ImagePolicy admission and audit webhooks
  ([kubernetes#132960](https://github.com/kubernetes/kubernetes/pull/132960)).
  The failure mode is a malformed authorization request, which lands on an
  access-control decision. Both gates are alpha and off by default, and the
  operator gains nothing from them that justifies that risk on any cluster
  version.
- **WatchList / API streaming (`WatchListClient`): do not force or rely on
  it.** The gate changed state in almost every release from 1.30 to 1.35
  (beta in 1.31 and reverted in the same release, server gate off again in
  1.33). Kubernetes 1.34 removed streaming from `List()` on the REST, typed,
  dynamic and metadata clients, so only informers stream, and 1.34 informers
  silently ignored configured `Transformer` funcs (fixed in 1.35,
  [kubernetes#135580](https://github.com/kubernetes/kubernetes/pull/135580)).
  client-go 0.35 and later turn `WatchListClient` on by default for informers,
  which fall back to a regular LIST when the server does not support
  streaming. Leave that default alone, and treat streaming-list memory
  savings as a property of the cluster version: server-side streaming
  collection encoding (`StreamingCollectionEncodingToJSON`/`ToProtobuf`, 1.33)
  is transparent to clients and needs no opt-in.

client-go also reads gate overrides from `KUBE_FEATURE_<gate>` environment
variables. Do not set `KUBE_FEATURE_ClientsPreferCBOR`,
`KUBE_FEATURE_ClientsAllowCBOR` or `KUBE_FEATURE_WatchListClient` in the
operator's environment.

---

## Upgrades

### Pre-Upgrade Checklist

1. **Backup CRD instances:**
   ```bash
   kubectl get roledefinitions -A -o yaml > roledefinitions-backup.yaml
   kubectl get binddefinitions -A -o yaml > binddefinitions-backup.yaml
   kubectl get rbacpolicies -A -o yaml > rbacpolicies-backup.yaml
   kubectl get restrictedroledefinitions -A -o yaml > restrictedroledefinitions-backup.yaml
   kubectl get restrictedbinddefinitions -A -o yaml > restrictedbinddefinitions-backup.yaml
   kubectl get webhookauthorizers -A -o yaml > webhookauthorizers-backup.yaml
   ```

2. **Check release notes** for breaking changes

3. **Test in staging** before production upgrade

### Upgrade Procedure

```bash
# Helm upgrade
helm upgrade auth-operator oci://ghcr.io/telekom/charts/auth-operator \
  --namespace auth-operator-system \
  --version <new-version>

# Verify pods rolled out
kubectl rollout status deployment/auth-operator-controller-manager -n auth-operator-system
kubectl rollout status deployment/auth-operator-webhook-server -n auth-operator-system
```

### CRD Updates

CRDs are not updated automatically by Helm. Apply manually if needed:

```bash
kubectl apply -f https://raw.githubusercontent.com/telekom/auth-operator/main/config/crd/bases/authorization.t-caas.telekom.com_roledefinitions.yaml
kubectl apply -f https://raw.githubusercontent.com/telekom/auth-operator/main/config/crd/bases/authorization.t-caas.telekom.com_binddefinitions.yaml
kubectl apply -f https://raw.githubusercontent.com/telekom/auth-operator/main/config/crd/bases/authorization.t-caas.telekom.com_rbacpolicies.yaml
kubectl apply -f https://raw.githubusercontent.com/telekom/auth-operator/main/config/crd/bases/authorization.t-caas.telekom.com_restrictedroledefinitions.yaml
kubectl apply -f https://raw.githubusercontent.com/telekom/auth-operator/main/config/crd/bases/authorization.t-caas.telekom.com_restrictedbinddefinitions.yaml
kubectl apply -f https://raw.githubusercontent.com/telekom/auth-operator/main/config/crd/bases/authorization.t-caas.telekom.com_webhookauthorizers.yaml
```

### Rollback

```bash
# List revisions
helm history auth-operator -n auth-operator-system

# Rollback to previous
helm rollback auth-operator <revision> -n auth-operator-system
```

---

## Backup and Recovery

### What to Backup

- **RoleDefinition** resources (defines RBAC generation rules)
- **BindDefinition** resources (defines subject bindings)
- **RBACPolicy** resources (defines restricted RBAC policy boundaries)
- **RestrictedRoleDefinition** resources (tenant-safe generated roles)
- **RestrictedBindDefinition** resources (tenant-safe generated bindings)
- **WebhookAuthorizer** resources (defines authorization rules)

### Backup Script

```bash
#!/bin/bash
BACKUP_DIR="auth-operator-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR"

kubectl get roledefinitions -A -o yaml > "$BACKUP_DIR/roledefinitions.yaml"
kubectl get binddefinitions -A -o yaml > "$BACKUP_DIR/binddefinitions.yaml"
kubectl get rbacpolicies -A -o yaml > "$BACKUP_DIR/rbacpolicies.yaml"
kubectl get restrictedroledefinitions -A -o yaml > "$BACKUP_DIR/restrictedroledefinitions.yaml"
kubectl get restrictedbinddefinitions -A -o yaml > "$BACKUP_DIR/restrictedbinddefinitions.yaml"
kubectl get webhookauthorizers -A -o yaml > "$BACKUP_DIR/webhookauthorizers.yaml"

echo "Backup saved to $BACKUP_DIR"
```

### Recovery

If the operator is unavailable, managed RBAC resources persist. To recover:

1. Reinstall the operator
2. Reapply CRD instances (the operator will reconcile)

```bash
kubectl apply -f "$BACKUP_DIR/"
```

---

## Understanding ScopeNamespaced

The `scopeNamespaced` field on RoleDefinition controls which API resources
are included in the generated ClusterRole or Role.

### How It Works

| `scopeNamespaced` | Included Resources | Typical Use |
|-------------------|--------------------|-------------|
| `true` | Only **namespaced** resources (Pods, Services, ConfigMaps, etc.) | Tenant roles — daily workload management |
| `false` | Only **cluster-scoped** resources (Nodes, Namespaces, CRDs, etc.) | Platform admin roles — cluster infrastructure |

You can preview which resources fall into each scope:

```bash
# Namespaced resources (scopeNamespaced: true)
kubectl api-resources --namespaced=true -o wide

# Cluster-scoped resources (scopeNamespaced: false)
kubectl api-resources --namespaced=false -o wide
```

### When to Use Each Setting

**`scopeNamespaced: true`** — Use for tenant developers who need to manage
workloads within their namespaces. The generated role contains permissions for
namespace-scoped resources only (e.g., Pods, Deployments, Services). Combine
with BindDefinition's `namespaceSelector` to restrict which namespaces
the role applies to.

**`scopeNamespaced: false`** — Use for platform administrators who need to
manage cluster-level infrastructure. The generated role contains permissions
for cluster-scoped resources only (e.g., Nodes, PersistentVolumes, CRDs).

### Example: Two-Tier Access

```yaml
# Tier 1: Namespace-scoped workload access
apiVersion: authorization.t-caas.telekom.com/v1alpha1
kind: RoleDefinition
metadata:
  name: tenant-workload
spec:
  targetRole: ClusterRole
  targetName: tenant-workload
  scopeNamespaced: true        # Only namespaced resources
  restrictedApis:
    - name: authorization.t-caas.telekom.com
  restrictedResources:
    # Restrict sensitive resources
    - {name: secrets, singularName: secret, kind: Secret, namespaced: true, verbs: ["*"]}
---
# Tier 2: Cluster-scoped read access
apiVersion: authorization.t-caas.telekom.com/v1alpha1
kind: RoleDefinition
metadata:
  name: platform-reader
spec:
  targetRole: ClusterRole
  targetName: platform-reader
  scopeNamespaced: false       # Only cluster-scoped resources
  restrictedVerbs:
    - create
    - update
    - delete
    - patch
```

### Resource-specific verb restrictions

Both RoleDefinition and RestrictedRoleDefinition honor `verbs` in each
`restrictedResources` entry. The CRD schema requires this field: use `verbs: ["*"]`
(or an empty list) to exclude the entire resource, or specify verbs to remove
only those permissions:

```yaml
restrictedResources:
  - name: nodes
    kind: Node
    namespaced: false
    singularName: node
    group: ""
    verbs: [create, update, patch, delete, deletecollection]
  - name: nodes/proxy
    kind: NodeProxyOptions
    namespaced: false
    singularName: ""
    group: ""
    verbs: ["*"]
```

For cluster-scoped discovery, this retains `get`, `list`, and `watch` on nodes
while removing the listed writes. `"*"` or `"all"` in `verbs` excludes every verb.
Overlapping entries combine their restrictions; global `restrictedVerbs` and
`restrictedApis` restrictions still apply. Parent-resource restrictions also
apply to subresources, which retain every discovered verb the parent does not
restrict, except for `exec`, `attach`, `portforward` and `proxy` subresources.
Any matching resource restriction fully excludes these four subresources, even
when the restriction lists only one verb or matches through a parent or wildcard.
Group matching is unchanged: an empty group means the
core API group for RoleDefinition, but all groups for RestrictedRoleDefinition;
use an explicit group or `"*"` where needed.

**Upgrade note:** Earlier releases ignored per-resource `verbs` and excluded the
entire resource. Existing entries with valid nonempty `verbs` other than `"*"` or
`"all"` now retain unlisted
permissions. Before upgrading, replace explicit verb lists with `verbs: ["*"]`
where full exclusion is intended.
For `roles` and `clusterroles`, discovery also adds the `bind` and `escalate`
verbs even though `kubectl api-resources` does not report them. A read-only
restriction must exclude both as well as ordinary write verbs, or use `["*"]`
for full exclusion. In particular, `bind` together with permission to create
ClusterRoleBindings can permit binding `cluster-admin`.
`get` on `nodes/proxy` is not read-only: it can allow command execution through
the kubelet API. On older Kubernetes versions or with
`AuthorizePodWebsocketUpgradeCreatePermission` disabled, `get` on `pods/exec`,
`pods/attach` or `pods/portforward` can also establish a connection despite a
restriction on `create`. Matching resource restrictions fully exclude these
subresources; global verb restrictions alone do not trigger this behavior.
Similar subresources with other names, such as `virtualmachineinstances/console` of
KubeVirt, are not covered; exclude them with their own entry and `verbs: ["*"]`.
Connect access from other RBAC grants remains possible. To retain access to a
connect subresource, remove matching resource restrictions and use other
restrictions or separate roles as appropriate.
If discovery reports the wildcard verb `"*"`, it is omitted whenever a matching
resource, API group, or global verb restriction applies, because retaining it
would grant the restricted verbs too.
Similarly, `watch` exposes object contents even when `get` and `list` are
restricted.

Restricted-role policies require full exclusion for `forbiddenResources`;
even a list of every currently discovered verb is not a full exclusion of
future verbs. Existing RestrictedRoleDefinitions using valid explicit lists for a
forbidden resource become `PolicyCompliant=False` and their owned RBAC is
deleted on reconciliation. Replace those lists with `verbs: ["*"]` before
upgrading. Existing partial restrictions can also become noncompliant under
`forbiddenResourceVerbs`, causing their owned RBAC to be deleted. Before upgrading,
ensure applicable restrictions cover every forbidden verb, or use `verbs: ["*"]`
for full exclusion.

Partial resource restrictions may also increase the number of generated RBAC
rules by retaining resources with different verb sets. If that count exceeds
the referenced policy's `roleLimits.maxRulesPerRole`, the RestrictedRoleDefinition
becomes `PolicyCompliant=False` and its owned Role or ClusterRole is deleted.
Before upgrading, check affected definitions and policy limits in a staging
cluster with comparable API discovery and policies. Where full exclusion is
intended, use `verbs: ["*"]`; otherwise, review the rule limit and intended
permissions with the policy owner before changing either.

Admission accepts resource restriction verbs of up to 63 characters using the
same grammar as `restrictedVerbs`: lowercase ASCII letters, `"*"`, or supported
constrained-impersonation verb forms. The legacy `"all"` value is also accepted.
Admission rejects other values and warns about partial read restrictions, about
entries that may leave `bind` or `escalate` on `roles` or `clusterroles`, and about
verbs that Kubernetes does not use. Such a verb, for example `read`, removes nothing
unless the API defines it; earlier releases excluded the entire resource. Legacy entries
containing invalid verbs exclude the entire matching resource until corrected;
updates that retain them emit a warning. Warnings are conservative and do not
replace checking the generated role and all additive RBAC grants. Existing
objects are not re-admitted on upgrade, so these checks do not replace the
pre-upgrade audit.

### Interaction with BindDefinition

When used with a BindDefinition:

- A **cluster-scoped** RoleDefinition (`scopeNamespaced: false`) is typically
  bound via `clusterRoleBindings` — the role applies cluster-wide.
- A **namespace-scoped** RoleDefinition (`scopeNamespaced: true`) is typically
  bound via `roleBindings` with a `namespaceSelector` — the role applies only
  in matching namespaces.

```yaml
apiVersion: authorization.t-caas.telekom.com/v1alpha1
kind: BindDefinition
metadata:
  name: tenant-alpha
spec:
  targetName: alpha
  subjects:
    - kind: Group
      name: alpha-developers
      apiGroup: rbac.authorization.k8s.io
  clusterRoleBindings:
    clusterRoleRefs:
      - platform-reader           # Cluster-scoped role → ClusterRoleBinding
  roleBindings:
    - clusterRoleRefs:
        - tenant-workload         # Namespace-scoped role → RoleBindings
      namespaceSelector:
        - matchLabels:
            t-caas.telekom.com/owner: alpha
```

---

## Common Operations

### View Managed Resources

```bash
# List all RoleDefinitions
kubectl get roledefinitions -A

# Check a specific RoleDefinition status
kubectl get roledefinition <name> -o yaml

# List generated ClusterRoles
kubectl get clusterroles -l app.kubernetes.io/managed-by=auth-operator

# List all BindDefinitions
kubectl get binddefinitions -A

# List restricted policy resources
kubectl get rbacpolicies,restrictedroledefinitions,restrictedbinddefinitions -A

# List generated bindings
kubectl get clusterrolebindings,rolebindings -A -l app.kubernetes.io/managed-by=auth-operator

# Inspect restricted status and recent events
kubectl describe restrictedroledefinition <name>
kubectl describe restrictedbinddefinition <name>
kubectl get events -A --field-selector involvedObject.kind=RestrictedBindDefinition --sort-by='.lastTimestamp'
```

### Force Reconciliation

Delete the managed resource's status to trigger immediate reconciliation:

```bash
# For RoleDefinition
kubectl patch roledefinition <name> --type=merge -p '{"status":{"roleReconciled":false}}'

# For BindDefinition
kubectl patch binddefinition <name> --type=merge -p '{"status":{"bindReconciled":false}}'
```

### Scaling Operations

```bash
# Scale controller replicas
kubectl scale deployment auth-operator-controller-manager -n auth-operator-system --replicas=3

# Scale webhook replicas
kubectl scale deployment auth-operator-webhook-server -n auth-operator-system --replicas=3
```

### Emergency Disable

If the operator is causing issues, scale to zero:

```bash
kubectl scale deployment auth-operator-controller-manager -n auth-operator-system --replicas=0
kubectl scale deployment auth-operator-webhook-server -n auth-operator-system --replicas=0
```

> **Warning:** Disabling the webhook server may prevent namespace operations.
> Remove the ValidatingWebhookConfiguration if needed:
> ```bash
> kubectl delete validatingwebhookconfiguration auth-operator-validating-webhook-configuration
> ```

---

## OpenTelemetry Tracing

The operator supports distributed tracing via OpenTelemetry (OTLP/gRPC).

### Configuration

| Flag | Env Variable Fallback | Default | Description |
|------|----------------------|---------|-------------|
| `--tracing-enabled` | — | `false` | Enable OTLP trace export |
| `--tracing-endpoint` | `OTEL_EXPORTER_OTLP_ENDPOINT` | (required when enabled) | OTLP collector endpoint (e.g. `otel-collector:4317`) |
| `--tracing-insecure` | — | `false` | Disable TLS for OTLP connection (auto-inferred from `http://` scheme) |
| `--tracing-sampling-rate` | — | `0.1` | Sampling rate (0.0–1.0) |

### Helm Values

```yaml
tracing:
  enabled: false
  endpoint: ""
  insecure: false
  samplingRate: 0.1  # 10% of traces; use 1.0 for full tracing
```

### Instrumented Components

| Component | Span Name | Description |
|-----------|-----------|-------------|
| RoleDefinition Reconciler | `reconcile.RoleDefinition` | Full reconciliation cycle |
| WebhookAuthorizer | `webhook.SubjectAccessReview` | SAR evaluation including rule matching |
| WebhookAuthorizer | `webhook.NamespaceMatch` | Namespace selector evaluation |

Trace exports include authorization metadata such as the requesting user,
groups count, verb, API group, resource, namespace, non-resource path, decision,
and sanitized public decision reason. Treat OTLP collectors and downstream trace
stores as authorization-sensitive systems.

When tracing is disabled, the Tracer is set to `nil` and all tracing code
paths are skipped entirely — header parsing and span creation have zero
overhead on the hot path.

---

## See Also

- [Debugging Guide](debugging-guide.md) — Troubleshooting and diagnostics
- [Logging Reference](logging-reference.md) — Log levels, messages and fields
- [Metrics and Alerting](metrics-and-alerting.md) — Metric reference and alerts
- [SSA Architecture](ssa-architecture.md) — Server-Side Apply internals
- [Condition Lifecycle](condition-lifecycle.md) — Status condition reference
