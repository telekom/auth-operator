# Auth Operator E2E Test Documentation Index

Welcome to the auth-operator e2e test documentation!

---

## 🏗️ Test Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────────────────────┐
│                              E2E TEST ARCHITECTURE                                   │
├─────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                      │
│  ┌─────────────────────────────────────────────────────────────────────────────────┐ │
│  │                         CLUSTER ISOLATION LAYER                                  │ │
│  └─────────────────────────────────────────────────────────────────────────────────┘ │
│                                                                                      │
│  ┌───────────────┐  ┌───────────────┐  ┌───────────────┐  ┌───────────────────────┐ │
│  │ auth-operator │  │ auth-operator │  │ auth-operator │  │ auth-operator-e2e-ha │ │
│  │   -e2e-helm   │  │   -e2e-dev    │  │  -e2e-complex │  │       -multi         │ │
│  │               │  │               │  │               │  │    (3 nodes)         │ │
│  │  ┌─────────┐  │  │  ┌─────────┐  │  │  ┌─────────┐  │  │  ┌─────────┐         │ │
│  │  │  Helm   │  │  │  │Kustomize│  │  │  │  Helm   │  │  │  │  Helm   │         │ │
│  │  │ Install │  │  │  │ Deploy  │  │  │  │ Install │  │  │  │  HA     │         │ │
│  │  └─────────┘  │  │  └─────────┘  │  │  └─────────┘  │  │  └─────────┘         │ │
│  └───────────────┘  └───────────────┘  └───────────────┘  └───────────────────────┘ │
│                                                                                      │
│  ┌─────────────────────────────────────────────────────────────────────────────────┐ │
│  │                            SHARED UTILITIES                                      │ │
│  │  cleanup.go       debug_report.go       Ginkgo By steps                          │ │
│  └─────────────────────────────────────────────────────────────────────────────────┘ │
│                                                                                      │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 📚 Documentation Files

| Document | Purpose | When to Use |
|----------|---------|-------------|
| **[README.md](README.md)** | Complete guide | First time setup, comprehensive reference |
| **[QUICKREF.md](QUICKREF.md)** | Cheat sheet | Quick commands, troubleshooting |
| **[../../docs/kyverno-creator-tracking.md](../../docs/kyverno-creator-tracking.md)** | Kyverno creator-tracking compatibility | Policy behavior, pins, and isolated runner |

---

## 🗂️ File Organization

```
test/e2e/
│
├── 📄 Documentation
│   ├── README.md           # Complete testing guide
│   ├── QUICKREF.md         # One-page cheat sheet
│   ├── SUMMARY.md          # Test suite assessment
│   ├── IMPROVEMENTS.md     # Enhancement recommendations
│   └── INDEX.md            # This file
│
├── 🧪 Test Suites (one cluster each)
│   ├── e2e_suite_test.go   # Ginkgo suite setup + BeforeSuite/AfterSuite
│   ├── e2e_test.go         # [setup] Prerequisites & debug utilities
│   ├── helm_e2e_test.go    # [helm] Helm chart installation tests
│   ├── addon_namespace_e2e_test.go # [helm, addon-namespaces] Add-on ownership admission and isolation
│   ├── namespace_status_e2e_test.go # [helm, namespace-status, flux] AuthOperatorRoleBindingsReady namespace gate, incl. Flux
│   ├── namespace_status_flux_support_test.go # Flux install and OCI artifact push helpers
│   ├── authorize_hardening_e2e_test.go # [helm, authorize-hardening] /authorize request checks and webhook TLS
│   ├── emergency_namespace_scope_e2e_test.go # [helm, emergency-namespace] Emergency namespace tenant scope and cross-tenant opt-out
│   ├── serviceaccount_namespace_ownership_e2e_test.go # [helm, sa-namespace-ownership] Strict SA namespace ownership and opt-outs
│   ├── creator_tracking_e2e_test.go # [creator-tracking] Native identity tracking
│   ├── creator_tracking_support_test.go # Dedicated webhook and cleanup support
│   ├── dev_e2e_test.go     # [dev] Kustomize/make deploy tests
│   ├── crd_e2e_test.go     # [default] Core CRD functionality
│   ├── complex_e2e_test.go # [complex] Multi-CRD combinations
│   ├── integration_e2e_test.go # [integration] Cross-CRD scenarios
│   ├── golden_e2e_test.go  # [golden] Expected output validation
│   ├── ha_e2e_test.go      # [ha] High availability tests
│   ├── creator_tracking_kyverno_e2e_test.go # [creator-tracking-kyverno] Kyverno parity
│   └── kustomize_e2e_test.go # [kustomize] Build-only validation
│
├── 🔧 Utilities
│   ├── cleanup.go          # Centralized cleanup functions
│   └── debug_report.go     # Structured debug reports (JSON)
│
├── 📦 Test Data
│   ├── fixtures/           # Basic test manifests
│   ├── testdata/
│   │   ├── golden/         # Expected output files
│   │   ├── complex/        # Complex scenario data
│   │   └── integration/    # Integration test data
│   └── test/               # Additional test helpers
│
├── ⚙️ Configuration
│   ├── kind-config-single.yaml  # Single-node cluster
│   ├── kind-config-creator-tracking-stable.yaml # Kubernetes 1.36 stable + beta APIs
│   ├── kind-config-creator-tracking-beta.yaml # Kubernetes 1.34.3 beta API
│   └── kind-config-multi.yaml   # Multi-node cluster (HA)
│
└── 📂 Output (generated)
    └── output/<RUN_ID>/    # Test artifacts
```

---

## 🏷️ Test Labels → Cluster Mapping

Each label corresponds to a dedicated Kind cluster:

| Label | Cluster Name | Install Method | Purpose |
|-------|--------------|----------------|---------|
| `setup` | `auth-operator-e2e` | Dev | Prerequisites |
| `helm` | `auth-operator-e2e-helm` | Helm | Chart validation |
| `addon-namespaces` | `auth-operator-e2e-helm` | Dedicated Helm release | Add-on admission, RBAC isolation, ServiceAccount inheritance, migration and deletion |
| `namespace-status` | `auth-operator-e2e-helm` | Dedicated Helm release | `AuthOperatorRoleBindingsReady` gate: Pending/Reconciled/NotRequired/Failed, RBACPolicy scope, skipped ServiceAccounts, `missing-role-policy: error`, Roles, aggregated ClusterRoles, selection changes, duplicate RoleBinding names, terminating namespaces, metrics, owner label removal, disabling and cleanup script |
| `flux` | `auth-operator-e2e-helm` | Dedicated Helm release + Flux | Flux Kustomization `healthCheckExprs` and `dependsOn` gated on `AuthOperatorRoleBindingsReady` |
| `creator-tracking` | `auth-operator-e2e-creator-tracking` | Helm | Creator and contributor annotations on stable and beta Kubernetes APIs |
| `dev` | `auth-operator-e2e-dev` | Kustomize | Manifest validation |
| `complex` | `auth-operator-e2e-complex` | Helm | Multi-CRD scenarios |
| `integration` | `auth-operator-e2e-integration` | Helm | Cross-CRD tests |
| `golden` | `auth-operator-e2e-golden` | Helm | Output comparison |
| `ha` | `auth-operator-e2e-ha-multi` | Helm (HA) | High availability |
| `kustomize` | *None* | *Build only* | Overlay validation |
| `creator-tracking-kyverno` | `auth-operator-e2e-kyverno` | Helm + Kyverno | Native MAP, generated MAP, and legacy webhook interoperability |

---

## 🚀 Shared Utilities

### [cleanup.go](cleanup.go)
**Centralized cleanup utilities**
- Reduces code duplication
- Provides consistent cleanup across tests
- Convenient wrapper functions

**Usage:**
```go
CleanupForHelmTests(namespace, release)
CleanupForDevTests(namespace, clusterRoles)
```

---

### Test steps (Ginkgo)
Use Ginkgo's built-in `By` to identify setup and test steps.

**Usage:**
```go
By("Building image")
buildImage()
```

---

### [debug_report.go](debug_report.go)
**Structured JSON debug reports**
- Concise summary output
- Machine-readable JSON
- Resource counts and error aggregation

**Usage:**
```go
report := GenerateDebugReport(CurrentSpecReport(), "helm")
PrintConciseSummary(report)
SaveDebugReport(report, outputDir)
```

---

### [creator_tracking_support_test.go](creator_tracking_support_test.go)
**Creator-tracking isolation**
- Requires the dedicated `auth-operator-e2e-creator-tracking` cluster
- Validates private run provenance and kubeconfig
- Checks context and exact API endpoint against the reserved Kind container

**Usage:**
```go
Expect(creatorValidateIsolation(ctx)).To(Succeed())
```

---

## 📁 Test Files
- `helm_e2e_test.go` - Helm chart tests
- `creator_tracking_e2e_test.go` - Dedicated identity tracking on stable and beta Kubernetes APIs
- `creator_tracking_kyverno_e2e_test.go` - Kyverno policy parity and interoperability
- `dev_e2e_test.go` - Dev/kustomize deployment
- `complex_e2e_test.go` - Complex scenarios
- `integration_e2e_test.go` - Integration tests
- `golden_e2e_test.go` - Golden file comparison
- `ha_e2e_test.go` - HA and leader election
- `kustomize_e2e_test.go` - Kustomize validation

### Test Data
- `fixtures/` - Basic test manifests
- `testdata/` - Golden files and complex scenarios
- `kind-config-*.yaml` - Kind cluster configurations

---

## 🎯 Getting Started

### For First-Time Users
1. Read [README.md](README.md) sections:
   - Prerequisites
   - Quick Start
   - Test Suites
2. Run `make test-e2e-quick` to verify setup
3. Run `make test-e2e-full` for full test
4. Keep [QUICKREF.md](QUICKREF.md) handy

### For Test Developers
1. Read [README.md](README.md) sections:
   - Test Architecture
   - Test Data & Fixtures
   - Best Practices
2. Review [helm_example_refactored_test.go](helm_example_refactored_test.go)
3. Check [IMPROVEMENTS.md](IMPROVEMENTS.md) for patterns

### For Troubleshooting
1. Check [QUICKREF.md](QUICKREF.md) "Common Issues"
2. Read [README.md](README.md) "Troubleshooting" section
3. Set `E2E_DEBUG_LEVEL=3` and collect artifacts

### For CI/CD Integration
1. Read [README.md](README.md) "CI/CD Integration" section
2. Use examples as templates
3. Ensure artifact collection on failure

---

## 🔍 Quick Command Reference

```bash
# Health check
make test-e2e-quick

# Run specific suite
make test-e2e-helm-full

# Debug mode
export E2E_DEBUG_LEVEL=3
export SKIP_E2E_CLEANUP=true
make test-e2e-helm

# Cleanup
make kind-delete-all
```

See [QUICKREF.md](QUICKREF.md) for complete command reference.

---

## 📊 Test Suite Quality

**Overall Score: 8/10** ✅

**Strengths:**
- ✅ Complete cluster isolation
- ✅ Comprehensive test coverage
- ✅ Good debug capabilities
- ✅ Well-organized test structure

**Improvements Made:**
- ✅ Comprehensive documentation
- ✅ Cleanup utilities created
- ✅ Progress tracking utilities
- ✅ Example refactored test

See [SUMMARY.md](SUMMARY.md) for detailed analysis.

---

## 🛠️ Recommended Improvements

### High Priority ✅ DONE
1. ✅ Create comprehensive documentation (this guide)
2. ✅ Create cleanup utilities
3. ✅ Create progress tracking utilities

### Medium Priority ⏳ OPTIONAL
1. Refactor existing tests to use new utilities
2. Add structured logging to debug output
3. Integrate progress tracking in long-running tests

### Low Priority 💡 FUTURE
1. Add resource leak detection
2. Collect performance metrics
3. Automated golden file generation

See [IMPROVEMENTS.md](IMPROVEMENTS.md) for implementation details.

---

## 📞 Getting Help

### Documentation
- **Comprehensive**: [README.md](README.md)
- **Quick**: [QUICKREF.md](QUICKREF.md)
- **Analysis**: [SUMMARY.md](SUMMARY.md)
- **Improvements**: [IMPROVEMENTS.md](IMPROVEMENTS.md)

### Debugging
1. Enable debug mode: `export E2E_DEBUG_LEVEL=3`
2. Keep cluster: `export SKIP_E2E_CLEANUP=true`
3. Check artifacts: `test/e2e/output/<RUN_ID>/`
4. Review [Troubleshooting](README.md#troubleshooting)

### Issues
- Check [Common Issues](README.md#troubleshooting)
- Review [QUICKREF.md](QUICKREF.md)
- Open a GitHub issue with sanitized debug artifacts

---

## 📈 Test Execution Flow

```
┌─────────────────────────────────────────────────────────────┐
│ 1. Prerequisites Check (make test-e2e-quick)               │
│    ✓ Docker, kubectl, kind, helm                           │
│    ✓ Kind cluster exists and is accessible                 │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│ 2. Setup Phase (BeforeAll)                                 │
│    • Create dedicated Kind cluster                          │
│    • Build and load operator image                          │
│    • Deploy operator (Helm/Kustomize/Dev)                   │
│    • Wait for pods ready                                    │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│ 3. Test Execution                                           │
│    • Run test specs                                         │
│    • Collect artifacts on failure                           │
│    • Validate expected behavior                             │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│ 4. Cleanup Phase (AfterAll)                                │
│    • Collect final debug info                               │
│    • Remove CRDs and finalizers                             │
│    • Uninstall operator                                     │
│    • Delete cluster (unless SKIP_E2E_CLEANUP=true)          │
└─────────────────────────────────────────────────────────────┘
```

---

## 🎓 Learning Path

### Beginner
1. Read [Quick Start](README.md#quick-start)
2. Run `make test-e2e-quick`
3. Review [QUICKREF.md](QUICKREF.md)

### Intermediate
1. Run full test suite
2. Review test structure in README
3. Understand cluster isolation
4. Practice debugging failed tests

### Advanced
1. Read [IMPROVEMENTS.md](IMPROVEMENTS.md)
2. Review utility code
3. Refactor tests using new patterns
4. Contribute improvements

---

## 📝 Contributing

When adding new tests:

1. **Choose appropriate file:**
   - Basic CRD → `crd_e2e_test.go`
   - Helm-specific → `helm_e2e_test.go`
   - Complex scenarios → `complex_e2e_test.go`

2. **Use correct labels:**
   ```go
   var _ = Describe("My Test", Label("helm", "smoke"), func() {
   ```

3. **Use utilities:**
   ```go
   CleanupForHelmTests(namespace, release)
   By("Setting up test resources")
   ```

4. **Document test data:**
   - Add README in testdata subdirectories
   - Comment complex scenarios
   - Explain expected behavior

See [Best Practices](README.md#best-practices) for more details.

---

## 🔗 Related Documentation

- [Main README](../../README.md) - Auth operator overview
- [API Reference](../../docs/api-reference/) - CRD API documentation
- [Makefile](../../Makefile) - Build and test targets
- [Kyverno creator tracking](../../docs/kyverno-creator-tracking.md) - Pinned policies and isolated runner

---

**Last Updated:** January 2026  
**Version:** 1.0  
**Status:** ✅ Complete and Maintained
