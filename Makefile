#!make

## Export tool versions
include versions.env

# Image URL to use all building/pushing image targets
PROJECT_NAME = "auth-operator"
APP ?= auth-operator
IMG ?= $(APP):latest
NAMESPACE ?= auth-operator-system

# E2E run identifier and deterministic kind cluster name
RUN_ID ?= $(shell date +%s)
KIND_CLUSTER_NAME ?= auth-operator-e2e
SKIP_E2E_CLEANUP ?= false
E2E_RECREATE_CLUSTER ?= true
E2E_TEARDOWN ?= false
export RUN_ID
export KIND_CLUSTER_NAME
export E2E_TEARDOWN
export E2E_CERT_MANAGER_VERSION
export E2E_GATEWAY_API_VERSION
export E2E_PROMETHEUS_OPERATOR_VERSION
export E2E_CALICO_VERSION
export E2E_EXTERNAL_SECRETS_VERSION
export E2E_VELERO_VERSION
export E2E_FLUX_INSTALL_URL
export E2E_FLUX_INSTALL_SHA256
export E2E_OCI_REGISTRY_IMAGE
export KYVERNO_VERSION
export KYVERNO_CHART_VERSION
export KYVERNO_CHART_URL
export KYVERNO_CHART_SHA256
KIND_K8S_VERSION ?= v1.37.0
# ENVTEST_K8S_VERSION refers to the version of kubebuilder assets to be downloaded by envtest binary.
# Pin it separately because setup-envtest and kindest/node publish patch releases independently.
ENVTEST_K8S_VERSION ?= $(patsubst v%,%,$(KIND_K8S_VERSION))

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# Extract Go version from go.mod (single source of truth)
GO_VERSION := $(shell grep -E '^go [0-9]+\.[0-9]+' go.mod | awk '{print $$2}' | cut -d. -f1,2)

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	$(CONTROLLER_GEN) crd paths="./api/..." output:crd:artifacts:config=config/crd/bases
	$(CONTROLLER_GEN) rbac:roleName=manager-role webhook paths="{./api/...,./internal/...}"

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, DeepCopyObject, and ApplyConfiguration implementations.
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./..."
	$(CONTROLLER_GEN) applyconfiguration:headerFile="hack/boilerplate.go.txt" paths="./api/..." output:applyconfiguration:dir=./api/authorization/v1alpha1/applyconfiguration

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...
	go -C api fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...
	go -C api vet ./...

.PHONY: test
test: manifests generate fmt vet envtest ## Run tests.
	CGO_ENABLED=1 KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test -race -covermode=atomic $$(go list ./... | grep -v /e2e) -coverprofile cover.out
	CGO_ENABLED=1 go -C api test -race -covermode=atomic ./... -coverprofile cover.out
	tail -n +2 api/cover.out >> cover.out # one profile for both modules

##@ E2E Testing

# Kind cluster configuration
E2E_IMG ?= auth-operator:e2e-test
KIND_CONFIG_SINGLE ?= test/e2e/kind-config-single.yaml
KIND_CONFIG_MULTI ?= test/e2e/kind-config-multi.yaml
# Same single-node topology but with the ConstrainedImpersonation (KEP-5284)
# feature gate explicitly disabled, used to verify graceful degradation.
KIND_CONFIG_SINGLE_NO_CI ?= test/e2e/kind-config-single-no-constrained-impersonation.yaml

# Creator tracking runs in a dedicated cluster. Beta exercises the Kubernetes
# 1.34.3 v1beta1 API; stable uses the normal Kubernetes 1.36 configuration.
E2E_CREATOR_TRACKING_VARIANT ?= stable
ifeq ($(E2E_CREATOR_TRACKING_VARIANT),beta)
E2E_CREATOR_TRACKING_NODE_IMAGE ?= $(E2E_CREATOR_TRACKING_BETA_NODE_IMAGE)
E2E_CREATOR_TRACKING_KIND_CONFIG ?= test/e2e/kind-config-creator-tracking-beta.yaml
E2E_CREATOR_TRACKING_API_VERSION ?= admissionregistration.k8s.io/v1beta1
else ifeq ($(E2E_CREATOR_TRACKING_VARIANT),stable)
E2E_CREATOR_TRACKING_NODE_IMAGE ?= $(E2E_CREATOR_TRACKING_STABLE_NODE_IMAGE)
E2E_CREATOR_TRACKING_KIND_CONFIG ?= test/e2e/kind-config-creator-tracking-stable.yaml
E2E_CREATOR_TRACKING_API_VERSION ?= admissionregistration.k8s.io/v1
else
$(error E2E_CREATOR_TRACKING_VARIANT must be stable or beta)
endif

.PHONY: kind-create
kind-create: ## Create a single-node kind cluster for e2e testing.
	@if [ "$(E2E_RECREATE_CLUSTER)" = "true" ]; then \
		kind delete cluster --name $(KIND_CLUSTER_NAME) 2>/dev/null || true; \
	fi
	@echo "Creating single-node kind cluster '$(KIND_CLUSTER_NAME)'..."; \
	kind create cluster --name $(KIND_CLUSTER_NAME) --config $(KIND_CONFIG_SINGLE) --image kindest/node:$(KIND_K8S_VERSION) --wait 5m
	@kubectl cluster-info --context kind-$(KIND_CLUSTER_NAME)

.PHONY: kind-create-multi
kind-create-multi: ## Create a multi-node kind cluster for HA testing.
	@if [ "$(E2E_RECREATE_CLUSTER)" = "true" ]; then \
		kind delete cluster --name $(KIND_CLUSTER_NAME)-multi 2>/dev/null || true; \
	fi
	@echo "Creating multi-node kind cluster '$(KIND_CLUSTER_NAME)-multi'..."; \
	kind create cluster --name $(KIND_CLUSTER_NAME)-multi --config $(KIND_CONFIG_MULTI) --image kindest/node:$(KIND_K8S_VERSION) --wait 8m
	@kubectl cluster-info --context kind-$(KIND_CLUSTER_NAME)-multi
	@kubectl get nodes -o wide

.PHONY: kind-delete
kind-delete: ## Delete the kind cluster(s).
	kind delete cluster --name $(KIND_CLUSTER_NAME) 2>/dev/null || true
	kind delete cluster --name $(KIND_CLUSTER_NAME)-multi 2>/dev/null || true

.PHONY: kind-delete-all
kind-delete-all: ## Delete all deterministic e2e kind clusters.
	@for c in auth-operator-e2e auth-operator-e2e-dev auth-operator-e2e-helm auth-operator-e2e-complex auth-operator-e2e-integration auth-operator-e2e-golden auth-operator-e2e-ha auth-operator-e2e-all; do \
		kind delete cluster --name $$c 2>/dev/null || true; \
		kind delete cluster --name $$c-multi 2>/dev/null || true; \
	done

.PHONY: kind-load-image
kind-load-image: docker-build ## Build and load the operator image into kind cluster.
	$(CONTAINER_TOOL) tag ${IMG} $(E2E_IMG)
	kind load docker-image $(E2E_IMG) --name $(KIND_CLUSTER_NAME)

.PHONY: kind-load-image-multi
kind-load-image-multi: docker-build ## Build and load the operator image into multi-node kind cluster.
	$(CONTAINER_TOOL) tag ${IMG} $(E2E_IMG)
	kind load docker-image $(E2E_IMG) --name $(KIND_CLUSTER_NAME)-multi

.PHONY: test-e2e-setup
test-e2e-setup: kind-create kind-load-image install ## Set up the e2e test environment (create cluster, build, deploy with dev overlay).
	$(MAKE) deploy OVERLAY=dev IMG=$(E2E_IMG)
	@echo "E2E test environment ready!"
	@echo "  Cluster: $(KIND_CLUSTER_NAME)"
	@echo "  Image: $(E2E_IMG)"
	@echo "  Overlay: dev (debug logging enabled)"

.PHONY: test-e2e-setup-multi
test-e2e-setup-multi: kind-create-multi kind-load-image-multi install ## Set up multi-node e2e test environment.
	$(MAKE) deploy OVERLAY=dev IMG=$(E2E_IMG)
	@echo "Multi-node E2E test environment ready!"
	@echo "  Cluster: $(KIND_CLUSTER_NAME)-multi"
	@echo "  Image: $(E2E_IMG)"
	@echo "  Overlay: dev (debug logging enabled)"

.PHONY: test-e2e
test-e2e: ## Run base e2e tests against existing kind cluster.
	KIND_CLUSTER=$(KIND_CLUSTER_NAME) IMG=$(E2E_IMG) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="!helm && !complex && !integration && !golden && !ha && !leader-election && !dev && !creator-tracking && !creator-tracking-kyverno" -timeout 30m

.PHONY: test-e2e-compile
test-e2e-compile: ## Compile e2e tests without creating a kind cluster.
	go test -tags e2e ./test/e2e/ -run '^$$'

.PHONY: test-e2e-full
test-e2e-full: ## Run full e2e test suite (fresh cluster each run, configurable cleanup).
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e; fi; \
	$(MAKE) test-e2e-setup KIND_CLUSTER_NAME=auth-operator-e2e; \
	if SKIP_CLUSTER_SETUP=true $(MAKE) test-e2e KIND_CLUSTER_NAME=auth-operator-e2e; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e; fi; exit 1; \
	fi

.PHONY: test-e2e-full-chain
test-e2e-full-chain: ## Run full e2e test suite with popular CRDs installed (fresh cluster each run).
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e; fi; \
	$(MAKE) kind-create KIND_CLUSTER_NAME=auth-operator-e2e; \
	KIND_CLUSTER_NAME=auth-operator-e2e bash hack/ci/setup-kind-crds.sh; \
	$(MAKE) kind-load-image KIND_CLUSTER_NAME=auth-operator-e2e; \
	$(MAKE) install KIND_CLUSTER_NAME=auth-operator-e2e; \
	$(MAKE) deploy OVERLAY=dev IMG=$(E2E_IMG) KIND_CLUSTER_NAME=auth-operator-e2e; \
	if SKIP_CLUSTER_SETUP=true $(MAKE) test-e2e KIND_CLUSTER_NAME=auth-operator-e2e; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e; fi; exit 1; \
	fi

.PHONY: test-e2e-quick
test-e2e-quick: ## Run e2e tests with setup label only (prerequisites check).
	KIND_CLUSTER=$(KIND_CLUSTER_NAME) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="setup" -timeout 5m

.PHONY: test-e2e-debug
test-e2e-debug: ## Run e2e debug tests (prints cluster state).
	KIND_CLUSTER=$(KIND_CLUSTER_NAME) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="debug" -timeout 5m

.PHONY: test-e2e-cleanup
test-e2e-cleanup: ## Clean up e2e test resources.
	kubectl delete -k test/e2e/fixtures --ignore-not-found=true || true
	kubectl delete ns e2e-test-ns e2e-helm-test-ns e2e-ha-test-ns dev-e2e-test-ns auth-operator-golden-test auth-operator-integration-test integration-ns-alpha integration-ns-beta integration-ns-gamma --ignore-not-found=true || true
	$(MAKE) kind-delete-all

.PHONY: test-e2e-helm
test-e2e-helm: kind-create kind-load-image ## Run Helm e2e tests (installs via Helm chart).
	KIND_CLUSTER=$(KIND_CLUSTER_NAME) IMG=$(E2E_IMG) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="helm && !creator-tracking && !creator-tracking-kyverno" -timeout 30m

.PHONY: test-e2e-creator-tracking-kyverno
test-e2e-creator-tracking-kyverno: ## Run isolated creator-tracking Kyverno interop tests.
	hack/ci/run-creator-tracking-kyverno-e2e.sh

.PHONY: test-creator-tracking-kyverno-runner
test-creator-tracking-kyverno-runner: ## Test Kyverno creator-tracking runner safety invariants.
	bash hack/ci/test-creator-tracking-kyverno-runner.sh
.PHONY: test-e2e-dev
test-e2e-dev: ## Run dev e2e tests (kustomize deploy) on a dedicated cluster.
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-dev; fi; \
	$(MAKE) kind-create KIND_CLUSTER_NAME=auth-operator-e2e-dev; \
	if KIND_CLUSTER=auth-operator-e2e-dev IMG=$(E2E_IMG) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="dev" -timeout 45m; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-dev; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-dev; fi; exit 1; \
	fi

.PHONY: test-e2e-integration
test-e2e-integration: ## Run integration e2e tests on a dedicated cluster.
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-integration; fi; \
	$(MAKE) kind-create KIND_CLUSTER_NAME=auth-operator-e2e-integration; \
	if KIND_CLUSTER=auth-operator-e2e-integration IMG=$(E2E_IMG) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="integration" -timeout 60m; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-integration; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-integration; fi; exit 1; \
	fi

.PHONY: test-e2e-golden
test-e2e-golden: ## Run golden e2e tests on a dedicated cluster.
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-golden; fi; \
	$(MAKE) kind-create KIND_CLUSTER_NAME=auth-operator-e2e-golden; \
	if KIND_CLUSTER=auth-operator-e2e-golden IMG=$(E2E_IMG) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="golden" -timeout 60m; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-golden; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-golden; fi; exit 1; \
	fi

.PHONY: test-e2e-helm-full
test-e2e-helm-full: ## Run full Helm e2e test suite (fresh cluster each run, configurable cleanup).
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-helm; fi; \
	$(MAKE) kind-create KIND_CLUSTER_NAME=auth-operator-e2e-helm; \
	$(MAKE) kind-load-image KIND_CLUSTER_NAME=auth-operator-e2e-helm; \
	if $(MAKE) test-e2e-helm KIND_CLUSTER_NAME=auth-operator-e2e-helm; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-helm; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-helm; fi; exit 1; \
	fi

.PHONY: test-e2e-complex
test-e2e-complex: ## Run complex e2e tests (Helm-based, isolated, fresh cluster each run, configurable cleanup).
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-complex; fi; \
	$(MAKE) kind-create KIND_CLUSTER_NAME=auth-operator-e2e-complex; \
	$(MAKE) kind-load-image KIND_CLUSTER_NAME=auth-operator-e2e-complex; \
	if KIND_CLUSTER=auth-operator-e2e-complex IMG=$(E2E_IMG) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="complex" -timeout 45m; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-complex; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-complex; fi; exit 1; \
	fi

.PHONY: test-e2e-ha
test-e2e-ha: ## Run HA and leader election e2e tests on multi-node cluster.
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-ha; fi; \
	$(MAKE) test-e2e-setup-multi KIND_CLUSTER_NAME=auth-operator-e2e-ha; \
	if KIND_CLUSTER=auth-operator-e2e-ha-multi IMG=$(E2E_IMG) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="ha || leader-election" -timeout 45m; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-ha; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-ha; fi; exit 1; \
	fi

.PHONY: test-e2e-all
test-e2e-all: ## Run non-Helm/non-complex e2e tests on multi-node cluster.
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-all; fi; \
	$(MAKE) test-e2e-setup-multi KIND_CLUSTER_NAME=auth-operator-e2e-all; \
	if KIND_CLUSTER=auth-operator-e2e-all-multi IMG=$(E2E_IMG) go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="!helm && !complex && !creator-tracking && !creator-tracking-kyverno" -timeout 60m; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-all; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-all; fi; exit 1; \
	fi

.PHONY: test-e2e-creator-tracking
test-e2e-creator-tracking: ## Run creator tracking in a newly-created dedicated cluster.
	@$(MAKE) test-e2e-creator-tracking-full

.PHONY: test-e2e-creator-tracking-full
test-e2e-creator-tracking-full: ## Create, run, and optionally delete the dedicated creator tracking cluster.
	@E2E_CREATOR_TRACKING_NODE_IMAGE="$(E2E_CREATOR_TRACKING_NODE_IMAGE)" E2E_CREATOR_TRACKING_KIND_CONFIG="$(E2E_CREATOR_TRACKING_KIND_CONFIG)" E2E_CREATOR_TRACKING_API_VERSION="$(E2E_CREATOR_TRACKING_API_VERSION)" E2E_CREATOR_TRACKING_HELM_VERSION="$(HELM_VERSION)" ./hack/run-creator-tracking-e2e.sh full

.PHONY: test-e2e-constrained-impersonation
test-e2e-constrained-impersonation: ## Run constrained impersonation e2e tests with the feature gate ENABLED.
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-ci; fi; \
	$(MAKE) kind-create KIND_CLUSTER_NAME=auth-operator-e2e-ci; \
	$(MAKE) kind-load-image KIND_CLUSTER_NAME=auth-operator-e2e-ci; \
	if KIND_CLUSTER=auth-operator-e2e-ci IMG=$(E2E_IMG) E2E_CONSTRAINED_IMPERSONATION=enabled \
		go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="constrained-impersonation" -timeout 45m; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-ci; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-ci; fi; exit 1; \
	fi

.PHONY: test-e2e-constrained-impersonation-disabled
test-e2e-constrained-impersonation-disabled: ## Run constrained impersonation e2e tests with the feature gate DISABLED (graceful degradation).
	@set -e; \
	if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-noci; fi; \
	$(MAKE) kind-create KIND_CLUSTER_NAME=auth-operator-e2e-noci KIND_CONFIG_SINGLE=$(KIND_CONFIG_SINGLE_NO_CI); \
	$(MAKE) kind-load-image KIND_CLUSTER_NAME=auth-operator-e2e-noci; \
	if KIND_CLUSTER=auth-operator-e2e-noci IMG=$(E2E_IMG) E2E_CONSTRAINED_IMPERSONATION=disabled \
		go test -tags e2e ./test/e2e/ -v -ginkgo.v -ginkgo.label-filter="constrained-impersonation" -timeout 45m; then \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-noci; fi; \
	else \
		if [ "$(SKIP_E2E_CLEANUP)" != "true" ]; then $(MAKE) kind-delete KIND_CLUSTER_NAME=auth-operator-e2e-noci; fi; exit 1; \
	fi

.PHONY: test-envtest-constrained-impersonation-disabled
test-envtest-constrained-impersonation-disabled: envtest ## Run the envtest suites with the ConstrainedImpersonation gate disabled.
	CGO_ENABLED=1 AUTH_OPERATOR_ENVTEST_FEATURE_GATES=ConstrainedImpersonation=false \
		KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" \
		go test -race -covermode=atomic ./internal/... ./pkg/...

.PHONY: test-e2e-output
test-e2e-output: ## Show the e2e test output directory.
	@echo "E2E test output directory: test/e2e/output"
	@ls -la test/e2e/output 2>/dev/null || echo "No output files yet. Run e2e tests first."

.PHONY: test-e2e-clean-output
test-e2e-clean-output: ## Clean the e2e test output directory.
	rm -rf test/e2e/output/*

.PHONY: test-e2e-collect-artifacts
test-e2e-collect-artifacts: ## Collect e2e test artifacts (logs, resources).
	@mkdir -p test/e2e/output
	@echo "Collecting cluster state..."
	kubectl cluster-info dump --output-directory=test/e2e/output/cluster-dump || true
	kubectl get all -A -o wide > test/e2e/output/all-resources.txt 2>&1 || true
	kubectl get events -A --sort-by='.lastTimestamp' > test/e2e/output/events.txt 2>&1 || true
	@echo "Collecting operator logs..."
	@for ns in auth-operator-system auth-operator-helm auth-operator-ha; do \
		if kubectl get ns "$$ns" >/dev/null 2>&1; then \
			kubectl logs -n "$$ns" -l control-plane=controller-manager --tail=1000 > "test/e2e/output/$${ns}-controller-logs.txt" 2>&1 || true; \
			kubectl logs -n "$$ns" -l app.kubernetes.io/component=webhook --tail=1000 > "test/e2e/output/$${ns}-webhook-logs.txt" 2>&1 || true; \
		fi; \
	done
	@echo "Collecting RBAC custom resources..."
	@: > test/e2e/output/crds.yaml
	@for resource in roledefinitions binddefinitions webhookauthorizers rbacpolicies restrictedroledefinitions restrictedbinddefinitions; do \
		{ \
			printf '%s\n' "---"; \
			printf '%s\n' "# $$resource custom resources"; \
			kubectl get "$$resource" -A -o yaml 2>&1 || true; \
			printf '\n'; \
		} >> test/e2e/output/crds.yaml; \
	done
	@echo "Artifacts collected in test/e2e/output/"

##@ Linting

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter.
	$(GOLANGCI_LINT) run
	cd api && $(GOLANGCI_LINT) run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes.
	$(GOLANGCI_LINT) run --fix
	cd api && $(GOLANGCI_LINT) run --fix

.PHONY: lint-strict
lint-strict: golangci-lint ## Run golangci-lint with strict settings (as in CI).
	$(GOLANGCI_LINT) run --timeout 10m --issues-exit-code 1
	cd api && $(GOLANGCI_LINT) run --timeout 10m --issues-exit-code 1

.PHONY: vulncheck
vulncheck: govulncheck ## Run govulncheck to check for known vulnerabilities.
	$(GOVULNCHECK) ./...
	cd api && $(GOVULNCHECK) ./...
	$(GOVULNCHECK) -tags=e2e ./test/e2e ./test/utils

.PHONY: verify
verify: lint-strict vet test vulncheck ## Run all verification checks (lint, vet, test, vulncheck).
	@echo "All verification checks passed!"

.PHONY: ci-checks
ci-checks: verify helm-lint ## Run all CI checks locally before pushing.
	@echo "Checking go.mod is tidy..."
	@go mod tidy -diff || (echo "ERROR: go.mod/go.sum not tidy" && exit 1)
	@go -C api mod tidy -diff || (echo "ERROR: api/go.mod/api/go.sum not tidy" && exit 1)
	@$(MAKE) verify-generated
	@echo "Linting YAML files..."
	@command -v yamllint >/dev/null 2>&1 && yamllint -c .yamllint.yml . || echo "yamllint not installed, skipping"
	@echo "All CI checks passed!"

.PHONY: verify-api-require
verify-api-require: ## Fail unless go.mod requires the api module at RELEASE_TAG.
	@# The tag comes from the environment (make exports command-line variables), not
	@# from recipe text, and must be SemVer. Only require directives count: awk compares
	@# exact fields, so exclude/replace/retract entries cannot satisfy the pin.
	@printf '%s\n' "$$RELEASE_TAG" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$$' || \
		{ echo "usage: make verify-api-require RELEASE_TAG=vX.Y.Z (a SemVer tag)" >&2; exit 1; }
	@if ! awk -v m=github.com/telekom/auth-operator/api -v v="$$RELEASE_TAG" ' \
		{ sub(/\/\/.*/, ""); n = split($$0, f, " ") } \
		n == 1 && f[1] == ")" { blk = ""; next } \
		n == 2 && f[2] == "(" { blk = f[1]; next } \
		blk == "require" && n == 2 && f[1] == m && f[2] == v { ok = 1 } \
		blk == "" && n == 3 && f[1] == "require" && f[2] == m && f[3] == v { ok = 1 } \
		END { exit !ok }' go.mod; then \
		echo "go.mod must require github.com/telekom/auth-operator/api $$RELEASE_TAG: consumers of the root module resolve the api module from that tag." >&2; \
		echo "Run: go mod edit -require=github.com/telekom/auth-operator/api@$$RELEASE_TAG" >&2; \
		exit 1; \
	fi

.PHONY: verify-generated
verify-generated: ## Verify generated manifests, Helm chart, and API docs are up to date.
	@echo "Checking generated manifests, code, Helm chart, and docs are up to date..."
	@git diff --cached --quiet || (echo "ERROR: Refusing to verify generated files with pre-existing staged changes." && exit 1)
	@$(MAKE) manifests
	@$(MAKE) generate
	@$(MAKE) helm
	@$(MAKE) docs
	@git diff --exit-code || (echo "ERROR: Generated files out of date. Run 'make manifests generate helm docs' and commit changes." && exit 1)

.PHONY: helm-lint
helm-lint: ## Lint Helm chart.
	@if ! command -v helm >/dev/null 2>&1; then echo "helm not installed, skipping helm-lint"; exit 0; fi
	helm lint chart/auth-operator --strict
	$(MAKE) verify-helm-rbac

.PHONY: verify-helm-rbac
verify-helm-rbac: kustomize ## Verify rendered Helm and Kustomize RBAC permission contracts.
	@if ! command -v helm >/dev/null 2>&1; then echo "helm not installed, skipping verify-helm-rbac"; exit 0; fi
	hack/verify-helm-rbac.sh

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	go build -o bin/manager main.go

.PHONY: run-ctrl
run-ctrl: manifests generate fmt vet ## Run controllers from your host.
	go run ./main.go controller --namespace $(NAMESPACE)

.PHONY: run-wh
run-wh: manifests generate fmt vet ## Run webhooks from your host.
	go run ./main.go webhook --namespace $(NAMESPACE)


# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	CGO_ENABLED=0 GOOS=linux GOARCH=$(shell go env GOARCH) go build -o auth-operator main.go
	$(CONTAINER_TOOL) build --build-arg BINARY_SOURCE_PATH=auth-operator -t ${IMG} --load .
	rm -f auth-operator

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}


.PHONY: helm
helm: manifests kustomize ## Generate the complete Helm chart
	rm -f chart/auth-operator/crds/*
	$(KUSTOMIZE) build config/crd -o chart/auth-operator/crds
	for file in chart/auth-operator/crds/apiextensions.k8s.io_v1_customresourcedefinition_*; do \
		mv "$$file" "chart/auth-operator/crds/$${file#chart/auth-operator/crds/apiextensions.k8s.io_v1_customresourcedefinition_}"; \
	done
	pushd "chart/auth-operator" && \
	$(KUSTOMIZE) build . -o crds && \
	for file in crds/apiextensions.k8s.io_v1_customresourcedefinition_*; do \
		mv "$$file" "crds/$${file#crds/apiextensions.k8s.io_v1_customresourcedefinition_}"; \
	done && \
	popd



# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
PLATFORMS ?= linux/arm64,linux/amd64,linux/s390x,linux/ppc64le
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	# copy existing Dockerfile and insert --platform=${BUILDPLATFORM} into Dockerfile.cross, and preserve the original Dockerfile
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name auth-operator-builder
	$(CONTAINER_TOOL) buildx use auth-operator-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) --tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm auth-operator-builder
	rm Dockerfile.cross

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	cd config/manager && $(KUSTOMIZE) edit set image controller=${IMG}
	$(KUSTOMIZE) build config/default > dist/install.yaml

.PHONY: docs
docs: crd-ref-docs ## Generate markdown API reference into docs directory.
	${LOCALBIN}/crd-ref-docs --source-path=api --config=docs/crd-ref-docs-config.yaml --renderer=markdown --output-mode=single --output-path=docs/generated/api-reference.md
	perl -0pi -e 's/\n+\z/\n/' docs/generated/api-reference.md
	mkdir -p docs/api-reference
	cp docs/generated/api-reference.md docs/api-reference/authorization.t-caas.telekom.com.md


##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

# OVERLAY can be 'dev' or 'default' (default: default)
OVERLAY ?= default

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) apply -f -

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller using overlay (OVERLAY=dev|default, default: dev).
	@if [ "$(OVERLAY)" = "default" ] && [ "$(IMG)" = "$(APP):latest" ]; then \
		echo "ERROR: For the default/production overlay, you MUST specify a qualified IMG (e.g., IMG=ghcr.io/telekom/auth-operator:v1.0.0)"; \
		exit 1; \
	fi
	cd config/overlays/$(OVERLAY) && $(KUSTOMIZE) edit set image controller=${IMG}
	$(KUSTOMIZE) build config/overlays/$(OVERLAY) | $(KUBECTL) apply -f -

.PHONY: deploy-dev
deploy-dev: ## Deploy controller with dev overlay (debug logging enabled).
	$(MAKE) deploy OVERLAY=dev

.PHONY: deploy-production
deploy-default: ## Deploy controller with production overlay (optimized for default usage).
	$(MAKE) deploy OVERLAY=default

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/overlays/$(OVERLAY) | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY tilt:
tilt:
	CONTROLLERGEN_BIN=$(CONTROLLER_GEN) CLUSTER_NAME=kind-$(PROJECT_NAME) tilt up

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Binaries
KUBECTL ?= kubectl
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint
CRD_REF_DOCS = $(LOCALBIN)/crd-ref-docs
MOCKGEN ?= $(LOCALBIN)/mockgen
GOVULNCHECK ?= $(LOCALBIN)/govulncheck

.PHONY: kustomize
kustomize: $(LOCALBIN) ## Download kustomize locally if necessary.
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION),sigs.k8s.io/kustomize/kustomize/v5)
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION),sigs.k8s.io/kustomize/kustomize/v5)

.PHONY: controller-gen
controller-gen: $(LOCALBIN) ## Download controller-gen locally if necessary.
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION),sigs.k8s.io/controller-tools)
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION),sigs.k8s.io/controller-tools)

.PHONY: envtest
envtest: $(LOCALBIN) ## Download setup-envtest locally if necessary.
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION),sigs.k8s.io/controller-runtime/tools/setup-envtest)
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION),sigs.k8s.io/controller-runtime/tools/setup-envtest)

.PHONY: golangci-lint
golangci-lint: $(LOCALBIN) ## Download golangci-lint locally if necessary.
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,${GOLANGCI_LINT_VERSION},github.com/golangci/golangci-lint/v2)
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,${GOLANGCI_LINT_VERSION},github.com/golangci/golangci-lint/v2)

.PHONY: crd-ref-docs
crd-ref-docs: $(LOCALBIN) ## Download crd-ref-docs locally if necessary.
	$(call go-install-tool,$(CRD_REF_DOCS),github.com/elastic/crd-ref-docs,${CRD_REF_DOCS_VERSION},github.com/elastic/crd-ref-docs)
$(CRD_REF_DOCS): $(LOCALBIN)
	$(call go-install-tool,$(CRD_REF_DOCS),github.com/elastic/crd-ref-docs,${CRD_REF_DOCS_VERSION},github.com/elastic/crd-ref-docs)

.PHONY: mockgen
mockgen: $(LOCALBIN) ## Download mockgen locally if necessary.
	$(call go-install-tool,$(MOCKGEN),go.uber.org/mock/mockgen,$(MOCKGEN_VERSION),go.uber.org/mock)
$(MOCKGEN): $(LOCALBIN)
	$(call go-install-tool,$(MOCKGEN),go.uber.org/mock/mockgen,$(MOCKGEN_VERSION),go.uber.org/mock)

.PHONY: govulncheck
govulncheck: $(LOCALBIN) ## Download govulncheck locally if necessary.
	$(call go-install-tool,$(GOVULNCHECK),golang.org/x/vuln/cmd/govulncheck,$(GOVULNCHECK_VERSION),golang.org/x/vuln)

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary (ideally with version)
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@{ \
set -e; \
tool="$(1)" ;\
package="$(2)" ;\
version="$(3)" ;\
module="$(4)" ;\
if [ -f "$${tool}" ] && \
	go version -m "$${tool}" 2>/dev/null | grep -Eq "^[[:space:]]*path[[:space:]]+$${package}$$" && \
	go version -m "$${tool}" 2>/dev/null | grep -Eq "^[[:space:]]*mod[[:space:]]+$${module}[[:space:]]+$${version}([[:space:]]|$$)" ; then \
	exit 0 ;\
fi ;\
echo "Downloading $${package}@$${version}" ;\
GOBIN=$(LOCALBIN) go install "$${package}@$${version}" ;\
}
endef

.PHONY: benchmark-creator-tracking benchmark-creator-tracking-quick benchmark-creator-tracking-static
BENCHMARK_QUICK ?= false
benchmark-creator-tracking:
	env -u KUBECONFIG -u KIND_CLUSTER_NAME -u CLUSTER_NAME -u BENCHMARK_CLUSTER QUICK="$(BENCHMARK_QUICK)" bash hack/benchmark/run.sh
benchmark-creator-tracking-quick:
	env -u KUBECONFIG -u KIND_CLUSTER_NAME -u CLUSTER_NAME -u BENCHMARK_CLUSTER QUICK=true bash hack/benchmark/run.sh
benchmark-creator-tracking-static:
	bash hack/benchmark/test-runner.sh
