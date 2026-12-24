# Contributing to Auth Operator

Thank you for your interest in contributing to the Auth Operator! This document provides guidelines and contribution requirements.

## Code of Conduct

This project adheres to the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code.

## Contribution Requirements

### 1. Coding Standards

- **Go**: Use standard Go formatting (gofmt/goimports) and follow Go idioms
- Use standard library constants (e.g., `http.MethodGet` instead of string literals)
- See [.golangci.yml](.golangci.yml) for Go linting rules

### 2. Testing Policy (Required)

All new features and significant changes **must include automated tests**:

- Add `*_test.go` files colocated with source code
- Cover success cases, error cases, and edge cases
- Aim for >70% code coverage for new code
- Run `make test` before opening PRs

If testing is impractical, document why in the PR description.

### 3. Documentation Updates (Required)

Documentation must be updated for every user-facing change:

- **API changes**: Update docs in `docs/api-reference/`
- **CRD changes**: Run `make docs` to regenerate API reference
- **Configuration**: Update relevant documentation
- **Helm charts**: Update chart README and inline values comments

### 4. Quality Standards

- Maintain or improve test coverage (monitored via CI)
- Run linters locally: `make lint`
- Fix all linter errors before submitting

### 5. Security and Privacy

- Never commit secrets, credentials, or PII
- Report security issues privately per [SECURITY.md](.github/SECURITY.md)
- Consider security implications in PR descriptions

## Workflow

### Dependency Updates

Dependabot tracks direct and indirect Go modules, root Dockerfile base images,
workflow actions, every local composite action, and the Helm chart in
`.github/dependabot.yml`. The operator's own deployment image placeholders are
release inputs, not third-party dependencies.

The `CI Gate` workflow merges a Dependabot PR once every other check on it has
passed, then dispatches the main-branch workflows a merge would normally start.
Semver-major updates other than GitHub Actions wait for a maintainer.

GitHub Dependabot is the only dependency updater. Tool versions, workflow inputs
and images embedded in source are outside its supported manifest formats and
require manual review. The weekly **Check Tool Updates** workflow provides an
issue-only signal for selected tools, not complete automatic update coverage.
The untagged OPA constraint submodule may need a manual Go-proxy pseudo-version
update when Dependabot selects an unrelated parent-module release.

Independent checksums require coordinated integrity review. yq updates require
the matching Linux/amd64 `YQ_LINUX_AMD64_SHA256`; Kyverno updates require the
tested app/chart pair, chart archive URL and SHA-256, and the installer allowlist
to change together. Never approve or merge an incomplete integrity update.
The beta Kubernetes 1.34.3 image is an intentional v1beta1 compatibility fixture,
not an upgrade target. Envtest assets use their own controller-tools
`envtest-v*` releases independently of kind node releases. Self image/chart
versions and `controller:latest` placeholders are release-owned, not third-party
dependencies. Cryptographic checksums and trust material are not auto-replaced.
The Dockerfile's literal `golang` builder tag and digest are Dependabot-owned.
The tag must match go.mod's toolchain (or go) directive, which CI Lint enforces,
so Go releases arrive in their own `golang-builder` group and need a coordinated
go.mod update. Tilt's delve `@latest` is a
floating developer install, not a pinned version tracked by this configuration.
Kind node versions must exist as published Docker `kindest/node` images, not just Kubernetes
release tags, because a Kubernetes release does not guarantee a kind image.
Tag-only kind version variables must stay tag-only (they also feed envtest
fallbacks); keep existing image digests synchronized without appending digests
to tag-only values. The kubectl pin still follows Kubernetes releases.

The CRD types in `api/` are the separate Go module
`github.com/telekom/auth-operator/api`. Dependabot only updates the root module:
`api/go.mod` declares the minimum versions the types need and is maintained by
hand. Raise them deliberately, then run `go -C api mod tidy && go mod tidy`; CI
fails when either module is not tidy.

Security findings are advisory: scanner failures produce warning annotations
and the trusted default-branch reporter updates one bot comment per current PR
head. The reporter reads checks through GitHub APIs without executing PR code
or downloading PR artifacts. Build, tests, lint, REUSE and license audit remain
blocking; a successful scanner job alone does not mean a clean scan.

### Releases

Pushing a SemVer tag `vX.Y.Z` on a commit in `main` is the whole release. The
release workflow validates the tag, creates `api/vX.Y.Z` on the same commit
(the version Go resolves for the api module) and publishes; the GitHub release
waits for the api tag. Nothing has to be committed before tagging.

The root `go.mod` keeps `require github.com/telekom/auth-operator/api v0.0.0`
with `replace github.com/telekom/auth-operator/api => ./api`, so builds always
use the checked-out `api/`. The root module is therefore not meant to be
imported by other modules; external consumers use the api module.

### 1. Find or Create an Issue

- Check existing issues to avoid duplicates
- For features, describe the use case, alternatives, and security impact
- Link your PR to the issue when ready

### 2. Develop Your Changes

```bash
# Create a feature branch
git checkout -b feature/your-feature-name

# Make changes following the architecture in README.md
# For CRD changes, regenerate code:
make generate manifests
```

### 3. Test Locally

```bash
# Run tests and linting
make test
make lint

# Run E2E tests (requires kind cluster)
make test-e2e
```

### 4. Update Documentation

- Update relevant docs in `docs/`
- Run `make docs` if CRD changes were made
- Update Helm chart docs if applicable

### 5. Open a Pull Request

- Provide a clear description and link related issues
- Note test coverage and any limitations
- Describe security implications if relevant

### Projections

The `Projections` workflow uses
[githubnext/projections](https://github.com/githubnext/projections) to show what
a PR changes beyond its diff. A second workflow posts the result as one PR
comment with images and links to interactive viewers. It says nothing when no
projection changes. The definitions are in `.github/projections/<id>/`:

| Projection | Shows |
|---|---|
| `api-public-api` | Exported Go API of the `api` module; each change is marked breaking, additive or compatible |
| `api-go-dependencies` | Modules that `api/go.mod` requires. Rule: it never requires the root module |
| `go-dependencies` | Modules that the root `go.mod` requires |
| `helm-chart` | CRDs and rendered chart resources, field by field, with the optional features on |
| `helm-chart-default` | Resources rendered from the chart's default values |
| `workflow-ci`, `workflow-e2e`, `workflow-release` | Jobs, their order and matrices |

A change never fails the check. A broken structural rule or a projection that
cannot be extracted does, and `CI Gate` then blocks the merge.

To run it locally, install the
[Projections CLI](https://github.com/githubnext/projections/blob/main/docs/setup/install.md),
Go and Helm. `--trust` runs code from the checkout, so use it only on code you
have reviewed:

```bash
projections compare --all --trust origin/main...HEAD   # what your branch changes
projections check -p api-go-dependencies --no-render   # rules and their tests
projections view -p helm-chart --trust                 # interactive viewer
```

When you add an optional chart feature, turn it on in
`.github/projections/helm-chart/values.yaml`. When you add a rule, add cases to
`rules.test.yaml` beside it and a `projections check` for it to the workflow.

Dependabot updates Projections. The version is written only in the `uses:`
lines: the workflow reads the CLI version from the comment behind the SHA, so
keep that comment when you edit the line. Changes to
`projections-pull-request.yml` take effect only after they are merged, because
GitHub runs it from `main`.

The comment needs a `Projections` run for the base commit. Dependabot
auto-merges do not start one, so the comment can say that it waits for the base
branch. The job summary of the PR's `Projections` run lists the changes in that
case too.

The comment's images are stored on the `projections-snapshots` branch. Do not
delete it: old comments would lose their images.

## Code Review Requirements

All changes require pull request review before merge:

- ✅ At least one approving review
- ✅ All blocking CI checks passing (tests, linting, builds and licensing); advisory scan reports reviewed
- ✅ Up-to-date with base branch
- ✅ No direct pushes to main branch
- ✅ Stale approvals dismissed on new commits

Inactive issues may receive the `stale` label after 60 days, but are never
automatically closed. Maintainers decide whether an issue is resolved.

Any exceptions must be documented in the PR with justification.

## Development Setup

### Prerequisites

- Go 1.25 or later
- Docker (for building images)
- kubectl (for interacting with Kubernetes clusters)
- kind (for local development with Kubernetes)
- Helm 3.17+ (for Helm chart development)
- make (for build automation)

### Install Dependencies

```bash
# Download Go dependencies
go mod download

# Install development tools
make controller-gen
make golangci-lint
```

### Running Locally

```bash
# Run tests
make test

# Build the binary
make build

# Run the controller locally (requires kubeconfig)
make run-ctrl

# Run the webhook locally
make run-wh
```

### Using Kind for Development

```bash
# Build and deploy to kind cluster
make deploy OVERLAY=dev

# Run e2e tests
make test-e2e
```

## Commit Messages

Follow conventional commit format:

```
type(scope): short description

Longer description if needed.

Fixes #123
```

Types: `feat`, `fix`, `docs`, `style`, `refactor`, `test`, `chore`, `ci`

## AI-Assisted Development

This project provides AI coding guidance via [`.github/copilot-instructions.md`](.github/copilot-instructions.md). These instructions are loaded automatically by GitHub Copilot and compatible AI assistants.

Key project conventions (see `.github/copilot-instructions.md` and the documentation above) include:

- **Import alias patterns** (e.g., `authorizationv1alpha1` for API types)
- **Error wrapping** with `fmt.Errorf("context: %w", err)`
- **Testing patterns**: envtest, Ginkgo/Gomega, table-driven tests
- **REUSE compliance**: ensure SPDX headers or REUSE.toml annotations cover new files
- **Helm chart conventions**: CRD sync with `make helm`, chart linting

When using AI tools, ensure generated code follows these conventions. Review the instructions file before your first contribution.

## Questions or Help

Open an issue or discussion with context. See [SECURITY.md](.github/SECURITY.md) for reporting security vulnerabilities.

Thank you for contributing! 🎉
