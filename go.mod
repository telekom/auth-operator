module github.com/telekom/auth-operator

go 1.27.3

toolchain go1.27.4

require (
	github.com/evanphx/json-patch/v5 v5.9.11
	github.com/go-logr/logr v1.4.4
	github.com/go-logr/zapr v1.3.0
	github.com/google/go-cmp v0.7.0
	github.com/onsi/ginkgo/v2 v2.35.0
	github.com/onsi/gomega v1.44.0
	github.com/prometheus/client_golang v1.25.0
	github.com/prometheus/client_model v0.6.3
	github.com/spf13/cobra v1.10.2
	github.com/telekom/auth-operator/api v0.0.0
	github.com/telekom/t-caas-go-library v0.1.8
	go.opentelemetry.io/otel v1.48.0
	go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc v1.48.0
	go.opentelemetry.io/otel/sdk v1.48.0
	go.opentelemetry.io/otel/trace v1.48.0
	go.uber.org/zap v1.28.0
	golang.org/x/sync v0.25.0
	golang.org/x/time v0.16.0
	k8s.io/api v0.37.3
	k8s.io/apiextensions-apiserver v0.37.3
	k8s.io/apimachinery v0.37.3
	k8s.io/client-go v0.37.3
	k8s.io/component-helpers v0.37.3
	k8s.io/klog/v2 v2.140.0
	k8s.io/utils v0.0.0-20261023123148-ca04ba58ecab
	sigs.k8s.io/controller-runtime v0.25.3
	sigs.k8s.io/yaml v1.6.0
)

require (
	cel.dev/expr v0.26.0 // indirect
	github.com/Masterminds/semver/v3 v3.5.0 // indirect
	github.com/antlr4-go/antlr/v4 v4.13.1 // indirect
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/blang/semver/v4 v4.0.0 // indirect
	github.com/cenkalti/backoff/v7 v7.0.3 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/davecgh/go-spew v1.1.2-0.20180830191138-d8f796af33cc // indirect
	github.com/emicklei/go-restful/v3 v3.14.0 // indirect
	github.com/evanphx/json-patch v5.9.11+incompatible // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/fsnotify/fsnotify v1.10.1 // indirect
	github.com/fxamacker/cbor/v2 v2.10.0 // indirect
	github.com/gkampitakis/ciinfo v0.3.5 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/go-openapi/jsonpointer v1.0.4 // indirect
	github.com/go-openapi/jsonreference v1.0.3 // indirect
	github.com/go-openapi/swag v0.29.3 // indirect
	github.com/go-openapi/swag/cmdutils v0.29.3 // indirect
	github.com/go-openapi/swag/conv v0.29.3 // indirect
	github.com/go-openapi/swag/fileutils v0.29.3 // indirect
	github.com/go-openapi/swag/jsonutils v0.29.3 // indirect
	github.com/go-openapi/swag/loading v0.29.3 // indirect
	github.com/go-openapi/swag/mangling v0.29.3 // indirect
	github.com/go-openapi/swag/netutils v0.29.3 // indirect
	github.com/go-openapi/swag/pools v0.29.3 // indirect
	github.com/go-openapi/swag/stringutils v0.29.3 // indirect
	github.com/go-openapi/swag/typeutils v0.29.3 // indirect
	github.com/go-openapi/swag/yamlutils v0.29.3 // indirect
	github.com/go-task/slim-sprig/v3 v3.0.0 // indirect
	github.com/goccy/go-yaml v1.19.2 // indirect
	github.com/google/cel-go v0.31.0 // indirect
	github.com/google/gnostic-models v0.7.1 // indirect
	github.com/google/pprof v0.0.0-20261111200114-fac431ef4d26 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/grpc-ecosystem/grpc-gateway/v2 v2.34.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/json-iterator/go v1.1.12 // indirect
	github.com/kylelemons/godebug v1.1.0 // indirect
	github.com/maruel/natural v1.3.1 // indirect
	github.com/modern-go/concurrent v0.0.0-20180306012644-bacd9c7ef1dd // indirect
	github.com/modern-go/reflect2 v1.0.3-0.20250322232337-35a7c28c31ee // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/open-policy-agent/cert-controller v0.16.0 // indirect
	github.com/open-policy-agent/frameworks/constraint v0.0.0-20260622184727-ecf83968643e // indirect
	github.com/pandatix/go-abnf v0.5.5 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/pmezard/go-difflib v1.0.1-0.20181226105442-5d4384ee4fb2 // indirect
	github.com/prometheus/common v0.74.0 // indirect
	github.com/prometheus/procfs v0.23.0 // indirect
	github.com/sergi/go-diff v1.4.5 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
	github.com/tidwall/gjson v1.21.3 // indirect
	github.com/tidwall/pretty v1.3.1 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp v0.73.0 // indirect
	go.opentelemetry.io/otel/exporters/otlp/otlptrace v1.48.0 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/proto/otlp v1.11.1 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.yaml.in/yaml/v2 v2.4.5 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/exp v0.0.0-20261113113407-e3970619a1a4 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/term v0.48.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
	gomodules.xyz/jsonpatch/v2 v2.5.0 // indirect
	google.golang.org/genproto/googleapis/api v0.0.0-20261202194610-22e8acf14972 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261202194610-22e8acf14972 // indirect
	google.golang.org/grpc v1.85.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	gopkg.in/evanphx/json-patch.v4 v4.13.0 // indirect
	gopkg.in/inf.v0 v0.9.1 // indirect
	k8s.io/apiserver v0.37.3 // indirect
	k8s.io/component-base v0.37.3 // indirect
	k8s.io/kube-aggregator v0.37.0 // indirect
	k8s.io/kube-openapi v0.0.0-20260721132016-d427ff9ee9ad // indirect
	k8s.io/streaming v0.37.4 // indirect
	sigs.k8s.io/apiserver-network-proxy/konnectivity-client v0.37.2 // indirect
	sigs.k8s.io/json v0.0.0-20260909141634-11ed52e25bc5 // indirect
	sigs.k8s.io/randfill v1.0.0 // indirect
	sigs.k8s.io/structured-merge-diff/v6 v6.4.2 // indirect
)

// Keep the complete transitive build/test graph on current releases even
// when upstream modules (google.golang.org/grpc, k8s.io/apiserver,
// open-policy-agent/cert-controller, spf13/cobra, golang.org/x/tools,
// google/pprof, etc.) still declare older minimum versions in their own
// go.mod. None of these packages are imported by this module directly
// (verified with `go mod why`); the replace directives only raise the
// resolved version, they do not change which code is compiled.
replace cloud.google.com/go/auth => cloud.google.com/go/auth v0.23.0

replace github.com/Azure/go-ansiterm => github.com/Azure/go-ansiterm v0.0.0-20250102033503-faa5f7b0171c

replace github.com/GoogleCloudPlatform/opentelemetry-operations-go/detectors/gcp => github.com/GoogleCloudPlatform/opentelemetry-operations-go/detectors/gcp v1.35.0

replace github.com/cpuguy83/go-md2man/v2 => github.com/cpuguy83/go-md2man/v2 v2.0.7

replace github.com/gkampitakis/go-snaps => github.com/gkampitakis/go-snaps v0.5.23

replace github.com/go-openapi/analysis => github.com/go-openapi/analysis v0.26.0

replace github.com/go-openapi/runtime/server-middleware => github.com/go-openapi/runtime/server-middleware v0.33.0

replace github.com/go-openapi/validate => github.com/go-openapi/validate v0.26.3

replace github.com/googleapis/enterprise-certificate-proxy => github.com/googleapis/enterprise-certificate-proxy v0.3.20

replace github.com/googleapis/gax-go/v2 => github.com/googleapis/gax-go/v2 v2.23.0

replace github.com/ianlancetaylor/demangle => github.com/ianlancetaylor/demangle v0.0.0-20260724033716-83e58baca724

replace github.com/klauspost/compress => github.com/klauspost/compress v1.19.2

replace github.com/lestrrat-go/dsig => github.com/lestrrat-go/dsig v1.3.0

replace github.com/lestrrat-go/httprc/v3 => github.com/lestrrat-go/httprc/v3 v3.0.6

replace github.com/lestrrat-go/jwx/v3 => github.com/lestrrat-go/jwx/v3 v3.2.0

replace github.com/mailru/easyjson => github.com/mailru/easyjson v0.9.2

replace github.com/moby/term => github.com/moby/term v0.5.2

replace github.com/oklog/ulid/v2 => github.com/oklog/ulid/v2 v2.1.2

replace github.com/open-policy-agent/frameworks/constraint => github.com/open-policy-agent/frameworks/constraint v0.0.0-20260810200531-6ae9460de097

replace github.com/open-policy-agent/opa => github.com/open-policy-agent/opa v1.19.0

replace github.com/pquerna/cachecontrol => github.com/pquerna/cachecontrol v0.2.0

replace github.com/rogpeppe/go-internal => github.com/rogpeppe/go-internal v1.16.0

replace github.com/spiffe/go-spiffe/v2 => github.com/spiffe/go-spiffe/v2 v2.8.1

replace github.com/stoewer/go-strcase => github.com/stoewer/go-strcase v1.3.1

replace github.com/vektah/gqlparser/v2 => github.com/vektah/gqlparser/v2 v2.5.36

replace github.com/yuin/goldmark => github.com/yuin/goldmark v1.8.5

replace go.etcd.io/bbolt => go.etcd.io/bbolt v1.5.0

replace go.etcd.io/etcd/api/v3 => go.etcd.io/etcd/api/v3 v3.7.1

replace go.etcd.io/etcd/client/pkg/v3 => go.etcd.io/etcd/client/pkg/v3 v3.7.1

replace go.etcd.io/etcd/client/v3 => go.etcd.io/etcd/client/v3 v3.7.1

replace go.etcd.io/etcd/pkg/v3 => go.etcd.io/etcd/pkg/v3 v3.7.1

replace go.etcd.io/etcd/server/v3 => go.etcd.io/etcd/server/v3 v3.7.1

replace go.etcd.io/raft/v3 => go.etcd.io/raft/v3 v3.7.0

replace go.opentelemetry.io/contrib/detectors/gcp => go.opentelemetry.io/contrib/detectors/gcp v1.45.0

replace golang.org/x/crypto => golang.org/x/crypto v0.55.0

replace golang.org/x/telemetry => golang.org/x/telemetry v0.0.0-20260811152509-e6eedab7cb3e

replace k8s.io/gengo/v2 => k8s.io/gengo/v2 v2.0.0-20260408192533-25e2208e0dc3

replace k8s.io/kube-aggregator => k8s.io/kube-aggregator v0.37.0

replace github.com/telekom/auth-operator/api => ./api
