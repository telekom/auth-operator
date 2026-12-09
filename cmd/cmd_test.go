/*
Copyright © 2026 Deutsche Telekom AG.
*/

// NOTE: These tests access package-level cobra command singletons (rootCmd,
// controllerCmd, webhookCmd) and the global flag.CommandLine. They are NOT
// safe for t.Parallel().
package cmd

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	fakediscovery "k8s.io/client-go/discovery/fake"
	clienttesting "k8s.io/client-go/testing"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
)

func TestSensitivePattern(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected bool
	}{
		{"token", "auth-token", true},
		{"secret", "client-secret", true},
		{"password", "db-password", true},
		{"passphrase", "ssh-passphrase", true},
		{"key", "api-key", true},
		{"auth", "oauth-redirect", true},
		{"credential", "credential-file", true},
		{"private", "private-key", true},
		{"cert", "tls-cert", true},
		{"bearer", "bearer-token", true},
		{"apikey", "apikey", true},
		{"api-key", "api-key", true},
		{"client-id", "client-id", true},
		{"client_id", "client_id", true},
		{"case insensitive", "AUTH-TOKEN", true},
		{"safe flag", "namespace", false},
		{"safe flag port", "port", false},
		{"safe flag verbosity", "verbosity", false},
		{"safe flag metrics-addr", "metrics-bind-address", false},
		{"safe flag leader-elect", "leader-elect", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sensitivePattern.MatchString(tt.input)
			if got != tt.expected {
				t.Errorf("sensitivePattern.MatchString(%q) = %v, want %v", tt.input, got, tt.expected)
			}
		})
	}
}

const redactedValue = "[REDACTED]"

func TestRedactSensitiveFlags(t *testing.T) {
	// Register test flags using the global flag.CommandLine singleton.
	// We use unique names to avoid panics from duplicate registration if tests
	// are run multiple times in the same process (e.g. via -count=N).
	// flag.CommandLine does not support un-registering, so these persist.
	if flag.Lookup("test-secret-redact") == nil {
		flag.String("test-secret-redact", "my-sensitive-value", "test flag for redaction")
	}
	if flag.Lookup("test-namespace-redact") == nil {
		flag.String("test-namespace-redact", "default", "test flag for non-redaction")
	}
	if err := flag.Set("test-secret-redact", "my-sensitive-value"); err != nil {
		t.Fatalf("failed to set test-secret-redact: %v", err)
	}
	if err := flag.Set("test-namespace-redact", "default"); err != nil {
		t.Fatalf("failed to set test-namespace-redact: %v", err)
	}

	result := redactSensitiveFlags()

	if val, ok := result["test-secret-redact"]; !ok {
		t.Error("expected test-secret-redact in result")
	} else if val != redactedValue {
		t.Errorf("expected %s for test-secret-redact, got %q", redactedValue, val)
	}

	if val, ok := result["test-namespace-redact"]; !ok {
		t.Error("expected test-namespace-redact in result")
	} else if val == redactedValue {
		t.Error("test-namespace-redact should not be redacted")
	} else if val != "default" {
		t.Errorf("expected %q for test-namespace-redact, got %q", "default", val)
	}
}

func TestInitScheme(t *testing.T) {
	// initScheme populates the package-level scheme variable
	initScheme()

	if scheme == nil {
		t.Fatal("scheme should not be nil after initScheme()")
	}

	// Verify core types are registered
	knownTypes := scheme.AllKnownTypes()
	if len(knownTypes) == 0 {
		t.Fatal("scheme should have known types registered")
	}
}

func TestControllerCmdFlagValidation(t *testing.T) {
	tests := []struct {
		name        string
		flags       map[string]int
		expectError bool
	}{
		{"all positive", map[string]int{"--binddefinition-concurrency": 5, "--roledefinition-concurrency": 5, "--webhookauthorizer-concurrency": 5}, false},
		{"all zero (disabled)", map[string]int{"--binddefinition-concurrency": 0, "--roledefinition-concurrency": 0, "--webhookauthorizer-concurrency": 0}, false},
		{"bd zero others positive", map[string]int{"--binddefinition-concurrency": 0, "--roledefinition-concurrency": 5, "--webhookauthorizer-concurrency": 5}, false},
		{"bd positive others zero", map[string]int{"--binddefinition-concurrency": 5, "--roledefinition-concurrency": 0, "--webhookauthorizer-concurrency": 0}, false},
		{"bd negative", map[string]int{"--binddefinition-concurrency": -1, "--roledefinition-concurrency": 5, "--webhookauthorizer-concurrency": 5}, true},
		{"rd negative", map[string]int{"--binddefinition-concurrency": 5, "--roledefinition-concurrency": -1, "--webhookauthorizer-concurrency": 5}, true},
		{"wa negative", map[string]int{"--binddefinition-concurrency": 5, "--roledefinition-concurrency": 5, "--webhookauthorizer-concurrency": -1}, true},
		{"all negative", map[string]int{"--binddefinition-concurrency": -1, "--roledefinition-concurrency": -1, "--webhookauthorizer-concurrency": -1}, true},
		{"rbacpolicy positive", map[string]int{"--rbacpolicy-concurrency": 5}, false},
		{"rbacpolicy negative", map[string]int{"--rbacpolicy-concurrency": -1}, true},
		{"restrictedbinddefinition positive", map[string]int{"--restrictedbinddefinition-concurrency": 5}, false},
		{"restrictedbinddefinition negative", map[string]int{"--restrictedbinddefinition-concurrency": -1}, true},
		{"restrictedroledefinition positive", map[string]int{"--restrictedroledefinition-concurrency": 5}, false},
		{"restrictedroledefinition negative", map[string]int{"--restrictedroledefinition-concurrency": -1}, true},
		{"namespacestatus zero (disabled)", map[string]int{"--namespacestatus-concurrency": 0}, false},
		{"namespacestatus negative", map[string]int{"--namespacestatus-concurrency": -1}, true},
		{"all six flags positive", map[string]int{
			"--binddefinition-concurrency":           5,
			"--roledefinition-concurrency":           5,
			"--webhookauthorizer-concurrency":        1,
			"--rbacpolicy-concurrency":               5,
			"--restrictedbinddefinition-concurrency": 5,
			"--restrictedroledefinition-concurrency": 5,
		}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateConcurrency(tt.flags)
			if (err != nil) != tt.expectError {
				t.Errorf("validateConcurrency(%v): expected error=%v, got %v",
					tt.flags, tt.expectError, err)
			}
		})
	}
}

func TestValidateTrackerIntervals(t *testing.T) {
	tests := []struct {
		name           string
		syncInterval   time.Duration
		resyncInterval time.Duration
		expectError    bool
	}{
		{"both positive (ok)", 5 * time.Minute, 15 * time.Minute, false},
		{"zero sync uses internal default (ok)", 0, 15 * time.Minute, false},
		{"zero resync uses internal default (ok)", 5 * time.Minute, 0, false},
		{"both zero use internal defaults (ok)", 0, 0, false},
		{"negative sync interval (error)", -1 * time.Second, 15 * time.Minute, true},
		{"negative resync interval (error)", 5 * time.Minute, -1 * time.Second, true},
		{"both negative (error)", -5 * time.Minute, -15 * time.Minute, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateTrackerIntervals(tt.syncInterval, tt.resyncInterval)
			if (err != nil) != tt.expectError {
				t.Errorf("validateTrackerIntervals(%v, %v): expected error=%v, got %v",
					tt.syncInterval, tt.resyncInterval, tt.expectError, err)
			}
		})
	}
}

func TestValidateEmergencyNamespaceTenant(t *testing.T) {
	for tenant, valid := range map[string]bool{
		"": true, "team-a": true, "Team_a.1": true,
		"team a": false, "-team": false, "team/a": false, strings.Repeat("a", 64): false,
	} {
		if err := validateEmergencyNamespaceTenant(tenant); (err == nil) != valid {
			t.Errorf("validateEmergencyNamespaceTenant(%q) = %v, want valid=%v", tenant, err, valid)
		}
	}
}

func TestPodDeletionGuardConfigValidate(t *testing.T) {
	valid := podDeletionGuardConfig{Enabled: true, Namespace: "kube-system", Name: "target", NodeKey: "node", UserKey: "user"}
	tests := []struct {
		name    string
		mutate  func(*podDeletionGuardConfig)
		wantErr bool
	}{
		{name: "valid", mutate: func(*podDeletionGuardConfig) {}},
		{name: "disabled skips validation", mutate: func(c *podDeletionGuardConfig) { *c = podDeletionGuardConfig{} }},
		{name: "missing name", mutate: func(c *podDeletionGuardConfig) { c.Name = "" }, wantErr: true},
		{name: "invalid namespace", mutate: func(c *podDeletionGuardConfig) { c.Namespace = "Kube_System" }, wantErr: true},
		{name: "invalid key", mutate: func(c *podDeletionGuardConfig) { c.NodeKey = "a/b" }, wantErr: true},
		{name: "same keys", mutate: func(c *podDeletionGuardConfig) { c.UserKey = "node" }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := valid
			tt.mutate(&c)
			if err := c.validate(); (err != nil) != tt.wantErr {
				t.Fatalf("validate() = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// TestPodDeletionGuardConfigCases checks the cases the chart test renders
// (chart/auth-operator/testdata/pod-deletion-guard-config-cases.json): the
// chart must render exactly the configurations validate() accepts.
func TestPodDeletionGuardConfigCases(t *testing.T) {
	raw, err := os.ReadFile("../chart/auth-operator/testdata/pod-deletion-guard-config-cases.json")
	if err != nil {
		t.Fatalf("read cases: %v", err)
	}
	var cases []struct {
		Name      string  `json:"name"`
		Namespace *string `json:"namespace"`
		ConfigMap *string `json:"configMap"`
		NodeKey   *string `json:"nodeKey"`
		UserKey   *string `json:"userKey"`
		Valid     bool    `json:"valid"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("parse cases: %v", err)
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			// The chart's defaults.
			cfg := podDeletionGuardConfig{Enabled: true, Namespace: "kube-system", Name: "target", NodeKey: "node", UserKey: "user"}
			for field, value := range map[*string]*string{&cfg.Namespace: c.Namespace, &cfg.Name: c.ConfigMap, &cfg.NodeKey: c.NodeKey, &cfg.UserKey: c.UserKey} {
				if value != nil {
					*field = *value
				}
			}
			if err := cfg.validate(); (err == nil) != c.Valid {
				t.Fatalf("validate() = %v, want valid=%v", err, c.Valid)
			}
		})
	}
}

func TestValidateRateLimitFlags(t *testing.T) {
	tests := []struct {
		name        string
		limit       float64
		burst       int
		expectError bool
	}{
		{"disabled (zero limit)", 0, 0, false},
		{"valid limit and burst", 100, 200, false},
		{"fractional limit", 0.5, 1, false},
		{"negative limit", -1, 200, true},
		{"zero burst with positive limit", 100, 0, true},
		{"negative burst with positive limit", 100, -1, true},
		{"zero limit ignores burst", 0, -1, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateRateLimitFlags(tt.limit, tt.burst)
			if (err != nil) != tt.expectError {
				t.Errorf("validateRateLimitFlags(%v, %d): expected error=%v, got %v",
					tt.limit, tt.burst, tt.expectError, err)
			}
		})
	}
}

func TestValidateAuthorizeConfig(t *testing.T) {
	tests := []struct {
		name        string
		limit       float64
		burst       int
		tokenFile   string
		expectError bool
	}{
		{"disabled without token", 0, 0, "", false},
		{"token without rate limit", 0, 0, "/var/run/token", false},
		{"rate limit with token", 100, 200, "/var/run/token", false},
		{"rate limit without token", 100, 200, "", true},
		{"invalid burst with token", 100, 0, "/var/run/token", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateAuthorizeConfig(tt.limit, tt.burst, tt.tokenFile)
			if (err != nil) != tt.expectError {
				t.Errorf("validateAuthorizeConfig(%v, %d, %q): expected error=%v, got %v",
					tt.limit, tt.burst, tt.tokenFile, tt.expectError, err)
			}
		})
	}
}

func TestLoadAuthorizeAuthToken(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("shared-token\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	emptyFile := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyFile, []byte("  \n"), 0o600); err != nil {
		t.Fatalf("write empty token file: %v", err)
	}

	tests := []struct {
		name        string
		path        string
		want        string
		expectError bool
	}{
		{"disabled", "", "", false},
		{"trims token file", tokenFile, "shared-token", false},
		{"empty token file", emptyFile, "", true},
		{"missing token file", filepath.Join(dir, "missing"), "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := loadAuthorizeAuthToken(tt.path)
			if (err != nil) != tt.expectError {
				t.Fatalf("loadAuthorizeAuthToken(%q): expected error=%v, got %v", tt.path, tt.expectError, err)
			}
			if got != tt.want {
				t.Errorf("loadAuthorizeAuthToken(%q) = %q, want %q", tt.path, got, tt.want)
			}
		})
	}
}

func TestRootCommandStructure(t *testing.T) {
	// Verify rootCmd has expected subcommands
	subcommands := rootCmd.Commands()

	commandNames := make(map[string]bool)
	for _, cmd := range subcommands {
		commandNames[cmd.Use] = true
	}

	if !commandNames["controller"] {
		t.Error("rootCmd should have 'controller' subcommand")
	}
	if !commandNames["webhook"] {
		t.Error("rootCmd should have 'webhook' subcommand")
	}
}

func TestControllerCmdFlags(t *testing.T) {
	flags := controllerCmd.Flags()

	expectedFlags := []string{
		"leader-elect",
		"binddefinition-concurrency",
		"roledefinition-concurrency",
		"webhookauthorizer-concurrency",
		"rbacpolicy-concurrency",
		"restrictedbinddefinition-concurrency",
		"restrictedroledefinition-concurrency",
		"namespacestatus-concurrency",
		"cache-sync-timeout",
		"graceful-shutdown-timeout",
		"wait-for-crds",
		"tracker-sync-interval",
		"tracker-resync-interval",
	}

	for _, name := range expectedFlags {
		f := flags.Lookup(name)
		if f == nil {
			t.Errorf("expected flag %q not found on controller command", name)
		}
	}
}

func TestTrackerIntervalFlagDefaults(t *testing.T) {
	flags := controllerCmd.Flags()

	syncFlag := flags.Lookup("tracker-sync-interval")
	if syncFlag == nil {
		t.Fatal("flag tracker-sync-interval not found on controller command")
	}
	if syncFlag.DefValue != "5m0s" {
		t.Errorf("tracker-sync-interval default = %q, want %q", syncFlag.DefValue, "5m0s")
	}

	resyncFlag := flags.Lookup("tracker-resync-interval")
	if resyncFlag == nil {
		t.Fatal("flag tracker-resync-interval not found on controller command")
	}
	if resyncFlag.DefValue != "15m0s" {
		t.Errorf("tracker-resync-interval default = %q, want %q", resyncFlag.DefValue, "15m0s")
	}
}

func TestWebhookCmdFlags(t *testing.T) {
	flags := webhookCmd.Flags()

	expectedFlags := []string{
		"port",
		"enable-http2",
		"certs-dir",
		"disable-cert-rotation",
		"cert-rotation-dns-name",
		"cert-rotation-secret-name",
		"cert-rotation-mutating-webhook",
		"cert-rotation-validating-webhook",
		"tdg-migration",
		"capi-operator-update-bypass",
		"strict-sa-namespace-ownership",
		"emergency-namespace-tenant",
		"emergency-namespace-cross-tenant",
		"authorize-rate-limit",
		"authorize-rate-burst",
		"authorize-auth-token-file",
		"allow-unauthenticated-authorize",
		"binddefinition-namespace-selector-label-group",
	}

	for _, name := range expectedFlags {
		f := flags.Lookup(name)
		if f == nil {
			t.Errorf("expected flag %q not found on webhook command", name)
		}
	}
}

func TestRootCmdPersistentFlags(t *testing.T) {
	flags := rootCmd.PersistentFlags()

	expectedFlags := []string{
		"namespace",
		"verbosity",
		"log-format",
		"log-level",
		"health-probe-bind-address",
		"metrics-bind-address",
		"metrics-secure",
	}

	for _, name := range expectedFlags {
		f := flags.Lookup(name)
		if f == nil {
			t.Errorf("expected persistent flag %q not found on root command", name)
		}
	}

	if flags.ShorthandLookup("v") == nil {
		t.Error("expected -v shorthand for --verbosity on root command")
	}

	// Verify metrics-secure defaults to false.
	f := flags.Lookup("metrics-secure")
	if f != nil && f.DefValue != "false" {
		t.Errorf("flag %q default = %q, want %q", "metrics-secure", f.DefValue, "false")
	}
}

func TestFlagDefaults(t *testing.T) {
	tests := []struct {
		cmd      string
		flag     string
		expected string
	}{
		{"controller", "binddefinition-concurrency", "5"},
		{"controller", "roledefinition-concurrency", "5"},
		{"controller", "webhookauthorizer-concurrency", "1"},
		{"controller", "rbacpolicy-concurrency", "5"},
		{"controller", "restrictedbinddefinition-concurrency", "5"},
		{"controller", "restrictedroledefinition-concurrency", "5"},
		{"controller", "namespacestatus-concurrency", "1"},
		{"controller", "leader-elect", "true"},
		{"controller", "wait-for-crds", "true"},
		{"controller", "cache-sync-timeout", "2m0s"},
		{"controller", "graceful-shutdown-timeout", "30s"},
		{"controller", "tracker-sync-interval", "5m0s"},
		{"controller", "tracker-resync-interval", "15m0s"},
		{"controller", "webhookauthorizer-concurrency", "1"},
		{"webhook", "port", "9443"},
		{"webhook", "enable-http2", "false"},
		{"webhook", "disable-cert-rotation", "false"},
		{"webhook", "tdg-migration", "false"},
		{"webhook", "capi-operator-update-bypass", "false"},
		{"webhook", "strict-sa-namespace-ownership", "true"},
		{"webhook", "emergency-namespace-tenant", ""},
		{"webhook", "emergency-namespace-cross-tenant", "false"},
		{"webhook", "authorize-rate-limit", "0"},
		{"webhook", "authorize-rate-burst", "200"},
		{"webhook", "authorize-auth-token-file", ""},
		{"webhook", "allow-unauthenticated-authorize", "false"},
		{"webhook", "disable-authorize-request-checks", "false"},
		{"webhook", "webhook-tls-go-defaults", "false"},
		{"webhook", "binddefinition-namespace-selector-label-group", "[t-caas.telekom.com]"},
		// cert-controller's defaults, unchanged from before the flags existed.
		{"webhook", "webhook-ca-validity", "87600h0m0s"},
		{"webhook", "webhook-cert-validity", "8760h0m0s"},
		{"webhook", "webhook-cert-renew-before", "2160h0m0s"},
		{"webhook", "webhook-cert-check-interval", "12h0m0s"},
	}

	for _, tt := range tests {
		t.Run(tt.cmd+"/"+tt.flag, func(t *testing.T) {
			var cmd *cobra.Command
			switch tt.cmd {
			case "controller":
				cmd = controllerCmd
			case "webhook":
				cmd = webhookCmd
			default:
				t.Fatalf("unknown command %q", tt.cmd)
				return
			}
			pf := cmd.Flags().Lookup(tt.flag)
			if pf == nil {
				t.Fatalf("flag %q not found on %s command", tt.flag, tt.cmd)
			}
			if pf.DefValue != tt.expected {
				t.Errorf("flag %q default = %q, want %q", tt.flag, pf.DefValue, tt.expected)
			}
		})
	}
}

// TestWebhookCmdRejectsInvalidCertLifetimes checks that the webhook command
// fails before creating the manager when the cert rotator lifetimes are
// inconsistent.
func TestWebhookCmdRejectsInvalidCertLifetimes(t *testing.T) {
	flags := webhookCmd.Flags()
	for name, value := range map[string]string{
		"cert-rotation-secret-name": "auth-operator-webhook-certs",
		"cert-rotation-dns-name":    "auth-operator-webhook-service.ns.svc",
		"certs-dir":                 t.TempDir(),
		// Below the default 90-day renew-before.
		"webhook-cert-validity": "720h",
	} {
		def := flags.Lookup(name).DefValue
		if err := flags.Set(name, value); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = flags.Set(name, def) })
	}
	oldNamespace := namespace
	namespace = "ns"
	t.Cleanup(func() { namespace = oldNamespace })

	err := webhookCmd.RunE(webhookCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "renew before 2160h0m0s must be less than certificate validity 720h0m0s") {
		t.Fatalf("RunE() error = %v, want the cert rotation Validate error", err)
	}
}

func TestWebhookTLSOpts(t *testing.T) {
	if opts := webhookTLSOpts(true); len(opts) != 0 {
		t.Fatalf("expected no TLS options with Go defaults, got %d", len(opts))
	}

	cfg := &tls.Config{}
	for _, opt := range webhookTLSOpts(false) {
		opt(cfg)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x, want TLS 1.2", cfg.MinVersion)
	}
	if len(cfg.CipherSuites) == 0 {
		t.Fatal("expected pinned cipher suites")
	}
	for _, id := range cfg.CipherSuites {
		name := tls.CipherSuiteName(id)
		aead := strings.Contains(name, "_GCM_") || strings.Contains(name, "CHACHA20_POLY1305")
		if !strings.HasPrefix(name, "TLS_ECDHE_") || !aead {
			t.Errorf("cipher suite %s is not ECDHE with AES-GCM or ChaCha20-Poly1305", name)
		}
	}
}

func fakeDiscoveryWith(groupVersionPresent bool, kinds ...string) *fakediscovery.FakeDiscovery {
	fake := &fakediscovery.FakeDiscovery{Fake: &clienttesting.Fake{}}
	if groupVersionPresent {
		list := &metav1.APIResourceList{GroupVersion: authorizationv1alpha1.GroupVersion.String()}
		for _, kind := range kinds {
			list.APIResources = append(list.APIResources, metav1.APIResource{Kind: kind})
		}
		fake.Resources = []*metav1.APIResourceList{list}
	}
	return fake
}

func TestRestrictedBindingAPIsInstalled(t *testing.T) {
	failing := fakeDiscoveryWith(true)
	failing.PrependReactor("*", "*", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("discovery unavailable")
	})

	tests := []struct {
		name      string
		discovery *fakediscovery.FakeDiscovery
		want      bool
		wantErr   bool
	}{
		// The restricted controllers may be disabled while the CRDs are installed.
		{name: "both CRDs installed", discovery: fakeDiscoveryWith(true, "BindDefinition", "RBACPolicy", "RestrictedBindDefinition"), want: true},
		{name: "RestrictedBindDefinition CRD missing", discovery: fakeDiscoveryWith(true, "BindDefinition", "RBACPolicy")},
		{name: "API group not served", discovery: fakeDiscoveryWith(false)},
		{name: "discovery error", discovery: failing, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := restrictedBindingAPIsInstalled(tt.discovery)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("installed = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRestartWhenRestrictedAPIsAppear(t *testing.T) {
	t.Run("restarts once the APIs are served", func(t *testing.T) {
		installed := fakeDiscoveryWith(true, "RBACPolicy", "RestrictedBindDefinition")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := restartWhenRestrictedAPIsAppear(installed, time.Millisecond)(ctx); !errors.Is(err, errRestrictedAPIsAppeared) {
			t.Fatalf("err = %v, want %v", err, errRestrictedAPIsAppeared)
		}
	})
	t.Run("keeps running while the APIs are missing", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		if err := restartWhenRestrictedAPIsAppear(fakeDiscoveryWith(false), time.Millisecond)(ctx); err != nil {
			t.Fatalf("err = %v, want nil after the context ends", err)
		}
	})
}
