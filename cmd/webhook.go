/*
Copyright © 2026 Deutsche Telekom AG.
*/
package cmd

import (
	"context"
	"crypto/tls"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	authorizationwebhook "github.com/telekom/auth-operator/internal/webhook/authorization"
	webhookv1alpha1 "github.com/telekom/auth-operator/internal/webhook/authorization/v1alpha1"
	"github.com/telekom/auth-operator/pkg/indexer"
	"github.com/telekom/auth-operator/pkg/system"
	"github.com/telekom/auth-operator/pkg/tracing"
	"github.com/telekom/t-caas-go-library/pkg/certrotation"

	"github.com/spf13/cobra"
	"golang.org/x/time/rate"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/discovery"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"
)

var (
	webhookPort                                int
	webhookCertsDir                            string
	enableHTTP2                                bool
	disableCertRotation                        bool
	certRotationDNSName                        string
	certRotationSecretName                     string
	certRotationValidatingWebhooks             []string
	certRotationMutatingWebhooks               []string
	webhookCAValidity                          time.Duration
	webhookCertValidity                        time.Duration
	webhookCertRenewBefore                     time.Duration
	webhookCertCheckInterval                   time.Duration
	enableTDGMigration                         bool
	enableCAPIOperatorUpdateBypass             bool
	strictSANamespaceOwnership                 bool
	emergencyNamespaceScope                    authorizationwebhook.EmergencyNamespaceScope
	authorizeRateLimit                         float64
	authorizeRateBurst                         int
	authorizeAuthTokenFile                     string
	allowUnauthenticatedAuthorize              bool
	disableAuthorizeRequestChecks              bool
	webhookTLSGoDefaults                       bool
	webhookLeaderElect                         bool
	bindDefinitionNamespaceSelectorLabelGroups []string
	namespaceDeletionProtection                bool
	protectedNamespaces                        []string
	podDeletionGuard                           podDeletionGuardConfig
)

// podDeletionGuardConfig configures the optional node-scoped pod deletion guard.
type podDeletionGuardConfig struct {
	Enabled   bool
	Namespace string
	Name      string
	NodeKey   string
	UserKey   string
}

// webhookCmd represents the webhook command.
var webhookCmd = &cobra.Command{
	Use:   "webhook",
	Short: "Run the auth-operator webhook server",
	Long: `Run the auth-operator webhook server which handles admission requests
for RoleDefinition and BindDefinition custom resources, as well as namespace
mutation and validation webhooks.

The webhook server validates and mutates resources during admission,
ensuring authorization policies are enforced at creation time.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		setupLog.Info("starting webhook server",
			"port", webhookPort,
			"certsDir", webhookCertsDir,
			"enableHTTP2", enableHTTP2,
			"disableCertRotation", disableCertRotation,
			"namespace", namespace,
			"bindDefinitionNamespaceSelectorLabelGroups", bindDefinitionNamespaceSelectorLabelGroups,
		)
		if err := validateEmergencyNamespaceTenant(emergencyNamespaceScope.Tenant); err != nil {
			return err
		}
		certRotation := certRotationConfig()
		if err := certRotation.Validate(); err != nil {
			return fmt.Errorf("invalid webhook cert rotation flags: %w", err)
		}
		ctx, cancel := context.WithCancel(ctrl.SetupSignalHandler())
		defer cancel()

		// Initialize tracing
		tracingProvider, err := tracing.Setup(ctx, tracingConfig(), system.Version)
		if err != nil {
			return fmt.Errorf("unable to setup tracing: %w", err)
		}
		defer func() {
			if shutdownErr := tracingProvider.Shutdown(ctx); shutdownErr != nil {
				setupLog.Error(shutdownErr, "error shutting down tracing provider")
			}
		}()
		if tracingEnabled {
			setupLog.Info("tracing enabled",
				"endpoint", tracingEndpoint,
				"samplingRate", tracingSamplingRate)
		}

		disableHTTP2 := func(c *tls.Config) {
			setupLog.Info("disabling http/2")
			c.NextProtos = []string{"http/1.1"}
		}

		tlsOpts := webhookTLSOpts(webhookTLSGoDefaults)
		if !enableHTTP2 {
			tlsOpts = append(tlsOpts, disableHTTP2)
		}

		webhookServer := webhook.NewServer(webhook.Options{
			Port:    webhookPort,
			CertDir: webhookCertsDir,
			TLSOpts: tlsOpts,
		})

		cfg, err := ctrl.GetConfig()
		if err != nil {
			return fmt.Errorf("unable to get kubeconfig: %w", err)
		}

		if err := podDeletionGuard.validate(); err != nil {
			return err
		}
		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme: scheme,
			Metrics: metricsserver.Options{
				BindAddress:    metricsAddr,
				SecureServing:  metricsSecure,
				FilterProvider: metricsFilterProvider(),
				CertDir:        metricsCertDir,
			},
			WebhookServer:           webhookServer,
			HealthProbeBindAddress:  probeAddr,
			LeaderElection:          webhookLeaderElect,
			LeaderElectionID:        "auth-webhook.t-caas.telekom.com",
			LeaderElectionNamespace: namespace,
		})
		if err != nil {
			return fmt.Errorf("unable to start manager: %w", err)
		}

		// Setup field indexes for efficient lookups in webhook validation
		if err := indexer.SetupIndexes(ctx, mgr); err != nil {
			return fmt.Errorf("unable to setup field indexes: %w", err)
		}
		setupLog.Info("field indexes configured for cached client")

		if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
			return fmt.Errorf("unable to set up health check: %w", err)
		}

		if !disableCertRotation && webhookCertsDir == "" {
			return fmt.Errorf("unable to set up cert rotation: certs-dir is undefined. can't enable cert rotator")
		}
		certificatesReady, err := certrotation.AddRotator(ctx, mgr, certRotation)
		if err != nil {
			return fmt.Errorf("unable to set up cert rotation: %w", err)
		}
		webhooksReady, err := certrotation.SetupWhenReady(mgr, certificatesReady, func(ctx context.Context) error {
			return configureWebhooks(ctx, mgr, tracingProvider)
		})
		if err != nil {
			return fmt.Errorf("unable to set up webhook registration: %w", err)
		}

		//+kubebuilder:scaffold:builder
		if err := mgr.AddReadyzCheck("readyz", certrotation.ReadyChecker(webhooksReady)); err != nil {
			return fmt.Errorf("unable to set up ready check: %w", err)
		}
		if err := mgr.AddReadyzCheck("webhook-server", webhookServer.StartedChecker()); err != nil {
			return fmt.Errorf("unable to set up webhook server ready check: %w", err)
		}

		setupLog.Info("starting manager")
		if err := mgr.Start(ctx); err != nil {
			return fmt.Errorf("problem running manager: %w", err)
		}
		return nil
	},
}

// certRotationConfig builds the webhook cert rotator config from the flags.
func certRotationConfig() certrotation.Config {
	return certrotation.Config{
		Disabled:               disableCertRotation,
		Namespace:              namespace,
		SecretName:             certRotationSecretName,
		DNSName:                certRotationDNSName,
		CertDir:                webhookCertsDir,
		CAName:                 "cert",
		CAOrganization:         "t-caas",
		MutatingWebhooks:       certRotationMutatingWebhooks,
		ValidatingWebhooks:     certRotationValidatingWebhooks,
		RequireLeaderElection:  true,
		RestartOnSecretRefresh: true,
		CAValidity:             webhookCAValidity,
		CertValidity:           webhookCertValidity,
		RenewBefore:            webhookCertRenewBefore,
		CheckInterval:          webhookCertCheckInterval,
	}
}

func configureWebhooks(ctx context.Context, mgr manager.Manager, tp *tracing.Provider) error {
	log := ctrl.LoggerFrom(ctx).WithName("webhook-setup")
	if err := webhookv1alpha1.ValidateNamespaceAdmissionSelectorLabelGroups(bindDefinitionNamespaceSelectorLabelGroups); err != nil {
		return fmt.Errorf("invalid BindDefinition namespace selector label groups: %w", err)
	}

	log.Info("registering authorization webhook at /authorize")
	discoveryClient, err := discovery.NewDiscoveryClientForConfig(mgr.GetConfig())
	if err != nil {
		return fmt.Errorf("configure authorization bridge discovery: %w", err)
	}
	// Use TracerIfEnabled() so that the webhook handler receives nil when
	// tracing is disabled, allowing its nil-check guard to skip header
	// parsing and noop span creation entirely — true zero overhead.
	authorizer := &authorizationwebhook.Authorizer{
		Client:     mgr.GetClient(),
		LiveReader: mgr.GetAPIReader(),
		Discovery:  discoveryClient,
		Log:        ctrl.Log.WithName("Authorizer"),
		Tracer:     tp.TracerIfEnabled(),
	}
	if err := validateAuthorizeConfig(authorizeRateLimit, authorizeRateBurst, authorizeAuthTokenFile); err != nil {
		return err
	}
	token, err := loadAuthorizeAuthToken(authorizeAuthTokenFile)
	if err != nil {
		return err
	}
	authorizer.BearerToken = token
	authorizer.BearerTokenFile = authorizeAuthTokenFile
	authorizer.AllowUnauthenticatedAuthorize = allowUnauthenticatedAuthorize
	authorizer.DisableRequestChecks = disableAuthorizeRequestChecks
	if disableAuthorizeRequestChecks {
		log.Info("/authorize method and Content-Type checks disabled (transitional opt-out)")
	}
	if allowUnauthenticatedAuthorize && authorizeAuthTokenFile == "" {
		log.Info("allowing unauthenticated /authorize requests; configure --authorize-auth-token-file for production")
	}
	if authorizeRateLimit > 0 {
		authorizer.Limiter = rate.NewLimiter(rate.Limit(authorizeRateLimit), authorizeRateBurst)
		log.Info("rate limiting enabled for /authorize",
			"rateLimit", authorizeRateLimit,
			"burst", authorizeRateBurst)
	}
	mgr.GetWebhookServer().Register("/authorize", authorizer)

	log.Info("setting up RoleDefinition webhook")
	if err := webhookv1alpha1.SetupRoleDefinitionWebhookWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create webhook for RoleDefinition: %w", err)
	}

	log.Info("setting up BindDefinition webhook")
	if err := webhookv1alpha1.SetupBindDefinitionWebhookWithManager(mgr, bindDefinitionNamespaceSelectorLabelGroups...); err != nil {
		return fmt.Errorf("unable to create webhook for BindDefinition: %w", err)
	}
	if emergencyNamespaceScope.Tenant == "" && !emergencyNamespaceScope.AllowCrossTenant {
		log.Info("WARNING: emergency namespace authorization disabled: --emergency-namespace-tenant unset")
	}

	// Setup Namespace mutator
	log.Info("setting up Namespace mutator webhook",
		"tdgMigration", enableTDGMigration,
		"capiOperatorUpdateBypass", enableCAPIOperatorUpdateBypass,
		"strictSANamespaceOwnership", strictSANamespaceOwnership,
		"emergencyNamespaceTenant", emergencyNamespaceScope.Tenant,
		"emergencyNamespaceCrossTenant", emergencyNamespaceScope.AllowCrossTenant)
	decoder := admission.NewDecoder(mgr.GetScheme())
	namespaceMutator := &authorizationwebhook.NamespaceMutator{
		Client:                            mgr.GetClient(),
		Reader:                            mgr.GetAPIReader(),
		Decoder:                           decoder,
		TDGMigration:                      enableTDGMigration,
		DisableCAPIOperatorUpdateBypass:   !enableCAPIOperatorUpdateBypass,
		DisableStrictSANamespaceOwnership: !strictSANamespaceOwnership,
		Emergency:                         emergencyNamespaceScope,
	}
	mgr.GetWebhookServer().Register("/mutate-v1-namespace", &webhook.Admission{Handler: namespaceMutator})

	// Setup Namespace validator
	log.Info("setting up Namespace validator webhook",
		"tdgMigration", enableTDGMigration,
		"capiOperatorUpdateBypass", enableCAPIOperatorUpdateBypass,
		"strictSANamespaceOwnership", strictSANamespaceOwnership,
		"emergencyNamespaceTenant", emergencyNamespaceScope.Tenant,
		"emergencyNamespaceCrossTenant", emergencyNamespaceScope.AllowCrossTenant)
	namespaceValidator := &authorizationwebhook.NamespaceValidator{
		Client:                            mgr.GetClient(),
		Reader:                            mgr.GetAPIReader(),
		Decoder:                           decoder,
		TDGMigration:                      enableTDGMigration,
		DisableCAPIOperatorUpdateBypass:   !enableCAPIOperatorUpdateBypass,
		DisableStrictSANamespaceOwnership: !strictSANamespaceOwnership,
		Emergency:                         emergencyNamespaceScope,
		DeletionProtection:                namespaceDeletionProtection,
		ExtraProtectedNamespaces:          protectedNamespaces,
	}
	mgr.GetWebhookServer().Register("/validate-v1-namespace", &webhook.Admission{Handler: namespaceValidator})

	// Setup WebhookAuthorizer validator
	log.Info("setting up WebhookAuthorizer validating webhook")
	if err := webhookv1alpha1.SetupWebhookAuthorizerWebhookWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create webhook for WebhookAuthorizer: %w", err)
	}

	// Setup RBACPolicy validator
	log.Info("setting up RBACPolicy validating webhook")
	if err := webhookv1alpha1.SetupRBACPolicyWebhookWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create webhook for RBACPolicy: %w", err)
	}

	// Setup RestrictedBindDefinition validator
	log.Info("setting up RestrictedBindDefinition validating webhook")
	if err := webhookv1alpha1.SetupRestrictedBindDefinitionWebhookWithManager(mgr, bindDefinitionNamespaceSelectorLabelGroups...); err != nil {
		return fmt.Errorf("unable to create webhook for RestrictedBindDefinition: %w", err)
	}

	// Setup RestrictedRoleDefinition validator
	log.Info("setting up RestrictedRoleDefinition validating webhook")
	if err := webhookv1alpha1.SetupRestrictedRoleDefinitionWebhookWithManager(mgr); err != nil {
		return fmt.Errorf("unable to create webhook for RestrictedRoleDefinition: %w", err)
	}

	if podDeletionGuard.Enabled {
		log.Info("setting up pod deletion guard validating webhook",
			"targetConfigMap", podDeletionGuard.Namespace+"/"+podDeletionGuard.Name,
			"nodeKey", podDeletionGuard.NodeKey,
			"userKey", podDeletionGuard.UserKey)
		mgr.GetWebhookServer().Register("/validate-v1-pod-deletion-guard", &webhook.Admission{Handler: &authorizationwebhook.PodDeletionGuard{
			// Live reads: a cleared, reassigned or deleted target takes effect at once,
			// and an unreadable target denies (a cache would serve the last target).
			Reader:    mgr.GetAPIReader(),
			Decoder:   decoder,
			ConfigMap: types.NamespacedName{Namespace: podDeletionGuard.Namespace, Name: podDeletionGuard.Name},
			NodeKey:   podDeletionGuard.NodeKey,
			UserKey:   podDeletionGuard.UserKey,
		}})
	}

	log.Info("all webhooks configured successfully")
	return nil
}

func init() {
	rootCmd.AddCommand(webhookCmd)

	webhookCmd.Flags().IntVar(&webhookPort, "port", 9443,
		"The port the webhook server binds to. If not set, it will be set to '9443' as a default.")
	// HTTP/2 is disabled by default as a mitigation for CVE-2023-44487
	// (HTTP/2 Rapid Reset) and CVE-2023-39325 (Go net/http2 resource
	// consumption). Enable only if your network infrastructure provides its
	// own HTTP/2 attack mitigation (e.g. a load balancer with
	// SETTINGS_MAX_CONCURRENT_STREAMS limiting).
	webhookCmd.Flags().BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the webhook server. "+
			"Disabled by default to mitigate CVE-2023-44487 and CVE-2023-39325; "+
			"enable only if your infrastructure mitigates HTTP/2 attacks.")
	webhookCmd.Flags().StringVar(&webhookCertsDir, "certs-dir", "", "The directory for https certificates")
	webhookCmd.Flags().BoolVar(&disableCertRotation, "disable-cert-rotation", false,
		"disable automatic generation and rotation of webhook TLS certificates/keys")
	webhookCmd.Flags().StringVar(&certRotationDNSName, "cert-rotation-dns-name", "",
		"The DNS name for the webhook service")
	webhookCmd.Flags().StringVar(&certRotationSecretName, "cert-rotation-secret-name", "",
		"The name for the webhook certs secret")
	webhookCmd.Flags().StringSliceVar(&certRotationMutatingWebhooks, "cert-rotation-mutating-webhook",
		[]string{}, "The mutating webhooks")
	webhookCmd.Flags().StringSliceVar(&certRotationValidatingWebhooks, "cert-rotation-validating-webhook",
		[]string{}, "The validating webhooks")
	webhookCmd.Flags().DurationVar(&webhookCAValidity, "webhook-ca-validity", certrotation.DefaultCAValidity,
		"Lifetime of a webhook CA generated by the cert rotator. Does not change the validity of a provided CA.")
	webhookCmd.Flags().DurationVar(&webhookCertValidity, "webhook-cert-validity", certrotation.DefaultCertValidity,
		"Lifetime of the webhook serving certificate generated by the cert rotator.")
	webhookCmd.Flags().DurationVar(&webhookCertRenewBefore, "webhook-cert-renew-before", certrotation.DefaultRenewBefore,
		"Renew the webhook CA and serving certificate this long before they expire. "+
			"Must satisfy --webhook-cert-check-interval < --webhook-cert-renew-before < --webhook-cert-validity <= --webhook-ca-validity.")
	webhookCmd.Flags().DurationVar(&webhookCertCheckInterval, "webhook-cert-check-interval", certrotation.DefaultCheckInterval,
		"How often the cert rotator checks the webhook certificates for renewal.")

	webhookCmd.Flags().BoolVar(&enableTDGMigration, "tdg-migration", false,
		"If set, the legacy labels and behavior for TDG migration will be enabled.")
	webhookCmd.Flags().BoolVar(&enableCAPIOperatorUpdateBypass, "capi-operator-update-bypass", false,
		"Allow the capi-operator-manager ServiceAccount to skip BindDefinition authorization for Namespace UPDATE requests; "+
			"disabled by default. Protected-label validation still runs when enabled.")
	webhookCmd.Flags().BoolVar(&strictSANamespaceOwnership, "strict-sa-namespace-ownership", true,
		"On Namespace CREATE, authorize a ServiceAccount through its BindDefinition namespace grants and do not "+
			"inherit ownership from its hosting namespace, even without any grant, unless the ServiceAccount carries the "+
			"t-caas.telekom.com/inherit-hosting-namespace-ownership=true annotation. Set to false to restore the previous inheritance for all "+
			"ServiceAccounts. Transitional escape hatch; it may be removed in a future release.")
	webhookCmd.Flags().StringVar(&emergencyNamespaceScope.Tenant, "emergency-namespace-tenant", "",
		"The cluster's own tenant. Emergency namespace authorization (use on escalationguards/platform-emergency) "+
			"admits only tenant namespaces whose t-caas.telekom.com/tenant label equals it; empty admits none.")
	webhookCmd.Flags().BoolVar(&emergencyNamespaceScope.AllowCrossTenant, "emergency-namespace-cross-tenant", false,
		"Let emergency namespace authorization admit every tenant's namespaces, as in v0.5.0-rc.22 to rc.24. "+
			"Transitional escape hatch; it may be removed in a future release.")
	webhookCmd.Flags().Float64Var(&authorizeRateLimit, "authorize-rate-limit", 0,
		"Maximum sustained requests per second for the /authorize endpoint. Set to 0 to disable rate limiting.")
	webhookCmd.Flags().IntVar(&authorizeRateBurst, "authorize-rate-burst", 200,
		"Maximum burst size for the /authorize endpoint rate limiter.")
	webhookCmd.Flags().StringVar(&authorizeAuthTokenFile, "authorize-auth-token-file", "",
		"Path to a file containing the bearer token required for /authorize requests. "+
			"Required when /authorize rate limiting is enabled.")
	webhookCmd.Flags().BoolVar(&allowUnauthenticatedAuthorize, "allow-unauthenticated-authorize", false,
		"Allow /authorize requests without a bearer token when no authorize auth token file is configured. "+
			"Insecure; use only for development or temporary migration.")
	webhookCmd.Flags().BoolVar(&disableAuthorizeRequestChecks, "disable-authorize-request-checks", false,
		"Disable the POST-only (405) and application/json Content-Type (415) checks on /authorize. "+
			"Transitional; may be removed in a future release.")
	webhookCmd.Flags().BoolVar(&webhookTLSGoDefaults, "webhook-tls-go-defaults", false,
		"Use Go's default TLS settings for the webhook server instead of TLS 1.2+ with the pinned "+
			"ECDHE AES-GCM/ChaCha20-Poly1305 cipher suites. Transitional; may be removed in a future release.")
	webhookCmd.Flags().StringSliceVar(&bindDefinitionNamespaceSelectorLabelGroups, "binddefinition-namespace-selector-label-group",
		[]string{authorizationv1alpha1.DefaultNamespaceAdmissionSelectorLabelGroup},
		"DNS label group allowed in BindDefinition namespace admission selectors; repeat or comma-separate to allow multiple groups")
	webhookCmd.Flags().BoolVar(&namespaceDeletionProtection, "namespace-deletion-protection", true,
		"Enable namespace deletion protection: platform-owned and opted-in namespaces can only be deleted "+
			"after the allow-deletion annotation is set, and system namespaces (kube-system, kube-public, "+
			"kube-node-lease, default) are never deletable. There is no admin bypass; disable only for emergency rollback.")
	webhookCmd.Flags().StringSliceVar(&protectedNamespaces, "protected-namespaces", []string{},
		"Additional namespace names that are unconditionally protected from deletion, "+
			"on top of the built-in system namespaces; repeat or comma-separate for multiple names")

	webhookCmd.Flags().BoolVar(&podDeletionGuard.Enabled, "pod-deletion-guard", false,
		"Serve the node-scoped pod deletion guard at /validate-v1-pod-deletion-guard: a Pod DELETE that reaches it "+
			"is allowed only on the node named in the target ConfigMap and only for the user named there; a missing "+
			"or unreadable ConfigMap denies. Scope it to delegated identities with webhook matchConditions.")
	webhookCmd.Flags().StringVar(&podDeletionGuard.Namespace, "pod-deletion-guard-configmap-namespace", "kube-system",
		"Namespace of the pod deletion guard target ConfigMap.")
	webhookCmd.Flags().StringVar(&podDeletionGuard.Name, "pod-deletion-guard-configmap-name", "",
		"Name of the pod deletion guard target ConfigMap; required with --pod-deletion-guard.")
	webhookCmd.Flags().StringVar(&podDeletionGuard.NodeKey, "pod-deletion-guard-node-key", "node",
		"Target ConfigMap data key holding the node name.")
	webhookCmd.Flags().StringVar(&podDeletionGuard.UserKey, "pod-deletion-guard-user-key", "user",
		"Target ConfigMap data key holding the username allowed to delete Pods on that node.")

	webhookCmd.Flags().BoolVar(&webhookLeaderElect, "leader-elect", false,
		"Enable leader election for the webhook manager. Required when running "+
			"multiple replicas with cert rotation to prevent concurrent Secret updates.")
}

// webhookTLSCipherSuites are the TLS 1.2 cipher suites the webhook server
// accepts: ECDHE key exchange with AES-GCM or ChaCha20-Poly1305 only. Go does
// not let TLS 1.3 suites be configured, so TLS 1.3 keeps Go's defaults.
var webhookTLSCipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// webhookTLSOpts pins the webhook server to TLS 1.2+ and the approved TLS 1.2
// cipher suites. goDefaults skips the pinning (transitional opt-out).
func webhookTLSOpts(goDefaults bool) []func(*tls.Config) {
	if goDefaults {
		return []func(*tls.Config){}
	}
	return []func(*tls.Config){func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS12
		c.CipherSuites = webhookTLSCipherSuites
	}}
}

// validate rejects an enabled guard without a usable target ConfigMap.
func (c podDeletionGuardConfig) validate() error {
	if !c.Enabled {
		return nil
	}
	if errs := validation.IsDNS1123Subdomain(c.Name); len(errs) > 0 {
		return fmt.Errorf("invalid --pod-deletion-guard-configmap-name %q: %s", c.Name, strings.Join(errs, "; "))
	}
	if errs := validation.IsDNS1123Label(c.Namespace); len(errs) > 0 {
		return fmt.Errorf("invalid --pod-deletion-guard-configmap-namespace %q: %s", c.Namespace, strings.Join(errs, "; "))
	}
	for flag, key := range map[string]string{"--pod-deletion-guard-node-key": c.NodeKey, "--pod-deletion-guard-user-key": c.UserKey} {
		if errs := validation.IsConfigMapKey(key); len(errs) > 0 {
			return fmt.Errorf("invalid %s %q: %s", flag, key, strings.Join(errs, "; "))
		}
	}
	if c.NodeKey == c.UserKey {
		return fmt.Errorf("--pod-deletion-guard-node-key and --pod-deletion-guard-user-key must differ")
	}
	return nil
}

// validateEmergencyNamespaceTenant rejects a tenant that no tenant label can carry.
func validateEmergencyNamespaceTenant(tenant string) error {
	if errs := validation.IsValidLabelValue(tenant); len(errs) > 0 {
		return fmt.Errorf("invalid --emergency-namespace-tenant %q: %s", tenant, strings.Join(errs, "; "))
	}
	return nil
}

// validateRateLimitFlags validates rate-limit and burst flag values.
func validateRateLimitFlags(limit float64, burst int) error {
	if math.IsNaN(limit) || math.IsInf(limit, 0) || limit > 1e9 {
		return fmt.Errorf("--authorize-rate-limit must be finite and at most 1e9, got %v", limit)
	}
	if limit < 0 {
		return fmt.Errorf("--authorize-rate-limit must be non-negative, got %v", limit)
	}
	if limit > 0 && burst <= 0 {
		return fmt.Errorf("--authorize-rate-burst must be positive when rate limiting is enabled, got %d", burst)
	}
	return nil
}

// validateAuthorizeConfig validates /authorize rate-limit and caller-auth settings.
func validateAuthorizeConfig(limit float64, burst int, tokenFile string) error {
	if err := validateRateLimitFlags(limit, burst); err != nil {
		return err
	}
	if limit > 0 && tokenFile == "" {
		return fmt.Errorf("--authorize-rate-limit requires --authorize-auth-token-file to prevent untrusted callers from consuming another subject's limit")
	}
	return nil
}

func loadAuthorizeAuthToken(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	tokenBytes, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read --authorize-auth-token-file: %w", err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return "", fmt.Errorf("--authorize-auth-token-file must not be empty")
	}
	return token, nil
}
