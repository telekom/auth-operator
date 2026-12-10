/*
Copyright © 2026 Deutsche Telekom AG.
*/
package cmd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/spf13/cobra"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgodiscovery "k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	authorizationcontroller "github.com/telekom/auth-operator/internal/controller/authorization"
	"github.com/telekom/auth-operator/pkg/capabilities"
	"github.com/telekom/auth-operator/pkg/discovery"
	"github.com/telekom/auth-operator/pkg/indexer"
	"github.com/telekom/auth-operator/pkg/system"
	"github.com/telekom/auth-operator/pkg/tracing"

	// Import metrics package to register custom Prometheus metrics.
	_ "github.com/telekom/auth-operator/pkg/metrics"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

var (
	enableLeaderElection                bool
	bindDefinitionConcurrency           int
	roleDefinitionConcurrency           int
	webhookAuthorizerConcurrency        int
	rbacPolicyConcurrency               int
	restrictedBindDefinitionConcurrency int
	restrictedRoleDefinitionConcurrency int
	namespaceStatusConcurrency          int
	cacheSyncTimeout                    time.Duration
	gracefulShutdownTimeout             time.Duration
	waitForCRDs                         bool
	trackerSyncInterval                 time.Duration
	trackerResyncInterval               time.Duration
)

// controllerCmd represents the controller command.
var controllerCmd = &cobra.Command{
	Use:   "controller",
	Short: "Run the auth-operator controller manager",
	Long: `Run the auth-operator controller manager which reconciles RoleDefinition,
BindDefinition, and WebhookAuthorizer custom resources to manage Kubernetes RBAC
resources.

The controller watches for changes to authorization resources and ensures
the corresponding ClusterRoles, Roles, ClusterRoleBindings, and RoleBindings
are created and kept in sync, and that WebhookAuthorizer resources are validated
and their status is kept up to date.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := validateConcurrency(map[string]int{
			"--binddefinition-concurrency":           bindDefinitionConcurrency,
			"--roledefinition-concurrency":           roleDefinitionConcurrency,
			"--webhookauthorizer-concurrency":        webhookAuthorizerConcurrency,
			"--rbacpolicy-concurrency":               rbacPolicyConcurrency,
			"--restrictedbinddefinition-concurrency": restrictedBindDefinitionConcurrency,
			"--restrictedroledefinition-concurrency": restrictedRoleDefinitionConcurrency,
			"--namespacestatus-concurrency":          namespaceStatusConcurrency,
		}); err != nil {
			return err
		}
		if err := validateTrackerIntervals(trackerSyncInterval, trackerResyncInterval); err != nil {
			return err
		}

		setupLog.Info("starting controller")
		setupLog.Info("controller configuration",
			"enableLeaderElection", enableLeaderElection,
			"bindDefinitionConcurrency", bindDefinitionConcurrency,
			"roleDefinitionConcurrency", roleDefinitionConcurrency,
			"webhookAuthorizerConcurrency", webhookAuthorizerConcurrency,
			"rbacPolicyConcurrency", rbacPolicyConcurrency,
			"restrictedBindDefinitionConcurrency", restrictedBindDefinitionConcurrency,
			"restrictedRoleDefinitionConcurrency", restrictedRoleDefinitionConcurrency,
			"namespaceStatusConcurrency", namespaceStatusConcurrency,
			"cacheSyncTimeout", cacheSyncTimeout,
			"gracefulShutdownTimeout", gracefulShutdownTimeout,
			"namespace", namespace,
			"trackerSyncInterval", trackerSyncInterval,
			"trackerResyncInterval", trackerResyncInterval,
		)

		ctx := ctrl.SetupSignalHandler()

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

		cfg, err := ctrl.GetConfig()
		if err != nil {
			return fmt.Errorf("unable to get kubeconfig: %w", err)
		}

		// Configure cache with extended sync timeout for environments with slow API servers
		// or when CRDs take time to become available
		cacheOptions := cache.Options{
			SyncPeriod: nil, // Use default
		}

		mgr, err := ctrl.NewManager(cfg, ctrl.Options{
			Scheme: scheme,

			Metrics: metricsserver.Options{
				BindAddress:    metricsAddr,
				SecureServing:  metricsSecure,
				FilterProvider: metricsFilterProvider(),
				CertDir:        metricsCertDir,
			},
			LeaderElection:          enableLeaderElection,
			LeaderElectionID:        "auth.t-caas.telekom.com",
			LeaderElectionNamespace: namespace,
			HealthProbeBindAddress:  probeAddr,
			Cache:                   cacheOptions,
			GracefulShutdownTimeout: &gracefulShutdownTimeout,
		})
		if err != nil {
			return fmt.Errorf("unable to start manager: %w", err)
		}

		resourceTracker := discovery.NewResourceTracker(scheme, mgr.GetConfig())
		resourceTracker.CollectionInterval = trackerSyncInterval
		resourceTracker.FullRescanInterval = trackerResyncInterval
		if err := mgr.Add(resourceTracker); err != nil {
			return fmt.Errorf("unable to add resource tracker to manager: %w", err)
		}

		includeRestricted := rbacPolicyConcurrency > 0 || restrictedBindDefinitionConcurrency > 0 || restrictedRoleDefinitionConcurrency > 0

		// Wait for CRDs to be available before setting up controllers
		// This prevents cache sync timeout errors when CRDs are not yet installed
		if waitForCRDs {
			includeWA := webhookAuthorizerConcurrency > 0
			if err := waitForRequiredCRDs(ctx, cfg, cacheSyncTimeout, includeWA, includeRestricted); err != nil {
				return fmt.Errorf("failed waiting for required CRDs: %w", err)
			}
		}

		// Setup field indexes for efficient lookups.
		// Controller-specific indexes may watch RBAC binding types and therefore
		// must not be registered in the webhook-only manager.
		if err := indexer.SetupControllerIndexes(ctx, mgr, includeRestricted); err != nil {
			return fmt.Errorf("unable to setup controller field indexes: %w", err)
		}
		setupLog.Info("field indexes configured for cached client")

		// Build reconciler options (tracing, API server capability detection)
		var reconcilerOpts []authorizationcontroller.ReconcilerOption
		if tracingEnabled {
			reconcilerOpts = append(reconcilerOpts,
				authorizationcontroller.WithTracer(tracingProvider.Tracer()))
		}

		// Detect optional API server capabilities so constrained-impersonation grants
		// that would be inert (feature gate off, or an API server older than 1.35) are
		// surfaced on status instead of being silently reported as reconciled.
		//
		// Setup failures are non-fatal by design: the operator must keep working on
		// clusters where the /metrics endpoint or the version endpoint is unreadable.
		// In that case the ConstrainedImpersonationEffective condition reports Unknown.
		if detector := buildCapabilityDetector(cfg); detector != nil {
			reconcilerOpts = append(reconcilerOpts, authorizationcontroller.WithCapabilityDetector(detector))
		}

		if roleDefinitionConcurrency > 0 {
			setupLog.Info("creating RoleDefinition reconciler", "concurrency", roleDefinitionConcurrency)
			roleDefinitionController, err := authorizationcontroller.NewRoleDefinitionReconciler(
				mgr.GetClient(),
				mgr.GetScheme(),
				mgr.GetEventRecorder("RoleDefinitionReconciler"),
				resourceTracker,
				reconcilerOpts...)
			if err != nil {
				return fmt.Errorf("unable to create RoleDefinition reconciler: %w", err)
			}

			if err := roleDefinitionController.SetupWithManager(ctx, mgr, roleDefinitionConcurrency); err != nil {
				return fmt.Errorf("unable to setup controller RoleDefinition with manager: %w", err)
			}
			setupLog.Info("RoleDefinition reconciler configured successfully")
		} else {
			setupLog.Info("RoleDefinition reconciler is disabled")
		}

		if bindDefinitionConcurrency > 0 {
			setupLog.Info("creating BindDefinition reconciler", "concurrency", bindDefinitionConcurrency)
			bindDefinitionController, err := authorizationcontroller.NewBindDefinitionReconciler(
				mgr.GetClient(),
				mgr.GetConfig(),
				mgr.GetScheme(),
				mgr.GetEventRecorder("BindDefinitionReconciler"),
				resourceTracker,
				reconcilerOpts...)
			if err != nil {
				return fmt.Errorf("unable to create BindDefinition reconciler: %w", err)
			}
			if err := bindDefinitionController.SetupWithManager(mgr, bindDefinitionConcurrency); err != nil {
				return fmt.Errorf("unable to setup controller BindDefinition with manager: %w", err)
			}
			setupLog.Info("BindDefinition reconciler configured successfully")
		} else {
			setupLog.Info("BindDefinition reconciler is disabled")
		}

		if webhookAuthorizerConcurrency > 0 {
			setupLog.Info("creating WebhookAuthorizer reconciler", "concurrency", webhookAuthorizerConcurrency)
			webhookAuthorizerController := authorizationcontroller.NewWebhookAuthorizerReconciler(
				mgr.GetClient(),
				mgr.GetScheme(),
				mgr.GetEventRecorder("WebhookAuthorizerReconciler"),
				reconcilerOpts...,
			)
			if err := webhookAuthorizerController.SetupWithManager(mgr, webhookAuthorizerConcurrency); err != nil {
				return fmt.Errorf("unable to setup controller WebhookAuthorizer with manager: %w", err)
			}
			setupLog.Info("WebhookAuthorizer reconciler configured successfully")
		} else {
			setupLog.Info("WebhookAuthorizer reconciler is disabled")
		}

		if rbacPolicyConcurrency > 0 {
			setupLog.Info("creating RBACPolicy reconciler", "concurrency", rbacPolicyConcurrency)
			rbacPolicyController := authorizationcontroller.NewRBACPolicyReconciler(
				mgr.GetClient(),
				mgr.GetScheme(),
				mgr.GetEventRecorder("RBACPolicyReconciler"),
				reconcilerOpts...)
			if err := rbacPolicyController.SetupWithManager(ctx, mgr, rbacPolicyConcurrency); err != nil {
				return fmt.Errorf("unable to setup controller RBACPolicy with manager: %w", err)
			}
			setupLog.Info("RBACPolicy reconciler configured successfully")
		} else {
			setupLog.Info("RBACPolicy reconciler is disabled")
		}

		if restrictedBindDefinitionConcurrency > 0 {
			setupLog.Info("creating RestrictedBindDefinition reconciler", "concurrency", restrictedBindDefinitionConcurrency)
			restrictedBindDefinitionController := authorizationcontroller.NewRestrictedBindDefinitionReconciler(
				mgr.GetClient(),
				mgr.GetScheme(),
				mgr.GetEventRecorder("RestrictedBindDefinitionReconciler"),
				reconcilerOpts...)
			if err := restrictedBindDefinitionController.SetupWithManager(mgr, restrictedBindDefinitionConcurrency); err != nil {
				return fmt.Errorf("unable to setup controller RestrictedBindDefinition with manager: %w", err)
			}
			setupLog.Info("RestrictedBindDefinition reconciler configured successfully")
		} else {
			setupLog.Info("RestrictedBindDefinition reconciler is disabled")
		}

		if restrictedRoleDefinitionConcurrency > 0 {
			setupLog.Info("creating RestrictedRoleDefinition reconciler", "concurrency", restrictedRoleDefinitionConcurrency)
			restrictedRoleDefinitionController, err := authorizationcontroller.NewRestrictedRoleDefinitionReconciler(
				mgr.GetClient(),
				mgr.GetScheme(),
				mgr.GetEventRecorder("RestrictedRoleDefinitionReconciler"),
				resourceTracker,
				reconcilerOpts...)
			if err != nil {
				return fmt.Errorf("unable to create RestrictedRoleDefinition reconciler: %w", err)
			}
			if err := restrictedRoleDefinitionController.SetupWithManager(mgr, restrictedRoleDefinitionConcurrency); err != nil {
				return fmt.Errorf("unable to setup controller RestrictedRoleDefinition with manager: %w", err)
			}
			setupLog.Info("RestrictedRoleDefinition reconciler configured successfully")
		} else {
			setupLog.Info("RestrictedRoleDefinition reconciler is disabled")
		}

		if namespaceStatusConcurrency > 0 {
			discoveryClient, err := clientgodiscovery.NewDiscoveryClientForConfig(cfg)
			if err != nil {
				return fmt.Errorf("unable to create discovery client: %w", err)
			}
			// Restricted RoleBindings gate namespaces whenever their CRDs exist, even if their controllers run elsewhere.
			namespaceStatusIncludeRestricted, err := restrictedBindingAPIsInstalled(discoveryClient)
			if err != nil {
				return fmt.Errorf("unable to detect RestrictedBindDefinition APIs: %w", err)
			}
			if !namespaceStatusIncludeRestricted {
				if err := mgr.Add(restartWhenRestrictedAPIsAppear(discoveryClient, restrictedAPIRecheckInterval)); err != nil {
					return fmt.Errorf("unable to add RestrictedBindDefinition API watcher: %w", err)
				}
			}
			setupLog.Info("creating NamespaceStatus reconciler", "concurrency", namespaceStatusConcurrency,
				"includeRestricted", namespaceStatusIncludeRestricted)
			namespaceStatusController := authorizationcontroller.NewNamespaceStatusReconciler(
				mgr.GetClient(),
				mgr.GetEventRecorder("NamespaceStatusReconciler"),
				namespaceStatusIncludeRestricted,
				reconcilerOpts...)
			if err := namespaceStatusController.SetupWithManager(mgr, namespaceStatusConcurrency); err != nil {
				return fmt.Errorf("unable to setup controller NamespaceStatus with manager: %w", err)
			}
			setupLog.Info("NamespaceStatus reconciler configured successfully")
		} else {
			setupLog.Info("NamespaceStatus reconciler is disabled")
		}

		setupLog.Info("starting manager - waiting for cache sync", "timeout", cacheSyncTimeout)
		if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
			return fmt.Errorf("unable to set up health check: %w", err)
		}
		if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
			return fmt.Errorf("unable to set up ready check: %w", err)
		}
		if err := mgr.Start(ctx); err != nil {
			return fmt.Errorf("problem running manager: %w", err)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(controllerCmd)

	controllerCmd.Flags().BoolVar(&enableLeaderElection, "leader-elect", true,
		"Enable leader election for controller manager. "+
			"Enabled by default for safety. Disable only for single-replica deployments.")
	controllerCmd.Flags().IntVar(&bindDefinitionConcurrency, "binddefinition-concurrency", 5,
		"Number of concurrent workers for BindDefinition reconciler. Default is 5. Use 0 to disable the reconciler.")
	controllerCmd.Flags().IntVar(&roleDefinitionConcurrency, "roledefinition-concurrency", 5,
		"Number of concurrent workers for RoleDefinition reconciler. Default is 5. Use 0 to disable the reconciler.")
	controllerCmd.Flags().IntVar(&webhookAuthorizerConcurrency, "webhookauthorizer-concurrency", 1,
		"Number of concurrent workers for WebhookAuthorizer reconciler. Default is 1. Use 0 to disable the reconciler.")
	controllerCmd.Flags().IntVar(&rbacPolicyConcurrency, "rbacpolicy-concurrency", 5,
		"Number of concurrent workers for RBACPolicy reconciler. Default is 5. Use 0 to disable the reconciler.")
	controllerCmd.Flags().IntVar(&restrictedBindDefinitionConcurrency, "restrictedbinddefinition-concurrency", 5,
		"Number of concurrent workers for RestrictedBindDefinition reconciler. Default is 5. Use 0 to disable the reconciler.")
	controllerCmd.Flags().IntVar(&restrictedRoleDefinitionConcurrency, "restrictedroledefinition-concurrency", 5,
		"Number of concurrent workers for RestrictedRoleDefinition reconciler. Default is 5. Use 0 to disable the reconciler.")
	controllerCmd.Flags().IntVar(&namespaceStatusConcurrency, "namespacestatus-concurrency", 1,
		"Number of concurrent workers for the reconciler that reports the AuthOperatorRoleBindingsReady condition on namespaces "+
			"with the owner label. Default is 1. Use 0 to disable the reconciler.")
	controllerCmd.Flags().DurationVar(&cacheSyncTimeout, "cache-sync-timeout", 2*time.Minute,
		"Timeout for waiting for CRDs to become available. "+
			"Increase this if CRDs take time to become available. Default is 2 minutes.")
	controllerCmd.Flags().DurationVar(&gracefulShutdownTimeout, "graceful-shutdown-timeout", 30*time.Second,
		"Timeout for graceful shutdown of the manager. Default is 30 seconds.")
	controllerCmd.Flags().BoolVar(&waitForCRDs, "wait-for-crds", true,
		"Wait for required CRDs to be established before starting controllers. "+
			"This prevents cache sync timeout errors when CRDs are not yet installed. Default is true.")
	controllerCmd.Flags().DurationVar(&trackerSyncInterval, "tracker-sync-interval", 5*time.Minute,
		"Interval between periodic API resource collections by the ResourceTracker. "+
			"Increase to reduce API server load in stable clusters. Default is 5 minutes. "+
			"Use 0 to fall back to the controller's internal default (5 minutes). Negative values are rejected.")
	controllerCmd.Flags().DurationVar(&trackerResyncInterval, "tracker-resync-interval", 15*time.Minute,
		"Interval between full rescans by the ResourceTracker to account for missed events. "+
			"Refreshes the API resources cache. Default is 15 minutes. "+
			"Use 0 to fall back to the controller's internal default (15 minutes). Negative values are rejected.")
}

func validateTrackerIntervals(syncInterval, resyncInterval time.Duration) error {
	if syncInterval < 0 {
		return fmt.Errorf("tracker-sync-interval must be non-negative, got %s", syncInterval)
	}
	if resyncInterval < 0 {
		return fmt.Errorf("tracker-resync-interval must be non-negative, got %s", resyncInterval)
	}
	return nil
}

// waitForRequiredCRDs waits for all required CRDs to be established before starting controllers.
// This prevents the "timed out waiting for cache to be synced" errors that occur when
// CRDs are not yet installed or not yet established.
func waitForRequiredCRDs(ctx context.Context, cfg *rest.Config, timeout time.Duration, includeWebhookAuthorizer, includeRestricted bool) error {
	setupLog.Info("waiting for required CRDs to be established", "timeout", timeout)

	// Create a client for CRD checking (uses direct API calls, not cached)
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return fmt.Errorf("unable to create client for CRD waiting: %w", err)
	}

	// Define the CRDs we need to wait for
	requiredGVKs := []schema.GroupVersionKind{
		authorizationv1alpha1.GroupVersion.WithKind("RoleDefinition"),
		authorizationv1alpha1.GroupVersion.WithKind("BindDefinition"),
	}
	if includeWebhookAuthorizer {
		requiredGVKs = append(requiredGVKs,
			authorizationv1alpha1.GroupVersion.WithKind("WebhookAuthorizer"))
	}
	if includeRestricted {
		requiredGVKs = append(requiredGVKs,
			authorizationv1alpha1.GroupVersion.WithKind("RBACPolicy"),
			authorizationv1alpha1.GroupVersion.WithKind("RestrictedBindDefinition"),
			authorizationv1alpha1.GroupVersion.WithKind("RestrictedRoleDefinition"),
		)
	}

	waiter := discovery.NewCRDWaiter(c, setupLog)
	if err := waiter.WaitForCRDs(ctx, requiredGVKs, timeout); err != nil {
		missing := make([]string, len(requiredGVKs))
		for i, gvk := range requiredGVKs {
			missing[i] = gvk.String()
		}
		setupLog.Error(err, "timed out waiting for CRDs to be established", "requiredGVKs", missing)
		return err
	}

	setupLog.Info("all required CRDs are established")
	return nil
}

// restrictedAPIRecheckInterval is how often NamespaceStatus checks for restricted CRDs installed after startup.
const restrictedAPIRecheckInterval = 2 * time.Minute

var errRestrictedAPIsAppeared = errors.New("RBACPolicy and RestrictedBindDefinition APIs became available; restarting to watch them")

// restrictedBindingAPIsInstalled reports whether the RBACPolicy and RestrictedBindDefinition CRDs are served.
func restrictedBindingAPIsInstalled(discoveryClient clientgodiscovery.DiscoveryInterface) (bool, error) {
	groupVersion := authorizationv1alpha1.GroupVersion.String()
	resources, err := discoveryClient.ServerResourcesForGroupVersion(groupVersion)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("discover %s: %w", groupVersion, err)
	}
	served := func(kind string) bool {
		return slices.ContainsFunc(resources.APIResources, func(r metav1.APIResource) bool { return r.Kind == kind })
	}
	return served("RBACPolicy") && served(authorizationv1alpha1.RestrictedBindDefinitionKind), nil
}

// restartWhenRestrictedAPIsAppear stops the manager once the restricted APIs are served, so the restarted
// controller watches them; controller-runtime cannot add watches to a running controller after a CRD appears.
func restartWhenRestrictedAPIsAppear(discoveryClient clientgodiscovery.DiscoveryInterface, interval time.Duration) manager.RunnableFunc {
	return func(ctx context.Context) error {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				installed, err := restrictedBindingAPIsInstalled(discoveryClient)
				if err != nil {
					setupLog.V(1).Info("RestrictedBindDefinition API check failed", "error", err.Error())
					continue
				}
				if installed {
					return errRestrictedAPIsAppeared
				}
			}
		}
	}
}

// validateConcurrency checks that all concurrency values are non-negative.
func validateConcurrency(flags map[string]int) error {
	names := make([]string, 0, len(flags))
	for name := range flags {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		if flags[name] < 0 {
			return fmt.Errorf("concurrency value for %s must be >= 0, got %d", name, flags[name])
		}
	}
	return nil
}

// buildCapabilityDetector assembles the API server capability detector used to
// decide whether constrained impersonation (KEP-5284) grants are effective.
//
// It intentionally never returns an error: every component is optional and a
// partially configured detector still produces a useful answer (a version-only
// detector, for instance, infers the state from the release). Returning nil is
// also safe — reconcilers then report the capability as Unknown.
func buildCapabilityDetector(cfg *rest.Config) *capabilities.Detector {
	if cfg == nil {
		return nil
	}

	detector := &capabilities.Detector{}

	if fetcher, err := capabilities.NewRESTMetricsFetcher(cfg); err != nil {
		setupLog.V(1).Info("API server /metrics capability probe unavailable; "+
			"constrained impersonation support will be inferred from the server version", "error", err.Error())
	} else {
		detector.Metrics = fetcher
	}

	if discoveryClient, err := clientgodiscovery.NewDiscoveryClientForConfig(cfg); err != nil {
		setupLog.V(1).Info("API server version lookup unavailable for capability detection", "error", err.Error())
	} else {
		detector.Version = discoveryClient
	}

	if detector.Metrics == nil && detector.Version == nil {
		return nil
	}
	return detector
}
