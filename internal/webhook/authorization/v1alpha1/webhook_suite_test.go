package v1alpha1

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	admissionv1 "k8s.io/api/admission/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apimachineryruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	authorizationv1alpha1 "github.com/telekom/auth-operator/api/authorization/v1alpha1"
	"github.com/telekom/auth-operator/test/envtestutil"
	// +kubebuilder:scaffold:imports
)

// These tests use Ginkgo (BDD-style Go testing framework). Refer to
// http://onsi.github.io/ginkgo/ to learn more about Ginkgo.

var cfg *rest.Config
var k8sClient client.Client
var testEnv *envtest.Environment
var ctx context.Context
var cancel context.CancelFunc

func TestAPIs(t *testing.T) {
	RegisterFailHandler(Fail)

	RunSpecs(t, "Webhook Suite")
}

var _ = BeforeSuite(func() {
	logf.SetLogger(zap.New(zap.WriteTo(GinkgoWriter), zap.UseDevMode(true)))

	ctx, cancel = context.WithCancel(context.TODO())

	By("bootstrapping test environment")
	testEnv = &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,

		WebhookInstallOptions: envtest.WebhookInstallOptions{
			Paths: []string{filepath.Join("..", "..", "..", "..", "config", "webhook")},
		},
	}

	// Only set BinaryAssetsDirectory if KUBEBUILDER_ASSETS is not set.
	// This allows CI to use setup-envtest while still supporting local "go test".
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		// Get the directory of this test file to build an absolute path
		_, thisFile, _, ok := runtime.Caller(0)
		Expect(ok).To(BeTrue(), "failed to determine caller information for BinaryAssetsDirectory")
		repoRoot := filepath.Join(filepath.Dir(thisFile), "..", "..", "..", "..")
		// Ensure we have an absolute path (runtime.Caller may return relative paths in some build modes)
		absRepoRoot, absErr := filepath.Abs(repoRoot)
		Expect(absErr).NotTo(HaveOccurred(), "failed to determine absolute repo root for BinaryAssetsDirectory")
		testEnv.BinaryAssetsDirectory = filepath.Join(absRepoRoot, "bin", "k8s",
			fmt.Sprintf("1.34.1-%s-%s", runtime.GOOS, runtime.GOARCH))
	}

	var err error
	// cfg is defined in this file globally.
	// Allow the kube-apiserver feature gates to be overridden so the same suite can
	// run with ConstrainedImpersonation on (1.36 default) and explicitly off.
	if gates := envtestutil.ApplyFeatureGatesFromEnv(testEnv); gates != "" {
		_, _ = fmt.Fprintf(GinkgoWriter, "envtest kube-apiserver feature gates: %s\n", gates)
	}

	cfg, err = testEnv.Start()
	Expect(err).NotTo(HaveOccurred())
	Expect(cfg).NotTo(BeNil())

	scheme := apimachineryruntime.NewScheme()
	err = authorizationv1alpha1.AddToScheme(scheme)
	Expect(err).NotTo(HaveOccurred())

	err = admissionv1.AddToScheme(scheme)
	Expect(err).NotTo(HaveOccurred())

	err = rbacv1.AddToScheme(scheme)
	Expect(err).NotTo(HaveOccurred())

	// +kubebuilder:scaffold:scheme

	k8sClient, err = client.New(cfg, client.Options{Scheme: scheme})
	Expect(err).NotTo(HaveOccurred())
	Expect(k8sClient).NotTo(BeNil())

	// start webhook server using Manager
	webhookInstallOptions := &testEnv.WebhookInstallOptions
	mgr, err := ctrl.NewManager(cfg, ctrl.Options{
		Scheme: scheme,
		WebhookServer: webhook.NewServer(webhook.Options{
			Host:    webhookInstallOptions.LocalServingHost,
			Port:    webhookInstallOptions.LocalServingPort,
			CertDir: webhookInstallOptions.LocalServingCertDir,
		}),
		LeaderElection:         false,
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
	})
	Expect(err).NotTo(HaveOccurred())

	err = SetupRoleDefinitionWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupBindDefinitionWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupWebhookAuthorizerWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupRBACPolicyWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupRestrictedBindDefinitionWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	err = SetupRestrictedRoleDefinitionWebhookWithManager(mgr)
	Expect(err).NotTo(HaveOccurred())

	// Register field indexes retained by this envtest manager setup.
	// Inlined here to avoid import cycle with pkg/indexer.
	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RoleDefinition{}, authorizationv1alpha1.TargetNameField,
		func(obj client.Object) []string {
			rd, ok := obj.(*authorizationv1alpha1.RoleDefinition)
			if !ok || rd.Spec.TargetName == "" {
				return nil
			}
			return []string{rd.Spec.TargetName}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RoleDefinition{}, authorizationv1alpha1.TargetRoleField,
		func(obj client.Object) []string {
			rd, ok := obj.(*authorizationv1alpha1.RoleDefinition)
			if !ok || rd.Spec.TargetRole == "" {
				return nil
			}
			return []string{rd.Spec.TargetRole}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RoleDefinition{}, authorizationv1alpha1.TargetNamespaceField,
		func(obj client.Object) []string {
			rd, ok := obj.(*authorizationv1alpha1.RoleDefinition)
			if !ok || rd.Spec.TargetNamespace == "" {
				return nil
			}
			return []string{rd.Spec.TargetNamespace}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.BindDefinition{}, authorizationv1alpha1.TargetNameField,
		func(obj client.Object) []string {
			bd, ok := obj.(*authorizationv1alpha1.BindDefinition)
			if !ok || bd.Spec.TargetName == "" {
				return nil
			}
			return []string{bd.Spec.TargetName}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RestrictedBindDefinition{}, authorizationv1alpha1.TargetNameField,
		func(obj client.Object) []string {
			rbd, ok := obj.(*authorizationv1alpha1.RestrictedBindDefinition)
			if !ok || rbd.Spec.TargetName == "" {
				return nil
			}
			return []string{rbd.Spec.TargetName}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RestrictedRoleDefinition{}, authorizationv1alpha1.TargetNameField,
		func(obj client.Object) []string {
			rrd, ok := obj.(*authorizationv1alpha1.RestrictedRoleDefinition)
			if !ok || rrd.Spec.TargetName == "" {
				return nil
			}
			return []string{rrd.Spec.TargetName}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RestrictedRoleDefinition{}, authorizationv1alpha1.TargetRoleField,
		func(obj client.Object) []string {
			rrd, ok := obj.(*authorizationv1alpha1.RestrictedRoleDefinition)
			if !ok || rrd.Spec.TargetRole == "" {
				return nil
			}
			return []string{rrd.Spec.TargetRole}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RestrictedRoleDefinition{}, authorizationv1alpha1.TargetNamespaceField,
		func(obj client.Object) []string {
			rrd, ok := obj.(*authorizationv1alpha1.RestrictedRoleDefinition)
			if !ok || rrd.Spec.TargetNamespace == "" {
				return nil
			}
			return []string{rrd.Spec.TargetNamespace}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RestrictedBindDefinition{}, authorizationv1alpha1.PolicyRefField,
		func(obj client.Object) []string {
			rbd, ok := obj.(*authorizationv1alpha1.RestrictedBindDefinition)
			if !ok || rbd.Spec.PolicyRef.Name == "" {
				return nil
			}
			return []string{rbd.Spec.PolicyRef.Name}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RestrictedRoleDefinition{}, authorizationv1alpha1.PolicyRefField,
		func(obj client.Object) []string {
			rrd, ok := obj.(*authorizationv1alpha1.RestrictedRoleDefinition)
			if !ok || rrd.Spec.PolicyRef.Name == "" {
				return nil
			}
			return []string{rrd.Spec.PolicyRef.Name}
		})
	Expect(err).NotTo(HaveOccurred())

	err = mgr.GetFieldIndexer().IndexField(ctx, &authorizationv1alpha1.RBACPolicy{}, authorizationv1alpha1.HasDefaultAssignmentField,
		func(obj client.Object) []string {
			policy, ok := obj.(*authorizationv1alpha1.RBACPolicy)
			if !ok {
				return nil
			}
			if policy.Spec.DefaultAssignment == nil {
				return []string{"false"}
			}
			return []string{"true"}
		})
	Expect(err).NotTo(HaveOccurred())

	// +kubebuilder:scaffold:webhook

	go func() {
		defer GinkgoRecover()
		err = mgr.Start(ctx)
		Expect(err).NotTo(HaveOccurred())
	}()

	// wait for the webhook server to get ready
	dialer := &net.Dialer{Timeout: time.Second}
	addrPort := fmt.Sprintf("%s:%d", webhookInstallOptions.LocalServingHost, webhookInstallOptions.LocalServingPort)
	Eventually(func() error {
		conn, err := tls.DialWithDialer(dialer, "tcp", addrPort, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			return err
		}
		return conn.Close()
	}, "10s", "250ms").Should(Succeed())

})

var _ = AfterSuite(func() {
	cancel()
	By("tearing down the test environment")
	err := testEnv.Stop()
	Expect(err).NotTo(HaveOccurred())
})
