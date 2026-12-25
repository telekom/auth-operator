// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

func TestControllerOptionsCapRetryBackoff(t *testing.T) {
	g := NewWithT(t)
	options := controllerOptions(3)
	g.Expect(options.MaxConcurrentReconciles).To(Equal(3))
	limiter := options.RateLimiter
	failing := reconcile.Request{NamespacedName: types.NamespacedName{Name: "failing"}}
	other := reconcile.Request{NamespacedName: types.NamespacedName{Name: "other"}}

	g.Expect(limiter.When(failing)).To(Equal(5 * time.Millisecond))
	g.Expect(limiter.When(failing)).To(Equal(10 * time.Millisecond))
	for range 100 {
		g.Expect(limiter.When(failing)).To(BeNumerically("<=", time.Minute))
	}
	g.Expect(limiter.When(failing)).To(Equal(time.Minute))
	g.Expect(limiter.When(other)).To(Equal(5*time.Millisecond), "objects back off independently")

	limiter.Forget(failing)
	g.Expect(limiter.When(failing)).To(Equal(5*time.Millisecond), "a success resets the backoff")
}

// Without controllerOptions a controller waits up to 1000 seconds between retries.
func TestControllersUseControllerOptions(t *testing.T) {
	g := NewWithT(t)
	files, err := filepath.Glob("*_controller.go")
	g.Expect(err).NotTo(HaveOccurred())
	controllers := 0
	for _, file := range files {
		source, err := os.ReadFile(file)
		g.Expect(err).NotTo(HaveOccurred())
		n := strings.Count(string(source), "ctrl.NewControllerManagedBy(")
		controllers += n
		g.Expect(strings.Count(string(source), "WithOptions(controllerOptions(concurrency))")).To(Equal(n), file)
	}
	g.Expect(controllers).To(BeNumerically(">=", 8))
}
