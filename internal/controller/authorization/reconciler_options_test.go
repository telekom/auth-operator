// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
//
// SPDX-License-Identifier: Apache-2.0

package authorization

import (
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
