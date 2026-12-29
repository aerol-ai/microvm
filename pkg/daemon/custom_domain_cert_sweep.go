package daemon

import (
	"context"

	"github.com/aerol-ai/microvm/pkg/api/ingressproxy"
)

// customDomainCertSweeper is the part of *service.Service the sweep's
// boot wiring uses. A test fakes it.
type customDomainCertSweeper interface {
	AttachCustomDomainIssuanceDone(done func(hostname string))
	StartCustomDomainCertSweep(ctx context.Context)
}

// startCustomDomainCertSweep starts the sweep that moves each custom
// domain's status as its certificate is issued or fails, and deletes a
// detached domain's certificate from the edge's storage (#132, #127).
//
// A domain the sweep sees ready ends its run on the ask-span gauge
// (#2623). The hook goes in before the sweep starts, so no pass runs
// without it. The sweep calls it on ready only: a failed try leaves the
// run going, so tries that keep failing stay on the gauge.
func startCustomDomainCertSweep(ctx context.Context, svc customDomainCertSweeper) {
	svc.AttachCustomDomainIssuanceDone(ingressproxy.RecordIssuanceReady)
	svc.StartCustomDomainCertSweep(ctx)
}
