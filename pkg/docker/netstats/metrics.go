package netstats

import (
	"expvar"
	"time"

	"github.com/aerol-ai/microvm/internal/scaleobs"
)

var (
	pollTotal        = expvar.NewInt("aerolvm_netstats_poll_total")
	pollLastNanos    = expvar.NewInt("aerolvm_netstats_poll_last_nanos")
	pollLatency      = scaleobs.NewDurationBuckets("aerolvm_netstats_poll_latency_seconds_bucket")
	pollTargetsLast  = expvar.NewInt("aerolvm_netstats_targets_last")
	pollSamplesLast  = expvar.NewInt("aerolvm_netstats_samples_last")
	pollSamplesTotal = expvar.NewInt("aerolvm_netstats_samples_total")
	pollDroppedTotal = expvar.NewMap("aerolvm_netstats_dropped_samples_total")

	// Under direct-route bypass an established TCP socket counts as activity
	// for the idle sweep even when no bytes moved, so a sandbox that holds a
	// pooled database connection or a websocket open never idle-stops
	// (issue #121). These two show how many sandboxes that is: the counter
	// adds one per sandbox per poll, the gauge is the last poll's count.
	activeTCPFloorTotal = expvar.NewInt("aerolvm_netstats_active_tcp_floor_total")
	activeTCPFloorLast  = expvar.NewInt("aerolvm_netstats_active_tcp_floor_last")
)

// RecordActiveTCPFloor publishes one poll's count of sandboxes that moved no
// bytes and still counted as active, only because of an open TCP connection.
// The caller passes 0 when that floor is not in use, so the gauge never
// keeps a stale count.
func RecordActiveTCPFloor(held int) {
	activeTCPFloorTotal.Add(int64(held))
	activeTCPFloorLast.Set(int64(held))
}

func recordPoll(elapsed time.Duration, targets int, samples int, dropped map[string]int64) {
	pollTotal.Add(1)
	pollLastNanos.Set(elapsed.Nanoseconds())
	pollLatency.Observe(elapsed)
	pollTargetsLast.Set(int64(targets))
	pollSamplesLast.Set(int64(samples))
	pollSamplesTotal.Add(int64(samples))
	for reason, count := range dropped {
		if count > 0 {
			scaleobs.Add(pollDroppedTotal, reason, count)
		}
	}
}
