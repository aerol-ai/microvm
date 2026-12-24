package observability

import (
	"expvar"
	"math"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// aerolvm_go_goroutines is the process's live goroutine count, read when
// scraped. A goroutine that never exits (a watcher per sandbox, a blocked
// send) is the leak a soak run looks for first (UC-482), and the daemon has
// no other window onto it short of /debug/pprof. Published from this
// package's init because pkg/api and pkg/daemon both import it, so every
// sandboxd registers it and /v1/metrics and the OTEL exporter, which walk
// every aerolvm_* expvar, export it with no change of their own.
func init() {
	expvar.Publish("aerolvm_go_goroutines", expvar.Func(func() any { return runtime.NumGoroutine() }))
	expvar.Publish("aerolvm_time_seconds", expvar.Func(func() any { return wallClockSeconds(time.Now()) }))
}

// wallClockSeconds is aerolvm_time_seconds: this host's wall clock in Unix
// seconds, read when scraped: node_exporter's node_time_seconds, from
// sandboxd. Less the scrape's own timestamp it is the host's clock skew against the
// Prometheus server, which the SandboxdClockSkew alert watches: a cell
// server's fleet tickets need the servers' clocks within 10 s of each
// other (setup/runbooks/byoc-fleet-tickets.md), and the shipped stack
// scrapes sandboxd but not node_exporter. The kernel's own offset reading
// cannot stand in: Linux holds it within 0.5 s, and chrony leaves it at 0.
func wallClockSeconds(now time.Time) float64 {
	// Whole seconds and the fraction apart: one float64 division of the
	// nanoseconds rounds the last digits.
	return float64(now.Unix()) + float64(now.Nanosecond())/1e9
}

type ExpvarSample struct {
	Name   string
	Labels []ExpvarLabel
	Int64  *int64
	Float  *float64
}

type ExpvarLabel struct {
	Name  string
	Value string
}

func CollectAerolVMExpvars() []ExpvarSample {
	var samples []ExpvarSample
	expvar.Do(func(kv expvar.KeyValue) {
		if !strings.HasPrefix(kv.Key, "aerolvm_") {
			return
		}
		collectExpvarSamples(kv.Key, kv.Value, nil, &samples)
	})
	return samples
}

func collectExpvarSamples(name string, v expvar.Var, labels []ExpvarLabel, samples *[]ExpvarSample) {
	if m, ok := v.(*expvar.Map); ok {
		depth := len(labels)
		labelName := "key"
		if depth > 0 {
			labelName = "key" + strconv.Itoa(depth+1)
		}
		m.Do(func(kv expvar.KeyValue) {
			childLabels := append(append([]ExpvarLabel(nil), labels...), ExpvarLabel{Name: labelName, Value: kv.Key})
			collectExpvarSamples(name, kv.Value, childLabels, samples)
		})
		return
	}
	if sample, ok := sampleFromExpvar(name, labels, v); ok {
		*samples = append(*samples, sample)
	}
}

func sampleFromExpvar(name string, labels []ExpvarLabel, v expvar.Var) (ExpvarSample, bool) {
	switch typed := v.(type) {
	case *expvar.Int:
		value := typed.Value()
		return ExpvarSample{Name: name, Labels: append([]ExpvarLabel(nil), labels...), Int64: &value}, true
	case *expvar.Float:
		value := typed.Value()
		if math.IsNaN(value) || math.IsInf(value, 0) {
			return ExpvarSample{}, false
		}
		return ExpvarSample{Name: name, Labels: append([]ExpvarLabel(nil), labels...), Float: &value}, true
	default:
		raw := strings.TrimSpace(v.String())
		if i, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return ExpvarSample{Name: name, Labels: append([]ExpvarLabel(nil), labels...), Int64: &i}, true
		}
		if f, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return ExpvarSample{Name: name, Labels: append([]ExpvarLabel(nil), labels...), Float: &f}, true
		}
		return ExpvarSample{}, false
	}
}
