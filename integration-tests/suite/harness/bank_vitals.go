package harness

import (
	"fmt"
	"strconv"
	"strings"
)

// The bank churn soak's sample of one node (suite/bank_scale_test.go,
// UC-336). The script and its parser live here, outside the integration
// build tag, as SoakNodeScript does, so the rule that turns a bad sample
// into an error is unit-tested offline: a sample of zeros read as real
// would hide the leaks the soak exists to catch.

// BankNodeVitals is what the churn soak samples on every node.
type BankNodeVitals struct {
	RSSKB    int64 `json:"rss_kb"`
	FDs      int64 `json:"fds"`
	Threads  int64 `json:"threads"`
	Veths    int64 `json:"veths"`
	Taps     int64 `json:"taps"`
	FWRules  int64 `json:"fw_rules"`
	MemAvail int64 `json:"mem_avail_kb"`
}

// BankVitalsScript prints one key=value line per reading. It reads
// sandboxd.service's main process (its MainPID), not a process found by
// name: pidof also lists the egress gateway, the WASM workers and the V8
// jail shim, which run the same binary, in no set order. With no main
// process it prints the pid line alone and stops, so it never reads
// /proc/0, or /proc/ with an empty pid. threads is read last of the three
// process readings. Once a process that ended is reaped, its proc folder
// is gone and threads comes back empty. Before that, a dead process still
// shows one thread, but no resident memory and no open descriptors, so
// ParseBankVitals checks all three.
const BankVitalsScript = `sudo sh -c 'p=$(systemctl show -p MainPID --value sandboxd)
echo pid=${p:-0}
case "$p" in ""|0|*[!0-9]*) exit 0 ;; esac
echo rss=$(awk "/VmRSS/ {print \$2}" /proc/$p/status)
echo fds=$(ls /proc/$p/fd | wc -l)
echo threads=$(awk "/Threads/ {print \$2}" /proc/$p/status)
echo veths=$(ip -o link show type veth 2>/dev/null | wc -l)
echo taps=$(ip -o link show type tun 2>/dev/null | wc -l)
echo fw=$( (iptables-save 2>/dev/null; nft list ruleset 2>/dev/null) | wc -l)
echo avail=$(awk "/MemAvailable/ {print \$2}" /proc/meminfo)'`

// ParseBankVitals reads BankVitalsScript's output. Lines it does not know
// (an SSH banner, a sudo warning) are ignored. A sample is an error, never
// a row of zeros, when sandboxd.service has no main process (stopped, or
// between restarts), or when that process ended before it was read: a live
// sandboxd always has resident memory, open descriptors and at least one
// thread. The descriptor check covers a process that died after the
// memory read and was not yet reaped at the thread read: it still shows
// one thread, but no descriptors. The soak's baseline and final samples
// then stop the test, and a sample taken during the soak is skipped.
func ParseBankVitals(out string) (BankNodeVitals, error) {
	var v BankNodeVitals
	var pid int64
	for _, l := range strings.Split(out, "\n") {
		k, val, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		switch k {
		case "pid":
			pid = n
		case "rss":
			v.RSSKB = n
		case "fds":
			v.FDs = n
		case "threads":
			v.Threads = n
		case "veths":
			v.Veths = n
		case "taps":
			v.Taps = n
		case "fw":
			v.FWRules = n
		case "avail":
			v.MemAvail = n
		}
	}
	if pid <= 0 {
		return BankNodeVitals{}, fmt.Errorf("sandboxd.service has no main process to sample: %s", strings.TrimSpace(snippet([]byte(out))))
	}
	if v.RSSKB <= 0 || v.FDs <= 0 || v.Threads <= 0 {
		return BankNodeVitals{}, fmt.Errorf("sandboxd's main process (pid %d) ended before it was read: %s", pid, strings.TrimSpace(snippet([]byte(out))))
	}
	return v, nil
}
