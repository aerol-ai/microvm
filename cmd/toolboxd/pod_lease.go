package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
)

// Pod mode's lease fence (plans/security-gaps-m1-m4.md §6.4, eng review
// D17). In the default install a guard on the machine freezes a sandbox
// once sandboxd's ownership lease runs out, so a sandbox the cluster may
// recreate on another node stops running here (internal/supervisor
// LeaseGuard). In pod mode the sandbox is a pod, and a dead or cut-off
// worker stops nothing. So toolboxd, PID 1 of the sandbox container
// (restartPolicy Never), holds a lease of its own. Its worker renews it
// over the pinned mTLS link, and only while the worker's own ownership
// lease holds (internal/service PodLeaseEnd). When it runs out, toolboxd
// ends every process of the sandbox and exits: the container ends, and
// the kubelet starts nothing again. It ends rather than freezes: as PID 1
// leaving, it takes every process in the container with it, which no
// signal sent one by one can promise.
//
// The pod spec turns the fence on (podtrust.LeaseEnv, the most one
// renewal may give); only failover.policy=recreate sandboxes in cluster
// mode have it. Before its first grant the lease is not running: the
// image's command is held back until the adopt, and the adopt is refused
// without a live grant, so nothing of the sandbox runs without a lease.
//
// Every time is on this process's own clock (leaseClock), and a renewal
// names the end on that clock: the worker turns its own lease end into
// one through a reading this process sent it before (podtrust.LeaseGrant).
// A grant only ever moves the end later, never past now plus the most one
// renewal may give, and never revives a lease that has run out.

// podLeaseExitCode is toolboxd's exit code when its lease ran out
// (EX_TEMPFAIL): the pod ends Failed with it, and the termination message
// says why. The worker reads both to tell a lease end from the sandbox's
// own exit (podtrust.LeaseEndExitCode, podtrust.LeaseEndMessage).
const podLeaseExitCode = podtrust.LeaseEndExitCode

// maxLeaseBody bounds one renewal: two small fields.
const maxLeaseBody = 4 << 10

var (
	errLeaseEnded   = errors.New("lease: this sandbox's lease has run out; it is ending")
	errAdoptNoLease = errors.New("adopt: the worker has given this sandbox no live lease")
)

// podLease is one toolboxd's lease. The zero until means no grant yet.
type podLease struct {
	max  time.Duration
	boot string
	// now reads the lease clock; false when it cannot be read, which
	// counts as run out (fail closed).
	now    func() (time.Duration, bool)
	end    func(reason string)
	logger *slog.Logger

	mu      sync.Mutex
	until   time.Duration
	granted bool
	ended   bool
}

func newPodLease(limit time.Duration, logger *slog.Logger, end func(string)) *podLease {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return &podLease{max: limit, boot: hex.EncodeToString(raw), now: leaseClock, end: end, logger: logger}
}

// lapsedLocked reports whether a granted lease has run out at now.
func (l *podLease) lapsedLocked(now time.Duration, ok bool) bool {
	return l.granted && (!ok || now >= l.until)
}

// endLocked marks the lease ended and returns whether this call did it,
// so the caller runs end exactly once, outside the lock.
func (l *podLease) endLocked() bool {
	if l.ended {
		return false
	}
	l.ended = true
	return true
}

// grant applies g and answers with the lease's state. A lease that has run
// out ends the sandbox instead, however late the grant: once out, out.
func (l *podLease) grant(g podtrust.LeaseGrant) (podtrust.LeaseState, error) {
	l.mu.Lock()
	now, ok := l.now()
	if l.ended || l.lapsedLocked(now, ok) {
		fire := l.endLocked()
		l.mu.Unlock()
		if fire {
			l.end(podtrust.LeaseEndReason)
		}
		return podtrust.LeaseState{}, errLeaseEnded
	}
	if ok && g.Boot == l.boot && g.UntilMs > 0 {
		until := time.Duration(g.UntilMs) * time.Millisecond
		until = min(until, now+l.max)
		if until > now && until > l.until {
			l.until, l.granted = until, true
		}
	}
	st := podtrust.LeaseState{Boot: l.boot, NowMs: now.Milliseconds(), UntilMs: l.until.Milliseconds()}
	l.mu.Unlock()
	return st, nil
}

// live reports a lease granted and not run out: what an adopt needs.
func (l *podLease) live() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, ok := l.now()
	return l.granted && !l.ended && ok && now < l.until
}

// check ends the sandbox once a granted lease has run out.
func (l *podLease) check() {
	l.mu.Lock()
	now, ok := l.now()
	fire := l.lapsedLocked(now, ok) && l.endLocked()
	l.mu.Unlock()
	if fire {
		l.end(podtrust.LeaseEndReason)
	}
}

// run checks every interval until stop closes.
func (l *podLease) run(stop <-chan struct{}, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		l.check()
		select {
		case <-stop:
			return
		case <-t.C:
		}
	}
}

// leaseCheckEvery is how often a lease whose renewals give at most limit
// is checked: a small part of it, so the end lands at most that late.
func leaseCheckEvery(limit time.Duration) time.Duration {
	return min(max(limit/30, 10*time.Millisecond), 500*time.Millisecond)
}

// ServeHTTP is the renewal: POST a podtrust.LeaseGrant at
// podtrust.LeasePath. Only the worker reaches it (the mTLS listener checked
// its certificate, and the worker pinned this listener's key).
func (l *podLease) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != podtrust.LeasePath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "lease: POST only", http.StatusMethodNotAllowed)
		return
	}
	var g podtrust.LeaseGrant
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLeaseBody)).Decode(&g); err != nil {
		http.Error(w, "lease: the body is not a lease grant", http.StatusBadRequest)
		return
	}
	st, err := l.grant(g)
	if err != nil {
		http.Error(w, err.Error(), http.StatusGone)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(st)
}

// guard answers 503 for every call once the lease has run out, so the
// sandbox serves nothing in the moment before the process ends.
func (l *podLease) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		now, ok := l.now()
		out := l.ended || l.lapsedLocked(now, ok)
		l.mu.Unlock()
		if out {
			l.check()
			http.Error(w, errLeaseEnded.Error(), http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Test seams for ending the sandbox: the termination message's file (the
// kubelet shows it as the container's end message), and the exit used when
// main gave none (main gives exitAfterLogs, so the log line is written).
var (
	terminationLogPath = "/dev/termination-log"
	podExitFn          = os.Exit
	killFn             = syscall.Kill
	getpidFn           = os.Getpid
)

// endPodSandbox ends every process of the sandbox, then toolboxd itself
// through exit.
// As PID 1 of the container it signals every process in it (kill -1) and
// exits, and the kernel ends whatever is left when PID 1 goes. Not PID 1
// (never in a pod; a test), it ends only the image command's process group:
// kill -1 from anything else would reach far beyond the sandbox.
func endPodSandbox(logger *slog.Logger, reason string, exit func(int)) {
	logger.Error("pod mode: "+reason+"; ending the sandbox so it never runs in two places", "exit_code", podLeaseExitCode)
	_ = os.WriteFile(terminationLogPath, []byte("aerolvm: "+reason), 0o644)
	if getpidFn() == 1 {
		_ = killFn(-1, syscall.SIGKILL)
	} else if pid := int(userCommandPID.Load()); pid > 0 {
		_ = killFn(-pid, syscall.SIGKILL)
	}
	exit(podLeaseExitCode)
}
