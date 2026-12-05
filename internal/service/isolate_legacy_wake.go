package service

import "github.com/aerol-ai/microvm/pkg/models"

// isolateLegacyLazyStop reports whether sb is a V8-isolate row that an
// older sandboxd marked stopped only because its isolate was not loaded.
// Before this build, the isolate driver reported a sandbox stopped when the
// idle reaper freed its group, when a restart left it with no isolate, or
// when a start of a running one with outbound rules was refused; reconcile
// copied that to the row. The sandbox still answered its next request or
// exec: the driver loaded it on demand. This build loads a stopped isolate
// only through a start, so such a row wakes on traffic through the
// serverless wake (EnsureSandboxAwakeForHTTP), which starts it with
// admission, as for a wake-armed serverless sandbox. Nothing is flipped at
// boot: only a sandbox that gets traffic takes capacity.
//
// Each field is there to tell such a row from a stop that must hold:
//   - status stopped, reason "reconcile": what reconcile wrote. A stop call
//     writes user_stop, the lifecycle writes idle or max_age, and so on.
//   - last_error empty: a start of the row that failed (a lost bundle)
//     keeps the reason and sets last_error. It stays stopped.
//   - exit_code NULL: reconcile writes none; a stop with an exit code is
//     not this.
//   - not fleet_suspended: an operator's fleet suspend of the row keeps
//     its reason (the status does not change) and sets the flag.
//
// It matches only rows from older builds: this build writes a reconcile
// stop for an isolate in no normal path (the driver changes a sandbox's
// status only in create, start, stop and the boot step). One edge: a stop
// whose runtime step worked but whose row write failed leaves the row
// started and the isolate stopped, so reconcile writes this. That stop
// returned an error to its caller, so waking the sandbox on traffic is
// acceptable. A stop of a row this matches records its own reason
// (stopSandboxLocked), so it no longer matches.
//
// Rows from v0.6.11 or older carry no reason at all and do not match: they
// stay stopped until started. A stop sent on an older build to an isolate
// that already showed "stopped (reconcile)" kept that reason (a write that
// keeps the status keeps the reason), so such a row still wakes on
// traffic, as it also did on the older build.
func isolateLegacyLazyStop(sb *models.Sandbox) bool {
	return sb != nil &&
		sb.Runtime == models.RuntimeIsolate &&
		sb.Status == models.SandboxStatusStopped &&
		sb.StatusReason == models.StatusReasonReconcile &&
		sb.LastError == "" &&
		sb.ExitCode == nil &&
		!sb.FleetSuspended
}

// legacyIsolateWakes reports whether traffic wakes sb as an older build's
// lazy isolate. Same rollout gate as the serverless wake: with
// SB_ENABLE_SERVERLESS off there is no wake ingress, and the row stays
// stopped until started.
func (s *Service) legacyIsolateWakes(sb *models.Sandbox) bool {
	return s.cfg.EnableServerless && isolateLegacyLazyStop(sb)
}
