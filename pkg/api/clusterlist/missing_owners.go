package clusterlist

import (
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/pkg/api/apihttp"
)

// ErrOwnersNotAsked is the error WarnMissingOwners logs: the owners named
// were not asked at all, so there is no transport error to log.
var ErrOwnersNotAsked = errors.New("not asked: no live member with an internal address and a role that owns sandboxes")

// missingOwnersLog spaces out WarnMissingOwners' lines: every list call
// that needs a dead owner meets it again.
var missingOwnersLog apihttp.LogLimiter

// WarnMissingOwners logs the owners a list page needed and could not ask:
// the missing list SelectPeersForPage returns (no live member, no internal
// URL, or a role that cannot own sandboxes). The answer only says the page
// may be partial (HeaderPartial), because tenants never see node names, so
// the log is where an operator finds the owners. Owners that were asked and
// failed are logged by the merge (Options.Warn). At most one line per
// apihttp.LogLimitEvery; a line after a gap counts the ones held back and
// names up to apihttp.MaxHeldKeys of the owners they named. A nil warn or
// an empty list logs nothing.
func WarnMissingOwners(warn func(msg, peer string, err error), missing []string) {
	if warn == nil || len(missing) == 0 {
		return
	}
	ok, n, held := missingOwnersLog.Allow(missing...)
	if !ok {
		return
	}
	err := ErrOwnersNotAsked
	if n > 0 {
		err = fmt.Errorf("%w (%d similar lines held back, naming %s)", ErrOwnersNotAsked, n, strings.Join(held, ","))
	}
	warn("cluster list: owners this page needs could not be asked", strings.Join(missing, ","), err)
}

// ResetLogLimits lets the next missing-owners line through at once. Tests
// in the packages that list (v1 and the facades) call it, so one test's
// line does not hold back the next test's.
func ResetLogLimits() { missingOwnersLog.Reset() }
