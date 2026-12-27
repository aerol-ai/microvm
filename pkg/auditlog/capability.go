package auditlog

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ErrCapabilityMismatch: the capability is well formed but its mac is not
// this key's. The ingest tries the previous key on it, during a key
// rotation (#2059).
var ErrCapabilityMismatch = errors.New("auditlog: capability mac mismatch")

// ErrCapabilityExpired: the mac is this key's, and the expiry has passed.
var ErrCapabilityExpired = errors.New("auditlog: capability expired")

const (
	// CapabilitySep separates HMAC capability fields.
	CapabilitySep = "|"
	// DefaultCapabilityTTL bounds how long a worker may emit egress events
	// with a given capability without refresh.
	DefaultCapabilityTTL = 24 * time.Hour
)

// LocalIncarnationID derives a stable, non-secret lifecycle identifier from
// the per-create toolbox token. The token is regenerated whenever a sandbox
// ID is reused, so stale worker capabilities cannot cross into a replacement
// lifecycle. Only the digest is retained in audit ACL/event records.
func LocalIncarnationID(sandboxID, toolboxToken string) string {
	sandboxID = strings.TrimSpace(sandboxID)
	toolboxToken = strings.TrimSpace(toolboxToken)
	if sandboxID == "" || toolboxToken == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("aerolvm-audit-incarnation\x00" + sandboxID + "\x00" + toolboxToken))
	return hex.EncodeToString(sum[:])
}

// MintEgressCapability returns HMAC(sandboxID|incarnationID|expiry, key)
// hex-encoded as sandboxID|incarnationID|expiryUnix|mac. key is typically
// SB_AUDIT_INGEST_TOKEN (or a derived key). The mac binds the sandbox so a
// stolen capability for one sandbox cannot forge another sandbox's events.
func MintEgressCapability(key, sandboxID, incarnationID string, expiry time.Time) (string, error) {
	key = strings.TrimSpace(key)
	sandboxID = strings.TrimSpace(sandboxID)
	incarnationID = strings.TrimSpace(incarnationID)
	if key == "" || sandboxID == "" || incarnationID == "" {
		return "", fmt.Errorf("auditlog: capability requires key, sandbox_id, and incarnation_id")
	}
	if expiry.IsZero() {
		expiry = time.Now().UTC().Add(DefaultCapabilityTTL)
	}
	expUnix := expiry.UTC().Unix()
	mac := hmacEgressCapability(key, sandboxID, incarnationID, expUnix)
	return strings.Join([]string{sandboxID, incarnationID, strconv.FormatInt(expUnix, 10), mac}, CapabilitySep), nil
}

// ParseAndVerifyEgressCapability checks the HMAC and expiry. On success it
// returns the bound sandboxID and incarnationID (never trust client body for
// those fields when a capability is present).
func ParseAndVerifyEgressCapability(key, capability string, now time.Time) (sandboxID, incarnationID string, err error) {
	key = strings.TrimSpace(key)
	capability = strings.TrimSpace(capability)
	if key == "" || capability == "" {
		return "", "", fmt.Errorf("auditlog: missing capability")
	}
	parts := strings.Split(capability, CapabilitySep)
	if len(parts) != 4 {
		return "", "", fmt.Errorf("auditlog: malformed capability")
	}
	sandboxID = strings.TrimSpace(parts[0])
	incarnationID = strings.TrimSpace(parts[1])
	expUnix, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || sandboxID == "" || incarnationID == "" {
		return "", "", fmt.Errorf("auditlog: malformed capability")
	}
	want := hmacEgressCapability(key, sandboxID, incarnationID, expUnix)
	if !hmac.Equal([]byte(want), []byte(parts[3])) {
		return "", "", ErrCapabilityMismatch
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if now.Unix() > expUnix {
		return "", "", ErrCapabilityExpired
	}
	return sandboxID, incarnationID, nil
}

// CapabilityFields reads a capability's sandbox, incarnation and expiry
// without checking its mac: for sandboxd to know when a capability it
// minted runs out, and for a worker to check that one it is handed names
// its own sandbox. Never a substitute for ParseAndVerifyEgressCapability.
func CapabilityFields(capability string) (sandboxID, incarnationID string, expiry time.Time, ok bool) {
	parts := strings.Split(strings.TrimSpace(capability), CapabilitySep)
	if len(parts) != 4 {
		return "", "", time.Time{}, false
	}
	expUnix, err := strconv.ParseInt(parts[2], 10, 64)
	sandboxID, incarnationID = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	if err != nil || sandboxID == "" || incarnationID == "" || parts[3] == "" {
		return "", "", time.Time{}, false
	}
	return sandboxID, incarnationID, time.Unix(expUnix, 0).UTC(), true
}

func hmacEgressCapability(key, sandboxID, incarnationID string, expUnix int64) string {
	msg := sandboxID + CapabilitySep + incarnationID + CapabilitySep + strconv.FormatInt(expUnix, 10)
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}
