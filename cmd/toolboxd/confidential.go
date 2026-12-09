package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/attestbox"
	"github.com/aerol-ai/microvm/pkg/nsm"
)

// The agent of a confidential sandbox (plans/security-gaps-m1-m4.md §5.1,
// §5.2 point 4; eng review D7, D12). The measured init starts it with the
// profile it measured into PCR17 (SB_TOOLBOX_PROFILE), which the host
// cannot set:
//
//   - open: every route, as on any sandbox. The host can run commands in
//     the guest, so a secret the guest holds is the host's too.
//   - sealed: the host can run nothing in the guest and read nothing from
//     it: no commands, files, sessions, terminals, processes, git or code
//     interpreter. What stays is what the sandbox needs to be reached and
//     to get its token: health and version, the port proxy to the
//     sandbox's own servers (on the guest's own address, never loopback:
//     see sealedProxyHost), the allowed ports, and the attested token
//     routes below. A customer's key policy that pins PCR17 to sealed
//     releases its keys only to such a guest.
//
// On any confidential guest the token never arrives in the clear (PUT
// /admin/identity/token is refused): sandboxd asks the agent for an
// attestation on a server's nonce, with a key the agent makes for that one
// document (POST /admin/identity/attest); the server checks the document
// (D12) and seals the token to that key; the agent opens it (POST
// /admin/identity/sealed-token) and writes the token file the cloud SDKs
// read. The private key never leaves the agent's memory and is dropped
// after one use or two minutes.

// toolboxProfileEnv is the measured profile (cmd/aerolvm-guest-init
// agentProfileEnv). Empty on any guest that is not confidential.
const toolboxProfileEnv = "SB_TOOLBOX_PROFILE"

const (
	profileOpen   = "open"
	profileSealed = "sealed"
)

// toolboxProfile is the profile this agent keeps, read once at start.
var toolboxProfile = strings.TrimSpace(os.Getenv(toolboxProfileEnv))

func confidentialGuest() bool { return toolboxProfile != "" }

// agentSettingsFromInit reports a confidential guest's agent (getenv's
// measured profile is set). Its settings come from its measured init
// alone, which never passes an image's SB_ or AEROLVM_ names
// (cmd/aerolvm-guest-init reservedEnv), and it starts the program BOOT
// measured itself: at once, or, with a cloud identity, once its first
// token is written (first_token.go). So it never starts parked, in pod
// mode or as an export helper, whatever its environment says.
func agentSettingsFromInit(getenv func(string) string) bool {
	return strings.TrimSpace(getenv(toolboxProfileEnv)) != ""
}

// parkedRequested reports whether the agent starts parked: a warm-pool
// container (SB_POOL_PARKED) or a pod waiting for its worker. Never on a
// confidential guest (agentSettingsFromInit; pod mode is refused there).
func parkedRequested(getenv func(string) string, pod *podModeConfig) bool {
	if agentSettingsFromInit(getenv) {
		return false
	}
	return strings.TrimSpace(getenv("SB_POOL_PARKED")) == "1" || pod != nil
}

// sealedRoute reports whether a sealed agent serves r: see above. Every
// other route answers 403.
func sealedRoute(r *http.Request) bool {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && (p == "/" || p == "/health" || p == "/version" || p == "/clone-generation"):
		return true
	case strings.HasPrefix(p, "/proxy/"):
		return true
	case r.Method == http.MethodPost && (p == "/admin/allowed-ports" || p == attestPath || p == sealedTokenPath):
		return true
	}
	return false
}

// The port proxy of a sealed agent. On any other sandbox /proxy/<port>
// dials the port on 127.0.0.1. A sealed agent must not: the host holds the
// toolbox token and sets the allowed ports (POST /admin/allowed-ports), so a
// loopback dial would hand it what a program binds to 127.0.0.1 so that
// nothing outside the guest reaches it. A sealed agent dials the guest's
// own network address instead. The host reaches a listener there over the
// TAP already, so the proxy gives it nothing new: what the sandbox serves
// on every address stays reachable, a loopback-only listener does not, and
// a program that trusts loopback callers never sees one. The address comes
// from the interfaces, not from the agent's env (the host writes that), and
// a loopback address is never taken, whatever interface carries it.

// guestAddrs lists this machine's addresses; tests replace it.
var guestAddrs = net.InterfaceAddrs

// sealedProxyHost is the address a sealed agent's proxy dials: the first
// IPv4 address that is not loopback, unspecified, link-local or multicast.
func sealedProxyHost() (string, error) {
	addrs, err := guestAddrs()
	if err != nil {
		return "", fmt.Errorf("the guest's addresses: %w", err)
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipn.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
			continue
		}
		return ip.String(), nil
	}
	return "", errors.New("the guest has no network address of its own to reach the port on")
}

// errSealed is a route a sealed agent refuses; errPlaintextToken is a
// token pushed in the clear to any confidential guest.
const (
	errSealed         = "refused: this confidential sandbox's profile is sealed; the host cannot run commands in it or read its files"
	errPlaintextToken = "refused: a confidential sandbox's token arrives sealed to a key its agent made (POST /admin/identity/attest)"
)

const (
	attestPath      = "/admin/identity/attest"
	sealedTokenPath = "/admin/identity/sealed-token"
	// attestKeyBits is the key a document carries: the smallest a server
	// seals to, the fastest to make.
	attestKeyBits = 2048
	// attestKeyTTL is how long a key waits for its sealed token: the
	// server answers in a second or two.
	attestKeyTTL = 2 * time.Minute
	// maxAttestKeys bounds the keys waiting at once: sandboxd asks for one
	// at a time per sandbox; a few cover a retry.
	maxAttestKeys = 4
	// maxNonce is the most nonce bytes a document carries (the NSM's own
	// limit is 512).
	maxNonce = 512
	// maxSealedToken bounds a sealed-token body: a token is a few KB.
	maxSealedToken = 64 << 10
)

// attestKeys are the keys made for documents, by key id, until their
// sealed token arrives or they expire.
type attestKeys struct {
	mu   sync.Mutex
	keys map[string]attestKey
}

type attestKey struct {
	priv    *rsa.PrivateKey
	expires time.Time
}

var pendingKeys = &attestKeys{keys: map[string]attestKey{}}

// Seams for tests.
var (
	nsmAttest = nsm.Attest
	attestNow = time.Now
	newRSAKey = func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, attestKeyBits) }
)

func (k *attestKeys) put(id string, priv *rsa.PrivateKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := attestNow()
	for kid, v := range k.keys {
		if now.After(v.expires) {
			delete(k.keys, kid)
		}
	}
	for len(k.keys) >= maxAttestKeys {
		oldest := ""
		for kid, v := range k.keys {
			if oldest == "" || v.expires.Before(k.keys[oldest].expires) {
				oldest = kid
			}
		}
		delete(k.keys, oldest)
	}
	k.keys[id] = attestKey{priv: priv, expires: now.Add(attestKeyTTL)}
}

// take removes and returns the key, if it is still waiting.
func (k *attestKeys) take(id string) (*rsa.PrivateKey, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.keys[id]
	delete(k.keys, id)
	if !ok || attestNow().After(v.expires) {
		return nil, false
	}
	return v.priv, true
}

// handleAttest makes a key and asks the NSM for a document on the
// caller's nonce carrying it: {"nonce": base64} → {"document": base64 of
// the NSM's answer, "key_id": hex}.
func (s *server) handleAttest(w http.ResponseWriter, r *http.Request) {
	if !confidentialGuest() {
		writeError(w, http.StatusConflict, "not a confidential sandbox")
		return
	}
	var body struct {
		Nonce string `json:"nonce"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	nonce, err := base64.StdEncoding.DecodeString(body.Nonce)
	if err != nil || len(nonce) == 0 || len(nonce) > maxNonce {
		writeError(w, http.StatusBadRequest, "nonce must be 1 to 512 bytes, base64")
		return
	}
	priv, err := newRSAKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "make a key")
		return
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "make a key")
		return
	}
	answer, err := nsmAttest(nonce, spki)
	if errors.Is(err, nsm.ErrUnavailable) {
		writeError(w, http.StatusNotImplemented, "no Nitro Security Module in this guest")
		return
	}
	if err != nil {
		s.logger.Error("attestation for a token refresh failed", "error", err)
		writeError(w, http.StatusBadGateway, "the NSM gave no document")
		return
	}
	sum := sha256.Sum256(spki)
	kid := hex.EncodeToString(sum[:])
	pendingKeys.put(kid, priv)
	writeJSON(w, http.StatusOK, map[string]string{"document": base64.StdEncoding.EncodeToString(answer), "key_id": kid})
}

// handleSealedToken opens a token sealed to a key handleAttest made and
// writes it where the cloud SDKs read it: {"key_id": hex, "sealed":
// base64}. The key is used once.
func (s *server) handleSealedToken(w http.ResponseWriter, r *http.Request) {
	if !confidentialGuest() {
		writeError(w, http.StatusConflict, "not a confidential sandbox")
		return
	}
	var body struct {
		KeyID  string `json:"key_id"`
		Sealed string `json:"sealed"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSealedToken)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	sealed, err := base64.StdEncoding.DecodeString(body.Sealed)
	if err != nil {
		writeError(w, http.StatusBadRequest, "sealed must be base64")
		return
	}
	priv, ok := pendingKeys.take(strings.TrimSpace(body.KeyID))
	if !ok {
		writeError(w, http.StatusConflict, "no key waits under that key_id: attest again")
		return
	}
	raw, err := attestbox.Open(priv, sealed)
	if err != nil {
		writeError(w, http.StatusBadRequest, "the sealed token does not open with that key")
		return
	}
	defer clear(raw)
	token := strings.TrimSpace(string(raw))
	if !compactJWT(token) {
		writeError(w, http.StatusBadRequest, "the sealed token is not a compact JWT")
		return
	}
	if err := writeIdentityToken(identityTokenDir, token); err != nil {
		// The error names paths and syscalls only, never the token.
		s.logger.Error("identity token not written; cloud SDKs keep the previous token", "error", err)
		writeError(w, http.StatusInternalServerError, "identity token not written")
		return
	}
	// A program held for its first token starts now (first_token.go).
	firstToken.written()
	w.WriteHeader(http.StatusNoContent)
}
