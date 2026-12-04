package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// A confidential sandbox's token after boot (plans/security-gaps-m1-m4.md
// §5.2 point 4; eng review D7, D12). Its guest's init got a token at boot,
// for the disk key, and dropped it; the workload's token comes the same
// way, never in the clear. Each delivery (the first one after a create or
// a start, and each refresh) is a full release:
//
//	nonce    from a server (GuestReleaseNonce)
//	attest   the agent makes a new key and asks its NSM for a document on
//	         the nonce carrying it (POST /admin/identity/attest)
//	release  a server checks the document (D12) and seals the token to
//	         that key (ReleaseGuestToken, which writes the audit record)
//	deliver  the agent opens it and writes the token file
//	         (POST /admin/identity/sealed-token)
//
// This node carries the nonce, the document and the sealed token, and can
// open none of them. The sandbox's row records the token's key id and
// expiry, as a plain push does, so the refresher finds it due again.

const (
	identityAttestPath      = "/admin/identity/attest"
	identitySealedTokenPath = "/admin/identity/sealed-token"
	// maxAttestAnswer bounds the agent's answer: an NSM answer is at most
	// 12 KiB, base64 makes it 16.
	maxAttestAnswer = 64 << 10
)

// pushConfidentialToken is pushIdentityToken for a confidential sandbox,
// once its role tag is known to be still allowed.
func (s *Service) pushConfidentialToken(ctx context.Context, sb *models.Sandbox, _ store.SandboxIdentity, why string) error {
	nonce, err := s.GuestReleaseNonce(ctx, sb.ID)
	if err != nil {
		return fmt.Errorf("%w: a nonce: %v", errIdentitySign, err)
	}
	var attested struct {
		Document string `json:"document"`
		KeyID    string `json:"key_id"`
	}
	if err := s.toolboxIdentityCall(ctx, sb, identityAttestPath, map[string]string{"nonce": base64.StdEncoding.EncodeToString(nonce)}, &attested); err != nil {
		return err
	}
	doc, err := base64.StdEncoding.DecodeString(attested.Document)
	if err != nil || len(doc) == 0 || attested.KeyID == "" {
		return errors.New("push identity token: the agent's attestation is not a document")
	}
	rel, err := s.ReleaseGuestToken(ctx, sb.ID, nonce, doc)
	if err != nil {
		return fmt.Errorf("%w: %w", errIdentitySign, err)
	}
	if err := s.toolboxIdentityCall(ctx, sb, identitySealedTokenPath,
		map[string]string{"key_id": attested.KeyID, "sealed": base64.StdEncoding.EncodeToString(rel.Sealed)}, nil); err != nil {
		return err
	}
	if err := s.store.RecordIdentityTokenPushed(context.WithoutCancel(ctx), sb.ID, rel.KeyID, rel.Expires); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.logger.Warn("identity: record a delivered token", "sandbox_id", sb.ID, "error", err)
	}
	identityTokensIssued.Add(why, 1)
	return nil
}

// toolboxIdentityCall POSTs body to the sandbox's agent at path and
// decodes its answer into out (nil: none expected).
func (s *Service) toolboxIdentityCall(ctx context.Context, sb *models.Sandbox, path string, body, out any) error {
	if s.identity.confidentialCall != nil {
		return s.identity.confidentialCall(ctx, sb, path, body, out)
	}
	endpoint, err := s.toolboxEndpointForSandbox(ctx, sb)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, identityPushTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, strings.TrimRight(endpoint.URL, "/")+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+endpoint.Token)
	client := identityPushClient
	if endpoint.Transport != nil {
		client = &http.Client{Transport: endpoint.Transport, Timeout: identityPushTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("push identity token: %w", err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxAttestAnswer))
	switch {
	case resp.StatusCode == http.StatusNotFound && resp.Header.Get("X-Toolbox-Route") == "none":
		return errIdentityToolboxTooOld
	case resp.StatusCode/100 != 2:
		return fmt.Errorf("push identity token: toolboxd answered %d on %s", resp.StatusCode, path)
	case out == nil:
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("push identity token: toolboxd's answer on %s: %w", path, err)
	}
	return nil
}
