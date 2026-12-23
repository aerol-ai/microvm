// Package registry reads which manifest an image tag names, with the
// cluster's own pull secrets, so the operator can run every release image
// by digest (G9, plans/managed-sandbox-plane.md Phase 0). It uses the OCI
// client sandboxd already ships (oras-go, pkg/wasmmod), which knows the
// token logins of ghcr.io, ECR, Harbor and the rest; the operator only adds
// where the credentials come from.
package registry

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
)

// Login is one registry's credential from a pull secret.
type Login struct {
	Username string
	Password string
	// IdentityToken is a docker config's identitytoken: an OAuth2 refresh
	// token some registries (ACR) hand out in place of a password.
	IdentityToken string
}

// Logins are credentials by registry host (host or host:port).
type Logins map[string]Login

// dockerAuth is one entry of a docker config.
type dockerAuth struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	Auth          string `json:"auth"`
	IdentityToken string `json:"identitytoken"`
}

// AddDockerConfig adds the logins of a pull secret: a
// kubernetes.io/dockerconfigjson secret's .dockerconfigjson, or with
// legacy set, a kubernetes.io/dockercfg secret's .dockercfg (the same
// entries with no "auths" around them). A host already in l keeps its
// login: pull secrets are tried in their order, as the kubelet tries them.
func (l Logins) AddDockerConfig(raw []byte, legacy bool) error {
	var entries map[string]dockerAuth
	if legacy {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return fmt.Errorf("docker config: %w", err)
		}
	} else {
		var cfg struct {
			Auths map[string]dockerAuth `json:"auths"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return fmt.Errorf("docker config: %w", err)
		}
		entries = cfg.Auths
	}
	for key, a := range entries {
		host := hostOf(key)
		if host == "" {
			continue
		}
		if _, ok := l[host]; ok {
			continue
		}
		login := Login{Username: a.Username, Password: a.Password, IdentityToken: a.IdentityToken}
		if a.Auth != "" && login.Username == "" && login.Password == "" {
			dec, err := base64.StdEncoding.DecodeString(a.Auth)
			if err != nil {
				return fmt.Errorf("docker config: %s: auth is not base64", host)
			}
			user, pass, ok := strings.Cut(string(dec), ":")
			if !ok {
				return fmt.Errorf("docker config: %s: auth is not user:password", host)
			}
			login.Username, login.Password = user, pass
		}
		l[host] = login
	}
	return nil
}

// hostOf is a docker config key's registry: "https://ghcr.io/v1/" and
// "ghcr.io" are both ghcr.io.
func hostOf(key string) string {
	key = strings.TrimSpace(key)
	key = strings.TrimPrefix(strings.TrimPrefix(key, "https://"), "http://")
	if i := strings.IndexByte(key, '/'); i >= 0 {
		key = key[:i]
	}
	return strings.ToLower(key)
}

// Resolver reads tags from registries.
type Resolver struct {
	// Client is the HTTP client; nil uses one with a 30-second timeout.
	Client *http.Client
	// PlainHTTP says a registry host is spoken to without TLS; nil allows
	// it only on loopback (a test's server), never across the network.
	PlainHTTP func(host string) bool
}

// ErrNotTagged is a reference that names no tag to resolve.
var ErrNotTagged = errors.New("registry: the image names no tag")

// Digest returns the digest of the manifest ref (registry/repository:tag)
// names: for a multi-arch image its index, which every CPU type's node
// pulls by the same digest.
func (r Resolver) Digest(ctx context.Context, ref string, logins Logins) (string, error) {
	repoName, tag, err := splitTag(ref)
	if err != nil {
		return "", err
	}
	repo, err := remote.NewRepository(repoName)
	if err != nil {
		return "", fmt.Errorf("registry: %s: %w", ref, err)
	}
	host := repo.Reference.Registry
	if r.PlainHTTP != nil {
		repo.PlainHTTP = r.PlainHTTP(host)
	} else {
		repo.PlainHTTP = loopback(host)
	}
	hc := r.Client
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	repo.Client = &auth.Client{
		Client: hc,
		Cache:  auth.NewCache(),
		Credential: func(_ context.Context, hostport string) (auth.Credential, error) {
			l, ok := logins[strings.ToLower(hostport)]
			if !ok {
				return auth.EmptyCredential, nil
			}
			return auth.Credential{Username: l.Username, Password: l.Password, RefreshToken: l.IdentityToken}, nil
		},
	}
	desc, err := repo.Resolve(ctx, tag)
	if err != nil {
		return "", fmt.Errorf("registry: resolve %s: %w", ref, err)
	}
	return desc.Digest.String(), nil
}

// splitTag splits registry/repository:tag. A reference with a digest is
// refused: it needs no resolving, and the caller asked about a tag.
func splitTag(ref string) (repo, tag string, err error) {
	if strings.Contains(ref, "@") {
		return "", "", fmt.Errorf("%w: %s is by digest", ErrNotTagged, ref)
	}
	i := strings.LastIndexByte(ref, ':')
	if i < 0 || strings.Contains(ref[i+1:], "/") || ref[i+1:] == "" {
		return "", "", fmt.Errorf("%w: %s", ErrNotTagged, ref)
	}
	return ref[:i], ref[i+1:], nil
}

func loopback(host string) bool {
	h := strings.ToLower(host)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	return h == "localhost" || h == "127.0.0.1" || h == "[::1]"
}
