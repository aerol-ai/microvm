package kubeapi

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// A remote cell's gateways keep their signing state in one Secret
// (plans/managed-sandbox-plane.md Phase 4b; internal/gatewaysigner). The
// chart makes it empty and grants the gateways get and update on that one
// name, nothing else: no list, no watch, no create, no other Secret.
//
// An update is a PUT of the whole object as it was read, with only the
// data changed. So the chart's labels and annotations (Helm's keep policy
// among them) stay, and the resourceVersion the read returned is the
// precondition: the kube-apiserver refuses the write with 409 when anyone
// changed the Secret since. Two gateways that race on a first write or a
// rotation get one winner, with no lock and no orchestrator.

// Secret is one Secret as it was read: its whole object, so an update
// changes only what the caller set.
type Secret struct {
	obj map[string]any
}

// ResourceVersion is the version the read returned: the precondition of
// an update of this object.
func (s *Secret) ResourceVersion() string {
	md, _ := s.obj["metadata"].(map[string]any)
	v, _ := md["resourceVersion"].(string)
	return v
}

// Data returns the value under key, and whether the Secret has the key.
func (s *Secret) Data(key string) ([]byte, bool, error) {
	data, _ := s.obj["data"].(map[string]any)
	raw, ok := data[key]
	if !ok || raw == nil {
		return nil, false, nil
	}
	enc, ok := raw.(string)
	if !ok {
		return nil, true, fmt.Errorf("kubeapi: secret data %q is not a string", key)
	}
	v, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, true, fmt.Errorf("kubeapi: secret data %q is not base64", key)
	}
	return v, true, nil
}

// SetData puts value under key. The object is sent only by UpdateSecret.
func (s *Secret) SetData(key string, value []byte) {
	data, _ := s.obj["data"].(map[string]any)
	if data == nil {
		data = map[string]any{}
		s.obj["data"] = data
	}
	data[key] = base64.StdEncoding.EncodeToString(value)
}

func secretPath(namespace, name string) (string, error) {
	if namespace == "" || name == "" {
		return "", errors.New("kubeapi: a secret needs a namespace and a name")
	}
	return "/api/v1/namespaces/" + url.PathEscape(namespace) + "/secrets/" + url.PathEscape(name), nil
}

// GetSecret reads one Secret.
func (k *KubeClient) GetSecret(ctx context.Context, namespace, name string) (*Secret, error) {
	path, err := secretPath(namespace, name)
	if err != nil {
		return nil, err
	}
	s := &Secret{}
	if err := k.do(ctx, http.MethodGet, path, nil, &s.obj); err != nil {
		return nil, err
	}
	if s.obj == nil {
		return nil, fmt.Errorf("kubeapi: GET %s: no object", path)
	}
	return s, nil
}

// UpdateSecret writes s back, on the condition that the Secret is still at
// the version s was read at, and returns the Secret as written. A Secret
// changed since then answers 409 (APIErrorCode).
func (k *KubeClient) UpdateSecret(ctx context.Context, namespace, name string, s *Secret) (*Secret, error) {
	path, err := secretPath(namespace, name)
	if err != nil {
		return nil, err
	}
	if s == nil || s.ResourceVersion() == "" {
		// Without a version the PUT would overwrite whatever is there.
		return nil, errors.New("kubeapi: an update needs the secret as it was read")
	}
	out := &Secret{}
	if err := k.do(ctx, http.MethodPut, path, s.obj, &out.obj); err != nil {
		return nil, err
	}
	if out.obj == nil {
		return nil, fmt.Errorf("kubeapi: PUT %s: no object", path)
	}
	return out, nil
}
