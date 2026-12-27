package kubeapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// A remote cell's gateways read the customer's identity file from its Helm
// ConfigMap through the API, not from the pod's mount (plans/managed-sandbox-plane.md
// Phase 4i, #2168 Q3): each pod's mount catches up at its own time, so two
// gateways reading their mounts could sign the old and the new file in
// turn. The chart grants the gateways get on that one ConfigMap by name,
// nothing else.

// ConfigMapValue reads one key of one ConfigMap: its text under data, and
// whether the ConfigMap has the key there. A missing ConfigMap is the
// API's 404 (APIErrorCode).
func (k *KubeClient) ConfigMapValue(ctx context.Context, namespace, name, key string) (string, bool, error) {
	if namespace == "" || name == "" || key == "" {
		return "", false, errors.New("kubeapi: a configmap value needs a namespace, a name and a key")
	}
	path, _ := configMapPath(namespace, name)
	var obj struct {
		Data map[string]string `json:"data"`
	}
	if err := k.do(ctx, http.MethodGet, path, nil, &obj); err != nil {
		return "", false, err
	}
	v, ok := obj.Data[key]
	if !ok {
		return "", false, nil
	}
	return v, true, nil
}

// A remote cell's gateways also write one ConfigMap: the public halves of
// the root that signs the cell's key sets (internal/gatewaysigner
// RootMap, #2004). The workers mount it and check entries with those keys
// only. The chart makes it and grants the gateways get and update on that
// one name. As with the signer Secret, an update is a PUT of the object as
// it was read, so its labels and annotations stay and the resourceVersion
// is the precondition: two gateways that publish at once get one winner.

// ConfigMap is one ConfigMap as it was read: its whole object, so an
// update changes only what the caller set.
type ConfigMap struct {
	obj map[string]any
}

// ResourceVersion is the version the read returned: the precondition of
// an update of this object.
func (c *ConfigMap) ResourceVersion() string {
	md, _ := c.obj["metadata"].(map[string]any)
	v, _ := md["resourceVersion"].(string)
	return v
}

// Value is the text under key, and whether the ConfigMap has the key.
func (c *ConfigMap) Value(key string) (string, bool, error) {
	data, _ := c.obj["data"].(map[string]any)
	raw, ok := data[key]
	if !ok || raw == nil {
		return "", false, nil
	}
	v, ok := raw.(string)
	if !ok {
		return "", true, fmt.Errorf("kubeapi: configmap data %q is not a string", key)
	}
	return v, true, nil
}

// OnlyKey reports whether key is the one key the ConfigMap may hold: no
// other key under data, and nothing under binaryData. A pod's mount of the
// ConfigMap shows a file for each key of both, so a key beside it, or a
// binaryData one of the same name, is something its writer did not put
// there.
func (c *ConfigMap) OnlyKey(key string) bool {
	data, _ := c.obj["data"].(map[string]any)
	for k := range data {
		if k != key {
			return false
		}
	}
	binary, _ := c.obj["binaryData"].(map[string]any)
	return len(binary) == 0
}

// Immutable reports whether the ConfigMap is marked immutable: the API
// server then refuses every update of its data, and the mark cannot be
// taken off.
func (c *ConfigMap) Immutable() bool {
	v, _ := c.obj["immutable"].(bool)
	return v
}

// SetOnly makes value under key the ConfigMap's whole content: every other
// data key and all binaryData go. The object is sent only by
// UpdateConfigMap.
func (c *ConfigMap) SetOnly(key, value string) {
	c.obj["data"] = map[string]any{key: value}
	delete(c.obj, "binaryData")
}

func configMapPath(namespace, name string) (string, error) {
	if namespace == "" || name == "" {
		return "", errors.New("kubeapi: a configmap needs a namespace and a name")
	}
	return "/api/v1/namespaces/" + url.PathEscape(namespace) + "/configmaps/" + url.PathEscape(name), nil
}

// GetConfigMap reads one ConfigMap.
func (k *KubeClient) GetConfigMap(ctx context.Context, namespace, name string) (*ConfigMap, error) {
	path, err := configMapPath(namespace, name)
	if err != nil {
		return nil, err
	}
	c := &ConfigMap{}
	if err := k.do(ctx, http.MethodGet, path, nil, &c.obj); err != nil {
		return nil, err
	}
	if c.obj == nil {
		return nil, fmt.Errorf("kubeapi: GET %s: no object", path)
	}
	return c, nil
}

// UpdateConfigMap writes c back, on the condition that the ConfigMap is
// still at the version c was read at, and returns it as written. One
// changed since then answers 409 (APIErrorCode).
func (k *KubeClient) UpdateConfigMap(ctx context.Context, namespace, name string, c *ConfigMap) (*ConfigMap, error) {
	path, err := configMapPath(namespace, name)
	if err != nil {
		return nil, err
	}
	if c == nil || c.ResourceVersion() == "" {
		// Without a version the PUT would overwrite whatever is there.
		return nil, errors.New("kubeapi: an update needs the configmap as it was read")
	}
	out := &ConfigMap{}
	if err := k.do(ctx, http.MethodPut, path, c.obj, &out.obj); err != nil {
		return nil, err
	}
	if out.obj == nil {
		return nil, fmt.Errorf("kubeapi: PUT %s: no object", path)
	}
	return out, nil
}
