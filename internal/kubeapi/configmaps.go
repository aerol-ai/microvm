package kubeapi

import (
	"context"
	"errors"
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
	path := "/api/v1/namespaces/" + url.PathEscape(namespace) + "/configmaps/" + url.PathEscape(name)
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
