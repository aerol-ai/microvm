package v1alpha1

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utiljson "k8s.io/apimachinery/pkg/util/json"
)

// One AerolCluster or AerolNode the operator's typed decode refuses fails
// the typed list of every one in the informer's scope, and the watch with
// it: the cache never syncs, the controllers cannot start, and every cell
// stops (#2833). So each type's UnmarshalJSON keeps such an object as a
// stub: its metadata, its status if that decodes on its own, and the
// error. The cache then holds every object. A stub's spec is empty, so it
// must never be read as a spec: the operator's client hands out
// Undecodable's error instead of a stub (the read seam), its controllers
// check it again where they start, and MarshalJSON refuses to write one
// back, so no update can replace a spec with the stub's empty one.

// UndecodableError says an object did not decode: the path of the first
// field that does not, and why.
// +kubebuilder:object:generate=false
type UndecodableError struct {
	Kind, Namespace, Name string
	// Field is the JSON path, such as spec.workerPools[0].maxMachineAge;
	// "" when no one field could be named.
	Field string
	Err   error
}

func (e *UndecodableError) Error() string {
	where := ""
	if e.Field != "" {
		where = e.Field + ": "
	}
	return fmt.Sprintf("%s %s/%s cannot be read: %s%v", e.Kind, e.Namespace, e.Name, where, e.Err)
}

func (e *UndecodableError) Unwrap() error { return e.Err }

// IsUndecodable reports whether err says an object did not decode.
func IsUndecodable(err error) bool {
	var u *UndecodableError
	return errors.As(err, &u)
}

// Undecodable is nil for an object that decoded, else why not.
func (c *AerolCluster) Undecodable() error {
	if c.decodeErr == "" {
		return nil
	}
	return &UndecodableError{Kind: "AerolCluster", Namespace: c.Namespace, Name: c.Name, Field: c.decodeField, Err: errors.New(c.decodeErr)}
}

// StatusUnread reports a stub whose status did not decode either: its
// Status is empty, not the stored one.
func (c *AerolCluster) StatusUnread() bool { return c.statusUnread }

// Undecodable is nil for an object that decoded, else why not.
func (n *AerolNode) Undecodable() error {
	if n.decodeErr == "" {
		return nil
	}
	return &UndecodableError{Kind: "AerolNode", Namespace: n.Namespace, Name: n.Name, Field: n.decodeField, Err: errors.New(n.decodeErr)}
}

// plainCluster and plainNode have the types' fields and none of their
// methods, so decoding into them does not call UnmarshalJSON again.
// +kubebuilder:object:generate=false
type (
	plainCluster AerolCluster
	plainNode    AerolNode
)

// UnmarshalJSON decodes c as the API server's JSON serializer does (case
// sensitive, integers kept), and keeps an object that does not decode as
// a stub.
func (c *AerolCluster) UnmarshalJSON(b []byte) error {
	p := plainCluster(*c)
	p.decodeErr, p.decodeField, p.statusUnread = "", "", false
	err := utiljson.Unmarshal(b, &p)
	if err == nil {
		*c = AerolCluster(p)
		return nil
	}
	stub := AerolCluster{}
	if merr := decodeMeta(b, &stub.TypeMeta, &stub.ObjectMeta); merr != nil {
		return err
	}
	stub.statusUnread = !decodeStatus(b, &stub.Status)
	stub.decodeErr, stub.decodeField = err.Error(), locate(b, reflect.TypeOf(plainCluster{}), "")
	*c = stub
	return nil
}

// MarshalJSON refuses a stub: its spec is empty, and writing it would
// replace the stored one.
func (c AerolCluster) MarshalJSON() ([]byte, error) {
	if err := c.Undecodable(); err != nil {
		return nil, fmt.Errorf("refusing to write a copy of an AerolCluster that did not decode: %w", err)
	}
	return json.Marshal(plainCluster(c))
}

// UnmarshalJSON: see AerolCluster's.
func (n *AerolNode) UnmarshalJSON(b []byte) error {
	p := plainNode(*n)
	p.decodeErr, p.decodeField = "", ""
	err := utiljson.Unmarshal(b, &p)
	if err == nil {
		*n = AerolNode(p)
		return nil
	}
	stub := AerolNode{}
	if merr := decodeMeta(b, &stub.TypeMeta, &stub.ObjectMeta); merr != nil {
		return err
	}
	decodeStatus(b, &stub.Status)
	stub.decodeErr, stub.decodeField = err.Error(), locate(b, reflect.TypeOf(plainNode{}), "")
	*n = stub
	return nil
}

// MarshalJSON: see AerolCluster's.
func (n AerolNode) MarshalJSON() ([]byte, error) {
	if err := n.Undecodable(); err != nil {
		return nil, fmt.Errorf("refusing to write a copy of an AerolNode that did not decode: %w", err)
	}
	return json.Marshal(plainNode(n))
}

// decodeMeta reads the object's kind and metadata alone: the API server
// wrote them, so they decode.
func decodeMeta(b []byte, tm *metav1.TypeMeta, om *metav1.ObjectMeta) error {
	var m struct {
		metav1.TypeMeta `json:",inline"`
		Meta            metav1.ObjectMeta `json:"metadata"`
	}
	if err := utiljson.Unmarshal(b, &m); err != nil {
		return err
	}
	*tm, *om = m.TypeMeta, m.Meta
	return nil
}

// decodeStatus reads the object's status alone into status, and reports
// whether it did (or there was none).
func decodeStatus(b []byte, status any) bool {
	var s struct {
		Status json.RawMessage `json:"status"`
	}
	if err := utiljson.Unmarshal(b, &s); err != nil {
		return false
	}
	if len(s.Status) == 0 || string(s.Status) == "null" {
		return true
	}
	if err := utiljson.Unmarshal(s.Status, status); err != nil {
		reflect.ValueOf(status).Elem().SetZero()
		return false
	}
	return true
}

// locate is the JSON path of the first field of raw that does not decode
// into a t, as deep as it goes; path when the fault is raw itself. It runs
// only for an object that did not decode, one field at a time.
func locate(raw []byte, t reflect.Type, path string) string {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if utiljson.Unmarshal(raw, reflect.New(t).Interface()) == nil {
		return ""
	}
	switch t.Kind() {
	case reflect.Struct:
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil {
			return path
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			ft, ok := fieldType(t, k)
			if !ok {
				continue
			}
			if p := locate(obj[k], ft, join(path, k)); p != "" {
				return p
			}
		}
	case reflect.Slice, reflect.Array:
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return path
		}
		for i, item := range items {
			if p := locate(item, t.Elem(), path+"["+strconv.Itoa(i)+"]"); p != "" {
				return p
			}
		}
	case reflect.Map:
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil {
			return path
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if p := locate(obj[k], t.Elem(), path+"["+k+"]"); p != "" {
				return p
			}
		}
	}
	return path
}

// fieldType is the type of t's field that JSON key names, embedded
// (inline) structs' fields included.
func fieldType(t reflect.Type, key string) (reflect.Type, bool) {
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if f.Anonymous && name == "" {
			et := f.Type
			for et.Kind() == reflect.Pointer {
				et = et.Elem()
			}
			if et.Kind() == reflect.Struct {
				if ft, ok := fieldType(et, key); ok {
					return ft, true
				}
			}
			continue
		}
		if name == "" {
			name = f.Name
		}
		if name == key {
			return f.Type, true
		}
	}
	return nil, false
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}
