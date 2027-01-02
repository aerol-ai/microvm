package safety

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The stub kubectl (stackInstallerStubs) logs every `-f -` body it gets,
// and the goldens pin that log. A Secret's data must never reach it. Rules
// on the raw text kept missing forms (JSON with spaces, a Secret in a
// List, a quoted kind, a comment, flow style, CRLF; #2807, #2810 and #2814
// reviews), so the body is read by a YAML decoder instead: JSON is YAML,
// and the decoder handles quotes, comments, flow style, CRLF and many
// documents. The stub runs this test binary as its redactor
// (eksStubRedactEnv, TestMain) and logs what it prints:
//
//   - a body that does not decode: one line, and nothing of the body;
//   - a body with no Secret anywhere (every document, every List item, at
//     any depth): the body as it came, so the goldens do not change;
//   - a body with a Secret: for each Secret, a marker line and its
//     apiVersion, kind, type and metadata name, namespace and labels, read
//     from the parsed object (never the text, never annotations, which can
//     hold a copy of the data); for each other document, one line naming
//     its kind.
//
// Last, as a second guard on every body, no line that names tls.key or a
// private key, holds a PEM header, or holds a long base64 run is logged.

// eksStubRedactEnv set to 1 makes the test binary the stub's redactor:
// it reads a body on stdin, writes what the stub may log, and exits.
const eksStubRedactEnv = "AEROLVM_STUB_REDACT"

const (
	eksStubSecretLine    = "<a Secret; its data not shown>"
	eksStubUndecodedLine = "<a body that did not decode; not shown>"
)

// eksStubRedactMain is the redactor's main: TestMain runs it when
// eksStubRedactEnv is set.
func eksStubRedactMain(in io.Reader, out io.Writer) int {
	body, err := io.ReadAll(in)
	if err != nil {
		fmt.Fprintln(out, eksStubUndecodedLine)
		return 0
	}
	_, _ = io.WriteString(out, eksStubRedact(body))
	return 0
}

// eksStubRedact is what the stub logs for one body, each line ending in
// a newline.
func eksStubRedact(body []byte) string {
	var docs []any
	dec := yaml.NewDecoder(bytes.NewReader(body))
	for {
		var d any
		err := dec.Decode(&d)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return eksStubUndecodedLine + "\n"
		}
		if d != nil {
			docs = append(docs, d)
		}
	}
	var secrets []map[string]any
	var others []string
	for _, d := range docs {
		found := eksStubSecrets(d)
		if len(found) == 0 {
			kind := "a document"
			if m := eksStubMap(d); m != nil {
				if k, ok := m["kind"].(string); ok && k != "" {
					kind = "a " + k
				}
			}
			others = append(others, kind)
		}
		secrets = append(secrets, found...)
	}
	if len(secrets) == 0 {
		return eksStubFilterLines(string(body) + "\n")
	}
	asJSON := strings.HasPrefix(strings.TrimSpace(string(body)), "{")
	var b strings.Builder
	for _, s := range secrets {
		b.WriteString(eksStubSecretLine + "\n")
		b.WriteString(eksStubSecretMeta(s, asJSON))
	}
	for _, k := range others {
		fmt.Fprintf(&b, "<%s document, in a body with a Secret; not shown>\n", k)
	}
	return eksStubFilterLines(b.String())
}

// eksStubSecrets is every object in v, at any depth, whose kind is Secret
// (in any case: default-deny).
func eksStubSecrets(v any) []map[string]any {
	var out []map[string]any
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				walk(e)
			}
		default:
			m := eksStubMap(v)
			if m == nil {
				return
			}
			if k, ok := m["kind"].(string); ok && strings.EqualFold(strings.TrimSpace(k), "Secret") {
				out = append(out, m)
				return // nothing inside a Secret is logged
			}
			for _, e := range m {
				walk(e)
			}
		}
	}
	walk(v)
	return out
}

// eksStubMap is v as a map with string keys, or nil: yaml.v3 gives
// map[string]any, or map[any]any when a key is not a string.
func eksStubMap(v any) map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return x
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[fmt.Sprint(k)] = e
		}
		return m
	}
	return nil
}

// eksStubSecretMeta is what is logged of a Secret: apiVersion, kind, type
// and metadata name, namespace and labels, each only when it is a plain
// value, as one line of JSON (for a JSON body) or as YAML, keys in order.
func eksStubSecretMeta(s map[string]any, asJSON bool) string {
	meta := map[string]any{}
	for _, k := range []string{"apiVersion", "kind", "type"} {
		if v, ok := s[k].(string); ok {
			meta[k] = v
		}
	}
	if md := eksStubMap(s["metadata"]); md != nil {
		m := map[string]any{}
		for _, k := range []string{"name", "namespace"} {
			if v, ok := md[k].(string); ok {
				m[k] = v
			}
		}
		if ls := eksStubMap(md["labels"]); ls != nil {
			labels := map[string]string{}
			for k, v := range ls {
				if sv, ok := v.(string); ok {
					labels[k] = sv
				}
			}
			if len(labels) > 0 {
				m["labels"] = labels
			}
		}
		if len(m) > 0 {
			meta["metadata"] = m
		}
	}
	if asJSON {
		raw, err := json.Marshal(meta)
		if err != nil {
			return ""
		}
		return string(raw) + "\n"
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(meta); err != nil {
		return ""
	}
	_ = enc.Close()
	return b.String()
}

// eksStubKeyName is a line the log never keeps, whatever the body: one
// that names tls.key or an SSH or other private key's field, or holds a
// PEM header. (cert-manager's "privateKey:" settings in the CA manifests
// are not a key, and stay.)
var eksStubKeyName = regexp.MustCompile(`tls\.key|privatekey|private-key|private_key|PRIVATE|-----BEGIN`)

// eksStubBase64Run is a long base64 run. A line with one that has an
// upper-case letter or a "+" is not kept either: a sha256 digest, lower-
// case hex, stays.
var eksStubBase64Run = regexp.MustCompile(`[A-Za-z0-9+/]{48,}`)

// eksStubFilterLines drops every line that names a key or holds a long
// base64 run; s ends in a newline, and so does the result.
func eksStubFilterLines(s string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(s, "\n") {
		if l == "" || eksStubKeyLineMatch(l) {
			continue
		}
		b.WriteString(l)
	}
	return b.String()
}

func eksStubKeyLineMatch(l string) bool {
	if eksStubKeyName.MatchString(l) {
		return true
	}
	for _, run := range eksStubBase64Run.FindAllString(l, -1) {
		if strings.ContainsAny(run, "ABCDEFGHIJKLMNOPQRSTUVWXYZ+") {
			return true
		}
	}
	return false
}

// eksStubRedactor is the stub's redactor for a test run: this test binary.
func eksStubRedactor() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return exe
}

// The stub kubectl, run as the install runs it, never logs a Secret's data
// in any form a28cba2's probes tried (#2807, #2810 and #2814 reviews), logs
// a body that does not decode as nothing of it, logs no body at all with
// no redactor, and logs any other document as it came, less the lines
// that name a key or hold a long base64 run.
func TestEKSStubKubectlHidesSecretData(t *testing.T) {
	dir := t.TempDir()
	stub := filepath.Join(dir, "kubectl")
	if err := os.WriteFile(stub, []byte(eksStubPrelude+stackInstallerStubs["kubectl"]+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	const key = "LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0t"
	const pemBody = "MHcCAQEEIBkg4LVWM9nuwNSk3yByxZpYRTBnVJk5XUqQdzDEHmsWoAoGCCqGSM49"
	secret := []string{eksStubSecretLine}
	for _, tc := range []struct {
		name, body string
		has, lacks []string
		noRedactor bool
	}{
		{name: "JSON, data last (the root, k8sRootSecretDoc)",
			body:  `{"apiVersion":"v1","kind":"Secret","metadata":{"labels":{"app.kubernetes.io/managed-by":"aerolvm-install"},"name":"aerolvm-root-ca","namespace":"cert-manager"},"type":"kubernetes.io/tls","data":{"ca.crt":"` + key + `","tls.key":"` + key + `"}}`,
			has:   append(secret, `{"apiVersion":"v1","kind":"Secret","metadata":{"labels":{"app.kubernetes.io/managed-by":"aerolvm-install"},"name":"aerolvm-root-ca","namespace":"cert-manager"},"type":"kubernetes.io/tls"}`),
			lacks: []string{key, "tls.key", "ca.crt"}},
		{name: "JSON, data first",
			body:  `{"data":{"tls.key":"` + key + `"},"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"}}`,
			has:   append(secret, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"}}`),
			lacks: []string{key, "tls.key"}},
		{name: "JSON, stringData and an annotation with the data",
			body:  `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"x","annotations":{"kubectl.kubernetes.io/last-applied-configuration":"{\"data\":{\"token\":\"` + key + `\"}}"}},"stringData":{"tls.key":"-----BEGIN EC PRIVATE KEY-----"}}`,
			has:   append(secret, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"}}`),
			lacks: []string{key, "PRIVATE", "tls.key", "annotations"}},
		{name: "JSON with spaces, over lines (MarshalIndent)",
			body:  "{\n  \"apiVersion\": \"v1\",\n  \"kind\": \"Secret\",\n  \"metadata\": {\"name\": \"x\"},\n  \"data\": {\"tls.key\": \"" + key + "\"}\n}",
			has:   append(secret, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"}}`),
			lacks: []string{key, "tls.key"}},
		{name: "JSON with spaces around the colon, an SSH key",
			body:  "{\"apiVersion\":\"v1\",\"kind\" : \"Secret\",\"data\":{\"ssh-privatekey\":\"" + key + "\"}}",
			has:   secret,
			lacks: []string{key, "ssh-privatekey"}},
		{name: "YAML, data (the chain and ring Secrets, as kubectl writes them)",
			body:  "apiVersion: v1\nkind: Secret\nmetadata:\n  name: aerolvm-root-ca\n  namespace: cert-manager\n  labels: {app.kubernetes.io/managed-by: aerolvm-install}\ntype: kubernetes.io/tls\ndata:\n  tls.crt: LS0tY2VydA==\n  tls.key: " + key + "\n",
			has:   append(secret, "apiVersion: v1\nkind: Secret\nmetadata:\n  labels:\n    app.kubernetes.io/managed-by: aerolvm-install\n  name: aerolvm-root-ca\n  namespace: cert-manager\ntype: kubernetes.io/tls\n---- end"),
			lacks: []string{key, "tls.key", "tls.crt", "\ndata:"}},
		{name: "YAML, a Secret in a List",
			body:  "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Secret\n  metadata:\n    name: x\n  data:\n    tls.key: " + key + "\n",
			has:   append(secret, "apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\n---- end"),
			lacks: []string{key, "tls.key", "  data:", "kind: List"}},
		{name: "YAML after a document marker",
			body:  "---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: x\ndata:\n  tls.key: " + key + "\n",
			has:   append(secret, "apiVersion: v1\nkind: Secret\nmetadata:\n  name: x\n---- end"),
			lacks: []string{key, "tls.key"}},
		// a28cba2's six forms from #2814's review.
		{name: "CRLF YAML",
			body:  "apiVersion: v1\r\nkind: Secret\r\nmetadata:\r\n  name: x\r\ndata:\r\n  tls.key: " + key + "\r\n",
			has:   append(secret, "metadata:\n  name: x"),
			lacks: []string{key, "tls.key"}},
		{name: "YAML, data before kind, an SSH key",
			body:  "data:\n  ssh-privatekey: " + key + "\napiVersion: v1\nkind: Secret\nmetadata:\n  name: x\n",
			has:   append(secret, "metadata:\n  name: x"),
			lacks: []string{key, "ssh-privatekey"}},
		{name: "YAML, a quoted kind, a PEM in stringData",
			body:  "apiVersion: v1\nkind: \"Secret\"\nmetadata:\n  name: x\nstringData:\n  tls.key: |\n    -----BEGIN EC PRIVATE KEY-----\n    " + pemBody + "\n    -----END EC PRIVATE KEY-----\n",
			has:   append(secret, "metadata:\n  name: x"),
			lacks: []string{pemBody, "PRIVATE", "tls.key", "stringData"}},
		{name: "YAML, a kind with a comment, an SSH key",
			body:  "apiVersion: v1\nkind: Secret # the node key\ntype: kubernetes.io/ssh-auth\nmetadata:\n  name: x\ndata:\n  ssh-privatekey: " + key + "\n",
			has:   append(secret, "type: kubernetes.io/ssh-auth"),
			lacks: []string{key, "ssh-privatekey"}},
		{name: "YAML flow style, an SSH key",
			body:  "{apiVersion: v1, kind: Secret, metadata: {name: x}, data: {ssh-privatekey: " + key + "}}",
			has:   append(secret, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"}}`),
			lacks: []string{key, "ssh-privatekey"}},
		{name: "a lower-case kind",
			body:  "apiVersion: v1\nkind: secret\nmetadata:\n  name: x\ndata:\n  token: " + key + "\n",
			has:   secret,
			lacks: []string{key, "token"}},
		// A Secret with other documents: each other document is one line.
		{name: "a ConfigMap and a Secret in one body",
			body:  "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  a: b\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: x\ndata:\n  token: " + key + "\n",
			has:   append(secret, "<a ConfigMap document, in a body with a Secret; not shown>"),
			lacks: []string{key, "token", "a: b"}},
		// Default-deny.
		{name: "a body that does not decode",
			body:  "apiVersion: v1\nkind: Secret\ndata: {tls.key: " + key + "\n  : [",
			has:   []string{eksStubUndecodedLine},
			lacks: []string{key, "kind:"}},
		{name: "no redactor", noRedactor: true,
			body:  "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n",
			has:   []string{"<a body with no redactor to read it; not shown>"},
			lacks: []string{"ConfigMap"}},
		// Not a Secret: as it came, less the lines that name a key or hold a
		// long base64 run. A sha256 digest (lower-case hex) stays.
		{name: "a ConfigMap",
			body:  "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  a: b\n  digest: sha256:b516dba9e41d8e29957fa8f16479fb109741f7d3f418ef6aa2b47221dfdd5ef3\n",
			has:   []string{"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  a: b\n  digest: sha256:b516dba9e41d8e29957fa8f16479fb109741f7d3f418ef6aa2b47221dfdd5ef3\n---- end"},
			lacks: []string{eksStubSecretLine}},
		{name: "a ConfigMap that holds keys",
			body:  "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  tls.key: " + key + "\n  pem: -----BEGIN EC PRIVATE KEY-----\n  blob: " + pemBody + "\n  a: b\n",
			has:   []string{"kind: ConfigMap", "data:\n  a: b\n---- end"},
			lacks: []string{key, pemBody, "tls.key", "PRIVATE", "blob:", eksStubSecretLine}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "log")
			cmd := exec.Command("bash", stub, "create", "-f", "-")
			cmd.Stdin = strings.NewReader(tc.body)
			cmd.Env = append(os.Environ(), "STUB_LOG="+log, "WORK="+dir, "STUB_SECRETS="+dir)
			if !tc.noRedactor {
				cmd.Env = append(cmd.Env, "STUB_REDACT="+eksStubRedactor())
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			raw, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tc.has {
				if !strings.Contains(string(raw), w) {
					t.Errorf("the log lacks %q:\n%s", w, raw)
				}
			}
			for _, w := range tc.lacks {
				if strings.Contains(string(raw), w) {
					t.Errorf("the log holds %q:\n%s", w, raw)
				}
			}
		})
	}
}
