package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/agenttools"
	"github.com/aerol-ai/microvm/pkg/models"
)

// `aerolvm support bundle` (plans/managed-sandbox-plane.md Phase 7 item 7,
// CEO review E4): one file a customer makes on their own side, with their
// own login and kube context, reads, and attaches to a support ticket. Aerol
// support gets no access to the customer's machines; this file is all it
// sees.
//
// The rule is "copy what is known to be safe", never "remove what looks
// secret": settings come by name from an allowlist and must have their
// expected shape (support_allowlist.go), API records are decoded into
// structs that name each field the bundle keeps, and free text (log lines,
// Kubernetes event messages, error strings) is left out, because it can
// hold env values, registry URLs with passwords, or commands. Only
// --include-text adds free text, and it is printed in full before the file
// is written. The whole content is printed before the one file is written,
// and writing it needs a yes at the terminal or --yes.

const supportBundleFormat = "aerolvm-support-bundle/1"

// supportEnvFile is where a VM install keeps sandboxd's settings
// (packaging/sandboxd.service). A bundle reads it when it exists.
const supportEnvFile = "/etc/sandboxd/sandboxd.env"

const (
	// supportMaxPods and supportMaxEvents bound a bundle on a big cluster.
	supportMaxPods   = 300
	supportMaxEvents = 200
	// supportKubectlTimeout bounds each kubectl read.
	supportKubectlTimeout = 60 * time.Second
)

// supportKubectl runs kubectl for a bundle; tests replace it.
var supportKubectl = kubectlRunner

type supportOptions struct {
	output          string
	envFile         string
	envFileSet      bool
	kubeContext     string
	namespace       string
	workerNamespace string
	includeText     bool
	yes             bool
}

// supportSource is one read the bundle made and how it went. Its words are
// this program's own, and Code passes codeShape, so no remote text reaches
// the manifest through it.
type supportSource struct {
	Name       string `json:"name"`
	Status     string `json:"status"` // ok, skipped or failed
	Code       string `json:"code,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	Note       string `json:"note,omitempty"`
}

// supportText is one piece of free text, kept only with --include-text.
type supportText struct {
	Source string `json:"source"`
	About  string `json:"about,omitempty"`
	Text   string `json:"text"`
}

type supportFile struct {
	name string
	data []byte
}

// supportGather collects a bundle's files and its record of every read.
type supportGather struct {
	a       *app
	c       *commonFlags
	o       supportOptions
	sources []supportSource
	// text is the free text, when --include-text asked for it; textSeen
	// counts every piece met, kept or not, so the manifest can say how
	// many were left out.
	text     []supportText
	textSeen int
	files    []supportFile
	// resolveErr is the error of a sandboxd login that could not be used.
	resolveErr error
}

func (g *supportGather) ok(name string) {
	g.sources = append(g.sources, supportSource{Name: name, Status: "ok"})
}

func (g *supportGather) skip(name, note string) {
	g.sources = append(g.sources, supportSource{Name: name, Status: "skipped", Note: note})
}

// failed records a read that did not work: its code and HTTP status in the
// manifest, its message as free text.
func (g *supportGather) failed(name string, err error) {
	e := agenttools.Classify(err)
	g.sources = append(g.sources, supportSource{Name: name, Status: "failed", Code: supportCode(e.Code), HTTPStatus: e.HTTPStatus})
	g.addText(name, "error", err.Error())
	g.a.note("aerolvm: warning: could not read %s (%s)", name, supportCode(e.Code))
}

func (g *supportGather) addText(source, about, text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	g.textSeen++
	if g.o.includeText {
		g.text = append(g.text, supportText{Source: source, About: about, Text: text})
	}
}

func (g *supportGather) add(name string, v any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	g.files = append(g.files, supportFile{name: name, data: b.Bytes()})
}

func (g *supportGather) anyRead() bool {
	for _, s := range g.sources {
		if s.Status == "ok" {
			return true
		}
	}
	return false
}

func runSupport(ctx context.Context, a *app, args []string) int {
	if len(args) == 0 || args[0] != "bundle" {
		_, c := a.newFlagSet("support")
		return a.usageError(c, "support", "expected: aerolvm support bundle")
	}
	flags, c := a.newFlagSet("support bundle")
	var o supportOptions
	flags.StringVar(&o.output, "o", "", "")
	flags.StringVar(&o.output, "output", "", "")
	flags.StringVar(&o.envFile, "env-file", "", "")
	flags.StringVar(&o.kubeContext, "kube-context", "", "")
	flags.StringVar(&o.namespace, "namespace", "aerolvm", "")
	flags.StringVar(&o.workerNamespace, "worker-namespace", "", "")
	flags.BoolVar(&o.includeText, "include-text", false, "")
	flags.BoolVar(&o.yes, "yes", false, "")
	flags.BoolVar(&o.yes, "y", false, "")
	pos, _, err := parseArgs(flags, args[1:])
	if err != nil {
		return a.flagError(c, "support", err)
	}
	if len(pos) > 0 {
		return a.usageError(c, "support", "unexpected argument %q", pos[0])
	}
	o.envFileSet = o.envFile != ""
	if !o.envFileSet {
		o.envFile = supportEnvFile
	}
	if o.workerNamespace == "" {
		o.workerNamespace = o.namespace
	}
	created := a.clock().UTC()
	stamp := "aerolvm-support-" + created.Format("20060102-150405")
	if o.output == "" {
		o.output = stamp + ".tar.gz"
	}
	// Refuse before any read: the file is never replaced.
	if _, err := os.Lstat(o.output); err == nil {
		return a.usageError(c, "support", "%s already exists; pick another name with -o", o.output)
	}

	g := &supportGather{a: a, c: c, o: o}
	g.readSandboxd(ctx)
	g.readEnvFile()
	g.readKubernetes(ctx)
	if !g.anyRead() {
		if g.resolveErr != nil && o.kubeContext == "" {
			return a.fail(c, g.resolveErr, exitError)
		}
		return a.fail(c, &agenttools.Error{Code: agenttools.CodeUnavailable,
			Message: "nothing to put in a support bundle: " + g.failures() + ". Nothing was written",
			Hint:    "check `aerolvm health`; on Kubernetes, add --kube-context <name> to read the cluster with your kubectl"}, exitError)
	}
	files := g.finish(created)

	a.previewSupport(c, o, files, g)
	if code, ok := a.confirmSupport(c, o, len(files)); !ok {
		return code
	}
	size, sum, err := writeSupportBundle(o.output, stamp, created, files)
	if err != nil {
		return a.fail(c, fmt.Errorf("writing %s: %w", o.output, err), exitError)
	}
	a.note("aerolvm: wrote %s (%d bytes, sha256 %s). Attach it to your support ticket.", o.output, size, sum)
	return exitOK
}

// failures names every read that failed, by its code. runSupport calls it
// only when nothing was read, and every read path records a failure
// (sandboxd's /health always runs once the login resolves, and a login
// that does not resolve fails earlier unless kubectl ran), so the list is
// never empty there.
func (g *supportGather) failures() string {
	var parts []string
	for _, s := range g.sources {
		if s.Status == "failed" {
			parts = append(parts, fmt.Sprintf("%s (%s)", s.Name, s.Code))
		}
	}
	return strings.Join(parts, ", ")
}

// finish adds text.json when asked, and the manifest first.
func (g *supportGather) finish(created time.Time) []supportFile {
	// By name, so the order is the same on every run; the free text last,
	// next to the question.
	sort.SliceStable(g.files, func(i, j int) bool { return g.files[i].name < g.files[j].name })
	if g.o.includeText {
		g.add("text.json", map[string]any{"text": g.text})
	}
	type manifestFile struct {
		Name   string `json:"name"`
		Bytes  int    `json:"bytes"`
		SHA256 string `json:"sha256"`
	}
	files := make([]manifestFile, 0, len(g.files))
	for _, f := range g.files {
		sum := sha256.Sum256(f.data)
		files = append(files, manifestFile{Name: f.name, Bytes: len(f.data), SHA256: hex.EncodeToString(sum[:])})
	}
	leftOut := []string{
		"every setting whose name is not on the allowlist, and an allowlisted setting whose value is not a plain value of its kind",
		"every field of an API or Kubernetes record that is not on the allowlist",
	}
	if !g.o.includeText {
		leftOut = append(leftOut, "free text: log lines, Kubernetes event and condition messages, and error strings (--include-text adds it)")
	}
	manifest := map[string]any{
		"format":          supportBundleFormat,
		"created_at":      created.Format(time.RFC3339),
		"aerolvm_version": shaped(versionShape, versionString()),
		"free_text":       map[string]any{"included": g.o.includeText, "pieces": g.textSeen},
		"left_out":        leftOut,
		"sources":         g.sources,
		"files":           files,
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(manifest)
	return append([]supportFile{{name: "manifest.json", data: b.Bytes()}}, g.files...)
}

// previewSupport prints every file the bundle will hold, before anything
// is written.
func (a *app) previewSupport(c *commonFlags, o supportOptions, files []supportFile, g *supportGather) {
	if c.json {
		out := map[string]json.RawMessage{}
		for _, f := range files {
			out[f.name] = json.RawMessage(f.data)
		}
		a.printJSON(map[string]any{"output": o.output, "files": out})
		return
	}
	w := bufio.NewWriter(a.stdout)
	fmt.Fprintf(w, "This is everything the support bundle will hold. Nothing is written yet.\n")
	if o.includeText {
		fmt.Fprintf(w, "Free text is IN this bundle: %d piece(s) in text.json, shown below in full.\n", len(g.text))
		fmt.Fprintf(w, "Free text can hold passwords, tokens or commands. Read it before you write the file.\n")
	} else {
		fmt.Fprintf(w, "Left out: settings not on the allowlist, and %d piece(s) of free text (log lines, event messages, error strings). --include-text adds the free text.\n", g.textSeen)
	}
	for _, f := range files {
		fmt.Fprintf(w, "\n=== %s\n", f.name)
		_, _ = w.Write(f.data)
	}
	_ = w.Flush()
}

// confirmSupport asks before writing: at a terminal it waits for a yes;
// anywhere else it needs --yes (the CLI never waits on a pipe).
func (a *app) confirmSupport(c *commonFlags, o supportOptions, n int) (int, bool) {
	if o.yes {
		return exitOK, true
	}
	if !a.stdinIsTTY {
		return a.usageError(c, "support", "nothing written: stdin is not a terminal, so there is no one to ask. Read the bundle above, then run again with --yes to write it"), false
	}
	fmt.Fprintf(a.stderr, "Write these %d files to %s? [y/N] ", n, o.output)
	switch strings.ToLower(strings.TrimSpace(readLine(a.stdin))) {
	case "y", "yes":
		return exitOK, true
	}
	a.note("aerolvm: nothing written")
	return exitError, false
}

// writeSupportBundle writes files into a new gzip tar at path, under dir,
// and returns its size and SHA-256. It never replaces a file, and removes
// what it wrote when it fails.
func writeSupportBundle(path, dir string, created time.Time, files []supportFile) (int64, string, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(f, h)}
	err = writeSupportArchive(cw, dir, created, files)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
		return 0, "", err
	}
	return cw.n, hex.EncodeToString(h.Sum(nil)), nil
}

// writeSupportArchive writes files as a gzip tar, each under dir/ with mode
// 0600 and no owner names.
func writeSupportArchive(w io.Writer, dir string, created time.Time, files []supportFile) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	for _, file := range files {
		hdr := &tar.Header{Name: dir + "/" + file.name, Mode: 0o600, Size: int64(len(file.data)), ModTime: created, Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(file.data); err != nil {
			return err
		}
	}
	// tar's end blocks, then gzip's footer: both must reach w.
	return errors.Join(tw.Close(), gz.Close())
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// supportAPIHost is the API URL's scheme and host: a URL's user part,
// path and query are left out.
func supportAPIHost(apiURL string) string {
	u, err := url.Parse(apiURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// supportNode is the part of a node a bundle keeps. Addresses, labels and
// anything a newer server adds stay out until someone lists them here.
type supportNode struct {
	NodeID             string   `json:"node_id"`
	Role               string   `json:"role"`
	Status             string   `json:"status"`
	Version            string   `json:"version,omitempty"`
	FSMOpsVersion      int      `json:"fsm_ops_version,omitempty"`
	Voter              bool     `json:"voter,omitempty"`
	Zone               string   `json:"zone,omitempty"`
	CapacityKnown      bool     `json:"capacity_known"`
	CPUCores           int      `json:"cpu_cores,omitempty"`
	MemoryMB           int      `json:"memory_mb,omitempty"`
	CPUReserved        float64  `json:"cpu_reserved,omitempty"`
	CPUBudget          float64  `json:"cpu_budget,omitempty"`
	MemoryReservedMB   int      `json:"memory_reserved_mb,omitempty"`
	MemoryBudgetMB     int      `json:"memory_budget_mb,omitempty"`
	Sandboxes          int      `json:"sandboxes"`
	CreatesInFlight    int      `json:"creates_in_flight,omitempty"`
	Runtimes           []string `json:"runtimes,omitempty"`
	PrivilegeMode      string   `json:"privilege_mode,omitempty"`
	ConfidentialGuests bool     `json:"confidential_guests,omitempty"`
}

func supportNodeFrom(r nodeRecord) supportNode {
	n := supportNode{
		NodeID: shaped(nameShape, r.NodeID), Role: shaped(codeShape, r.role()), Status: r.status(),
		Version: shaped(versionShape, r.Version), FSMOpsVersion: r.FSMOpsVersion, Voter: r.Voter,
		Zone: shaped(codeShape, r.Zone), CapacityKnown: r.hasHeartbeat(), CreatesInFlight: r.CreatesInFlight,
		Runtimes: shapedList(codeShape, r.Capacity.SupportedRuntimes), PrivilegeMode: shaped(codeShape, r.Capacity.PrivilegeMode),
		ConfidentialGuests: r.Capacity.ConfidentialGuests,
	}
	if n.CapacityKnown {
		n.CPUCores, n.MemoryMB = r.Capacity.HostCPUCores, r.Capacity.HostMemoryTotalMB
		n.CPUReserved, n.CPUBudget = r.Capacity.ReservedCPU, r.Capacity.CPUBudget
		n.MemoryReservedMB, n.MemoryBudgetMB = r.Capacity.ReservedMemoryMB, r.Capacity.MemoryBudgetMB
		n.Sandboxes = max(r.Capacity.SandboxesActive-r.Capacity.ParkedSlots, 0)
	}
	return n
}

// supportHealth is /health with each part's state. A state that is not
// one of the fixed words is an error string: it becomes "error", and the
// string is free text.
type supportHealth struct {
	Status      string `json:"status,omitempty"`
	Docker      string `json:"docker,omitempty"`
	Caddy       string `json:"caddy,omitempty"`
	Firecracker string `json:"firecracker,omitempty"`
	Wasm        string `json:"wasm,omitempty"`
	Isolate     string `json:"isolate,omitempty"`
	SSHGateway  string `json:"ssh_gateway,omitempty"`
	KeyCustody  string `json:"key_custody,omitempty"`
	Topology    string `json:"cluster_topology,omitempty"`
	Sandboxes   int    `json:"sandboxes"`
}

func (g *supportGather) healthState(about, v string) string {
	switch v {
	case "", "ok", "disabled", "degraded", "revoked":
		return v
	}
	g.addText("sandboxd /health", about, v)
	return "error"
}

// readSandboxd reads sandboxd's status API with the verb's login: health,
// readiness, the nodes and their versions, the leader, and the error and
// refusal counters.
func (g *supportGather) readSandboxd(ctx context.Context) {
	conn, err := g.a.resolve(ctx, g.c)
	if err != nil {
		g.resolveErr = err
		g.failed("sandboxd login", err)
		return
	}
	status := map[string]any{"api": supportAPIHost(conn.apiURL)}
	defer g.add("sandboxd/status.json", status)

	var health models.HealthStatus
	healthErr := g.a.callAPI(ctx, g.c, conn, http.MethodGet, "/health", nil, &health)
	if healthErr != nil {
		g.failed("sandboxd /health", healthErr)
		if agenttools.IsCode(healthErr, agenttools.CodeUnreachable) {
			// Every other read would fail the same way.
			return
		}
	} else {
		g.ok("sandboxd /health")
		status["server_version"] = shaped(versionShape, health.Version)
		status["health"] = supportHealth{
			Status: g.healthState("status", health.Status), Docker: g.healthState("docker", health.Docker),
			Caddy: g.healthState("caddy", health.Caddy), Firecracker: g.healthState("firecracker", health.Firecracker),
			Wasm: g.healthState("wasm", health.Wasm), Isolate: g.healthState("isolate", health.Isolate),
			SSHGateway: g.healthState("ssh_gateway", health.SSHGateway), KeyCustody: g.healthState("key_custody", health.KeyCustody),
			Topology: shaped(codeShape, health.ClusterTopology), Sandboxes: health.Sandboxes,
		}
	}
	g.readReady(ctx, conn, status)

	ml, membersErr := g.a.listMembers(ctx, g.c)
	if membersErr != nil {
		g.failed("sandboxd /v1/cluster/members", membersErr)
	} else {
		g.ok("sandboxd /v1/cluster/members")
	}
	var leader struct {
		Leader string `json:"leader"`
	}
	if err := g.a.clusterCall(ctx, g.c, http.MethodGet, "/v1/cluster/leader", nil, &leader); err != nil {
		g.failed("sandboxd /v1/cluster/leader", err)
	} else {
		g.ok("sandboxd /v1/cluster/leader")
		status["leader"] = shaped(nameShape, leader.Leader)
	}
	if membersErr == nil {
		g.readNodes(ctx, conn, ml, leader.Leader, health.Version, healthErr == nil, status)
	}
	g.readMetrics(ctx, conn)
}

// readReady reads /ready, whose 503 still carries the state.
func (g *supportGather) readReady(ctx context.Context, conn connection, status map[string]any) {
	resp, raw, err := g.a.apiRequest(ctx, g.c, conn, http.MethodGet, "/ready", nil)
	if err != nil {
		g.failed("sandboxd /ready", err)
		return
	}
	var r struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if json.Unmarshal(raw, &r) != nil || r.Status == "" {
		g.failed("sandboxd /ready", refusalFrom(resp, raw))
		return
	}
	g.ok("sandboxd /ready")
	status["ready"] = shaped(codeShape, r.Status)
	g.addText("sandboxd /ready", "reason", r.Reason)
}

// readNodes writes the nodes as `aerolvm get nodes` lists them; a single
// node, which has no members, as `aerolvm top nodes` names it.
func (g *supportGather) readNodes(ctx context.Context, conn connection, ml memberList, leader, version string, alive bool, status map[string]any) {
	records := make([]nodeRecord, 0, len(ml.nodes))
	for _, n := range ml.nodes {
		records = append(records, n.rec)
	}
	status["mode"] = "cluster"
	if len(records) == 0 && leader == "" {
		status["mode"] = "single"
		local, err := g.a.localCapacity(ctx, g.c)
		if err != nil {
			g.failed("sandboxd /v1/capacity", err)
			local = nodeRecord{NodeID: conn.apiURL}
			if u, err := url.Parse(conn.apiURL); err == nil && u.Hostname() != "" {
				local.NodeID = u.Hostname()
			}
		} else {
			g.ok("sandboxd /v1/capacity")
		}
		local.Alive, local.Version, local.Role = alive, version, "single"
		records = []nodeRecord{local}
	}
	nodes := make([]supportNode, 0, len(records))
	versions := map[string]int{}
	for _, r := range records {
		n := supportNodeFrom(r)
		nodes = append(nodes, n)
		v := n.Version
		if v == "" {
			v = "unknown"
		}
		versions[v]++
	}
	g.add("sandboxd/nodes.json", map[string]any{"nodes": nodes, "versions": versions})
}

// supportCount is one error or refusal counter, by its code.
type supportCount struct {
	Metric string  `json:"metric"`
	Code   string  `json:"code,omitempty"`
	Code2  string  `json:"code2,omitempty"`
	Count  float64 `json:"count"`
}

// readMetrics copies the allowlisted error and refusal counters, and the
// BYOC link's series when the server has them. They are the counts of the
// node the login reaches, not of the whole cluster.
func (g *supportGather) readMetrics(ctx context.Context, conn connection) {
	resp, raw, err := g.a.apiRequest(ctx, g.c, conn, http.MethodGet, "/v1/metrics", nil)
	if err == nil && resp.StatusCode != http.StatusOK {
		err = refusalFrom(resp, raw)
	}
	if err != nil {
		g.failed("sandboxd /v1/metrics", err)
		return
	}
	g.ok("sandboxd /v1/metrics")
	counts, link := supportParseMetrics(raw)
	g.add("sandboxd/errors.json", map[string]any{
		"note":   "counts since each process started, from the node your login reaches",
		"counts": counts,
	})
	g.add("sandboxd/link.json", map[string]any{"present": len(link) > 0, "series": link})
}

// supportParseMetrics reads Prometheus text. Only allowlisted families are
// kept, and a label value that is not a short code becomes "other", its
// count added to the others.
func supportParseMetrics(raw []byte) (counts, link []supportCount) {
	sums := map[supportCount]float64{}
	var order []supportCount
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		end := strings.IndexAny(line, "{ ")
		if end <= 0 {
			continue
		}
		name := line[:end]
		if !supportErrorFamilies[name] && !strings.HasPrefix(name, supportLinkPrefix) {
			continue
		}
		labels, rest, ok := promLabels(line[end:])
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(fields[0], 64)
		if err != nil {
			continue
		}
		key := supportCount{Metric: name}
		if l, ok := labels["key"]; ok {
			key.Code = supportCode(l)
		}
		if l, ok := labels["key2"]; ok {
			key.Code2 = supportCode(l)
		}
		if _, seen := sums[key]; !seen {
			order = append(order, key)
		}
		sums[key] += v
	}
	for _, k := range order {
		k.Count = sums[k]
		if strings.HasPrefix(k.Metric, supportLinkPrefix) {
			link = append(link, k)
		} else {
			counts = append(counts, k)
		}
	}
	less := func(s []supportCount) func(i, j int) bool {
		return func(i, j int) bool {
			if s[i].Metric != s[j].Metric {
				return s[i].Metric < s[j].Metric
			}
			if s[i].Code != s[j].Code {
				return s[i].Code < s[j].Code
			}
			return s[i].Code2 < s[j].Code2
		}
	}
	sort.Slice(counts, less(counts))
	sort.Slice(link, less(link))
	return counts, link
}

// promLabels parses a `{name="value",...}` block at the start of s and
// returns the labels and what follows. s that starts with a space has no
// labels.
func promLabels(s string) (map[string]string, string, bool) {
	labels := map[string]string{}
	if !strings.HasPrefix(s, "{") {
		return labels, s, true
	}
	i := 1
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == ',') {
			i++
		}
		if i < len(s) && s[i] == '}' {
			return labels, s[i+1:], true
		}
		eq := strings.IndexByte(s[i:], '=')
		if eq <= 0 || i+eq+1 >= len(s) || s[i+eq+1] != '"' {
			return nil, "", false
		}
		name := strings.TrimSpace(s[i : i+eq])
		i += eq + 2
		var v strings.Builder
		for ; i < len(s) && s[i] != '"'; i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				switch s[i] {
				case 'n':
					v.WriteByte('\n')
				default:
					v.WriteByte(s[i])
				}
				continue
			}
			v.WriteByte(s[i])
		}
		if i >= len(s) {
			return nil, "", false
		}
		labels[name] = v.String()
		i++
	}
}

// supportSettingSet is one place's settings: the allowlisted ones with a
// plain value, the allowlisted names whose value was left out, and how
// many names were not on the allowlist (their names stay out too).
type supportSettingSet struct {
	Source         string            `json:"source"`
	Settings       map[string]string `json:"settings"`
	ValueLeftOut   []string          `json:"value_left_out,omitempty"`
	FromReference  []string          `json:"from_reference,omitempty"`
	NotOnAllowlist int               `json:"not_on_allowlist"`
}

func newSettingSet(source string) *supportSettingSet {
	return &supportSettingSet{Source: source, Settings: map[string]string{}}
}

func (s *supportSettingSet) add(name, value string) {
	kind, ok := supportSettings[name]
	if !ok {
		s.NotOnAllowlist++
		return
	}
	if v, ok := settingValue(kind, value); ok {
		s.Settings[name] = v
		return
	}
	delete(s.Settings, name)
	s.ValueLeftOut = append(s.ValueLeftOut, name)
}

// readEnvFile reads a VM install's settings file, by the allowlist.
func (g *supportGather) readEnvFile() {
	const name = "env file"
	b, err := os.ReadFile(g.o.envFile)
	switch {
	case err != nil && errors.Is(err, fs.ErrNotExist) && !g.o.envFileSet:
		g.skip(name, "no "+supportEnvFile+" on this machine")
		return
	case err != nil:
		code := "read_failed"
		switch {
		case errors.Is(err, fs.ErrNotExist):
			code = agenttools.CodeNotFound
		case errors.Is(err, fs.ErrPermission):
			code = "permission_denied"
		}
		g.failed(name, &agenttools.Error{Code: code, Message: err.Error()})
		return
	}
	set := newSettingSet(filepath.Clean(g.o.envFile))
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		set.add(strings.TrimSpace(k), v)
	}
	g.ok(name)
	g.add("settings/env-file.json", set)
}

// kubectlCode is a failed kubectl run's code. kubectl's own words are free
// text.
func kubectlCode(err error) string {
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return "kubectl_not_found"
	case strings.Contains(err.Error(), "doesn't have a resource type"):
		return "no_operator"
	}
	return "kubectl_failed"
}

// readKubernetes reads the operator's AerolClusters, the install's pods
// (their state and allowlisted settings) and the namespace's events, with
// the customer's own kubectl and context.
func (g *supportGather) readKubernetes(ctx context.Context) {
	if g.o.kubeContext == "" {
		g.skip("kubernetes", "no --kube-context given")
		return
	}
	kubectl := supportKubectl(g.o.kubeContext)
	// get runs one kubectl read and decodes its JSON into v; the source is
	// "ok" only when both worked.
	get := func(name string, v any, args ...string) bool {
		ctx, cancel := context.WithTimeout(ctx, supportKubectlTimeout)
		defer cancel()
		raw, err := kubectl(ctx, args...)
		if err != nil {
			g.failed(name, &agenttools.Error{Code: kubectlCode(err), Message: err.Error()})
			return false
		}
		if err := json.Unmarshal(raw, v); err != nil {
			g.failed(name, &agenttools.Error{Code: "unreadable", Message: err.Error()})
			return false
		}
		g.ok(name)
		return true
	}
	var clusters aerolClusterList
	if get("kubernetes aerolclusters", &clusters, "get", "aerolclusters.aerolvm.io", "-n", g.o.namespace, "-o", "json") {
		g.add("kubernetes/aerolclusters.json", g.aerolClusters(clusters))
	}
	namespaces := []string{g.o.namespace}
	if g.o.workerNamespace != g.o.namespace {
		namespaces = append(namespaces, g.o.workerNamespace)
	}
	var pods []map[string]any
	var settings []*supportSettingSet
	var events []map[string]any
	podsRead, eventsRead := false, false
	for _, ns := range namespaces {
		var pl supportPodList
		if get("kubernetes pods "+ns, &pl, "get", "pods", "-n", ns, "-l", "app.kubernetes.io/name=aerolvm", "-o", "json") {
			podsRead = true
			p, s := g.kubePods(ns, pl)
			pods, settings = append(pods, p...), append(settings, s...)
		}
		var el supportEventList
		if get("kubernetes events "+ns, &el, "get", "events", "-n", ns, "-o", "json") {
			eventsRead = true
			events = append(events, g.kubeEvents(ns, el)...)
		}
	}
	if podsRead {
		g.add("kubernetes/pods.json", map[string]any{"pods": pods})
		g.add("kubernetes/settings.json", map[string]any{"containers": settings})
	}
	if eventsRead {
		g.add("kubernetes/events.json", supportEventSummary(events))
	}
}

type kubeMeta struct {
	Name       string            `json:"name"`
	Namespace  string            `json:"namespace"`
	Generation int64             `json:"generation"`
	Labels     map[string]string `json:"labels"`
}

type kubeCondition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	Reason             string `json:"reason"`
	Message            string `json:"message"`
	LastTransitionTime string `json:"lastTransitionTime"`
	ObservedGeneration int64  `json:"observedGeneration"`
}

type kubeTier struct {
	Ready   int32 `json:"ready"`
	Desired int32 `json:"desired"`
}

// aerolClusterList is the part of `kubectl get aerolclusters -o json` a
// bundle reads.
type aerolClusterList struct {
	Items []struct {
		Metadata kubeMeta `json:"metadata"`
		Spec     struct {
			Version string   `json:"version"`
			Cell    int32    `json:"cell"`
			Zones   []string `json:"zones"`
			Servers struct {
				Count int32 `json:"count"`
			} `json:"servers"`
			Gateways struct {
				MinReplicas int32 `json:"minReplicas"`
				MaxReplicas int32 `json:"maxReplicas"`
			} `json:"gateways"`
			WorkerPools []struct {
				Name        string   `json:"name"`
				Runtimes    []string `json:"runtimes"`
				MinWorkers  int32    `json:"minWorkers"`
				MaxWorkers  int32    `json:"maxWorkers"`
				Provisioner string   `json:"provisioner"`
				Machine     struct {
					CPU       int32 `json:"cpu"`
					MemoryGiB int32 `json:"memoryGiB"`
				} `json:"machine"`
			} `json:"workerPools"`
		} `json:"spec"`
		Status struct {
			ObservedGeneration int64    `json:"observedGeneration"`
			Phase              string   `json:"phase"`
			Version            string   `json:"version"`
			Servers            kubeTier `json:"servers"`
			Gateways           kubeTier `json:"gateways"`
			Workers            kubeTier `json:"workers"`
			Rollout            *struct {
				State  string `json:"state"`
				Target string `json:"target"`
			} `json:"rollout"`
			Conditions []kubeCondition `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}

// aerolClusters keeps each AerolCluster's version, sizes and status.
func (g *supportGather) aerolClusters(list aerolClusterList) map[string]any {
	clusters := make([]map[string]any, 0, len(list.Items))
	for _, it := range list.Items {
		name := shaped(kubeNameShape, it.Metadata.Name)
		pools := make([]map[string]any, 0, len(it.Spec.WorkerPools))
		for _, p := range it.Spec.WorkerPools {
			pools = append(pools, map[string]any{
				"name": shaped(kubeNameShape, p.Name), "runtimes": shapedList(codeShape, p.Runtimes),
				"min_workers": p.MinWorkers, "max_workers": p.MaxWorkers, "provisioner": shaped(codeShape, p.Provisioner),
				"machine_cpu": p.Machine.CPU, "machine_memory_gib": p.Machine.MemoryGiB,
			})
		}
		status := map[string]any{
			"observed_generation": it.Status.ObservedGeneration, "phase": shaped(reasonShape, it.Status.Phase),
			"version": shaped(versionShape, it.Status.Version),
			"servers": it.Status.Servers, "gateways": it.Status.Gateways, "workers": it.Status.Workers,
			"conditions": g.conditions("aerolcluster/"+name, it.Status.Conditions),
		}
		if r := it.Status.Rollout; r != nil {
			status["rollout"] = map[string]string{"state": shaped(reasonShape, r.State), "target": shaped(versionShape, r.Target)}
		}
		clusters = append(clusters, map[string]any{
			"name": name, "namespace": shaped(kubeNameShape, it.Metadata.Namespace), "generation": it.Metadata.Generation,
			"spec": map[string]any{
				"version": shaped(versionShape, it.Spec.Version), "cell": it.Spec.Cell, "zones": shapedList(codeShape, it.Spec.Zones),
				"servers": it.Spec.Servers.Count, "gateways_min": it.Spec.Gateways.MinReplicas, "gateways_max": it.Spec.Gateways.MaxReplicas,
				"worker_pools": pools,
			},
			"status": status,
		})
	}
	return map[string]any{"aerolclusters": clusters}
}

func (g *supportGather) conditions(object string, in []kubeCondition) []map[string]any {
	out := make([]map[string]any, 0, len(in))
	for _, c := range in {
		out = append(out, map[string]any{
			"type": shaped(reasonShape, c.Type), "status": shaped(reasonShape, c.Status), "reason": shaped(reasonShape, c.Reason),
			"last_transition": shaped(timeShape, c.LastTransitionTime), "observed_generation": c.ObservedGeneration,
		})
		g.addText("kubernetes "+object, "condition "+shaped(reasonShape, c.Type), c.Message)
	}
	return out
}

// supportPodList is the part of `kubectl get pods -o json` a bundle reads.
type supportPodList struct {
	Items []struct {
		Metadata kubeMeta `json:"metadata"`
		Spec     struct {
			Containers []k8sContainer `json:"containers"`
		} `json:"spec"`
		Status struct {
			Phase             string `json:"phase"`
			ContainerStatuses []struct {
				Name         string `json:"name"`
				Ready        bool   `json:"ready"`
				RestartCount int32  `json:"restartCount"`
				Image        string `json:"image"`
				State        map[string]struct {
					Reason   string `json:"reason"`
					Message  string `json:"message"`
					ExitCode int32  `json:"exitCode"`
				} `json:"state"`
			} `json:"containerStatuses"`
		} `json:"status"`
	} `json:"items"`
}

// kubePods keeps each pod's state and its containers' allowlisted settings.
func (g *supportGather) kubePods(ns string, list supportPodList) ([]map[string]any, []*supportSettingSet) {
	sort.Slice(list.Items, func(i, j int) bool { return list.Items[i].Metadata.Name < list.Items[j].Metadata.Name })
	if len(list.Items) > supportMaxPods {
		list.Items = list.Items[:supportMaxPods]
	}
	var pods []map[string]any
	var sets []*supportSettingSet
	for _, p := range list.Items {
		name := shaped(kubeNameShape, p.Metadata.Name)
		var containers []map[string]any
		for _, cs := range p.Status.ContainerStatuses {
			c := map[string]any{"name": shaped(kubeNameShape, cs.Name), "tag": imageTag(cs.Image), "ready": cs.Ready, "restarts": cs.RestartCount}
			for _, state := range []string{"running", "waiting", "terminated"} {
				if s, ok := cs.State[state]; ok {
					c["state"], c["reason"] = state, shaped(reasonShape, s.Reason)
					if state == "terminated" {
						c["exit_code"] = s.ExitCode
					}
					g.addText("kubernetes pod/"+name, "container "+shaped(kubeNameShape, cs.Name)+" "+state, s.Message)
				}
			}
			containers = append(containers, c)
		}
		pods = append(pods, map[string]any{
			"namespace": shaped(kubeNameShape, ns), "name": name, "component": shaped(codeShape, p.Metadata.Labels[k8sComponent]),
			"phase": shaped(reasonShape, p.Status.Phase), "containers": containers,
		})
		for _, c := range p.Spec.Containers {
			if len(c.Env) == 0 {
				continue
			}
			set := newSettingSet("pod/" + name + " container " + shaped(kubeNameShape, c.Name))
			for _, e := range c.Env {
				if e.ValueFrom != nil {
					if _, listed := supportSettings[e.Name]; listed {
						set.FromReference = append(set.FromReference, e.Name)
					} else {
						set.NotOnAllowlist++
					}
					continue
				}
				set.add(e.Name, e.Value)
			}
			sets = append(sets, set)
		}
	}
	return pods, sets
}

// supportEventList is the part of `kubectl get events -o json` a bundle
// reads.
type supportEventList struct {
	Items []struct {
		Metadata struct {
			CreationTimestamp string `json:"creationTimestamp"`
		} `json:"metadata"`
		Type           string `json:"type"`
		Reason         string `json:"reason"`
		Message        string `json:"message"`
		Count          int32  `json:"count"`
		LastTimestamp  string `json:"lastTimestamp"`
		EventTime      string `json:"eventTime"`
		InvolvedObject struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"involvedObject"`
		Series *struct {
			Count            int32  `json:"count"`
			LastObservedTime string `json:"lastObservedTime"`
		} `json:"series"`
	} `json:"items"`
}

// kubeEvents keeps each event's type, reason, object, count and time.
func (g *supportGather) kubeEvents(ns string, list supportEventList) []map[string]any {
	out := make([]map[string]any, 0, len(list.Items))
	for _, e := range list.Items {
		when, count := e.LastTimestamp, e.Count
		if e.Series != nil {
			when, count = e.Series.LastObservedTime, e.Series.Count
		}
		for _, t := range []string{when, e.EventTime, e.Metadata.CreationTimestamp} {
			if when = shaped(timeShape, t); when != "" {
				break
			}
		}
		object := shaped(reasonShape, e.InvolvedObject.Kind) + "/" + shaped(kubeNameShape, e.InvolvedObject.Name)
		out = append(out, map[string]any{
			"time": when, "namespace": shaped(kubeNameShape, ns), "type": shaped(reasonShape, e.Type), "reason": shaped(reasonShape, e.Reason),
			"object": object, "count": max(count, 1),
		})
		g.addText("kubernetes event "+object, shaped(reasonShape, e.Type)+" "+shaped(reasonShape, e.Reason), e.Message)
	}
	return out
}

// supportEventSummary counts events by type, reason and object kind, and
// keeps the most recent ones.
func supportEventSummary(events []map[string]any) map[string]any {
	type key struct{ typ, reason, kind string }
	totals := map[key]int32{}
	for _, e := range events {
		kind, _, _ := strings.Cut(e["object"].(string), "/")
		totals[key{e["type"].(string), e["reason"].(string), kind}] += e["count"].(int32)
	}
	byReason := make([]map[string]any, 0, len(totals))
	for k, n := range totals {
		byReason = append(byReason, map[string]any{"type": k.typ, "reason": k.reason, "kind": k.kind, "count": n})
	}
	sort.Slice(byReason, func(i, j int) bool {
		a, b := byReason[i], byReason[j]
		if a["count"].(int32) != b["count"].(int32) {
			return a["count"].(int32) > b["count"].(int32)
		}
		return a["reason"].(string)+a["kind"].(string) < b["reason"].(string)+b["kind"].(string)
	})
	sort.SliceStable(events, func(i, j int) bool { return events[i]["time"].(string) > events[j]["time"].(string) })
	if len(events) > supportMaxEvents {
		events = events[:supportMaxEvents]
	}
	return map[string]any{"by_reason": byReason, "recent": events}
}

const supportHelp = `Make a support bundle: one file you read, then attach to a support ticket.

Usage: aerolvm support bundle [-o <file>] [--yes] [--include-text]
                              [--kube-context <name>] [--namespace aerolvm]
                              [--worker-namespace <ns>] [--env-file <path>]

It runs on your side, with your own login (the admin token or an SSO
admin) and, when you name one, your own kube context. Nothing is sent
anywhere: it writes one .tar.gz file, and you decide whether to send it.

What it reads:
  - sandboxd's status API: health, readiness, every node with its role,
    status and version, the leader, and counts of errors and refusals by
    code (from /v1/metrics of the node your login reaches). The BYOC
    link's state when the server has it.
  - the settings file of a VM install (/etc/sandboxd/sandboxd.env when it
    exists, or --env-file).
  - with --kube-context: the operator's AerolCluster status, the install's
    pods and their settings, and the namespace's events, through your
    kubectl.

What it leaves out:
  - every setting not on the allowlist, and a listed setting whose value is
    not a plain value of its kind (a password pasted on the wrong line).
  - addresses, labels and every field not on the allowlist.
  - free text: log lines, event and condition messages, error strings.
    They can hold env values, registry URLs with passwords, or commands.

It prints everything the file will hold, then asks before it writes. At a
terminal it waits for a yes; in a script it writes only with --yes. It
never replaces a file.

Flags:
  -o, --output <file>       where to write (default aerolvm-support-<time>.tar.gz)
  -y, --yes                 write without asking
  --include-text            add the free text, shown in full before writing
  --kube-context <name>     read the Kubernetes side with this kube context
  --namespace <ns>          the install's namespace (default aerolvm)
  --worker-namespace <ns>   the workers' namespace, when it is another one
  --env-file <path>         a sandboxd settings file to read
  --json                    print the content as JSON
  --context <name>          the saved aerolvm context to use

Exit codes: 0 written; 1 not written (you said no, or nothing could be
read); 2 usage, or no terminal and no --yes.
`
