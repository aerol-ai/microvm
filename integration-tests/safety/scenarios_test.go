// Offline validation of the committed scenario files. A scenario is a
// .tfvars + .caps.yml pair, and both halves are load-bearing in ways that
// fail SILENTLY: a capability the registry does not know gates nothing, so
// its use cases report a clean skip and the matrix goes green having tested
// less than it claims.
//
// This caught a real `gvisor-runtime` typo (the capability is `gvisor`) in
// the hetero security scenarios before they ever ran.
package safety

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func scenarioDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(filepath.Dir(buildScript(t)), "..", "scenarios")
}

// knownCapabilities scrapes the registry rather than duplicating it, so a new
// capability needs no change here and a REMOVED one fails loudly.
func knownCapabilities(t *testing.T) map[string]bool {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(filepath.Dir(buildScript(t)), "..", "suite", "harness", "usecases.go"))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`Capability\s*=\s*"([a-z0-9-]+)"`)
	out := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(string(src), -1) {
		out[m[1]] = true
	}
	if len(out) < 5 {
		t.Fatalf("only scraped %d capabilities; the registry format probably changed", len(out))
	}
	return out
}

func capsFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(scenarioDir(t), "*.caps.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no scenario caps files found")
	}
	return files
}

// capsList pulls the capability names out of a caps file without a YAML
// dependency: they are one-per-line "  - name" entries under `capabilities:`.
func capsList(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	inList := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "capabilities:") {
			inList = true
			continue
		}
		if inList && strings.HasPrefix(trimmed, "- ") {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
			continue
		}
		if inList && !strings.HasPrefix(line, " ") {
			inList = false
		}
	}
	return out
}

// An unknown capability gates nothing: harness.Require sees a name no use
// case asks for, every dependent case reports ⚪ skip, and the run looks
// clean. That is indistinguishable from "correctly not applicable".
func TestScenarioCapabilitiesAreKnown(t *testing.T) {
	known := knownCapabilities(t)
	for _, f := range capsFiles(t) {
		t.Run(filepath.Base(f), func(t *testing.T) {
			for _, c := range capsList(t, f) {
				if !known[c] {
					t.Errorf("unknown capability %q — it gates nothing, so its use cases will silently skip", c)
				}
			}
		})
	}
}

// Every caps file needs a tfvars twin; run.sh refuses the scenario otherwise,
// but only once someone tries to run it, which may be a flagship at $14/h.
func TestEveryScenarioHasBothHalves(t *testing.T) {
	for _, f := range capsFiles(t) {
		tfvars := strings.TrimSuffix(f, ".caps.yml") + ".tfvars"
		if _, err := os.Stat(tfvars); err != nil {
			t.Errorf("%s has no matching .tfvars", filepath.Base(f))
		}
	}
	tf, _ := filepath.Glob(filepath.Join(scenarioDir(t), "*.tfvars"))
	for _, f := range tf {
		if strings.HasSuffix(f, "domains.yml") {
			continue
		}
		caps := strings.TrimSuffix(f, ".tfvars") + ".caps.yml"
		if _, err := os.Stat(caps); err != nil {
			t.Errorf("%s has no matching .caps.yml", filepath.Base(f))
		}
	}
}

// cluster_name carries the itest marker the safety tripwire and the reaper
// both key on, and it must be unique or two scenarios share AWS resources and
// one destroy takes out the other's cluster.
func TestScenarioClusterNamesAreMarkedAndUnique(t *testing.T) {
	tf, _ := filepath.Glob(filepath.Join(scenarioDir(t), "*.tfvars"))
	re := regexp.MustCompile(`(?m)^\s*cluster_name\s*=\s*"([^"]+)"`)
	seen := map[string]string{}
	for _, f := range tf {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		m := re.FindStringSubmatch(string(raw))
		if m == nil {
			t.Errorf("%s sets no cluster_name", filepath.Base(f))
			continue
		}
		name := m[1]
		if !strings.Contains(name, "itest") {
			t.Errorf("%s: cluster_name %q lacks the itest marker; provision.sh will refuse it and the reaper cannot find it",
				filepath.Base(f), name)
		}
		if prev, dup := seen[name]; dup {
			t.Errorf("cluster_name %q is used by both %s and %s; they would share AWS resources",
				name, prev, filepath.Base(f))
		}
		seen[name] = filepath.Base(f)
	}
}

// run.sh names a scenario's cluster "aerolvm-itest-<scenario>", and
// Terraform/locals.tf truncates that to 40 characters before building the
// bundle and caddy-cert bucket names. Two scenarios whose names differ only
// past character 40 are distinct to the uniqueness test above but share a
// bucket prefix in AWS — which is exactly what "cluster-hetero-secrets-kms-lite"
// would have done to "cluster-hetero-secrets-kms".
func TestScenarioBucketPrefixesAreUnique(t *testing.T) {
	const tfBucketPrefixLen = 40 // substr(..., 0, 40) in Terraform/locals.tf
	caps, _ := filepath.Glob(filepath.Join(scenarioDir(t), "*.caps.yml"))
	seen := map[string]string{}
	for _, f := range caps {
		scenario := strings.TrimSuffix(filepath.Base(f), ".caps.yml")
		prefix := "aerolvm-itest-" + scenario
		if len(prefix) > tfBucketPrefixLen {
			prefix = prefix[:tfBucketPrefixLen]
		}
		if prev, dup := seen[prefix]; dup {
			t.Errorf("scenarios %s and %s truncate to the same 40-char bucket prefix %q; rename one",
				prev, scenario, prefix)
		}
		seen[prefix] = scenario
	}
}

// Enterprise forces SB_SECRET_AUDIT_EXTERNAL_WITNESS and pkg/daemon refuses to
// boot without a non-noop Witness, so an enterprise scenario WITHOUT the S3
// witness cannot start at all, and it would fail 15 minutes into
// provisioning. The capability and the bucket travel together both ways: a
// scenario advertising audit-witness with no bucket fails every witness case
// for a reason that is the scenario's, not the product's.
//
// The bucket must also be one teardown can delete (D13). Every head is an
// Object Lock version, and run.sh can remove one early only in GOVERNANCE mode
// with the bypass header; COMPLIANCE, or a lock longer than a day, leaves a
// bucket nobody can delete for the lock period after every run. Retention must
// fit inside the lock or the daemon refuses the bucket at boot: Terraform's
// precondition catches that at plan time, this at `make test`.
//
// And the bucket name: audit_witness.tf names it <cluster_name>-witness-<6 hex>
// without shortening the cluster name, and S3 refuses names over 63 characters
// at apply, after the scenario's VPC already exists.
func TestWitnessScenariosUseADeletableS3Witness(t *testing.T) {
	const witnessSuffixLen = len("-witness-") + 6 // random_id.witness_suffix, 3 bytes as hex
	enabledRe := regexp.MustCompile(`(?m)^\s*audit_witness_enabled\s*=\s*true\s*$`)
	nameRe := regexp.MustCompile(`(?m)^\s*cluster_name\s*=\s*"([^"]+)"`)
	required := []struct{ re, why string }{
		{`(?m)^\s*witness_lock_mode\s*=\s*"GOVERNANCE"\s*$`, `witness_lock_mode = "GOVERNANCE" (teardown can lift only a governance lock)`},
		{`(?m)^\s*witness_lock_days\s*=\s*1\s*$`, "witness_lock_days = 1 (a longer lock outlives the run it belongs to)"},
		{`(?m)^\s*SB_SECRET_AUDIT_RETENTION_DAYS\s*=\s*"1"\s*$`, `SB_SECRET_AUDIT_RETENTION_DAYS = "1" in extra_sandboxd_env (the daemon refuses a lock shorter than retention, and the default is 30)`},
	}
	checked := 0
	for _, f := range capsFiles(t) {
		hasEnterprise, hasWitness := false, false
		for _, c := range capsList(t, f) {
			switch c {
			case "enterprise":
				hasEnterprise = true
			case "audit-witness":
				hasWitness = true
			}
		}
		base := filepath.Base(f)
		if hasEnterprise && !hasWitness {
			t.Errorf("%s advertises enterprise without audit-witness; the daemon would refuse to boot", base)
		}
		tfvars := strings.TrimSuffix(f, ".caps.yml") + ".tfvars"
		raw, err := os.ReadFile(tfvars)
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		enabled := enabledRe.MatchString(body)
		switch {
		case hasWitness && !enabled:
			t.Errorf("%s advertises audit-witness but %s does not set audit_witness_enabled = true: no bucket exists for the witness cases to read",
				base, filepath.Base(tfvars))
		case enabled && !hasWitness:
			t.Errorf("%s sets audit_witness_enabled = true but %s does not advertise audit-witness, so the witness cases skip on a scenario that could run them",
				filepath.Base(tfvars), base)
		}
		if !enabled {
			continue
		}
		checked++
		for _, r := range required {
			if !regexp.MustCompile(r.re).MatchString(body) {
				t.Errorf("%s enables the witness but lacks %s", filepath.Base(tfvars), r.why)
			}
		}
		if m := nameRe.FindStringSubmatch(body); m != nil && len(m[1])+witnessSuffixLen > 63 {
			t.Errorf("%s: the witness bucket %s-witness-xxxxxx is %d characters, over S3's 63",
				filepath.Base(tfvars), m[1], len(m[1])+witnessSuffixLen)
		}
	}
	if checked == 0 {
		t.Fatal("no scenario enables the witness; this guard would pass having checked nothing")
	}
}

// A scenario with the cluster capability MUST declare expected_members, and
// the count must match its node map.
//
// run.sh calls wait_for_members only when the caps file declares one. Omit it
// and the suite starts against a cluster that has not converged: the cluster
// cases then fail for a reason that has nothing to do with what they test,
// and the failure looks like a product bug. All five new security scenarios
// were written without it and this test is why that was caught.
func TestClusterScenariosDeclareExpectedMembers(t *testing.T) {
	nodeRe := regexp.MustCompile(`(?m)^\s{2,}([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*\{`)
	memberRe := regexp.MustCompile(`(?m)^expected_members:\s*(\d+)`)

	for _, f := range capsFiles(t) {
		isCluster := false
		for _, c := range capsList(t, f) {
			if c == "cluster" {
				isCluster = true
			}
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		m := memberRe.FindStringSubmatch(string(raw))
		base := filepath.Base(f)

		if !isCluster {
			if m != nil {
				t.Errorf("%s declares expected_members but has no cluster capability", base)
			}
			continue
		}
		if m == nil {
			t.Errorf("%s has the cluster capability but no expected_members; run.sh will skip wait_for_members and the suite will race convergence", base)
			continue
		}

		// Cross-check against the node map so the two cannot drift.
		tfvars := strings.TrimSuffix(f, ".caps.yml") + ".tfvars"
		tf, err := os.ReadFile(tfvars)
		if err != nil {
			t.Fatal(err)
		}
		body := string(tf)
		start := strings.Index(body, "nodes = {")
		if start < 0 {
			t.Errorf("%s has no nodes map", filepath.Base(tfvars))
			continue
		}
		// A blank node (nodes[].blank) is plain Ubuntu, never a member until
		// a case joins it, so it is not counted.
		nodes := 0
		for _, line := range strings.Split(body[start:], "\n") {
			if nodeRe.MatchString(line) && !regexp.MustCompile(`\bblank\s*=\s*true\b`).MatchString(line) {
				nodes++
			}
		}
		if got := m[1]; got != itoa(nodes) {
			t.Errorf("%s: expected_members = %s but the node map has %d entries", base, got, nodes)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// short-node-certs and SB_CLUSTER_NODE_CERT_TTL go together. UC-623 waits
// for node certs to renew, which takes 10-minute certs. A scenario that
// declares the capability without the setting fails UC-623 on a 90-day cert
// (cluster-rollout-join did, when the capability was folded into
// one-line-join); one that sets it without the capability skips the case it
// was built for.
func TestShortNodeCertScenariosSetTheTTL(t *testing.T) {
	ttlRe := regexp.MustCompile(`(?m)^\s*SB_CLUSTER_NODE_CERT_TTL\s*=\s*"[0-9]+m"\s*$`)
	checked := 0
	for _, f := range capsFiles(t) {
		declared := false
		for _, c := range capsList(t, f) {
			if c == "short-node-certs" {
				declared = true
			}
		}
		tfvars := strings.TrimSuffix(f, ".caps.yml") + ".tfvars"
		raw, err := os.ReadFile(tfvars)
		if err != nil {
			t.Fatal(err)
		}
		set := ttlRe.Match(raw)
		switch {
		case declared && !set:
			t.Errorf("%s declares short-node-certs but %s does not set SB_CLUSTER_NODE_CERT_TTL in minutes: UC-623 would wait on a 90-day cert",
				filepath.Base(f), filepath.Base(tfvars))
		case set && !declared:
			t.Errorf("%s sets SB_CLUSTER_NODE_CERT_TTL but %s does not declare short-node-certs, so UC-623 skips where it could run",
				filepath.Base(tfvars), filepath.Base(f))
		}
		if declared {
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no scenario declares short-node-certs; this guard would pass having checked nothing")
	}
}

// isolate-jitless and the SB_ISOLATE_JITLESS=true line go together. UC-109
// wants jitless mode when the capability is declared and fails a node that
// runs the JIT, so a dropped or misspelt line costs a paid run to find; this
// finds it offline. The line must be followed by a sandboxd restart, or the
// running sandboxd never reads it. A scenario that sets the line without the
// capability has UC-109 want the JIT on a jitless node.
func TestJitlessScenariosSetTheFlag(t *testing.T) {
	lineRe := regexp.MustCompile(`(?m)^\s*echo 'SB_ISOLATE_JITLESS=true' \| sudo tee -a /etc/sandboxd/sandboxd\.env\b`)
	restartRe := regexp.MustCompile(`(?m)^\s*sudo systemctl restart sandboxd\s*$`)
	commentRe := regexp.MustCompile(`(?m)^\s*#.*$`)
	checked := 0
	for _, f := range capsFiles(t) {
		caps := map[string]bool{}
		for _, c := range capsList(t, f) {
			caps[c] = true
		}
		declared := caps["isolate-jitless"]
		tfvars := strings.TrimSuffix(f, ".caps.yml") + ".tfvars"
		raw, err := os.ReadFile(tfvars)
		if err != nil {
			t.Fatal(err)
		}
		code := commentRe.ReplaceAll(raw, nil)
		line := lineRe.FindIndex(code)
		switch {
		case declared && line == nil:
			t.Errorf("%s declares isolate-jitless but %s does not append SB_ISOLATE_JITLESS=true to /etc/sandboxd/sandboxd.env: UC-109 would fail on a JIT node",
				filepath.Base(f), filepath.Base(tfvars))
		case declared && !restartRe.Match(code[line[1]:]):
			t.Errorf("%s: no \"sudo systemctl restart sandboxd\" after the SB_ISOLATE_JITLESS line, so the running sandboxd never reads it", filepath.Base(tfvars))
		case !declared && strings.Contains(string(code), "SB_ISOLATE_JITLESS"):
			t.Errorf("%s sets SB_ISOLATE_JITLESS but %s does not declare isolate-jitless, so UC-109 wants the JIT on a jitless node",
				filepath.Base(tfvars), filepath.Base(f))
		}
		if declared && (!caps["isolate"] || !caps["isolate-jail"]) {
			t.Errorf("%s declares isolate-jitless without isolate and isolate-jail: UC-109, the only case that reads it, would not run", filepath.Base(f))
		}
		if declared {
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no scenario declares isolate-jitless; this guard would pass having checked nothing")
	}
}

// spare-server and a blank spare-server node go together: UC-694 joins that
// machine as a late server. A scenario that declares the capability without
// the machine fails UC-694 on a node that is not there; one with the machine
// but not the capability pays for a node no case uses.
func TestSpareServerScenariosHaveTheMachine(t *testing.T) {
	nodeRe := regexp.MustCompile(`(?m)^\s*spare-server\s*=\s*\{([^}]*)\}`)
	checked := 0
	for _, f := range capsFiles(t) {
		declared := false
		for _, c := range capsList(t, f) {
			if c == "spare-server" {
				declared = true
			}
		}
		tfvars := strings.TrimSuffix(f, ".caps.yml") + ".tfvars"
		raw, err := os.ReadFile(tfvars)
		if err != nil {
			t.Fatal(err)
		}
		m := nodeRe.FindSubmatch(raw)
		switch {
		case declared && m == nil:
			t.Errorf("%s declares spare-server but %s has no spare-server node", filepath.Base(f), filepath.Base(tfvars))
		case declared && (!regexp.MustCompile(`role\s*=\s*"server"`).Match(m[1]) || !regexp.MustCompile(`blank\s*=\s*true`).Match(m[1])):
			t.Errorf("%s: spare-server must be role = \"server\" and blank = true: %s", filepath.Base(tfvars), m[1])
		case !declared && m != nil:
			t.Errorf("%s has a spare-server node but %s does not declare spare-server, so UC-694 skips where it could run", filepath.Base(tfvars), filepath.Base(f))
		}
		if declared {
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no scenario declares spare-server; this guard would pass having checked nothing")
	}
}
