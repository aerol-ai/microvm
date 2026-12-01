package safety

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The live EKS harness's Nitro node group (k8s/terraform/nitro.tf, M2 (b)):
// off unless cluster.sh up is given --nitro, its machines launched with
// Nitro Enclaves on and the shipped node script as user data, and labelled
// and tainted as the one-click stack's Nitro machines are, so one chart
// pool fits both. terraform validate needs the AWS provider, which a plain
// test does not download; these read the files.

func harnessNitroTF(t *testing.T) string {
	t.Helper()
	return readRepoFile(t, "integration-tests", "k8s", "terraform", "nitro.tf")
}

// tfBlocks is each top-level resource or data block of a .tf file.
func tfBlocks(src string) map[string]string {
	out := map[string]string{}
	starts := regexp.MustCompile(`(?m)^(resource|data) "([a-z0-9_]+)" "([a-z0-9_]+)" \{$`).FindAllStringSubmatchIndex(src, -1)
	for i, m := range starts {
		end := len(src)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		out[src[m[2]:m[3]]+"."+src[m[4]:m[5]]+"."+src[m[6]:m[7]]] = src[m[0]:end]
	}
	return out
}

func TestHarnessNitroNodeGroup(t *testing.T) {
	tf := harnessNitroTF(t)
	blocks := tfBlocks(tf)
	for _, name := range []string{"data.aws_ec2_instance_type_offerings.nitro", "resource.aws_launch_template.nitro", "resource.aws_eks_node_group.nitro"} {
		if blocks[name] == "" {
			t.Fatalf("nitro.tf has no %s", name)
		}
	}
	// Off by default: every block is counted on nitro_count, which is 0.
	for name, body := range blocks {
		if !regexp.MustCompile(`(?m)^\s+count\s+= var\.nitro_count > 0 \? 1 : 0$`).MatchString(body) {
			t.Errorf("%s is not made only when nitro_count > 0", name)
		}
	}
	vars := readRepoFile(t, "integration-tests", "k8s", "terraform", "variables.tf")
	if !regexp.MustCompile(`(?s)variable "nitro_count" \{.*?default\s+= 0\n`).MatchString(vars) {
		t.Error("nitro_count does not default to 0")
	}

	lt := blocks["resource.aws_launch_template.nitro"]
	if !regexp.MustCompile(`(?s)enclave_options \{\s*enabled = true\s*\}`).MatchString(lt) {
		t.Error("the Nitro launch template does not turn Nitro Enclaves on")
	}
	if !strings.Contains(lt, "http_tokens                 = \"required\"") || !strings.Contains(lt, "http_put_response_hop_limit = 1") {
		t.Error("the Nitro machines' IMDS is not IMDSv2 with hop limit 1")
	}
	if !strings.Contains(lt, "user_data = base64encode(local.nitro_user_data)") {
		t.Error("the Nitro launch template's user data is not local.nitro_user_data")
	}
	// The user data is the shipped script, with the pool in place of its marker.
	ref := regexp.MustCompile(`replace\(file\("\$\{path\.module\}/([^"]+)"\), "(__[A-Z_]+__)", var\.nitro_mempool\)`).FindStringSubmatch(tf)
	if ref == nil {
		t.Fatal("nitro.tf does not read the node script with the pool in place of its marker")
	}
	script := filepath.Join(repoRoot(t), "integration-tests", "k8s", "terraform", ref[1])
	raw, err := os.ReadFile(script)
	if err != nil {
		t.Fatalf("nitro.tf reads %s: %v", ref[1], err)
	}
	if filepath.Clean(script) != filepath.Join(repoRoot(t), "packaging", "eks", "nitro-node.sh") || !strings.Contains(string(raw), "pool='"+ref[2]+"'") {
		t.Errorf("nitro.tf reads %s and replaces %s; want packaging/eks/nitro-node.sh and its pool marker", ref[1], ref[2])
	}

	ng := blocks["resource.aws_eks_node_group.nitro"]
	for _, want := range []string{
		`labels          = { "aerolvm.io/pool" = "firecracker-nitro" }`,
		"key    = \"aerolvm.io/pool\"", "value  = \"firecracker-nitro\"", "effect = \"NO_SCHEDULE\"",
		`ami_type        = "AL2023_x86_64_STANDARD"`,
		"id      = aws_launch_template.nitro[0].id",
	} {
		if !strings.Contains(ng, want) {
			t.Errorf("the Nitro node group has no %s", want)
		}
	}
}

// The type check keeps the node group to machines Nitro Sandboxes run on
// and AerolVM's x86_64 Nitro set can use.
func TestHarnessNitroInstanceTypes(t *testing.T) {
	vars := readRepoFile(t, "integration-tests", "k8s", "terraform", "variables.tf")
	m := regexp.MustCompile(`(?s)variable "nitro_instance_type" \{.*?can\(regex\("([^"]+)", var\.nitro_instance_type\)\)`).FindStringSubmatch(vars)
	if m == nil {
		t.Fatal("nitro_instance_type has no regex check")
	}
	re := regexp.MustCompile(strings.ReplaceAll(m[1], `\\`, `\`))
	for typ, ok := range map[string]bool{
		"m7i.xlarge": true, "m7i.8xlarge": true, "m5.xlarge": true, "c6a.2xlarge": true, "r7iz.4xlarge": true, "m8i.xlarge": true,
		"m7g.xlarge": false, "c7gn.xlarge": false, "r8g.2xlarge": false, // Graviton
		"m7i.metal-24xl": false, "c5.metal": false, // metal
		"m7i.large": false, "t3.xlarge": false, "m4.xlarge": false, "x2iedn.xlarge": false,
	} {
		if re.MatchString(typ) != ok {
			t.Errorf("nitro_instance_type %s: allowed %v, want %v", typ, !ok, ok)
		}
	}
}

// cluster.sh up passes --nitro, --nitro-type and --nitro-pool to Terraform,
// and without them the run asks for no Nitro machines.
func TestClusterUpNitroFlags(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		count float64
		typ   string
		pool  string
	}{
		{nil, 0, "m7i.xlarge", "6G@0"},
		{[]string{"--nitro", "2", "--nitro-type", "c6i.2xlarge", "--nitro-pool", "11G@0"}, 2, "c6i.2xlarge", "11G@0"},
	} {
		r := runClusterUp(t, apiProbe{dns: "1 192.0.2.10", tcp: "192.0.2.10 1", api: "192.0.2.10 1", args: tc.args})
		var v map[string]any
		if err := json.Unmarshal([]byte(r.tfvars), &v); err != nil {
			t.Fatalf("%v: run.tfvars.json: %v\n%s", tc.args, err, r.out)
		}
		if v["nitro_count"] != tc.count || v["nitro_instance_type"] != tc.typ || v["nitro_mempool"] != tc.pool {
			t.Errorf("%v: tfvars nitro_count %v, nitro_instance_type %v, nitro_mempool %v", tc.args, v["nitro_count"], v["nitro_instance_type"], v["nitro_mempool"])
		}
	}
	r := runClusterUp(t, apiProbe{args: []string{"--nitro", "two"}})
	if r.code == 0 || !strings.Contains(r.out, "--nitro wants a number") || r.tfvars != "" {
		t.Errorf("--nitro two: exit %d, tfvars %q\n%s", r.code, r.tfvars, r.out)
	}
}
