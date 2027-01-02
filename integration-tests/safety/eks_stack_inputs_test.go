package safety

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The stack's inputs come from a console form. CloudFormation checks a
// parameter's AllowedValues, AllowedPattern and MinValue/MaxValue at submit
// and nothing else: its Rules cannot count a list or look anything up, and
// it checks a zone's name only once the stack has started (live probes,
// 2026-12-16). An empty zone list once failed as "Fn::Select cannot select
// nonexistent value at index 1", and other wrong inputs failed 10 to 20
// minutes in. The InputCheck custom resource, on a Lambda of its own
// (InputCheckFunction; the template says why), catches those in about a
// minute, before anything slow or paid. These keep it complete.

// Every parameter reaches the input check by its own name, and
// InputCheckFunction's INPUT_CHECKS names a check for it, or None for a parameter that
// AllowedValues checks whole at submit. A new parameter fails here until
// someone decides how it is checked.
func TestEKSStackInputCheckCoversEveryParameter(t *testing.T) {
	stack := eksStack(t)
	params := mappingKeys(node(stack, "Parameters"))
	props := mappingKeys(node(stack, "Resources", "InputCheck", "Properties"))
	for _, p := range params {
		if !slices.Contains(props, p) {
			t.Errorf("parameter %s is not passed to InputCheck; add %s: !Ref %s (a List as !Join [\",\", !Ref %s])", p, p, p, p)
		}
	}
	var keys struct {
		Checked    []string `json:"checked"`
		SubmitOnly []string `json:"submit_only"`
	}
	runInputCheck(t, stack, "keys", nil, &keys)
	for _, p := range params {
		if !slices.Contains(keys.Checked, p) {
			t.Errorf("parameter %s has no entry in InputCheckFunction's INPUT_CHECKS; give it a check, or None if AllowedValues covers it whole", p)
		}
	}
	for _, k := range keys.Checked {
		if !slices.Contains(params, k) {
			t.Errorf("INPUT_CHECKS names %s, which is not a parameter", k)
		}
	}
	for _, p := range keys.SubmitOnly {
		if node(stack, "Parameters", p, "AllowedValues") == nil {
			t.Errorf("INPUT_CHECKS maps %s to None, but it has no AllowedValues: submit does not check it whole", p)
		}
	}
}

// A Select on a List parameter fails the whole template when the list is
// shorter than the index: an empty Zones is a one-item list [""], so
// index 1 failed before the input check could say what was wrong. Pick
// from a padded copy instead: !Select [i, !Split [",", !Sub ["${Z},,,",
// { Z: !Join [",", !Ref Zones] }]]].
func TestEKSStackNeverSelectsFromAListParameter(t *testing.T) {
	stack := eksStack(t)
	lists := map[string]bool{}
	ps := node(stack, "Parameters")
	for _, p := range mappingKeys(ps) {
		typ := node(ps, p, "Type")
		if typ != nil && (strings.HasPrefix(typ.Value, "List<") || typ.Value == "CommaDelimitedList") {
			lists[p] = true
		}
	}
	if !lists["Zones"] {
		t.Fatal("Zones is no longer a List parameter; update this test")
	}
	// refs: the List parameters a node refers to; padded: whether it holds
	// the padding Sub ("${Z},,," and the like).
	var refs func(n *yaml.Node) []string
	refs = func(n *yaml.Node) []string {
		var out []string
		if n.Tag == "!Ref" && lists[n.Value] {
			out = append(out, n.Value)
		}
		if n.Kind == yaml.MappingNode && len(n.Content) == 2 && n.Content[0].Value == "Ref" && lists[n.Content[1].Value] {
			out = append(out, n.Content[1].Value)
		}
		for _, c := range n.Content {
			out = append(out, refs(c)...)
		}
		return out
	}
	var padded func(n *yaml.Node) bool
	padded = func(n *yaml.Node) bool {
		if n.Kind == yaml.ScalarNode && strings.HasSuffix(n.Value, ",,,") {
			return true
		}
		for _, c := range n.Content {
			if padded(c) {
				return true
			}
		}
		return false
	}
	var walk func(n *yaml.Node, where string)
	walk = func(n *yaml.Node, where string) {
		var sel *yaml.Node
		if n.Tag == "!Select" && n.Kind == yaml.SequenceNode {
			sel = n
		}
		if n.Kind == yaml.MappingNode && len(n.Content) == 2 && n.Content[0].Value == "Fn::Select" && n.Content[1].Kind == yaml.SequenceNode {
			sel = n.Content[1]
		}
		if sel != nil && len(sel.Content) == 2 {
			if from := refs(sel.Content[1]); len(from) > 0 && !padded(sel.Content[1]) {
				t.Errorf("%s selects from the List parameter %s without padding it; a short list fails the template at submit. Select from a padded copy", where, from[0])
			}
		}
		for i, c := range n.Content {
			w := where
			if n.Kind == yaml.MappingNode && i%2 == 1 {
				w = where + "." + n.Content[i-1].Value
			}
			walk(c, w)
		}
	}
	walk(stack, "template")
}

// Install's ZONES is the first three zones, as it has been since the stack's
// first release: a stack made then with more than three zones still sends
// the same value, so an update does not re-run its installer. The input
// check keeps a new stack to three.
func TestEKSStackInstallGetsTheFirstThreeZones(t *testing.T) {
	z := node(eksStack(t), "Resources", "Install", "Properties", "ZONES")
	if z == nil || z.Tag != "!Join" || len(z.Content) != 2 || z.Content[1].Kind != yaml.SequenceNode || len(z.Content[1].Content) != 3 {
		t.Fatal(`Install's ZONES must be !Join [",", [three !Select]], the first three zones`)
	}
	for i, sel := range z.Content[1].Content {
		if sel.Tag != "!Select" || len(sel.Content) != 2 || sel.Content[0].Value != strconv.Itoa(i) {
			t.Errorf("ZONES item %d is not !Select [%d, ...]", i, i)
		}
	}
}

// What a stack makes before the input check answers is made for nothing
// when the check refuses. Only resources that cost nothing and are quick to
// make and delete may start first; everything else waits for InputCheck,
// directly or through what it uses.
func TestEKSStackPaidResourcesWaitForTheInputCheck(t *testing.T) {
	stack := eksStack(t)
	names, dependents := eksDependents(stack)
	free := []string{
		"AWS::EC2::VPC", "AWS::EC2::InternetGateway", "AWS::EC2::VPCGatewayAttachment",
		"AWS::EC2::RouteTable", "AWS::EC2::Route", "AWS::EC2::SecurityGroup",
		"AWS::EC2::LaunchTemplate", "AWS::IAM::Role", "AWS::Logs::LogGroup", "AWS::Lambda::Function",
	}
	after := map[string]bool{}
	queue := []string{"InputCheck"}
	for len(queue) > 0 {
		r := queue[0]
		queue = queue[1:]
		for _, d := range dependents[r] {
			if !after[d] {
				after[d] = true
				queue = append(queue, d)
			}
		}
	}
	for _, name := range names {
		if name == "InputCheck" || after[name] {
			continue
		}
		typ := node(stack, "Resources", name, "Type")
		if typ == nil || !slices.Contains(free, typ.Value) {
			t.Errorf("%s starts before the input check answers; make it (or what it uses) DependsOn InputCheck", name)
		}
	}
	for _, s := range []string{"PublicSubnet1", "PrivateSubnet1", "NatAddress", "Cluster", "SystemNodes", "Install"} {
		if !after[s] {
			t.Errorf("%s does not wait for the input check", s)
		}
	}
}

// inputCase is one run of the Helper's input check against a fake AWS.
type inputCase struct {
	name string
	// Event overrides: RequestType, property values, OldResourceProperties.
	request string
	props   map[string]string
	old     map[string]string
	stack   string // the stack's name, in its StackId
	leftMS  int    // the Lambda's time left; 0 means plenty
	aws     map[string]any
	charts  map[string]any
	// Each must appear in the FAILED reason; none means SUCCESS.
	want []string
	// None may appear in the FAILED reason.
	refuse []string
}

func TestEKSStackInputCheck(t *testing.T) {
	sso := "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0a1b2c"
	cases := []inputCase{
		{name: "good inputs pass"},
		{name: "every option on passes", props: map[string]string{"NitroSandboxes": "Enabled", "NitroMemoryPoolGiB": "9", "AdminPrincipalArn": sso, "ApiAccessCidr": "203.0.113.0/24", "MaxWorkers": "300"}},
		{name: "nested virtualization passes", props: map[string]string{"NestedVirtSandboxes": "Enabled", "WorkerInstanceType": "m7i.2xlarge"}},
		{name: "no zones", props: map[string]string{"Zones": ""}, want: []string{"Pick exactly three zones", "0 picked"}},
		{name: "one zone", props: map[string]string{"Zones": "us-east-1a"}, want: []string{"Pick exactly three zones", "1 picked: us-east-1a"}},
		{name: "two zones", props: map[string]string{"Zones": "us-east-1a,us-east-1b"}, want: []string{"2 picked"}},
		{name: "four zones", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1c,us-east-1d"}, want: []string{"4 picked"}},
		{name: "the same zone twice", props: map[string]string{"Zones": "us-east-1a,us-east-1a,us-east-1b"}, want: []string{"three different zones"}},
		{name: "a Local Zone", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1-bos-1a"}, want: []string{"us-east-1-bos-1a is a local-zone"}},
		{name: "an impaired zone", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1f"}, want: []string{"Zone us-east-1f is impaired"}},
		{name: "a zone with a notice still runs machines", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1g"}},
		// Never stop a stack on the check's own trouble: with too little
		// time left to check, it answers SUCCESS before the Lambda times out.
		{name: "the Lambda nearly out of time: go on", props: map[string]string{"Zones": "us-east-1a"}, leftMS: 20000},
		// check_machine_types's call hangs for 8 s, past the 2 s the time
		// limit leaves: the problem check_zones found before it is kept,
		// and check_counts, after it, never runs (it refuses 3.5). Three
		// zones, or check_machine_types stops before its call.
		{name: "an AWS call that hangs: answer in time with what was found", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1f", "MaxWorkers": "3.5"}, aws: map[string]any{"hang": 8}, leftMS: 27000,
			want: []string{"Zone us-east-1f is impaired"}, refuse: []string{"MaxWorkers"}},
		{name: "an AWS call that hangs: the checks after it do not run", props: map[string]string{"MaxWorkers": "3.5"}, aws: map[string]any{"hang": 8}, leftMS: 27000},
		{name: "a zone without the machine type", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1e"},
			aws: map[string]any{"not_sold": [][]string{{"m7i.xlarge", "us-east-1e"}}}, want: []string{"AWS does not sell m7i.xlarge in us-east-1e"}},
		{name: "a zone without the nested-virtualization type", props: map[string]string{"NestedVirtSandboxes": "Enabled"},
			aws: map[string]any{"not_sold": [][]string{{"m8i.xlarge", "us-east-1c"}}}, want: []string{"AWS does not sell m8i.xlarge in us-east-1c"}},
		{name: "a release that does not exist", props: map[string]string{"AerolvmVersion": "0.7.99"}, want: []string{"AerolVM 0.7.99 does not exist"}},
		{name: "GHCR cannot be asked: go on", props: map[string]string{"AerolvmVersion": "0.8.0"}, charts: map[string]any{"0.8.0": "error"}},
		{name: "Nitro on a release without Nitro pools", props: map[string]string{"AerolvmVersion": "0.7.7", "NitroSandboxes": "Enabled"}, want: []string{"AerolVM 0.7.7 has no Nitro worker pools"}},
		{name: "nested virtualization on an old release", props: map[string]string{"AerolvmVersion": "0.7.7", "NestedVirtSandboxes": "Enabled"}, want: []string{"AerolVM 0.7.7 has no Firecracker with nested virtualization"}},
		{name: "an old release on its own passes", props: map[string]string{"AerolvmVersion": "0.7.7"}},
		{name: "a fractional MaxWorkers", props: map[string]string{"MaxWorkers": "3.5"}, want: []string{"MaxWorkers must be a whole number", "not 3.5"}},
		{name: "a fractional WorkerDiskGiB", props: map[string]string{"WorkerDiskGiB": "100.0"}, want: []string{"WorkerDiskGiB must be a whole number"}},
		{name: "a Nitro pool too big for the machine", props: map[string]string{"NitroSandboxes": "Enabled", "NitroMemoryPoolGiB": "12"}, want: []string{"A 12 GiB Nitro pool is more than three quarters of an m7i.xlarge's memory", "set NitroMemoryPoolGiB to 11 or less"}},
		{name: "the biggest Nitro pool an m7i.xlarge takes", props: map[string]string{"NitroSandboxes": "Enabled", "NitroMemoryPoolGiB": "11"}},
		{name: "a Nitro pool that leaves the worker pod too little", props: map[string]string{"NitroSandboxes": "Enabled", "NitroMemoryPoolGiB": "8", "WorkerAllocMiB": "9000"},
			want: []string{"A 8 GiB Nitro pool leaves the worker pod -216 MiB", "under the 2176 MiB it needs", "set NitroMemoryPoolGiB to 5 or less"}},
		{name: "a fractional Nitro pool", props: map[string]string{"NitroSandboxes": "Enabled", "NitroMemoryPoolGiB": "6.5"}, want: []string{"NitroMemoryPoolGiB must be a whole number"}},
		{name: "a Nitro pool with Nitro off is unused", props: map[string]string{"NitroMemoryPoolGiB": "96"}},
		{name: "a CIDR with host bits", props: map[string]string{"ApiAccessCidr": "203.0.113.5/24"}, want: []string{"use 203.0.113.0/24"}},
		{name: "an admin role that does not exist", props: map[string]string{"AdminPrincipalArn": "arn:aws:iam::111122223333:role/team/ghost"}, want: []string{"names role ghost, which does not exist"}},
		{name: "an admin user that does not exist", props: map[string]string{"AdminPrincipalArn": "arn:aws:iam::111122223333:user/bob"}, want: []string{"names user bob, which does not exist"}},
		{name: "an admin user that exists", props: map[string]string{"AdminPrincipalArn": "arn:aws:iam::111122223333:user/alice"}},
		{name: "an admin in another account is not looked up", props: map[string]string{"AdminPrincipalArn": "arn:aws:iam::444455556666:role/admins"}},
		{name: "a stack name too long for EKS", stack: strings.Repeat("a", 101), want: []string{"101 characters", "allows 100"}},
		{name: "an EKS cluster already has the name", aws: map[string]any{"clusters": map[string]string{"aerolvm": "1.36"}}, want: []string{"An EKS cluster named aerolvm already exists"}},
		{name: "a vCPU quota too small", aws: map[string]any{"quota": 16}, want: []string{"may run 16 vCPUs", "starts 24"}},
		{name: "a vCPU quota that cannot be read: go on", aws: map[string]any{"quota": "error"}},
		{name: "a vCPU quota refused at first: try again", aws: map[string]any{"quota": 16, "quota_denied": 2}, want: []string{"may run 16 vCPUs"}},
		{name: "a quota refused for good keeps the other problems", stack: strings.Repeat("a", 101), aws: map[string]any{"quota": "error"}, want: []string{"101 characters"}},
		{name: "several problems at once", props: map[string]string{"Zones": "us-east-1a", "ApiAccessCidr": "10.1.2.3/16"}, want: []string{"1 picked", "use 10.1.0.0/16"}},
		{name: "a delete is never checked", request: "Delete", props: map[string]string{"Zones": ""}},

		// Updates. The stack's subnets exist, and so does its cluster.
		{name: "an update with nothing wrong", request: "Update", old: map[string]string{"AerolvmVersion": "0.7.11"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "clusters": map[string]string{"aerolvm": "1.36"}, "quota": 0}},
		{name: "an update that changes a zone", request: "Update", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1d"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}, want: []string{"Zones cannot change once the stack is made", "Set Zones back to us-east-1a,us-east-1b,us-east-1c"}},
		{name: "an update that reorders the zones", request: "Update", props: map[string]string{"Zones": "us-east-1b,us-east-1a,us-east-1c"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}, want: []string{"Zones cannot change"}},
		{name: "an update to a release that does not exist", request: "Update", props: map[string]string{"AerolvmVersion": "0.7.99"}, old: map[string]string{"AerolvmVersion": "0.7.12"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}, want: []string{"AerolVM 0.7.99 does not exist"}},
		{name: "an update that keeps a release GHCR no longer has", request: "Update", props: map[string]string{"AerolvmVersion": "0.7.1", "MaxWorkers": "9"}, old: map[string]string{"AerolvmVersion": "0.7.1", "MaxWorkers": "6"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		{name: "an update that lowers Kubernetes", request: "Update", props: map[string]string{"KubernetesVersion": "1.35"}, old: map[string]string{"KubernetesVersion": "1.36"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}, want: []string{"cannot go back to 1.35"}},
		// A running stack's value that did not change passed before, or the
		// stack was made before this check: it is not refused now.
		{name: "an update that keeps a Nitro pool this check would refuse", request: "Update",
			props: map[string]string{"NitroSandboxes": "Enabled", "NitroMemoryPoolGiB": "12", "MaxWorkers": "9"}, old: map[string]string{"NitroSandboxes": "Enabled", "NitroMemoryPoolGiB": "12", "MaxWorkers": "6"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		{name: "an update that changes a Nitro pool to one too big", request: "Update",
			props: map[string]string{"NitroSandboxes": "Enabled", "NitroMemoryPoolGiB": "12"}, old: map[string]string{"NitroSandboxes": "Enabled", "NitroMemoryPoolGiB": "8"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}, want: []string{"A 12 GiB Nitro pool"}},
		{name: "an update of a stack with four zones that keeps them", request: "Update", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1c,us-east-1d"}, old: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1c,us-east-1d"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		{name: "an update of a stack with four zones that changes one of its three", request: "Update", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1e,us-east-1d"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}, want: []string{"Zones cannot change"}},
		{name: "the first update from an older template keeps a leading zero", request: "Create", props: map[string]string{"MaxWorkers": "010", "ApiAccessCidr": "203.0.113.5/24"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "clusters": map[string]string{"aerolvm": "1.36"}}},
		{name: "the first update from an older template to a release that does not exist", request: "Create", props: map[string]string{"AerolvmVersion": "0.7.99"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "clusters": map[string]string{"aerolvm": "1.36"}}, want: []string{"AerolVM 0.7.99 does not exist"}},
		{name: "an update that raises Kubernetes", request: "Update", props: map[string]string{"KubernetesVersion": "1.36"}, old: map[string]string{"KubernetesVersion": "1.35"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		// A stack made from a template before this check: InputCheck is
		// created on a running stack, with no old properties.
		{name: "the first update from an older template", request: "Create",
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "clusters": map[string]string{"aerolvm": "1.36"}, "quota": 0}},
		// EKS upgraded the cluster past what the older template names:
		// CloudFormation leaves the version alone, so the check does too.
		{name: "the first update from an older template, on a cluster EKS upgraded", request: "Create", props: map[string]string{"KubernetesVersion": "1.35"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "clusters": map[string]string{"aerolvm": "1.36"}}},
		{name: "the first update from an older template changes a zone", request: "Create", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1d"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "clusters": map[string]string{"aerolvm": "1.36"}}, want: []string{"Zones cannot change"}},
		{name: "the stack cannot be read: go on", props: map[string]string{"Zones": "us-east-1a"},
			aws: map[string]any{"stack_error": "AccessDenied"}},

		// Found by the failure-mode audit of the stack (2026-12-16).
		{name: "a zone EKS does not run in", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1d"}, want: []string{"EKS does not run in us-east-1d (zone ID use1-az3"}},
		{name: "a MaxWorkers with a leading zero", props: map[string]string{"MaxWorkers": "010"}, want: []string{"MaxWorkers must be a whole number", "not 010"}},
		{name: "an admin ARN in another partition", props: map[string]string{"AdminPrincipalArn": "arn:aws-us-gov:iam::111122223333:role/admins"}, want: []string{"aws-us-gov partition", "this stack is in aws"}},
		{name: "VPC Block Public Access both ways", aws: map[string]any{"bpa": "block-bidirectional"}, want: []string{"VPC Block Public Access blocks internet traffic both ways"}},
		{name: "VPC Block Public Access ingress-only passes", aws: map[string]any{"bpa": "block-ingress"}},
		{name: "a boto3 without Block Public Access: go on", aws: map[string]any{"bpa": "missing"}},
		{name: "a new role's first calls are refused: try again", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1d"},
			aws: map[string]any{"zones_denied": 2}, want: []string{"EKS does not run in us-east-1d"}},
		{name: "a call refused for good: go on", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1d"},
			aws: map[string]any{"zones_denied": 100}},
		// An update's rollback sends the old properties again; refusing them
		// would leave the stack in UPDATE_ROLLBACK_FAILED.
		{name: "an update's rollback is never checked", request: "Update", props: map[string]string{"KubernetesVersion": "1.35"}, old: map[string]string{"KubernetesVersion": "1.36"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "stack_status": "UPDATE_ROLLBACK_IN_PROGRESS"}},
		{name: "an update when the stack's state cannot be read: go on", request: "Update", props: map[string]string{"Zones": "us-east-1a,us-east-1b,us-east-1d"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "stack_status": "error"}},

		// Managed mode (ApiUrl, JoinUrl, LinkEndpoints and EnrollUrl from the
		// Aerol gives them with the token; the EnrollmentToken the customer
		// pastes). The check gets "set" for the token, never the token.
		{name: "managed mode with the four addresses and a token", props: managedInputs(nil)},
		// The operator trades the token from the release whose chart has
		// enrollmentTokenSecret.
		{name: "managed mode on a release that cannot trade the token", props: managedInputs(map[string]string{"AerolvmVersion": "0.7.12"}),
			want: []string{"AerolVM 0.7.12 cannot enroll a cell with Aerol's enrollment token", "needs a newer release"}},
		{name: "a release that cannot trade the token, without managed mode", props: map[string]string{"AerolvmVersion": "0.7.12"}},
		// The build installs a managed cell with the release's own CLI, and
		// only a release after 0.8.1 has k8s install --managed.
		{name: "managed mode on a release whose CLI cannot install it", props: managedInputs(map[string]string{"AerolvmVersion": "0.8.1"}),
			charts: map[string]any{"0.8.1": map[string]string{"values": "cluster:\n  orchestrator:\n    remote:\n      enrollmentTokenSecret: \"\"\n", "crds": ""}},
			want:   []string{"AerolVM 0.8.1 cannot install a managed cell", "needs a release newer than 0.8.1"}},
		{name: "a pre-release of the release after 0.8.1", props: managedInputs(map[string]string{"AerolvmVersion": "0.8.2-rc.1"}),
			charts: map[string]any{"0.8.2-rc.1": map[string]string{"values": "cluster:\n  orchestrator:\n    remote:\n      enrollmentTokenSecret: \"\"\n", "crds": ""}}},
		{name: "an update of a managed stack to a release that cannot trade the token", request: "Update",
			props: managedInputs(map[string]string{"AerolvmVersion": "0.7.12"}), old: managedInputs(map[string]string{"AerolvmVersion": "0.8.0"}),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want: []string{"AerolVM 0.7.12 cannot enroll a cell"}},
		{name: "managed mode without a token", props: managedInputs(map[string]string{"EnrollmentToken": ""}),
			want: []string{"needs ApiUrl, JoinUrl, LinkEndpoints, EnrollUrl and EnrollmentToken together; EnrollmentToken is empty"}, refuse: []string{"cannot enroll"}},
		{name: "a token without managed mode", props: map[string]string{"EnrollmentToken": "set"},
			want: []string{"ApiUrl, JoinUrl, LinkEndpoints, EnrollUrl are empty", "Aerol gives you the four addresses with the enrollment token"}},
		{name: "a join address alone", props: map[string]string{"JoinUrl": "https://join.cell-1.example:443"},
			want: []string{"ApiUrl, LinkEndpoints, EnrollUrl, EnrollmentToken are empty"}},
		{name: "managed mode without an enrollment address", props: managedInputs(map[string]string{"EnrollUrl": ""}),
			want: []string{"together; EnrollUrl is empty"}, refuse: []string{"cannot enroll"}},
		{name: "an enrollment address alone", props: map[string]string{"EnrollUrl": "https://enroll.link.example"},
			want: []string{"ApiUrl, JoinUrl, LinkEndpoints, EnrollmentToken are empty"}},
		{name: "managed mode with a path in the enrollment address", props: managedInputs(map[string]string{"EnrollUrl": "https://enroll.link.example/v1/enroll"}),
			want: []string{"EnrollUrl must be an https address", "not https://enroll.link.example/v1/enroll"}},
		{name: "managed mode with an http address", props: managedInputs(map[string]string{"ApiUrl": "http://api.cell-1.example"}),
			want: []string{"ApiUrl must be an https address", "not http://api.cell-1.example"}},
		{name: "managed mode with a path in the join address", props: managedInputs(map[string]string{"JoinUrl": "https://join.cell-1.example:443/v1"}),
			want: []string{"JoinUrl must be an https address"}},
		{name: "managed mode with a bad port in the join address", props: managedInputs(map[string]string{"JoinUrl": "https://join.cell-1.example:70000"}),
			want: []string{"JoinUrl must be an https address"}},
		{name: "managed mode with port 0 in the API address", props: managedInputs(map[string]string{"ApiUrl": "https://api.cell-1.example:0"}),
			want: []string{"ApiUrl must be an https address"}},
		{name: "an update of a managed stack that changes an address to a bad one", request: "Update",
			props: managedInputs(map[string]string{"JoinUrl": "https://join.cell-1.example:0"}), old: managedInputs(nil),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want: []string{"JoinUrl must be an https address"}, refuse: []string{"cannot enroll"}},
		{name: "managed mode with link addresses that are not host:port", props: managedInputs(map[string]string{"LinkEndpoints": "link-a.cell-1.example,link-b.cell-1.example:0,link-c.cell-1.example:70000"}),
			want: []string{"link-a.cell-1.example is not one", "link-b.cell-1.example:0 is not one", "link-c.cell-1.example:70000 is not one"}},
		{name: "managed mode with several link addresses", props: managedInputs(map[string]string{"LinkEndpoints": "link-a.cell-1.example:443,[2001:db8::1]:8443"}),
			refuse: []string{"is not one"}},
		// A cell keeps the shape it started in, and EKS sets the cluster's
		// Secrets key only when it makes the cluster.
		{name: "an update that turns managed mode on", request: "Update", props: managedInputs(nil),
			old:  map[string]string{"ApiUrl": "", "JoinUrl": "", "LinkEndpoints": "", "EnrollUrl": "", "EnrollmentToken": ""},
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want: []string{"cannot be turned on later", "make a new stack"}},
		{name: "the first update from an older template turns managed mode on", request: "Create", props: managedInputs(nil),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "clusters": map[string]string{"aerolvm": "1.36"}},
			want: []string{"cannot be turned on later"}},
		{name: "an update that turns managed mode off", request: "Update", old: managedInputs(nil),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want: []string{"cannot be turned off later"}},
		// #2165: a running cell keeps the enrollment service it started
		// with; only a trailing slash may change.
		{name: "an update of a managed stack that changes only EnrollUrl", request: "Update",
			props: managedInputs(map[string]string{"EnrollUrl": "https://enroll.other.example"}), old: managedInputs(nil),
			aws:    map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want:   []string{"EnrollUrl cannot change on a running managed stack", "enrolls with https://enroll.link.example"},
			refuse: []string{"must be an https address", "cannot enroll"}},
		{name: "an update of a managed stack that changes EnrollUrl to a bad one", request: "Update",
			props: managedInputs(map[string]string{"EnrollUrl": "https://enroll.link.example/v1"}), old: managedInputs(nil),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want: []string{"EnrollUrl cannot change", "EnrollUrl must be an https address"}},
		{name: "an update of a managed stack that adds a slash to EnrollUrl", request: "Update",
			props: managedInputs(map[string]string{"EnrollUrl": "https://enroll.link.example/"}), old: managedInputs(nil),
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		{name: "an update of a managed stack that changes another address", request: "Update",
			props: managedInputs(map[string]string{"JoinUrl": "https://join.cell-2.example:443"}), old: managedInputs(nil),
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		{name: "an update of a managed stack that keeps it", request: "Update",
			props: managedInputs(map[string]string{"MaxWorkers": "9"}), old: managedInputs(map[string]string{"MaxWorkers": "6"}),
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		{name: "an update that keeps managed mode off", request: "Update", props: map[string]string{"MaxWorkers": "9"}, old: map[string]string{"MaxWorkers": "6"},
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		// The identity file (check_identity_file, #2819): managed mode only,
		// on a release whose CLI has k8s install --identity-file.
		{name: "an identity file in managed mode", props: identityInputs(nil)},
		{name: "an identity file without managed mode", props: map[string]string{"IdentityFileS3Uri": "s3://my-bucket/aerolvm/identity.yaml", "AerolvmVersion": "0.8.4"},
			want: []string{"IdentityFileS3Uri is for managed mode (ApiUrl set) only"}, refuse: []string{"cannot take an identity file"}},
		{name: "an identity file on a release without --identity-file", props: identityInputs(map[string]string{"AerolvmVersion": "0.8.2"}),
			want: []string{"AerolVM 0.8.2 cannot take an identity file", "needs a release newer than 0.8.3"}},
		{name: "an identity file on the last release without it", props: identityInputs(map[string]string{"AerolvmVersion": "0.8.3"}),
			want: []string{"AerolVM 0.8.3 cannot take an identity file"}},
		{name: "managed mode with no identity file passes", props: managedInputs(nil), refuse: []string{"IdentityFileS3Uri"}},
		// The object itself, before anything paid is made.
		{name: "an identity file that does not exist", props: identityInputs(nil), aws: map[string]any{"identity_object": "missing"},
			want: []string{"IdentityFileS3Uri s3://my-bucket/aerolvm/identity.yaml does not exist"}},
		{name: "an identity file this account may not read", props: identityInputs(nil), aws: map[string]any{"identity_object": "denied"},
			want: []string{"IdentityFileS3Uri s3://my-bucket/aerolvm/identity.yaml is missing, or this account may not read it"}},
		{name: "an identity file refused at first: try again", props: identityInputs(nil), aws: map[string]any{"identity_denied": 2}},
		{name: "an identity file over 1 MiB", props: identityInputs(nil), aws: map[string]any{"identity_object": 1<<20 + 1},
			want: []string{"is 1048577 bytes; sandboxd reads no identity file over 1048576"}},
		{name: "an identity file that cannot be looked at: go on", props: identityInputs(nil), aws: map[string]any{"identity_object": "error"}},
		{name: "an update that keeps an identity file that is gone", request: "Update",
			props: identityInputs(map[string]string{"MaxWorkers": "9"}), old: identityInputs(nil),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}, "identity_object": "missing"},
			want: []string{"does not exist"}},
		{name: "an update that adds an identity file", request: "Update",
			props: identityInputs(nil), old: identityInputs(map[string]string{"IdentityFileS3Uri": ""}),
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		{name: "an update that adds an identity file on an old release", request: "Update",
			props: identityInputs(map[string]string{"AerolvmVersion": "0.8.2"}), old: managedInputs(map[string]string{"IdentityFileS3Uri": ""}),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want: []string{"AerolVM 0.8.2 cannot take an identity file"}},
		// The edge (check_edge): Domain and AcmeDnsHost come whole from the
		// enrollment, in managed mode only, and stay as they were made.
		{name: "the edge in managed mode", props: edgeInputs(nil)},
		{name: "the edge without managed mode", props: map[string]string{"Domain": "cell-1.edge.example", "AcmeDnsHost": "https://acme.edge.example"},
			want: []string{"Domain and AcmeDnsHost are for managed mode (ApiUrl set) only"}, refuse: []string{"come together"}},
		{name: "a Domain without AcmeDnsHost", props: edgeInputs(map[string]string{"AcmeDnsHost": ""}),
			want: []string{"Domain and AcmeDnsHost come together", "set both, or leave both empty"}},
		{name: "an AcmeDnsHost without Domain", props: edgeInputs(map[string]string{"Domain": ""}),
			want: []string{"Domain and AcmeDnsHost come together"}},
		{name: "an AcmeDnsHost that is not https", props: edgeInputs(map[string]string{"AcmeDnsHost": "http://acme.edge.example"}),
			want: []string{"AcmeDnsHost must be an https address", "not http://acme.edge.example"}},
		{name: "an AcmeDnsHost with a path", props: edgeInputs(map[string]string{"AcmeDnsHost": "https://acme.edge.example/register"}),
			want: []string{"AcmeDnsHost must be an https address"}},
		{name: "an AcmeDnsHost with a port", props: edgeInputs(map[string]string{"AcmeDnsHost": "https://acme.edge.example:8443/"})},
		{name: "an update that keeps the edge", request: "Update",
			props: edgeInputs(map[string]string{"MaxWorkers": "9"}), old: edgeInputs(nil),
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		{name: "an update that changes Domain", request: "Update",
			props: edgeInputs(map[string]string{"Domain": "cell-2.edge.example"}), old: edgeInputs(nil),
			aws:    map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want:   []string{"Domain cannot change on a running stack: it is cell-1.edge.example"},
			refuse: []string{"AcmeDnsHost cannot change"}},
		{name: "an update that changes AcmeDnsHost", request: "Update",
			props: edgeInputs(map[string]string{"AcmeDnsHost": "https://acme-2.edge.example"}), old: edgeInputs(nil),
			aws:    map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want:   []string{"AcmeDnsHost cannot change on a running stack: it is https://acme.edge.example"},
			refuse: []string{"Domain cannot change"}},
		{name: "an update that adds the edge to a running managed stack", request: "Update",
			props: edgeInputs(nil), old: managedInputs(map[string]string{"Domain": "", "AcmeDnsHost": ""}),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want: []string{"Domain cannot change on a running stack: it is empty", "AcmeDnsHost cannot change"}},
		{name: "an update that takes the edge away", request: "Update",
			props: managedInputs(nil), old: edgeInputs(nil),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want: []string{"Domain cannot change on a running stack: it is cell-1.edge.example"}},
		// The sandboxes' issuer (check_issuer): a bucket anyone may read, so
		// the account's S3 Block Public Access must allow public policies.
		{name: "the issuer where the account blocks public bucket policies", props: managedInputs(nil),
			aws:  map[string]any{"account_bpa": map[string]bool{"BlockPublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}},
			want: []string{"S3 Block Public Access for this account (BlockPublicPolicy and RestrictPublicBuckets)", "or set SandboxCloudIdentity to Disabled"}},
		{name: "the issuer where the account restricts public buckets", props: managedInputs(nil),
			aws:  map[string]any{"account_bpa": map[string]bool{"RestrictPublicBuckets": true}},
			want: []string{"(RestrictPublicBuckets)"}},
		{name: "the issuer where the account blocks only public ACLs", props: managedInputs(nil),
			aws: map[string]any{"account_bpa": map[string]bool{"BlockPublicAcls": true, "IgnorePublicAcls": true}}},
		{name: "the issuer where Block Public Access cannot be read: go on", props: managedInputs(nil),
			aws: map[string]any{"account_bpa": "error"}},
		{name: "no issuer: Block Public Access does not matter", props: managedInputs(map[string]string{"SandboxCloudIdentity": "Disabled"}),
			aws: map[string]any{"account_bpa": map[string]bool{"BlockPublicPolicy": true}}},
		{name: "no managed mode: no issuer", aws: map[string]any{"account_bpa": map[string]bool{"BlockPublicPolicy": true}}},
		{name: "an update that keeps the issuer", request: "Update",
			props: managedInputs(map[string]string{"MaxWorkers": "9"}), old: managedInputs(nil),
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"},
				"account_bpa": map[string]bool{"BlockPublicPolicy": true}}},
		{name: "an update that turns the issuer off", request: "Update",
			props: managedInputs(map[string]string{"SandboxCloudIdentity": "Disabled"}), old: managedInputs(map[string]string{"SandboxCloudIdentity": "Enabled"}),
			aws:  map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}},
			want: []string{"SandboxCloudIdentity cannot be turned off on a running stack"}},
		{name: "an update that turns the issuer on", request: "Update",
			props: managedInputs(nil), old: managedInputs(map[string]string{"SandboxCloudIdentity": "Disabled"}),
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"}}},
		{name: "the first update from a template with no issuer, in an account that blocks it", request: "Update",
			props: managedInputs(nil), old: managedInputs(map[string]string{"SandboxCloudIdentity": ""}),
			aws: map[string]any{"stack_subnets": []string{"us-east-1a", "us-east-1b", "us-east-1c"},
				"account_bpa": map[string]bool{"BlockPublicPolicy": true}},
			want: []string{"S3 Block Public Access for this account (BlockPublicPolicy)"}},
	}
	stack := eksStack(t)
	var got [][][]string
	runInputCheck(t, stack, "cases", cases, &got)
	if len(got) != len(cases) {
		t.Fatalf("the input check answered %d cases, want %d", len(got), len(cases))
	}
	for i, c := range cases {
		sent := got[i]
		if len(sent) != 1 {
			t.Errorf("%s: answered CloudFormation %d times, want once: %v", c.name, len(sent), sent)
			continue
		}
		status, reason := sent[0][0], sent[0][1]
		if len(c.want) == 0 {
			if status != "SUCCESS" {
				t.Errorf("%s: %s %q, want SUCCESS", c.name, status, reason)
			}
			continue
		}
		if status != "FAILED" {
			t.Errorf("%s: %s, want FAILED with %q", c.name, status, c.want)
			continue
		}
		if !strings.HasPrefix(reason, "Input check: ") {
			t.Errorf("%s: reason %q does not start with \"Input check: \"", c.name, reason)
		}
		for _, r := range c.refuse {
			if strings.Contains(reason, r) {
				t.Errorf("%s: reason %q has %q", c.name, reason, r)
			}
		}
		for _, w := range c.want {
			if !strings.Contains(reason, w) {
				t.Errorf("%s: reason %q lacks %q", c.name, reason, w)
			}
		}
	}
}

// The stack's name is the cluster's name, and the installer writes it into
// YAML and helm values. Unquoted, a stack named yes, off or null becomes a
// boolean or nothing there, and the install fails 25 minutes in.
func TestEKSStackInstallerQuotesTheStackName(t *testing.T) {
	raw := readRepoFile(t, "packaging", "eks", "aerolvm-eks.yaml")
	unquoted := regexp.MustCompile(`:\s+\$\{?CLUSTER_NAME\b`)
	for i, line := range strings.Split(string(raw), "\n") {
		if unquoted.MatchString(line) {
			t.Errorf("aerolvm-eks.yaml:%d puts the stack name into YAML unquoted; write \"${CLUSTER_NAME}\": %s", i+1, strings.TrimSpace(line))
		}
		if strings.Contains(line, "--set settings.clusterName") {
			t.Errorf("aerolvm-eks.yaml:%d gives helm the stack name with --set, which reads true, false and null as YAML; use --set-string", i+1)
		}
	}
}

// When an update from an older template fails, CloudFormation rolls the
// Helper back and then deletes what the newer template added. So the
// Helper starts the installer for the Install resource only: for any other
// resource's delete it answers SUCCESS and does nothing, since starting
// the installer there would run its delete path on a running cluster.
func TestEKSStackHelperStartsTheInstallerOnlyForInstall(t *testing.T) {
	type call struct {
		Event map[string]any `json:"event"`
	}
	ev := func(req, id string, props map[string]string) call {
		p := map[string]any{"ServiceToken": "arn:aws:lambda:us-east-1:111122223333:function:helper"}
		for k, v := range props {
			p[k] = v
		}
		return call{Event: map[string]any{"RequestType": req, "LogicalResourceId": id, "ResourceProperties": p,
			"StackId": "arn:aws:cloudformation:us-east-1:111122223333:stack/aerolvm/0f1e2d3c", "RequestId": "r", "ResponseURL": "https://example.invalid/"}}
	}
	cases := []struct {
		name    string
		call    call
		status  string
		clients []string
	}{
		{"a newer template's InputCheck, deleted in a rollback", ev("Delete", "InputCheck", map[string]string{"Zones": "us-east-1a"}), "SUCCESS", nil},
		{"any unknown resource, deleted", ev("Delete", "SomethingNewer", map[string]string{"Kind": "something-newer"}), "SUCCESS", nil},
		{"an unknown resource, created", ev("Create", "SomethingNewer", nil), "FAILED", nil},
		{"an unknown resource, updated", ev("Update", "InputCheck", nil), "FAILED", nil},
		{"the network cleanup, created", ev("Create", "NetworkCleanup", map[string]string{"Kind": "network-cleanup"}), "SUCCESS", nil},
		{"the Install resource starts the installer", ev("Create", "Install", map[string]string{"AEROLVM_VERSION": "0.7.12"}), "FAILED", []string{"codebuild"}},
		{"the Install resource's delete starts the installer's delete path", ev("Delete", "Install", map[string]string{"AEROLVM_VERSION": "0.7.12"}), "FAILED", []string{"codebuild"}},
	}
	var calls []call
	for _, c := range cases {
		calls = append(calls, c.call)
	}
	var got []struct {
		Sent    [][]string `json:"sent"`
		Clients []string   `json:"clients"`
	}
	runLambda(t, eksStack(t), "Helper", "helper", calls, &got)
	if len(got) != len(cases) {
		t.Fatalf("the Helper answered %d cases, want %d", len(got), len(cases))
	}
	for i, c := range cases {
		if len(got[i].Sent) != 1 || got[i].Sent[0][0] != c.status {
			t.Errorf("%s: answered %v, want one %s", c.name, got[i].Sent, c.status)
		}
		if !slices.Equal(got[i].Clients, c.clients) {
			t.Errorf("%s: used AWS clients %v, want %v", c.name, got[i].Clients, c.clients)
		}
	}
}

// The input check reads a release's chart from GHCR as helm would: the
// chart's own values.yaml (not a subchart's) and its CRDs. The other tests
// replace chart_files; this one runs it on a real chart archive, so a
// reader that lost values.yaml (and so refused every Nitro stack as "no
// Nitro worker pools") fails here.
func TestEKSStackInputCheckReadsTheChart(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ name, body string }{
		{"aerolvm/Chart.yaml", "name: aerolvm\nversion: 0.7.12\n"},
		{"aerolvm/values.yaml", "worker:\n  nitroMode: false\n"},
		{"aerolvm/charts/sub/values.yaml", "sub: true\n"},
		{"aerolvm/crds/aerolclusters.yaml", "allocatableMemoryMiB:\n"},
		{"aerolvm/crds/aerolnodes.yaml", "kind: CustomResourceDefinition\n"},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(f.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	in := map[string]any{
		"charts": map[string]string{"0.7.12": base64.StdEncoding.EncodeToString(buf.Bytes())},
		"ask":    []string{"0.7.12", "0.7.99"},
	}
	var got map[string]*[2]string
	runLambda(t, eksStack(t), "InputCheckFunction", "charts", in, &got)
	c := got["0.7.12"]
	if c == nil {
		t.Fatalf("chart 0.7.12 was not read: %v", got)
	}
	if c[0] != "worker:\n  nitroMode: false\n" {
		t.Errorf("values.yaml read as %q, want the chart's own values.yaml, not a subchart's", c[0])
	}
	if !strings.Contains(c[1], "allocatableMemoryMiB:") || !strings.Contains(c[1], "kind: CustomResourceDefinition") {
		t.Errorf("the CRDs read as %q, want both files under crds/", c[1])
	}
	if got["0.7.99"] != nil {
		t.Errorf("a release GHCR does not have read as %v, want None", got["0.7.99"])
	}
}

// Only Install and NetworkCleanup may use the Helper, the resources it has
// served since the stack's first release (v0.7.7). When an update fails,
// CloudFormation puts the Helper's older code back and then deletes what
// the update added; a resource the older code does not know would reach
// its installer and remove AerolVM from a running cluster. A new custom
// resource gets a Lambda of its own, as InputCheck does.
func TestEKSStackOnlyInstallAndNetworkCleanupUseTheHelper(t *testing.T) {
	stack := eksStack(t)
	res := node(stack, "Resources")
	var users []string
	for _, name := range mappingKeys(res) {
		tok := node(res, name, "Properties", "ServiceToken")
		if tok != nil && tok.Tag == "!GetAtt" && tok.Value == "Helper.Arn" {
			users = append(users, name)
		}
	}
	if want := []string{"NetworkCleanup", "Install"}; !slices.Equal(users, want) {
		t.Errorf("the Helper serves %v, want only %v; give a new custom resource a Lambda of its own", users, want)
	}
	if tok := node(res, "InputCheck", "Properties", "ServiceToken"); tok == nil || tok.Value != "InputCheckFunction.Arn" {
		t.Errorf("InputCheck must use InputCheckFunction, not %v", tok)
	}
}

// managedInputs is a managed stack's five inputs as the input check gets
// them (the token as "set"), with changes.
func managedInputs(changes map[string]string) map[string]string {
	out := map[string]string{
		"ApiUrl": "https://api.cell-1.example", "JoinUrl": "https://join.cell-1.example:443",
		"LinkEndpoints": "link.cell-1.example:443", "EnrollUrl": "https://enroll.link.example",
		"EnrollmentToken": "set",
		// A release whose CLI has k8s install --managed.
		"AerolvmVersion": "0.8.2",
	}
	for k, v := range changes {
		out[k] = v
	}
	return out
}

// identityInputs is managedInputs with an identity file, on a release
// whose CLI takes one, with changes.
func identityInputs(changes map[string]string) map[string]string {
	out := managedInputs(map[string]string{
		"IdentityFileS3Uri": "s3://my-bucket/aerolvm/identity.yaml", "AerolvmVersion": "0.8.4",
	})
	for k, v := range changes {
		out[k] = v
	}
	return out
}

// edgeInputs is managedInputs with the edge Aerol gives, with
// changes.
func edgeInputs(changes map[string]string) map[string]string {
	out := managedInputs(map[string]string{
		"Domain": "cell-1.edge.example", "AcmeDnsHost": "https://acme.edge.example",
	})
	for k, v := range changes {
		out[k] = v
	}
	return out
}

// runInputCheck runs InputCheckFunction's code with a fake AWS and GHCR,
// in mode "keys" (what INPUT_CHECKS names) or "cases".
func runInputCheck(t *testing.T, stack *yaml.Node, mode string, cases []inputCase, out any) {
	t.Helper()
	type event struct {
		RequestType           string            `json:"RequestType"`
		StackID               string            `json:"StackId"`
		LogicalResourceID     string            `json:"LogicalResourceId"`
		ResourceProperties    map[string]string `json:"ResourceProperties"`
		OldResourceProperties map[string]string `json:"OldResourceProperties,omitempty"`
	}
	type run struct {
		Event  event          `json:"event"`
		AWS    map[string]any `json:"aws"`
		Charts map[string]any `json:"charts"`
		LeftMS int            `json:"left_ms"`
	}
	defaults := inputCheckDefaults(t, stack)
	var runs []run
	for _, c := range cases {
		props := map[string]string{}
		for k, v := range defaults {
			props[k] = v
		}
		for k, v := range c.props {
			props[k] = v
		}
		var old map[string]string
		if c.old != nil {
			old = map[string]string{}
			for k, v := range props {
				old[k] = v
			}
			for k, v := range c.old {
				old[k] = v
			}
		}
		req, name := c.request, c.stack
		if req == "" {
			req = "Create"
		}
		if name == "" {
			name = "aerolvm"
		}
		awsState := map[string]any{}
		for k, v := range c.aws {
			awsState[k] = v
		}
		charts := map[string]any{
			"0.7.12": map[string]string{"values": "worker:\n  firecracker:\n    warmPool:\n      size: 0\n  nitroMode: false\n", "crds": "allocatableMemoryMiB:\n"},
			"0.7.11": map[string]string{"values": "worker:\n  firecracker:\n    warmPool:\n      size: 0\n  nitroMode: false\n", "crds": "allocatableMemoryMiB:\n"},
			"0.7.7":  map[string]string{"values": "worker: {}\n", "crds": ""},
			// The first release whose CLI installs a managed cell.
			"0.8.2": map[string]string{"values": "worker:\n  firecracker:\n    warmPool:\n      size: 0\n  nitroMode: false\n" +
				"cluster:\n  orchestrator:\n    remote:\n      enrollmentTokenSecret: \"\"\n", "crds": "allocatableMemoryMiB:\n"},
			// A release whose CLI takes an identity file (after 0.8.3).
			"0.8.4": map[string]string{"values": "worker:\n  firecracker:\n    warmPool:\n      size: 0\n  nitroMode: false\n" +
				"cluster:\n  orchestrator:\n    remote:\n      enrollmentTokenSecret: \"\"\n", "crds": "allocatableMemoryMiB:\n"},
		}
		// The template's default is the release being cut, and that
		// release publishes its own chart. So GHCR has it, as the newest:
		// without this, every release bump fails "good inputs pass".
		// It trades a remote cell's enrollment token (from 0.8.0).
		if _, ok := charts[defaults["AerolvmVersion"]]; !ok {
			charts[defaults["AerolvmVersion"]] = map[string]string{
				"values": "worker:\n  firecracker:\n    warmPool:\n      size: 0\n  nitroMode: false\n" +
					"cluster:\n  orchestrator:\n    remote:\n      enrollmentTokenSecret: \"\"\n",
				"crds": "allocatableMemoryMiB:\n"}
		}
		for k, v := range c.charts {
			charts[k] = v
		}
		runs = append(runs, run{
			Event: event{RequestType: req, StackID: "arn:aws:cloudformation:us-east-1:111122223333:stack/" + name + "/0f1e2d3c",
				LogicalResourceID: "InputCheck", ResourceProperties: props, OldResourceProperties: old},
			AWS: awsState, Charts: charts, LeftMS: c.leftMS,
		})
	}
	runLambda(t, stack, "InputCheckFunction", mode, runs, out)
}

// runLambda runs a Lambda's inline code from the template under python3,
// with a fake boto3 (and, for the input check, a fake GHCR), feeding it
// the runs as JSON and decoding its answers into out.
func runLambda(t *testing.T, stack *yaml.Node, resource, mode string, runs, out any) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("python3 is not installed; CI must run the stack's Lambda tests")
		}
		t.Skip("python3 is not installed")
	}
	code := node(stack, "Resources", resource, "Properties", "Code", "ZipFile")
	if code == nil {
		t.Fatalf("%s has no inline code", resource)
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"index.py":               code.Value,
		"boto3.py":               inputCheckBoto3,
		"botocore/__init__.py":   "",
		"botocore/exceptions.py": inputCheckBotocore,
		"botocore/config.py":     "class Config:\n    def __init__(self, **kwargs):\n        self.kwargs = kwargs\n",
		"runner.py":              inputCheckRunner,
	} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	in, err := json.Marshal(runs)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("python3", "-I", filepath.Join(dir, "runner.py"), dir, mode)
	cmd.Stdin = strings.NewReader(string(in))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s's runner: %v\n%s", resource, err, stderr.String())
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("the runner's answer %q: %v\n%s", raw, err, stderr.String())
	}
}

// inputCheckDefaults gives InputCheck's properties as the template sets
// them for a stack made with every default and three zones.
func inputCheckDefaults(t *testing.T, stack *yaml.Node) map[string]string {
	t.Helper()
	out := map[string]string{}
	props := node(stack, "Resources", "InputCheck", "Properties")
	for _, k := range mappingKeys(props) {
		v := node(props, k)
		switch {
		case k == "Zones":
			out[k] = "us-east-1a,us-east-1b,us-east-1c"
		case v.Tag == "!Ref":
			d := node(stack, "Parameters", v.Value, "Default")
			if d == nil {
				t.Fatalf("InputCheck's %s refers to %s, which has no Default; give the test a value for it", k, v.Value)
			}
			out[k] = d.Value
		// !If [Condition, then, else]: a default stack takes the else.
		case v.Tag == "!If" && len(v.Content) == 3 && v.Content[2].Kind == yaml.ScalarNode:
			out[k] = v.Content[2].Value
		case v.Tag == "!FindInMap" && len(v.Content) == 3:
			typ := node(stack, "Parameters", v.Content[1].Value, "Default").Value
			out[k] = node(stack, "Mappings", v.Content[0].Value, typ, v.Content[2].Value).Value
		case v.Kind == yaml.ScalarNode && v.Tag != "!GetAtt":
			out[k] = v.Value
		}
	}
	return out
}

const inputCheckBotocore = `
class ClientError(Exception):
    def __init__(self, response, operation):
        e = response["Error"]
        super().__init__("An error occurred (%s) when calling the %s operation: %s" % (e["Code"], operation, e["Message"]))
        self.response = response
`

// A fake AWS for one case: STATE holds its answers.
const inputCheckBoto3 = `
# The real clock: the Lambda's own time is a fake one.
import time as real_time

from botocore.exceptions import ClientError

STATE = {}
CLIENTS = []
ZONES = {z: {"ZoneType": "availability-zone", "State": "available", "ZoneId": "use1-az%d" % i} for i, z in
         ((1, "us-east-1a"), (2, "us-east-1b"), (4, "us-east-1c"), (6, "us-east-1e"))}
# In this account, us-east-1d is use1-az3, a zone EKS does not run in.
ZONES["us-east-1d"] = {"ZoneType": "availability-zone", "State": "available", "ZoneId": "use1-az3"}
ZONES["us-east-1f"] = {"ZoneType": "availability-zone", "State": "impaired", "ZoneId": "use1-az5"}
ZONES["us-east-1g"] = {"ZoneType": "availability-zone", "State": "information", "ZoneId": "use1-az7"}
ZONES["us-east-1-bos-1a"] = {"ZoneType": "local-zone", "State": "available", "ZoneId": "use1-bos1-az1"}


def err(code, msg, op):
    return ClientError({"Error": {"Code": code, "Message": msg}}, op)


class CloudFormation:
    def describe_stack_resource(self, StackName, LogicalResourceId):
        if STATE.get("stack_error"):
            raise err(STATE["stack_error"], "not allowed", "DescribeStackResource")
        if not STATE.get("stack_subnets"):
            raise err("ValidationError", "Resource %s does not exist for stack aerolvm" % LogicalResourceId, "DescribeStackResource")
        return {"StackResourceDetail": {"PhysicalResourceId": "subnet-000%s" % LogicalResourceId[-1]}}

    def describe_stacks(self, StackName):
        status = STATE.get("stack_status", "UPDATE_IN_PROGRESS")
        if status == "error":
            raise err("AccessDenied", "not allowed", "DescribeStacks")
        return {"Stacks": [{"StackName": StackName, "StackStatus": status}]}


class EC2:
    def __getattribute__(self, name):
        # An older boto3, made before VPC Block Public Access.
        if name == "describe_vpc_block_public_access_options" and STATE.get("bpa") == "missing":
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    def describe_vpc_block_public_access_options(self):
        return {"VpcBlockPublicAccessOptions": {"InternetGatewayBlockMode": STATE.get("bpa", "off")}}

    def describe_subnets(self, SubnetIds):
        zones = STATE["stack_subnets"]
        return {"Subnets": [{"SubnetId": s, "AvailabilityZone": zones[int(s[-1]) - 1]} for s in SubnetIds]}

    def describe_availability_zones(self, ZoneNames):
        # A new role's first calls, refused until IAM has its policy.
        if STATE.get("zones_denied", 0) > 0:
            STATE["zones_denied"] -= 1
            raise err("UnauthorizedOperation", "You are not authorized to perform this operation.", "DescribeAvailabilityZones")
        return {"AvailabilityZones": [dict(ZONES[z], ZoneName=z) for z in ZoneNames]}

    def describe_instance_type_offerings(self, LocationType, Filters):
        # A call that hangs: only the input check's time limit stops it.
        real_time.sleep(STATE.get("hang", 0))
        assert LocationType == "availability-zone"
        f = {x["Name"]: x["Values"] for x in Filters}
        gone = {tuple(x) for x in STATE.get("not_sold", [])}
        return {"InstanceTypeOfferings": [{"InstanceType": t, "Location": z}
                                          for t in f["instance-type"] for z in f["location"] if (t, z) not in gone]}


class EKS:
    def describe_cluster(self, name):
        clusters = STATE.get("clusters", {})
        if name not in clusters:
            raise err("ResourceNotFoundException", "No cluster found for name: " + name, "DescribeCluster")
        return {"cluster": {"name": name, "version": clusters[name]}}


class IAM:
    def get_role(self, RoleName):
        if RoleName not in ("admins", "AWSReservedSSO_Admin_0a1b2c"):
            raise err("NoSuchEntity", "The role with name %s cannot be found." % RoleName, "GetRole")
        return {"Role": {"RoleName": RoleName}}

    def get_user(self, UserName):
        if UserName != "alice":
            raise err("NoSuchEntity", "The user with name %s cannot be found." % UserName, "GetUser")
        return {"User": {"UserName": UserName}}


class ServiceQuotas:
    def get_service_quota(self, ServiceCode, QuotaCode):
        assert (ServiceCode, QuotaCode) == ("ec2", "L-1216C47A")
        q = STATE.get("quota", 640)
        if STATE.get("quota_denied", 0) > 0:
            STATE["quota_denied"] -= 1
            raise err("AccessDeniedException", "not allowed yet", "GetServiceQuota")
        if q == "error":
            raise err("AccessDeniedException", "not allowed", "GetServiceQuota")
        return {"Quota": {"Value": float(q)}}


class CodeBuild:
    def start_build(self, **kwargs):
        raise RuntimeError("no CodeBuild in this test")


class S3Control:
    # The account's S3 Block Public Access: none set unless account_bpa.
    def get_public_access_block(self, AccountId):
        STATE.setdefault("bpa_accounts", []).append(AccountId)
        bpa = STATE.get("account_bpa")
        if bpa is None:
            raise err("NoSuchPublicAccessBlockConfiguration", "The public access block configuration was not found", "GetPublicAccessBlock")
        if bpa == "error":
            raise err("InternalError", "try again", "GetPublicAccessBlock")
        return {"PublicAccessBlockConfiguration": bpa}


class S3:
    # The identity file's object: STATE["identity_object"] is its size
    # (100 bytes unless set), "missing" (404, as for a bucket that does not
    # exist) or "denied" (403, as S3 answers a missing key without
    # s3:ListBucket). STATE["identity_denied"] refuses that many first
    # looks, as a new role's policy does until it holds. Each look is in
    # STATE["heads"].
    def head_object(self, Bucket, Key):
        STATE.setdefault("heads", []).append(Bucket + "/" + Key)
        obj = STATE.get("identity_object", 100)
        if STATE.get("identity_denied", 0) > 0:
            STATE["identity_denied"] -= 1
            obj = "denied"
        if obj == "missing":
            raise err("404", "Not Found", "HeadObject")
        if obj == "denied":
            raise err("403", "Forbidden", "HeadObject")
        if obj == "error":
            raise err("500", "Internal Server Error", "HeadObject")
        return {"ContentLength": obj}

    # A bucket in STATE["objects"]; each put is in STATE["puts"]. A
    # conditional put (IfNoneMatch "*") of a key that is there is refused
    # with 412, as S3 does.
    def put_object(self, Bucket, Key, Body, ContentType, CacheControl, IfNoneMatch=None):
        STATE.setdefault("puts", []).append({"Bucket": Bucket, "Key": Key, "IfNoneMatch": IfNoneMatch,
                                             "ContentType": ContentType, "CacheControl": CacheControl})
        objects = STATE.setdefault("objects", {})
        if STATE.get("s3_conflicts", 0) > 0:
            STATE["s3_conflicts"] -= 1
            raise err("ConditionalRequestConflict", "A conflicting conditional operation is in progress", "PutObject")
        if STATE.get("s3_denied"):
            raise err("AccessDenied", "Access Denied", "PutObject")
        if IfNoneMatch == "*" and Key in objects:
            raise err("PreconditionFailed", "At least one of the pre-conditions you specified did not hold", "PutObject")
        objects[Key] = Body.decode()
        return {}


def client(name, config=None):
    CLIENTS.append(name)
    return {"cloudformation": CloudFormation, "ec2": EC2, "eks": EKS, "iam": IAM,
            "service-quotas": ServiceQuotas, "codebuild": CodeBuild, "s3control": S3Control, "s3": S3}[name]()
`

const inputCheckRunner = `
import json
import sys

sys.path.insert(0, sys.argv[1])
import boto3
import index

if sys.argv[2] == "keys":
    print(json.dumps({"checked": sorted(index.INPUT_CHECKS),
                      "submit_only": sorted(k for k, v in index.INPUT_CHECKS.items() if v is None),
                      "managed": list(index.MANAGED_INPUTS),
                      "managed_checked": sorted(k for k, v in index.INPUT_CHECKS.items() if v is index.check_managed)}))
    sys.exit(0)

# The code logs with print; keep stdout for the answers.
answers, sys.stdout = sys.stdout, sys.stderr

if sys.argv[2] == "charts":
    import base64
    import urllib.error
    spec = json.load(sys.stdin)

    def fetch(url, headers=None, timeout=10):
        if "/token?" in url:
            return json.dumps({"token": "t"}).encode()
        if "/manifests/" in url:
            version = url.rsplit("/", 1)[1]
            if version not in spec["charts"]:
                raise urllib.error.HTTPError(url, 404, "not found", {}, None)
            return json.dumps({"layers": [
                {"mediaType": "application/vnd.cncf.helm.config.v1+json", "digest": "sha256:config"},
                {"mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip", "digest": "sha256:" + version}]}).encode()
        if "/blobs/sha256:" in url:
            return base64.b64decode(spec["charts"][url.rsplit(":", 1)[1]])
        raise AssertionError("unexpected fetch " + url)

    index.fetch = fetch
    answers.write(json.dumps({v: index.chart_files(v) for v in spec["ask"]}))
    sys.exit(0)

if sys.argv[2] == "seed":
    # IssuerSeedFunction: each run's bucket starts as run["aws"] says,
    # and its environment is run["env"], as the template sets it.
    import os
    import io
    class Clock:
        slept = 0

        def sleep(self, seconds):
            Clock.slept += seconds

    index.time = Clock()
    out = []
    for run in json.load(sys.stdin):
        boto3.STATE.clear()
        boto3.STATE.update(run["aws"])
        del boto3.CLIENTS[:]
        Clock.slept = 0
        for k in ("BUCKET", "AWS_REGION", "URL_SUFFIX"):
            os.environ.pop(k, None)
        os.environ.update(run.get("env", {}))
        sent = []
        index.respond = lambda event, status, reason="": sent.append([status, reason])
        # What the run logs, as CloudWatch would keep it.
        printed = io.StringIO()
        sys.stdout = printed
        try:
            index.handler(run["event"], None)
        finally:
            sys.stdout = sys.stderr
        out.append({"sent": sent, "clients": list(boto3.CLIENTS), "slept": Clock.slept,
                    "puts": boto3.STATE.get("puts", []), "objects": boto3.STATE.get("objects", {}),
                    "printed": printed.getvalue()})
    answers.write(json.dumps(out))
    sys.exit(0)

if sys.argv[2] == "helper":
    class Context:
        def get_remaining_time_in_millis(self):
            return 600000

    out = []
    for run in json.load(sys.stdin):
        sent = []
        del boto3.CLIENTS[:]
        index.respond = lambda event, status, reason="": sent.append([status, reason])
        index.handler(run["event"], Context())
        out.append({"sent": sent, "clients": list(boto3.CLIENTS)})
    answers.write(json.dumps(out))
    sys.exit(0)

out = []
for run in json.load(sys.stdin):
    boto3.STATE.clear()
    boto3.STATE.update(run["aws"])
    charts = run["charts"]

    def chart_files(version, charts=charts):
        c = charts.get(version)
        if c == "error":
            raise OSError("ghcr.io is not answering")
        return None if c is None else (c["values"], c["crds"])

    class Clock:
        # The retries wait on this clock, not the real one.
        now = 1000.0

        def time(self):
            return self.now

        def sleep(self, seconds):
            self.now += seconds

    class Context:
        def get_remaining_time_in_millis(self, left=run.get("left_ms") or 600000):
            return left

    sent = []
    index.time = Clock()
    index.chart_files = chart_files
    index.respond = lambda event, status, reason="": sent.append([status, reason])
    index.answer_input_check(run["event"], Context())
    out.append(sent)
answers.write(json.dumps(out))
`

// The input check's role may call exactly the AWS APIs its code calls. A
// call the role lacks fails as AccessDenied on every stack, and the check
// reads that as IAM not having caught up yet (NOT_YET_ALLOWED): the stack
// waits, then fails, with no word of the missing action. A grant the code
// does not use is one more thing the function could do.
func TestEKSStackInputCheckMayCallWhatItCalls(t *testing.T) {
	stack := eksStack(t)
	code := node(stack, "Resources", "InputCheckFunction", "Properties", "Code", "ZipFile").Value
	// The clients the code keeps in a variable, and those it calls inline.
	clients := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)(\w+)(?:, (\w+))? = client\("([a-z0-9-]+)"\)(?:, client\("([a-z0-9-]+)"\))?$`).FindAllStringSubmatch(code, -1) {
		clients[m[1]] = m[3]
		if m[2] != "" {
			clients[m[2]] = m[4]
		}
	}
	// IAM's action for a boto3 call: the service's IAM prefix and the
	// operation in CamelCase, but for the one S3 Control call that IAM
	// names otherwise.
	prefix := map[string]string{"service-quotas": "servicequotas", "s3control": "s3"}
	renamed := map[string]string{"s3control.get_public_access_block": "s3:GetAccountPublicAccessBlock", "s3.head_object": "s3:GetObject"}
	action := func(svc, op string) string {
		if a, ok := renamed[svc+"."+op]; ok {
			return a
		}
		p := svc
		if v, ok := prefix[svc]; ok {
			p = v
		}
		var b strings.Builder
		for _, w := range strings.Split(op, "_") {
			b.WriteString(strings.ToUpper(w[:1]) + w[1:])
		}
		return p + ":" + b.String()
	}
	var calls []string
	for _, m := range regexp.MustCompile(`client\("([a-z0-9-]+)"\)\.([a-z_]+)\(`).FindAllStringSubmatch(code, -1) {
		calls = append(calls, action(m[1], m[2]))
	}
	for _, m := range regexp.MustCompile(`\b(\w+)\.([a-z_]+)\(`).FindAllStringSubmatch(code, -1) {
		if svc, ok := clients[m[1]]; ok {
			calls = append(calls, action(svc, m[2]))
		}
	}
	slices.Sort(calls)
	calls = slices.Compact(calls)
	// The parse above must find every call; a new one is added here too.
	want := []string{
		"cloudformation:DescribeStackResource", "cloudformation:DescribeStacks",
		"ec2:DescribeAvailabilityZones", "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeSubnets", "ec2:DescribeVpcBlockPublicAccessOptions",
		"eks:DescribeCluster", "iam:GetRole", "iam:GetUser",
		"s3:GetAccountPublicAccessBlock", "s3:GetObject", "servicequotas:GetServiceQuota",
	}
	if !slices.Equal(calls, want) {
		t.Fatalf("the input check calls %v, want %v", calls, want)
	}

	// Its own policy, and the identity file's (HasIdentityFile) for the one
	// call on that object.
	pols := node(stack, "Resources", "InputCheckRole", "Properties", "Policies")
	if pols == nil || len(pols.Content) != 2 {
		t.Fatalf("InputCheckRole has policies %s, want aerolvm-input-check and the identity file's", shown(pols))
	}
	ident := pols.Content[1]
	if ident.Tag != "!If" || len(ident.Content) != 3 || ident.Content[0].Value != "HasIdentityFile" || ident.Content[2].Value != "AWS::NoValue" {
		t.Fatalf("InputCheckRole's second policy must be !If [HasIdentityFile, ..., !Ref AWS::NoValue]: %s", shown(ident))
	}
	var granted []string
	for _, p := range []*yaml.Node{pols.Content[0], ident.Content[1]} {
		doc := subJSON(t, node(p, "PolicyDocument"))
		for _, s := range asList(doc["Statement"]) {
			st := s.(map[string]any)
			if st["Effect"] != "Allow" || st["NotAction"] != nil {
				t.Errorf("InputCheckRole's statement %v is not a plain Allow", st["Sid"])
			}
			granted = append(granted, strs(st["Action"])...)
		}
	}
	slices.Sort(granted)
	if !slices.Equal(granted, want) {
		t.Errorf("InputCheckRole may call %v; want exactly what its code calls, %v", granted, want)
	}
	// And the identity file's grant is that one object alone, as the
	// installer's is.
	got := subJSON(t, node(ident.Content[1], "PolicyDocument"))
	wantDoc := map[string]any{"Version": "2012-10-17", "Statement": []any{map[string]any{
		"Sid": "SeeTheIdentityFile", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:${AWS::Partition}:s3:::${Object}"}}}
	if !reflect.DeepEqual(got, wantDoc) {
		t.Errorf("InputCheckRole's identity file policy is %v, want %v", got, wantDoc)
	}
	if obj := shown(node(ident.Content[1], "PolicyDocument").Content[1]); obj != `Object: !Select [1, !Split ["s3://", !Ref IdentityFileS3Uri]]` {
		t.Errorf("InputCheckRole's identity file policy names %s", obj)
	}
}
