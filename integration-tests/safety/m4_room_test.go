package safety

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The M4 kit's wait for room before the proof (m4-eks.sh proof_room,
// release_n1, room_now; m4/room.py). Run m4p-1205d's proof create in
// us-east-1a waited out its 300 s: the NodePool was at its 20-CPU limit,
// N1's parked warm-pool pods held machines in us-east-1b, and us-east-1a
// had no machine for isolated-sandbox pods. It read as AerolVM's FAIL. Now
// the kit frees what N1 left, waits for room in every zone, and when there
// is none says it is the kit's capacity. Offline: kubectl's JSON is a
// fixture, the API and kubectl are shell stubs.

// roomNode is a node in a room.py fixture: Ready, schedulable, a node for
// isolated-sandbox pods (nitro), unless a field says otherwise.
type roomNode struct {
	name, zone                   string
	base                         bool // not a nitro-sandbox node
	notReady, cordoned, deleting bool
	taints                       []map[string]any
	alloc                        map[string]string // over roomAlloc
}

// roomPod is a pod in a room.py fixture, Running unless phase says.
type roomPod struct {
	ns, name, node, phase string
	req, overhead         map[string]string
	initReq               map[string]string
	dnd, daemon           bool
}

// What an m6i.xlarge with a 60 GiB disk has for pods.
var roomAlloc = map[string]string{"cpu": "3920m", "memory": "15896772Ki", "ephemeral-storage": "56Gi", "pods": "58",
	"eks.amazonaws.com/nitro-sandbox": "8"}

// A parked warm-pool pod as m4p-1205d had them: 0.25 CPU, 512 MB, 10 GiB
// disk, isolated-sandbox's overhead, karpenter.sh/do-not-disrupt.
func roomPark(name, node string) roomPod {
	return roomPod{ns: "aerolvm-sandboxes", name: name, node: node, dnd: true,
		req:      map[string]string{"cpu": "250m", "memory": "512Mi", "ephemeral-storage": "10Gi"},
		overhead: map[string]string{"memory": "768Mi", "eks.amazonaws.com/nitro-sandbox": "1"}}
}

func roomNodePool(used string, types ...string) map[string]any {
	if len(types) == 0 {
		types = []string{"m7i.xlarge", "m6i.xlarge", "m5.xlarge"}
	}
	return map[string]any{
		"metadata": map[string]any{"name": "aerolvm"},
		"spec": map[string]any{"limits": map[string]any{"cpu": "20"}, "template": map[string]any{"spec": map[string]any{
			"requirements": []any{
				map[string]any{"key": "topology.kubernetes.io/zone", "operator": "In", "values": []string{"us-east-1a", "us-east-1b"}},
				map[string]any{"key": "node.kubernetes.io/instance-type", "operator": "In", "values": types},
			}}}},
		"status": map[string]any{"resources": map[string]any{"cpu": used}},
	}
}

func roomClass() map[string]any {
	return map[string]any{
		"metadata": map[string]any{"name": "isolated-sandbox"},
		"scheduling": map[string]any{
			"nodeSelector": map[string]any{"eks.amazonaws.com/nitro-sandbox": "true"},
			"tolerations": []any{
				map[string]any{"key": "eks.amazonaws.com/nitro-sandbox", "operator": "Exists", "effect": "NoSchedule"},
				map[string]any{"key": "team", "operator": "Equal", "value": "sandbox", "effect": "NoSchedule"},
			},
		},
		"overhead": map[string]any{"podFixed": map[string]any{"memory": "768Mi", "eks.amazonaws.com/nitro-sandbox": "1"}},
	}
}

func roomNodesJSON(nodes []roomNode) map[string]any {
	items := []any{}
	for _, n := range nodes {
		labels := map[string]any{"topology.kubernetes.io/zone": n.zone, "node.kubernetes.io/instance-type": "m6i.xlarge"}
		if !n.base {
			labels["eks.amazonaws.com/nitro-sandbox"] = "true"
		}
		meta := map[string]any{"name": n.name, "labels": labels}
		if n.deleting {
			meta["deletionTimestamp"] = "2026-12-06T02:00:51Z"
		}
		ready := "True"
		if n.notReady {
			ready = "False"
		}
		alloc := map[string]any{}
		for k, v := range roomAlloc {
			alloc[k] = v
		}
		if n.base {
			delete(alloc, "eks.amazonaws.com/nitro-sandbox")
		}
		for k, v := range n.alloc {
			alloc[k] = v
		}
		spec := map[string]any{}
		if n.cordoned {
			spec["unschedulable"] = true
		}
		if n.taints != nil {
			spec["taints"] = n.taints
		}
		items = append(items, map[string]any{"metadata": meta, "spec": spec, "status": map[string]any{
			"allocatable": alloc,
			"conditions":  []any{map[string]any{"type": "MemoryPressure", "status": "False"}, map[string]any{"type": "Ready", "status": ready}},
		}})
	}
	return map[string]any{"items": items}
}

func roomPodsJSON(pods []roomPod) map[string]any {
	items := []any{}
	for _, p := range pods {
		meta := map[string]any{"name": p.name, "namespace": p.ns}
		if p.dnd {
			meta["annotations"] = map[string]any{"karpenter.sh/do-not-disrupt": "true"}
		}
		if p.daemon {
			meta["ownerReferences"] = []any{map[string]any{"kind": "DaemonSet", "name": "kube-proxy"}}
		}
		spec := map[string]any{"nodeName": p.node, "containers": []any{map[string]any{"resources": map[string]any{"requests": p.req}}}}
		if p.initReq != nil {
			spec["initContainers"] = []any{map[string]any{"resources": map[string]any{"requests": p.initReq}}}
		}
		if p.overhead != nil {
			spec["overhead"] = p.overhead
		}
		phase := p.phase
		if phase == "" {
			phase = "Running"
		}
		items = append(items, map[string]any{"metadata": meta, "spec": spec, "status": map[string]any{"phase": phase}})
	}
	return map[string]any{"items": items}
}

// writeRoomFixture writes np.json, nodes.json, pods.json and rc.json into
// dir.
func writeRoomFixture(t *testing.T, dir string, np map[string]any, nodes []roomNode, pods []roomPod, rc map[string]any) {
	t.Helper()
	for f, v := range map[string]any{"np.json": np, "nodes.json": roomNodesJSON(nodes), "pods.json": roomPodsJSON(pods), "rc.json": rc} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// runRoomPy runs room.py on the fixture in dir for a 0.25 CPU, 512 MB,
// 10 GB sandbox: its output and exit code.
func runRoomPy(t *testing.T, dir string) (string, int) {
	t.Helper()
	cmd := exec.Command("python3", "-I", k8sFile(t, "m4", "room.py"),
		"--nodepool", filepath.Join(dir, "np.json"), "--nodes", filepath.Join(dir, "nodes.json"),
		"--pods", filepath.Join(dir, "pods.json"), "--runtimeclass", filepath.Join(dir, "rc.json"),
		"--cpu", "0.25", "--memory-mb", "512", "--disk-gb", "10")
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("room.py: %v\n%s", err, out)
	}
	return string(out), code
}

// room.py: room in a zone is a Ready, schedulable node there that the
// RuntimeClass may use and that has the sandbox's CPU, memory, disk and
// overhead free, or a new machine of the smallest type, where the
// NodePool's one CPU limit must hold a new machine for every zone with no
// such node. With none in some zone it names the limit and each zone's
// machines, with the pods that hold them (DaemonSets left out,
// do-not-disrupt marked *). A file it cannot read is exit 2.
func TestM4RoomPy(t *testing.T) {
	needTools(t, "python3")
	fits := func(name, zone string) roomNode { return roomNode{name: name, zone: zone} }
	full := []roomPod{} // five parks fill a 56 GiB disk: 6 GiB left
	for _, n := range []string{"p1", "p2", "p3", "p4", "p5"} {
		full = append(full, roomPark("aerolvm-park-"+n, "i-b1"))
	}
	worker := roomPod{ns: "aerolvm-workers", name: "aerolvm-general-k4mfs", node: "i-a0", dnd: true,
		req: map[string]string{"cpu": "1", "memory": "1Gi"}}
	proxy := roomPod{ns: "kube-system", name: "kube-proxy-x1", node: "i-a0", daemon: true, req: map[string]string{"cpu": "100m"}}
	tainted := func(n roomNode, taints ...map[string]any) roomNode { n.taints = taints; return n }
	alloc := func(n roomNode, kv ...string) roomNode {
		n.alloc = map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			n.alloc[kv[i]] = kv[i+1]
		}
		return n
	}
	for _, c := range []struct {
		name  string
		np    map[string]any
		nodes []roomNode
		pods  []roomPod
		rc    map[string]any
		code  int
		wants []string
		nots  []string
	}{
		{name: "a node with room in each zone, the NodePool full", np: roomNodePool("20"),
			nodes: []roomNode{fits("i-a1", "us-east-1a"), fits("i-b1", "us-east-1b")}, code: 0,
			wants: []string{"room in every zone (NodePool aerolvm: 20 of 20 CPUs in machines, a machine has 4): ",
				"us-east-1a: on i-a1 (3.92 CPU, 15.2 GiB, 56.0 GiB disk free); us-east-1b: on i-b1 ("}},
		// Exactly two machines' CPUs left is room for a machine in each zone.
		{name: "room for a machine in each zone, no node", np: roomNodePool("12"), code: 0,
			wants: []string{"12 of 20 CPUs in machines, a machine has 4): us-east-1a: a new machine; us-east-1b: a new machine"}},
		// Review of #1626: the limit is shared. One machine's CPUs left is
		// room for one new machine, not one in each zone (the reviewer's
		// fixture: no isolated-sandbox node in us-east-1a, us-east-1b's full).
		{name: "room for one machine, two zones short", np: roomNodePool("16"),
			nodes: []roomNode{{name: "i-a0", zone: "us-east-1a", base: true}, {name: "i-b0", zone: "us-east-1b", base: true}, fits("i-b1", "us-east-1b")},
			pods:  full, code: 1,
			wants: []string{"no room for a sandbox pod (0.25 CPU, 512 MiB, 10 GiB disk, plus isolated-sandbox's overhead) in us-east-1a, us-east-1b: " +
				"no machine there takes one, and NodePool aerolvm: 16 of 20 CPUs in machines, a machine has 4, so it can make 1 more, not the 2 needed. ",
				"us-east-1b: i-b0 (not a node for isolated-sandbox pods): no pods; i-b1 (ephemeral-storage: 6.0 GiB free, 10.0 GiB needed): "}},
		{name: "room for one machine, one zone short", np: roomNodePool("16"),
			nodes: []roomNode{{name: "i-a0", zone: "us-east-1a", base: true}, fits("i-b1", "us-east-1b")}, code: 0,
			wants: []string{"16 of 20 CPUs in machines, a machine has 4): us-east-1a: a new machine; us-east-1b: on i-b1 (3.92 CPU"}},
		{name: "less than a machine left", np: roomNodePool("17"), nodes: []roomNode{fits("i-b1", "us-east-1b")}, code: 1,
			wants: []string{"no room for a sandbox pod (0.25 CPU, 512 MiB, 10 GiB disk, plus isolated-sandbox's overhead) in us-east-1a: " +
				"no machine there takes one, and NodePool aerolvm: 17 of 20 CPUs in machines, a machine has 4, so it can make 0 more, not the 1 needed. " +
				"Machines by zone (* karpenter.sh/do-not-disrupt): us-east-1a: no machine | us-east-1b: i-b1 (takes a sandbox): no pods"}},
		// The smallest type the NodePool allows is the machine it can make.
		{name: "the smallest machine type counts", np: roomNodePool("16", "m7i.large", "m7i.xlarge"), code: 0,
			wants: []string{"16 of 20 CPUs in machines, a machine has 2): us-east-1a: a new machine; us-east-1b: a new machine"}},
		// Run m4p-1205d at its proof create: us-east-1a's only machine is not
		// for isolated-sandbox pods, us-east-1b's is full of parked pods.
		{name: "m4p-1205d: no nitro machine in one zone, parked pods fill the other", np: roomNodePool("20"),
			nodes: []roomNode{{name: "i-a0", zone: "us-east-1a", base: true}, fits("i-b1", "us-east-1b")},
			pods:  append([]roomPod{worker, proxy}, full...), code: 1,
			wants: []string{"in us-east-1a, us-east-1b: no machine there takes one, and NodePool aerolvm: 20 of 20 CPUs in machines, a machine has 4, so it can make 0 more, not the 2 needed.",
				"us-east-1a: i-a0 (not a node for isolated-sandbox pods): aerolvm-workers/aerolvm-general-k4mfs* | ",
				"us-east-1b: i-b1 (ephemeral-storage: 6.0 GiB free, 10.0 GiB needed): aerolvm-sandboxes/aerolvm-park-p1*, "},
			nots: []string{"kube-proxy"}},
		{name: "not Ready", np: roomNodePool("20"), nodes: []roomNode{{name: "i-a1", zone: "us-east-1a", notReady: true}, fits("i-b1", "us-east-1b")},
			code: 1, wants: []string{"in us-east-1a: ", "i-a1 (not Ready): no pods"}},
		{name: "cordoned", np: roomNodePool("20"), nodes: []roomNode{{name: "i-a1", zone: "us-east-1a", cordoned: true}, fits("i-b1", "us-east-1b")},
			code: 1, wants: []string{"i-a1 (cordoned)"}},
		{name: "being deleted", np: roomNodePool("20"), nodes: []roomNode{{name: "i-a1", zone: "us-east-1a", deleting: true}, fits("i-b1", "us-east-1b")},
			code: 1, wants: []string{"i-a1 (being deleted)"}},
		{name: "a taint the RuntimeClass does not tolerate", np: roomNodePool("20"),
			nodes: []roomNode{tainted(fits("i-a1", "us-east-1a"), map[string]any{"key": "gpu", "value": "true", "effect": "NoSchedule"}), fits("i-b1", "us-east-1b")},
			code:  1, wants: []string{"i-a1 (a taint the RuntimeClass does not tolerate)"}},
		{name: "a toleration with another value", np: roomNodePool("20"),
			nodes: []roomNode{tainted(fits("i-a1", "us-east-1a"), map[string]any{"key": "team", "value": "infra", "effect": "NoSchedule"}), fits("i-b1", "us-east-1b")},
			code:  1, wants: []string{"i-a1 (a taint the RuntimeClass does not tolerate)"}},
		{name: "a toleration for another effect", np: roomNodePool("20"),
			nodes: []roomNode{tainted(fits("i-a1", "us-east-1a"), map[string]any{"key": "team", "value": "sandbox", "effect": "NoExecute"}), fits("i-b1", "us-east-1b")},
			code:  1, wants: []string{"i-a1 (a taint the RuntimeClass does not tolerate)"}},
		{name: "tolerated taints, and one that only prefers", np: roomNodePool("20"),
			nodes: []roomNode{tainted(fits("i-a1", "us-east-1a"),
				map[string]any{"key": "eks.amazonaws.com/nitro-sandbox", "value": "true", "effect": "NoSchedule"},
				map[string]any{"key": "team", "value": "sandbox", "effect": "NoSchedule"},
				map[string]any{"key": "spot", "effect": "PreferNoSchedule"}), fits("i-b1", "us-east-1b")},
			code: 0, wants: []string{"us-east-1a: on i-a1"}},
		// 512 MiB fits in 1 GiB; with the RuntimeClass's 768 MiB it does not.
		{name: "the RuntimeClass's overhead counts", np: roomNodePool("20"),
			nodes: []roomNode{alloc(fits("i-a1", "us-east-1a"), "memory", "1Gi"), fits("i-b1", "us-east-1b")},
			code:  1, wants: []string{"i-a1 (memory: 1.0 GiB free, 1.2 GiB needed)"}},
		{name: "no overhead, it fits", np: roomNodePool("20"), rc: map[string]any{"metadata": map[string]any{"name": "isolated-sandbox"},
			"scheduling": map[string]any{"nodeSelector": map[string]any{"eks.amazonaws.com/nitro-sandbox": "true"}}},
			nodes: []roomNode{alloc(fits("i-a1", "us-east-1a"), "memory", "1Gi"), fits("i-b1", "us-east-1b")}, code: 0},
		// The overhead's nitro-sandbox slot is a resource like the others.
		{name: "no nitro-sandbox slot left", np: roomNodePool("20"),
			nodes: []roomNode{alloc(fits("i-a1", "us-east-1a"), "eks.amazonaws.com/nitro-sandbox", "1"), fits("i-b1", "us-east-1b")},
			pods:  []roomPod{roomPark("aerolvm-park-a", "i-a1")},
			code:  1, wants: []string{"i-a1 (eks.amazonaws.com/nitro-sandbox: 0 free, 1 needed): aerolvm-sandboxes/aerolvm-park-a*"}},
		// A pod asks for its larger init container's request, plus its own
		// overhead.
		{name: "a pod's init container and overhead count", np: roomNodePool("20"),
			nodes: []roomNode{alloc(fits("i-a1", "us-east-1a"), "cpu", "1", "memory", "1.5Gi"), fits("i-b1", "us-east-1b")},
			pods: []roomPod{{ns: "x", name: "job", node: "i-a1", req: map[string]string{"cpu": "100m", "memory": "64Mi"},
				initReq: map[string]string{"cpu": "0.8"}, overhead: map[string]string{"memory": "768Mi"}}},
			code: 1, wants: []string{"i-a1 (cpu: 0.2 CPU free, 0.25 CPU needed; memory: 0.7 GiB free, 1.2 GiB needed): x/job"}},
		// Each pod takes one of the node's pod slots, the sandbox's too.
		{name: "no pod slot left", np: roomNodePool("20"),
			nodes: []roomNode{alloc(fits("i-a1", "us-east-1a"), "pods", "1"), fits("i-b1", "us-east-1b")},
			pods:  []roomPod{{ns: "x", name: "small", node: "i-a1", req: map[string]string{"cpu": "10m"}}},
			code:  1, wants: []string{"i-a1 (pods: 0 free, 1 needed): x/small"}},
		{name: "finished pods hold nothing", np: roomNodePool("20"),
			nodes: []roomNode{fits("i-a1", "us-east-1a"), fits("i-b1", "us-east-1b")},
			pods: []roomPod{{ns: "x", name: "done", node: "i-a1", phase: "Succeeded", req: map[string]string{"cpu": "4"}},
				{ns: "x", name: "failed", node: "i-a1", phase: "Failed", req: map[string]string{"cpu": "4"}},
				{ns: "x", name: "pending", phase: "Pending", req: map[string]string{"cpu": "4"}}},
			code: 0, wants: []string{"us-east-1a: on i-a1 (3.92 CPU"}},
		{name: "at most six pods named for a machine", np: roomNodePool("20"),
			nodes: []roomNode{alloc(fits("i-a1", "us-east-1a"), "ephemeral-storage", "5Gi"), fits("i-b1", "us-east-1b")},
			pods: []roomPod{roomPark("k1", "i-a1"), roomPark("k2", "i-a1"), roomPark("k3", "i-a1"), roomPark("k4", "i-a1"),
				roomPark("k5", "i-a1"), roomPark("k6", "i-a1"), roomPark("k7", "i-a1"), roomPark("k8", "i-a1")},
			code: 1, wants: []string{"aerolvm-sandboxes/k6* and 2 more"}, nots: []string{"k7*"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			rc := c.rc
			if rc == nil {
				rc = roomClass()
			}
			writeRoomFixture(t, dir, c.np, c.nodes, c.pods, rc)
			out, code := runRoomPy(t, dir)
			if code != c.code {
				t.Errorf("exit %d, want %d:\n%s", code, c.code, out)
			}
			if strings.Count(out, "\n") != 1 {
				t.Errorf("not one line:\n%s", out)
			}
			for _, w := range c.wants {
				if !strings.Contains(out, w) {
					t.Errorf("lacks %q:\n%s", w, out)
				}
			}
			for _, n := range c.nots {
				if strings.Contains(out, n) {
					t.Errorf("has %q:\n%s", n, out)
				}
			}
		})
	}
}

// room.py on what it cannot read: exit 2 and a line that says what, never
// a verdict about room.
func TestM4RoomPyBadInput(t *testing.T) {
	needTools(t, "python3")
	noLimit := roomNodePool("4")
	delete(noLimit["spec"].(map[string]any), "limits")
	badQty := roomNodePool("4 cores")
	noStatus := roomNodePool("4")
	delete(noStatus, "status")
	for _, c := range []struct {
		name string
		np   map[string]any
		edit func(dir string)
		want string
	}{
		{"empty pods", roomNodePool("4"), func(d string) { writeFile(t, filepath.Join(d, "pods.json"), "\n") }, "could not read the cluster: the pods: kubectl gave nothing"},
		{"nodes not JSON", roomNodePool("4"), func(d string) { writeFile(t, filepath.Join(d, "nodes.json"), "Error from server") }, "could not read the cluster: the nodes: not JSON"},
		{"no RuntimeClass file", roomNodePool("4"), func(d string) { _ = os.Remove(filepath.Join(d, "rc.json")) }, "could not read the cluster: the RuntimeClass: No such file"},
		{"no CPU limit", noLimit, nil, "could not read the cluster: the NodePool has no CPU limit"},
		// Review of #1626: no count of its CPUs was read as 0, room everywhere.
		{"no count of its CPUs", noStatus, nil, "could not read the cluster: the NodePool has no status.resources.cpu"},
		{"a bad quantity", badQty, nil, "could not read the cluster: not a quantity: '4 cores'"},
		{"no type of a known size", roomNodePool("4", "t3.medium"), nil, "could not read the cluster: the NodePool names no machine type of a known size: ['t3.medium']"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			writeRoomFixture(t, dir, c.np, []roomNode{{name: "i-a1", zone: "us-east-1a"}}, nil, roomClass())
			if c.edit != nil {
				c.edit(dir)
			}
			out, code := runRoomPy(t, dir)
			if code != 2 || !strings.HasPrefix(out, c.want) || strings.Count(out, "\n") != 1 {
				t.Errorf("exit %d (want 2), want a line that starts %q:\n%s", code, c.want, out)
			}
		})
	}
}

// The numbers behind the wait agree: a parked pod goes idleTTL after its
// last use (values.yaml), Auto Mode removes an empty machine
// consolidateAfter later (nodes.yaml), and the default M4_ROOM_WAIT
// (m4-eks.sh) covers both with 2 minutes to spare. And idleTTL stays
// above N1's longest gap between timed creates of one kind (84 s in run
// m4p-1205d), so N1's warm creates still meet parked pods.
func TestM4RoomWaitCoversTheIdleTime(t *testing.T) {
	read := func(rel, re string) int {
		t.Helper()
		raw, err := os.ReadFile(k8sFile(t, "m4", rel))
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(re).FindSubmatch(raw)
		if m == nil {
			t.Fatalf("%s has no %s", rel, re)
		}
		n, err := strconv.Atoi(string(m[1]))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	idle := read("values.yaml", `(?m)^    idleTTL: ([0-9]+)m$`) * 60
	empty := read("nodes.yaml", `(?m)^    consolidateAfter: ([0-9]+)m$`) * 60
	wait := read("m4-eks.sh", `local limit="\$\{M4_ROOM_WAIT:-([0-9]+)\}"`)
	if idle+empty+120 > wait {
		t.Errorf("idleTTL %d s + consolidateAfter %d s + 120 s is past M4_ROOM_WAIT's %d s", idle, empty, wait)
	}
	if idle < 120 {
		t.Errorf("idleTTL %d s: N1's timed creates of one kind can be 84 s apart; keep it at 2 minutes or more", idle)
	}
}

// room_now reads the NodePool, the nodes, every pod and the RuntimeClass
// through kubectl, and gives them to room.py: its line and exit code. A
// read that fails is exit 2 with kubectl's first line, masked. The files
// go once it is done.
func TestM4RoomNow(t *testing.T) {
	needTools(t, "python3", "perl")
	for _, c := range []struct {
		name, fail, used string
		code             string
		want             string
	}{
		{"room", "", "16", "0", "room in every zone (NodePool aerolvm: 16 of 20 CPUs"},
		{"no room", "", "20", "1", "no room for a sandbox pod (0.25 CPU, 512 MiB, 10 GiB disk, plus isolated-sandbox's overhead) in us-east-1a"},
		{"a read fails", "1", "16", "2", "could not read the cluster: Unable to connect to the server: 111122223333 timed out"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			fix := t.TempDir()
			writeRoomFixture(t, fix, roomNodePool(c.used), []roomNode{{name: "i-b1", zone: "us-east-1b"}}, nil, roomClass())
			script := m4FuncHarness(t, `set -euo pipefail
sd="$OUT" class=isolated-sandbox HERE="$M4_DIR" dry=0
kr() {
  echo "kr $*" >> "$OUT/calls"
  case "$*" in
    "get nodepools.karpenter.sh aerolvm -o json --request-timeout=20s") cat "$FIX/np.json" ;;
    "get nodes -o json --request-timeout=20s") cat "$FIX/nodes.json" ;;
    "get pods -A -o json --request-timeout=30s")
      if [[ -n "${FAIL:-}" ]]; then echo "Unable to connect to the server: 111122223333 timed out" >&2; return 1; fi
      cat "$FIX/pods.json" ;;
    "get runtimeclass isolated-sandbox -o json --request-timeout=20s") cat "$FIX/rc.json" ;;
    *) return 1 ;;
  esac
}`, []string{"masked"}, []string{"room_now"}, `rc=0
room_now 0.25 512 10 || rc=$?
echo "rc=$rc"
ls -A "$sd" | grep -v calls || true`)
			got := runM4Func(t, script, "OUT="+out, "FIX="+fix, "M4_DIR="+k8sFile(t, "m4"), "FAIL="+c.fail)
			want := strings.Replace(c.want, "111122223333", "<account>", 1)
			if !strings.HasPrefix(got, want) || !strings.Contains(got, "\nrc="+c.code+"\n") || !strings.HasSuffix(got, "rc="+c.code+"\n") {
				t.Errorf("got:\n%s\nwant a line that starts %q, then rc=%s and no file left", got, want, c.code)
			}
			if strings.Contains(got, "111122223333") {
				t.Errorf("the account ID is not masked:\n%s", got)
			}
		})
	}
}

// release_n1 deletes each sandbox the API lists, through the API, and the
// bench pod, and counts each answer: 2xx deleted, 404 already gone, any
// other not deleted. A list that fails or is not a JSON list, a delete that
// fails, or a bench pod that would not go is one INFO line in m4.txt
// (review of #1626: a failed delete was counted as asked, and a list jq
// could not read as 0); none of them stops the run. A dry run deletes
// nothing and writes no INFO line.
func TestM4ReleaseN1(t *testing.T) {
	needTools(t, "jq")
	const tail = "; the wait for room goes on, and its line names what holds each machine\n"
	for _, c := range []struct {
		name, code, body, delCodes, kFails, dry string
		say, info                               string
		deletes                                 int
	}{
		{name: "two sandboxes left", code: "200", body: `[{"id":"sb-f51edd20353fb065","state":"running"},{"id":"sb-2"}]`,
			say: "N1's sandboxes: 2 deleted, 0 already gone; the bench pod goes", deletes: 2},
		{name: "none left", code: "200", body: `[]`, say: "N1's sandboxes: 0 deleted, 0 already gone; the bench pod goes"},
		{name: "deletes that fail", code: "200", body: `[{"id":"sb-1"},{"id":"sb-2"},{"id":"sb-3"},{"id":"sb-4"}]`,
			delCodes: "sb-2=404 sb-3=500 sb-4=000",
			say:      "N1's sandboxes: 1 deleted, 1 already gone, not deleted: sb-3 (HTTP 500), sb-4 (HTTP 000); the bench pod goes",
			info:     "INFO room N1's leftovers were not all freed (not deleted: sb-3 (HTTP 500), sb-4 (HTTP 000))" + tail, deletes: 4},
		{name: "the list fails, and the bench pod's delete", code: "000", body: `{"error":"no port-forward"}`, kFails: "1",
			say:  "N1's sandboxes: 0 deleted, 0 already gone; the bench pod goes",
			info: "INFO room N1's leftovers were not all freed (the list of sandboxes answered HTTP 000; the bench pod's delete failed)" + tail},
		{name: "the list is not a list", code: "200", body: `{"error":"x"}`,
			say:  "N1's sandboxes: 0 deleted, 0 already gone; the bench pod goes",
			info: "INFO room N1's leftovers were not all freed (the list of sandboxes was not a JSON list)" + tail},
		{name: "the list is not JSON", code: "200", body: `<html>bad gateway</html>`,
			info: "INFO room N1's leftovers were not all freed (the list of sandboxes was not a JSON list)" + tail},
		{name: "an entry with no id", code: "200", body: `[{"id":"sb-1"},{"name":"x"}]`,
			say: "N1's sandboxes: 1 deleted, 0 already gone; the bench pod goes", deletes: 1},
		// m1-lib.sh's api answers 200 and {} to every call in a dry run.
		{name: "a dry run", code: "200", body: `{}`, dry: "1", say: "N1's sandboxes: 0 deleted, 0 already gone; the bench pod goes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			script := m4FuncHarness(t, `set -euo pipefail
sd="$OUT" dry="${DRY:-0}"
say() { echo "say $*" >> "$OUT/calls"; }
result() { echo "$1 $2 ${3:-}" >> "$sd/m4.txt"; }
k() { echo "k $*" >> "$OUT/calls"; [[ -z "${K_FAILS:-}" ]]; }
api() {
  echo "api $*" >> "$OUT/calls"
  if [[ "$1 $2" == "GET /v1/sandboxes" ]]; then echo "$LIST_CODE"; echo "$LIST_BODY"; return 0; fi
  local id="${2##*/}" c=204 kv
  for kv in ${DEL_CODES:-}; do [[ "${kv%%=*}" != "$id" ]] || c="${kv#*=}"; done
  echo "$c"; echo '{}'
}`, []string{"code_of", "body_of"}, []string{"release_n1"}, `release_n1; echo done >> "$OUT/calls"`)
			runM4Func(t, script, "OUT="+out, "LIST_CODE="+c.code, "LIST_BODY="+c.body, "DEL_CODES="+c.delCodes,
				"K_FAILS="+c.kFails, "DRY="+c.dry)
			calls := readLog(t, filepath.Join(out, "calls"))
			if !strings.HasPrefix(calls, "api GET /v1/sandboxes\n") || !strings.HasSuffix(calls, "done\n") {
				t.Errorf("not the list first, or it stopped:\n%s", calls)
			}
			if !strings.Contains(calls, "k -n m4-bench delete pod m4-bench --ignore-not-found --wait=false\n") {
				t.Errorf("the bench pod is kept:\n%s", calls)
			}
			if c.say != "" && !strings.Contains(calls, "say room: "+c.say+"\n") {
				t.Errorf("lacks the line %q:\n%s", c.say, calls)
			}
			if n := strings.Count(calls, "api DELETE "); n != c.deletes {
				t.Errorf("%d deletes, want %d:\n%s", n, c.deletes, calls)
			}
			if got := readLog(t, filepath.Join(out, "m4.txt")); got != c.info {
				t.Errorf("m4.txt:\n%s\nwant:\n%s", got, c.info)
			}
		})
	}
}

// proof_room frees what N1 left, then reads room every 15 s until there is
// room, or M4_ROOM_WAIT (600 s) runs out: then one FAIL line that says it
// is the kit's capacity, not AerolVM, with room.py's line, masked, and it
// returns 1. Each read goes to evidence/room.txt, masked, and so does the
// room line. A dry run waits for nothing.
func TestM4ProofRoom(t *testing.T) {
	needTools(t, "perl")
	report := "no room for a sandbox pod in us-east-1a: NodePool aerolvm: 20 of 20 CPUs; i-0a on 111122223333"
	masked := strings.Replace(report, "111122223333", "<account>", 1)
	// Review of #1626 (E12): a line longer than the 1500 characters kept,
	// with an account number across the cut. Masked first, the number is
	// <account>, cut to "<accou"; cut first, its first 6 digits would stay.
	long := strings.Repeat("x", 1494) + "111122223333 and more"
	for _, c := range []struct {
		name, roomAt, noRoomRC, wait, dry string
		report                            string // room.py's line when there is no room; report if empty
		rc, tries                         int
		m4                                string
		say                               string
	}{
		{name: "room at the second read", roomAt: "2", rc: 0, tries: 2,
			say: "say room: room in every zone (NodePool aerolvm: 16 of 20 CPUs in machines, a machine has 4): us-east-1a: on i-0b (<account>)\n"},
		{name: "room at once", roomAt: "1", rc: 0, tries: 1},
		{name: "no room in 30 s", wait: "30", rc: 1, tries: 3,
			m4: "FAIL room kit capacity, not AerolVM: after 30 s, " + masked + "\n"},
		// The default: a read at 0 s and every 15 s to 600 s.
		{name: "no room in the default 600 s", rc: 1, tries: 41,
			m4: "FAIL room kit capacity, not AerolVM: after 600 s, " + masked + "\n"},
		{name: "the cluster cannot be read", noRoomRC: "2", wait: "15", rc: 1, tries: 2,
			m4: "FAIL room kit capacity, not AerolVM: after 15 s, " + masked + "\n"},
		{name: "a long line, masked before the cut", report: long, wait: "15", rc: 1, tries: 2,
			m4: "FAIL room kit capacity, not AerolVM: after 15 s, " + strings.Repeat("x", 1494) + "<accou\n"},
		{name: "a dry run", dry: "1", rc: 0, tries: 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			script := m4FuncHarness(t, `set -euo pipefail
sd="$OUT" dry="${DRY:-0}"
mkdir -p "$sd/evidence"
echo 0 > "$OUT/clock"
now() { cat "$OUT/clock"; }
sleep() { echo "sleep $1" >> "$OUT/calls"; echo $(( $(cat "$OUT/clock") + $1 )) > "$OUT/clock"; }
say() { echo "say $*" >> "$OUT/calls"; }
result() { echo "$1 $2 ${3:-}" >> "$sd/m4.txt"; }
release_n1() { echo "release_n1" >> "$OUT/calls"; }
room_now() {
  echo "room_now $*" >> "$OUT/calls"
  local n
  n=$(( $(cat "$OUT/tries" 2>/dev/null || echo 0) + 1 ))
  echo "$n" > "$OUT/tries"
  if [[ -n "${ROOM_AT:-}" && "$n" -ge "$ROOM_AT" ]]; then
    echo "room in every zone (NodePool aerolvm: 16 of 20 CPUs in machines, a machine has 4): us-east-1a: on i-0b (111122223333)"
    return 0
  fi
  echo "$REPORT"
  return "${NO_ROOM_RC:-1}"
}`, []string{"masked"}, []string{"proof_room"}, `rc=0
proof_room 0.25 512 10 2> "$OUT/stderr" || rc=$?
echo "rc=$rc"`)
			rep := c.report
			if rep == "" {
				rep = report
			}
			repMasked := strings.Replace(rep, "111122223333", "<account>", 1)
			env := []string{"OUT=" + out, "ROOM_AT=" + c.roomAt, "NO_ROOM_RC=" + c.noRoomRC, "DRY=" + c.dry, "REPORT=" + rep}
			if c.wait != "" {
				env = append(env, "M4_ROOM_WAIT="+c.wait)
			}
			got := runM4Func(t, script, env...)
			if want := fmt.Sprintf("rc=%d\n", c.rc); got != want {
				t.Errorf("returned %q, want %q", got, want)
			}
			calls := readLog(t, filepath.Join(out, "calls"))
			if !strings.HasPrefix(calls, "release_n1\n") {
				t.Errorf("N1's leftovers are not freed first:\n%s", calls)
			}
			if n := strings.Count(calls, "room_now 0.25 512 10\n"); n != c.tries {
				t.Errorf("%d reads, want %d:\n%s", n, c.tries, calls)
			}
			if n, want := strings.Count(calls, "sleep 15\n"), max(c.tries-1, 0); n != want {
				t.Errorf("%d sleeps of 15 s, want %d:\n%s", n, want, calls)
			}
			if got := readLog(t, filepath.Join(out, "m4.txt")); got != c.m4 {
				t.Errorf("m4.txt:\n%s\nwant:\n%s", got, c.m4)
			}
			if c.say != "" && !strings.HasSuffix(calls, c.say) {
				t.Errorf("no room line last, masked:\n%s", calls)
			}
			if strings.Contains(calls, "111122") || strings.Contains(readLog(t, filepath.Join(out, "m4.txt")), "111122") {
				t.Errorf("part of the account ID is in a line:\n%s", calls)
			}
			room := readLog(t, filepath.Join(out, "evidence", "room.txt"))
			if strings.Count(room, "\n") != c.tries || strings.Contains(room, "111122223333") ||
				(c.rc == 1 && !strings.Contains(room, " "+repMasked+"\n")) {
				t.Errorf("room.txt is not each read, masked:\n%s", room)
			}
			stderr := readLog(t, filepath.Join(out, "stderr"))
			if (c.dry == "1") != strings.Contains(stderr, "dry-run: (wait up to 600s) room for a proof sandbox in every zone\n") {
				t.Errorf("dry run %q, stderr:\n%s", c.dry, stderr)
			}
		})
	}
}
