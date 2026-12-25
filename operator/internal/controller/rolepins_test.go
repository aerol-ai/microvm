package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
)

var (
	pinAerol = "sha256:" + strings.Repeat("a", 64)
	pinData  = "sha256:" + strings.Repeat("d", 64)
	pinOwn   = "sha256:" + strings.Repeat("c", 64)
)

// pinnedRemote is the remote cell a customer runs: external CA, with the
// orchestrator's CA and its own data-plane CA pinned.
func pinnedRemote() *v1.AerolCluster {
	c := remoteCluster()
	delete(c.Annotations, AnnotationInsecureNoRolePins)
	c.Spec.Security.ExternalCA = &v1.ExternalCASpec{
		IssuerRef: v1.IssuerRef{Kind: "ClusterIssuer", Name: "data-plane-ca"},
		RolePins:  &v1.RolePinsSpec{Orchestrator: []string{pinAerol}, DataPlane: []string{pinData}},
	}
	return c
}

func TestCheckRolePins(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *v1.RolePinsSpec
		want string
	}{
		{"none", nil, ""},
		{"good", &v1.RolePinsSpec{Orchestrator: []string{pinAerol, pinOwn}, DataPlane: []string{pinData}}, ""},
		{"no orchestrator", &v1.RolePinsSpec{DataPlane: []string{pinData}}, "rolePins.orchestrator is empty"},
		{"no data plane", &v1.RolePinsSpec{Orchestrator: []string{pinAerol}}, "rolePins.dataPlane is empty"},
		{"upper case", &v1.RolePinsSpec{Orchestrator: []string{strings.ToUpper(pinAerol)}, DataPlane: []string{pinData}}, "is not sha256:"},
		{"short", &v1.RolePinsSpec{Orchestrator: []string{pinAerol}, DataPlane: []string{"sha256:dd"}}, "is not sha256:"},
		{"no prefix", &v1.RolePinsSpec{Orchestrator: []string{strings.Repeat("a", 64)}, DataPlane: []string{pinData}}, "is not sha256:"},
		{"twice", &v1.RolePinsSpec{Orchestrator: []string{pinAerol}, DataPlane: []string{pinData, pinData}}, "rolePins.dataPlane lists " + pinData + " twice"},
		{"both sides", &v1.RolePinsSpec{Orchestrator: []string{pinAerol}, DataPlane: []string{pinData, pinAerol}}, "is in both orchestrator and dataPlane"},
	} {
		if got := checkRolePins(tc.p, false); (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: checkRolePins = %q, want %q", tc.name, got, tc.want)
		}
	}
	// A token cell pins its sub-CA once the trade has it signed: its own
	// orchestrator list may be empty, its data-plane list may not.
	if got := checkRolePins(&v1.RolePinsSpec{DataPlane: []string{pinData}}, true); got != "" {
		t.Errorf("no orchestrator, awaiting enrollment: checkRolePins = %q, want none", got)
	}
	if got := checkRolePins(&v1.RolePinsSpec{}, true); !strings.Contains(got, "rolePins.dataPlane is empty") {
		t.Errorf("no data plane, awaiting enrollment: checkRolePins = %q", got)
	}
	// refuseSpec runs it on any cell with an external CA, remote or not.
	c := externalCACluster()
	c.Spec.Security.ExternalCA.RolePins = &v1.RolePinsSpec{Orchestrator: []string{pinAerol}, DataPlane: []string{pinAerol}}
	if got := refuseSpec(c); !strings.Contains(got, "in both") {
		t.Errorf("a local cell with one CA on both lists: refuseSpec = %q", got)
	}
	// A local cell's nodes all come from the one issuer, which can be on
	// one list only: its servers or its gateways and workers would refuse
	// to start (4h review L1).
	c.Spec.Security.ExternalCA.RolePins.DataPlane = []string{pinData}
	if got := refuseSpec(c); !strings.Contains(got, "is for an orchestrator.remote or orchestrator.controlOnly cell") {
		t.Errorf("a pinned local cell: refuseSpec = %q", got)
	}
	// A control-only cell runs servers only: pins fit it.
	ctl := controlOnlyCluster()
	ctl.Spec.Security.ExternalCA = &v1.ExternalCASpec{IssuerRef: c.Spec.Security.ExternalCA.IssuerRef,
		RolePins: &v1.RolePinsSpec{Orchestrator: []string{pinAerol}, DataPlane: []string{pinData}}}
	if got := refuseSpec(ctl); got != "" {
		t.Errorf("a pinned control-only cell is refused: %s", got)
	}
	if got := refuseSpec(pinnedRemote()); got != "" {
		t.Errorf("a pinned remote cell is refused: %s", got)
	}
	// The lab switch is the exact value "true": anything else is no
	// switch, so a remote cell with it and no pins is refused (R6).
	for _, v := range []string{"True", "yes", "1", " true", ""} {
		lab := remoteCluster()
		lab.Annotations = map[string]string{AnnotationInsecureNoRolePins: v}
		if got := refuseSpec(lab); !strings.Contains(got, "needs security.externalCA with rolePins") {
			t.Errorf("lab annotation %q: refuseSpec = %q", v, got)
		}
	}
}

// The pins file is the form sandboxd reads (config.ParseCAPinsFile): two
// lists and nothing else.
func TestCAPinsFile(t *testing.T) {
	body, err := caPinsFile(&v1.RolePinsSpec{Orchestrator: []string{pinAerol, pinOwn}, DataPlane: []string{pinData}})
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Orchestrator []string `json:"orchestrator"`
		DataPlane    []string `json:"data_plane"`
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || len(f.Orchestrator) != 2 || f.Orchestrator[1] != pinOwn || len(f.DataPlane) != 1 || f.DataPlane[0] != pinData {
		t.Fatalf("pins file %q = %+v, %v", body, f, err)
	}
}

// The operator writes the pins file in both namespaces before any node,
// and rewrites it when the lists change: the take-home swap reaches every
// running node through the file, with no new pod.
func TestSyncCAPins(t *testing.T) {
	ctx := context.Background()
	r, _, cl := clusterRig(t, pinnedRemote(), enrollSecret("enroll-tok"))
	r.WorkerNamespace = testWorkerNS
	read := func(ns string) *corev1.ConfigMap {
		t.Helper()
		var cm corev1.ConfigMap
		if err := cl.Get(ctx, types.NamespacedName{Namespace: ns, Name: CAPinsConfigMap("prod")}, &cm); err != nil {
			t.Fatalf("%s: %v", ns, err)
		}
		return &cm
	}
	c := reconcileCluster(t, r)
	want, _ := caPinsFile(c.Spec.Security.ExternalCA.RolePins)
	home, copied := read(testNS), read(testWorkerNS)
	if home.Data[CAPinsKey] != want || !metav1.IsControlledBy(home, c) || home.Labels[LabelCluster] != "prod" {
		t.Fatalf("home pins = %+v", home)
	}
	if copied.Data[CAPinsKey] != want || copied.Annotations[AnnotationCopiedFrom] != testNS+"/prod" || len(copied.OwnerReferences) != 0 {
		t.Fatalf("copied pins = %+v", copied)
	}

	// The swap: the customer's own orchestrator CA in place of Aerol's.
	c.Spec.Security.ExternalCA.RolePins.Orchestrator = []string{pinOwn}
	if err := cl.Update(ctx, c); err != nil {
		t.Fatal(err)
	}
	c = reconcileCluster(t, r)
	want, _ = caPinsFile(c.Spec.Security.ExternalCA.RolePins)
	for _, ns := range []string{testNS, testWorkerNS} {
		if got := read(ns).Data[CAPinsKey]; got != want || strings.Contains(got, pinAerol) {
			t.Fatalf("%s after the swap: %q", ns, got)
		}
	}

	// A cell with no pins gets no file.
	r, _, cl = clusterRig(t, externalCACluster())
	r.WorkerNamespace = testWorkerNS
	reconcileCluster(t, r)
	var cm corev1.ConfigMap
	for _, ns := range []string{testNS, testWorkerNS} {
		if err := cl.Get(ctx, client.ObjectKey{Namespace: ns, Name: CAPinsConfigMap("prod")}, &cm); err == nil {
			t.Fatalf("%s: a pins file with no pins", ns)
		}
	}
}

// A pinned cell's every node pod reads the pins file from a directory
// mount (so a change reaches it), and a remote cell's node joins the
// remote orchestrator by its certificate.
func TestStampRolePins(t *testing.T) {
	tmpl := templates(t)
	stamp := func(c *v1.AerolCluster, n *v1.AerolNode, ns string, boot, maint bool) *corev1.Pod {
		t.Helper()
		in := StampInput{JoinURL: testJoinURL, JoinCA: testJoinCA, Cluster: c, Node: n, Namespace: ns, Version: "v0.7.2", Bootstrap: boot, Maintenance: maint}
		switch n.Spec.Role {
		case v1.RoleServer:
			in.PVC = PVCName(n.Name)
		case v1.RoleWorker:
			in.Pool = &c.Spec.WorkerPools[0]
		}
		t0, err := ParsePodTemplate(tmpl.Data[n.Spec.Role])
		if err != nil {
			t.Fatal(err)
		}
		p, err := Stamp(t0, in)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	pinned := func(p *corev1.Pod, optional bool) string {
		vol := volumeNamed(p.Spec.Volumes, CAPinsVolume)
		if vol == nil || vol.ConfigMap == nil || vol.ConfigMap.Name != CAPinsConfigMap("prod") || *vol.ConfigMap.Optional != optional ||
			len(vol.ConfigMap.Items) != 1 || vol.ConfigMap.Items[0].Key != CAPinsKey {
			return "volume"
		}
		agent := p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
		if m := mountNamed(agent.VolumeMounts, CAPinsVolume); m == nil || m.MountPath != caPinsDir || m.SubPath != "" || !m.ReadOnly {
			return "mount"
		}
		if envValue(agent.Env, "SB_CLUSTER_CA_PINS_FILE") != caPinsDir+"/"+CAPinsKey {
			return "env"
		}
		return ""
	}

	// A pinned control-only cell: its servers, server 0 too. Setup mounts
	// the file as well: a join by certificate checks the join port with it.
	ctl := bootstrapped(controlOnlyCluster())
	ctl.Spec.Security.ExternalCA = &v1.ExternalCASpec{IssuerRef: externalCACluster().Spec.Security.ExternalCA.IssuerRef,
		RolePins: &v1.RolePinsSpec{Orchestrator: []string{pinAerol}, DataPlane: []string{pinData}}}
	for _, boot := range []bool{true, false} {
		p := stamp(ctl, node("prod-server-0", v1.RoleServer, "", "z-a"), testNS, boot, false)
		if why := pinned(p, false); why != "" {
			t.Errorf("server (bootstrap %v): pins %s", boot, why)
		}
		setup := p.Spec.InitContainers[len(p.Spec.InitContainers)-1]
		if m := mountNamed(setup.VolumeMounts, CAPinsVolume); m == nil || m.MountPath != caPinsDir || !m.ReadOnly {
			t.Errorf("server (bootstrap %v): setup has no pins file", boot)
		}
	}
	// A maintenance pod runs no sandboxd and never waits on the file.
	if why := pinned(stamp(ctl, node("prod-server-1", v1.RoleServer, "", "z-b"), testNS, false, true), true); why != "" {
		t.Errorf("maintenance pod: pins %s", why)
	}
	// No pins, no file: an external-CA cell without them, and token mode.
	for name, c := range map[string]*v1.AerolCluster{"external CA": bootstrapped(externalCACluster()), "tokens": bootstrapped(testCluster())} {
		p := stamp(c, node("prod-gw-aaaaa", v1.RoleGateway, "", "z-a"), testNS, false, false)
		agent := p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
		if volumeNamed(p.Spec.Volumes, CAPinsVolume) != nil || envValue(agent.Env, "SB_CLUSTER_CA_PINS_FILE") != "" {
			t.Errorf("%s: a pins file with no pins", name)
		}
	}

	// A pinned remote cell: gateways and workers join the remote join
	// listener by certificate, from the setup's own environment.
	remote := bootstrapped(pinnedRemote())
	remote.Spec.Orchestrator.Remote.JoinURL = "https://join.cell-1.example:443/$(reboot)/"
	for _, tc := range []struct {
		n    *v1.AerolNode
		ns   string
		role string
	}{
		{node("prod-gw-aaaaa", v1.RoleGateway, "", "z-a"), testNS, "ingress"},
		{node("prod-general-aaaaa", v1.RoleWorker, "general", "z-a"), testWorkerNS, "worker"},
	} {
		p := stamp(remote, tc.n, tc.ns, false, false)
		if why := pinned(p, false); why != "" {
			t.Errorf("%s: pins %s", tc.n.Name, why)
		}
		setup := p.Spec.InitContainers[len(p.Spec.InitContainers)-1]
		if mountNamed(setup.VolumeMounts, CAPinsVolume) == nil || envValue(setup.Env, "SB_CLUSTER_CA_PINS_FILE") != caPinsDir+"/"+CAPinsKey {
			t.Errorf("%s: setup cannot read the pins file", tc.n.Name)
		}
		cmd := setup.Command[2]
		if !strings.Contains(cmd, `sandboxd join "$`+RemoteJoinURLEnv+`" --remote --by-certificate --role `+tc.role) || strings.Contains(cmd, "reboot") ||
			strings.Contains(cmd, "--from-operator") || strings.Contains(cmd, ServersService("prod")) {
			t.Errorf("%s: setup = %s", tc.n.Name, cmd)
		}
		if got := envValue(setup.Env, RemoteJoinURLEnv); got != "https://join.cell-1.example:443/$(reboot)" {
			t.Errorf("%s: %s = %q", tc.n.Name, RemoteJoinURLEnv, got)
		}
		agent := p.Spec.Containers[containerIndex(p.Spec.Containers, AgentContainer)]
		if envValue(agent.Env, RemoteJoinURLEnv) != "" || volumeNamed(p.Spec.Volumes, JoinIdentityVolume) != nil || envValue(setup.Env, JoinCAEnv) != "" {
			t.Errorf("%s: a join token's settings, or the join URL in the agent", tc.n.Name)
		}
		if envValue(agent.Env, "SB_CLUSTER_ORCHESTRATOR") != "remote" || envValue(agent.Env, "SB_CLUSTER_TLS_DIR") != TLSDir {
			t.Errorf("%s: not a remote external-CA node", tc.n.Name)
		}
	}
	// The lab's remote cell still joins with a token from the operator.
	p := stamp(bootstrapped(remoteCluster()), node("prod-gw-aaaaa", v1.RoleGateway, "", "z-a"), testNS, false, false)
	setup := p.Spec.InitContainers[len(p.Spec.InitContainers)-1]
	if cmd := setup.Command[2]; !strings.Contains(cmd, "--from-operator") || envValue(setup.Env, RemoteJoinURLEnv) != "" {
		t.Errorf("lab remote: setup = %s", cmd)
	}
}
