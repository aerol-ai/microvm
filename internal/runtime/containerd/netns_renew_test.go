package containerd

import (
	"context"
	"errors"
	"strings"
	"testing"

	cntr "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/oci"
	specs "github.com/opencontainers/runtime-spec/specs-go"
)

// renewingNetns is the pool's handoff with Renew (netns.RuntimeHandoff).
type renewingNetns struct {
	harnessNetns
	path, ip string
	renewed  bool
	err      error
	owners   []string
	clears   []bool // whether each call carried a rule clear
}

func (r *renewingNetns) Renew(_ context.Context, sandboxID string, clear func(string)) (string, string, bool, error) {
	r.owners = append(r.owners, sandboxID)
	r.clears = append(r.clears, clear != nil)
	return r.path, r.ip, r.renewed, r.err
}

func pinnedSpec(path string) *oci.Spec {
	return &oci.Spec{Linux: &specs.Linux{Namespaces: []specs.LinuxNamespace{{Type: specs.NetworkNamespace, Path: path}}}}
}

// stoppedPinned is a stopped sandbox container whose spec joins the pool
// slot at /run/netns/sb-run, recorded at 10.88.0.9.
func stoppedPinned(t *testing.T, n NetnsHandoff) (*Driver, *fakeContainer) {
	t.Helper()
	stubToolboxProbe(t)
	tr := newFakeTransport()
	c := &fakeContainer{id: "sb-run", task: &fakeTask{status: cntr.Stopped}, specOverride: pinnedSpec("/run/netns/sb-run"),
		labels: map[string]string{sandboxIDLabelKey: "sb-run", containerIPLabelKey: "10.88.0.9"}}
	tr.containers["sb-run"] = c
	d := newTestDriver(t)
	d.SetClient(NewTestClient("aerolvm", tr))
	d.SetNetnsHandoff(n)
	return d, c
}

// TestStartRebuildsAGoneNetns: the start of a sandbox made before a restart
// has its slot's namespace built again before the task is made, reports the
// new address (a gVisor task shows none, so the start's answer is the
// slot's) and records it on the container.
func TestStartRebuildsAGoneNetns(t *testing.T) {
	n := &renewingNetns{path: "/run/netns/sb-run", ip: "10.88.0.44", renewed: true}
	d, c := stoppedPinned(t, n)
	containerIPv4FromTaskFn = func(context.Context, cntr.Task) (string, error) {
		return "", errors.New("gvisor: no address on the task")
	}
	state, err := d.Start(context.Background(), "sb-run")
	if err != nil {
		t.Fatal(err)
	}
	if state.ContainerIP != "10.88.0.44" {
		t.Fatalf("ContainerIP = %q, want the rebuilt slot's 10.88.0.44", state.ContainerIP)
	}
	if c.labels[containerIPLabelKey] != "10.88.0.44" {
		t.Fatalf("address label = %q", c.labels[containerIPLabelKey])
	}
	if len(n.owners) != 1 || n.owners[0] != "sb-run" || !n.clears[0] {
		t.Fatalf("Renew calls = %v clears=%v, want one for sb-run with the rule clear", n.owners, n.clears)
	}
}

// A failed rebuild fails the start before any task is made; the sandbox is
// still stopped and a retry can start it.
func TestStartFailsWhenTheNetnsCannotBeRebuilt(t *testing.T) {
	n := &renewingNetns{err: errors.New("cni add boom")}
	d, c := stoppedPinned(t, n)
	c.newTaskErr = errors.New("a task was made")
	_, err := d.Start(context.Background(), "sb-run")
	if err == nil || !strings.Contains(err.Error(), "rebuild the sandbox's network namespace") {
		t.Fatalf("Start err = %v", err)
	}
}

func TestRenewNetns(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		n         *renewingNetns
		spec      *oci.Spec
		labels    map[string]string
		id        string
		labelsErr error
		setErr    error
		wantHint  string
		wantErr   string
		wantOwner string // "" when Renew must not be asked
		wantLabel string
	}{
		{name: "live: nothing to report", n: &renewingNetns{path: "/run/netns/sb-run", ip: "10.88.0.9"},
			wantOwner: "sb-run", wantLabel: "10.88.0.9"},
		{name: "an earlier renew whose label write failed: the label follows the slot",
			n: &renewingNetns{path: "/run/netns/sb-run", ip: "10.88.0.44"}, wantOwner: "sb-run", wantLabel: "10.88.0.44"},
		{name: "renewed", n: &renewingNetns{path: "/run/netns/sb-run", ip: "10.88.0.44", renewed: true},
			wantHint: "10.88.0.44", wantOwner: "sb-run", wantLabel: "10.88.0.44"},
		{name: "renewed at another path", n: &renewingNetns{path: "/run/netns/other", ip: "10.88.0.44", renewed: true},
			wantErr: "but its container joins", wantOwner: "sb-run", wantLabel: "10.88.0.9"},
		{name: "a warm-adopted container: the slot is its sandbox's", id: "park-1",
			labels: map[string]string{sandboxIDLabelKey: "sb-real", containerIPLabelKey: "10.88.0.9"},
			n:      &renewingNetns{path: "/run/netns/sb-run", ip: "10.88.0.9"}, wantOwner: "sb-real", wantLabel: "10.88.0.9"},
		{name: "no sandbox label: the container's own id", id: "sb-old", labels: map[string]string{},
			n: &renewingNetns{}, wantOwner: "sb-old"},
		{name: "a container made before the pool: no pinned namespace", spec: &oci.Spec{},
			n: &renewingNetns{}, wantLabel: "10.88.0.9"},
		{name: "labels unreadable", labelsErr: errors.New("boom"), n: &renewingNetns{}, wantErr: "load container labels",
			wantLabel: "10.88.0.9"},
		{name: "the label write fails", setErr: errors.New("boom"),
			n:       &renewingNetns{path: "/run/netns/sb-run", ip: "10.88.0.44", renewed: true},
			wantErr: "record the sandbox's address", wantOwner: "sb-run", wantLabel: "10.88.0.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := tc.id
			if id == "" {
				id = "sb-run"
			}
			labels := tc.labels
			if labels == nil {
				labels = map[string]string{sandboxIDLabelKey: "sb-run", containerIPLabelKey: "10.88.0.9"}
			}
			spec := tc.spec
			if spec == nil {
				spec = pinnedSpec("/run/netns/sb-run")
			}
			c := &fakeContainer{id: id, labels: labels, labelsErr: tc.labelsErr, setLabelsErr: tc.setErr}
			d := newTestDriver(t)
			d.SetNetnsHandoff(tc.n)
			hint, err := d.renewNetns(ctx, c, spec)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
			} else if err != nil || hint != tc.wantHint {
				t.Fatalf("renewNetns = %q, %v; want %q", hint, err, tc.wantHint)
			}
			switch {
			case tc.wantOwner == "" && len(tc.n.owners) != 0:
				t.Fatalf("Renew asked for %v", tc.n.owners)
			case tc.wantOwner != "" && (len(tc.n.owners) != 1 || tc.n.owners[0] != tc.wantOwner):
				t.Fatalf("Renew asked for %v, want %s", tc.n.owners, tc.wantOwner)
			}
			if c.labels[containerIPLabelKey] != tc.wantLabel {
				t.Fatalf("address label = %q, want %q", c.labels[containerIPLabelKey], tc.wantLabel)
			}
		})
	}
}

// In privilege mode split the slot's release clears the address's rules,
// so the rebuild carries no clear; a pool without Renew is not asked.
func TestRenewNetnsModes(t *testing.T) {
	ctx := context.Background()
	c := &fakeContainer{id: "sb-run", labels: map[string]string{sandboxIDLabelKey: "sb-run"}}
	d := newTestDriver(t)
	n := &renewingNetns{path: "/run/netns/sb-run", ip: "10.88.0.44", renewed: true}
	d.SetNetnsHandoff(n)
	d.networkRules = &splitFirewall{}
	if _, err := d.renewNetns(ctx, c, pinnedSpec("/run/netns/sb-run")); err != nil {
		t.Fatal(err)
	}
	if len(n.clears) != 1 || n.clears[0] {
		t.Fatalf("clears = %v, want one call with no clear", n.clears)
	}
	d.SetNetnsHandoff(&harnessNetns{})
	if hint, err := d.renewNetns(ctx, c, pinnedSpec("/run/netns/sb-run")); hint != "" || err != nil {
		t.Fatalf("a pool without Renew: %q %v", hint, err)
	}
}
