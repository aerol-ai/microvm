package kubepod

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// policyKey is the key the AWS VPC CNI's network policy agent keeps a
// pod's policy state under (GetPodIdentifier in aws-network-policy-agent,
// the namespace aside): the pod's name without its last "-" part. Pods of
// one key get every policy that selects any of them.
func policyKey(name string) string {
	if i := strings.LastIndex(name, "-"); i >= 0 {
		return name[:i]
	}
	return name
}

// hashed is the hashed form of id, worked out here rather than by the
// code under test.
func hashed(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "sb-h-" + hex.EncodeToString(sum[:16])
}

// legacyPodOf is podOf under the name a release before podNameSuffix gave
// the pod.
func legacyPodOf(worker, id string) *Pod {
	p := podOf(worker, id)
	p.Metadata.Name = legacyPodName(id)
	return p
}

// keepLegacySpec keeps id's spec under its earlier name, as an earlier
// release's create did (no hostname: the kubelet took the name).
func keepLegacySpec(t *testing.T, d *Driver, req models.CreateSandboxRequest, id string) {
	t.Helper()
	p, err := d.renderPod(req, id)
	if err != nil {
		t.Fatal(err)
	}
	p.Metadata.Name = legacyPodName(id)
	p.Spec.Hostname = ""
	if err := d.specs.put(p); err != nil {
		t.Fatal(err)
	}
}

// fencedPod marks p as fenced: its sandbox container enforces a lease.
func fencedPod(p *Pod) *Pod {
	p.Spec.Containers = []Container{{Name: sandboxContainer, Env: []EnvVar{{Name: podtrust.LeaseEnv, Value: "15000"}}}}
	return p
}

// Every name the driver gives a pod in the sandbox namespace has a part
// before its last "-" that no other sandbox or pool slot has, so the AWS
// network policy agent gives each pod its own policy state. The name is a
// DNS label, and the hostname is what the pod's name was before the
// suffix: the sandbox ID, so what a sandbox sees has not changed.
func TestPodNamesKeyApart(t *testing.T) {
	a61 := strings.Repeat("a", 61)
	a62 := strings.Repeat("a", 62)
	a63 := strings.Repeat("a", 63)
	long := "sb-" + strings.Repeat("0123456789", 12) + "abcde" // 128 characters, ValidateID's most
	cases := []struct {
		name     string
		id, slot string // one of the two
		want     string // the pod's name
		host     string // its hostname
	}{
		{"generated ID", "sb-0011223344556677", "", "sb-0011223344556677-0", "sb-0011223344556677"},
		{"another generated ID", "sb-8899aabbccddeeff", "", "sb-8899aabbccddeeff-0", "sb-8899aabbccddeeff"},
		{"an ID", "a", "", "a-0", "a"},
		{"that ID with -0: its own key", "a-0", "", "a-0-0", "a-0"},
		{"61 characters: the longest kept whole", a61, "", a61 + "-0", a61},
		{"62 characters: hashed, hostname still the ID", a62, "", hashed(a62) + "-0", a62},
		{"63 characters: hashed, hostname still the ID", a63, "", hashed(a63) + "-0", a63},
		{"128 characters: hashed", long, "", hashed(long) + "-0", hashed(long)},
		{"upper case: hashed", "SB-0011223344556677", "", hashed("SB-0011223344556677") + "-0", hashed("SB-0011223344556677")},
		{"underscore: hashed", "sb_0011223344556677", "", hashed("sb_0011223344556677") + "-0", hashed("sb_0011223344556677")},
		{"pool slot", "", "park-0011223344556677", "aerolvm-park-0011223344556677-0", "aerolvm-park-0011223344556677"},
		{"another pool slot", "", "park-8899aabbccddeeff", "aerolvm-park-8899aabbccddeeff-0", "aerolvm-park-8899aabbccddeeff"},
	}
	d := newTestDriver(t, newFakeAPI(t), nil)
	keys := map[string]string{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := podName(tc.id)
			if tc.slot != "" {
				got = parkName(tc.slot)
			}
			if got != tc.want {
				t.Fatalf("name = %q, want %q", got, tc.want)
			}
			if len(got) > 63 || !dnsLabel.MatchString(got) || !isPodName(got) {
				t.Fatalf("name %q (%d characters) is not a DNS label", got, len(got))
			}
			if !strings.HasSuffix(got, podNameSuffix) {
				t.Fatalf("name %q does not end in %q", got, podNameSuffix)
			}
			key := policyKey(got)
			if other, taken := keys[key]; taken {
				t.Fatalf("name %q shares the policy key %q with %s", got, key, other)
			}
			keys[key] = tc.name
			if tc.id != "" {
				if isParkName(got) {
					t.Fatalf("sandbox %q has a pool pod's name %q", tc.id, got)
				}
				if legacyPodName(tc.id) != tc.host || legacyPodName(tc.id) == got {
					t.Fatalf("earlier name = %q, want %q (the hostname), not the name", legacyPodName(tc.id), tc.host)
				}
			}
			p, err := d.render(testReq, tc.id, got)
			if err != nil {
				t.Fatal(err)
			}
			if p.Spec.Hostname != tc.host || len(tc.host) > 63 || !dnsLabel.MatchString(tc.host) {
				t.Fatalf("hostname = %q, want %q (a DNS label)", p.Spec.Hostname, tc.host)
			}
		})
	}
	// Why: before the suffix, every generated ID's pod shared one key.
	if a, b := policyKey(legacyPodName(cases[0].id)), policyKey(legacyPodName(cases[1].id)); a != b || a != "sb" {
		t.Fatalf("earlier names keyed as %q and %q; this test's reason is gone", a, b)
	}
	// A pod an earlier release named keeps its name as its hostname.
	if p, err := d.render(testReq, testID, legacyPodName(testID)); err != nil || p.Spec.Hostname != testID {
		t.Fatalf("an earlier name's hostname = %v, %v", p, err)
	}
	if p, err := d.render(testReq, "", parkNamePrefix+"0011223344556677"); err != nil || p.Spec.Hostname != parkNamePrefix+"0011223344556677" {
		t.Fatalf("an earlier pool pod's hostname = %v, %v", p, err)
	}
}

// Pod mode refuses the IDs whose pod name would share a policy key with
// other sandboxes' pods: "sb" (every generated ID's earlier pod), "sb-h"
// (every hashed name) and the hashed names' own form. Before any call.
// Near misses, and every ID a public path mints, are not refused.
func TestReservedPodIDs(t *testing.T) {
	reserved := []string{"sb", "sb-h", "sb-h-", "sb-h-0", "sb-h-00112233445566778899aabbccddeeff"}
	allowed := []string{testID, "sb-8899aabbccddeeff", "sb-0", "sb-hx", "sb-h0", "sbh", "SB", "SB-H-1", "a-sb-h-1", "sb-"}
	for _, id := range reserved {
		if !reservedPodID(id) {
			t.Errorf("reservedPodID(%q) = false", id)
		}
		// Its key is one other sandboxes' pods have, or its name a hashed one.
		if k := policyKey(podName(id)); k != "sb" && k != "sb-h" && !strings.HasPrefix(podName(id), hashedNamePrefix) {
			t.Errorf("%q: key %q; this test's reason is gone", id, k)
		}
		f := newFakeAPI(t)
		d := newTestDriver(t, f, nil)
		if _, err := d.Create(context.Background(), testReq, id, "tok", nil); !errors.Is(err, ErrReservedPodID) || !strings.Contains(err.Error(), id) {
			t.Errorf("Create(%q) = %v, want ErrReservedPodID", id, err)
		}
		if n := f.count(""); n != 0 {
			t.Errorf("Create(%q) made %d calls", id, n)
		}
	}
	for _, id := range allowed {
		if reservedPodID(id) {
			t.Errorf("reservedPodID(%q) = true", id)
		}
	}
	// Every generated and keyed ID ("sb-" and 16 hex: "h" is no hex digit).
	for i := 0; i < 256; i++ {
		var b [8]byte
		b[0], b[7] = byte(i), byte(255-i)
		if id := "sb-" + hex.EncodeToString(b[:]); !models.IsGeneratedSandboxID(id) || reservedPodID(id) {
			t.Fatalf("generated-shape ID %q is reserved (or not generated-shape)", id)
		}
	}
}

// podFor reads a container_id as the pod name it is, whichever release
// made it, and only a ref that cannot be a pod name as an ID.
func TestPodForReadsTheNameItIsGiven(t *testing.T) {
	d := newTestDriver(t, newFakeAPI(t), nil)
	d.claimed["sb-claimed"] = parkNamePrefix + "0011223344556677-0"
	for ref, want := range map[string]string{
		testPod:                   testPod,
		testID:                    testID, // an earlier release's pod name: never read as "add -0"
		" " + testPod + " ":       testPod,
		parkNamePrefix + "aa-0":   parkNamePrefix + "aa-0",
		parkNamePrefix + "aa":     parkNamePrefix + "aa",
		"sb-claimed":              parkNamePrefix + "0011223344556677-0",
		"SB-Upper":                hashed("SB-Upper") + "-0",
		hashed("SB-Upper"):        hashed("SB-Upper"), // an earlier release's hashed name
		strings.Repeat("a", 64):   hashed(strings.Repeat("a", 64)) + "-0",
		hashed("SB-Upper") + "-0": hashed("SB-Upper") + "-0",
	} {
		if got := d.podFor(ref); got != want {
			t.Errorf("podFor(%q) = %q, want %q", ref, got, want)
		}
	}
}

// The fence across the upgrade: a create makes its pod only once no pod of
// the sandbox is left under the name an earlier release gave it, on this
// worker or any other, exactly as for a pod at its own name. So an
// earlier pod and a new one of the same sandbox never both run.
func TestCreateMeetsAnEarlierReleasesPod(t *testing.T) {
	const lease = 15 * time.Second
	now := time.Now()
	stopping := func(p *Pod) *Pod { p.Metadata.DeletionTimestamp = &now; return p }
	cases := []struct {
		name     string
		old      *Pod
		req      models.CreateSandboxRequest
		seenAgo  time.Duration
		want     error
		text     string
		deletes  []int64
		wantGone bool
	}{
		{"this worker's live pod, spec lost: a leftover", legacyPodOf("worker-0", testID), testReq, 0, dockerpkg.ErrSandboxContainerExists, "already exists", nil, false},
		{"another worker's pod, no takeover", legacyPodOf("worker-7", testID), testReq, 0, ErrOldPodPresent, "belongs to worker", nil, false},
		{"this worker's pod still stopping", stopping(legacyPodOf("worker-0", testID)), testReq, 0, ErrOldPodPresent, "still stopping", nil, false},
		{"takeover: another worker's pod is asked to stop", fencedPod(legacyPodOf("worker-7", testID)), fencedReq(), 0, ErrOldPodPresent, "asked to stop", []int64{10}, false},
		{"takeover: stopping, lease not surely over", stopping(fencedPod(legacyPodOf("worker-7", testID))), fencedReq(), lease, ErrOldPodPresent, "removed by force once", nil, false},
		{"takeover: stopping, twice its lease since first met", stopping(fencedPod(legacyPodOf("worker-7", testID))), fencedReq(), 2 * lease, ErrOldPodPresent, "removed by force", []int64{0}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.setGoneAfter(-1)
			f.setKubelet(runningKubelet)
			wl := &workerLease{}
			wl.set(time.Now().Add(lease), true)
			d := newTestDriver(t, f, func(c *Config) { c.Lease = lease; c.LeaseEnd = wl.get })
			f.put(tc.old)
			old := legacyPodName(testID)
			if tc.seenAgo > 0 {
				d.takeovers[old] = takeover{uid: f.get(testNS, old).Metadata.UID, seen: time.Now().Add(-tc.seenAgo), touched: time.Now()}
			}
			_, err := d.Create(context.Background(), tc.req, testID, "tok", nil)
			if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Create = %v, want %v with %q", err, tc.want, tc.text)
			}
			if n := f.count("POST "); n != 0 || f.get(testNS, testPod) != nil {
				t.Fatalf("a pod was made (%d creates) while the earlier one was there", n)
			}
			if hasSpec(d, testID) {
				t.Fatal("a create that made no pod kept a spec")
			}
			var graces []int64
			for _, dc := range f.deleteCalls() {
				if dc.name != old || dc.uid != tc.old.Metadata.UID {
					t.Fatalf("a delete not of the earlier pod by its UID: %+v", dc)
				}
				graces = append(graces, dc.grace)
			}
			if fmt.Sprint(graces) != fmt.Sprint(tc.deletes) {
				t.Fatalf("deletes with graces %v, want %v", graces, tc.deletes)
			}
			if gone := f.get(testNS, old) == nil; gone != tc.wantGone {
				t.Fatalf("earlier pod gone = %v, want %v", gone, tc.wantGone)
			}
		})
	}

	t.Run("once the earlier pod is gone, the create makes the new one", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(runningKubelet)
		wl := &workerLease{}
		wl.set(time.Now().Add(lease), true)
		d := newTestDriver(t, f, func(c *Config) { c.Lease = lease; c.LeaseEnd = wl.get })
		f.put(fencedPod(legacyPodOf("worker-7", testID)))
		if _, err := d.Create(context.Background(), fencedReq(), testID, "tok", nil); !errors.Is(err, ErrOldPodPresent) {
			t.Fatalf("first try = %v", err)
		}
		// The stop the takeover asked for has landed (goneAfter 0).
		if f.get(testNS, testID) != nil || f.get(testNS, testPod) != nil {
			t.Fatal("both names, or the earlier one, still hold a pod")
		}
		st, err := d.Create(context.Background(), fencedReq(), testID, "tok", nil)
		if err != nil || st.ContainerID != testPod {
			t.Fatalf("next try = %+v, %v", st, err)
		}
		if _, ok := d.takeovers[testID]; ok {
			t.Fatal("the takeover of the earlier name is still remembered")
		}
	})
	t.Run("another sandbox's pod under the earlier name is not in the way", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(runningKubelet)
		d := newTestDriver(t, f, nil)
		// "a-0" was sandbox "a-0"'s pod name; now it is sandbox "a"'s.
		if _, err := d.Create(context.Background(), testReq, "a", "tok", nil); err != nil {
			t.Fatal(err)
		}
		st, err := d.Create(context.Background(), testReq, "a-0", "tok", nil)
		if err != nil || st.ContainerID != "a-0-0" || st.SandboxID != "a-0" {
			t.Fatalf("Create a-0 = %+v, %v", st, err)
		}
		if p := f.get(testNS, "a-0"); p == nil || p.Metadata.Annotations[AnnotationSandboxID] != "a" || len(f.deleteCalls()) != 0 {
			t.Fatalf("sandbox a's pod was touched: %+v, deletes %v", p, f.deleteCalls())
		}
	})
	t.Run("a read of the earlier name that fails fails the create", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setFail("GET /api/v1/namespaces/"+testNS+"/pods/"+testID+"$", 500, false)
		d := newTestDriver(t, f, nil)
		_, err := d.Create(context.Background(), testReq, testID, "tok", nil)
		if err == nil || !strings.Contains(err.Error(), "earlier name") || f.count("POST ") != 0 || hasSpec(d, testID) {
			t.Fatalf("Create = %v (creates %d, spec kept %v)", err, f.count("POST "), hasSpec(d, testID))
		}
	})
	t.Run("the leftover is found and removed, then the create goes through", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(runningKubelet)
		d := newTestDriver(t, f, nil)
		f.put(legacyPodOf("worker-0", testID))
		if _, err := d.Create(context.Background(), testReq, testID, "tok", nil); !errors.Is(err, dockerpkg.ErrSandboxContainerExists) {
			t.Fatalf("first try = %v", err)
		}
		// What the service's removeLeftoverInstance does.
		st, err := d.Inspect(context.Background(), testID)
		if err != nil || st.ContainerID != testID || st.SandboxID != testID {
			t.Fatalf("Inspect by ID = %+v, %v", st, err)
		}
		if err := d.Destroy(context.Background(), &models.Sandbox{ID: testID, ContainerID: st.ContainerID}); err != nil {
			t.Fatal(err)
		}
		if f.get(testNS, testID) != nil {
			t.Fatal("the leftover is still there")
		}
		if st, err := d.Create(context.Background(), testReq, testID, "tok", nil); err != nil || st.ContainerID != testPod {
			t.Fatalf("retry = %+v, %v", st, err)
		}
	})
}

// A kept spec under either name is a sandbox this worker made: the create
// is refused with no call, so a warm claim cannot give it a second pod. A
// kept spec of another sandbox is that sandbox's.
func TestCreateRefusesASandboxKeptUnderEitherName(t *testing.T) {
	cases := []struct {
		name string
		keep func(t *testing.T, d *Driver)
		id   string
		want error
		text string
	}{
		{"kept under the earlier name", func(t *testing.T, d *Driver) { keepLegacySpec(t, d, testReq, testID) }, testID, dockerpkg.ErrSandboxContainerExists, testID},
		{"kept under its name", func(t *testing.T, d *Driver) { keepSpec(t, d, testID) }, testID, dockerpkg.ErrSandboxContainerExists, testPod},
		{"its earlier name's spec cannot be read", func(t *testing.T, d *Driver) {
			if err := os.WriteFile(d.specs.path(testID), []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, testID, dockerpkg.ErrSandboxContainerExists, testID},
		{"its name held by another sandbox's kept spec", func(t *testing.T, d *Driver) {
			// Sandbox "a-0" of an earlier release kept "a-0", sandbox "a"'s name now.
			keepLegacySpec(t, d, testReq, "a-0")
		}, "a", nil, "held by sandbox"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			d := newTestDriver(t, f, nil)
			tc.keep(t, d)
			_, err := d.Create(context.Background(), testReq, tc.id, "tok", nil)
			if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) || (tc.want == nil && errors.Is(err, dockerpkg.ErrSandboxContainerExists)) || !strings.Contains(err.Error(), tc.text) {
				t.Fatalf("Create = %v, want %v with %q", err, tc.want, tc.text)
			}
			if n := f.count(""); n != 0 {
				t.Fatalf("a refused create made %d calls", n)
			}
		})
	}
	t.Run("another sandbox's spec under the earlier name is not in the way", func(t *testing.T) {
		f := newFakeAPI(t)
		f.setKubelet(runningKubelet)
		d := newTestDriver(t, f, nil)
		keepSpec(t, d, "a") // sandbox "a"'s spec, "a-0": sandbox "a-0"'s earlier name
		if st, err := d.Create(context.Background(), testReq, "a-0", "tok", nil); err != nil || st.ContainerID != "a-0-0" {
			t.Fatalf("Create a-0 = %+v, %v", st, err)
		}
	})
}

// A start that makes a fenced pod again reads the sandbox's other name
// too: a pod of the sandbox there, anyone's, stops it, as one at its own
// name does. An unfenced start reads nothing more.
func TestStartMeetsThePodUnderItsOtherName(t *testing.T) {
	const lease = 15 * time.Second
	cases := []struct {
		name   string
		legacy bool // the sandbox's own name is the earlier one
		other  *Pod
		lease  time.Duration
		want   string // "" = the start goes through
		reads  int    // reads of the other name
	}{
		{"new name, earlier pod on another worker", false, legacyPodOf("worker-7", testID), lease, "still has pod " + testID, 1},
		{"earlier name, new pod on another worker", true, podOf("worker-7", testID), lease, "still has pod " + testPod, 1},
		{"new name, nothing under the earlier one", false, nil, lease, "", 1},
		{"new name, another sandbox's pod under the earlier one", false, func() *Pod {
			p := legacyPodOf("worker-7", testID)
			p.Metadata.Annotations[AnnotationSandboxID] = "sb-other"
			return p
		}(), lease, "", 1},
		{"unfenced: the other name is not read", false, legacyPodOf("worker-7", testID), 0, "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			f.setKubelet(runningKubelet)
			wl := &workerLease{}
			wl.set(time.Now().Add(lease), true)
			d := newTestDriver(t, f, func(c *Config) {
				c.Lease = tc.lease
				if tc.lease > 0 {
					c.LeaseEnd = wl.get
				}
			})
			ref, other := testPod, testID
			if tc.legacy {
				ref, other = testID, testPod
				keepLegacySpec(t, d, fencedReq(), testID)
			} else {
				p, err := d.renderPod(fencedReq(), testID)
				if err != nil {
					t.Fatal(err)
				}
				if err := d.specs.put(p); err != nil {
					t.Fatal(err)
				}
			}
			if tc.other != nil {
				f.put(tc.other)
			}
			_, err := d.Start(context.Background(), ref)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("Start = %v", err)
			case tc.want != "" && (!errors.Is(err, ErrOldPodPresent) || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("Start = %v, want ErrOldPodPresent with %q", err, tc.want)
			case tc.want != "" && (f.count("POST ") != 0 || f.get(testNS, ref) != nil):
				t.Fatal("a pod was made while the other name held one")
			case tc.want == "" && f.get(testNS, ref) == nil:
				t.Fatalf("no pod under %s", ref)
			}
			if n := f.count("GET /api/v1/namespaces/" + testNS + "/pods/" + other + "$"); n != tc.reads {
				t.Fatalf("reads of %s = %d, want %d", other, n, tc.reads)
			}
			if len(f.deleteCalls()) != 0 {
				t.Fatal("a start deleted a pod under the other name")
			}
		})
	}
	t.Run("a read that fails fails the start", func(t *testing.T) {
		f := newFakeAPI(t)
		wl := &workerLease{}
		wl.set(time.Now().Add(lease), true)
		d := newTestDriver(t, f, func(c *Config) { c.Lease = lease; c.LeaseEnd = wl.get })
		p, _ := d.renderPod(fencedReq(), testID)
		_ = d.specs.put(p)
		f.setFail("GET /api/v1/namespaces/"+testNS+"/pods/"+testID+"$", 500, false)
		if _, err := d.Start(context.Background(), testPod); err == nil || !strings.Contains(err.Error(), "other name") || f.count("POST ") != 0 {
			t.Fatalf("Start = %v", err)
		}
	})
}

// Every path finds a pod an earlier release made, under its earlier name:
// the sandbox's container_id names it, and a caller with the ID alone
// finds it too.
func TestEarlierReleasesPodIsFoundOnEveryPath(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, edit func(*Config)) (*fakeAPI, *Driver) {
		f := newFakeAPI(t)
		f.setKubelet(runningKubelet)
		return f, newTestDriver(t, f, edit)
	}
	t.Run("inspect by container_id", func(t *testing.T) {
		f, d := setup(t, nil)
		f.put(legacyPodOf("worker-0", testID))
		st, err := d.Inspect(ctx, testID)
		if err != nil || st.Status != models.SandboxStatusStarted || st.ContainerID != testID || st.SandboxID != testID {
			t.Fatalf("Inspect = %+v, %v", st, err)
		}
	})
	t.Run("inspect by ID finds the new pod", func(t *testing.T) {
		f, d := setup(t, nil)
		f.put(podOf("worker-0", testID))
		st, err := d.Inspect(ctx, testID)
		if err != nil || st.ContainerID != testPod || st.SandboxID != testID {
			t.Fatalf("Inspect = %+v, %v", st, err)
		}
	})
	t.Run("inspect by ID finds a stopped sandbox's kept spec", func(t *testing.T) {
		_, d := setup(t, nil)
		keepSpec(t, d, testID)
		st, err := d.Inspect(ctx, testID)
		if err != nil || st.Status != models.SandboxStatusStopped || st.ContainerID != testPod {
			t.Fatalf("Inspect = %+v, %v", st, err)
		}
	})
	t.Run("inspect by a hashed ID finds the earlier hashed pod", func(t *testing.T) {
		f, d := setup(t, nil)
		f.put(legacyPodOf("worker-0", "SB-Upper"))
		st, err := d.Inspect(ctx, "SB-Upper")
		if err != nil || st.ContainerID != hashed("SB-Upper") || st.SandboxID != "SB-Upper" {
			t.Fatalf("Inspect = %+v, %v", st, err)
		}
	})
	t.Run("inspect by ID never answers with another sandbox's pod or spec", func(t *testing.T) {
		f, d := setup(t, nil)
		// "b-0" is sandbox "b"'s name now, and sandbox "b-0"'s earlier name:
		// here it is sandbox "b-0"'s, from an earlier release.
		f.put(legacyPodOf("worker-0", "b-0"))
		keepLegacySpec(t, d, testReq, "c-0")
		for _, ref := range []string{"b", "c"} {
			if st, err := d.Inspect(ctx, ref); !sbruntime.InstanceGone(st, err) {
				t.Fatalf("Inspect(%s) = %+v, %v; want gone", ref, st, err)
			}
		}
	})
	t.Run("inspect: a read that fails under the ID's name is unknown, not gone", func(t *testing.T) {
		f, d := setup(t, nil)
		f.setFail("GET /api/v1/namespaces/"+testNS+"/pods/"+testPod, 500, false)
		if st, err := d.Inspect(ctx, testID); err == nil || sbruntime.InstanceGone(st, err) {
			t.Fatalf("Inspect = %+v, %v; want an error that is not gone", st, err)
		}
	})
	t.Run("stop by container_id", func(t *testing.T) {
		f, d := setup(t, nil)
		f.put(legacyPodOf("worker-0", testID))
		keepLegacySpec(t, d, testReq, testID)
		if err := d.Stop(ctx, testID); err != nil || f.get(testNS, testID) != nil {
			t.Fatalf("Stop = %v; pod left: %v", err, f.get(testNS, testID) != nil)
		}
	})
	t.Run("start keeps the earlier name and its hostname", func(t *testing.T) {
		f, d := setup(t, nil)
		keepLegacySpec(t, d, testReq, testID)
		st, err := d.Start(ctx, testID)
		if err != nil || st.ContainerID != testID {
			t.Fatalf("Start = %+v, %v", st, err)
		}
		p := f.get(testNS, testID)
		if p == nil || p.Spec.Hostname != testID || f.get(testNS, testPod) != nil {
			t.Fatalf("started pod %+v; a pod under the new name too: %v", p, f.get(testNS, testPod) != nil)
		}
	})
	t.Run("destroy by container_id", func(t *testing.T) {
		f, d := setup(t, nil)
		f.put(legacyPodOf("worker-0", testID))
		keepLegacySpec(t, d, testReq, testID)
		if err := d.Destroy(ctx, &models.Sandbox{ID: testID, ContainerID: testID}); err != nil {
			t.Fatal(err)
		}
		if f.get(testNS, testID) != nil {
			t.Fatal("the pod is still there")
		}
		if kept, _ := d.specs.has(testID); kept {
			t.Fatal("the spec is still kept")
		}
	})
	t.Run("destroy by ID alone removes the pod under either name", func(t *testing.T) {
		// A hashed ID too: neither of its names is the ID, so each must be
		// looked up by itself.
		for _, id := range []string{testID, "SB-Upper"} {
			f, d := setup(t, nil)
			f.put(podOf("worker-0", id))
			f.put(legacyPodOf("worker-0", id))
			keepSpec(t, d, id)
			keepLegacySpec(t, d, testReq, id)
			if err := d.Destroy(ctx, &models.Sandbox{ID: id}); err != nil {
				t.Fatal(err)
			}
			for _, n := range []string{legacyPodName(id), podName(id)} {
				if f.get(testNS, n) != nil {
					t.Fatalf("%s: pod %s is still there", id, n)
				}
				if kept, _ := d.specs.has(n); kept {
					t.Fatalf("%s: spec %s is still kept", id, n)
				}
			}
		}
	})
	t.Run("destroy of an ID ending in -0 leaves the sandbox that holds its earlier name", func(t *testing.T) {
		f, d := setup(t, nil)
		// Sandbox "a": pod and spec "a-0". Sandbox "a-0": pod "a-0-0", its
		// container_id. "a-0" is sandbox "a-0"'s earlier name.
		for _, id := range []string{"a", "a-0"} {
			if _, err := d.Create(ctx, testReq, id, "tok", nil); err != nil {
				t.Fatal(err)
			}
		}
		d.links["a-0"] = &podLink{uid: f.get(testNS, "a-0").Metadata.UID, client: &http.Client{}}
		if err := d.Destroy(ctx, &models.Sandbox{ID: "a-0", ContainerID: "a-0-0"}); err != nil {
			t.Fatal(err)
		}
		if f.get(testNS, "a-0-0") != nil {
			t.Fatal("sandbox a-0's pod is still there")
		}
		if kept, _ := d.specs.has("a-0-0"); kept {
			t.Fatal("sandbox a-0's spec is still kept")
		}
		if p := f.get(testNS, "a-0"); p == nil || p.Metadata.Annotations[AnnotationSandboxID] != "a" {
			t.Fatal("sandbox a's pod was removed")
		}
		if kept, _ := d.specs.has("a-0"); !kept {
			t.Fatal("sandbox a's spec was forgotten")
		}
		if _, ok := d.links["a-0"]; !ok {
			t.Fatal("sandbox a's link was dropped")
		}
		// Stopped, sandbox "a" has its spec alone: still left.
		if err := d.Stop(ctx, "a-0"); err != nil {
			t.Fatal(err)
		}
		if err := d.Destroy(ctx, &models.Sandbox{ID: "a-0", ContainerID: "a-0-0"}); err != nil {
			t.Fatal(err)
		}
		if kept, _ := d.specs.has("a-0"); !kept {
			t.Fatal("stopped sandbox a's spec was forgotten")
		}
	})
	t.Run("a leftover's stub leaves the sandbox whose name its ID is", func(t *testing.T) {
		f, d := setup(t, nil)
		// Sandbox "a": pod and spec "a-0". Sandbox "a-0": a leftover "a-0-0".
		if _, err := d.Create(ctx, testReq, "a", "tok", nil); err != nil {
			t.Fatal(err)
		}
		f.put(podOf("worker-0", "a-0"))
		d.links["a-0"] = &podLink{uid: f.get(testNS, "a-0").Metadata.UID, client: &http.Client{}}
		stub := &models.Sandbox{ID: "a-0", ContainerID: "a-0"}
		if err := d.Destroy(ctx, stub); err != nil {
			t.Fatal(err)
		}
		if f.get(testNS, "a-0-0") != nil {
			t.Fatal("the leftover is still there")
		}
		if p := f.get(testNS, "a-0"); p == nil || p.Metadata.Annotations[AnnotationSandboxID] != "a" {
			t.Fatal("sandbox a's pod was removed")
		}
		if kept, _ := d.specs.has("a-0"); !kept {
			t.Fatal("sandbox a's spec was forgotten")
		}
		if _, ok := d.links["a-0"]; !ok {
			t.Fatal("sandbox a's link was dropped")
		}
		// Its spec, unreadable, under a name the stub does not give: kept.
		if err := os.WriteFile(d.specs.path("x-0"), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := d.Destroy(ctx, &models.Sandbox{ID: "x", ContainerID: "x"}); err != nil {
			t.Fatal(err)
		}
		if kept, _ := d.specs.has("x-0"); !kept {
			t.Fatal("an unreadable spec under another name than the container_id was forgotten")
		}
	})
	t.Run("list", func(t *testing.T) {
		f, d := setup(t, nil)
		f.put(legacyPodOf("worker-0", testID))
		keepLegacySpec(t, d, testReq, testID)
		keepLegacySpec(t, d, testReq, "sb-stopped")
		if _, err := d.Create(ctx, testReq, "sb-new", "tok", nil); err != nil {
			t.Fatal(err)
		}
		listed, err := d.ListManaged(ctx)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{testID: testID, "sb-stopped": "sb-stopped", "sb-new": "sb-new-0"}
		for id, name := range want {
			if listed[id] == nil || listed[id].ContainerID != name {
				t.Errorf("listed[%s] = %+v, want container %s", id, listed[id], name)
			}
		}
		if len(listed) != len(want) {
			t.Errorf("listed %d sandboxes, want %d", len(listed), len(want))
		}
	})
	t.Run("lease renewal lists an earlier fenced pod", func(t *testing.T) {
		wl := &workerLease{}
		wl.set(time.Now().Add(time.Minute), true)
		f, d := setup(t, func(c *Config) { c.Lease = 15 * time.Second; c.LeaseEnd = wl.get })
		f.put(fencedPod(legacyPodOf("worker-0", testID)))
		pods, err := d.leasedPods(ctx)
		if err != nil || len(pods) != 1 || pods[0].Metadata.Name != testID {
			t.Fatalf("leased pods = %v, %v", pods, err)
		}
		if id, ok := d.sandboxOf(pods[0]); !ok || id != testID {
			t.Fatalf("its events name sandbox %q (%v)", id, ok)
		}
	})
	t.Run("a claim of an earlier release's parked pod survives a restart", func(t *testing.T) {
		f, d := setup(t, nil)
		name := parkNamePrefix + "0011223344556677"
		p, err := d.renderPod(warmReq, testID)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.specs.put(claimedSpec(p, name)); err != nil {
			t.Fatal(err)
		}
		d2 := newTestDriver(t, f, func(c *Config) { c.SpecDir = d.cfg.SpecDir })
		if got := d2.podFor(testID); got != name {
			t.Fatalf("podFor = %q, want %q", got, name)
		}
		if kept, _ := d2.specs.get(name); kept.Spec.Hostname != name {
			t.Fatalf("the claim's hostname = %q, want the pool name it had", kept.Spec.Hostname)
		}
		st, err := d2.Start(ctx, name)
		if err != nil || st.ContainerID != name || f.get(testNS, name).Spec.Hostname != name {
			t.Fatalf("Start = %+v, %v", st, err)
		}
	})
}

// During an upgrade one worker holds sandboxes of both releases: each
// keeps its own name through stop, start and destroy, and no sandbox ever
// has a pod under both names.
func TestMixedReleasesOnOneWorker(t *testing.T) {
	ctx := context.Background()
	f := newFakeAPI(t)
	f.setKubelet(runningKubelet)
	d := newTestDriver(t, f, nil)
	const old = "sb-0000000000000001"
	both := func(step string) {
		t.Helper()
		for _, id := range []string{old, testID} {
			if f.get(testNS, legacyPodName(id)) != nil && f.get(testNS, podName(id)) != nil {
				t.Fatalf("%s: sandbox %s has a pod under both names", step, id)
			}
		}
	}
	// The earlier release made old: its pod and spec under its ID.
	f.put(legacyPodOf("worker-0", old))
	keepLegacySpec(t, d, testReq, old)
	st, err := d.Create(ctx, testReq, testID, "tok", nil)
	if err != nil || st.ContainerID != testPod {
		t.Fatalf("new create = %+v, %v", st, err)
	}
	both("create")
	if _, err := d.Create(ctx, testReq, old, "tok", nil); !errors.Is(err, dockerpkg.ErrSandboxContainerExists) {
		t.Fatalf("a create of the earlier sandbox = %v, want ErrSandboxContainerExists", err)
	}
	both("duplicate create")
	listed, err := d.ListManaged(ctx)
	if err != nil || listed[old].ContainerID != old || listed[testID].ContainerID != testPod {
		t.Fatalf("listed = %+v, %v", listed, err)
	}
	for _, ref := range []string{old, testPod} {
		if err := d.Stop(ctx, ref); err != nil || f.get(testNS, ref) != nil {
			t.Fatalf("Stop(%s) = %v", ref, err)
		}
		both("stop " + ref)
		if st, err := d.Start(ctx, ref); err != nil || st.ContainerID != ref {
			t.Fatalf("Start(%s) = %+v, %v", ref, st, err)
		}
		both("start " + ref)
	}
	if err := d.Destroy(ctx, &models.Sandbox{ID: old, ContainerID: old}); err != nil {
		t.Fatal(err)
	}
	if f.get(testNS, old) != nil || f.get(testNS, testPod) == nil {
		t.Fatal("the destroy of the earlier sandbox did not remove just its pod")
	}
	if err := d.Destroy(ctx, &models.Sandbox{ID: testID, ContainerID: testPod}); err != nil || f.get(testNS, testPod) != nil {
		t.Fatalf("Destroy = %v", err)
	}
	if listed, err := d.ListManaged(ctx); err != nil || len(listed) != 0 {
		t.Fatalf("left after both destroys: %+v, %v", listed, err)
	}
}
