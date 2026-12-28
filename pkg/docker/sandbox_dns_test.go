package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/pool/dockerpool"
	"github.com/aerol-ai/microvm/internal/runtime/resolvconf"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The #2415 tests. On a user-defined SB_DOCKER_NETWORK, dockerd's embedded
// resolver sends a query from the host for servers it read from the host,
// past every rule keyed by the sandbox's address. Every container that owns
// a sandbox's network namespace there must be created with HostConfig.Dns,
// so the resolver sends from the sandbox's namespace instead; on any other
// network nothing changes.

// userNet is a user-defined network name for these tests.
const userNet = "aerolvm-sandboxes"

// writeDNSFile writes body to dir/name and returns the path. "-" writes
// nothing (a file that is not there) and "dir" makes a directory (it
// opens, then fails to read).
func writeDNSFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	switch body {
	case "-":
	case "dir":
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	default:
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// dnsHost returns host resolver files with these bodies.
func dnsHost(t *testing.T, host, upstream string) resolvconf.Sources {
	t.Helper()
	dir := t.TempDir()
	return resolvconf.Sources{
		Host:     writeDNSFile(t, dir, "resolv.conf", host),
		Upstream: writeDNSFile(t, dir, "upstream.conf", upstream),
	}
}

// testSandboxDNS is newSandboxDNS on fixture files, with its log dropped.
func testSandboxDNS(t *testing.T, network, daemonJSON, host string) sandboxDNS {
	t.Helper()
	cfg := writeDNSFile(t, t.TempDir(), "daemon.json", daemonJSON)
	return newSandboxDNS(slog.New(slog.NewTextHandler(io.Discard, nil)), network, cfg, dnsHost(t, host, "-"))
}

func TestUserDefinedNetwork(t *testing.T) {
	for _, tc := range []struct {
		network string
		want    bool
	}{
		{"", false},
		{"bridge", false},
		{"default", false},
		{"host", false},
		{"none", false},
		{"container:abc", false},
		{userNet, true},
		{"br-custom", true},
	} {
		if got := userDefinedNetwork(tc.network); got != tc.want {
			t.Errorf("userDefinedNetwork(%q) = %v, want %v", tc.network, got, tc.want)
		}
	}
}

// dockerd's config file: its dns list goes through the same filter as the
// host's resolver file, and a file that is missing, empty or has no list
// gives none. A file that cannot be read or parsed is an error, which the
// caller logs and falls back from (TestNewSandboxDNS).
func TestReadDaemonDNS(t *testing.T) {
	for _, tc := range []struct {
		name, body    string
		kept, dropped []string
		wantErr       bool
	}{
		{name: "no file", body: "-"},
		{name: "an empty file", body: ""},
		{name: "only white space", body: " \n\t\n"},
		{name: "no dns list", body: `{"log-driver":"json-file"}`},
		{name: "an empty dns list", body: `{"dns":[]}`},
		{name: "a dns list", body: `{"dns":["10.0.0.2"," 1.1.1.1 "]}`, kept: []string{"10.0.0.2", "1.1.1.1"}},
		{name: "a byte order mark", body: "\xef\xbb\xbf" + `{"dns":["10.0.0.2"]}`, kept: []string{"10.0.0.2"}},
		{
			name:    "loopback, IPv6, metadata, unspecified and non-addresses are left out",
			body:    `{"dns":["127.0.0.1","::1","2001:db8::1","169.254.169.254","168.63.129.16","0.0.0.0","::ffff:10.0.0.3","not-an-ip","10.0.0.4"]}`,
			kept:    []string{"10.0.0.3", "10.0.0.4"},
			dropped: []string{"not-an-ip", "127.0.0.1", "::1", "2001:db8::1", "169.254.169.254", "168.63.129.16", "0.0.0.0"},
		},
		{name: "nothing usable", body: `{"dns":["127.0.0.53"]}`, dropped: []string{"127.0.0.53"}},
		{name: "malformed JSON", body: `{"dns":["10.0.0.2",}`, wantErr: true},
		{name: "dns is not a list", body: `{"dns":"10.0.0.2"}`, wantErr: true},
		{name: "unreadable", body: "dir", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kept, dropped, err := readDaemonDNS(writeDNSFile(t, t.TempDir(), "daemon.json", tc.body))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if !slices.Equal(kept, tc.kept) || !slices.Equal(dropped, tc.dropped) {
				t.Fatalf("kept=%q dropped=%q, want kept=%q dropped=%q", kept, dropped, tc.kept, tc.dropped)
			}
		})
	}
}

// One line at start says which servers Docker sandboxes on a user-defined
// network get and where they come from (two when dockerd's config file is
// bad: what was wrong with it, then the source used). Other networks log
// nothing here: pkg/daemon's line covers them.
func TestNewSandboxDNS(t *testing.T) {
	type line struct {
		level string
		want  []string
	}
	for _, tc := range []struct {
		name, network, daemonJSON, host, upstream string
		on                                        bool
		fixed                                     []string
		lines                                     []line
	}{
		{name: "the default bridge", network: "bridge", daemonJSON: `{"dns":["10.0.0.2"]}`, host: "nameserver 10.0.0.9\n", upstream: "-"},
		{name: "the host network", network: "host", daemonJSON: `{"dns":["10.0.0.2"]}`, host: "nameserver 10.0.0.9\n", upstream: "-"},
		{
			name: "dockerd's dns list wins", network: userNet, daemonJSON: `{"dns":["10.0.0.2","::1"]}`, host: "nameserver 10.0.0.9\n", upstream: "-",
			on: true, fixed: []string{"10.0.0.2"},
			lines: []line{{"level=INFO", []string{"dns list in dockerd's config file", "network=" + userNet, "nameservers=[10.0.0.2]", "daemon.json", "left_out=[::1]"}}},
		},
		{
			name: "a malformed config file falls back to the host's files", network: userNet, daemonJSON: `{"dns":`, host: "nameserver 127.0.0.53\n", upstream: "nameserver 10.0.0.9\n",
			on: true,
			lines: []line{
				{"level=WARN", []string{"config file cannot be read", "daemon.json", "err="}},
				{"level=INFO", []string{"get the host's DNS servers, read at each create", "nameservers=[10.0.0.9]", "upstream.conf"}},
			},
		},
		{
			name: "an unusable dns list falls back to the host's files", network: userNet, daemonJSON: `{"dns":["127.0.0.1"]}`, host: "nameserver 10.0.0.9\n", upstream: "-",
			on: true,
			lines: []line{
				{"level=WARN", []string{"names no server a sandbox can reach", "left_out=[127.0.0.1]"}},
				{"level=INFO", []string{"get the host's DNS servers", "nameservers=[10.0.0.9]", "resolv.conf"}},
			},
		},
		{
			name: "no config file: the host's files", network: userNet, daemonJSON: "-", host: "nameserver 10.0.0.9\nnameserver fd00::9\n", upstream: "-",
			on:    true,
			lines: []line{{"level=INFO", []string{"get the host's DNS servers", "nameservers=[10.0.0.9]", "left_out=[fd00::9]"}}},
		},
		{
			// The upgrade note: a host whose only resolver is on its
			// loopback, not systemd-resolved, now hands out 8.8.8.8.
			name: "a loopback-only host gets 8.8.8.8", network: userNet, daemonJSON: "-", host: "nameserver 127.0.0.1\n", upstream: "-",
			on:    true,
			lines: []line{{"level=WARN", []string{"get 8.8.8.8, as on the default bridge", "left_out=[127.0.0.1]"}}},
		},
		{
			name: "an unreadable host file", network: userNet, daemonJSON: "-", host: "dir", upstream: "-",
			on:    true,
			lines: []line{{"level=WARN", []string{"resolver file cannot be read", "get 8.8.8.8 until it can"}}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			cfg := writeDNSFile(t, t.TempDir(), "daemon.json", tc.daemonJSON)
			d := newSandboxDNS(slog.New(slog.NewTextHandler(&buf, nil)), tc.network, cfg, dnsHost(t, tc.host, tc.upstream))
			if d.on != tc.on || !slices.Equal(d.fixed, tc.fixed) {
				t.Fatalf("on=%v fixed=%q, want on=%v fixed=%q", d.on, d.fixed, tc.on, tc.fixed)
			}
			got := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
			if buf.Len() == 0 {
				got = nil
			}
			if len(got) != len(tc.lines) {
				t.Fatalf("log = %q, want %d lines", buf.String(), len(tc.lines))
			}
			for i, l := range tc.lines {
				if !strings.Contains(got[i], l.level) {
					t.Errorf("line %d = %q, want %s", i, got[i], l.level)
				}
				for _, w := range l.want {
					if !strings.Contains(got[i], w) {
						t.Errorf("line %d = %q, want %q in it", i, got[i], w)
					}
				}
			}
		})
	}
}

func TestSandboxDNSServers(t *testing.T) {
	t.Run("off sets none", func(t *testing.T) {
		if got := (sandboxDNS{}).servers(); got != nil {
			t.Fatalf("servers = %q, want nil", got)
		}
	})
	t.Run("dockerd's list is handed out as a copy", func(t *testing.T) {
		d := sandboxDNS{on: true, fixed: []string{"10.0.0.2"}}
		got := d.servers()
		got[0] = "mutated"
		if d.fixed[0] != "10.0.0.2" {
			t.Fatal("servers handed out the shared list")
		}
	})
	t.Run("the host's files are read at each call", func(t *testing.T) {
		host := dnsHost(t, "nameserver 10.0.0.9\n", "-")
		d := sandboxDNS{on: true, host: host}
		if got := d.servers(); !slices.Equal(got, []string{"10.0.0.9"}) {
			t.Fatalf("servers = %q", got)
		}
		if err := os.WriteFile(host.Host, []byte("nameserver 10.0.0.10\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := d.servers(); !slices.Equal(got, []string{"10.0.0.10"}) {
			t.Fatalf("servers after the change = %q", got)
		}
	})
	for _, tc := range []struct{ name, host string }{
		{"an unreadable host file", "dir"},
		{"a loopback-only host", "nameserver 127.0.0.1\n"},
		{"no host file", "-"},
	} {
		t.Run(tc.name+" still sets servers", func(t *testing.T) {
			// No servers would put dockerd's host-side forwarding back.
			d := sandboxDNS{on: true, host: dnsHost(t, tc.host, "-")}
			if got := d.servers(); !slices.Equal(got, []string{resolvconf.FallbackNameserver}) {
				t.Fatalf("servers = %q, want 8.8.8.8", got)
			}
		})
	}
}

func TestSetSandboxDNSOnlyOnUserDefinedNetwork(t *testing.T) {
	for _, network := range []string{"", "bridge", "default", "host", "none", userNet} {
		t.Run(network, func(t *testing.T) {
			c := &Client{network: network, dns: testSandboxDNS(t, network, "-", "nameserver 10.0.0.9\n")}
			hc := sandboxHostConfig(false, nil)
			c.setSandboxDNS(hc)
			got, set := hc["Dns"]
			if network != userNet {
				if set {
					t.Fatalf("Dns = %v set on network %q", got, network)
				}
				return
			}
			if !reflect.DeepEqual(got, []string{"10.0.0.9"}) {
				t.Fatalf("Dns = %v, want [10.0.0.9]", got)
			}
		})
	}
}

// hostConfigOf returns a create body's HostConfig exactly as sent.
func hostConfigOf(t *testing.T, body []byte) string {
	t.Helper()
	var req struct {
		HostConfig json.RawMessage `json:"HostConfig"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	return string(req.HostConfig)
}

// createdNamed returns the create of the container named name.
func createdNamed(t *testing.T, d *netnsFakeDaemon, name string) netnsFakeContainer {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.created {
		if c.name == name {
			return c
		}
	}
	t.Fatalf("no container named %q was created", name)
	return netnsFakeContainer{}
}

// toolboxIP is the address of newNetnsCreateClient's toolbox stand-in: its
// one free slot carries it.
func toolboxIP(t *testing.T, c *Client) string {
	t.Helper()
	c.netnsPool.mu.Lock()
	defer c.netnsPool.mu.Unlock()
	if len(c.netnsPool.free) == 0 {
		t.Fatal("the pool has no slot")
	}
	return c.netnsPool.free[0].ip
}

// coldCreateOwnNetns runs a create that gets a network namespace of its
// own (any free slot taken first) and returns its sandbox container's
// create. The sandbox gets the address ip, the toolbox stand-in's, so its
// readiness wait ends at once.
func coldCreateOwnNetns(t *testing.T, d *netnsFakeDaemon, c *Client, sandboxID, ip string) netnsFakeContainer {
	t.Helper()
	for i := 0; ; i++ {
		if _, ok := c.netnsPool.Adopt(context.Background(), fmt.Sprintf("drain-%s-%d", sandboxID, i)); !ok {
			break
		}
	}
	d.mu.Lock()
	d.reuseIPs, d.freeIPs = true, append(d.freeIPs, ip)
	d.mu.Unlock()
	if _, err := c.Create(context.Background(), models.CreateSandboxRequest{Image: "img"}, sandboxID, "tok", nil); err != nil {
		t.Fatalf("create: %v", err)
	}
	sb := createdNamed(t, d, sandboxID)
	if strings.HasPrefix(sb.netMode, "container:") {
		t.Fatalf("expected a namespace of its own, got %q", sb.netMode)
	}
	return sb
}

// parkHostConfigs parks one warm container per entry of dns, on one
// Client with that DNS, and returns each HostConfig as sent.
func parkHostConfigs(t *testing.T, network string, dns ...sandboxDNS) []string {
	t.Helper()
	d := &poolFakeDaemon{t: t}
	c := newPoolClient(t, d, func(c *Client) {
		c.readyDir = coverageReadyDir(t)
		c.network = network
	})
	// The body is all this needs; stop the park at start.
	d.start = func() *http.Response { return textResponse(http.StatusInternalServerError, "stop here") }
	var out []string
	for i, dd := range dns {
		c.dns = dd
		if _, err := c.parkContainer(context.Background(), "park-dns", dockerpool.Key{Image: "alpine:3.20", Runtime: models.RuntimeDocker}); err == nil {
			t.Fatal("park should fail at start")
		}
		if len(d.createBodies) != i+1 {
			t.Fatalf("park creates = %d, want %d", len(d.createBodies), i+1)
		}
		out = append(out, hostConfigOf(t, d.createBodies[i]))
	}
	return out
}

// On the default bridge and the host network the host config of every
// create is byte for byte what it was before #2415, even with a dns list
// in dockerd's config file and servers in the host's: the same create
// with the Client's DNS left at its zero value (as before the change, when
// it had none) and with the DNS New builds sends the same bytes.
func TestBridgeHostConfigUnchanged(t *testing.T) {
	for _, network := range []string{"bridge", "", "host"} {
		t.Run("network="+network, func(t *testing.T) {
			built := testSandboxDNS(t, network, `{"dns":["10.0.0.2"]}`, "nameserver 10.0.0.9\n")
			if built.on {
				t.Fatalf("DNS is on for network %q", network)
			}
			t.Run("pause", func(t *testing.T) {
				d := newNetnsFakeDaemon()
				c := newNetnsClient(t, d)
				c.network = network
				if _, err := c.createNetnsPause(context.Background(), "pause:test", "before"); err != nil {
					t.Fatal(err)
				}
				c.dns = built
				if _, err := c.createNetnsPause(context.Background(), "pause:test", "after"); err != nil {
					t.Fatal(err)
				}
				before, after := createdNamed(t, d, "before"), createdNamed(t, d, "after")
				if string(before.hostConfig) != string(after.hostConfig) || strings.Contains(string(after.hostConfig), `"Dns"`) {
					t.Fatalf("pause HostConfig changed:\nbefore %s\nafter  %s", before.hostConfig, after.hostConfig)
				}
			})
			t.Run("sandbox container", func(t *testing.T) {
				d := newNetnsFakeDaemon()
				c := newNetnsCreateClient(t, d, true)
				c.network = network
				ip := toolboxIP(t, c)
				before := coldCreateOwnNetns(t, d, c, "sb-before", ip)
				c.dns = built
				after := coldCreateOwnNetns(t, d, c, "sb-after", ip)
				if string(before.hostConfig) != string(after.hostConfig) || strings.Contains(string(after.hostConfig), `"Dns"`) {
					t.Fatalf("sandbox HostConfig changed:\nbefore %s\nafter  %s", before.hostConfig, after.hostConfig)
				}
			})
			t.Run("warm park", func(t *testing.T) {
				hcs := parkHostConfigs(t, network, sandboxDNS{}, built)
				before, after := hcs[0], hcs[1]
				if before != after || strings.Contains(after, `"Dns"`) {
					t.Fatalf("park HostConfig changed:\nbefore %s\nafter  %s", before, after)
				}
			})
		})
	}
}

// On a user-defined network every container that owns a sandbox's
// namespace is created with the servers, and a container: workload, which
// Docker refuses Dns on, with none.
func TestUserDefinedNetworkSetsDnsOnEveryNetnsOwner(t *testing.T) {
	want := []string{"10.0.0.9"}
	dns := func(t *testing.T) sandboxDNS { return testSandboxDNS(t, userNet, "-", "nameserver 10.0.0.9\n") }

	t.Run("pause: a pool slot or a restricted create's own", func(t *testing.T) {
		d := newNetnsFakeDaemon()
		c := newNetnsClient(t, d)
		c.network, c.dns = userNet, dns(t)
		if _, err := c.createNetnsPause(context.Background(), "pause:test", "p"); err != nil {
			t.Fatal(err)
		}
		if got := createdNamed(t, d, "p"); !slices.Equal(got.dns, want) || got.netMode != userNet {
			t.Fatalf("pause Dns=%q NetworkMode=%q", got.dns, got.netMode)
		}
	})
	t.Run("a workload that joins a slot", func(t *testing.T) {
		d := newNetnsFakeDaemon()
		c := newNetnsCreateClient(t, d, true)
		c.network, c.dns = userNet, dns(t)
		// Replace the slot the helper made with one made on this network.
		if _, ok := c.netnsPool.Adopt(context.Background(), "drain"); !ok {
			t.Fatal("drain adopt should have hit")
		}
		ip := d.byRef(netnsAdoptedName("drain")).ip
		c.netnsPool.refill(context.Background())
		d.mu.Lock()
		for _, cont := range d.containers {
			if strings.HasPrefix(cont.name, netnsFreePrefix) {
				cont.ip = ip
			}
		}
		d.mu.Unlock()
		c.netnsPool.mu.Lock()
		for i := range c.netnsPool.free {
			c.netnsPool.free[i].ip = ip
		}
		c.netnsPool.mu.Unlock()
		if _, err := c.Create(context.Background(), models.CreateSandboxRequest{Image: "img"}, "sb-join", "tok", nil); err != nil {
			t.Fatalf("create: %v", err)
		}
		pause, joiner := d.byRef(netnsAdoptedName("sb-join")), createdNamed(t, d, "sb-join")
		if pause == nil || !slices.Equal(pause.dns, want) {
			t.Fatalf("slot = %+v, want Dns %q", pause, want)
		}
		if !strings.HasPrefix(joiner.netMode, "container:") || joiner.dns != nil || strings.Contains(string(joiner.hostConfig), `"Dns"`) {
			t.Fatalf("joiner NetworkMode=%q HostConfig=%s, want a joined namespace with no Dns", joiner.netMode, joiner.hostConfig)
		}
	})
	t.Run("a sandbox on Docker's own path", func(t *testing.T) {
		d := newNetnsFakeDaemon()
		c := newNetnsCreateClient(t, d, true)
		c.network, c.dns = userNet, dns(t)
		if sb := coldCreateOwnNetns(t, d, c, "sb-own", toolboxIP(t, c)); !slices.Equal(sb.dns, want) || sb.netMode != userNet {
			t.Fatalf("sandbox Dns=%q NetworkMode=%q", sb.dns, sb.netMode)
		}
	})
	t.Run("a warm park", func(t *testing.T) {
		var req struct {
			HostConfig struct {
				Dns []string `json:"Dns"`
			} `json:"HostConfig"`
		}
		if err := json.Unmarshal([]byte(`{"HostConfig":`+parkHostConfigs(t, userNet, dns(t))[0]+`}`), &req); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(req.HostConfig.Dns, want) {
			t.Fatalf("park Dns = %q, want %q", req.HostConfig.Dns, want)
		}
	})
}

// freeSlot is a free pause a previous daemon run left, with these servers.
func freeSlot(id string, dns []string) *netnsFakeContainer {
	return &netnsFakeContainer{
		id: id, name: netnsFreePrefix + id, running: true, ip: "172.30.9." + id[len(id)-1:],
		labels: map[string]string{netnsPauseLabelKey: "true"}, sysctls: sandboxIPv6Sysctls(), dns: dns,
	}
}

// On a user-defined network the boot reconcile keeps a free slot only if
// it has the servers a slot made now gets: one an older daemon made (none,
// the #2415 hole) or one made before the host's servers changed is
// replaced. On the default bridge it keeps what it kept before.
func TestNetnsPoolReconcileReplacesSlotsWithoutSandboxDNS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		network string
		slotDNS []string
		kept    bool
	}{
		{name: "an older daemon's slot: no servers", network: userNet, slotDNS: nil, kept: false},
		{name: "a slot with today's servers", network: userNet, slotDNS: []string{"10.0.0.9"}, kept: true},
		{name: "a slot with other servers", network: userNet, slotDNS: []string{"10.0.0.8"}, kept: false},
		{name: "a slot with today's servers in another order", network: userNet, slotDNS: []string{"10.0.0.10", "10.0.0.9"}, kept: false},
		{name: "the default bridge: no servers", network: "bridge", slotDNS: nil, kept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newNetnsFakeDaemon()
			c := newNetnsClient(t, d)
			c.network = tc.network
			c.dns = testSandboxDNS(t, tc.network, "-", "nameserver 10.0.0.9\nnameserver 10.0.0.10\n")
			if tc.kept && tc.network == userNet {
				tc.slotDNS = []string{"10.0.0.9", "10.0.0.10"}
			}
			d.add(freeSlot("s1", tc.slotDNS))
			p := newTestNetnsPool(c, 4)
			p.reconcile(context.Background())
			if kept := d.byRef("s1") != nil && p.size() == 1; kept != tc.kept {
				t.Fatalf("slot kept = %v (size %d), want %v", kept, p.size(), tc.kept)
			}
		})
	}
}

// Replacing an old slot is safe while creates adopt: a slot goes on the
// free list only after the check, so an adopter racing the reconcile can
// take the good slot (exactly one adopter does) and never the old one. And
// it is idempotent: a removal that failed is retried by the next pass, and
// one that finds the slot already gone is not an error.
func TestNetnsPoolReconcileDNSReplaceRacesAdopters(t *testing.T) {
	want := []string{"10.0.0.9"}
	for run := range 20 {
		d := newNetnsFakeDaemon()
		c := newNetnsClient(t, d)
		c.network = userNet
		c.dns = testSandboxDNS(t, userNet, "-", "nameserver 10.0.0.9\n")
		d.add(freeSlot("old1", nil))
		d.add(freeSlot("new2", want))
		p := newTestNetnsPool(c, 4)
		// While the old slot is being removed it must not be on the free
		// list: an adopter could take it right then. This holds whatever
		// the adopters' timing, so a slot published before its check is
		// caught on every run, not only when an adopter happens to win.
		var onListAtRemoval bool
		d.onRemove = func(cont *netnsFakeContainer) {
			p.mu.Lock()
			defer p.mu.Unlock()
			for _, s := range p.free {
				if s.containerID == cont.id {
					onListAtRemoval = true
				}
			}
		}

		done := make(chan struct{})
		var mu sync.Mutex
		var got []string
		var wg sync.WaitGroup
		for a := range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					// One last try after the reconcile ends, so the good
					// slot always finds an adopter.
					select {
					case <-done:
						if s, ok := p.Adopt(context.Background(), "sb-last-"+string(rune('a'+a))); ok {
							mu.Lock()
							got = append(got, s.containerID)
							mu.Unlock()
						}
						return
					default:
					}
					if s, ok := p.Adopt(context.Background(), "sb-"+string(rune('a'+a))); ok {
						mu.Lock()
						got = append(got, s.containerID)
						mu.Unlock()
					}
				}
			}()
		}
		p.reconcile(context.Background())
		close(done)
		wg.Wait()
		d.mu.Lock()
		published := onListAtRemoval
		d.mu.Unlock()
		if published {
			t.Fatalf("run %d: the slot without servers was on the free list while it was removed", run)
		}
		if !slices.Equal(got, []string{"new2"}) {
			t.Fatalf("run %d: adopters got %q, want only the slot with servers, once", run, got)
		}
		if d.byRef("old1") != nil {
			t.Fatalf("run %d: the slot without servers was not removed", run)
		}
	}

	t.Run("a failed removal is retried by the next pass", func(t *testing.T) {
		d := newNetnsFakeDaemon()
		c := newNetnsClient(t, d)
		c.network = userNet
		c.dns = testSandboxDNS(t, userNet, "-", "nameserver 10.0.0.9\n")
		d.add(freeSlot("old1", nil))
		d.removeResp = func(*netnsFakeContainer) *http.Response {
			return textResponse(http.StatusInternalServerError, "busy")
		}
		p := newTestNetnsPool(c, 4)
		p.reconcile(context.Background())
		if p.size() != 0 || d.byRef("old1") == nil {
			t.Fatalf("size=%d: the slot must stay off the list and in Docker", p.size())
		}
		d.mu.Lock()
		d.removeResp = nil
		d.mu.Unlock()
		p2 := newTestNetnsPool(c, 4)
		p2.reconcile(context.Background())
		if p2.size() != 0 || d.byRef("old1") != nil {
			t.Fatalf("size=%d: the next pass must remove it", p2.size())
		}
	})
	t.Run("a slot already gone is not an error", func(t *testing.T) {
		d := newNetnsFakeDaemon()
		c := newNetnsClient(t, d)
		c.network = userNet
		c.dns = testSandboxDNS(t, userNet, "-", "nameserver 10.0.0.9\n")
		d.add(freeSlot("old1", nil))
		d.add(freeSlot("new2", want))
		// Another remover takes it between the list and the removal.
		d.removeResp = func(*netnsFakeContainer) *http.Response {
			return textResponse(http.StatusNotFound, "No such container: old1")
		}
		p := newTestNetnsPool(c, 4)
		p.reconcile(context.Background())
		if p.size() != 1 {
			t.Fatalf("size = %d, want the good slot only", p.size())
		}
		if s, ok := p.Adopt(context.Background(), "sb"); !ok || s.containerID != "new2" {
			t.Fatalf("adopted %+v, %v; want new2", s, ok)
		}
	})
}
