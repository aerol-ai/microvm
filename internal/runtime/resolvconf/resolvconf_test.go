package resolvconf

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/egresspolicy"
)

func TestGenerate(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		missing     bool
		wantContain []string
		wantAbsent  []string
	}{
		{
			name:        "strips systemd-resolved loopback stub",
			body:        "nameserver 127.0.0.53\nnameserver 8.8.4.4\n",
			wantContain: []string{"nameserver 8.8.4.4"},
			wantAbsent:  []string{"127.0.0.53"},
		},
		{
			name:        "all-loopback falls back to public resolver",
			body:        "nameserver 127.0.0.1\nnameserver 127.0.0.53\n",
			wantContain: []string{"nameserver 8.8.8.8"},
			wantAbsent:  []string{"127.0.0.1", "127.0.0.53"},
		},
		{
			name:        "missing file falls back to public resolver",
			missing:     true,
			wantContain: []string{"nameserver 8.8.8.8"},
		},
		{
			name:        "preserves search and options, skips comments",
			body:        "# comment\nsearch corp.local example.com\noptions ndots:2\nnameserver 10.0.0.1\n",
			wantContain: []string{"search corp.local example.com", "options ndots:2", "nameserver 10.0.0.1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "resolv.conf")
			if !tc.missing {
				if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			got, err := Generate(Sources{Host: path})
			if err != nil {
				t.Fatalf("Generate() error = %v", err)
			}
			for _, want := range tc.wantContain {
				if !strings.Contains(got, want) {
					t.Fatalf("resolv.conf missing %q:\n%s", want, got)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(got, absent) {
					t.Fatalf("resolv.conf leaked %q:\n%s", absent, got)
				}
			}
		})
	}
}

func TestGenerateSkipsShortLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver\nnameserver 1.1.1.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body, err := Generate(Sources{Host: path})
	if err != nil || body != "nameserver 1.1.1.1\n" {
		t.Fatalf("body=%q err=%v", body, err)
	}
}

func TestGenerateUnreadableSource(t *testing.T) {
	if _, err := Generate(Sources{Host: t.TempDir()}); err == nil {
		t.Fatal("want a read error for a directory path")
	}
}

// TestRead is the #1945 table: which host file a sandbox's resolvers come
// from, which are left out, and when it gets the fallback. Host and
// Upstream are fixture files; "-" is a file that is not there, and "dir"
// a directory (opens, then fails to read).
func TestRead(t *testing.T) {
	const stub = "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"
	const upstream = "# This is /run/systemd/resolve/resolv.conf managed by man:systemd-resolved(8).\n" +
		"nameserver 10.0.0.2\nnameserver fd00:ec2::253\nsearch ec2.internal\n"
	for _, tc := range []struct {
		name, host, upstream string
		want                 string // Render
		from                 string // "host", "upstream" or ""
		dropped              string
		fallback             bool
	}{
		{name: "a systemd-resolved host", host: stub, upstream: upstream,
			want: "search ec2.internal\nnameserver 10.0.0.2\n", from: "upstream", dropped: "127.0.0.53,fd00:ec2::253"},
		{name: "the stub twice", host: "nameserver 127.0.0.53\nnameserver 127.0.0.53\n", upstream: "nameserver 10.0.0.2\n",
			want: "nameserver 10.0.0.2\n", from: "upstream", dropped: "127.0.0.53,127.0.0.53"},
		{name: "the stub, and its upstream list names only IPv6", host: stub, upstream: "nameserver 2001:db8::53\n",
			want: "nameserver 8.8.8.8\n", dropped: "127.0.0.53,2001:db8::53", fallback: true},
		{name: "the stub, with no upstream list", host: stub, upstream: "-",
			want: "search .\noptions edns0 trust-ad\nnameserver 8.8.8.8\n", dropped: "127.0.0.53", fallback: true},
		{name: "the stub, with an empty upstream list", host: stub, upstream: "# nothing yet\n",
			want: "search .\noptions edns0 trust-ad\nnameserver 8.8.8.8\n", dropped: "127.0.0.53", fallback: true},
		{name: "the stub, with an unreadable upstream list", host: stub, upstream: "dir",
			want: "search .\noptions edns0 trust-ad\nnameserver 8.8.8.8\n", dropped: "127.0.0.53", fallback: true},
		{name: "the stub, and Upstream unset", host: stub,
			want: "search .\noptions edns0 trust-ad\nnameserver 8.8.8.8\n", dropped: "127.0.0.53", fallback: true},
		{name: "the stub beside a real server", host: "nameserver 127.0.0.53\nnameserver 10.0.0.9\n", upstream: upstream,
			want: "nameserver 10.0.0.9\n", from: "host", dropped: "127.0.0.53"},
		{name: "another loopback server is not systemd's", host: "nameserver 127.0.0.1\n", upstream: upstream,
			want: "nameserver 8.8.8.8\n", dropped: "127.0.0.1", fallback: true},
		{name: "an IPv6-only host", host: "nameserver 2001:db8::1\nnameserver fe80::1%eth0\nnameserver ::1\n", upstream: upstream,
			want: "nameserver 8.8.8.8\n", dropped: "2001:db8::1,fe80::1%eth0,::1", fallback: true},
		{name: "a dual-stack host", host: "nameserver 2001:db8::1\nnameserver 192.0.2.1\n",
			want: "nameserver 192.0.2.1\n", from: "host", dropped: "2001:db8::1"},
		{name: "IPv4-mapped is IPv4", host: "nameserver ::ffff:10.0.0.2\n",
			want: "nameserver 10.0.0.2\n", from: "host"},
		{name: "0.0.0.0 is the sandbox itself", host: "nameserver 0.0.0.0\nnameserver 10.0.0.2\n",
			want: "nameserver 10.0.0.2\n", from: "host", dropped: "0.0.0.0"},
		{name: "no host file", host: "-", upstream: upstream,
			want: "nameserver 8.8.8.8\n", fallback: true},
		// A host file that names no server is not the stub: dockerd
		// switches only on exactly the stub, and so does Read.
		{name: "a host file with no server", host: "search corp.example\n", upstream: upstream,
			want: "search corp.example\nnameserver 8.8.8.8\n", fallback: true},
		{name: "an empty host file", host: "", upstream: upstream,
			want: "nameserver 8.8.8.8\n", fallback: true},
		// The fixed egress floor drops the cloud metadata addresses for
		// every sandbox, so a resolver there answers none: GCP's is the
		// metadata address, Azure's the WireServer.
		{name: "a GCP host: the stub, and its upstream list names the metadata address", host: stub,
			upstream: "nameserver 169.254.169.254\nsearch c.proj.internal google.internal\n",
			want:     "search c.proj.internal google.internal\nnameserver 8.8.8.8\n", dropped: "127.0.0.53,169.254.169.254", fallback: true},
		{name: "an Azure host: the stub, and its upstream list names the WireServer", host: stub,
			upstream: "nameserver 168.63.129.16\nsearch x.internal.cloudapp.net\n",
			want:     "search x.internal.cloudapp.net\nnameserver 8.8.8.8\n", dropped: "127.0.0.53,168.63.129.16", fallback: true},
		{name: "the metadata address in the host file itself", host: "nameserver 169.254.169.254\nnameserver 10.0.0.2\n",
			want: "nameserver 10.0.0.2\n", from: "host", dropped: "169.254.169.254"},
		{name: "a metadata address beside a real upstream server", host: stub,
			upstream: "nameserver 168.63.129.16\nnameserver 10.0.0.2\n",
			want:     "nameserver 10.0.0.2\n", from: "upstream", dropped: "127.0.0.53,168.63.129.16"},
		// The confidential guest refuses a whole file for one word that
		// is not printable ASCII, so such words are left out.
		{name: "search and options words that are not printable ASCII", host: "search b\u00fccher.example ok.example\noptions ndots:2 a\x01b t\x7fx\nnameserver 10.0.0.2\n",
			want: "search ok.example\noptions ndots:2\nnameserver 10.0.0.2\n", from: "host"},
		{name: "no search word left", host: "search b\u00fccher.example\nnameserver 10.0.0.2\n",
			want: "nameserver 10.0.0.2\n", from: "host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			src := Sources{Host: filepath.Join(dir, "resolv.conf")}
			write := func(path, body string) {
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
			}
			write(src.Host, tc.host)
			if tc.upstream != "" {
				src.Upstream = filepath.Join(dir, "upstream.conf")
				write(src.Upstream, tc.upstream)
			}
			c, rep, err := Read(src)
			if err != nil {
				t.Fatal(err)
			}
			if got := c.Render(); got != tc.want {
				t.Errorf("Render = %q, want %q", got, tc.want)
			}
			from := map[string]string{"host": src.Host, "upstream": src.Upstream}[tc.from]
			if rep.From != from || strings.Join(rep.Dropped, ",") != tc.dropped || rep.Fallback != tc.fallback {
				t.Errorf("Report = %+v, want From %q Dropped %q Fallback %v", rep, from, tc.dropped, tc.fallback)
			}
			if gen, err := Generate(src); err != nil || gen != tc.want {
				t.Errorf("Generate = %q, %v", gen, err)
			}
		})
	}
}

// TestReadLeavesOutTheNodeFloor: the node's extra floor
// (SB_EGRESS_DENY_FLOOR_CIDRS) is part of the fixed floor the host
// firewall drops, and the daemon sets it at start, so Read takes the floor
// as it is at each call.
func TestReadLeavesOutTheNodeFloor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver 10.96.0.10\nnameserver 10.0.0.2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	egresspolicy.SetRanges([]netip.Prefix{netip.MustParsePrefix("10.96.0.10/32")}, nil)
	t.Cleanup(func() { egresspolicy.SetRanges(nil, nil) })
	c, rep, err := Read(Sources{Host: path})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Nameservers, ",") != "10.0.0.2" || strings.Join(rep.Dropped, ",") != "10.96.0.10" {
		t.Fatalf("Read = %+v, %+v; want 10.0.0.2, with 10.96.0.10 left out", c, rep)
	}
}

// Filter is Read's rule on its own, for Docker's daemon.json servers
// (pkg/docker): loopback, unspecified, IPv6 and floor servers are left out,
// an IPv4-mapped one is kept as IPv4, and the order is kept.
func TestFilter(t *testing.T) {
	egresspolicy.SetRanges([]netip.Prefix{netip.MustParsePrefix("10.96.0.10/32")}, nil)
	t.Cleanup(func() { egresspolicy.SetRanges(nil, nil) })
	var in []netip.Addr
	for _, s := range []string{"10.0.0.3", "127.0.0.53", "0.0.0.0", "2001:db8::1", "169.254.169.254", "10.96.0.10", "::ffff:10.0.0.2"} {
		in = append(in, netip.MustParseAddr(s))
	}
	kept, dropped := Filter(in)
	if strings.Join(kept, ",") != "10.0.0.3,10.0.0.2" ||
		strings.Join(dropped, ",") != "127.0.0.53,0.0.0.0,2001:db8::1,169.254.169.254,10.96.0.10" {
		t.Fatalf("Filter = %q, %q", kept, dropped)
	}
	if kept, dropped := Filter(nil); kept != nil || dropped != nil {
		t.Fatalf("Filter(nil) = %q, %q; want nil, nil", kept, dropped)
	}
}

// TestHostSources: every runtime reads this host's two files.
func TestHostSources(t *testing.T) {
	if HostSources.Host != HostPath || HostSources.Upstream != SystemdUpstreamPath {
		t.Fatalf("HostSources = %+v", HostSources)
	}
}

func TestNameservers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	body := "# c\nnameserver 127.0.0.53\nnameserver 10.0.1.5\nnameserver ::ffff:10.0.0.2\nnameserver bogus\nnameserver\nsearch x\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := Nameservers(path)
	if len(got) != 2 || got[0].String() != "10.0.1.5" || got[1].String() != "10.0.0.2" {
		t.Fatalf("Nameservers = %v", got)
	}
	if Nameservers(filepath.Join(t.TempDir(), "missing")) != nil {
		t.Fatal("a missing file lists none")
	}
}

// TestParseRender: Generate is Parse then Render, so a caller that hands
// Parse's values to another process (the root helper renders the file
// itself) gets the same bytes Generate writes.
func TestParseRender(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	body := "search a.example b.example\noptions ndots:2 edns0\nnameserver 127.0.0.53\nnameserver 10.0.0.1\nnameserver ::1\nnameserver fd00::2\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Parse(Sources{Host: path})
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Nameservers: []string{"10.0.0.1"}, Search: []string{"a.example", "b.example"}, Options: []string{"ndots:2", "edns0"}}
	if strings.Join(c.Nameservers, ",") != strings.Join(want.Nameservers, ",") ||
		strings.Join(c.Search, ",") != strings.Join(want.Search, ",") ||
		strings.Join(c.Options, ",") != strings.Join(want.Options, ",") {
		t.Fatalf("Parse = %+v, want %+v", c, want)
	}
	gen, err := Generate(Sources{Host: path})
	if err != nil || c.Render() != gen {
		t.Fatalf("Render %q, Generate %q (%v)", c.Render(), gen, err)
	}
	if gen != "search a.example b.example\noptions ndots:2 edns0\nnameserver 10.0.0.1\n" {
		t.Fatalf("Generate = %q", gen)
	}
	if (Config{}).Render() != "" {
		t.Fatal("an empty config renders as nothing")
	}
	missing, err := Parse(Sources{Host: filepath.Join(t.TempDir(), "missing")})
	if err != nil || missing.Render() != Fallback {
		t.Fatalf("missing file: %+v %v", missing, err)
	}
	if _, err := Parse(Sources{Host: t.TempDir()}); err == nil {
		t.Fatal("want a read error for a directory path")
	}
}
