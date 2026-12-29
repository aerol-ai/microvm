package safety

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// byocLabNodes stands in for kind and node_ip in a sourced lab.sh: A has
// one node, B three, each with the address kind gave it on the kind
// network.
const byocLabNodes = `kind() {
  case "$*" in
    "get nodes --name aerolvm-byoc-a") echo aerolvm-byoc-a-control-plane ;;
    "get nodes --name aerolvm-byoc-b") printf '%s\n' aerolvm-byoc-b-control-plane aerolvm-byoc-b-worker aerolvm-byoc-b-worker2 ;;
  esac
}
node_ip() {
  case "$1" in
    aerolvm-byoc-a-control-plane) echo 172.18.0.2 ;;
    aerolvm-byoc-b-control-plane) echo 172.18.0.5 ;;
    aerolvm-byoc-b-worker) echo 172.18.0.4 ;;
    aerolvm-byoc-b-worker2) echo 172.18.0.3 ;;
  esac
}
`

// byocLabOldChain is B's IPv4 chain as lab.sh built it before #2352: DNS
// let out by the port it leaves on.
const byocLabOldChain = `iptables -A BYOC-LAB -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A BYOC-LAB -d 172.18.0.2 -j REJECT
iptables -A BYOC-LAB -d 172.18.0.5 -j RETURN
iptables -A BYOC-LAB -d 172.18.0.4 -j RETURN
iptables -A BYOC-LAB -d 172.18.0.3 -j RETURN
iptables -A BYOC-LAB -d 10.245.0.0/16 -j RETURN
iptables -A BYOC-LAB -d 10.97.0.0/16 -j RETURN
iptables -A BYOC-LAB -p udp --dport 53 -j RETURN
iptables -A BYOC-LAB -p tcp --dport 53 -j RETURN
iptables -A BYOC-LAB -p tcp --dport 443 -j RETURN
iptables -A BYOC-LAB -j REJECT
`

// fwPacket is one packet a B node sends out of eth0, as the filter
// OUTPUT and FORWARD rules see it: after nat OUTPUT has run.
type fwPacket struct {
	state     string // conntrack state: NEW or ESTABLISHED
	proto     string // udp or tcp
	dst       string
	dport     int
	origDport int // the port it was sent to, before any nat rule
}

// fwRule is one "-A BYOC-LAB" rule: the matches lab.sh uses, and its
// target. A zero field matches anything.
type fwRule struct {
	text      string
	states    []string
	dst       *net.IPNet
	proto     string
	dport     int
	origDport int
	target    string
}

// parseFwRules reads every "<cmd> -A BYOC-LAB" line of script. A match
// it does not know fails the test, so a new kind of rule in lab.sh gets
// this evaluator taught, not skipped.
func parseFwRules(t *testing.T, script, cmd string) []fwRule {
	t.Helper()
	var rules []fwRule
	for _, line := range strings.Split(script, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), cmd+" -A BYOC-LAB ")
		if !ok {
			continue
		}
		r := fwRule{text: line}
		f := strings.Fields(rest)
		for i := 0; i < len(f); i++ {
			next := func() string {
				i++
				if i >= len(f) {
					t.Fatalf("%q: %s has no value", line, f[i-1])
				}
				return f[i]
			}
			num := func() int {
				n, err := strconv.Atoi(next())
				if err != nil {
					t.Fatalf("%q: %v", line, err)
				}
				return n
			}
			switch f[i] {
			case "-m", "--reject-with":
				next()
			case "--ctstate":
				r.states = strings.Split(next(), ",")
			case "-d":
				d := next()
				if !strings.Contains(d, "/") {
					d += "/32"
				}
				_, n, err := net.ParseCIDR(d)
				if err != nil {
					t.Fatalf("%q: %v", line, err)
				}
				r.dst = n
			case "-p":
				r.proto = next()
			case "--dport":
				r.dport = num()
			case "--ctorigdstport":
				r.origDport = num()
			case "-j":
				r.target = next()
			default:
				t.Fatalf("%q: this evaluator does not know %s", line, f[i])
			}
		}
		rules = append(rules, r)
	}
	if len(rules) == 0 {
		t.Fatalf("no %s -A BYOC-LAB rules in:\n%s", cmd, script)
	}
	return rules
}

func (r fwRule) matches(p fwPacket) bool {
	if len(r.states) > 0 {
		found := false
		for _, s := range r.states {
			found = found || s == p.state
		}
		if !found {
			return false
		}
	}
	return (r.dst == nil || r.dst.Contains(net.ParseIP(p.dst))) &&
		(r.proto == "" || r.proto == p.proto) &&
		(r.dport == 0 || r.dport == p.dport) &&
		(r.origDport == 0 || r.origDport == p.origDport)
}

// fwVerdict is the first matching rule's target and text, or "none".
func fwVerdict(rules []fwRule, p fwPacket) (string, string) {
	for _, r := range rules {
		if r.matches(p) {
			return r.target, r.text
		}
	}
	return "none", ""
}

// byocLabFirewall runs lab.sh's firewall with kind, node_ip and docker
// stood in for, and returns the script it sends to each node. extra is
// more environment, such as BYOC_LAB_EGRESS=proxy.
func byocLabFirewall(t *testing.T, extra ...string) map[string]string {
	t.Helper()
	env, _ := byocLabEnv(t, extra...)
	sd := t.TempDir()
	out, code := byocLab(t, env, sd, byocLabNodes+byocLabEdgeIPs+`docker() { [[ "$1 $2" == "exec -i" ]] && cat >"$sd/fw-$3.sh"; }
firewall`)
	if code != 0 {
		t.Fatalf("firewall exit %d:\n%s", code, out)
	}
	scripts := map[string]string{}
	paths, _ := filepath.Glob(filepath.Join(sd, "fw-*.sh"))
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		scripts[strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "fw-"), ".sh")] = string(b)
	}
	return scripts
}

// TestByocLabFirewallLetsNodeDNSOut (#2352): kind points each node's
// resolv.conf at Docker's host address, and a nat OUTPUT rule sends the
// lookup on to Docker's own DNS at 127.0.0.11, on a high port, before
// the filter rules see it. B's firewall must let that lookup out by the
// port it was sent to: a --dport 53 rule never matched it, the lookup
// hit the final REJECT, and the node's resolver got EPERM. Each B node's
// chain runs through a small evaluator of the matches lab.sh uses, and
// the old chain runs through it too, so the check is shown to catch the
// bug and not only to pass.
func TestByocLabFirewallLetsNodeDNSOut(t *testing.T) {
	scripts := byocLabFirewall(t)
	nodes := []string{"aerolvm-byoc-b-control-plane", "aerolvm-byoc-b-worker", "aerolvm-byoc-b-worker2"}
	if len(scripts) != len(nodes) {
		t.Fatalf("firewall went to %d nodes, want B's %d: %v", len(scripts), len(nodes), scripts)
	}
	// kind's redirected lookup: sent to port 53, leaves on Docker's port.
	kindDNS := fwPacket{state: "NEW", proto: "udp", dst: "127.0.0.11", dport: 46907, origDport: 53}
	for _, tc := range []struct {
		name string
		p    fwPacket
		want string
	}{
		{"a node's lookup after kind's nat rule (udp)", kindDNS, "RETURN"},
		{"a node's lookup after kind's nat rule (tcp)", fwPacket{"NEW", "tcp", "127.0.0.11", 43781, 53}, "RETURN"},
		{"a lookup to a DNS server outside, not redirected", fwPacket{"NEW", "udp", "192.0.2.53", 53, 53}, "RETURN"},
		{"TCP 443 out", fwPacket{"NEW", "tcp", "192.0.2.10", 443, 443}, "RETURN"},
		{"another port out", fwPacket{"NEW", "tcp", "192.0.2.10", 80, 80}, "REJECT"},
		{"a reply", fwPacket{"ESTABLISHED", "tcp", "192.0.2.10", 80, 80}, "RETURN"},
		{"B's own node", fwPacket{"NEW", "tcp", "172.18.0.4", 10250, 10250}, "RETURN"},
		{"A's node on 443", fwPacket{"NEW", "tcp", "172.18.0.2", 443, 443}, "REJECT"},
		{"A's node on port 53", fwPacket{"NEW", "udp", "172.18.0.2", 53, 53}, "REJECT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, node := range nodes {
				got, rule := fwVerdict(parseFwRules(t, scripts[node], "iptables"), tc.p)
				if got != tc.want {
					t.Errorf("%s: %+v -> %s (rule %q), want %s", node, tc.p, got, rule, tc.want)
				}
			}
		})
	}
	t.Run("IPv6: a lookup sent to port 53 is let out", func(t *testing.T) {
		for _, node := range nodes {
			p := kindDNS
			p.dst = "fd00::53"
			if got, rule := fwVerdict(parseFwRules(t, scripts[node], "ip6tables"), p); got != "RETURN" {
				t.Errorf("%s: %+v -> %s (rule %q), want RETURN", node, p, got, rule)
			}
		}
	})
	t.Run("the old chain (#2352) rejects kind's redirected lookup", func(t *testing.T) {
		old := parseFwRules(t, byocLabOldChain, "iptables")
		for _, p := range []fwPacket{kindDNS, {"NEW", "tcp", "127.0.0.11", 43781, 53}} {
			if got, _ := fwVerdict(old, p); got != "REJECT" {
				t.Errorf("old chain: %+v -> %s, want REJECT: the evaluator would miss the bug", p, got)
			}
		}
	})
}

// TestByocLabUpStopsWhenANodeCannotLookUpNames (#2352): right after the
// firewall, up asks every node of both cells for both control planes'
// names (a control plane finds its own in /etc/hosts; the other cell's
// name makes it ask DNS). A node that cannot answer stops up with an
// ENV message before B is installed, so a broken resolver no longer
// hides until something dials by name hours later.
func TestByocLabUpStopsWhenANodeCannotLookUpNames(t *testing.T) {
	for _, tc := range []struct {
		name   string
		broken string // the node whose lookup fails
		want   string // in the output
	}{
		{name: "every node looks up names: up goes on"},
		{name: "a B worker cannot: up stops", broken: "aerolvm-byoc-b-worker2",
			want: "lab.sh: ENV: node aerolvm-byoc-b-worker2 cannot look up aerolvm-byoc-a-control-plane and aerolvm-byoc-b-control-plane"},
		{name: "B's control plane cannot: up stops", broken: "aerolvm-byoc-b-control-plane",
			want: "lab.sh: ENV: node aerolvm-byoc-b-control-plane cannot look up"},
		{name: "A's control plane cannot: up stops", broken: "aerolvm-byoc-a-control-plane",
			want: "lab.sh: ENV: node aerolvm-byoc-a-control-plane cannot look up"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, log := byocLabEnv(t, "DNS_BROKEN="+tc.broken)
			out, code := byocLab(t, env, t.TempDir(), byocLabNodes+`helm=fakehelm
fakehelm() { echo v3.22.1; }
need() { :; }; ports_free() { :; }; check_owner() { :; }
# root_wait too: it asks B's pods, which are not there, until its cap.
for f in build_images make_cluster cert_manager load_images install_a edge_up firewall enroll install_b auth gate_snap root_wait; do
  eval "$f() { echo $f >>\"\$STUB_LOG\"; }"
done
step() { :; }
# up's disk check (#2495) reads df in a container first: 100 GiB free.
docker() { echo "docker $*" >>"$STUB_LOG"
  if [[ "$1" == run && " $* " == *" df -Pk / "* ]]; then
    printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\noverlay 263174212 1000 104857600 1%% /\n'; return 0
  fi
  [[ "$1" == exec && "$2" != "${DNS_BROKEN:-none}" ]]; }
up`)
			calls := readLog(t, log)
			var lookups, order []string
			for _, line := range strings.Split(calls, "\n") {
				if rest, ok := strings.CutPrefix(line, "docker exec "); ok {
					lookups = append(lookups, rest)
					order = append(order, "lookup")
				} else if strings.HasPrefix(line, "docker run ") && strings.HasSuffix(line, " df -Pk /") {
					order = append(order, "disk")
				} else if line != "" {
					order = append(order, line)
				}
			}
			seq := strings.Join(order, " ")
			if !strings.HasPrefix(seq, "disk build_images") {
				t.Errorf("up does not check Docker's disk before its first build: %s", seq)
			}
			if !strings.Contains(seq, "edge_up firewall lookup") {
				t.Errorf("the lookups do not come right after the firewall: %s", seq)
			}
			for _, l := range lookups {
				if !strings.HasSuffix(l, " getent hosts aerolvm-byoc-a-control-plane aerolvm-byoc-b-control-plane") {
					t.Errorf("lookup %q does not ask for both control planes' names", l)
				}
			}
			installed := strings.Contains(seq, "enroll") || strings.Contains(seq, "install_b")
			if tc.broken == "" {
				if code != 0 || !installed || len(lookups) != 4 {
					t.Errorf("exit %d, B installed %v, %d lookups (want 0, true, 4 nodes):\n%s\n%s", code, installed, len(lookups), seq, out)
				}
				return
			}
			if code == 0 || installed || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, B installed %v, want a non-zero exit before B's install with %q:\n%s\n%s", code, installed, tc.want, seq, out)
			}
		})
	}
}
