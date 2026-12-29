package safety

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The BYOC lab's proxy mode (#2128): BYOC_LAB_EGRESS=proxy at up lets B
// out only through the customer's HTTP CONNECT proxy (proxy.py).

// byocLabEdgeIPs stands in for node_ip with the forwarders' and the
// proxy's addresses too. Sourced after byocLabNodes, it takes the place
// of that node_ip.
const byocLabEdgeIPs = `node_ip() {
  case "$1" in
    aerolvm-byoc-a-control-plane) echo 172.18.0.2 ;;
    aerolvm-byoc-b-control-plane) echo 172.18.0.5 ;;
    aerolvm-byoc-b-worker) echo 172.18.0.4 ;;
    aerolvm-byoc-b-worker2) echo 172.18.0.3 ;;
    byoc-edge-link) echo 172.18.0.6 ;;
    byoc-edge-join) echo 172.18.0.7 ;;
    byoc-edge-api) echo 172.18.0.8 ;;
    byoc-proxy) echo 172.18.0.9 ;;
  esac
}
`

// byocLabWrite writes each file into dir, open to its owner only (one
// is a key).
func byocLabWrite(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestByocLabFirewallProxyOnly: in proxy mode B's nodes reach the proxy's
// port and nothing else outside: not 443 anywhere, not the forwarders.
// Replies, DNS and B's own addresses pass in both modes. The direct rows
// show the same packets pass there, so the proxy rows are not passing on
// a chain that shuts everything.
func TestByocLabFirewallProxyOnly(t *testing.T) {
	nodes := []string{"aerolvm-byoc-b-control-plane", "aerolvm-byoc-b-worker", "aerolvm-byoc-b-worker2"}
	kindDNS := fwPacket{state: "NEW", proto: "udp", dst: "127.0.0.11", dport: 46907, origDport: 53}
	for _, mode := range []struct {
		name  string
		env   []string
		proxy bool
	}{
		{name: "direct"},
		{name: "proxy", env: []string{"BYOC_LAB_EGRESS=proxy"}, proxy: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			scripts := byocLabFirewall(t, mode.env...)
			if len(scripts) != len(nodes) {
				t.Fatalf("firewall went to %d nodes, want B's %d: %v", len(scripts), len(nodes), scripts)
			}
			pick := func(direct, proxy string) string {
				if mode.proxy {
					return proxy
				}
				return direct
			}
			for _, tc := range []struct {
				name string
				p    fwPacket
				want string
			}{
				{"the proxy's port", fwPacket{"NEW", "tcp", "172.18.0.9", 3128, 3128}, pick("REJECT", "RETURN")},
				{"the proxy on 443", fwPacket{"NEW", "tcp", "172.18.0.9", 443, 443}, pick("RETURN", "REJECT")},
				{"the link forwarder on 443", fwPacket{"NEW", "tcp", "172.18.0.6", 443, 443}, pick("RETURN", "REJECT")},
				{"the API forwarder on 443", fwPacket{"NEW", "tcp", "172.18.0.8", 443, 443}, pick("RETURN", "REJECT")},
				{"443 anywhere else", fwPacket{"NEW", "tcp", "192.0.2.10", 443, 443}, pick("RETURN", "REJECT")},
				{"another port on the proxy", fwPacket{"NEW", "tcp", "172.18.0.9", 80, 80}, "REJECT"},
				{"a node's redirected lookup", kindDNS, "RETURN"},
				{"a reply", fwPacket{"ESTABLISHED", "tcp", "192.0.2.10", 443, 443}, "RETURN"},
				{"B's own node", fwPacket{"NEW", "tcp", "172.18.0.4", 10250, 10250}, "RETURN"},
				{"A's node on 443", fwPacket{"NEW", "tcp", "172.18.0.2", 443, 443}, "REJECT"},
			} {
				for _, node := range nodes {
					if got, rule := fwVerdict(parseFwRules(t, scripts[node], "iptables"), tc.p); got != tc.want {
						t.Errorf("%s: %s: %+v -> %s (rule %q), want %s", tc.name, node, tc.p, got, rule, tc.want)
					}
				}
			}
			for _, tc := range []struct {
				name string
				p    fwPacket
				want string
			}{
				{"IPv6: 443 out", fwPacket{"NEW", "tcp", "2001:db8::10", 443, 443}, pick("RETURN", "REJECT")},
				{"IPv6: a lookup sent to port 53", fwPacket{"NEW", "udp", "fd00::53", 46907, 53}, "RETURN"},
			} {
				for _, node := range nodes {
					if got, rule := fwVerdict(parseFwRules(t, scripts[node], "ip6tables"), tc.p); got != tc.want {
						t.Errorf("%s: %s: %+v -> %s (rule %q), want %s", tc.name, node, tc.p, got, rule, tc.want)
					}
				}
			}
		})
	}
}

// TestByocLabInstallBTakesTheProxy: in proxy mode B's values name the
// proxy (orchestrator.remote.proxy.url), call the API's TLS forwarder by
// name and trust it by caBundleSecret (made from api_tls's certificate),
// with no insecureAPI, and the workers' egress policy opens the proxy's
// address in place of the join forwarder's. Pod mode takes no egress
// policy in either mode.
func TestByocLabInstallBTakesTheProxy(t *testing.T) {
	const proxyAPI = "\n      apiURL: https://byoc-edge-api:443\n      caBundleSecret: byoc-lab-api-ca\n      proxy: { url: \"http://172.18.0.9:3128\" }\n      joinURL: https://172.18.0.7:443\n      endpoints: [\"172.18.0.6:443\"]\n"
	const directAPI = "\n      apiURL: http://172.18.0.8:443\n      insecureAPI: true\n      joinURL: https://172.18.0.7:443\n      endpoints: [\"172.18.0.6:443\"]\n"
	for _, tc := range []struct {
		install, egress string
		api, cidr       string // cidr "": no extraEgressCIDRs at all
	}{
		{"default", "direct", directAPI, "172.18.0.7"},
		{"default", "proxy", proxyAPI, "172.18.0.9"},
		{"pod", "direct", directAPI, ""},
		{"pod", "proxy", proxyAPI, ""},
	} {
		t.Run(tc.install+" install, "+tc.egress, func(t *testing.T) {
			env, log := byocLabEnv(t, "BYOC_LAB_INSTALL="+tc.install, "BYOC_LAB_EGRESS="+tc.egress)
			sd := t.TempDir()
			out, code := byocLab(t, env, sd, byocLabNodes+byocLabEdgeIPs+`dex_up() { :; }; identity_file() { :; }; helm_install() { :; }; wait_phase() { :; }
kb() { echo "kb $*" >>"$STUB_LOG"; cat >/dev/null; }
mkdir -p "$sd/root/scripts"
printf '#!/bin/sh\nexit 0\n' >"$sd/root/scripts/kind-load-image.sh"
chmod +x "$sd/root/scripts/kind-load-image.sh"
ROOT="$sd/root"
install_b`)
			if code != 0 {
				t.Fatalf("install_b exit %d:\n%s", code, out)
			}
			b, err := os.ReadFile(filepath.Join(sd, "values-b.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			values := string(b)
			if !strings.Contains(values, tc.api) {
				t.Errorf("values-b.yaml has no remote block\n%s\n----\n%s", tc.api, values)
			}
			if tc.egress == "proxy" && strings.Contains(values, "insecureAPI") {
				t.Errorf("proxy mode still sets insecureAPI:\n%s", values)
			}
			wantCIDR := `extraEgressCIDRs: ["` + tc.cidr + `/32"]`
			if got := strings.Count(values, "extraEgressCIDRs"); (tc.cidr == "" && got != 0) || (tc.cidr != "" && (got != 1 || !strings.Contains(values, wantCIDR))) {
				t.Errorf("want %q (none in pod mode), got %d:\n%s", wantCIDR, got, values)
			}
			secret := "kb -n aerolvm-system create secret generic byoc-lab-api-ca --from-file=ca.crt=" + sd + "/api-tls/tls.crt --dry-run=client -o yaml"
			if calls := readLog(t, log); strings.Contains(calls, secret) != (tc.egress == "proxy") {
				t.Errorf("the CA Secret call %q made %v, want %v:\n%s", secret, strings.Contains(calls, secret), tc.egress == "proxy", calls)
			}
		})
	}
}

// byocLabOnlyProxyRun runs check_only443 on a B whose egress-mode file
// says egress, with the probe pod's answer and each container's log (the
// proxy's, each forwarder's) given, and returns lab.txt.
func byocLabOnlyProxyRun(t *testing.T, egress, probe string, logs map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	byocLabWrite(t, dir, map[string]string{"probe": probe})
	for name, body := range logs {
		byocLabWrite(t, dir, map[string]string{name: body})
	}
	env, _ := byocLabEnv(t, "LOGS="+dir)
	sd := t.TempDir()
	if egress != "" {
		byocLabWrite(t, sd, map[string]string{"egress-mode": egress + "\n"})
	}
	out, code := byocLab(t, env, sd, byocLabEdgeIPs+`ka() { echo 30000; }
probe() { cat "$LOGS/probe"; }
docker() { [[ "$1" == logs ]] && cat "$LOGS/$2" 2>/dev/null; }
check_only443`)
	if code != 0 {
		t.Fatalf("check_only443 exit %d:\n%s", code, out)
	}
	return readLog(t, filepath.Join(sd, "lab.txt"))
}

// TestByocLabOnlyProxy: with B behind the proxy, only443 runs onlyproxy.
// Each row breaks one thing B's way out could get wrong, and only the
// check that guards it fails.
func TestByocLabOnlyProxy(t *testing.T) {
	probe := "172.18.0.9:3128 ok\n172.18.0.8:443 no\n172.18.0.7:443 no\n172.18.0.6:443 no\n" +
		"172.18.0.2:30000 no\n172.18.0.2:30000 no\n172.18.0.2:30000 no\n172.18.0.2:6443 no\n"
	proxyLog := "proxy: :3128, CONNECT to port 443\n" +
		"connect 1 from 172.18.0.5 to 172.18.0.6:443\n" +
		"connect 2 from 172.18.0.4 to 172.18.0.7:443\n" +
		"connect 3 from 172.18.0.5 to byoc-edge-api:443\n" +
		"connect 4 from 172.18.0.3 to public.ecr.aws:443\n" +
		"connect 5 from 172.18.0.4 to 172.18.0.6:443\n" +
		"refused 6 from 172.18.0.4 to 10.0.0.1:80: not an allowed port\n"
	fromProxy := "edge: :443 -> 172.18.0.2:30000\nconn 1 from 172.18.0.9\nconn 2 from 172.18.0.9\n"
	good := func() map[string]string {
		return map[string]string{"byoc-proxy": proxyLog, "byoc-edge-link": fromProxy, "byoc-edge-join": fromProxy,
			"byoc-edge-api": "edge: :443 -> 172.18.0.2:30000 (TLS)\nconn 1 from 172.18.0.9\n"}
	}
	const (
		reach   = "onlyproxy: a pod in B reaches the proxy, and neither the forwarders nor A's own ports straight"
		tunnels = "onlyproxy: the gateways' links, the joins and B's operator's API calls went through the proxy"
		sources = "onlyproxy: every connection the forwarders took came from the proxy, none straight from B"
	)
	for _, tc := range []struct {
		name  string
		probe string
		edit  func(map[string]string)
		fail  string // the one check that fails; "" for none
	}{
		{name: "B goes out only through the proxy", probe: probe},
		{name: "a pod in B reaches the link forwarder straight", probe: strings.Replace(probe, "172.18.0.6:443 no", "172.18.0.6:443 ok", 1), fail: reach},
		{name: "a pod in B cannot reach the proxy", probe: strings.Replace(probe, "3128 ok", "3128 no", 1), fail: reach},
		{name: "the probe pod never answered", probe: "", fail: reach},
		{name: "no tunnel to the join", probe: probe, fail: tunnels, edit: func(l map[string]string) {
			l["byoc-proxy"] = strings.Replace(proxyLog, "connect 2 from 172.18.0.4 to 172.18.0.7:443\n", "", 1)
		}},
		{name: "no tunnel to the API", probe: probe, fail: tunnels, edit: func(l map[string]string) {
			l["byoc-proxy"] = strings.Replace(proxyLog, "to byoc-edge-api:443", "to 172.18.0.8:443", 1)
		}},
		{name: "the join forwarder took one straight from a B node", probe: probe, fail: sources, edit: func(l map[string]string) {
			l["byoc-edge-join"] = fromProxy + "conn 3 from 172.18.0.4\n"
		}},
		{name: "the API forwarder took none", probe: probe, fail: sources, edit: func(l map[string]string) {
			l["byoc-edge-api"] = "edge: :443 -> 172.18.0.2:30000 (TLS)\n"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := good()
			if tc.edit != nil {
				tc.edit(logs)
			}
			report := byocLabOnlyProxyRun(t, "proxy", tc.probe, logs)
			for _, check := range []string{reach, tunnels, sources} {
				want := "PASS " + check
				if check == tc.fail {
					want = "FAIL " + check
				}
				if !strings.Contains(report, want) {
					t.Errorf("want %q in:\n%s", want, report)
				}
			}
			if strings.Contains(report, "only443:") {
				t.Errorf("only443's own checks ran on a proxy-mode B:\n%s", report)
			}
		})
	}
	t.Run("the report names every tunnel's target and the refusals", func(t *testing.T) {
		report := byocLabOnlyProxyRun(t, "proxy", probe, good())
		for _, want := range []string{
			"(tunnels to 172.18.0.6:443 2, 172.18.0.7:443 1, byoc-edge-api:443 1)",
			"came from the proxy, none straight from B: link 2 (0 not from the proxy), join 2 (0 not from the proxy), api 1 (0 not from the proxy)",
			"NOTE onlyproxy: the proxy's tunnels by target: 172.18.0.6:443 2, 172.18.0.7:443 1, byoc-edge-api:443 1, public.ecr.aws:443 1",
			"NOTE onlyproxy: the proxy's refusals and failures: 1; refused 6 from 172.18.0.4 to 10.0.0.1:80: not an allowed port",
		} {
			if !strings.Contains(report, want) {
				t.Errorf("want %q in:\n%s", want, report)
			}
		}
	})
	t.Run("a direct B runs only443's own checks", func(t *testing.T) {
		report := byocLabOnlyProxyRun(t, "", probe, good())
		if strings.Contains(report, "onlyproxy:") || !strings.Contains(report, "only443:") {
			t.Errorf("a B with no egress-mode file ran onlyproxy, or not only443:\n%s", report)
		}
	})
}

// TestByocLabCutCoversTheProxy: in proxy mode the proxy is B's one way
// out, so podcut's cut takes it as well as the three forwarders. A direct
// B's cut does not name it.
func TestByocLabCutCoversTheProxy(t *testing.T) {
	for _, egress := range []string{"direct", "proxy"} {
		t.Run(egress, func(t *testing.T) {
			env, _ := byocLabEnv(t)
			sd := t.TempDir()
			byocLabWrite(t, sd, map[string]string{"egress-mode": egress + "\n"})
			out, code := byocLab(t, env, sd, byocLabNodes+byocLabEdgeIPs+`docker() { [[ "$1 $2" == "exec -i" ]] && cat >>"$sd/cut-$3.sh"; }
cut_on reject
# The EXIT trap would take the cut off again: this test reads only cut_on.
cut_mine=""`)
			if code != 0 {
				t.Fatalf("cut_on exit %d:\n%s", code, out)
			}
			for _, node := range []string{"aerolvm-byoc-b-control-plane", "aerolvm-byoc-b-worker", "aerolvm-byoc-b-worker2"} {
				script := readLog(t, filepath.Join(sd, "cut-"+node+".sh"))
				for _, ip := range []string{"172.18.0.6", "172.18.0.7", "172.18.0.8"} {
					if !strings.Contains(script, "-I BYOC-LAB 1 -d "+ip+"/32 -p tcp") {
						t.Errorf("%s: the cut leaves forwarder %s open:\n%s", node, ip, script)
					}
				}
				if got := strings.Contains(script, "-d 172.18.0.9/32"); got != (egress == "proxy") {
					t.Errorf("%s: the cut names the proxy: %v, want %v:\n%s", node, got, egress == "proxy", script)
				}
			}
		})
	}
}

// TestByocLabEdgeUpStartsTheProxy: in proxy mode edge_up makes the API's
// forwarder a TLS one, with a certificate for byoc-edge-api copied into
// it, and starts the proxy. A direct edge_up runs three plain forwarders
// and no proxy, and makes no certificate.
func TestByocLabEdgeUpStartsTheProxy(t *testing.T) {
	for _, egress := range []string{"direct", "proxy"} {
		t.Run(egress, func(t *testing.T) {
			if egress == "proxy" {
				needTools(t, "openssl")
			}
			env, log := byocLabEnv(t, "BYOC_LAB_EGRESS="+egress)
			sd := t.TempDir()
			out, code := byocLab(t, env, sd, byocLabEdgeIPs+`ka() { echo 30000; }
docker() { echo "docker $*" >>"$STUB_LOG"; }
edge_up`)
			if code != 0 {
				t.Fatalf("edge_up exit %d:\n%s", code, out)
			}
			calls := readLog(t, log)
			lab := filepath.Join(integrationDir(t), "byoc-lab")
			plain := func(name string) string {
				return "docker run -d --name byoc-edge-" + name + " --network kind -v " + lab + "/edge.py:/edge.py:ro public.ecr.aws/docker/library/python:3.12-slim python -u /edge.py 443 172.18.0.2 30000\n"
			}
			want := []string{plain("link"), plain("join")}
			gone := []string{"docker run -d --name byoc-proxy"}
			if egress == "proxy" {
				want = append(want,
					"docker create --name byoc-edge-api --network kind -v "+lab+"/edge.py:/edge.py:ro public.ecr.aws/docker/library/python:3.12-slim python -u /edge.py 443 172.18.0.2 30000 /tls/tls.crt /tls/tls.key\n",
					"docker cp "+sd+"/api-tls/. byoc-edge-api:/tls\n",
					"docker start byoc-edge-api\n",
					"docker run -d --name byoc-proxy --network kind -v "+lab+"/proxy.py:/proxy.py:ro public.ecr.aws/docker/library/python:3.12-slim python -u /proxy.py 3128\n")
				gone = []string{plain("api")}
			} else {
				want = append(want, plain("api"))
				gone = append(gone, "docker create", "docker cp")
			}
			for _, w := range want {
				if !strings.Contains(calls, w) {
					t.Errorf("no %q in:\n%s", w, calls)
				}
			}
			for _, g := range gone {
				if strings.Contains(calls, g) {
					t.Errorf("%q in:\n%s", g, calls)
				}
			}
			crt := filepath.Join(sd, "api-tls", "tls.crt")
			if egress == "direct" {
				if _, err := os.Stat(crt); !os.IsNotExist(err) {
					t.Errorf("a direct edge_up made a certificate: %v", err)
				}
				return
			}
			if c := readCert(t, crt); len(c.DNSNames) != 1 || c.DNSNames[0] != "byoc-edge-api" || time.Until(c.NotAfter) < 24*time.Hour {
				t.Errorf("the API forwarder's certificate names %v and ends %v, want byoc-edge-api and days ahead", c.DNSNames, c.NotAfter)
			}
			if fi, err := os.Stat(filepath.Join(sd, "api-tls", "tls.key")); err != nil || fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("the key is open to others: %v %v", fi, err)
			}
		})
	}
}

// TestByocLabAPIKeyIsTheOwners: api_tls makes the API forwarder's key
// open to its owner alone, also with an openssl that writes its files
// through the umask, as an older one does. (A new openssl makes a key
// 0600 by itself, so edge_up's test cannot see this.)
func TestByocLabAPIKeyIsTheOwners(t *testing.T) {
	env, _ := byocLabEnv(t)
	sd, fake := t.TempDir(), t.TempDir()
	byocLabWrite(t, fake, map[string]string{"openssl": `#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in -keyout) k="$2"; shift ;; -out) o="$2"; shift ;; esac
  shift
done
echo key >"$k"
echo cert >"$o"
`})
	if err := os.Chmod(filepath.Join(fake, "openssl"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, code := byocLab(t, env, sd, `PATH="`+fake+`:$PATH"
umask 022
api_tls`)
	if code != 0 {
		t.Fatalf("api_tls exit %d:\n%s", code, out)
	}
	for _, f := range []string{"tls.key", "tls.crt"} {
		if fi, err := os.Stat(filepath.Join(sd, "api-tls", f)); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is open to others: %v %v", f, fi, err)
		}
	}
}

// TestByocLabUpRecordsItsEgress: up keeps the egress mode for the steps
// that run later, needs openssl only in proxy mode, and says the mode in
// its PASS line. A mode it does not know stops lab.sh before anything.
func TestByocLabUpRecordsItsEgress(t *testing.T) {
	for _, egress := range []string{"", "direct", "proxy"} {
		t.Run("BYOC_LAB_EGRESS="+egress, func(t *testing.T) {
			env, log := byocLabEnv(t, "BYOC_LAB_EGRESS="+egress)
			sd := t.TempDir()
			out, code := byocLab(t, env, sd, `helm=fakehelm
fakehelm() { echo v3.22.1; }
need() { echo "need $1" >>"$STUB_LOG"; }
for f in ports_free check_owner disk_room build_images make_cluster cert_manager load_images install_a edge_up firewall node_dns enroll install_b auth gate_snap root_wait; do
  eval "$f() { :; }"
done
up`)
			if code != 0 {
				t.Fatalf("up exit %d:\n%s", code, out)
			}
			mode := egress
			if mode == "" {
				mode = "direct"
			}
			if got := strings.TrimSpace(readLog(t, filepath.Join(sd, "egress-mode"))); got != mode {
				t.Errorf("egress-mode = %q, want %q", got, mode)
			}
			if got := strings.Contains(readLog(t, log), "need openssl"); got != (mode == "proxy") {
				t.Errorf("up needs openssl: %v, want %v", got, mode == "proxy")
			}
			line := "PASS up: cell A (controlOnly) and cell B (remote, default install) are Ready"
			if mode == "proxy" {
				line = "PASS up: cell A (controlOnly) and cell B (remote, default install, out only through a proxy) are Ready"
			}
			if report := readLog(t, filepath.Join(sd, "lab.txt")); !strings.Contains(report, line) {
				t.Errorf("want %q in:\n%s", line, report)
			}
		})
	}
	t.Run("an unknown mode", func(t *testing.T) {
		env, log := byocLabEnv(t, "BYOC_LAB_EGRESS=socks")
		out, code := byocLab(t, env, t.TempDir(), `up`)
		if code == 0 || !strings.Contains(out, "BYOC_LAB_EGRESS is direct or proxy, got socks") || readLog(t, log) != "" {
			t.Errorf("exit %d, want a stop before any call:\n%s\n%s", code, out, readLog(t, log))
		}
	})
}

// TestByocLabDownTakesTheProxy: down removes the proxy with the
// forwarders, and keeps both when cell A is another state folder's.
func TestByocLabDownTakesTheProxy(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  []string
		gone bool
	}{
		{name: "no cluster left: the forwarders and the proxy go", gone: true},
		{name: "cell A is another folder's: all kept", env: []string{"KIND_CLUSTERS=aerolvm-byoc-a", "OWNER_LABEL=someone-else"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, log := byocLabEnv(t, tc.env...)
			out, _ := byocLab(t, env, t.TempDir(), `down`)
			calls := readLog(t, log)
			for _, c := range []string{"byoc-edge-link", "byoc-edge-join", "byoc-edge-api", "byoc-proxy"} {
				if got := strings.Contains(calls, "docker rm -f "+c+"\n"); got != tc.gone {
					t.Errorf("docker rm -f %s: %v, want %v:\n%s\n%s", c, got, tc.gone, calls, out)
				}
			}
		})
	}
}

// TestByocLabLogsKeepsTheProxyLog: in proxy mode logs keeps the proxy's
// log with the pods' and notes its tunnels; a direct B has none.
func TestByocLabLogsKeepsTheProxyLog(t *testing.T) {
	const proxyLog = "proxy: :3128, CONNECT to port 443\nconnect 1 from 172.18.0.5 to 172.18.0.6:443\nconnect 2 from 172.18.0.4 to 172.18.0.7:443\n"
	for _, egress := range []string{"direct", "proxy"} {
		t.Run(egress, func(t *testing.T) {
			env, _ := byocLabEnv(t, "PROXY_LOG="+proxyLog)
			sd := t.TempDir()
			byocLabWrite(t, sd, map[string]string{"egress-mode": egress + "\n"})
			out, code := byocLab(t, env, sd, `counters() { :; }; cell_pins() { :; }; evidence() { :; }
docker() { [[ "$1 $2" == "logs byoc-proxy" ]] && printf '%s' "$PROXY_LOG"; }
logs`)
			if code != 0 {
				t.Fatalf("logs exit %d:\n%s", code, out)
			}
			kept := filepath.Join(sd, "evidence", "logs", "proxy.log")
			if egress == "direct" {
				if _, err := os.Stat(kept); !os.IsNotExist(err) {
					t.Errorf("a direct B kept a proxy log: %v", err)
				}
				return
			}
			if got := readLog(t, kept); got != proxyLog {
				t.Errorf("proxy.log = %q, want %q", got, proxyLog)
			}
			if report := readLog(t, filepath.Join(sd, "lab.txt")); !strings.Contains(report, "NOTE logs: the proxy's log, 2 tunnels; log "+kept) {
				t.Errorf("no NOTE of the proxy's log in:\n%s", report)
			}
		})
	}
}

// byocLabPy starts one of the lab's Python stand-ins (proxy.py, edge.py)
// on a free port (listen port 0) and returns that port, read from its
// first line, and its output so far.
func byocLabPy(t *testing.T, script string, args ...string) (int, func() string) {
	t.Helper()
	needTools(t, "python3")
	var out lockedBuffer
	cmd := exec.Command("python3", append([]string{"-I", "-u", filepath.Join(integrationDir(t), "byoc-lab", script)}, args...)...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	first := regexp.MustCompile(`^(?:edge|proxy): :(\d+)[ ,]`)
	var port int
	if !waitFor(10*time.Second, func() bool {
		if m := first.FindStringSubmatch(out.String()); m != nil {
			port, _ = strconv.Atoi(m[1])
		}
		return port > 0
	}) {
		t.Fatalf("%s named no port:\n%s", script, out.String())
	}
	return port, out.String
}

// byocLabEcho listens on loopback and sends back what it reads.
func byocLabEcho(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// byocLabRoundTrip writes msg on c and reads it back.
func byocLabRoundTrip(t *testing.T, r *bufio.Reader, c net.Conn, msg string) {
	t.Helper()
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	got, err := r.ReadString('\n')
	if err != nil || got != msg {
		t.Fatalf("read %q, %v; want %q", got, err, msg)
	}
}

// TestByocLabProxyTunnels: proxy.py opens a tunnel only to an allowed
// port, answers 200 and passes bytes both ways, also bytes sent right
// behind the request head. Another port gets 403, a request that is not
// CONNECT 405, and an allowed port with nothing on it 502. Its log names
// each, and never a header: Proxy-Authorization holds a password.
func TestByocLabProxyTunnels(t *testing.T) {
	echo := byocLabEcho(t)
	port, log := byocLabPy(t, "proxy.py", "0", strconv.Itoa(echo), "1")
	target := "127.0.0.1:" + strconv.Itoa(echo)
	// ask sends head (and anything after it) and returns the status line,
	// with the connection and its reader past the answer's head.
	ask := func(t *testing.T, head string) (string, *bufio.Reader, net.Conn) {
		t.Helper()
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := c.Write([]byte(head)); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(c)
		status, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("no answer to %q: %v", head, err)
		}
		for {
			if l, err := r.ReadString('\n'); err != nil || l == "\r\n" {
				break
			}
		}
		return strings.TrimSpace(status), r, c
	}
	t.Run("a tunnel to an allowed port", func(t *testing.T) {
		status, r, c := ask(t, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\nProxy-Authorization: Basic c2VjcmV0LXBhc3N3b3Jk\r\n\r\n")
		if status != "HTTP/1.1 200 Connection established" {
			t.Fatalf("status %q", status)
		}
		byocLabRoundTrip(t, r, c, "ping\n")
		byocLabRoundTrip(t, r, c, "and again\n")
	})
	t.Run("bytes right behind the head go through the tunnel", func(t *testing.T) {
		status, r, _ := ask(t, "CONNECT "+target+" HTTP/1.1\r\n\r\nearly\n")
		if status != "HTTP/1.1 200 Connection established" {
			t.Fatalf("status %q", status)
		}
		if got, err := r.ReadString('\n'); err != nil || got != "early\n" {
			t.Fatalf("read %q, %v; want the early bytes back", got, err)
		}
	})
	for _, tc := range []struct{ name, head, status string }{
		{"a port that is not allowed", "CONNECT 127.0.0.1:2 HTTP/1.1\r\n\r\n", "HTTP/1.1 403 Forbidden"},
		{"a request that is not CONNECT", "GET http://" + target + "/ HTTP/1.1\r\n\r\n", "HTTP/1.1 405 Method Not Allowed"},
		{"an allowed port with nothing on it", "CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n", "HTTP/1.1 502 Bad Gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if status, _, _ := ask(t, tc.head); status != tc.status {
				t.Errorf("status %q, want %q", status, tc.status)
			}
		})
	}
	wants := []*regexp.Regexp{
		regexp.MustCompile(`(?m)^proxy: :\d+, CONNECT to port 1 ` + strconv.Itoa(echo) + `$`),
		regexp.MustCompile(`(?m)^connect \d+ from 127\.0\.0\.1 to ` + regexp.QuoteMeta(target) + `$`),
		regexp.MustCompile(`(?m)^refused \d+ from 127\.0\.0\.1 to 127\.0\.0\.1:2: not an allowed port$`),
		regexp.MustCompile(`(?m)^refused \d+ from 127\.0\.0\.1: GET, not CONNECT$`),
		regexp.MustCompile(`(?m)^failed \d+ from 127\.0\.0\.1 to 127\.0\.0\.1:1: `),
	}
	if !waitFor(5*time.Second, func() bool {
		for _, w := range wants {
			if !w.MatchString(log()) {
				return false
			}
		}
		return true
	}) {
		t.Errorf("the log lacks one of %v:\n%s", wants, log())
	}
	if l := log(); strings.Contains(l, "c2VjcmV0") || strings.Contains(strings.ToLower(l), "authorization") {
		t.Errorf("the log holds a header:\n%s", l)
	}
}

// byocLabCert writes a self-signed certificate for name, as api_tls
// makes, and its key, and returns their paths and the certificate's PEM.
func byocLabCert(t *testing.T, name string) (string, string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	byocLabWrite(t, dir, map[string]string{"tls.crt": string(crt), "tls.key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))})
	return filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), crt
}

// TestByocLabEdgeServesTLS: given a certificate, edge.py serves TLS and
// passes the plain bytes on (the API's forwarder in proxy mode). A client
// that trusts the certificate gets through, on more than one connection;
// one that does not, or asks for another name, is refused. Each
// connection is logged as before.
func TestByocLabEdgeServesTLS(t *testing.T) {
	echo := byocLabEcho(t)
	crt, key, pemCrt := byocLabCert(t, "byoc-edge-api")
	port, log := byocLabPy(t, "edge.py", "0", "127.0.0.1", strconv.Itoa(echo), crt, key)
	addr := "127.0.0.1:" + strconv.Itoa(port)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemCrt)
	dial := func(cfg *tls.Config) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	}
	for i := 0; i < 2; i++ {
		c, err := dial(&tls.Config{RootCAs: pool, ServerName: "byoc-edge-api", MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatalf("connection %d: %v", i+1, err)
		}
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		byocLabRoundTrip(t, bufio.NewReader(c), c, "GET /v1/cluster/members HTTP/1.1\n")
		_ = c.Close()
	}
	for _, tc := range []struct {
		name string
		cfg  *tls.Config
	}{
		{"a client that does not trust the certificate", &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "byoc-edge-api"}},
		{"a client that asks for another name", &tls.Config{RootCAs: pool, ServerName: "byoc-edge-link"}},
	} {
		if c, err := dial(tc.cfg); err == nil {
			_ = c.Close()
			t.Errorf("%s got through", tc.name)
		}
	}
	first := regexp.MustCompile(`(?m)^edge: :` + strconv.Itoa(port) + ` -> 127\.0\.0\.1:` + strconv.Itoa(echo) + ` \(TLS\)$`)
	if !waitFor(5*time.Second, func() bool {
		return first.MatchString(log()) && strings.Contains(log(), "conn 1 from 127.0.0.1\n") && strings.Contains(log(), "conn 2 from 127.0.0.1\n")
	}) {
		t.Errorf("want the TLS start line and conn 1 and 2 from 127.0.0.1 in:\n%s", log())
	}
}

// TestByocLabEdgePassesBytes: with no certificate, edge.py still passes
// bytes untouched (the link and join forwarders, and every forwarder in
// direct mode), and names its real port when given port 0.
func TestByocLabEdgePassesBytes(t *testing.T) {
	echo := byocLabEcho(t)
	port, log := byocLabPy(t, "edge.py", "0", "127.0.0.1", strconv.Itoa(echo))
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	byocLabRoundTrip(t, bufio.NewReader(c), c, "\x16\x03\x01 raw bytes\n")
	first := regexp.MustCompile(`(?m)^edge: :` + strconv.Itoa(port) + ` -> 127\.0\.0\.1:` + strconv.Itoa(echo) + `$`)
	if !waitFor(5*time.Second, func() bool { return first.MatchString(log()) && strings.Contains(log(), "conn 1 from 127.0.0.1\n") }) {
		t.Errorf("want the start line and conn 1 from 127.0.0.1 in:\n%s", log())
	}
}
