package config

import (
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Exercises the validation branches of Load that the happy-path tests skip.
// Each case sets the minimum env to reach one error return.

func TestLoad_HappyPathMinimal(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PATToken != "operator-pat" {
		t.Fatalf("PATToken = %q", cfg.PATToken)
	}
	// Defaults should be populated.
	if cfg.APIPort == 0 || cfg.DBPath == "" {
		t.Fatalf("expected defaults populated, got %+v", cfg)
	}
}

// TestLoad_TLSIssuer (§5.10 PC-5): an internal ACME CA and its root, or
// Caddy's own CA, for custom-domain certificates without the internet.
func TestLoad_TLSIssuer(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("SB_TLS_ACME_CA", " https://ca.bank.internal/acme/acme/directory ")
	t.Setenv("SB_TLS_ACME_CA_ROOT", "/etc/sandboxd/bank-root.pem")
	t.Setenv("SB_TLS_ISSUER", " ACME ")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLSACMECA != "https://ca.bank.internal/acme/acme/directory" || cfg.TLSACMECARoot != "/etc/sandboxd/bank-root.pem" || cfg.TLSIssuer != TLSIssuerACME {
		t.Fatalf("cfg = %q %q %q", cfg.TLSACMECA, cfg.TLSACMECARoot, cfg.TLSIssuer)
	}
	t.Setenv("SB_TLS_ACME_CA", "")
	t.Setenv("SB_TLS_ACME_CA_ROOT", "")
	t.Setenv("SB_TLS_ISSUER", "internal")
	if cfg, err = Load(); err != nil || cfg.TLSIssuer != TLSIssuerInternal {
		t.Fatalf("internal: %q, %v", cfg.TLSIssuer, err)
	}
}

func TestLoad_MissingPATToken(t *testing.T) {
	// Ensure no inherited token.
	t.Setenv("SB_PAT_TOKEN", "")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "SB_PAT_TOKEN is required") {
		t.Fatalf("err = %v, want SB_PAT_TOKEN required", err)
	}
}

func TestLoad_ValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "otel metrics interval",
			env:  map[string]string{"SB_OTEL_METRICS_ENABLED": "true", "SB_OTEL_METRICS_INTERVAL": "0s"},
			want: "SB_OTEL_METRICS_INTERVAL",
		},
		{
			name: "otel traces sample ratio",
			env:  map[string]string{"SB_OTEL_TRACES_ENABLED": "true", "SB_OTEL_TRACES_SAMPLE_RATIO": "2"},
			want: "SB_OTEL_TRACES_SAMPLE_RATIO",
		},
		{
			name: "image pull max concurrent negative",
			env:  map[string]string{"SB_IMAGE_PULL_MAX_CONCURRENT": "-1"},
			want: "SB_IMAGE_PULL_MAX_CONCURRENT",
		},
		{
			name: "image pull failure backoff negative",
			env:  map[string]string{"SB_IMAGE_PULL_FAILURE_BACKOFF": "-1s"},
			want: "SB_IMAGE_PULL_FAILURE_BACKOFF must be >= 0",
		},
		{
			name: "docker bridge slots negative",
			env:  map[string]string{"SB_DOCKER_BRIDGE_SLOTS": "-1"},
			want: "SB_DOCKER_BRIDGE_SLOTS must be >= 0",
		},
		{
			name: "auto import without hooks url",
			env:  map[string]string{"SB_AUTO_IMPORT_ENABLED": "true"},
			want: "SB_AUTO_IMPORT_HOOKS_URL",
		},
		{
			name: "snapshot push without cluster id",
			env:  map[string]string{"SB_SNAPSHOT_PUSH_ENABLED": "true"},
			want: "SB_AUTO_IMPORT_CLUSTER_ID",
		},
		{
			name: "toolbox mount path relative",
			env:  map[string]string{"SB_TOOLBOX_MOUNT_PATH": "relative/path"},
			want: "SB_TOOLBOX_MOUNT_PATH",
		},
		{
			name: "invalid runtime",
			env:  map[string]string{"SB_CONTAINER_RUNTIME": "bogus"},
			want: "invalid SB_CONTAINER_RUNTIME",
		},
		{
			name: "firecracker as host default rejected",
			env:  map[string]string{"SB_CONTAINER_RUNTIME": "firecracker"},
			want: "not allowed as the host default",
		},
		{
			name: "enable firecracker with bad tap pool size",
			env:  map[string]string{"SB_ENABLE_FIRECRACKER": "true", "SB_FIRECRACKER_TAP_POOL_SIZE": "0"},
			want: "SB_FIRECRACKER_TAP_POOL_SIZE must be > 0",
		},
		{
			name: "auto import bad retention suffix",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_AUTO_IMPORT_RETENTION_SUFFIX": "nodashes",
			},
			want: "SB_AUTO_IMPORT_RETENTION_SUFFIX must be `--` and then lowercase letters and digits",
		},
		{
			name: "invalid l4 port range",
			env:  map[string]string{"SB_L4_PORT_RANGE_START": "999", "SB_L4_PORT_RANGE_END": "1000"},
			want: "invalid SB_L4_PORT_RANGE_START/END",
		},
		// Domain mode: the flag applies there, and it is on by default.
		{
			name: "hostport redirect port inside the l4 pool",
			env:  map[string]string{"SB_DOMAIN": "sandbox.example.com", "SB_HOSTPORT_REDIRECT_PORT": "22500"},
			want: "invalid SB_HOSTPORT_REDIRECT_PORT 22500",
		},
		{
			name: "hostport redirect port out of range",
			env:  map[string]string{"SB_DOMAIN": "sandbox.example.com", "SB_INGRESS_PROXY_ROUTING": "true", "SB_HOSTPORT_REDIRECT_PORT": "0"},
			want: "invalid SB_HOSTPORT_REDIRECT_PORT 0",
		},
		{
			name: "route dns link addr is not an ip:port",
			env:  map[string]string{"SB_ROUTE_DNS_LINK_ADDR": "aerolvm-rt:53053"},
			want: "invalid SB_ROUTE_DNS_LINK_ADDR",
		},
		{
			name: "route dns link addr is a wildcard",
			env:  map[string]string{"SB_ROUTE_DNS_LINK_ADDR": "0.0.0.0:53053"},
			want: "invalid SB_ROUTE_DNS_LINK_ADDR",
		},
		{
			name: "route dns link addr has no port",
			env:  map[string]string{"SB_ROUTE_DNS_LINK_ADDR": "169.254.53.53"},
			want: "invalid SB_ROUTE_DNS_LINK_ADDR",
		},
		{
			name: "node role without cluster",
			env:  map[string]string{"SB_NODE_ROLE": "worker"},
			want: "requires SB_ENABLE_CLUSTER=true",
		},
		{
			name: "cluster bootstrap requires server role",
			env: map[string]string{
				"SB_ENABLE_CLUSTER":               "true",
				"SB_CLUSTER_BOOTSTRAP":            "true",
				"SB_CLUSTER_INSECURE_GOSSIP":      "true",
				"SB_CLUSTER_INSECURE_CREDENTIALS": "true",
				"SB_NODE_ROLE":                    "worker,ingress",
			},
			want: "may bootstrap a cluster",
		},
		{
			name: "cluster negative auto voters",
			env: map[string]string{
				"SB_ENABLE_CLUSTER":               "true",
				"SB_CLUSTER_BOOTSTRAP":            "true",
				"SB_CLUSTER_INSECURE_GOSSIP":      "true",
				"SB_CLUSTER_INSECURE_CREDENTIALS": "true",
				"SB_CLUSTER_MAX_AUTO_VOTERS":      "-1",
			},
			want: "SB_CLUSTER_MAX_AUTO_VOTERS must be >= 0",
		},
		{
			name: "cluster negative pending per worker",
			env: map[string]string{
				"SB_ENABLE_CLUSTER":                        "true",
				"SB_CLUSTER_BOOTSTRAP":                     "true",
				"SB_CLUSTER_INSECURE_GOSSIP":               "true",
				"SB_CLUSTER_INSECURE_CREDENTIALS":          "true",
				"SB_CLUSTER_CREATE_MAX_PENDING_PER_WORKER": "-1",
			},
			want: "SB_CLUSTER_CREATE_MAX_PENDING_PER_WORKER must be >= 0",
		},
		{
			name: "cluster negative reserve apply limit",
			env: map[string]string{
				"SB_ENABLE_CLUSTER":               "true",
				"SB_CLUSTER_BOOTSTRAP":            "true",
				"SB_CLUSTER_INSECURE_GOSSIP":      "true",
				"SB_CLUSTER_INSECURE_CREDENTIALS": "true",
				"SB_CLUSTER_RESERVE_APPLY_LIMIT":  "-1",
			},
			want: "SB_CLUSTER_RESERVE_APPLY_LIMIT must be >= 0",
		},
		{
			name: "cluster orphan retry rate below one",
			env: map[string]string{
				"SB_ENABLE_CLUSTER":               "true",
				"SB_CLUSTER_BOOTSTRAP":            "true",
				"SB_CLUSTER_INSECURE_GOSSIP":      "true",
				"SB_CLUSTER_INSECURE_CREDENTIALS": "true",
				"SB_CLUSTER_ORPHAN_RETRY_RATE":    "0",
			},
			want: "SB_CLUSTER_ORPHAN_RETRY_RATE must be >= 1",
		},
		{
			name: "auto import reconcile interval must be positive",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":            "true",
				"SB_AUTO_IMPORT_HOOKS_URL":          "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":         "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH":   "/tmp/pat",
				"SB_AUTO_IMPORT_RECONCILE_INTERVAL": "0s",
			},
			want: "SB_AUTO_IMPORT_RECONCILE_INTERVAL must be > 0",
		},
		{
			name: "auto import with both AOCR registry hosts cleared",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_MIRROR_PUSH_HOST":             "",
				"SB_IMAGE_DISTRIBUTION_AOCR_HOST": envClearSentinel,
			},
			want: "SB_MIRROR_PUSH_HOST and SB_IMAGE_DISTRIBUTION_AOCR_HOST are both empty",
		},
		{
			name: "auto import with a push host that is a URL",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_MIRROR_PUSH_HOST":             "https://aocr.example.com",
			},
			want: `SB_MIRROR_PUSH_HOST must be a bare AOCR registry host (like aocr.aerol.ai) when SB_AUTO_IMPORT_ENABLED=true, got "https://aocr.example.com"`,
		},
		{
			name: "auto import with a push host with a space, AOCR host good",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_MIRROR_PUSH_HOST":             "aocr example.com",
				"SB_IMAGE_DISTRIBUTION_AOCR_HOST": "aocr.example.com",
			},
			want: `SB_MIRROR_PUSH_HOST must be a bare AOCR registry host`,
		},
		{
			name: "auto import with no push host and an AOCR host with a path",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_IMAGE_DISTRIBUTION_AOCR_HOST": "aocr.example.com/v2",
			},
			want: `SB_IMAGE_DISTRIBUTION_AOCR_HOST must be a bare AOCR registry host (like aocr.aerol.ai) when SB_AUTO_IMPORT_ENABLED=true, got "aocr.example.com/v2"`,
		},
		{
			name: "auto import with no push host and an AOCR host with a space",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_IMAGE_DISTRIBUTION_AOCR_HOST": "aocr example.com",
			},
			want: `SB_IMAGE_DISTRIBUTION_AOCR_HOST must be a bare AOCR registry host`,
		},
		// AOCR's SUFFIX_PATTERN refuses each of these with a 400, on every
		// import, so Load refuses them at start.
		{
			name: "auto import retention suffix with a capital",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_AUTO_IMPORT_RETENTION_SUFFIX": "--Idle-90d",
			},
			want: `SB_AUTO_IMPORT_RETENTION_SUFFIX must be ` + "`--`" + ` and then lowercase letters and digits, in words joined by single dashes, under 128 characters (like --idle-90d), got "--Idle-90d"`,
		},
		{
			name: "auto import retention suffix with an underscore",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_AUTO_IMPORT_RETENTION_SUFFIX": "--idle_90d",
			},
			want: `got "--idle_90d"`,
		},
		{
			name: "auto import retention suffix that is only dashes",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_AUTO_IMPORT_RETENTION_SUFFIX": "--",
			},
			want: `got "--"`,
		},
		{
			name: "auto import retention suffix too long for any tag",
			env: map[string]string{
				"SB_AUTO_IMPORT_ENABLED":          "true",
				"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_AUTO_IMPORT_RETENTION_SUFFIX": "--" + strings.Repeat("a", 126),
			},
			want: "SB_AUTO_IMPORT_RETENTION_SUFFIX must be",
		},
		{
			name: "snapshot push reconcile interval must be positive",
			env: map[string]string{
				"SB_SNAPSHOT_PUSH_ENABLED":            "true",
				"SB_AUTO_IMPORT_CLUSTER_ID":           "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH":     "/tmp/pat",
				"SB_SNAPSHOT_PUSH_RECONCILE_INTERVAL": "0s",
			},
			want: "SB_SNAPSHOT_PUSH_RECONCILE_INTERVAL must be > 0",
		},
		{
			name: "snapshot push max inflight must be positive",
			env: map[string]string{
				"SB_SNAPSHOT_PUSH_ENABLED":        "true",
				"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
				"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
				"SB_SNAPSHOT_PUSH_MAX_IN_FLIGHT":  "0",
			},
			want: "SB_SNAPSHOT_PUSH_MAX_IN_FLIGHT must be > 0",
		},
		{
			name: "fleet contract refresh must be positive",
			env: map[string]string{
				"SB_FLEET_ENABLED":          "true",
				"SB_FLEET_ENDPOINT":         "https://fleet.aerol.ai",
				"SB_FLEET_TOKEN":            "token",
				"SB_FLEET_CONTRACT_REFRESH": "0s",
			},
			want: "SB_FLEET_CONTRACT_REFRESH must be > 0",
		},
		{
			name: "serverless direct bypass requires positive netstats poll",
			env: map[string]string{
				"SB_HTTP_WAKE_DIRECT_BYPASS_ENABLED": "true",
				"SB_NETSTATS_POLL_INTERVAL":          "0s",
			},
			want: "SB_NETSTATS_POLL_INTERVAL must be > 0",
		},
		{
			name: "serverless direct bypass requires positive reconcile interval",
			env: map[string]string{
				"SB_L4_WAKE_DIRECT_BYPASS_ENABLED": "true",
				"SB_RECONCILE_INTERVAL":            "0s",
			},
			want: "SB_RECONCILE_INTERVAL must be > 0",
		},
		{
			name: "serverless l4 pending per sandbox must be positive",
			env:  map[string]string{"SB_L4_WAKE_MAX_PENDING_PER_SANDBOX": "0"},
			want: "SB_L4_WAKE_MAX_PENDING_PER_SANDBOX must be > 0",
		},
		{
			name: "serverless l4 pending global must be positive",
			env:  map[string]string{"SB_L4_WAKE_MAX_PENDING_GLOBAL": "0"},
			want: "SB_L4_WAKE_MAX_PENDING_GLOBAL must be > 0",
		},
		{
			name: "serverless l4 active per sandbox must be positive",
			env:  map[string]string{"SB_L4_WAKE_MAX_ACTIVE_PER_SANDBOX": "0"},
			want: "SB_L4_WAKE_MAX_ACTIVE_PER_SANDBOX must be > 0",
		},
		{
			name: "serverless l4 active global must be positive",
			env:  map[string]string{"SB_L4_WAKE_MAX_ACTIVE_GLOBAL": "0"},
			want: "SB_L4_WAKE_MAX_ACTIVE_GLOBAL must be > 0",
		},
		{
			name: "serverless http pending per sandbox must be positive",
			env:  map[string]string{"SB_HTTP_WAKE_MAX_PENDING_PER_SANDBOX": "0"},
			want: "SB_HTTP_WAKE_MAX_PENDING_PER_SANDBOX must be > 0",
		},
		{
			name: "serverless http pending global must be positive",
			env:  map[string]string{"SB_HTTP_WAKE_MAX_PENDING_GLOBAL": "0"},
			want: "SB_HTTP_WAKE_MAX_PENDING_GLOBAL must be > 0",
		},
		{
			name: "serverless http global buffer must be positive",
			env:  map[string]string{"SB_HTTP_WAKE_MAX_BUFFER_GLOBAL": "0"},
			want: "SB_HTTP_WAKE_MAX_BUFFER_GLOBAL must be > 0",
		},
		{
			name: "serverless wake start concurrency must be positive",
			env:  map[string]string{"SB_WAKE_START_CONCURRENCY": "0"},
			want: "SB_WAKE_START_CONCURRENCY must be > 0",
		},
		{
			name: "tls issuer must be known",
			env:  map[string]string{"SB_TLS_ISSUER": "letsencrypt"},
			want: "SB_TLS_ISSUER must be",
		},
		{
			name: "internal tls issuer takes no acme ca",
			env:  map[string]string{"SB_TLS_ISSUER": "internal", "SB_TLS_ACME_CA": "https://ca.bank.internal/acme/acme/directory"},
			want: "don't apply when SB_TLS_ISSUER=internal",
		},
		{
			name: "acme ca must be https",
			env:  map[string]string{"SB_TLS_ACME_CA": "http://ca.bank.internal/directory"},
			want: "SB_TLS_ACME_CA must be an https ACME directory URL",
		},
		{
			name: "acme ca root must be absolute",
			env:  map[string]string{"SB_TLS_ACME_CA": "https://ca.bank.internal/directory", "SB_TLS_ACME_CA_ROOT": "root.pem"},
			want: "SB_TLS_ACME_CA_ROOT must be an absolute path",
		},
		{
			name: "custom domains require domain",
			env: map[string]string{
				"SB_ENABLE_CUSTOM_DOMAINS": "true",
				"SB_DOMAIN":                "",
			},
			want: "SB_DOMAIN must be set when SB_ENABLE_CUSTOM_DOMAINS=true",
		},
		{
			name: "custom domains max per sandbox must be positive",
			env: map[string]string{
				"SB_ENABLE_CUSTOM_DOMAINS":          "true",
				"SB_DOMAIN":                         "example.test",
				"SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX": "0",
			},
			want: "SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX must be > 0",
		},
		{
			name: "custom domains tls burst must be positive",
			env: map[string]string{
				"SB_ENABLE_CUSTOM_DOMAINS": "true",
				"SB_DOMAIN":                "example.test",
				"SB_TLS_ON_DEMAND_BURST":   "0",
			},
			want: "SB_TLS_ON_DEMAND_BURST must be > 0",
		},
		{
			name: "custom domains tls interval must be positive",
			env: map[string]string{
				"SB_ENABLE_CUSTOM_DOMAINS":  "true",
				"SB_DOMAIN":                 "example.test",
				"SB_TLS_ON_DEMAND_INTERVAL": "0s",
			},
			want: "SB_TLS_ON_DEMAND_INTERVAL must be > 0",
		},
		{
			name: "custom domains require positive budget fraction",
			env: map[string]string{
				"SB_ENABLE_CUSTOM_DOMAINS":       "true",
				"SB_DOMAIN":                      "example.test",
				"SB_ACME_DAEMON_BUDGET_FRACTION": "1",
			},
			want: "SB_ACME_DAEMON_BUDGET_FRACTION must be in (0, 1)",
		},
		{
			name: "custom domains require positive budget capacity",
			env: map[string]string{
				"SB_ENABLE_CUSTOM_DOMAINS":       "true",
				"SB_DOMAIN":                      "example.test",
				"SB_ACME_DAEMON_BUDGET_CAPACITY": "0",
			},
			want: "SB_ACME_DAEMON_BUDGET_CAPACITY must be > 0",
		},
		{
			name: "custom domains require positive budget window",
			env: map[string]string{
				"SB_ENABLE_CUSTOM_DOMAINS":     "true",
				"SB_DOMAIN":                    "example.test",
				"SB_ACME_DAEMON_BUDGET_WINDOW": "0s",
			},
			want: "SB_ACME_DAEMON_BUDGET_WINDOW must be > 0",
		},
		{
			name: "firecracker requires non negative jailer ids",
			env: map[string]string{
				"SB_ENABLE_FIRECRACKER": "true",
				"SB_JAILER_UID":         "-1",
			},
			want: "SB_JAILER_UID/SB_JAILER_GID must be >= 0",
		},
		{
			name: "firecracker under the jailer refuses root's uid",
			env: map[string]string{
				"SB_ENABLE_FIRECRACKER": "true",
				"SB_JAILER_UID":         "0",
			},
			want: "SB_JAILER_UID/SB_JAILER_GID must not be 0, root (got 0/61002)",
		},
		{
			name: "firecracker under the jailer refuses root's group",
			env: map[string]string{
				"SB_ENABLE_FIRECRACKER": "true",
				"SB_JAILER_UID":         "996",
				"SB_JAILER_GID":         "0",
			},
			want: "SB_JAILER_UID/SB_JAILER_GID must not be 0, root (got 996/0)",
		},
		{
			name: "firecracker under the jailer refuses (uid_t)-1 as its uid",
			env: map[string]string{
				"SB_ENABLE_FIRECRACKER": "true",
				"SB_JAILER_UID":         "4294967295",
			},
			want: "SB_JAILER_UID/SB_JAILER_GID must be at most 4294967294 (got 4294967295/61002)",
		},
		{
			name: "firecracker under the jailer refuses a gid past 32 bits",
			env: map[string]string{
				"SB_ENABLE_FIRECRACKER": "true",
				"SB_JAILER_UID":         "996",
				"SB_JAILER_GID":         "4294967296",
			},
			want: "SB_JAILER_UID/SB_JAILER_GID must be at most 4294967294 (got 996/4294967296)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

// SB_INGRESS_PROXY_ROUTING defaults on where it applies, a node with Caddy
// and a domain, and is cleared where it cannot apply (plans/cluster-phase-2.md
// §4.3), so a local or IP-mode node never refuses it at boot.
func TestLoad_IngressProxyRoutingDefault(t *testing.T) {
	const domain = "sandbox.example.com"
	cases := []struct {
		name string
		env  map[string]string
		want bool
	}{
		{"domain mode: on by default", map[string]string{"SB_DOMAIN": domain}, true},
		{"domain mode, turned off", map[string]string{"SB_DOMAIN": domain, "SB_INGRESS_PROXY_ROUTING": "false"}, false},
		{"IP mode: not applicable", map[string]string{"SB_PUBLIC_HOST": "203.0.113.10"}, false},
		{"IP mode, set on: still not applicable", map[string]string{"SB_PUBLIC_HOST": "203.0.113.10", "SB_INGRESS_PROXY_ROUTING": "true"}, false},
		{"Caddy off (local mode): not applicable", map[string]string{"SB_DOMAIN": domain, "SB_ENABLE_CADDY": "false"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			t.Setenv("SB_DOMAIN", "")
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if cfg.IngressProxyRouting != tc.want {
				t.Fatalf("IngressProxyRouting = %v, want %v", cfg.IngressProxyRouting, tc.want)
			}
			if cfg.IngressProxyRoutingApplies() != (cfg.EnableCaddy && cfg.Domain != "") {
				t.Fatalf("IngressProxyRoutingApplies = %v with caddy=%v domain=%q", cfg.IngressProxyRoutingApplies(), cfg.EnableCaddy, cfg.Domain)
			}
			// The redirect listener is a control port only where it opens.
			hasRedirect := false
			for _, p := range cfg.NodeControlPorts() {
				hasRedirect = hasRedirect || int(p) == cfg.HostPortRedirectPort
			}
			if hasRedirect != tc.want {
				t.Fatalf("redirect port %d guarded = %v, want %v", cfg.HostPortRedirectPort, hasRedirect, tc.want)
			}
		})
	}
}

// Before the default flip, a node off domain mode never had the flag on, so
// a redirect port inside its L4 range was harmless. Clearing the flag before
// that check keeps such a node booting: it will never open the listener.
func TestLoad_IngressProxyRoutingNotApplicableSkipsRedirectPortCheck(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("SB_DOMAIN", "")
	t.Setenv("SB_PUBLIC_HOST", "203.0.113.10")
	t.Setenv("SB_HOSTPORT_REDIRECT_PORT", "22500")
	if _, err := Load(); err != nil {
		t.Fatalf("Load refused an IP-mode node over a listener it never opens: %v", err)
	}
}

func TestLoad_OTELEndpointEnablesExporters(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4317")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.OTELMetricsEnabled || !cfg.OTELTracesEnabled {
		t.Fatalf("expected OTEL exporters enabled by generic endpoint, got metrics=%v traces=%v",
			cfg.OTELMetricsEnabled, cfg.OTELTracesEnabled)
	}
}

// The imported, pushed and pulled cluster artifacts all name one registry
// host: the push host, else the AOCR image-distribution host.
func TestConfigAOCRRegistryHost(t *testing.T) {
	for _, tc := range []struct {
		name, push, aocr, want string
	}{
		{name: "push host wins", push: "push.example", aocr: "aocr.example", want: "push.example"},
		{name: "falls back to the AOCR host", aocr: "aocr.example", want: "aocr.example"},
		{name: "blank push host falls back", push: "  ", aocr: " aocr.example ", want: "aocr.example"},
		{name: "push host trimmed", push: " push.example ", want: "push.example"},
		{name: "neither", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (Config{MirrorPushHost: tc.push, ImageDistributionAOCRHost: tc.aocr}).AOCRRegistryHost(); got != tc.want {
				t.Fatalf("AOCRRegistryHost = %q, want %q", got, tc.want)
			}
		})
	}
}

// The AOCR host and suffix checks run only with auto-import on: a node
// that never imports loads with no AOCR host and any suffix.
func TestLoad_AutoImportChecksOnlyWhenOn(t *testing.T) {
	autoImport := map[string]string{
		"SB_AUTO_IMPORT_ENABLED":          "true",
		"SB_AUTO_IMPORT_HOOKS_URL":        "https://hooks.example.com",
		"SB_AUTO_IMPORT_CLUSTER_ID":       "cluster-1",
		"SB_AUTO_IMPORT_CLUSTER_PAT_PATH": "/tmp/pat",
	}
	for _, tc := range []struct {
		name string
		on   bool
		env  map[string]string
	}{
		{name: "off, both hosts cleared", env: map[string]string{
			"SB_MIRROR_PUSH_HOST": "", "SB_IMAGE_DISTRIBUTION_AOCR_HOST": envClearSentinel}},
		{name: "off, bad suffix", env: map[string]string{"SB_AUTO_IMPORT_RETENTION_SUFFIX": "--Idle_90d"}},
		{name: "on, default suffix", on: true},
		{name: "on, one-word suffix", on: true, env: map[string]string{"SB_AUTO_IMPORT_RETENTION_SUFFIX": "--keep"}},
		{name: "on, longest suffix", on: true, env: map[string]string{"SB_AUTO_IMPORT_RETENTION_SUFFIX": "--" + strings.Repeat("a", 125)}},
		{name: "on, suffix cleared to AOCR's default", on: true, env: map[string]string{"SB_AUTO_IMPORT_RETENTION_SUFFIX": envClearSentinel}},
		{name: "on, push host only", on: true, env: map[string]string{
			"SB_MIRROR_PUSH_HOST": "push.example.com", "SB_IMAGE_DISTRIBUTION_AOCR_HOST": envClearSentinel}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SB_PAT_TOKEN", "operator-pat")
			if tc.on {
				for k, v := range autoImport {
					t.Setenv(k, v)
				}
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, err := Load()
			if err != nil || cfg.AutoImportEnabled != tc.on {
				t.Fatalf("Load = (auto-import %v, %v), want it to load with auto-import %v", cfg.AutoImportEnabled, err, tc.on)
			}
		})
	}
}

func TestValidAutoImportRetentionSuffix(t *testing.T) {
	for suffix, want := range map[string]bool{
		"--idle-90d":                    true,
		"--keep":                        true,
		"--a1-b2-c3":                    true,
		"--" + strings.Repeat("a", 125): true, // 127 characters: room for a 1-character tag
		"--" + strings.Repeat("a", 126): false,
		"":                              false,
		"--":                            false,
		"-idle":                         false,
		"idle-90d":                      false,
		"--Idle-90d":                    false,
		"--idle_90d":                    false,
		"--idle--90d":                   false,
		"--idle-":                       false,
		"--idle.90d":                    false,
		"--idle-90d\n":                  false,
		" --idle-90d":                   false,
	} {
		if got := ValidAutoImportRetentionSuffix(suffix); got != want {
			t.Errorf("ValidAutoImportRetentionSuffix(%q) = %v, want %v", suffix, got, want)
		}
	}
}

func TestConfigHelperCoverage(t *testing.T) {
	t.Run("canonical_node_role", func(t *testing.T) {
		if got := canonicalNodeRole(nil); got != "" {
			t.Fatalf("canonicalNodeRole(nil) = %q, want empty", got)
		}
		if got := canonicalNodeRole([]string{NodeRoleWorker}); got != NodeRoleWorker {
			t.Fatalf("canonicalNodeRole(single) = %q", got)
		}
		if got := canonicalNodeRole([]string{NodeRoleIngress, NodeRoleWorker}); got != "ingress,worker" {
			t.Fatalf("canonicalNodeRole(multi) = %q", got)
		}
	})

	t.Run("roles_accessors", func(t *testing.T) {
		cfg := Config{NodeRole: "worker,ingress"}
		roles := cfg.Roles()
		if len(roles) != 2 || roles[0] != NodeRoleIngress || roles[1] != NodeRoleWorker {
			t.Fatalf("Roles() = %+v", roles)
		}
		cfg.NodeRole = "bogus"
		if got := cfg.Roles(); len(got) != 3 || got[0] != NodeRoleServer || got[1] != NodeRoleWorker || got[2] != NodeRoleIngress {
			t.Fatalf("Roles() fallback = %+v, want mixed expansion", got)
		}
	})

	t.Run("float_and_whitelist_parsers", func(t *testing.T) {
		t.Setenv("CFG_FLOAT", "1.25")
		if got := getEnvFloat("CFG_FLOAT", 0.5); got != 1.25 {
			t.Fatalf("getEnvFloat() = %v, want 1.25", got)
		}
		t.Setenv("CFG_FLOAT", "broken")
		if got := getEnvFloat("CFG_FLOAT", 0.5); got != 0.5 {
			t.Fatalf("getEnvFloat() fallback = %v, want 0.5", got)
		}
		got := parseImageGCWhitelist(" alpine:3.20 , , ghcr.io/acme/api ")
		if len(got) != 2 || got[0] != "alpine:3.20" || got[1] != "ghcr.io/acme/api" {
			t.Fatalf("parseImageGCWhitelist() = %+v", got)
		}
	})

	t.Run("loopback_and_advertise_host_helpers", func(t *testing.T) {
		if err := requireLoopbackAddr("X", "localhost:1234"); err != nil {
			t.Fatalf("requireLoopbackAddr(localhost) error = %v", err)
		}
		if err := requireLoopbackAddr("X", "[::1]:1234"); err != nil {
			t.Fatalf("requireLoopbackAddr(::1) error = %v", err)
		}
		if err := requireLoopbackAddr("X", ":1234"); err == nil || !strings.Contains(err.Error(), "wildcard") {
			t.Fatalf("requireLoopbackAddr(wildcard) err = %v", err)
		}
		if err := requireLoopbackAddr("X", "example.com:1234"); err == nil || !strings.Contains(err.Error(), "loopback IP") {
			t.Fatalf("requireLoopbackAddr(hostname) err = %v", err)
		}
		cases := map[string]string{
			"":                         "",
			"https://node.example:443": "node.example",
			"127.0.0.1:8443":           "127.0.0.1",
			"[::1]:8443":               "::1",
			"plain-host":               "plain-host",
			"example.com:8080":         "example.com",
		}
		for in, want := range cases {
			if got := normalizeAdvertiseHost(in); got != want {
				t.Fatalf("normalizeAdvertiseHost(%q) = %q, want %q", in, got, want)
			}
		}
	})

	t.Run("load_branch_envs", func(t *testing.T) {
		t.Setenv("SB_PAT_TOKEN", "operator-pat")
		t.Setenv("SB_ENABLE_CLUSTER", "true")
		t.Setenv("SB_CLUSTER_BOOTSTRAP", "true")
		t.Setenv("SB_CLUSTER_INSECURE_GOSSIP", "true")
		t.Setenv("SB_CLUSTER_INSECURE_CREDENTIALS", "true")
		t.Setenv("SB_CLUSTER_TLS_DIR", t.TempDir())
		t.Setenv("SB_NODE_ROLE", "server,worker")
		t.Setenv("SB_DATA_PLANE_ADVERTISE_HOST", (&url.URL{Scheme: "https", Host: "edge.example:443"}).String())
		t.Setenv("SB_IDLE_TIMEOUT_MIN", "17")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.NodeRole != "server,worker" {
			t.Fatalf("NodeRole = %q, want server,worker", cfg.NodeRole)
		}
		if cfg.DataPlaneAdvertiseHost != "edge.example" {
			t.Fatalf("DataPlaneAdvertiseHost = %q, want edge.example", cfg.DataPlaneAdvertiseHost)
		}
		if cfg.IdleTimeout() != 17*time.Minute {
			t.Fatalf("IdleTimeout() = %v, want 17m", cfg.IdleTimeout())
		}
	})
}

func TestLoad_ComprehensiveEnabledConfig(t *testing.T) {
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "credential_encryption.key")
	if err := os.WriteFile(keyPath, []byte("shared-key"), 0o600); err != nil {
		t.Fatalf("WriteFile(key) error = %v", err)
	}

	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("SB_ENABLE_CLUSTER", "true")
	t.Setenv("SB_NODE_ROLE", "server,worker")
	t.Setenv("SB_BOOTSTRAP_PEERS", "https://peer-a:7000,https://peer-b:7000")
	t.Setenv("SB_GOSSIP_SECRET_KEY", "gossip-secret")
	t.Setenv("SB_CREDENTIAL_ENCRYPTION_KEY_PATH", keyPath)
	t.Setenv("SB_API_ADVERTISE_URL", "http://api.example.test:21212")
	t.Setenv("SB_CLUSTER_INTERNAL_ADVERTISE", "https://cluster.example.test:7002")
	t.Setenv("SB_CLUSTER_TLS_DIR", t.TempDir())
	t.Setenv("SB_ENABLE_CUSTOM_DOMAINS", "true")
	t.Setenv("SB_DOMAIN", "example.test")
	t.Setenv("SB_CUSTOM_DOMAINS_MAX_PER_SANDBOX", "3")
	t.Setenv("SB_TLS_ON_DEMAND_BURST", "10")
	t.Setenv("SB_TLS_ON_DEMAND_INTERVAL", "2m")
	t.Setenv("SB_ACME_DAEMON_BUDGET_FRACTION", "0.5")
	t.Setenv("SB_ACME_DAEMON_BUDGET_CAPACITY", "50")
	t.Setenv("SB_ACME_DAEMON_BUDGET_WINDOW", "1h")
	t.Setenv("SB_AUTO_IMPORT_ENABLED", "true")
	t.Setenv("SB_AUTO_IMPORT_HOOKS_URL", "https://hooks.example.test")
	t.Setenv("SB_AUTO_IMPORT_CLUSTER_ID", "cluster-1")
	t.Setenv("SB_AUTO_IMPORT_CLUSTER_PAT_PATH", "/tmp/cluster.pat")
	t.Setenv("SB_AUTO_IMPORT_RECONCILE_INTERVAL", "1m")
	t.Setenv("SB_AUTO_IMPORT_REQUEST_TIMEOUT", "10s")
	t.Setenv("SB_AUTO_IMPORT_MAX_IN_FLIGHT", "2")
	t.Setenv("SB_SNAPSHOT_PUSH_ENABLED", "true")
	t.Setenv("SB_SNAPSHOT_PUSH_RECONCILE_INTERVAL", "2m")
	t.Setenv("SB_SNAPSHOT_PUSH_MAX_IN_FLIGHT", "3")
	t.Setenv("SB_FLEET_ENABLED", "true")
	t.Setenv("SB_FLEET_ENDPOINT", "https://fleet.example.test")
	t.Setenv("SB_FLEET_TOKEN", "fleet-token")
	t.Setenv("SB_FLEET_CONTRACT_REFRESH", "2m")
	t.Setenv("SB_ENABLE_FIRECRACKER", "true")
	t.Setenv("SB_FIRECRACKER_USE_JAILER", "false")
	t.Setenv("SB_FIRECRACKER_VMM_POOL_ENABLED", "true")
	t.Setenv("SB_FIRECRACKER_VMM_POOL_DEPTH_DEFAULT", "2")
	t.Setenv("SB_FIRECRACKER_VMM_POOL_GC_INTERVAL", "3m")
	t.Setenv("SB_FIRECRACKER_VMM_POOL_GC_TTL", "10m")
	t.Setenv("SB_FIRECRACKER_VMM_POOL_REFILL_INTERVAL", "5s")
	t.Setenv("SB_FIRECRACKER_RSS_SAMPLER_INTERVAL", "2s")
	t.Setenv("SB_FIRECRACKER_RSS_WATERMARK_RATIO", "0.25")
	t.Setenv("SB_OTEL_METRICS_ENDPOINT", "http://collector:4318")
	t.Setenv("SB_OTEL_TRACES_ENDPOINT", "http://collector:4318")
	t.Setenv("SB_OTEL_TRACES_SAMPLE_RATIO", "0.25")
	t.Setenv("SB_IMAGE_BUILD_CONTEXT_ENABLED", "true")
	t.Setenv("SB_IMAGE_BUILD_TIMEOUT", "12m")
	t.Setenv("SB_IMAGE_BUILD_GC_INTERVAL", "6m")
	t.Setenv("SB_IMAGE_BUILD_GC_TTL", "48h")
	t.Setenv("SB_IMAGE_GC_WHITELIST", "alpine:3.20, ghcr.io/acme/base")
	t.Setenv("SB_HOST_RUNTIMES", "docker, firecracker")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !cfg.EnableCluster || !cfg.EnableCustomDomains || !cfg.AutoImportEnabled || !cfg.SnapshotPushEnabled || !cfg.FleetControlPlaneEnabled || !cfg.EnableFirecracker {
		t.Fatalf("expected enabled features in cfg, got %+v", cfg)
	}
	if cfg.DataPlaneAdvertiseHost != "api.example.test" {
		t.Fatalf("DataPlaneAdvertiseHost = %q, want api.example.test", cfg.DataPlaneAdvertiseHost)
	}
	if cfg.NodeRole != "server,worker" {
		t.Fatalf("NodeRole = %q, want server,worker", cfg.NodeRole)
	}
	if cfg.CredentialEncryptionKeyPath != keyPath {
		t.Fatalf("CredentialEncryptionKeyPath = %q, want %q", cfg.CredentialEncryptionKeyPath, keyPath)
	}
	if cfg.FleetControlPlaneEndpoint != "https://fleet.example.test" {
		t.Fatalf("FleetControlPlaneEndpoint = %q", cfg.FleetControlPlaneEndpoint)
	}
	if !cfg.OTELMetricsEnabled || !cfg.OTELTracesEnabled {
		t.Fatalf("expected OTEL enabled, got metrics=%v traces=%v", cfg.OTELMetricsEnabled, cfg.OTELTracesEnabled)
	}
	if len(cfg.ImageGCWhitelist) != 2 || len(cfg.HostSupportedRuntimes) != 2 {
		t.Fatalf("unexpected list parsing: whitelist=%v runtimes=%v", cfg.ImageGCWhitelist, cfg.HostSupportedRuntimes)
	}
}

// Unset, the jailer's ids are DefaultJailerID, 61002 (#2460): no login
// user's (adduser hands out 1000 to 59999; 1000 was the default before)
// and none of the other sandbox users'. A Terraform single node's
// cluster.env still says 1000/1000; sandboxd decides at start whether
// that is a user of its own (firecracker.EnsureJailerUser). Without the
// jailer no privilege is dropped and 0 is allowed.
func TestLoad_JailerIDs(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	t.Setenv("SB_ENABLE_FIRECRACKER", "true")
	cfg, err := Load()
	if err != nil || !cfg.UseJailer || cfg.JailerUID != DefaultJailerID || cfg.JailerGID != DefaultJailerID {
		t.Fatalf("default: jailer %v %d:%d, err = %v; want the jailer as %d:%d", cfg.UseJailer, cfg.JailerUID, cfg.JailerGID, err, DefaultJailerID, DefaultJailerID)
	}
	if id := DefaultJailerID; id <= 60000 || id == DefaultWasmWorkerID || id == DefaultIsolateJailID || id >= 65532 {
		t.Fatalf("DefaultJailerID %d is a login user's id or another sandbox user's", id)
	}
	t.Setenv("SB_JAILER_UID", "996")
	t.Setenv("SB_JAILER_GID", "996")
	if cfg, err = Load(); err != nil || cfg.JailerUID != 996 || cfg.JailerGID != 996 {
		t.Fatalf("set: jailer %d:%d, err = %v", cfg.JailerUID, cfg.JailerGID, err)
	}
	// The largest id a process can have loads; one more is refused
	// (TestLoad_ValidationErrors). Compared as int64 through MaxUnixID: a
	// bare 4294967294 overflows int where int is 32 bits, and go vet for
	// linux/386 and linux/arm then fails to compile the package. There an
	// int cannot hold the id at all, so the case runs only on 64 bits.
	if strconv.IntSize == 64 {
		t.Setenv("SB_JAILER_UID", strconv.FormatInt(MaxUnixID, 10))
		t.Setenv("SB_JAILER_GID", strconv.FormatInt(MaxUnixID, 10))
		if cfg, err = Load(); err != nil || int64(cfg.JailerUID) != MaxUnixID || int64(cfg.JailerGID) != MaxUnixID {
			t.Fatalf("largest ids: jailer %d:%d, err = %v", cfg.JailerUID, cfg.JailerGID, err)
		}
	}
	t.Setenv("SB_FIRECRACKER_USE_JAILER", "false")
	t.Setenv("SB_JAILER_UID", "0")
	t.Setenv("SB_JAILER_GID", "0")
	if _, err = Load(); err != nil {
		t.Fatalf("no jailer, ids 0: %v", err)
	}
}

// SB_ROUTE_DNS_LINK_ADDR is empty unless set (no second responder listener),
// and a link address loads as given.
func TestLoad_RouteDNSLinkAddr(t *testing.T) {
	t.Setenv("SB_PAT_TOKEN", "operator-pat")
	cfg, err := Load()
	if err != nil || cfg.RouteDNSLinkAddr != "" {
		t.Fatalf("default: RouteDNSLinkAddr = %q, err = %v; want empty", cfg.RouteDNSLinkAddr, err)
	}
	t.Setenv("SB_ROUTE_DNS_LINK_ADDR", "169.254.53.53:53053")
	if cfg, err = Load(); err != nil || cfg.RouteDNSLinkAddr != "169.254.53.53:53053" {
		t.Fatalf("set: RouteDNSLinkAddr = %q, err = %v", cfg.RouteDNSLinkAddr, err)
	}
}
