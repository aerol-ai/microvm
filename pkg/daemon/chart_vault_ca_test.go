package daemon

import (
	"slices"
	"strings"
	"testing"
)

// A remote cell whose Vault has a private or a dev CA names a Secret with
// that CA (dataRing.vaultCASecret, #2743 item 9): the chart passes its
// name to the AerolCluster, as it does the token's, and refuses it for a
// key store that is not Vault. Unset, the AerolCluster names none.
func TestChartDataRingVaultCASecret(t *testing.T) {
	helm := chartHelm(t)
	ring := slices.Concat(remoteCellFlags, []string{
		"--set", "cluster.orchestrator.remote.insecureDataRing=false",
		"--set", "cluster.orchestrator.remote.dataRing.wrappedKeySecret=data-ring-wrapped",
		"--set", "cluster.orchestrator.remote.dataRing.keyStoreSecret=key-store",
	})
	vault := slices.Concat(ring, []string{
		"--set", "cluster.orchestrator.remote.dataRing.provider=vault",
		"--set", "cluster.orchestrator.remote.dataRing.vaultTokenSecret=vault-token",
	})
	for _, tc := range []struct {
		name    string
		flags   []string
		want    map[string]any // the AerolCluster's dataRing names
		wantErr string
	}{
		{"vault with no CA", vault, map[string]any{"vaultTokenSecret": "vault-token", "vaultCASecret": nil}, ""},
		{"vault with a CA", slices.Concat(vault, []string{"--set", "cluster.orchestrator.remote.dataRing.vaultCASecret=vault-ca"}),
			map[string]any{"vaultTokenSecret": "vault-token", "vaultCASecret": "vault-ca"}, ""},
		{"a CA for AWS KMS", slices.Concat(ring, []string{"--set", "cluster.orchestrator.remote.dataRing.vaultCASecret=vault-ca"}),
			nil, "cluster.orchestrator.remote.dataRing.vaultCASecret is for provider vault only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := renderChart(helm, tc.flags...)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error()+out, tc.wantErr) {
					t.Fatalf("render = %v, want the error %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var ringSpec map[string]any
			for _, d := range chartDocs(t, out) {
				if d["kind"] == "AerolCluster" {
					ringSpec = dig(d, "spec", "orchestrator", "remote", "dataRing")
				}
			}
			if ringSpec == nil {
				t.Fatal("no AerolCluster dataRing rendered")
			}
			for key, want := range tc.want {
				ref, _ := ringSpec[key].(map[string]any)
				switch {
				case want == nil && ref != nil:
					t.Errorf("dataRing.%s = %v, want none", key, ref)
				case want != nil && (ref == nil || ref["name"] != want):
					t.Errorf("dataRing.%s = %v, want name %v", key, ref, want)
				}
			}
		})
	}
}
