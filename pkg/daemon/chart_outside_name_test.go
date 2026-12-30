package daemon

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// clusterScopedKinds are the kinds a hosted cell may render with no
// namespace.
var clusterScopedKinds = []string{"ClusterRole", "ClusterRoleBinding", "ValidatingWebhookConfiguration",
	"MutatingWebhookConfiguration", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
	"PriorityClass", "CustomResourceDefinition", "Namespace", "StorageClass"}

// Hosted cells may be releases of any names, each in a namespace of its
// own, so every object a cell renders outside its namespace must have a
// name no other cell can render. outsideName adds the namespace after a
// dot, which no namespace has. With a dash, release x in namespace
// y-operator-z and release x-operator-y in namespace z both made
// x-operator-y-operator-z, and Helm refused the second cell's install.
func TestChartHostedCellOutsideNamesDoNotCollide(t *testing.T) {
	helm := chartHelm(t)
	// The cell handed to an operator of its own: its operator's RBAC and
	// its names webhook are outside its namespace.
	own := slices.Concat(hostedTrialFlags[:len(hostedTrialFlags)-4], hostedTrialFlags[len(hostedTrialFlags)-2:])
	outside := func(release, ns string) []string {
		t.Helper()
		out, err := exec.Command(helm, append([]string{"template", release, filepath.Join("..", "..", "charts", "aerolvm"), "--namespace", ns}, own...)...).Output()
		if err != nil {
			t.Fatalf("helm template %s -n %s: %v", release, ns, err)
		}
		var names []string
		for _, d := range chartDocs(t, string(out)) {
			md := dig(d, "metadata")
			kind, _ := d["kind"].(string)
			in, _ := md["namespace"].(string)
			if (in == "" && !slices.Contains(clusterScopedKinds, kind)) || in == ns {
				continue
			}
			name := fmt.Sprint(md["name"])
			if !strings.HasSuffix(name, "."+ns) {
				t.Errorf("release %s in %s renders %s %s outside its namespace without the namespace after a dot", release, ns, kind, name)
			}
			names = append(names, kind+"/"+in+"/"+name)
		}
		if len(names) == 0 {
			t.Fatalf("release %s in %s renders nothing outside its namespace: the test checks nothing", release, ns)
		}
		return names
	}
	a, b := outside("x", "y-operator-z"), outside("x-operator-y", "z")
	for _, n := range a {
		if slices.Contains(b, n) {
			t.Errorf("both cells render %s: Helm would refuse the second install", n)
		}
	}
}
