package v1alpha1

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
)

// An AerolCluster whose restore volume is not a volume source still
// decodes, as the operator's cache decodes it (the scheme's codec): the
// volume is raw JSON. Before, the typed field failed the decode, and with
// it the whole AerolCluster list the operator reads (#2833). The restore
// itself is refused when it reads the volume.
func TestRestoreVolumeDoesNotFailTheDecode(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	decode := serializer.NewCodecFactory(scheme).UniversalDeserializer().Decode
	cell := func(volume string) string {
		return `{"apiVersion":"aerolvm.io/v1alpha1","kind":"AerolCluster","metadata":{"name":"prod","namespace":"aerolvm"},` +
			`"spec":{"servers":{"restoreFrom":{"id":"r1","file":"f","sha256":"` + strings.Repeat("a", 64) + `","clusterID":"sha256:` + strings.Repeat("b", 64) + `","volume":` + volume + `}}}}`
	}
	for _, tc := range []struct {
		name, volume, err string
		claim             string
	}{
		{name: "a claim", volume: `{"persistentVolumeClaim":{"claimName":"backup"}}`, claim: "backup"},
		{name: "a field it does not know is dropped", volume: `{"persistentVolumeClaim":{"claimName":"backup","other":1}}`, claim: "backup"},
		{name: "defaultMode as a string", volume: `{"secret":{"secretName":"b","defaultMode":"0644"}}`, err: "defaultMode"},
		{name: "sizeLimit that is not a quantity", volume: `{"emptyDir":{"sizeLimit":"abc"}}`, err: "quantities must match"},
		{name: "a source that is not an object", volume: `{"hostPath":"/backup"}`, err: "HostPathVolumeSource"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj, _, err := decode([]byte(cell(tc.volume)), nil, nil)
			if err != nil {
				t.Fatalf("the AerolCluster does not decode: %v", err)
			}
			c := obj.(*AerolCluster)
			v, err := c.Spec.Servers.RestoreFrom.VolumeSource()
			switch {
			case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
				t.Fatalf("err %v, want %q", err, tc.err)
			case tc.err == "" && (err != nil || v.PersistentVolumeClaim == nil || v.PersistentVolumeClaim.ClaimName != tc.claim):
				t.Fatalf("volume %+v, err %v", v, err)
			}
		})
	}
	var none RestoreSpec
	if v, err := none.VolumeSource(); err != nil || v != (corev1.VolumeSource{}) {
		t.Fatalf("no volume: %+v %v", v, err)
	}
	back, err := (&RestoreSpec{Volume: RawVolume(corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs", Path: "/b"}})}).VolumeSource()
	if err != nil || back.NFS == nil || back.NFS.Server != "nfs" {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}

// The restore volume goes back as it came: an AerolCluster the operator
// read and writes again (its metadata, say) sends the volume's JSON
// unchanged. A RestoreSpec with no volume would send null, but nothing
// makes one: the operator and the chart never build a RestoreSpec in Go
// (the chart writes it from the values), and the CRD requires the field,
// so a stored one always has it.
func TestRestoreVolumeRoundTrips(t *testing.T) {
	in := `{"id":"r1","file":"f","sha256":"` + strings.Repeat("a", 64) + `","clusterID":"sha256:` + strings.Repeat("b", 64) +
		`","volume":{"persistentVolumeClaim":{"claimName":"backup"},"x-unknown":{"kept":true}}}`
	var r RestoreSpec
	if err := json.Unmarshal([]byte(in), &r); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var a, b map[string]any
	if json.Unmarshal([]byte(in), &a) != nil || json.Unmarshal(out, &b) != nil || !reflect.DeepEqual(a["volume"], b["volume"]) {
		t.Fatalf("the volume changed: %s", out)
	}
}
