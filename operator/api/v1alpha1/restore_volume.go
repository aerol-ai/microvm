package v1alpha1

import (
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utiljson "k8s.io/apimachinery/pkg/util/json"
)

// VolumeSource reads Volume as the volume source the restore pod mounts.
// It decodes as the operator's cache decodes an AerolCluster (case
// sensitive; a field it does not know is dropped), so what it takes is
// what the typed field took before; a value that is not a volume source
// is an error here, for this restore alone (#2833).
func (r *RestoreSpec) VolumeSource() (corev1.VolumeSource, error) {
	var v corev1.VolumeSource
	if len(r.Volume.Raw) == 0 {
		return v, nil
	}
	err := utiljson.Unmarshal(r.Volume.Raw, &v)
	return v, err
}

// RawVolume is v as RestoreSpec.Volume holds it.
func RawVolume(v corev1.VolumeSource) runtime.RawExtension {
	raw, err := json.Marshal(v)
	if err != nil {
		// A VolumeSource always encodes: it holds no channel, func or
		// cyclic value.
		panic(err)
	}
	return runtime.RawExtension{Raw: raw}
}
