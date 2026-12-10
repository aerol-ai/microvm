package firecracker

import "testing"

// The load rule by table: Firecracker loads a snapshot of its own major
// version whose minor version is not newer than its own. Unknown on either
// side is never loadable: the caller asks the binary instead.
func TestSnapshotFormatCanLoad(t *testing.T) {
	for _, tc := range []struct {
		name             string
		binary, snapshot SnapshotFormat
		want             bool
	}{
		{"same", "v12.0.0", "v12.0.0", true},
		{"same, another patch", "v12.0.3", "v12.0.0", true},
		{"older minor", "v11.2.0", "v11.0.0", true},
		{"newer minor", "v11.0.0", "v11.2.0", false},
		{"older major (v1.18 meets a v1.15 stop)", "v12.0.0", "v9.0.0", false},
		{"newer major (v1.15 meets a v1.18 stop)", "v9.0.0", "v12.0.0", false},
		{"unknown snapshot", "v12.0.0", SnapshotFormatUnknown, false},
		{"unknown binary", SnapshotFormatUnknown, "v12.0.0", false},
		{"both unknown", SnapshotFormatUnknown, SnapshotFormatUnknown, false},
		{"not a recorded form", "v12.0.0", "12.0", false},
		{"binary not a recorded form", "Firecracker 12", "v12.0.0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.binary.CanLoad(tc.snapshot); got != tc.want {
				t.Fatalf("SnapshotFormat(%q).CanLoad(%q) = %v, want %v", tc.binary, tc.snapshot, got, tc.want)
			}
		})
	}
}

// Firecracker prints "v12.0.0\n"; the recorded form is always
// "vMAJOR.MINOR.PATCH", so two formats compare as strings.
func TestParseSnapshotFormat(t *testing.T) {
	for _, tc := range []struct {
		out    string
		want   SnapshotFormat
		wantOK bool
	}{
		{"v12.0.0\n", "v12.0.0", true},
		{"v9.0.0", "v9.0.0", true},
		{"  v10.1.2  \n", "v10.1.2", true},
		{"12.0.0", "v12.0.0", true},
		{"v012.00.0", "v12.0.0", true},
		{"Firecracker v1.18.0\n\n", "v1.18.0", true},
		{"", SnapshotFormatUnknown, false},
		{"no format here", SnapshotFormatUnknown, false},
		{"v99999999999.0.0", SnapshotFormatUnknown, false},
	} {
		got, ok := ParseSnapshotFormat(tc.out)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("ParseSnapshotFormat(%q) = %q, %v; want %q, %v", tc.out, got, ok, tc.want, tc.wantOK)
		}
	}
}
