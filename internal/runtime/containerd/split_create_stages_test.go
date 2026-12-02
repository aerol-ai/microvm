package containerd

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
)

// TestSplitCreateRecordsItsSteps: a timed split create records the four
// steps of its prepare back to back, inside containerd_split_prepare; the
// image lease before them, outside containerd_spec; the task's create and
// the F10 mark apart from the stages that hold them. These are what a live
// run reads to tell where a split create spends its time.
func TestSplitCreateRecordsItsSteps(t *testing.T) {
	r := newSplitCreateRig(t)
	r.d.cfg.CgroupParent = testPodCgroup
	m := &recordingMarker{}
	r.d.SetCgroupMarker(m)
	ctx, timing := createtiming.With(context.Background())
	if _, err := r.d.Create(ctx, models.CreateSandboxRequest{Image: "cfg:test"}, "sb-1", "tok", nil); err != nil {
		t.Fatal(err)
	}
	var order []string
	seen := map[string]float64{}
	for _, st := range timing.Stages() {
		order = append(order, st.Name)
		seen[st.Name] = st.DurMS
	}
	want := []string{
		"containerd_image", "containerd_lease",
		"containerd_split_config", "containerd_split_snapshot", "containerd_split_ready", "containerd_split_helper",
		"containerd_split_prepare", "containerd_spec", "containerd_container",
		"containerd_new_task", "containerd_task", "containerd_create",
		"containerd_oom_mark", "containerd_start",
	}
	next := 0
	for _, name := range order {
		if next < len(want) && name == want[next] {
			next++
		}
	}
	if next != len(want) {
		t.Fatalf("stages = %v, want these in order: %v", order, want)
	}
	parts := seen["containerd_split_config"] + seen["containerd_split_snapshot"] + seen["containerd_split_ready"] + seen["containerd_split_helper"]
	if seen["containerd_split_prepare"]+0.2 < parts {
		t.Fatalf("containerd_split_prepare %.1f ms is less than its steps %.1f ms", seen["containerd_split_prepare"], parts)
	}
	if !slices.Equal(m.marked(), []string{"sb-1", "sb-1"}) {
		t.Fatalf("marked %v", m.marked())
	}
}

// TestSingleCreateRecordsTaskAndMarkStages: single mode records the same
// two new stages, the task's create and its own F10 writes, and nothing of
// split mode's.
func TestSingleCreateRecordsTaskAndMarkStages(t *testing.T) {
	stubToolboxProbe(t)
	d := newTestDriver(t)
	d.cfg.CgroupParent = testPodCgroup
	cgRoot, _ := fakeOOMTree(t, map[string][]int{testPodCgroup + "/sb-stages": nil}, nil)
	ctx, timing := createtiming.With(context.Background())
	if _, err := d.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", ContainerCommand: []string{"sleep"}}, "sb-stages", "tok", nil); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, st := range timing.Stages() {
		seen[st.Name] = true
	}
	if !seen["containerd_new_task"] || !seen["containerd_oom_mark"] {
		t.Fatalf("stages %v lack the task's create or the mark", timing.Stages())
	}
	for _, split := range []string{"containerd_split_prepare", "containerd_split_config", "containerd_split_helper"} {
		if seen[split] {
			t.Fatalf("single mode recorded %s", split)
		}
	}
	if got := readTrim(t, filepath.Join(cgRoot, testPodCgroup, "sb-stages", "memory.oom.group")); got != "1" {
		t.Fatalf("single mode's own mark: memory.oom.group %q", got)
	}
}
