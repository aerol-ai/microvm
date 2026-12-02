package firecracker

import (
	"context"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/createtiming"
	"github.com/aerol-ai/microvm/pkg/models"
)

// Every step of a warm claim is a Server-Timing stage, so a slow claim
// says where its time went (M2 (a), run m2a-pod-1202: ~46 ms of a 111 ms
// claim were in no stage). The stages sum to at most the claim's fc_warm,
// in the claim's order, and a cold create records none of them.
func TestWarmClaimTimesEveryStep(t *testing.T) {
	steps := []string{"fc_warm_acquire", "fc_warm_transfer", "fc_warm_overlay", "fc_warm_drives",
		"fc_resume", "fc_handshake", "fc_post_resume", "fc_env", "fc_adopt", "fc_register"}

	f := newDriverFixture(t)
	stageWarmFixture(t, f)
	stageWarmTemplate(t, f, true)
	ctx, timing := createtiming.With(context.Background())
	if _, err := f.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1,
		TemplateID: "tpl-warm", Env: map[string]string{"A": "1"}}, "sb-warm-stages", "tok", nil); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got := map[string]float64{}
	var order []string
	for _, st := range timing.Stages() {
		got[st.Name] = st.DurMS
		if slices.Contains(steps, st.Name) {
			order = append(order, st.Name)
		}
	}
	if !slices.Equal(order, steps) {
		t.Fatalf("stages %v, want %v in that order", order, steps)
	}
	sum := 0.0
	for _, s := range steps {
		sum += got[s]
	}
	if warm, ok := got["fc_warm"]; !ok || sum > warm+0.05 {
		t.Fatalf("the steps sum to %.3f ms, more than fc_warm %.3f ms", sum, warm)
	}

	cold := newDriverFixture(t)
	ctx, timing = createtiming.With(context.Background())
	if _, err := cold.driver.Create(ctx, models.CreateSandboxRequest{Image: "alpine:3.20", CPU: 1, MemoryMB: 128, DiskGB: 1},
		"sb-cold-stages", "tok", nil); err != nil {
		t.Fatalf("cold Create: %v", err)
	}
	for _, st := range timing.Stages() {
		if slices.Contains([]string{"fc_warm_acquire", "fc_warm_transfer", "fc_warm_overlay", "fc_warm_drives", "fc_register"}, st.Name) {
			t.Fatalf("a cold create recorded the warm claim's stage %s", st.Name)
		}
	}
}
