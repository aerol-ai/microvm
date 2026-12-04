package kubepod

import (
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/readyproto"
)

// Every sandbox pod, and every parked pod (a claim writes nothing, so a
// claimed pod keeps what it was made with), asks Karpenter not to take
// its machine away; the operator's node selector and tolerations go on
// each, and none when it sets none.
func TestRenderPodPlacement(t *testing.T) {
	secs := int64(60)
	tol := []Toleration{{Key: "aerolvm.io/sandboxes", Operator: "Exists", Effect: "NoSchedule"}, {Key: "spot", Value: "true", Effect: "NoExecute", TolerationSeconds: &secs}}
	sel := map[string]string{"aerolvm.io/pool": "sandboxes"}
	d := newTestDriver(t, newFakeAPI(t), func(c *Config) { c.NodeSelector, c.Tolerations = sel, tol })
	for name, id := range map[string]string{"a sandbox": testID, "a parked pod": ""} {
		p, err := d.renderPod(models.CreateSandboxRequest{Image: "alpine"}, id)
		if err != nil {
			t.Fatal(err)
		}
		if p.Metadata.Annotations[AnnotationDoNotDisrupt] != "true" {
			t.Errorf("%s: annotations %v", name, p.Metadata.Annotations)
		}
		if !reflect.DeepEqual(p.Spec.NodeSelector, sel) || !reflect.DeepEqual(p.Spec.Tolerations, tol) {
			t.Errorf("%s: placement %v %+v", name, p.Spec.NodeSelector, p.Spec.Tolerations)
		}
	}
	plain := newTestDriver(t, newFakeAPI(t), nil)
	p, err := plain.renderPod(models.CreateSandboxRequest{Image: "alpine"}, testID)
	if err != nil {
		t.Fatal(err)
	}
	if p.Spec.NodeSelector != nil || p.Spec.Tolerations != nil || p.Metadata.Annotations[AnnotationDoNotDisrupt] != "true" {
		t.Fatalf("no placement set: %v %+v %v", p.Spec.NodeSelector, p.Spec.Tolerations, p.Metadata.Annotations)
	}
}

// logSink is a log buffer safe for the driver's goroutines.
type logSink struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logSink) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logSink) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A toolboxd of another version than the worker still serves its sandbox,
// and is counted at each adopt and logged once per version.
func TestAdoptNotesAToolboxOfAnotherVersion(t *testing.T) {
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = "v1.2.3"

	h := newHarness(t)
	logs := &logSink{}
	h.d.logger = slog.New(slog.NewTextHandler(logs, nil))
	h.tb.ack = func(a *readyproto.ReadySignal) { a.AgentVersion = "v1.2.3" }
	before := toolboxVersionMismatch.Value()
	if err := h.create(t); err != nil {
		t.Fatal(err)
	}
	if toolboxVersionMismatch.Value() != before || strings.Contains(logs.String(), "another version") {
		t.Fatalf("the same version was noted: %d, %s", toolboxVersionMismatch.Value()-before, logs.String())
	}

	h.d.noteToolboxVersion("sb-a", "v1.2.2")
	h.d.noteToolboxVersion("sb-b", "v1.2.2")
	h.d.noteToolboxVersion("sb-c", "v1.2.1")
	if got := toolboxVersionMismatch.Value() - before; got != 3 {
		t.Fatalf("mismatches counted %d, want 3", got)
	}
	out := logs.String()
	if strings.Count(out, "another version") != 2 || !strings.Contains(out, "toolboxd_version=v1.2.2") ||
		!strings.Contains(out, "worker_version=v1.2.3") || !strings.Contains(out, "toolbox_image=") {
		t.Fatalf("want one line per version:\n%s", out)
	}
}
