package runtime

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestStartSpec(t *testing.T) {
	if _, ok := StartSpecFrom(context.Background()); ok {
		t.Fatal("a bare context carries a start spec")
	}
	//nolint:staticcheck // a nil context must not panic
	if _, ok := StartSpecFrom(nil); ok {
		t.Fatal("a nil context carries a start spec")
	}
	created := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var notes []string
	want := StartSpec{
		CPU: 1.5, MemoryMB: 768, TemplateID: "tpl", ContainerCommand: []string{"sleep", "1"}, CreatedAt: created,
		UnflushedFreshBoot: func(reason string) { notes = append(notes, reason) },
	}
	ctx := WithStartSpec(context.Background(), want)
	got, ok := StartSpecFrom(ctx)
	if !ok {
		t.Fatal("the spec was lost")
	}
	if got.CPU != 1.5 || got.MemoryMB != 768 || got.TemplateID != "tpl" || !slices.Equal(got.ContainerCommand, want.ContainerCommand) ||
		!got.CreatedAt.Equal(created) || got.UnflushedFreshBoot == nil {
		t.Fatalf("spec = %+v", got)
	}
	got.UnflushedFreshBoot("snapshot format v12.0.0, binary v9.0.0")
	if len(notes) != 1 {
		t.Fatalf("hook ran %d times", len(notes))
	}
	// Another value on the same context keeps it.
	if _, ok := StartSpecFrom(WithCreateOwner(ctx, "team:a")); !ok {
		t.Fatal("a wrapped context lost the spec")
	}
	// The zero spec is still a spec: an image sandbox with no command.
	if _, ok := StartSpecFrom(WithStartSpec(context.Background(), StartSpec{})); !ok {
		t.Fatal("the zero spec reads as none")
	}
}
