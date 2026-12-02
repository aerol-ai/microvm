package runtime

import (
	"context"
	"testing"
)

func TestCreateOwner(t *testing.T) {
	if got := CreateOwner(context.Background()); got != "" {
		t.Fatalf("CreateOwner of a bare context = %q, want empty", got)
	}
	ctx := WithCreateOwner(context.Background(), "team:acme")
	if got := CreateOwner(ctx); got != "team:acme" {
		t.Fatalf("CreateOwner = %q, want team:acme", got)
	}
	// An operator's create carries the empty owner, as its row does.
	if got := CreateOwner(WithCreateOwner(ctx, "")); got != "" {
		t.Fatalf("CreateOwner after an empty owner = %q", got)
	}
}
