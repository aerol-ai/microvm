package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestGuestAgent(t *testing.T) {
	if got := GuestAgentFrom(context.Background()); got != (GuestAgent{}) {
		t.Fatalf("GuestAgentFrom of a bare context = %+v, want the zero value", got)
	}
	want := GuestAgent{Address: "172.16.0.2", Token: "tok-canary-9f3e"}
	if got := GuestAgentFrom(WithGuestAgent(context.Background(), want)); got != want {
		t.Fatalf("GuestAgentFrom = %+v, want %+v", got, want)
	}
}

// The token rides a Stop's context and must never be written down: not by
// a log line that prints the value in any verb, not by JSON.
func TestGuestAgentNeverShowsItsToken(t *testing.T) {
	a := GuestAgent{Address: "172.16.0.2", Token: "tok-canary-9f3e"}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var text, js bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("stop", "agent", a, "ptr", &a)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("stop", "agent", a, "ptr", &a)
	for _, shown := range []string{
		fmt.Sprint(a), fmt.Sprintf("%v", a), fmt.Sprintf("%+v", a), fmt.Sprintf("%#v", a),
		fmt.Sprintf("%v", &a), fmt.Sprintf("%+v", &a), fmt.Sprintf("%#v", &a),
		string(raw), text.String(), js.String(),
	} {
		if strings.Contains(shown, a.Token) {
			t.Fatalf("the token shows in %q", shown)
		}
	}
	if !strings.Contains(a.String(), a.Address) || a.GoString() != a.String() {
		t.Fatalf("String() = %q, GoString() = %q, want the address in both", a.String(), a.GoString())
	}
}
