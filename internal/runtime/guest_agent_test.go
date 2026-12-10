package runtime

import (
	"context"
	"encoding/json"
	"fmt"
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
// a log line that prints the value, not by JSON.
func TestGuestAgentNeverShowsItsToken(t *testing.T) {
	a := GuestAgent{Address: "172.16.0.2", Token: "tok-canary-9f3e"}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, shown := range []string{fmt.Sprint(a), fmt.Sprintf("%v", a), fmt.Sprintf("%+v", a), string(raw)} {
		if strings.Contains(shown, a.Token) {
			t.Fatalf("the token shows in %q", shown)
		}
	}
	if !strings.Contains(a.String(), a.Address) {
		t.Fatalf("String() = %q, want the address", a.String())
	}
}
