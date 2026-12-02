package nitroattest

import (
	"bytes"
	"testing"
	"time"

	nat "github.com/aerol-ai/microvm/pkg/nitroattest/nitroattesttest"
)

// FuzzVerify feeds Verify and FromNSMAnswer bytes from a host that may be
// hostile: whatever they are, the reader neither panics nor passes a
// document that does not verify. `go test` runs the seeds; `go test
// -fuzz=FuzzVerify ./pkg/nitroattest` searches further.
func FuzzVerify(f *testing.F) {
	f.Add(liveDoc(f, "confidential-sandbox.nsm.b64"))
	f.Add([]byte{0xbf, 0xff})
	f.Add([]byte{0x84, 0x40, 0xa0, 0x40, 0x40})
	f.Add(nat.NSMError("InvalidArgument"))
	want := Want{
		Nonce:     bytes.Repeat([]byte{1}, 32),
		PCRs:      map[int][]byte{0: bytes.Repeat([]byte{2}, 48)},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<40, 0),
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := FromNSMAnswer(b); err != nil && CheckOf(err) == "" {
			t.Fatalf("FromNSMAnswer error without a check: %v", err)
		}
		if _, err := Verify(b, want); err == nil {
			t.Fatalf("Verify passed fuzzed bytes % x", b)
		} else if CheckOf(err) == "" {
			t.Fatalf("Verify error without a check: %v", err)
		}
	})
}
