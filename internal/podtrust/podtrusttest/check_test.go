package podtrusttest

import (
	"errors"
	"testing"
)

// fatalTB records Fatal without aborting the process. check only calls
// Helper and Fatal, and a real testing.T would end the test.
type fatalTB struct {
	testing.TB
	hit bool
}

func (f *fatalTB) Helper() {}

func (f *fatalTB) Fatal(...any) { f.hit = true }

func TestCheckFailsOnError(t *testing.T) {
	tb := &fatalTB{}
	check(tb, errors.New("entropy"))
	if !tb.hit {
		t.Fatal("check did not fail the test")
	}
	tb.hit = false
	check(tb, nil)
	if tb.hit {
		t.Fatal("check failed on a nil error")
	}
}
