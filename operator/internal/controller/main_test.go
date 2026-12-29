package controller

import (
	"os"
	"testing"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

// TestMain sets controller-runtime's root logger before any test runs.
// Without one, the first log call made 30 seconds or more after the
// package loaded prints "log.SetLogger(...) was never called" and a
// goroutine stack. This package runs past 30 seconds, and the stack names
// whichever test logged first, so in a failing run it reads like that test
// failed (#2386). logr.Discard drops every line without formatting it, as
// the unset logger did. Tests that read log lines put their own logger in
// the context (log.IntoContext), so they are not changed.
func TestMain(m *testing.M) {
	log.SetLogger(logr.Discard())
	os.Exit(m.Run())
}
