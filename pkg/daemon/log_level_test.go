package daemon

import (
	"bytes"
	"context"
	"log"
	"log/slog"
	"strings"
	"testing"
)

// keepLogState puts back what applyLogLevel and these tests change: the
// level var, the default handler's floor, and package log's output.
func keepLogState(t *testing.T) {
	t.Helper()
	prevLevel := logLevel.Level()
	prevFloor := slog.SetLogLoggerLevel(slog.LevelInfo)
	slog.SetLogLoggerLevel(prevFloor)
	prevDefault := slog.Default()
	prevOut, prevFlags := log.Writer(), log.Flags()
	t.Cleanup(func() {
		logLevel.Set(prevLevel)
		slog.SetDefault(prevDefault)
		slog.SetLogLoggerLevel(prevFloor)
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	})
}

func TestParseLogLevel(t *testing.T) {
	for _, tc := range []struct {
		word string
		want slog.Level
		ok   bool
	}{
		{"debug", slog.LevelDebug, true},
		{" DEBUG ", slog.LevelDebug, true},
		{"info", slog.LevelInfo, true},
		{"", slog.LevelInfo, true},
		{"warn", slog.LevelWarn, true},
		{"Error", slog.LevelError, true},
		{"warning", slog.LevelWarn, true},
		{" Warning ", slog.LevelWarn, true},
		{"warnings", slog.LevelInfo, false},
		{"trace", slog.LevelInfo, false},
		{"info+2", slog.LevelInfo, false},
		{"Sup3r-Secret!", slog.LevelInfo, false},
	} {
		got, ok := parseLogLevel(tc.word)
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseLogLevel(%q) = %v, %v; want %v, %v", tc.word, got, ok, tc.want, tc.ok)
		}
	}
}

// SB_LOG_LEVEL reaches both outputs: sandboxd's own logger and slog's
// default handler, which pkg/wasm/worker's grant lines go to. At info,
// the default, neither prints a DEBUG line.
func TestApplyLogLevelReachesBothHandlers(t *testing.T) {
	keepLogState(t)
	if !goDefaultHandler() {
		t.Fatal("slog's default is not Go's own handler at the start of the test: SetLogLoggerLevel would never run")
	}
	var own, def bytes.Buffer
	log.SetOutput(&def)
	log.SetFlags(0)
	logger := NewLogger(&own)

	for _, tc := range []struct {
		word      string
		wantDebug bool
		wantInfo  bool
	}{
		{"info", false, true},
		{"debug", true, true},
		{"warn", false, false},
		{"error", false, false},
		{"info", false, true}, // and back again: a later boot of the same process
	} {
		own.Reset()
		def.Reset()
		applyLogLevel(tc.word, logger)
		logger.Debug("own debug")
		logger.Info("own info")
		slog.Debug("default debug")
		slog.Info("default info")
		for _, c := range []struct {
			buf  *bytes.Buffer
			line string
			want bool
		}{
			{&own, "own debug", tc.wantDebug},
			{&own, "own info", tc.wantInfo},
			{&def, "default debug", tc.wantDebug},
			{&def, "default info", tc.wantInfo},
		} {
			if got := strings.Contains(c.buf.String(), c.line); got != c.want {
				t.Errorf("SB_LOG_LEVEL=%s: %q printed = %v; want %v (output %q)", tc.word, c.line, got, c.want, c.buf.String())
			}
		}
		if strings.Contains(own.String(), "SB_LOG_LEVEL") {
			t.Errorf("SB_LOG_LEVEL=%s warned: %q", tc.word, own.String())
		}
	}
}

// An unknown word starts the node at info, and the warning never prints
// the word: it may be anything pasted on the wrong line.
func TestApplyLogLevelUnknownWord(t *testing.T) {
	keepLogState(t)
	var own, def bytes.Buffer
	log.SetOutput(&def)
	log.SetFlags(0)
	logger := NewLogger(&own)
	applyLogLevel("debug", logger)

	applyLogLevel("Sup3r-Secret!", logger)
	out := own.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "SB_LOG_LEVEL is not one of debug, info, warn or error") {
		t.Fatalf("no warning for an unknown word: %q", out)
	}
	if strings.Contains(out, "Sup3r") {
		t.Fatalf("the warning printed the word: %q", out)
	}
	if logLevel.Level() != slog.LevelInfo || slog.Default().Enabled(context.Background(), slog.LevelDebug) {
		t.Fatalf("after an unknown word: level %v, default debug on %v; want info and off", logLevel.Level(), slog.Default().Enabled(context.Background(), slog.LevelDebug))
	}
	applyLogLevel("bad", nil) // a nil logger is not an error
}

// After a SetDefault (a managed build's own handler), applyLogLevel leaves
// the log bridge alone: at debug it would log every log.Printf line at
// DEBUG, which that handler at info would drop.
func TestApplyLogLevelLeavesACustomDefault(t *testing.T) {
	keepLogState(t)
	var custom bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&custom, nil)))
	if goDefaultHandler() {
		t.Fatal("a custom default read as Go's own handler")
	}
	applyLogLevel("debug", nil)
	if logLevel.Level() != slog.LevelDebug {
		t.Fatalf("level var = %v; want debug", logLevel.Level())
	}
	log.Print("printf line")
	if !strings.Contains(custom.String(), "level=INFO msg=\"printf line\"") {
		t.Fatalf("log.Print through a custom default = %q; want it at INFO, as before", custom.String())
	}
}

// NewLogger writes what sandboxd's logger always wrote; only the floor
// moves.
func TestNewLoggerFormatUnchanged(t *testing.T) {
	keepLogState(t)
	logLevel.Set(slog.LevelInfo)
	var got, want bytes.Buffer
	NewLogger(&got).Info("boot", "node", "n1", "n", 2)
	slog.New(slog.NewTextHandler(&want, &slog.HandlerOptions{})).Info("boot", "node", "n1", "n", 2)
	strip := func(s string) string { // the time differs; the rest may not
		_, rest, _ := strings.Cut(s, " ")
		return rest
	}
	if strip(got.String()) != strip(want.String()) || !strings.HasPrefix(got.String(), "time=") {
		t.Fatalf("NewLogger wrote %q; the old logger writes %q", got.String(), want.String())
	}
}
