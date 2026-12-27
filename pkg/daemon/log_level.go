package daemon

import (
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// logLevel is the floor for sandboxd's own logger (NewLogger) and for
// slog's default handler, which packages that log through slog.Debug and
// friends (pkg/wasm/worker, for one) write to. Its zero value is INFO, so
// the lines before config.Load, and every process that never runs Run (the
// egress gateway and the other subcommands), log as they always did.
var logLevel slog.LevelVar

// NewLogger is sandboxd's logger: text lines to w, at the level Run reads
// from SB_LOG_LEVEL. The format is the one sandboxd always had; only the
// floor moves. A managed build that passes Run its own logger keeps that
// logger's level, and Run still sets slog's default handler.
func NewLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: &logLevel}))
}

// parseLogLevel maps SB_LOG_LEVEL's word to a level. ok is false for any
// other word, and the level is then INFO. Upper case and spaces are
// accepted, and so is "warning" for warn: the setting took any word before
// it did anything, and that one is the likeliest to be there already.
func parseLogLevel(word string) (slog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "debug":
		return slog.LevelDebug, true
	case "", "info":
		return slog.LevelInfo, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	}
	return slog.LevelInfo, false
}

// applyLogLevel sets SB_LOG_LEVEL on both outputs, once, right after
// config.Load. An unknown word does not stop the boot: for years the
// setting read any word and did nothing, so a node with a typo there must
// still start after an upgrade. The warning never prints the word, because
// a wrong word may be anything pasted on the wrong line (the support bundle
// hides this value for the same reason).
func applyLogLevel(word string, logger *slog.Logger) {
	level, ok := parseLogLevel(word)
	logLevel.Set(level)
	if goDefaultHandler() {
		slog.SetLogLoggerLevel(level)
	}
	if !ok && logger != nil {
		logger.Warn("SB_LOG_LEVEL is not one of debug, info, warn or error, so sandboxd logs at info")
	}
}

// goDefaultHandler reports whether slog's default is still Go's own
// handler, which writes through package log. Only then does
// SetLogLoggerLevel set its floor. After a SetDefault (a managed build's
// own handler) the same call would instead set the level every log.Printf
// line is logged at, and at debug a handler at info would drop them all.
func goDefaultHandler() bool {
	return fmt.Sprintf("%T", slog.Default().Handler()) == "*slog.defaultHandler"
}
