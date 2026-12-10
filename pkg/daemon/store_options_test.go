package daemon

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
)

// SB_DB_WAL_SIZE_LIMIT reaches the store as one option, logged once; unset
// gives the store no option at all, as before the setting existed.
func TestStoreOptions(t *testing.T) {
	zero, size := int64(0), int64(4<<20)
	for _, tc := range []struct {
		name  string
		limit *int64
		log   string // "" means no log line
	}{
		{name: "unset"},
		{name: "0", limit: &zero, log: "journal_size_limit=0"},
		{name: "a size", limit: &size, log: "journal_size_limit=4194304"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			opts := storeOptions(config.Config{DBWALSizeLimit: tc.limit}, slog.New(slog.NewTextHandler(&buf, nil)))
			if tc.log == "" {
				if len(opts) != 0 || buf.Len() != 0 {
					t.Fatalf("unset: %d options, log %q; want none", len(opts), buf.String())
				}
				return
			}
			if len(opts) != 1 || strings.Count(buf.String(), "\n") != 1 || !strings.Contains(buf.String(), tc.log) {
				t.Fatalf("%d options, log %q; want one option and one line with %q", len(opts), buf.String(), tc.log)
			}
			// The daemon opens its store with them.
			st, err := store.OpenWithSecretCipher(filepath.Join(t.TempDir(), "state.db"), nil, opts...)
			if err != nil {
				t.Fatalf("open with the options: %v", err)
			}
			_ = st.Close()
		})
	}
}
