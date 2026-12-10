package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// loadDBWALSizeLimit reads SB_DB_WAL_SIZE_LIMIT, the database's PRAGMA
// journal_size_limit in bytes. Unset or empty keeps SQLite's default (nil).
// 0 is a value, not "off": it cuts the WAL back after every checkpoint.
// Like SB_EXEC_OUTPUT_*_BYTES, a value that does not parse refuses the boot
// instead of keeping the default: a typo such as "4MB" would otherwise
// leave the store as it was without a word. Below 0 is refused too: SQLite
// reads any negative limit as "no limit", which is what unset says.
func loadDBWALSizeLimit() (*int64, error) {
	raw := strings.TrimSpace(os.Getenv("SB_DB_WAL_SIZE_LIMIT"))
	if raw == "" {
		return nil, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return nil, fmt.Errorf("SB_DB_WAL_SIZE_LIMIT must be a whole number of bytes, 0 or more (0 cuts the WAL back after every checkpoint), got %q", raw)
	}
	return &n, nil
}
