package daemon

import (
	"log/slog"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
)

// storeOptions are the store settings cfg asks for. With none set it
// returns none, and the store opens exactly as it did before they existed.
// A set WAL size limit is logged once, so an operator can see it took.
func storeOptions(cfg config.Config, logger *slog.Logger) []store.Option {
	if cfg.DBWALSizeLimit == nil {
		return nil
	}
	logger.Info("store: the WAL is cut back after each checkpoint (SB_DB_WAL_SIZE_LIMIT)", "journal_size_limit", *cfg.DBWALSizeLimit)
	return []store.Option{store.WithWALSizeLimit(*cfg.DBWALSizeLimit)}
}
