package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/Battleroid/lookout/internal/config"
	"github.com/Battleroid/lookout/internal/db"
)

// OpenDB creates the data directory (0700), makes the process umask 077 so the
// database, its -wal and -shm are 0600, opens <DATA_DIR>/lookout.db and
// applies the migrations. serve and the admin CLI both open it this way.
func OpenDB(ctx context.Context, cfg config.Config, log *slog.Logger) (*db.DB, error) {
	if cfg.DataDir == "" {
		return nil, fmt.Errorf("data dir: LOOKOUT_DATA_DIR is empty")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	restrictUmask()
	d, err := db.Open(filepath.Join(cfg.DataDir, "lookout.db"))
	if err != nil {
		return nil, err
	}
	if err := d.Migrate(ctx); err != nil {
		_ = d.Close()
		return nil, err
	}
	return d, nil
}
