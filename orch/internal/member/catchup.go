package member

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"go.etcd.io/etcd/server/v3/embed"
)

// compactionTimeout bounds how long catchUp waits for the compactions it replayed to free pages.
const compactionTimeout = 30 * time.Second

// catchUpPath is the file beside the data directory that exists from before a member joins empty
// until it has caught up, so a start that follows a crash catches up too.
func catchUpPath(c Config) string { return filepath.Clean(c.DataDir) + ".catchup" }

func markCatchUp(c Config) error {
	if err := os.MkdirAll(filepath.Dir(catchUpPath(c)), 0o700); err != nil {
		return err
	}
	return os.WriteFile(catchUpPath(c), nil, 0o600)
}

func catchingUp(c Config) (bool, error) {
	_, err := os.Stat(catchUpPath(c))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// catchUp runs a member that joined empty with no backend quota until it has applied what the
// cluster committed before, defragments it and stops it. Such a member replays every write the raft
// log holds faster than its compactions free them, so under the quota it would raise the no-space
// alarm for writes the cluster has already compacted away (naru ADR 0141).
func catchUp(ctx context.Context, c Config, cfg *embed.Config, quota int64) error {
	unbounded := *cfg
	unbounded.QuotaBackendBytes = -1
	e, err := startEtcd(ctx, &unbounded)
	if err != nil {
		return err
	}
	defer e.Close()
	be := e.Server.Backend()
	deadline := time.After(compactionTimeout)
	for {
		if err := be.Defrag(); err != nil {
			return err
		}
		if be.Size()*100 < quota*DefragHighWater {
			break
		}
		select {
		case <-time.After(time.Second):
			continue
		case <-deadline:
		case <-ctx.Done():
			return ctx.Err()
		}
		break
	}
	return os.Remove(catchUpPath(c))
}
