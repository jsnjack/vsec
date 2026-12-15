package datasync

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/jsnjack/vsec/internal/diagnostics"
)

// lockPoll is how often Lock tries again while another process holds the lock.
const lockPoll = 200 * time.Millisecond

// Lock takes the lock at path that lets one vsec at a time update the data,
// waiting for a process that holds it; waiting is called once, when it has to
// wait. Closing the file releases the lock, also when the process dies. The
// file is never deleted: a process waiting for it would lock a deleted file
// while the next one locks a new one.
func Lock(ctx context.Context, path string, waiting func()) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open update lock: %w", err)
	}
	waited := false
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { closeLock(f) }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			closeLock(f)
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		if !waited && waiting != nil {
			waiting()
		}
		waited = true
		select {
		case <-ctx.Done():
			closeLock(f)
			return nil, ctx.Err()
		case <-time.After(lockPoll):
		}
	}
}

func closeLock(f *os.File) {
	if err := f.Close(); err != nil {
		slog.Log(context.Background(), diagnostics.TraceLevel, "close update lock", "error", err)
	}
}
