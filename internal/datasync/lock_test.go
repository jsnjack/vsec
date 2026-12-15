package datasync

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// A second process waits for the lock, says once that it waits, and takes
// it when the first lets go; a cancel ends the wait.
func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "update.lock")
	unlock, err := Lock(t.Context(), path, func() { t.Error("the first lock waited") })
	if err != nil {
		t.Fatal(err)
	}
	waits := 0
	took := make(chan error, 1)
	go func() {
		unlock2, err := Lock(t.Context(), path, func() { waits++ })
		if err == nil {
			unlock2()
		}
		took <- err
	}()
	select {
	case err := <-took:
		t.Fatalf("the second lock did not wait: %v", err)
	case <-time.After(3 * lockPoll):
	}
	unlock()
	if err := <-took; err != nil {
		t.Fatal(err)
	}
	if waits != 1 {
		t.Errorf("waiting called %d times, want 1", waits)
	}

	unlock, err = Lock(t.Context(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 2*lockPoll)
	defer cancel()
	if _, err := Lock(ctx, path, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a cancelled wait gave %v", err)
	}
}
