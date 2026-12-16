//go:build linux || darwin

package session

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestLaunchInputExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test-input")
	if err := os.WriteFile(path, []byte("example"), 0600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		expiry := expireLaunchInput(path)
		defer expiry.Stop()
		time.Sleep(time.Minute - time.Nanosecond)
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("launch input still present or unreadable: %v", err)
		}
	})
}
