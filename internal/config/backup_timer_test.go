package config

import (
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestStateBackupSchedule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json.bak")
	lastBackup.Lock()
	at, key := lastBackup.at, lastBackup.key
	lastBackup.at, lastBackup.key = time.Time{}, ""
	lastBackup.Unlock()
	defer func() {
		lastBackup.Lock()
		lastBackup.at, lastBackup.key = at, key
		lastBackup.Unlock()
	}()
	synctest.Test(t, func(t *testing.T) {
		s := NewState()
		backupStateAt(path, s)
		s.AppRefreshed = "v9.9.9"
		check := func(d time.Duration, want string) {
			t.Helper()
			time.Sleep(d)
			backupStateAt(path, s)
			got, err := readState(path, false)
			if err != nil {
				t.Fatal(err)
			}
			if got.AppRefreshed != want {
				t.Fatalf("backup at %v = %q, want %q", d, got.AppRefreshed, want)
			}
		}
		check(10*time.Minute-time.Nanosecond, "")
		check(time.Nanosecond, s.AppRefreshed)
	})
}
