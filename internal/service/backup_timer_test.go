package service

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestBackupObservationSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const address = "192.0.2.1:443"
		for _, tc := range []struct {
			name           string
			first, pending bool
			readyAt, waits int
			want           string
		}{
			{"established", true, true, 1, 0, address},
			{"connecting", true, true, 3, 2, address},
			{"last chance", true, true, 4, 3, address},
			{"still waiting", true, true, 5, 3, ""},
			{"ambiguous", true, false, 2, 0, ""},
			{"already observed", false, true, 2, 0, ""},
		} {
			start := time.Now()
			reads := 0
			got := watchBackup(tc.first, func() (string, bool) {
				reads++
				if reads == tc.readyAt {
					return address, false
				}
				return "", tc.pending
			}, func() { time.Sleep(50 * time.Millisecond) })
			if reads != tc.waits+1 || got != tc.want || time.Since(start) != time.Duration(tc.waits)*50*time.Millisecond {
				t.Errorf("%s: %q after %d observations and %v", tc.name, got, reads, time.Since(start))
			}
		}
	})
}
