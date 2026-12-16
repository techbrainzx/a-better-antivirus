package service

import (
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
)

// The Linux start record keeps time since boot; the engine judges starts on
// the time of day (within the hour before a catch). A start a minute ago on
// the record is a minute ago by the clock, not in 1970.
func TestStartRecordTimesAreTheTimeOfDay(t *testing.T) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		t.Skip(err)
	}
	onRecord := netrec.BootClock(time.Duration(ts.Nano()) - time.Minute)
	got := recordToWall(onRecord)
	if d := time.Since(got) - time.Minute; d > time.Second || d < -time.Second {
		t.Fatalf("a start a minute ago on the record is %v ago by the clock (%v)", time.Since(got), got)
	}
}
