package offwatch

import (
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// ClockNow reads the system's own clocks: since the computer started with
// sleep (CLOCK_BOOTTIME) and without (CLOCK_MONOTONIC).
func ClockNow() config.Clock {
	var up, awake unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &up) != nil || unix.ClockGettime(unix.CLOCK_MONOTONIC, &awake) != nil {
		return config.Clock{}
	}
	return config.Clock{Up: time.Duration(up.Nano()), Awake: time.Duration(awake.Nano())}
}
