package offwatch

import (
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// ClockNow reads the system's own clocks: since the Mac started with sleep
// (CLOCK_MONOTONIC_RAW, which goes on while it sleeps) and without
// (CLOCK_UPTIME_RAW): the same counter underneath, one stopped during sleep.
// (Not CLOCK_MONOTONIC: on macOS it's worked out from the date and time,
// and can read less than the uptime.)
func ClockNow() config.Clock {
	var up, awake unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &up) != nil || unix.ClockGettime(unix.CLOCK_UPTIME_RAW, &awake) != nil {
		return config.Clock{}
	}
	return config.Clock{Up: time.Duration(up.Nano()), Awake: time.Duration(awake.Nano())}
}
