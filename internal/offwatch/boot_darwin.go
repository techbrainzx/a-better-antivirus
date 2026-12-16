package offwatch

import (
	"time"

	"golang.org/x/sys/unix"
)

// BootTime is when the Mac started (kern.boottime; zero if it can't be
// read).
func BootTime() time.Time {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return time.Time{}
	}
	return time.Unix(tv.Unix())
}
