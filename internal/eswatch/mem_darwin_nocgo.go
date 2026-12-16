//go:build darwin && !cgo

package eswatch

import (
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// footprint, in a build without cgo (releases have it): the resident size
// ps reports, which leaves out what macOS compressed, so it reads low.
func footprint(pid int) (uint64, error) {
	out, err := exec.Command("/bin/ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0, err
	}
	kb, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	return kb << 10, err
}

// machDuration: Apple silicon counts mach_time at 24 MHz, Intel Macs in
// nanoseconds.
func machDuration(ticks uint64) time.Duration {
	if runtime.GOARCH == "arm64" {
		return time.Duration(ticks * 125 / 3)
	}
	return time.Duration(ticks)
}
