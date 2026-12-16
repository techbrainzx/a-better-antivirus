package config

import (
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func trustBoot() (string, time.Duration) {
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	var up unix.Timespec
	if err != nil || unix.ClockGettime(unix.CLOCK_BOOTTIME, &up) != nil {
		return "", 0
	}
	return strings.TrimSpace(string(id)), time.Duration(up.Nano())
}
