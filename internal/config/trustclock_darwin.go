package config

import (
	"time"

	"golang.org/x/sys/unix"
)

func trustBoot() (string, time.Duration) {
	id, err := unix.Sysctl("kern.bootsessionuuid")
	var up unix.Timespec
	if err != nil || unix.ClockGettime(unix.CLOCK_MONOTONIC_RAW, &up) != nil {
		return "", 0
	}
	return id, time.Duration(up.Nano())
}
