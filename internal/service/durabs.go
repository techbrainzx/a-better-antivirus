package service

import "time"

func durAbs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
