package service

import (
	"errors"
	"time"
)

// fileTimes: Windows' guards and event log need no last-read times
// (atimetrip.go is macOS's and Linux's).
func fileTimes(string) (time.Time, time.Time, error) {
	return time.Time{}, time.Time{}, errors.New("not used on Windows")
}

func fileStamps(string) (fileStamp, error) { return fileStamp{}, errors.New("not used on Windows") }

func recordsNoReads(string) bool { return false }
