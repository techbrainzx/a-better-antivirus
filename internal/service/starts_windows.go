package service

import (
	"context"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
)

// startRecord is the record of which process started which: on Windows the
// network record keeps it (Kernel-Process starts with Windows' own process
// numbers), while it runs: with the flight recorder.
func (s *server) startRecord() *netrec.Record {
	if s.netRec == nil || !s.netRec.Running() {
		return nil
	}
	return s.netRec
}

// startOnRecord is a process's creation time (a FILETIME) on the record's
// clock (the time of day).
func startOnRecord(ct int64) (t time.Time, ok bool) {
	if ct <= 0 {
		return time.Time{}, false
	}
	return fromFileTime(ct), true
}

func (s *server) startsBegin(ctx context.Context) {}

// recordToWall: the record's times are the time of day already.
func recordToWall(t time.Time) time.Time { return t }

// wallOnRecord: the record's times are the time of day already.
func wallOnRecord(t time.Time) time.Time { return t }

// ctOnRecord is startOnRecord the other way (tests).
func ctOnRecord(t time.Time) int64 { return toFileTime(t) }
