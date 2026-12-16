package service

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func (s *server) startRecord() *netrec.Record {
	if s.startRec == nil || !s.startRec.Running() {
		return nil
	}
	return s.startRec
}

// startOnRecord is a process's create time on the Linux start record's
// clock: time since this boot (see netrec.NewStarts).
func startOnRecord(ct int64) (time.Time, bool) {
	d, ok := procinfo.SinceBoot(ct)
	if !ok {
		return time.Time{}, false
	}
	return netrec.BootClock(d), true
}

// createOnRecord is startOnRecord the other way: a time on the record
// (since this boot) as procinfo's create time (0 for none).
func createOnRecord(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return procinfo.CreateTimeSinceBoot(t.Sub(netrec.BootClock(0)))
}

// recordToWall is a time on the start record's clock (since this boot) as
// the time of day, the clock the engine judges a start on (what started
// within the hour before a catch). Without it every start looked 56 years
// old on Linux and nothing it found was ever frozen (desktop round 9).
func recordToWall(t time.Time) time.Time {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return time.Time{}
	}
	return time.Now().Add(-netrec.BootClock(time.Duration(ts.Nano())).Sub(t))
}

// wallOnRecord is a time of day on the start record's clock (since this
// boot): when a file was opened, as the record would have it.
func wallOnRecord(t time.Time) time.Time {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) != nil {
		return time.Time{}
	}
	return netrec.BootClock(time.Duration(ts.Nano())).Add(-time.Since(t))
}

// createTimeOnRecord is a start on the record's clock as a process's create
// time (procinfo's: clock ticks since this boot).
func createTimeOnRecord(t time.Time) int64 {
	return procinfo.CreateTimeSinceBoot(t.Sub(netrec.BootClock(0)))
}

// lookExec is what the process pid runs, the moment its exec is reported:
// its program, and the command line of a script host (python3, node,
// bash: what it runs is what it does), so a reader of your keys that ends
// within a millisecond is still named, with its script (see
// netrec.Record.Execed). Only for script hosts and copy tools (a cp,
// rsync or tar that has quit still forms the remembered-backup rule, as
// the Mac record does): the record keeps few command lines.
func lookExec(pid uint32) (image, cmdline string) {
	image = netrec.ExecImage(pid)
	if image != "" && (classify.ScriptHost(image) || classify.CopyTool(image)) {
		cmdline, _ = procinfo.CommandLine(pid)
	}
	return image, cmdline
}

// seenExec is what the process pid is as its start is reported (see
// procinfo.Exec): its program file and working folder, and the command line
// of a script host or a copy tool (what lookExec keeps).
func seenExec(pid uint32) procinfo.Exec {
	e := procinfo.LookExec(pid, false)
	if e.Image != "" && (classify.ScriptHost(e.Image) || classify.CopyTool(e.Image)) {
		e = procinfo.LookExec(pid, true)
	}
	return e
}

// startsBegin keeps the start record from the kernel's process connector,
// trying again a minute after it fails, until ctx ends.
func (s *server) startsBegin(ctx context.Context) {
	s.startRec = netrec.NewStarts()
	if s.kept != nil {
		s.startRec.RestoreAtBegin(*s.kept) // (what the last run kept: keep.go)
	}
	s.startRecordToClassify()
	rec := s.startRec
	procinfo.SetExecRecord(func(pid uint32, createTime int64) (procinfo.Exec, bool) {
		start, ok := startOnRecord(createTime)
		if !ok {
			return procinfo.Exec{}, false
		}
		return rec.ExecOf(pid, start)
	})
	go s.safe("start record", func() {
		for ctx.Err() == nil {
			err := netrec.WatchStartsSeen(ctx, s.startRec, s.log.Printf, func(pid uint32) (string, string) {
				honey := s.eng != nil && len(s.eng.HoneyDomains()) > 0
				ct, image, cmd := startSeen(pid, honey, procinfo.CreateTime, lookExec, procinfo.CommandLine)
				if honey {
					s.honeyStarted(pid, ct, image, cmd)
				}
				return image, cmd
			}, seenExec)
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return
			}
			if errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				// (A kernel built without it, or a container: it won't come.)
				s.log.Printf("start record: the kernel's process connector isn't available here (%v): what a caught program started that ran on without it can't be found", err)
				return
			}
			s.log.Printf("start record: %v; what a caught program started that ran on without it can't be found until it's back (trying again in a minute)", err)
			sleep(ctx, startRecordRetry)
		}
	})
	// Which file each program runs, for one that ended before its exec
	// report was read (a starter that quits at once): never named as what
	// ran it before (netrec.Record.ExecFile).
	go s.safe("start record (exec files)", func() {
		for ctx.Err() == nil {
			err := netrec.WatchExecFiles(ctx, s.startRec, s.log.Printf)
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return
			}
			if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
				s.log.Printf("start record: which file each program runs can't be heard here (%v): a program that ends at once is named only when ABA sees it running", err)
				return
			}
			s.log.Printf("start record (exec files): %v (trying again in a minute)", err)
			sleep(ctx, startRecordRetry)
		}
	})
}

// ctOnRecord is startOnRecord the other way (tests).
func ctOnRecord(t time.Time) int64 { return createOnRecord(t) }
