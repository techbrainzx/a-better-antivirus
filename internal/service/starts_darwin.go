package service

import (
	"context"
	"fmt"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/eswatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

func (s *server) startRecord() *netrec.Record {
	if s.startRec == nil || !s.startRec.Running() {
		return nil
	}
	return s.startRec
}

// startOnRecord is a process's create time (microseconds since 1970, the
// kernel's p_starttime) as the time of day, the clock eslogger says starts on.
func startOnRecord(ct int64) (time.Time, bool) {
	if ct <= 0 {
		return time.Time{}, false
	}
	return time.UnixMicro(ct), true
}

// createOnRecord is startOnRecord the other way: a time on the record as
// procinfo's create time (0 for none).
func createOnRecord(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMicro()
}

// recordToWall: the record's times are the time of day already (eslogger's).
func recordToWall(t time.Time) time.Time { return t }

// wallOnRecord: the record's times are the time of day already.
func wallOnRecord(t time.Time) time.Time { return t }

// createTimeOnRecord is a start on the record's clock as a process's create
// time (microseconds since 1970).
func createTimeOnRecord(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMicro()
}

// startsBegin: the record is kept from eslogger's fork, exec and exit
// events (see prepare, onExec): nothing to start here.
func (s *server) startsBegin(ctx context.Context) {}

// startsUp is told when eslogger starts and stops: the record is unbroken
// only while it runs. What runs already is put on it when it starts (its
// parent then: an orphan's is launchd, which is never frozen).
func (s *server) startsUp(up bool) {
	if !up {
		s.startRec.Stopped(time.Now(), "eslogger stopped")
		return
	}
	// (What runs is on it before it begins: what was kept from before the
	// service last stopped is taken back then, matched with what runs.)
	began := time.Now()
	if snap, err := procinfo.Snapshot(); err == nil {
		for pid, e := range snap {
			if e.CreateTime > 0 {
				s.startRec.Started(pid, e.PPID, time.UnixMicro(e.CreateTime), procinfo.FullExe(e))
			}
		}
		// (And what each one runs, for putting a read down to the script
		// behind it: putdown_darwin.go.)
		procinfo.KeepSeen(snap)
	}
	s.startRec.Began(began, nil)
}

// startsFork puts a new process on the start record, with the process that
// started it (eslogger's original_ppid: never launchd for an orphan). It
// runs its parent's program until its exec is heard (startsExec); if macOS
// drops events before that, it is marked unseen (startsGap).
func (s *server) startsFork(p eswatch.Process) { s.startsAdd(p, true) }

// startsGap: macOS dropped events (eslogger's numbering skipped). A process
// forked around then whose exec wasn't heard may have run a program whose
// report was among them: it is no longer named as its parent's program.
func (s *server) startsGap(dropped uint64, since time.Time) {
	if n := s.startRec.ForksUnseenSince(since); n > 0 {
		what := fmt.Sprintf("macOS didn't report (%d event(s) dropped)", dropped)
		if dropped == 0 {
			// (A swap of eslogger that missed events: eswatch.swapLost.)
			what = "eslogger didn't report (it was swapped before it caught up and missed events)"
		}
		s.log.Printf("start record: %d process(es) started since %s may have run a program %s: not named by the program they were forked from", n, since.Format("15:04:05.000"), what)
	}
	s.recheckLiving()
}

func (s *server) startsAdd(p eswatch.Process, fork bool) {
	ppid := p.OrigPPID
	if ppid == 0 {
		ppid = p.PPID
	}
	if p.PID == 0 || p.Started.IsZero() {
		return
	}
	if fork {
		s.startRec.Forked(p.PID, ppid, p.Started, p.Image)
		return
	}
	s.startRec.Started(p.PID, ppid, p.Started, p.Image)
}

// startsExec puts a program started on the start record: its process (if
// the fork wasn't heard), and that it now runs this program, not the one
// it was forked from; and the command line a script host was started with
// (python3, node, bash: what it runs is what it does), so one that read
// your keys and ended before ABA looked is still judged by its script.
func (s *server) startsExec(x eswatch.Exec) {
	p := x.Proc
	s.startsAdd(p, false)
	if p.PID == 0 || p.Started.IsZero() {
		return
	}
	s.startRec.Ran(p.PID, p.Started, p.Image)
	if classify.ScriptHost(p.Image) {
		s.startRec.SawCommandLine(p.PID, p.Started, procinfo.JoinArgs(x.Args))
	}
}

func (s *server) startsExit(p eswatch.Process, at time.Time) {
	s.startRec.Exited(p.PID, p.Started, at)
}

var startPrune time.Time

// startsPrune forgets long-gone processes now and then (from onExec).
func (s *server) startsPrune() {
	if time.Since(startPrune) > time.Minute {
		startPrune = time.Now()
		s.startRec.Prune()
	}
}

// ctOnRecord is startOnRecord the other way (tests).
func ctOnRecord(t time.Time) int64 { return createOnRecord(t) }
