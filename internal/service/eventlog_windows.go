//go:build windows

package service

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// eventLogService is the Event Log's service name.
const eventLogService = "EventLog"

// logStopperLook is how far back ABA's record of program starts is looked
// through for the program that stopped or cleared the log.
const logStopperLook = 2 * time.Minute

// eventLogState says whether the Event Log service runs, and whether it's
// switched off (Disabled). err: ABA couldn't ask.
func eventLogState() (running, disabled bool, err error) {
	m, err := mgr.Connect()
	if err != nil {
		return false, false, err
	}
	defer m.Disconnect()
	sv, err := m.OpenService(eventLogService)
	if err != nil {
		return false, false, err
	}
	defer sv.Close()
	st, err := sv.Query()
	if err != nil {
		return false, false, err
	}
	if c, err := sv.Config(); err == nil {
		disabled = c.StartType == mgr.StartDisabled
	}
	return st.State == svc.Running || st.State == svc.StartPending, disabled, nil
}

// startEventLog starts the Event Log service again (switched back to start
// with Windows first, if something switched it off), and says what it did.
func startEventLog() (string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	sv, err := m.OpenService(eventLogService)
	if err != nil {
		return "", err
	}
	defer sv.Close()
	did := "started Windows' Event Log again"
	if c, err := sv.Config(); err == nil && c.StartType == mgr.StartDisabled {
		c.StartType = mgr.StartAutomatic
		if err := sv.UpdateConfig(c); err != nil {
			return "", fmt.Errorf("it was switched off, and switching it back on failed: %w", err)
		}
		did = "switched Windows' Event Log back on and started it again"
	}
	if err := sv.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return "", err
	}
	for i := 0; i < 50; i++ {
		if st, err := sv.Query(); err == nil && st.State == svc.Running {
			return did, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return did + " (it hadn't finished starting within 5 seconds)", nil
}

// eventLogCheck is called when the Security log's subscription ended or
// couldn't be made (err). It reports whether the Event Log service is
// stopped; the first time in an outage it says so, alerts, and Home says
// the watch is down; every time, it starts it again.
func (s *server) eventLogCheck(err error) bool {
	running, disabled, qerr := eventLogState()
	if qerr != nil || running {
		return false
	}
	if goingDown.Load() || systemGoingDown() {
		return false // (Windows stops it as it shuts down)
	}
	now := time.Now()
	if !s.logDown.wasUp() {
		// (Not seen running yet this run: Windows may still be starting.
		// Started, never told as an attack.)
		if did, err := startEventLog(); err != nil {
			s.log.Printf("event log: not running yet, and starting it failed: %v", err)
		} else {
			s.log.Printf("event log: not running yet: %s", did)
		}
		return true
	}
	what := "Windows' Event Log is stopped"
	if disabled {
		what = "Windows' Event Log is stopped and switched off"
	}
	first := s.logDown.set(what, now)
	if first {
		s.log.Printf("event log: %s (%v): ABA's Security-log watch can't see bait opens or reads of your real data until it's back; starting it again", what, err)
		s.checkSoon(0)
	}
	did, serr := startEventLog()
	if serr != nil {
		s.log.Printf("event log: starting it again failed: %v", serr)
	} else {
		s.log.Printf("event log: %s", did)
	}
	if first {
		s.logTampered("stop", now, did, serr)
	}
	return true
}

// eventLogBack is called when the Security log's subscription is made: an
// outage ends (said, and Home is told at once).
func (s *server) eventLogBack() {
	s.logDown.up()
	since, what := s.logDown.clear()
	if since.IsZero() {
		return
	}
	s.log.Printf("event log: back after %s (%s): the Security-log watch sees bait opens again", time.Since(since).Round(time.Millisecond), what)
	s.checkSoon(0)
}

// logCleared: the Security log says it was cleared (event 1102) at at.
// Only a fresh one is news (not one heard again when ABA resumes from
// its bookmark).
func (s *server) logCleared(at time.Time) {
	if time.Since(at) > logStopperLook {
		return
	}
	s.log.Printf("event log: the Security log was cleared at %s", at.Local().Format("15:04:05.000"))
	s.logTampered("clear", at, "", nil)
}

func (s *server) logTampered(kind string, at time.Time, done string, derr error) {
	b := &detect.Blind{Kind: "eventlog", Key: "eventlog-" + kind, Target: "Windows Event Log",
		Setting: "Windows Event Log (the EventLog service)"}
	switch kind {
	case "clear":
		b.Key, b.What = "eventlog-clear", "cleared Windows' Security log, which ABA reads to see which program opens a bait"
	default:
		b.What = "stopped Windows' Event Log, which ABA reads to see which program opens a bait"
		switch {
		case derr != nil:
			b.Done = "ABA couldn't start it again (" + derr.Error() + "): until it runs, only ABA's instant guard and fast watch see bait opens"
		case done != "":
			b.Done = "ABA " + done
		}
	}
	oa := &detect.Access{Time: at, Op: detect.OpBlind, Blind: b}
	if p, ok := s.logStopper(kind, at); ok {
		oa.PID, oa.Created, oa.Image = p.PID, toFileTime(p.Start), p.Image
		b.How = fmt.Sprintf("ABA's record of program starts: it ran %q at %s", p.cmdline, p.Start.Local().Format("15:04:05"))
	}
	s.safe("event log watch", func() { s.eng.HandleAccess(oa) })
}

// logRun is a program start the record kept, with its command line.
type logRun struct {
	PID     uint32
	Start   time.Time
	Image   string
	cmdline string
}

// logStopper finds, in ABA's record of program starts, the last program
// that started within logStopperLook before at whose command line does
// kind ("stop", "clear") to the Event Log.
func (s *server) logStopper(kind string, at time.Time) (logRun, bool) {
	if s.netRec == nil {
		return logRun{}, false
	}
	var found logRun
	ok := false
	for _, b := range s.netRec.StartedSince(at.Add(-logStopperLook)) {
		if b.Start.After(at.Add(time.Second)) {
			break
		}
		cl := s.netRec.CommandLineOf(b.PID, b.Start)
		if cl == "" || logCommand(b.Image, cl) != kind {
			continue
		}
		found, ok = logRun{PID: b.PID, Start: b.Start, Image: b.Image, cmdline: cl}, true
	}
	return found, ok && found.Image != ""
}
