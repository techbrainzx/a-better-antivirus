package service

import (
	"strings"
	"sync"
	"time"
)

// logDown is the state of the system log ABA watches with: down since when,
// and what's down, in a few words.
type logDown struct {
	mu    sync.Mutex
	since time.Time
	what  string
	// seenUp: ABA has seen it running this run. Not yet (Windows still
	// starting its services), a stopped log is started, never told as
	// something having stopped it.
	seenUp bool
}

// up notes that ABA has seen it running.
func (d *logDown) up() {
	d.mu.Lock()
	d.seenUp = true
	d.mu.Unlock()
}

// wasUp reports whether ABA has seen it running this run.
func (d *logDown) wasUp() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.seenUp
}

// set marks it down at at; first is true when it wasn't down already.
func (d *logDown) set(what string, at time.Time) (first bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.since.IsZero() {
		return false
	}
	d.since, d.what = at, what
	return true
}

// clear marks it back up; since is when it went down (zero: it wasn't).
func (d *logDown) clear() (since time.Time, what string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	since, what = d.since, d.what
	d.since, d.what = time.Time{}, ""
	return since, what
}

// get is when it went down (zero: it's up) and what.
func (d *logDown) get() (time.Time, string) {
	if d == nil {
		return time.Time{}, ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.since, d.what
}

// logTools are the programs that come with Windows that stop or clear its
// Event Log when told to on their command line; ABA's record of program
// starts keeps their command lines (netrec's commandLineOf), so the one
// that did it can be named after it has exited (they exit at once).
var logTools = map[string]bool{"sc.exe": true, "net.exe": true, "net1.exe": true, "taskkill.exe": true,
	"wevtutil.exe": true, "powershell.exe": true, "pwsh.exe": true, "cmd.exe": true}

// logCommand says what a command line does to Windows' Event Log: "stop"
// (stops it, ends its process, or switches it off), "clear" (empties a log),
// or "" (nothing to it). image is the program's file name or path.
func logCommand(image, cmdline string) string {
	name := strings.ToLower(image)
	if i := strings.LastIndexAny(name, `\/`); i >= 0 {
		name = name[i+1:]
	}
	if !logTools[name] {
		return ""
	}
	c := " " + strings.Join(strings.Fields(strings.ToLower(strings.NewReplacer(`"`, " ", `'`, " ", "=", "= ").Replace(cmdline))), " ") + " "
	has := func(w ...string) bool {
		for _, x := range w {
			if strings.Contains(c, x) {
				return true
			}
		}
		return false
	}
	switch {
	case has(" wevtutil cl ", " wevtutil.exe cl ", " wevtutil clear-log ", " wevtutil.exe clear-log ", "clear-eventlog ", "clear-winevent"),
		name == "wevtutil.exe" && has(" cl ", " clear-log "):
		return "clear"
	case !has(" eventlog "):
		return ""
	case has(" stop ", "stop-service ", " disabled ", " delete ", "/fi services eq eventlog", "taskkill"):
		return "stop"
	}
	return ""
}
