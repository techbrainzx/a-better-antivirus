package engine

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// startHoney is HoneyLookedUp for a program started with the name on its
// command line, waited for.
func startHoney(e *Engine, pid uint32, created int64, image, name string) {
	h := HoneyLookup{At: time.Now(), PID: pid, Created: created, Name: name, How: "start", Image: image}
	bait, path, ok := e.honeyBait(strings.ToLower(name))
	if ok && e.honeyOnce(pid, strings.ToLower(name), h.At) {
		e.honeyLookup(h, bait, path)
	}
}

// A lookup tool started with a honey host on its command line that had
// already finished when ABA weighed it (they last milliseconds): caught,
// by its program and start, as one that had exited.
func TestHoneyHostOnAFinishedStart(t *testing.T) {
	e, o, p := honeyEngine(t)
	const gone = 90 // not running any more
	startHoney(e, gone, 900, p.curl, "files."+hyDomain)
	a := caughtBy(o.strikeOps)
	if a == nil {
		t.Fatalf("not caught: %v / %v", savedAlerts(o), o.logs)
	}
	if a.Verdict.Honey == nil || a.Verdict.Honey.Host != "files."+hyDomain {
		t.Fatalf("mark %+v", a.Verdict.Honey)
	}
}

// What a start with a honey host on its command line must never be.
func TestHoneyHostOnAStartNoFalseAlarms(t *testing.T) {
	for _, c := range []struct {
		name    string
		pid     uint32
		created int64
		image   func(p strikePaths) string
		self    bool
	}{
		{name: "the browser the person typed into, nobody driving it", pid: hyBrowser, image: func(p strikePaths) string { return p.browser }},
		{name: "ABA itself (the service)", pid: hyThief, image: func(p strikePaths) string { return p.curl }, self: true},
		{name: "a finished start ABA can't name", pid: 91, created: 910, image: func(strikePaths) string { return "" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			if runtime.GOOS == "linux" && strings.HasPrefix(c.name, "the browser") {
				t.Skip("a browser is told by its real file on Linux (classify's tests have it)")
			}
			e, o, p := honeyEngine(t)
			if c.self {
				// (ABA itself is the service's own process, or what it
				// started; a copy of its program run by anything else is
				// judged like any program: part E's V03, combine-e.)
				o.self = p.curl
				e.SelfPID = c.pid
			}
			created := c.created
			if created == 0 {
				created = o.CreateTime(c.pid)
			}
			startHoney(e, c.pid, created, c.image(p), "nas."+hyDomain)
			time.Sleep(20 * time.Millisecond)
			if got := savedAlerts(o); len(got) != 0 {
				t.Fatalf("told: %s (%s)", got[0].Title, got[0].Summary)
			}
			if len(o.suspended) != 0 {
				t.Fatalf("frozen: %v", o.suspended)
			}
		})
	}
}
