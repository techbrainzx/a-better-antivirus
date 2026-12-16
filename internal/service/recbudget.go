package service

import (
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The flight recorder's audit budget (Windows: recordAudit). Every audited
// open of a real store's folder is a Security log event, and the log is
// small, so a folder some program works in all day isn't worth watching:
// past recBudget opens within an hour, the watch on it goes off for a day.
// The count is per folder and per program, so one program's opens never use
// up another's, and only a program something vouches for (a valid
// signature: the browser itself, a backup or sync tool) can switch a watch
// off by being busy. A program nothing vouches for that opens a store's
// folder that often is no reason to stop watching: it's a reason to look at
// it (recFlood).

// recBudget is how many opens one program may log in one folder within an
// hour.
const recBudget = 600

// recKeep is how many folder-and-program counts are kept at once: past it,
// the ones whose hour is over go.
const recKeep = 1024

// recCounter counts one program's audited opens of one folder in the
// current hour.
type recCounter struct {
	hour time.Time
	n    int
}

// recCounts are the counts (the service's, under its lock).
type recCounts map[string]*recCounter

// note counts an open of dir by image at now, and reports whether that
// program just used up its budget there (once per hour).
func (rc recCounts) note(dir, image string, now time.Time) bool {
	key := strings.ToLower(dir) + "|" + strings.ToLower(image)
	c := rc[key]
	if c == nil || now.Sub(c.hour) > time.Hour {
		if len(rc) >= recKeep {
			for k, o := range rc {
				if now.Sub(o.hour) > time.Hour {
					delete(rc, k)
				}
			}
		}
		c = &recCounter{hour: now}
		rc[key] = c
	}
	c.n++
	return c.n == recBudget
}

// What a program that used up its budget in a folder gets.
const (
	recOff   = iota // something vouches for it: the watch on the folder goes off for a day
	recFlood        // nothing does: the watch stays, and the program is marked and reported
	recWait         // its signature couldn't be looked at just now: the watch stays, nothing more
)

// recVerdict says what a program whose signature looked like sig gets once
// it used up its budget in a folder. Only one something vouches for (a valid
// signature, or a Store app's package) can switch the watch off; one whose
// signature couldn't be looked at (ABA busy, a slow disk) neither switches
// it off nor is marked, and gets another look when its next hour is used up.
func recVerdict(sig provenance.Result) int {
	switch {
	case sig.Valid || sig.Package != "":
		return recOff
	case sig.Unknown:
		return recWait
	}
	return recFlood
}
