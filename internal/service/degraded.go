package service

import (
	"fmt"
	"sync"
	"time"
)

// degradedLog keeps when ABA's watch on the baits was only partly working
// (security review 2026-12-14, U01/U02): Windows' instant guards letting
// opens go unjudged because the PC was too slow, or macOS/Linux dropping
// file events in a flood. Never silent: the health check says it while it
// lasts (Home), and how often it happened lately afterwards, with the
// program that was busiest then.
type degradedLog struct {
	mu    sync.Mutex
	on    bool
	since time.Time
	why   string
	who   string // the program busiest when it began ("" not known)
	spans []degradedSpan
}

type degradedSpan struct {
	from, to time.Time
	who      string
}

// degradedKeep: how far back the health check counts.
const degradedKeep = 24 * time.Hour

// begin notes that it began (again) at at; a begin while on only updates
// who.
func (d *degradedLog) begin(at time.Time, why, who string) (fresh bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if who != "" {
		d.who = who
	}
	if d.on {
		return false
	}
	d.on, d.since, d.why = true, at, why
	if who == "" {
		d.who = ""
	}
	return true
}

// end notes that it ended at at.
func (d *degradedLog) end(at time.Time) (lasted time.Duration, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.on {
		return 0, false
	}
	d.on = false
	keep := d.spans[:0]
	for _, s := range d.spans {
		if at.Sub(s.to) < degradedKeep {
			keep = append(keep, s)
		}
	}
	if len(keep) >= 256 {
		keep = keep[1:]
	}
	d.spans = append(keep, degradedSpan{from: d.since, to: at, who: d.who})
	return at.Sub(d.since), true
}

// state is whether it's on now (and since when, why, who), and the spans
// of the last day.
func (d *degradedLog) state(now time.Time) (on bool, since time.Time, why, who string, spans []degradedSpan) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, s := range d.spans {
		if now.Sub(s.to) < degradedKeep {
			spans = append(spans, s)
		}
	}
	return d.on, d.since, d.why, d.who, spans
}

// words is the health check's part about it: what to add to the detail,
// and whether that makes the check not OK (it's on right now).
func (d *degradedLog) words(now time.Time, what string) (detail string, bad bool) {
	on, since, why, who, spans := d.state(now)
	if on {
		detail = fmt.Sprintf("%s since %s: %s", what, since.Format("15:04:05"), why)
		if who != "" {
			detail += "; the busiest program then: " + who
		}
		return detail, true
	}
	if len(spans) == 0 {
		return "", false
	}
	var total time.Duration
	for _, s := range spans {
		total += s.to.Sub(s.from)
	}
	last := spans[len(spans)-1]
	detail = fmt.Sprintf("%s %d time(s) in the last day, %s in all, the last at %s", what, len(spans), total.Round(time.Second), last.from.Format("Jan 2 15:04"))
	if last.who != "" {
		detail += " (the busiest program then: " + last.who + ")"
	}
	return detail, false
}
