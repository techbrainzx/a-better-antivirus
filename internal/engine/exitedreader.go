package engine

// A reader of your data that has ended before ABA looked.
//
// A tool that reads your SSH, AWS and Google Cloud keys and ends within a
// millisecond is gone by the time ABA asks the system which program it
// was: it was judged by nothing, and nothing was said (2026-12-10). Now:
//
//   - ABA's record of program starts (Windows' network record; the start
//     record on macOS and Linux, which hears every program run) names it:
//     which program, when it started, what started it, and for a script
//     host the script. It's judged as that, by what started it
//     (exitedView), like a reader of a bait that had exited; if it's
//     caught, what started it is frozen and cut off when that is still
//     running and part of it (handle: the record's exited-reader path),
//     and the catch says it had already finished.
//   - Where even the record can't say which program it was, the read is a
//     line in the log, and reads that would have made a stealer of a
//     program (several kinds of developer keys, or several apps' secrets,
//     by the same process) raise a warning: something read them, and ABA
//     can't tell what (nameless). Never nothing.

import (
	"fmt"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// exitedReader is when the reader of oa started and its program, when it
// has ended and ABA's record of program starts says which process it was
// (0 and "" when it's running, or the record can't say for sure, or names
// another program than the event).
func (e *Engine) exitedReader(oa *detect.Access) (int64, string) {
	if oa.PID == 0 {
		return 0, ""
	}
	if oa.Exited && oa.Created != 0 {
		return oa.Created, oa.Image
	}
	if live := e.Ops.CreateTime(oa.PID); live != 0 && (oa.Created == 0 || live == oa.Created) {
		return 0, "" // running (its program unreadable: not ABA's to guess)
	}
	ct, img := e.Ops.StartOf(oa.PID, oa.Time)
	if ct == 0 || (img != "" && oa.Image != "" && !strings.EqualFold(baseName(img), baseName(oa.Image))) {
		return 0, ""
	}
	if img == "" {
		img = oa.Image
	}
	return ct, img
}

// namelessReads are the reads of your data by one process that had ended
// unnamed (see nameless).
type namelessReads struct {
	reads []namelessRead
	told  bool
}

type namelessRead struct {
	store detect.RealStore
	at    time.Time
}

// nameless: a process read your data and had ended before ABA could see
// which program it was, and ABA's record of program starts doesn't know it
// either. Said in the log, always; reads by it that would make a stealer
// of a program (devCaught, or two apps' secrets) within realSpreadWindow
// raise a warning, once: nothing can be frozen, but you're told.
func (e *Engine) nameless(oa *detect.Access) {
	at := oa.Time
	if at.IsZero() {
		at = time.Now()
	}
	e.Ops.Logf("pid %d read %s (%s) at %s%s and had ended before ABA could see which program it was (not on ABA's record of program starts either)",
		oa.PID, oa.Path, oa.Real.Name, clock(oa.Time), heardAfter(oa))
	e.mu.Lock()
	if e.namelessReads == nil || len(e.namelessReads) >= maxRealSpread {
		e.namelessReads = map[uint32]*namelessReads{}
	}
	n := e.namelessReads[oa.PID]
	if n == nil {
		n = &namelessReads{}
		e.namelessReads[oa.PID] = n
	}
	var kept []namelessRead
	for _, r := range n.reads {
		if at.Sub(r.at) <= realSpreadWindow && r.at.Sub(at) <= realSpreadWindow {
			kept = append(kept, r)
		}
	}
	if len(kept) == 0 {
		n.told = false // (a new stretch: told again if it comes to that)
	}
	n.reads = append(kept, namelessRead{store: *oa.Real, at: at})
	first := map[string]time.Time{}
	var order []detect.RealStore
	for _, r := range n.reads {
		a := appOf(&r.store)
		if t, ok := first[a]; !ok || r.at.Before(t) {
			if !ok {
				order = append(order, r.store)
			}
			first[a] = r.at
		}
	}
	apps, devs := 0, 0
	from, to := at, at
	for _, st := range order {
		if st.Dev != "" {
			devs++
		} else {
			apps++
		}
		t := first[appOf(&st)]
		if t.Before(from) {
			from = t
		}
		if t.After(to) {
			to = t
		}
	}
	tell := !n.told && (apps >= 2 || devCaught(apps, devs))
	if tell {
		n.told = true
	}
	e.mu.Unlock()
	if !tell {
		return
	}
	last := order[len(order)-1]
	m := &classify.RealMark{App: realApp(last.Name), Kind: last.Kind, Dev: last.Dev}
	for _, st := range order[:len(order)-1] {
		m.Also = append(m.Also, classify.RealApp{App: realApp(st.Name), Kind: st.Kind, Dev: st.Dev})
	}
	what := realWhatAll(m)
	advice := "change those passwords and sign out of those accounts everywhere"
	if devs > 0 {
		advice = "revoke each of them and make new ones"
	}
	title := "Something read " + what + " and had already finished"
	summary := fmt.Sprintf("A program read %s %s and had already finished when ABA saw it: ABA couldn't tell which program it was, so nothing could be frozen. Going through that much at once is what a stealer does: %s.",
		what, withinWords(to.Sub(from)), advice)
	e.Ops.Logf("pid %d (ended, unnamed) read %s %s: a warning raised", oa.PID, what, withinWords(to.Sub(from)))
	e.SystemAlert(alerts.KindRead, config.TierWarn, title, summary, nil)
}
