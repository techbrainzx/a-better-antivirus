package engine

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/trusted"
)

// Runs you answered.
//
// Your answer on an alert (It's mine, Let it run, from the app, the toast,
// the popup or the command) covers the rest of that run: the process, by
// its number and when it started, and the programs it starts for the same
// job (the same file, a system program, a signed one). Its further bait
// reads are added to the alert you answered, quietly: no second card, no
// second notification, no second freeze. It never covers a later run, or a
// number used again by another process.
//
// Something of another kind is new, and alerts once, saying so ("You let
// this run a moment ago; it is now sending to Discord"): changing or
// deleting baits, reading your real data, sending to a place stealers send
// to, or a program ABA hadn't seen (unsigned, not the answered one's own
// file) that the run started reading a bait.
//
// The answer is on record (config.State.LetRun) before the run is let go
// (respond.Resume): ABA reads it from there the moment the run does
// anything with a bait, so the run's very next step is already covered.

// answer is one run you answered (under e.mu).
type answer struct {
	account string
	alert   string
	at      time.Time
	a       *alerts.Alert // the alert, once known here (see answeredAlert)
	armed   bool          // its strike watch is set (see armAnswered)
}

// answeredRun is what answerFor found for a process.
type answeredRun struct {
	account string
	alert   string
	root    strikeKey // the run you answered
	self    bool      // the process is that run (false: a program it started)
	// joined: a program the run started that ABA hadn't seen (not the
	// run's own file, not a system or signed program): not what you
	// answered.
	joined bool
	image  string // the process's program (joined: what's named)
}

// answeredKeep is how long a run you answered is remembered here, as on
// record (config's letRunKeep).
const answeredKeep = 24 * time.Hour

// RefreshAnswered reads the runs you answered from the record: the
// service calls it once the CLI has let a run go, and as it starts.
func (e *Engine) RefreshAnswered() { e.loadAnswered() }

// loadAnswered reads config.State.LetRun into e.answered, and sets the
// strike watch on the runs new to it.
func (e *Engine) loadAnswered() {
	var runs []config.LetRun
	var always []config.BudgetAlways
	e.Ops.UpdateState(func(st *config.State) error {
		runs = append(runs, st.LetRun...)
		always = append(always, st.BudgetAlways...)
		return errReadOnly
	})
	e.budget.setAlways(always) // (Always allow this program for these stores: budget.go)
	now := time.Now()
	var fresh []strikeKey
	e.mu.Lock()
	if e.answered == nil {
		e.answered = map[strikeKey]*answer{}
	}
	for k, a := range e.answered {
		if now.Sub(a.at) >= answeredKeep {
			delete(e.answered, k)
		}
	}
	for _, r := range runs {
		if r.PID == 0 || r.CreateTime == 0 || now.Sub(r.At) >= answeredKeep {
			continue
		}
		k := strikeKey{r.PID, r.CreateTime}
		if old := e.answered[k]; old != nil && (old.alert == r.AlertID || !r.At.After(old.at)) {
			continue
		}
		an := &answer{account: r.AccountID, alert: r.AlertID, at: r.At}
		for _, inc := range e.incidents {
			if inc.alert != nil && inc.alert.ID == r.AlertID {
				an.a = inc.alert
			}
		}
		e.answered[k] = an
		fresh = append(fresh, k)
	}
	e.answerLoaded = true
	e.mu.Unlock()
	for _, k := range fresh {
		// Let it run on a read held past its one look: that lineage may
		// read for the rest of the day (budget.go).
		if a := e.answeredAlert(k); a != nil && a.Verdict.Budget != nil {
			e.mu.Lock()
			at := e.answered[k].at
			e.mu.Unlock()
			b := a.Verdict.Budget
			e.budget.allowFor(b.Lineage, b.AllowProg(), b.Units, at)
			e.Ops.Logf("%s was let run (alert %s): it may read %s again today", baseName(b.Image), alerts.ShortID(a.ID), strings.Join(b.Read, ", "))
		}
		if a := e.answeredAlert(k); a != nil && e.Ops.CreateTime(k.pid) == k.ct {
			bait, path := "", ""
			e.mu.Lock() // (afterAlert and addHit change the alert in memory under it)
			if len(a.Baits) > 0 {
				bait, path = a.Baits[0].ID, a.Baits[0].Path
			}
			e.mu.Unlock()
			e.armAnswered(k, e.imageOf(a), bait, path, a)
		}
	}
}

// answeredAlert is the alert you answered about run k: the one in memory,
// else as saved (LoadAlert). nil when neither has it.
func (e *Engine) answeredAlert(k strikeKey) *alerts.Alert {
	e.mu.Lock()
	an := e.answered[k]
	if an == nil {
		e.mu.Unlock()
		return nil
	}
	a, id := an.a, an.alert
	e.mu.Unlock()
	if a != nil || e.LoadAlert == nil {
		return a
	}
	got, err := e.LoadAlert(id)
	if err != nil || got == nil {
		return nil
	}
	e.mu.Lock()
	if an.a == nil {
		an.a = got
	}
	a = an.a
	e.mu.Unlock()
	return a
}

// answerFor is the run you answered that pid (started at ct, running
// image) is, or is part of, for its read at "at": nil if none. cls judges
// whether a program the run started is one ABA hadn't seen (nil: never).
// The shell window a caught command was typed into is never the run you
// answered, even when the catch was put down to it (see windowOnly).
func (e *Engine) answerFor(cls *classify.Classifier, pid uint32, ct int64, image string, at time.Time) *answeredRun {
	if pid == 0 || ct == 0 || pid == e.SelfPID {
		return nil
	}
	k := strikeKey{pid, ct}
	look := func() (an *answer, stale, any bool) {
		e.mu.Lock()
		defer e.mu.Unlock()
		an = e.answered[k]
		inc := e.incidentOf(pid, ct)
		// (Its alert froze or cut off something, and isn't the one on
		// record as answered: the answer may have just been written.)
		stale = !e.answerLoaded || inc != nil && inc.createTime == ct && froze(inc.alert) && (an == nil || an.alert != inc.alert.ID)
		if an != nil && inc != nil && inc.createTime == ct && inc.alert.ID != an.alert && inc.alert.Time.After(an.at) {
			an = nil // (alerted about since, unanswered: that alert is what it's about now)
		}
		return an, stale, len(e.answered) > 0
	}
	an, stale, any := look()
	if stale {
		e.loadAnswered()
		an, _, any = look()
	}
	if an != nil {
		if e.windowOnly(k, an, at) {
			return nil
		}
		return &answeredRun{account: an.account, alert: an.alert, root: k, self: true, image: image}
	}
	if !any {
		return nil
	}
	// A program the run started, for the same job or not. (One that has
	// exited by now, a copy tool its script ran: what started it, from
	// ABA's record.)
	chain := e.ancestors(pid)
	if e.Ops.CreateTime(pid) != ct {
		chain = e.exitedAncestors(pid, ct)
	}
	// (never joined to your answer through a link only the record's start
	// reports name: procinfo.ReportOnly)
	chain, _ = reportSure(chain)
	for i, anc := range chain {
		if i >= strikeDepth || anc.CreateTime == 0 {
			break
		}
		rk := strikeKey{anc.PID, anc.CreateTime}
		e.mu.Lock()
		an := e.answered[rk]
		e.mu.Unlock()
		if an == nil {
			continue
		}
		typed := ct // (what the window started: typed into it, and when)
		if i > 0 {
			typed = chain[i-1].CreateTime
		}
		if e.windowOnly(rk, an, startedAt(typed)) {
			return nil
		}
		r := &answeredRun{account: an.account, alert: an.alert, root: rk, image: image}
		r.joined = e.joinedRun(cls, rk, anc.Image, image, pid, ct)
		return r
	}
	return nil
}

// windowOnly: the run on record as answered (k, an) is the shell window
// the caught command was typed into (the alert's TypedWindow: the command
// had ended, so its read was put down to the window, which was left
// running), and what's at hand now is that window's at "at" (zero: not
// known), after your answer: a later command typed into it, judged on its
// own. Your "Let it run" let go what was caught, that command, for what it
// was caught for; the window was never part of it. Without this, the
// window's every later command was added to the answered alert quietly
// for the rest of the day (final Mac run's re-check, row 17: two later
// typed cats of other baits). Before your answer it's still part of that
// catch (shown with it, as before). A lasting "It's mine" is a rule, not
// this, and covers what it names as ever.
func (e *Engine) windowOnly(k strikeKey, an *answer, at time.Time) bool {
	a := e.answeredAlert(k)
	if a == nil {
		return false
	}
	e.mu.Lock()
	w := a.TypedWindow
	e.mu.Unlock()
	if w == nil || w.PID != k.pid {
		return false
	}
	return at.IsZero() || !at.Before(an.at)
}

// answeredBefore: you answered alert id before at (a run on record as
// answered names it).
func (e *Engine) answeredBefore(id string, at time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, an := range e.answered {
		if an.alert == id && !at.Before(an.at) {
			return true
		}
	}
	return false
}

// startedAt is when a process that started at ct (procinfo's units)
// started; zero when not known.
var startedAt = procinfo.CreateTimeAt // (a test sets its own)

// joinedRun reports whether image, started by the run you answered (rk,
// running rootImage), is a program ABA hadn't seen: not the run's own file,
// not a system program, not signed.
func (e *Engine) joinedRun(cls *classify.Classifier, rk strikeKey, rootImage, image string, pid uint32, ct int64) bool {
	if cls == nil || image == "" {
		return false
	}
	if im := e.imageOf(e.answeredAlert(rk)); im != "" {
		rootImage = im
	}
	if rootImage != "" && paths.Same(rootImage, image) {
		return false
	}
	// (ABA's own by its process, never by a file like ABA's: own.go.)
	if cls.SystemBinary(image) || e.isOwn(pid, ct) {
		return false
	}
	return !e.verifyLive(pid, ct, image).Valid
}

// imageOf is a's program, read under e.mu: afterAlert swaps a.Process of
// the alert in memory (with what it looked up) while runs go on.
func (e *Engine) imageOf(a *alerts.Alert) string {
	if a == nil {
		return ""
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if a.Process == nil {
		return ""
	}
	return a.Process.Image
}

// froze reports whether a's response froze or cut off something (what an
// answer undoes).
func froze(a *alerts.Alert) bool {
	return a != nil && (a.Did(config.ActionFreeze) || a.Did(config.ActionBlockProgram) || a.Did(config.ActionIsolate) || a.Did(config.ActionDisableAdapters))
}

// letRunKind is what a run you answered (ar) did now: "" for a bait read,
// which is part of the alert you answered; else the kind of new thing it
// is (classify.LetRunMark), and what.
func letRunKind(ar *answeredRun, access string, oa *detect.Access) (kind, what string) {
	switch {
	case ar.joined:
		return "joined", filepath.Base(ar.image)
	case oa.Real != nil && access == "read":
		return "realData", oa.Real.Name
	case access == "read":
		return "", ""
	case access == "write":
		return "write", ""
	case access == "delete":
		return "delete", ""
	case access == "strike" && oa.Strike != nil:
		what = oa.Strike.Name
		if what == "" {
			what = oa.Strike.Place
		}
		return "sends", what
	case access == "online" && oa.Online != nil:
		return "sends", onlineName(oa.Online)
	}
	return "other", ""
}

// foldAnswered adds the bait read oa (baitID) by the run you answered (ar)
// to the alert you answered: no new alert, nothing frozen, nothing said.
func (e *Engine) foldAnswered(ar *answeredRun, oa *detect.Access, procCT int64, baitID string) {
	a := e.answeredAlert(ar.root)
	if a == nil {
		e.Ops.Logf("%s (pid %d) read %s: part of the run you answered (alert %s), which isn't on record any more: left alone", filepath.Base(oa.Image), oa.PID, oa.Path, ar.alert)
		e.trustedTouch(oa, oa.Image, trusted.WhyAnswered, "part of a run you answered", baitID)
		return
	}
	e.mu.Lock()
	name := e.baitNames[baitID]
	hit := alerts.BaitHit{ID: baitID, Name: name, Path: oa.Path, Access: "read", Time: oa.Time}
	e.identifyLocked(&hit, e.accountKeyLocked(baitID, false))
	cp, added := e.addHit(a, hit)
	var seq uint64
	if added {
		seq = e.saves.stamp(a)
	}
	e.mu.Unlock()
	if added {
		e.saves.save(e.Ops, cp, seq)
	}
	e.touchCount(oa, true)
	if ar.self {
		e.armAnswered(strikeKey{oa.PID, procCT}, oa.Image, baitID, oa.Path, a)
	}
	how := "the run you answered"
	if !ar.self {
		how = fmt.Sprintf("started by the run you answered (pid %d)", ar.root.pid)
	}
	e.Ops.Logf("%s (pid %d) read %s: %s (alert %s), added to that alert quietly", filepath.Base(oa.Image), oa.PID, oa.Path, how, ar.alert)
}

// armAnswered watches the run you answered (k) for a second strike, as
// noteFirstStrike watches a warned reader: whatever its alert's tier, its
// sending to a place stealers send to is new (see strike.go).
func (e *Engine) armAnswered(k strikeKey, image, baitID, path string, a *alerts.Alert) {
	if k.pid == 0 || k.ct == 0 || baitID == "" {
		return
	}
	now := time.Now()
	e.mu.Lock()
	e.pruneStrikes(now)
	if e.strikes == nil {
		e.strikes = map[strikeKey]*firstStrike{}
	}
	if s := e.strikes[k]; s == nil {
		name := e.baitNames[baitID]
		if name == "" {
			name = baitID
		}
		e.strikes[k] = &firstStrike{bait: baitID, baitName: name, path: path, image: image, at: now, alert: a, done: map[string]bool{}}
	} else {
		s.at = now
	}
	if an := e.answered[k]; an != nil {
		an.armed = true
	}
	n := len(e.strikes)
	e.mu.Unlock()
	e.strikeWatch(n)
}
