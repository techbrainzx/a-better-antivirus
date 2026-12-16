package engine

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/caught"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const ProtectionChange = classify.ChangerBait

// ProtectionChangeName is its name in alerts.
const ProtectionChangeName = "Defender and browser protection (ABA's watch)"

// blindRepeat is how long one change (by its Key) is reported once: Windows
// reports some twice within seconds (Defender's log and the policy watch).
// Made again after that (a stealer putting back what ABA undid), it's news.
const blindRepeat = 30 * time.Second

// ProcessRecordKind is the change "the kernel's record of program starts
// was stopped" (by something other than ABA, while ABA ran: see the
// service's kernelstop_windows.go).
const ProcessRecordKind = "processrecord"

// againWindow is how long after ABA put a change back the same change made
// again is said to be made again (see handleBlind's reAdd): only said; it
// is judged exactly as a first change.
const againWindow = 2 * time.Minute

// markUndone notes that ABA put the change by key back just now.
func (e *Engine) markUndone(key string) {
	if key == "" {
		return
	}
	e.mu.Lock()
	if e.blindUndone == nil {
		e.blindUndone = map[string]time.Time{}
	}
	e.blindUndone[key] = time.Now()
	e.mu.Unlock()
}

// blindCase is an alert about one program's changes, which its next
// changes within window join.
type blindCase struct {
	alert   *alerts.Alert
	last    time.Time
	putBack bool // its changes are put back (critical, or see onlyPutBack)
	more    int  // changes past joinedKept, counted only
	moreAt  int  // the reason line that counts them (index; 0: none yet)
}

// joinedKept is how many changes one alert lists; past that (a program
// making a change again and again against ABA), the alert keeps the first
// ones and the last, and counts the rest.
const joinedKept = 20

// blindHit is the alert's line for change b.
func blindHit(b *detect.Blind, at time.Time) alerts.BaitHit {
	name := ProtectionChangeName
	switch b.Kind {
	case "exclusion":
		name = "Defender exclusion"
	case "protection":
		name = "Defender protection"
	case "abe":
		name = "App-Bound Encryption"
	case "browser-file":
		name = "Browser install folder"
	case "eventlog":
		name = "Windows Event Log"
	case ProcessRecordKind:
		name = "the system's record of program starts"
	}
	path := b.Setting
	if b.Kind == "exclusion" || b.Kind == "protection" {
		path = b.Target
	}
	return alerts.BaitHit{ID: ProtectionChange, Name: name, Path: path, Access: "change", Time: at}
}

// handleBlind is HandleAccess for detect.OpBlind.
func (e *Engine) handleBlind(oa *detect.Access) {
	b := oa.Blind
	now := time.Now()
	e.mu.Lock()
	cfg, cls := e.cfg, e.classifier
	if e.blindSeen == nil {
		e.blindSeen, e.blindCases = map[string]time.Time{}, map[string]*blindCase{}
	}
	if e.blindUndone == nil {
		e.blindUndone = map[string]time.Time{}
	}
	for k, t := range e.blindSeen {
		if now.Sub(t) > blindRepeat {
			delete(e.blindSeen, k)
		}
	}
	for k, t := range e.blindUndone {
		if now.Sub(t) > againWindow {
			delete(e.blindUndone, k)
		}
	}
	// Made again after ABA put it back (written after that moment: a
	// double report of the first change carries that change's own time):
	// news, never "reported already", however soon.
	undoneAt, wasUndone := e.blindUndone[b.Key]
	reAdd := wasUndone && b.Key != "" && oa.Time.After(undoneAt)
	if _, dup := e.blindSeen[b.Key]; dup && b.Key != "" && !reAdd {
		e.mu.Unlock()
		e.Ops.Logf("protection change: %s (reported already)", b.What)
		return
	}
	if reAdd {
		delete(e.blindUndone, b.Key)
	}
	since := now.Sub(undoneAt)
	e.blindSeen[b.Key] = now
	e.mu.Unlock()
	if cfg == nil || cls == nil {
		return
	}

	// Which program it was, if it's still that one (never someone else's
	// process that got its PID since).
	pid, created, image := oa.PID, oa.Created, oa.Image
	alive := false
	if pid != 0 {
		switch ct := e.Ops.CreateTime(pid); {
		case ct == 0:
		case created != 0:
			alive = ct == created
		default:
			// (No start time from Windows' report: it's still the one only
			// if it was running already when the change was made.)
			if st := fileTime(ct); st.IsZero() || !st.After(oa.Time.Add(time.Second)) {
				alive, created = true, ct
			}
		}
		if alive {
			if live, err := e.Ops.ImagePath(pid); err == nil && live != "" {
				image = live
			}
		}
	}
	if e.ownPID(pid) {
		return // ABA itself (putting something back)
	}
	sig := provenance.Result{}
	if strings.Contains(image, `\`) || (b.Kind == "flood" && strings.Contains(image, "/")) {
		sig = e.verifyRunning(pid, image)
	}
	var chain []procinfo.Ancestor
	switch {
	case alive:
		chain = e.ancestors(pid)
	case pid != 0 && created != 0:
		chain = e.exitedAncestors(pid, created)
	}
	// What started it, beyond the running tree, is the kernel's word, as
	// for what a caught program started (detached_live.go): the chain stops
	// at the first starter only the record's start reports name, which the
	// kernel's own starts don't confirm, and that program is only named,
	// never judged, frozen or cut off on the reports' word alone. The
	// running tree (Windows' own parents, a faked one replaced by what the
	// record says really made it) is followed as for a bait read.
	full := chain
	chain, unsure := reportSure(chain)
	// (Combined build: part D's command lines and flood verdict take the
	// chain as cut here, once; full is only for the put-back below.)
	chain = e.withCommandLines(chain)
	var v classify.Verdict
	var actor procinfo.Ancestor
	typed := false
	if b.Kind == "flood" {
		v, actor, typed = e.floodVerdict(cls, pid, image, sig, chain, b.Proven)
	} else {
		v, actor = cls.Changer(image, pid, sig, chain, b.Strong)
	}
	onlyPutBack := false
	if unsure != nil && v.Tier != config.TierCritical && (b.Kind == "exclusion" || b.Kind == "protection") && b.Restore != nil && !b.Blocked {
		// A Defender exclusion or protection switched off, behind which
		// only the record's start reports name a program that would be
		// judged critical: the change is put back (that undoes only the
		// change, Defender as it was), but no program is blamed, frozen or
		// cut off on that word. Where the program named would not be
		// judged critical (you, Windows Security, your own console), it
		// stays as you made it: ABA never changes Defender's settings on
		// its own.
		if wv, _ := cls.Changer(image, pid, sig, full, b.Strong); wv.Tier == config.TierCritical && !wv.Ignored {
			onlyPutBack = true
		}
	}
	if b.WriterUnsure && image != "" {
		// The program named comes from a report ABA couldn't tie to the
		// Windows service that writes such reports (any program running as
		// administrator could have written it): only named. As for an
		// unconfirmed starter, the change is put back where that program
		// would be judged dangerous; nothing is frozen or cut off on it.
		if wv, _ := cls.Changer(image, pid, sig, full, b.Strong); wv.Tier == config.TierCritical && !wv.Ignored && (b.Kind == "exclusion" || b.Kind == "protection") && b.Restore != nil && !b.Blocked {
			onlyPutBack = true
		}
		named := nameOr(image)
		v, actor = cls.Changer("", 0, provenance.Result{}, nil, b.Strong)
		v.Reasons = []string{"Windows' WMI log names " + named + " as the program that made the change, but ABA couldn't confirm that entry came from Windows' WMI service: " + named + " is only named"}
		pid, created, image, alive, chain, unsure = 0, 0, "", false, nil, nil
	}
	if unsure != nil && actor.Image == "" {
		v.Reasons = []string{nameOr(image) + " made the change, but ABA couldn't confirm what started it"}
	}
	// From a folder you marked untrusted: critical, whatever it is and
	// whatever rule covers it (see untrusted.go).
	alivePID := pid
	if !alive {
		alivePID = 0
	}
	if m := untrustedBehind(cls, image, alivePID, chain); m != nil {
		v.Ignored, v.ByRule = false, false
		v = classify.StrictWith(v, m)
	}
	if actor.PID == pid && actor.Image == image && pid != 0 {
		actor.CreateTime, actor.Exited = created, !alive
	}
	actorAlive := actor.PID != 0 && !actor.Exited && actor.CreateTime != 0 && e.Ops.CreateTime(actor.PID) == actor.CreateTime
	if b.Kind == "flood" && b.Proven == "" && typed && v.Tier != config.TierCritical {
		e.letOffFlood(oa) // (let off as typed: frozen after all if a bait read unseen turns up, FloodReadFound)
	}
	if v.Ignored {
		e.Ops.Logf("protection change: %s %s: ignored (%s)", nameOr(image), b.What, strings.Join(v.Reasons, "; "))
		return
	}
	// Made again right after ABA put it back: judged exactly as a first
	// change (the verdict above), never more or less for being made again:
	// the person (in Windows Security, with a signed tool, a company
	// tool) may keep a setting after ABA's alert, and ABA never undoes
	// their own change. It is only said.
	critical := v.Tier == config.TierCritical
	putBack := critical || onlyPutBack
	again := ""
	if reAdd {
		again = fmt.Sprintf("made again %s after ABA put it back", roughly(since))
	}

	// One program's changes in a row are one alert.
	keys := []string{}
	if pid != 0 {
		keys = append(keys, fmt.Sprintf("w%d:%d", pid, created))
	}
	// (The program behind it: that process, where it's known which; its
	// file only where it isn't. A copy of it started later, after this one
	// was dealt with, is news: it has to be stopped too.)
	switch {
	case actor.Image == "" || cls.SystemBinary(actor.Image):
	case actor.PID != 0 && actor.CreateTime != 0:
		keys = append(keys, fmt.Sprintf("a%d:%d", actor.PID, actor.CreateTime))
	default:
		keys = append(keys, "a"+strings.ToLower(actor.Image))
	}
	if reAdd {
		// (a fight over one setting is one alert, whichever process
		// makes it each time)
		keys = append(keys, "k"+b.Key)
	}
	if b.Kind == ProcessRecordKind {
		keys = append(keys, "k"+ProcessRecordKind) // (stops close together: one alert)
	}
	hit := blindHit(b, oa.Time)
	e.mu.Lock()
	for k, c := range e.blindCases {
		if now.Sub(c.last) > window {
			delete(e.blindCases, k)
		}
	}
	var joined *blindCase
	for _, k := range keys {
		if c := e.blindCases[k]; c != nil {
			joined = c
		}
	}
	if joined != nil && b.Proven != "" {
		joined = nil // (let off before, critical now: an alert of its own)
	}
	if joined != nil && critical && joined.alert.Tier != config.TierCritical && b.Kind != ProcessRecordKind {
		joined = nil // (judged critical where the open alert isn't: its own alert, acted on as such)
	}
	if joined != nil {
		joined.last = now
		a := joined.alert
		if b.Kind == ProcessRecordKind {
			if b.Strong && a.Tier != config.TierCritical {
				a.Tier = config.TierCritical // (stopped again and again)
			}
			if b.Done != "" {
				a.Summary = "Something stopped the system's record of program starts again. " + b.Done
			}
		}
		bySetting := joinedBySetting(joined, e.blindCases, keys)
		also := "it also " + b.What
		if bySetting {
			also = nameOr(image) + " " + b.What
		}
		if again != "" {
			also += " (" + again + ")"
		}
		if len(a.Baits) < joinedKept {
			a.Baits = append(a.Baits, hit)
			a.Verdict.Reasons = append(a.Verdict.Reasons, also)
		} else {
			// (first ones kept, the last in the last place, the rest counted)
			a.Baits[len(a.Baits)-1] = hit
			joined.more++
			line := fmt.Sprintf("it made such changes %d more times; the last: %s at %s", joined.more, b.What, oa.Time.Local().Format("15:04:05"))
			if joined.moreAt == 0 {
				a.Verdict.Reasons = append(a.Verdict.Reasons, line)
				joined.moreAt = len(a.Verdict.Reasons) - 1
			} else {
				a.Verdict.Reasons[joined.moreAt] = line
			}
		}
		// (Put back as this change itself is judged; a change by the same
		// program as the open alert's, as that one's.)
		samePutBack := joined.putBack && !bySetting
		e.mu.Unlock()
		if (putBack || samePutBack) && b.Restore != nil && !b.Blocked {
			detail, err := b.Restore()
			if err == nil {
				e.markUndone(b.Key)
			}
			e.mu.Lock()
			if n := len(a.Actions); n >= 2*joinedKept && a.Actions[n-1].Action == config.ActionPutBack {
				a.Actions = a.Actions[:n-1] // (the last put-back stands for the counted ones)
			}
			a.AddAction(config.ActionPutBack, err, detail)
			e.mu.Unlock()
		}
		e.mu.Lock()
		cp := *a
		cp.Baits = append([]alerts.BaitHit(nil), a.Baits...)
		cp.Actions = append([]alerts.ActionResult(nil), a.Actions...)
		e.mu.Unlock()
		e.Ops.SaveAlert(&cp)
		e.Ops.Logf("alert %s: it also %s", a.ID, b.What)
		return
	}
	e.mu.Unlock()

	v.Reasons = append(blindReasons(b, image, putBack), v.Reasons...)
	if b.How != "" {
		v.Reasons = append(v.Reasons, "how ABA knows which program it was: "+b.How)
	}
	if unsure != nil {
		v.Reasons = append(v.Reasons, e.unsureWords(*unsure, pid, created))
	}
	if again != "" {
		v.Reasons = append(v.Reasons, "this change was "+again+": judged as the first time")
	}
	acts := keepGoing(cfg.ActionsFor(v.Tier), v)
	if b.Kind == "flood" {
		// (A flood alone never isolates the computer or ends programs, in
		// any preset: an unknown program behind one is frozen and cut off,
		// which stops it; round 3.)
		acts = without(acts, config.ActionIsolate, config.ActionDisableAdapters, config.ActionKill)
	}

	// What's behind it, when it isn't Windows' own (the console or tool it
	// had make the change is frozen with it either way).
	behind := actor.Image != "" && !(actor.PID == pid && actor.Image == image) && !cls.SystemBinary(actor.Image)
	writerTouch := alive && e.touchable(pid, image)
	actorTouch := behind && actorAlive && e.touchable(actor.PID, actor.Image) && !e.ownPID(actor.PID)
	var frozen []uint32
	var with []string
	if critical && config.Has(acts, config.ActionFreeze) {
		// (All of it, administrators' processes too: a change like this
		// takes administrator rights, so whatever made it has them.)
		grow := func(p uint32, img string, named bool) {
			if hasPID(frozen, p) || e.isFrozen(p, e.Ops.CreateTime(p)) {
				return
			}
			more, _ := e.Ops.SuspendTree(p)
			added := false
			for _, q := range more {
				if !hasPID(frozen, q) {
					frozen, added = append(frozen, q), true
				}
			}
			if added && named {
				with = append(with, fmt.Sprintf("%s (pid %d)", filepath.Base(img), p))
			}
		}
		// What's behind it first: what it started (the writer among them)
		// goes with it.
		if actorTouch {
			grow(actor.PID, actor.Image, writerTouch)
		}
		if writerTouch {
			grow(pid, image, false)
		}
		// The rest of a flood's processes (Kind "flood").
		for _, p := range b.Also {
			if img, _ := e.Ops.ImagePath(p); img != "" && e.touchable(p, img) {
				grow(p, img, true)
			}
		}
		// Its other running copies, where it's a program nothing vouches
		// for in your folders (it may run several).
		if behind && cls.UserWritable(actor.Image) && !e.ancestorSig(actor).Valid {
			for _, p := range e.Ops.RunningImage(actor.Image) {
				if e.touchable(p, actor.Image) {
					grow(p, actor.Image, true)
				}
			}
		}
	}

	a := &alerts.Alert{ID: alerts.NewID(now), Time: now, Kind: alerts.KindDefender, Tier: v.Tier, Verdict: v, Status: "open",
		Baits: []alerts.BaitHit{hit}}
	shownPID, shownImage, shownSig, shownExited := pid, image, sig, !alive
	if behind {
		shownPID, shownImage, shownSig, shownExited = actor.PID, actor.Image, e.ancestorSig(actor), !actorAlive
	}
	if shownExited {
		shownPID = 0 // (its PID may be someone else's)
	}
	if shownImage != "" {
		a.Process = &alerts.Process{PID: shownPID, Image: shownImage, User: oa.User, Signature: shownSig, Exited: shownExited}
	}
	if critical && config.Has(acts, config.ActionFreeze) {
		switch {
		case len(frozen) > 0:
			detail := config.Processes(len(frozen)) + " frozen"
			if len(with) > 0 {
				detail += "; with it: " + strings.Join(with, ", ")
			}
			a.AddAction(config.ActionFreeze, nil, detail)
		case a.Process != nil:
			a.AddAction(config.ActionFreeze, fmt.Errorf("it had already exited"), "")
		}
	}
	if a.Process != nil && shownPID != 0 {
		e.Ops.Forensics(shownPID, a.Process)
	}

	// The rest of the response, as for a bait read. Its internet is cut
	// where a program like it could have been put by a stealer (unsigned,
	// outside the Windows folder): never PowerShell or another of Windows'
	// own, for everyone, for one process's doing.
	var blocked []string
	var isolated bool
	var adapters []string
	for _, act := range acts {
		switch act {
		case config.ActionBlockProgram:
			for _, img := range []string{shownImage, image} {
				if img == "" || hasString(blocked, img) || cls.SystemBinary(img) || e.Ops.Verify(img).Valid {
					continue
				}
				if e.cutFile(a, act, img) {
					blocked = append(blocked, img)
				}
			}
		case config.ActionKill:
			root := uint32(0)
			switch {
			case actorTouch:
				root = actor.PID
			case writerTouch:
				root = pid
			}
			if root == 0 {
				continue
			}
			err := e.Ops.KillTree(root)
			if writerTouch && root != pid {
				e.Ops.KillTree(pid)
			}
			a.AddAction(act, err, "")
			if err == nil {
				frozen = nil
			}
		case config.ActionIsolate:
			err := e.Ops.Isolate()
			a.AddAction(act, err, "")
			isolated = err == nil
		case config.ActionDisableAdapters:
			names, err := e.Ops.DisableAdapters()
			a.AddAction(act, err, strings.Join(names, ", "))
			adapters = names
		}
	}
	// Put back what it changed: what a program nothing vouches for did,
	// whatever your settings say about stopping programs (it only undoes
	// its doing). Not what Tamper Protection stopped: nothing took.
	if putBack && b.Restore != nil && !b.Blocked {
		detail, err := b.Restore()
		a.AddAction(config.ActionPutBack, err, detail)
		if err == nil {
			e.markUndone(b.Key)
		}
		// (What really happened, after it did.)
		switch {
		case !onlyPutBack:
		case err == nil && b.WriterUnsure:
			a.Verdict.Reasons = append(a.Verdict.Reasons, "ABA put the change back: the program named would be judged dangerous. As that isn't confirmed, nothing else was done")
		case err == nil:
			a.Verdict.Reasons = append(a.Verdict.Reasons, "ABA put the change back: the program its record names would be judged dangerous. As that isn't confirmed, nothing else was done")
		default:
			a.Verdict.Reasons = append(a.Verdict.Reasons, "ABA tried to put the change back but couldn't. Nothing else was done, as what started it isn't confirmed")
		}
	}
	// (Only Windows' own tool is known, not what had it make the change.)
	toolOnly := actor.Image == "" && a.Process != nil && cls.SystemBinary(a.Process.Image)
	describeBlind(a, b, v, toolOnly)

	e.Ops.UpdateState(func(st *config.State) error {
		for _, p := range frozen {
			ct := e.Ops.CreateTime(p)
			img, _ := e.Ops.ImagePath(p)
			st.Frozen = append(st.Frozen, config.FrozenProcess{PID: p, CreateTime: ct, Image: img, AlertID: a.ID, Since: now})
		}
		for _, img := range blocked {
			if !st.IsBlocked(img) {
				st.Blocked = append(st.Blocked, config.BlockedProgram{Path: img, AlertID: a.ID, Since: now})
			}
		}
		if isolated && st.Isolation == nil {
			st.Isolation = &config.Isolation{Since: now, AlertID: a.ID, Method: "wfp"}
		}
		if len(adapters) > 0 {
			st.DisabledAdapters = appendUnique(st.DisabledAdapters, adapters...)
			if st.Isolation == nil {
				st.Isolation = &config.Isolation{Since: now, AlertID: a.ID, Method: "adapters"}
			}
		}
		return nil
	})
	if err := e.Ops.SaveAlert(a); err != nil {
		e.Ops.Logf("save alert: %v", err)
	}
	if len(frozen) > 0 {
		e.Ops.Hold(frozen)
	}
	e.mu.Lock()
	c := &blindCase{alert: a, last: now, putBack: putBack}
	for _, k := range keys {
		e.blindCases[k] = c
	}
	e.mu.Unlock()
	if e.Touched != nil {
		e.Touched(oa.Time, false)
	}
	e.tell(a)
	if len(frozen) > 0 && a.Process != nil {
		root, rootImage := pid, image
		if actorTouch {
			root, rootImage = actor.PID, actor.Image
		}
		sort.Slice(frozen, func(i, j int) bool { return frozen[i] < frozen[j] })
		go e.collectDetails(a, caught.Case{AlertID: a.ID, PID: root, Image: rootImage, Tree: append([]uint32(nil), a.Process.TreePIDs...),
			Frozen: append([]uint32(nil), frozen...), BaitAt: oa.Time, Conns: append([]procinfo.Conn(nil), a.Process.Connections...),
			Blocked: len(blocked) > 0})
	}
	e.Ops.Logf("alert %s: %s [%s] actions=%d", a.ID, a.Title, a.Tier, len(a.Actions))
}

func nameOr(image string) string {
	if image == "" {
		return "a program"
	}
	return filepath.Base(image)
}

// blindReasons are the alert's first lines about change b by image: what it
// did, and what that means.
//
// undone: ABA puts the change back (no "if that wasn't you" advice then).
func blindReasons(b *detect.Blind, image string, undone bool) []string {
	first := nameOr(image) + " " + b.What
	if image == "" {
		first = "A program running as administrator " + b.What
	}
	out := []string{first}
	switch b.Kind {
	case "exclusion":
		out = append(out, "Defender doesn't look at what an exclusion covers: malware excludes the folder it lives in, or itself, so Defender can't find it")
		if !undone {
			out = append(out, "if that wasn't you or an app you allowed, remove it: Windows Security > Virus & threat protection > Manage settings > Exclusions")
		}
	case "protection":
		if b.Blocked {
			out = append(out, "Defender's Tamper Protection kept it as it was. What matters is that a program tried: only malware and a few \"optimizer\" tools switch Defender off")
		} else if !undone {
			out = append(out, "if that wasn't you, turn it back on: Windows Security > Virus & threat protection > Manage settings")
		}
	case "abe":
		out = append(out, "nothing on a home PC needs this: stealers switch it off to read the browser's saved passwords and cookies")
		if !undone && b.Setting != "" {
			out = append(out, "if that wasn't you or your administrator, delete the policy value: "+b.Setting)
		}
	case "browser-file":
		out = append(out, "the file: "+b.Setting)
		if !undone {
			out = append(out, "if you don't know what it is, delete it, then reinstall the browser")
		}
	case "flood":
		out = append(out, "while the system drops file events, ABA can't see which program reads a bait: a stealer does this so its read goes unseen")
	case "eventlog":
		// (Windows' Event Log stopped or cleared: ABA's eyes, see the
		// service's eventlog_windows.go. What ABA did about it comes first:
		// it's done whatever the verdict.)
		if b.Done != "" {
			out = append(out, b.Done)
		}
		out = append(out, "malware does this so its reads and what it started leave no trace; on a home PC nothing else does")
	case ProcessRecordKind:
		// (What ABA did about it comes first, as for the Event Log.)
		if b.Done != "" {
			out = append(out, b.Done)
		}
		out = append(out, "until it runs, ABA can't confirm which program started which: a program only Windows' start reports name is named on an alert, not frozen")
	}
	return out
}

// describeBlind gives a its title and summary. toolOnly: the program it
// names is one of Windows' own tools, and what used it isn't known.
func describeBlind(a *alerts.Alert, b *detect.Blind, v classify.Verdict, toolOnly bool) {
	exe := a.ExeName()
	what := "blinded Defender"
	switch b.Kind {
	case "exclusion":
		what = "hid something from Defender"
	case "protection":
		what = "switched part of Defender off"
		if b.Blocked {
			what = "tried to switch Defender off"
		}
	case "abe":
		what = "switched off " + b.Target + "'s password protection"
	case "browser-file":
		what = "put a program into " + browserOfFile(b.Setting) + "'s folder"
	case "flood":
		what = "flooded ABA's file watch"
	case "eventlog":
		what = "stopped Windows' Event Log"
		if b.Key == "eventlog-clear" {
			what = "cleared Windows' Security log"
		}
	case ProcessRecordKind:
		what = "stopped the system's record of program starts"
	}
	switch {
	case b.Kind == ProcessRecordKind && a.Process == nil:
		a.Title = "Something stopped the system's record of program starts"
	case a.Process == nil:
		a.Title = "Something " + what
	case toolOnly:
		a.Title = "Something " + what + " (with " + exe + ")"
	case v.Tier == config.TierCritical:
		a.Title = "Possible stealer: " + exe + " " + what
	default:
		a.Title = exe + " " + what
	}
	if len(v.Reasons) > 0 {
		a.Summary = v.Reasons[0]
	}
	if a.Did(config.ActionPutBack) {
		a.Summary += ". ABA put it back"
	} else if b.Done != "" {
		a.Summary += ". " + b.Done
	}
}

// browserOfFile names the browser a file in its install folder belongs to.
func browserOfFile(path string) string {
	p := strings.ToLower(path)
	switch {
	case strings.Contains(p, `\google\chrome\`):
		return "Chrome"
	case strings.Contains(p, `\microsoft\edge\`):
		return "Edge"
	case strings.Contains(p, `\bravesoftware\`):
		return "Brave"
	}
	return "the browser"
}

// unsureWords says a program up the chain is named on the record's start
// reports only (see reportSure): why it isn't confirmed (the kernel's own
// starts weren't being read, or don't say so), and that nothing was done to
// it.
func (e *Engine) unsureWords(a procinfo.Ancestor, pid uint32, created int64) string {
	what := nameOr(a.Image)
	if a.PID != 0 {
		what = fmt.Sprintf("%s (pid %d)", what, a.PID)
	}
	why := "the system's own record of program starts doesn't confirm it"
	if k, ok := e.Ops.(KernelStarts); ok {
		if _, checked := k.KernelOffspring(pid, created); !checked {
			why = "the system's own record of program starts wasn't running, so ABA couldn't check it"
		}
	}
	return "what started it, unconfirmed: ABA's record of program starts names " + what + ", but " + why + ". Named only: nothing was done to it"
}

// joinedBySetting: the open alert c was found only through the setting's
// own key (a change made again by another program than its own): its
// put-back says nothing about this one.
func joinedBySetting(c *blindCase, cases map[string]*blindCase, keys []string) bool {
	for _, k := range keys {
		if strings.HasPrefix(k, "k") {
			continue
		}
		if cases[k] == c {
			return false
		}
	}
	return true
}

// roughly says d in plain words ("12 seconds", "about 2 minutes").
func roughly(d time.Duration) string {
	switch {
	case d < 2*time.Second:
		return "a moment"
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < 2*time.Minute:
		return "about a minute"
	}
	return fmt.Sprintf("about %d minutes", int(d.Minutes()+0.5))
}
