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
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// DeskTrap is the bait ID of the hidden-desktop watch: like the miner
// trap, it's not a file. An ignore rule for it ("It's mine") trusts a
// program to put apps on desktops of its own.
const DeskTrap = "hidden-desktop"

// deskCase is an alert about one invisible desktop, which what's put there
// next (within window) joins.
type deskCase struct {
	alert *alerts.Alert
	last  time.Time
	froze bool // it froze what was there: what comes next is frozen too
}

// deskHit is the alert's line for the app d.
func deskHit(d *detect.Desk, at time.Time) alerts.BaitHit {
	app := d.App
	if app == "" {
		app = "An app"
	}
	return alerts.BaitHit{ID: DeskTrap, Name: app + deskSuffix(d), Path: d.Desktop, Access: deskAccess(d), Time: at}
}

var DeskSuffixes = map[string]string{
	"desktop": " on an invisible desktop", "screen": " on a hidden screen", "headless": " with no window", "debug": " with remote debugging",
}

func deskAccess(d *detect.Desk) string {
	if _, ok := DeskSuffixes[d.Kind]; ok && d.Kind != "" {
		return d.Kind
	}
	return "desktop"
}

func deskSuffix(d *detect.Desk) string { return DeskSuffixes[deskAccess(d)] }

// deskWhere is where the app ran, in words ("on an invisible desktop").
func deskWhere(d *detect.Desk) string {
	if d.Where != "" {
		return d.Where
	}
	return "on an invisible desktop"
}

// deskProg is one of the programs a hidden-desktop alert is about.
type deskProg struct {
	pid    uint32
	ct     int64
	image  string
	exited bool
}

func (p deskProg) known() bool { return p.image != "" }

// deskVerdict: sure (nothing vouches for what put it there, or code inside
// Windows' own Explorer did it) is critical; otherwise it's said and never
// frozen, at any protection level.
func deskVerdict(d *detect.Desk) classify.Verdict {
	v := classify.Verdict{Tier: config.TierWarn, Reasons: append([]string(nil), d.Reasons...)}
	if len(v.Reasons) == 0 {
		v.Reasons = []string{"it ran " + d.App + " " + deskWhere(d)}
		if d.Kind == "" {
			v.Reasons[0] += " (" + d.Desktop + ")"
		}
	}
	if d.Sure {
		v.Tier = config.TierCritical
	}
	if len(d.Opened) > 0 {
		v.Reasons = append(v.Reasons, d.App+" launch arguments included "+strings.Join(d.Opened, ", "))
	}
	if d.AppImage != "" && len(d.AppPIDs) > 0 {
		v.Reasons = append(v.Reasons, fmt.Sprintf("%s started from %s (pid %d)", d.App, d.AppImage, d.AppPIDs[0]))
	}
	if d.Sure {
		v.Reasons = append(v.Reasons, "if you didn't expect this, use another device to change the passwords for accounts open in "+d.App+" (email first) and sign out of all sessions")
	}
	return v
}

// handleDesk is HandleAccess for detect.OpDesktop. oa names the hidden
// app's process (PID, Created, Image); oa.Desk who put it there.
func (e *Engine) handleDesk(oa *detect.Access) {
	d := oa.Desk
	now := time.Now()
	e.mu.Lock()
	cfg, cls := e.cfg, e.classifier
	e.mu.Unlock()
	if cfg == nil || cls == nil {
		return
	}
	running := func(pid uint32, ct int64) bool { return pid != 0 && ct != 0 && e.Ops.CreateTime(pid) == ct }
	app := deskProg{pid: oa.PID, ct: oa.Created, image: oa.Image}
	app.exited = !running(app.pid, app.ct)
	placer := deskProg{pid: d.PlacerPID, ct: d.PlacerCreated, image: d.PlacerImage}
	placer.exited = d.PlacerExited || !running(placer.pid, placer.ct)
	behind := deskProg{pid: d.BehindPID, ct: d.BehindCreated, image: d.BehindImage}
	behind.exited = d.BehindExited || !running(behind.pid, behind.ct)
	for _, p := range []deskProg{placer, behind} {
		if p.known() && e.ownPID(p.pid) {
			return // ABA's own
		}
	}

	// The program the alert is about: what's behind the shell, else what
	// put the app there (not Windows' own Explorer that code inside it
	// used), else the app.
	shown := app
	switch {
	case behind.known():
		shown = behind
	case placer.known() && !d.Inside:
		shown = placer
	}
	sig := provenance.Result{}
	if strings.Contains(shown.image, `\`) || strings.HasPrefix(shown.image, "/") {
		sig = e.verifyLive(shown.pid, shown.ct, shown.image)
		if shown.exited {
			sig = e.Ops.Verify(shown.image)
		}
	}
	// From a folder you marked untrusted: no trust rule, and sure (see
	// untrusted.go).
	pidOf := func(p deskProg) uint32 {
		if p.exited {
			return 0
		}
		return p.pid
	}
	var um *classify.UntrustedMark
	for _, p := range []deskProg{behind, placer, shown} {
		if um == nil && p.known() {
			um = cls.UntrustedOf(p.image, pidOf(p))
		}
	}
	if um != nil {
		d.Sure = true
	}
	// Trusted from an earlier alert ("It's mine").
	if shown != app && um == nil {
		pid := shown.pid
		if shown.exited {
			pid = 0
		}
		if rv, ok := cls.TrapRule(DeskTrap, shown.image, pid, sig); ok {
			e.Ops.Logf("hidden desktop: %s ran %s on %s: ignored (%s)", nameOr(shown.image), d.App, d.Desktop, strings.Join(rv.Reasons, "; "))
			return
		}
	}

	// What else is put on the same desktop meanwhile joins its alert.
	hit := deskHit(d, oa.Time)
	keys := []string{"d" + strings.ToLower(d.Desktop)}
	if shown != app && !shown.exited {
		keys = append(keys, fmt.Sprintf("p%d:%d", shown.pid, shown.ct))
	}
	e.mu.Lock()
	if e.deskCases == nil {
		e.deskCases = map[string]*deskCase{}
	}
	for k, c := range e.deskCases {
		if now.Sub(c.last) > window {
			delete(e.deskCases, k)
		}
	}
	var joined *deskCase
	for _, k := range keys {
		if c := e.deskCases[k]; c != nil {
			joined = c
		}
	}
	e.mu.Unlock()
	if joined != nil && !e.undone(joined.alert) {
		e.joinDesk(joined, d, hit, keys, now)
		return
	}

	v := deskVerdict(d)
	v = classify.StrictWith(v, um)
	var acts []config.Action
	if d.Sure {
		acts = keepGoing(cfg.ActionsFor(v.Tier), v)
	}
	critical := v.Tier == config.TierCritical
	touch := func(p deskProg) bool {
		return p.known() && !p.exited && e.touchable(p.pid, p.image) && !e.ownPID(p.pid)
	}
	var frozen []uint32
	var with []string
	// The app kept running (it may be the window you're using): never in
	// the freeze of what started it, nor its own helpers. (Before, freezing
	// the starter's tree froze the browser it had started too: macOS VM
	// pass 2026-12-09, Chrome with --remote-debugging-port, "kept running"
	// but suspended.)
	keep := map[uint32]bool{}
	if d.Keep {
		for _, p := range d.AppPIDs {
			if p != 0 {
				keep[p] = true
			}
		}
		if app.pid != 0 {
			keep[app.pid] = true
		}
	}
	spare := func(pid uint32, _ string) bool {
		if keep[pid] {
			return true
		}
		for _, a := range e.Ops.Ancestors(pid) {
			if keep[a.PID] {
				return true
			}
		}
		return false
	}
	grow := func(p uint32, img string, named bool) {
		if hasPID(frozen, p) || e.isFrozen(p, e.Ops.CreateTime(p)) {
			return
		}
		// (All of it, administrators' processes too.)
		var more []uint32
		if len(keep) > 0 {
			more = e.Ops.SuspendTreeSparing(p, spare)
		} else {
			more, _ = e.Ops.SuspendTree(p)
		}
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
	freezing := critical && config.Has(acts, config.ActionFreeze)
	if freezing {
		if touch(behind) {
			grow(behind.pid, behind.image, true)
		}
		if touch(placer) && !d.Inside {
			grow(placer.pid, placer.image, true)
		}
		if !d.Keep {
			e.freezeApps(d, app, grow)
		}
		// What put it there that has exited, a program nothing vouches for
		// in your folders: its copies still running.
		for _, p := range []deskProg{placer, behind} {
			if p.known() && p.exited && cls.UserWritable(p.image) && !e.Ops.Verify(p.image).Valid {
				for _, q := range e.Ops.RunningImage(p.image) {
					if e.touchable(q, p.image) {
						grow(q, p.image, true)
					}
				}
			}
		}
	}

	a := &alerts.Alert{ID: alerts.NewID(now), Time: now, Kind: alerts.KindDesktop, Tier: v.Tier, Verdict: v, Status: "open",
		Baits: []alerts.BaitHit{hit}}
	shownPID := shown.pid
	if shown.exited {
		shownPID = 0
	}
	if shown.image != "" {
		a.Process = &alerts.Process{PID: shownPID, Image: shown.image, User: oa.User, Signature: sig, Exited: shown.exited}
		if !shown.exited {
			a.Process.CreateTime = shown.ct
		}
	}
	if freezing {
		switch {
		case len(frozen) > 0:
			detail := fmt.Sprintf("%s frozen after %s started", config.Processes(len(frozen)), d.App)
			if d.Keep {
				detail = fmt.Sprintf("%s frozen: what started %s (%s kept running: it may be your own window)", config.Processes(len(frozen)), d.App, d.App)
			}
			if len(with) > 0 {
				detail += "; with it: " + strings.Join(with, ", ")
			}
			a.AddAction(config.ActionFreeze, nil, detail)
			if st := procinfo.CreateTimeAt(oa.Created); !st.IsZero() && now.After(st) {
				a.LatencyMS = now.Sub(st).Milliseconds() // (from the hidden app's start)
			}
		case app.exited && (!placer.known() || placer.exited):
			a.AddAction(config.ActionFreeze, fmt.Errorf("it had already exited"), "")
		default:
			a.AddAction(config.ActionFreeze, fmt.Errorf("could not suspend"), "")
		}
	}
	if !oa.Time.IsZero() {
		a.DeliveryMS = now.Sub(oa.Time).Milliseconds()
	}
	if a.Process != nil && shownPID != 0 {
		e.Ops.Forensics(shownPID, a.Process)
	}

	// The rest of the response. Its internet is cut only where the program
	// could have been put there by malware (unsigned, outside the Windows
	// folder): never the hidden app's (your own browser's), never one of
	// Windows' own.
	var blocked []string
	var isolated bool
	var adapters []string
	for _, act := range acts {
		switch act {
		case config.ActionBlockProgram:
			for _, p := range []deskProg{behind, placer} {
				img := p.image
				if img == "" || hasString(blocked, img) || sameImage(img, app.image) || cls.SystemBinary(img) || e.Ops.Verify(img).Valid {
					continue
				}
				if e.cutFile(a, act, img) {
					blocked = append(blocked, img)
				}
			}
		case config.ActionKill:
			var err error
			killed := false
			for _, p := range []deskProg{behind, placer} {
				if touch(p) && !(p == placer && d.Inside) {
					if kerr := e.Ops.KillTree(p.pid); kerr != nil && err == nil {
						err = kerr
					}
					killed = true
				}
			}
			for _, p := range e.appPIDs(d, app) {
				if d.Keep {
					break // (it may be the window you're using)
				}
				if kerr := e.Ops.KillTree(p); kerr != nil && err == nil {
					err = kerr
				}
				killed = true
			}
			if !killed {
				continue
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
	describeDesk(a, d, v)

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
	c := &deskCase{alert: a, last: now, froze: len(frozen) > 0}
	for _, k := range keys {
		e.deskCases[k] = c
	}
	e.mu.Unlock()
	if e.Touched != nil {
		e.Touched(oa.Time, false)
	}
	e.tell(a)
	if len(frozen) > 0 && a.Process != nil && shownPID != 0 {
		sort.Slice(frozen, func(i, j int) bool { return frozen[i] < frozen[j] })
		go e.collectDetails(a, caught.Case{AlertID: a.ID, PID: shownPID, Image: shown.image, Tree: append([]uint32(nil), a.Process.TreePIDs...),
			Frozen: append([]uint32(nil), frozen...), BaitAt: oa.Time, Conns: append([]procinfo.Conn(nil), a.Process.Connections...),
			Blocked: len(blocked) > 0, NoBaitReads: true})
	}
	e.Ops.Logf("alert %s: %s [%s] actions=%d", a.ID, a.Title, a.Tier, len(a.Actions))
}

// appPIDs are the hidden app's processes still running as d named them
// (the first only while it's the process ABA saw start).
func (e *Engine) appPIDs(d *detect.Desk, app deskProg) []uint32 {
	var out []uint32
	for i, p := range d.AppPIDs {
		if p == 0 || hasPID(out, p) || !e.deskTouchable(p, d) {
			continue
		}
		if i == 0 && p == app.pid && app.exited {
			continue
		}
		if i > 0 && e.Ops.CreateTime(p) == 0 {
			continue
		}
		out = append(out, p)
	}
	return out
}

// deskTouchable: the hidden app's process p may be frozen or ended. What
// ABA never touches anywhere else stays untouched, with one exception:
// Windows' own Explorer (the hidden remote control's file window), when
// the system confirms this very process runs in a person's session on
// d's desktop, one they can't see. The Explorer you see (your taskbar and
// desktop) is never on it, so it's never frozen.
func (e *Engine) deskTouchable(p uint32, d *detect.Desk) bool {
	if e.touchable(p, d.AppImage) {
		return true
	}
	if p == 0 || p == 4 || p == e.SelfPID || e.OnHiddenDesktop == nil || d.Desktop == "" {
		return false
	}
	if !strings.EqualFold(filepath.Base(strings.ReplaceAll(d.AppImage, `\`, "/")), "explorer.exe") {
		return false
	}
	// The process must still be Explorer (not a PID reused since).
	if img, err := e.Ops.ImagePath(p); err != nil || !sameImage(img, d.AppImage) {
		return false
	}
	return e.OnHiddenDesktop(p, d.Desktop)
}

// freezeApps freezes the hidden app's processes (with what they started).
func (e *Engine) freezeApps(d *detect.Desk, app deskProg, grow func(p uint32, img string, named bool)) {
	for _, p := range e.appPIDs(d, app) {
		grow(p, d.AppImage, false)
	}
}

// joinDesk adds the app d (put on a desktop an open alert is about) to
// that alert: frozen too, if the alert froze what was there.
func (e *Engine) joinDesk(c *deskCase, d *detect.Desk, hit alerts.BaitHit, keys []string, now time.Time) {
	app := deskProg{}
	if len(d.AppPIDs) > 0 {
		app.pid = d.AppPIDs[0]
	}
	var frozen []uint32
	if c.froze && !d.Keep {
		e.freezeApps(d, app, func(p uint32, img string, _ bool) {
			if hasPID(frozen, p) || e.isFrozen(p, e.Ops.CreateTime(p)) {
				return
			}
			more, _ := e.Ops.SuspendTree(p)
			frozen = append(frozen, more...)
		})
	}
	e.mu.Lock()
	c.last = now
	for _, k := range keys {
		e.deskCases[k] = c
	}
	a := c.alert
	a.Baits = append(a.Baits, hit)
	line := "it also ran " + d.App + " there"
	if len(d.Opened) > 0 {
		line += " (" + strings.Join(d.Opened, "; ") + ")"
	}
	a.Verdict.Reasons = append(a.Verdict.Reasons, line)
	if len(frozen) > 0 {
		a.AddAction(config.ActionFreeze, nil, fmt.Sprintf("%s more frozen after %s started", config.Processes(len(frozen)), d.App))
	}
	cp := *a
	cp.Baits = append([]alerts.BaitHit(nil), a.Baits...)
	cp.Actions = append([]alerts.ActionResult(nil), a.Actions...)
	cp.Verdict.Reasons = append([]string(nil), a.Verdict.Reasons...)
	e.mu.Unlock()
	if len(frozen) > 0 {
		e.Ops.UpdateState(func(st *config.State) error {
			for _, p := range frozen {
				img, _ := e.Ops.ImagePath(p)
				st.Frozen = append(st.Frozen, config.FrozenProcess{PID: p, CreateTime: e.Ops.CreateTime(p), Image: img, AlertID: cp.ID, Since: now})
			}
			return nil
		})
		e.Ops.Hold(frozen)
	}
	e.Ops.SaveAlert(&cp)
	e.Ops.Logf("alert %s: it also ran %s on %s", cp.ID, d.App, d.Desktop)
}

// deskScript is the script pid's program runs, if it's a shell or an
// interpreter running one (tests swap it).
var deskScript = classify.HostedScript

// describeDesk gives a its title and summary.
func describeDesk(a *alerts.Alert, d *detect.Desk, v classify.Verdict) {
	exe := "Something"
	if a.Process != nil && a.Process.Image != "" && !(d.Inside && sameImage(a.Process.Image, d.AppImage)) {
		if p := a.Process; p.Hosted == nil && p.PID != 0 {
			// A script a shell ran (~/Downloads/hv.sh run by dash): named by
			// the script, as a bait reader's is, not "dash ran your
			// Chromium". The details filled in after the alert come too late
			// for the title.
			if s := deskScript(p.PID, p.Image); s != "" {
				p.Hosted = &alerts.Hosted{Kind: hosted.KindScript, Path: s, Unchecked: true}
			}
		}
		exe = a.ShownName()
	}
	hidden := "a hidden copy of " + d.App
	if d.Kind != "" {
		hidden = d.App + " " + deskWhere(d)
	} else if d.App == "" || d.App == "Explorer" || !strings.Contains(strings.Join(d.Reasons, " "), "hidden copy") {
		hidden = d.App + " on an invisible desktop"
	}
	switch {
	case d.Kind != "" && v.Tier == config.TierCritical && a.Did(config.ActionFreeze):
		a.Title = "Suspicious program frozen: " + exe + " ran " + hidden
	case d.Kind != "" && v.Tier == config.TierCritical:
		a.Title = "Suspicious launch: " + exe + " ran " + hidden
	case v.Tier == config.TierCritical && a.Did(config.ActionFreeze):
		a.Title = "Hidden remote control stopped: " + exe + " ran " + hidden
	case v.Tier == config.TierCritical:
		a.Title = "Possible hidden remote control: " + exe + " ran " + hidden
	default:
		a.Title = exe + " ran " + d.App + " " + deskWhere(d)
	}
	a.Summary = "It ran " + hidden
	if d.Kind == "" && !strings.HasSuffix(hidden, "invisible desktop") {
		a.Summary += " on an invisible desktop"
	}
	if len(d.Opened) > 0 {
		a.Summary += ". Launch arguments included " + d.Opened[0]
	}
	if d.Inside {
		a.Summary += ". Code inside " + filepath.Base(d.PlacerImage) + " did it"
	}
}

// Starter judges who's behind pid (running image) the way the bait rules
// judge a reader, with your rules (classify.Classifier.Starter): the
// hidden-desktop trap asks it of what started a browser out of sight.
func (e *Engine) Starter(pid uint32, image string) classify.Starter {
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil {
		return classify.Starter{Tier: config.TierWarn, Reasons: []string{"ABA isn't set up yet"}}
	}
	return cls.Starter(pid, image)
}
