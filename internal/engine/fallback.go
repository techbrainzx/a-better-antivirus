package engine

import (
	"fmt"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

//
// What handle had already done stays done and goes on that alert: the
// processes it had frozen are on record under it (as any alert's are), so
// Kill it ends them and It's mine lets them go, and the programs it had cut
// off the internet likewise. Nothing is let go by itself: a crash in the
// middle of a catch is no reason to set a stealer free.

// handled is what handle knew of an access when it stopped.
type handled struct {
	accountID, account string
	baitID             string
	image              string
	tier               config.Tier // judged so far ("" not yet)
	saved              bool        // an alert (or a line in one) is on record for it already
	// frozen is handle's list of the processes it froze (the variable, so
	// it's what was frozen at the moment it stopped); blocked the programs
	// it cut off the internet.
	frozen  *[]uint32
	blocked []string
	// recordedAs: what was frozen and cut is on record already, under this
	// alert ID (the alert itself not saved yet): the fallback alert takes it.
	recordedAs string
	// made: this word's new alert is on record (see alertMaking); nil when
	// it isn't making one.
	made func()
}

func (h *handled) frozenNow() []uint32 {
	if h.frozen == nil {
		return nil
	}
	return append([]uint32(nil), (*h.frozen)...)
}

// fallbackAlert recovers a panic in handle (see the top of this file).
// Deferred by handle; it never panics itself.
func (e *Engine) fallbackAlert(oa *detect.Access, h *handled) {
	r := recover()
	if r == nil {
		return
	}
	stack := debug.Stack()
	defer func() {
		if r2 := recover(); r2 != nil {
			e.logPanic(fmt.Sprintf("PANIC raising the fallback alert: %v", r2), nil)
		}
	}()
	e.logPanic(fmt.Sprintf("PANIC handling event (pid %d, %s): %v", oa.PID, oa.Path, r), stack)
	if h.saved || h.baitID == "" {
		return
	}
	now := time.Now()
	frozen := h.frozenNow()
	a := fallbackFor(oa, h, frozen, now)
	if h.recordedAs != "" {
		a.ID = h.recordedAs
	} else if len(frozen) > 0 || len(h.blocked) > 0 {
		// (On record under this alert, as any alert's: Kill it and It's
		// mine find them there.)
		e.Ops.UpdateState(func(st *config.State) error {
			for _, p := range frozen {
				ct := e.Ops.CreateTime(p)
				img, _ := e.Ops.ImagePath(p)
				st.Frozen = append(st.Frozen, config.FrozenProcess{PID: p, CreateTime: ct, Image: img, AlertID: a.ID, Since: now})
			}
			for _, img := range h.blocked {
				if !st.IsBlocked(img) {
					st.Blocked = append(st.Blocked, config.BlockedProgram{Path: img, AlertID: a.ID, Since: now})
				}
			}
			return nil
		})
	}
	if err := e.Ops.SaveAlert(a); err != nil {
		e.logPanic("fallback alert: save: "+err.Error(), nil)
	}
	e.Ops.Logf("alert %s: fallback after an error: %d frozen process(es), %d program(s) cut off kept as they were, for your answer", a.ID, len(frozen), len(h.blocked))
	if len(frozen) > 0 {
		e.Ops.Hold(frozen)
	}
	e.tell(a)
}

// logPanic writes to the service log (Ops.Logf), with the stack when
// there's one.
func (e *Engine) logPanic(line string, stack []byte) {
	if stack != nil {
		line += "\n" + string(stack)
	}
	e.Ops.Logf("%s", line)
}

// fallbackFor is the fallback alert for oa (see the top of this file).
func fallbackFor(oa *detect.Access, h *handled, frozen []uint32, now time.Time) *alerts.Alert {
	image := h.image
	if image == "" {
		image = oa.Image
	}
	tier := h.tier
	if tier == "" {
		tier = config.TierWarn
	}
	exe := filepath.Base(image)
	if image == "" {
		exe = fmt.Sprintf("the program with process number %d", oa.PID)
	}
	why := "ABA hit an error while checking this read, so it couldn't finish judging it or do anything about it. What it knows: " +
		exe + " opened " + oa.Path + " at " + oa.Time.Format("15:04:05") + "."
	if tier == config.TierCritical {
		why = "ABA judged this read a stealer's, then hit an error before it could act on it: nothing was frozen or cut off. " +
			exe + " opened " + oa.Path + " at " + oa.Time.Format("15:04:05") + "."
	}
	if len(frozen) > 0 || len(h.blocked) > 0 {
		var did []string
		if len(frozen) > 0 {
			did = append(did, "frozen "+config.Processes(len(frozen)))
		}
		if len(h.blocked) > 0 {
			did = append(did, "cut "+strings.Join(baseNames(h.blocked), ", ")+" off the internet")
		}
		why = "ABA hit an error while checking this read, after it had already " + strings.Join(did, " and ") +
			". That stays as it is until you answer: Kill it ends what's frozen, It's mine lets it go. " +
			exe + " opened " + oa.Path + " at " + oa.Time.Format("15:04:05") + "."
		tier = config.TierCritical
	}
	kind := alerts.KindRead
	switch oa.Op {
	case detect.OpDelete:
		kind = alerts.KindDelete
	case detect.OpWrite:
		kind = alerts.KindWrite
	}
	t := oa.Time
	if t.IsZero() {
		t = now
	}
	a := &alerts.Alert{
		ID: alerts.NewID(now), Time: now, Kind: kind, Tier: tier, Status: "open",
		Verdict: classify.Verdict{Tier: tier, Reasons: []string{why}},
		Baits:   []alerts.BaitHit{{ID: h.baitID, AccountID: h.accountID, Account: h.account, Path: oa.Path, Access: "read", Time: t}},
		Process: &alerts.Process{PID: oa.PID, Image: image, User: oa.User, Exited: oa.Exited},
	}
	if len(frozen) > 0 {
		a.AddAction(config.ActionFreeze, nil, config.Processes(len(frozen))+", before ABA hit an error")
	}
	for _, img := range h.blocked {
		a.AddAction(config.ActionBlockProgram, nil, img)
	}
	what := "read"
	if kind == alerts.KindDelete {
		what = "deleted"
	} else if kind == alerts.KindWrite {
		what = "changed"
	}
	a.Title = "Possible stealer: " + strings.TrimSpace(exe) + " " + what + " your bait"
	if tier != config.TierCritical {
		a.Title = exe + " " + what + " your bait (ABA couldn't finish checking it)"
	}
	a.Summary = why
	return a
}

func baseNames(ps []string) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, filepath.Base(p))
	}
	return out
}
