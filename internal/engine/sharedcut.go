package engine

import (
	"runtime"
	"strconv"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// sharedProgram: image is a program the whole computer shares, one a
// stealer's script or command only ran in (bash, zsh, python, osascript,
// cat, curl, powershell.exe, cmd.exe): the system's own, signed, where only
// an administrator can change it. Cutting its FILE off the internet cuts off
// every copy of it: on a Mac it closed the connections of every bash you had
// running, on Windows a firewall rule for powershell.exe stops all of them.
// Its catch cuts only the processes that were caught (cutProcesses), and
// freezing and ending them does the rest.
//
// Not the browser you're using (keepRunning): its internet is cut on
// purpose, until you give it back. Not a signed program an app maker
// installed that isn't a shell, runtime or tool (it ran no one's script:
// it's what did it), and never anything unsigned or in your own folders.
//
// On Linux "signed" means a package owns it (a runtime known by its package,
// never by its name), and much of what everyone shares isn't packaged: a
// Python built into /usr/local/bin, a tool unpacked into /opt. One that
// only root can change (its whole path: classify's locate) is everyone's
// only on facts the caught chain can't make itself (security review
// 2026-12-14, U06 round 3): a process of it is running right now as
// ANOTHER user, or as a system service, that the caught chain didn't start
// (inUse: usedByOthers). Not its name (a stealer can be called python3),
// not a script it ran, not a second copy of its own. Otherwise its file is
// cut off as anything unknown's is. Either way the caught user's own
// processes of it are cut (sameUserCopies).
func sharedProgram(cls *classify.Classifier, image string, sig provenance.Result, hosted *alerts.Hosted, keepRunning bool, inUse func() bool) bool {
	if image == "" || keepRunning || cls.UserWritable(image) {
		return false
	}
	if !sig.Valid {
		// (On Linux a program that isn't user-writable is one only root
		// can change: classify's locate.)
		return runtime.GOOS == "linux" && inUse != nil && inUse()
	}
	return hosted != nil || cls.SystemBinary(image) || classify.OSVendorSigned(sig) || classify.ScriptHost(image)
}

// procUID is the account a process runs as (tests replace it).
var procUID = func(pid uint32) string { u, _ := procinfo.UserID(pid); return u }

// usedByOthers reports whether image is running right now as another
// account than uid (another person, or a system service) in a process the
// caught chain didn't start: neither one of caught, nor started by one of
// them or by the caught user's own processes above them.
func (e *Engine) usedByOthers(image string, caught []uint32, uid string) bool {
	anc := func(p uint32) []uint32 {
		var out []uint32
		chain, _ := reportSure(e.ancestors(p)) // (combined build: only what the system confirms; reportSure, the starter-rule step)
		for _, a := range chain {
			out = append(out, a.PID)
		}
		return out
	}
	other := func(p uint32, u string) bool { return otherAccount(p, u, uid, image, otherFacts) }
	return usedByOthersFrom(e.Ops.RunningImage(image), caught, uid, procUID, anc, other)
}

// accountFacts are what otherAccount asks the system (Linux; tests
// replace them).
type accountFacts struct {
	// userNS: the user namespace pid runs in ("" not known).
	userNS func(pid uint32) string
	// subIDs: the ranges of user numbers handed to the account uid for
	// its own containers (/etc/subuid).
	subIDs func(uid string) [][2]uint64
	// service: u is a system account (not a person's).
	service func(u string) bool
	// unitOwned: pid runs in a system service whose unit file a package
	// owns.
	unitOwned func(pid uint32) bool
	// seenFor: how long ABA has known image to run (its first-seen record;
	// 0 not known).
	seenFor func(image string) time.Duration
}

// serviceKnownFor: a system service's program counts as everyone's when
// ABA saw it run at least this long before the catch.
const serviceKnownFor = 7 * 24 * time.Hour

// otherAccount reports whether process p, running as account u, is really
// someone else's than the caught account's (round 4): not in a user
// namespace of its own (a container the caught user made, mapping its own
// user numbers), not one of the user numbers handed to the caught account
// for such containers; and if it's a system service, one a package
// installed (its unit file) or that ABA has known to run for a week.
// Otherwise the caught user could have made it.
func otherAccount(p uint32, u, caughtUID, image string, f accountFacts) bool {
	if f.userNS != nil {
		if mine, init := f.userNS(p), f.userNS(1); mine == "" || init == "" || mine != init {
			return false
		}
	}
	if f.subIDs != nil {
		if n, err := strconv.ParseUint(u, 10, 32); err == nil {
			for _, r := range f.subIDs(caughtUID) {
				if n >= r[0] && n < r[0]+r[1] {
					return false
				}
			}
		}
	}
	if f.service != nil && f.service(u) {
		owned := f.unitOwned != nil && f.unitOwned(p)
		known := f.seenFor != nil && f.seenFor(image) >= serviceKnownFor
		return owned || known
	}
	return true
}

func usedByOthersFrom(running, caught []uint32, uid string, uidOf func(uint32) string, ancestors func(uint32) []uint32, other func(p uint32, u string) bool) bool {
	if uid == "" && len(caught) > 0 {
		uid = uidOf(caught[0])
	}
	if uid == "" {
		return false // (whose it is isn't known: not shared on a guess)
	}
	lineage := map[uint32]bool{}
	for _, p := range caught {
		lineage[p] = true
		for _, a := range ancestors(p) {
			if a > 1 && uidOf(a) == uid {
				lineage[a] = true
			}
		}
	}
	for _, p := range running {
		if lineage[p] {
			continue
		}
		u := uidOf(p)
		if u == "" || u == uid {
			continue // the caught user's own (cut with the rest), or unknown
		}
		started := false
		for _, a := range ancestors(p) {
			started = started || lineage[a]
		}
		if !started && (other == nil || other(p, u)) {
			return true
		}
	}
	return false
}

// accountUnknown: whose the caught processes were can't be read (all gone).
func (e *Engine) accountUnknown(caught []uint32, uid string) bool {
	if uid != "" {
		return false
	}
	for _, p := range caught {
		if procUID(p) != "" {
			return false
		}
	}
	return true
}

// procGroup is the systemd unit or scope (control group) and the
// controlling terminal of pid ("", 0: not known). Tests replace it.
var procGroup = procGroupOf

// sameUserCopies are the running processes of image that run as uid (the
// caught user's own), besides caught, that belong with the caught ones
// (round 4: not every copy the person runs, their notebook, their
// editor's helpers): in the same unit or scope, or on the same terminal,
// as one of caught, or started after the earliest of caught.
func (e *Engine) sameUserCopies(image string, caught []uint32, uid string) []uint32 {
	if uid == "" && len(caught) > 0 {
		uid = procUID(caught[0])
	}
	if uid == "" {
		return nil
	}
	cgroups, ttys := map[string]bool{}, map[int]bool{}
	oldest := int64(0)
	for _, p := range caught {
		if cg, tty := procGroup(p); cg != "" || tty != 0 {
			if cg != "" {
				cgroups[cg] = true
			}
			if tty != 0 {
				ttys[tty] = true
			}
		}
		if ct := e.Ops.CreateTime(p); ct != 0 && (oldest == 0 || ct < oldest) {
			oldest = ct
		}
	}
	var out []uint32
	for _, p := range e.Ops.RunningImage(image) {
		if hasPID(caught, p) || procUID(p) != uid {
			continue
		}
		cg, tty := procGroup(p)
		ct := e.Ops.CreateTime(p)
		if cg != "" && cgroups[cg] || tty != 0 && ttys[tty] || oldest != 0 && ct >= oldest {
			out = append(out, p)
		}
	}
	return out
}
