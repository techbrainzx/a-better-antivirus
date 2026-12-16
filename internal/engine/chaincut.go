package engine

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A process whose parent went away is taken over by init, launchd or a
// user's systemd: its chain then ends there, and says nothing about who
// started it (re-check 5: six key tools, each started that way, read six
// kinds without a word). Where the chain reaches one, ABA's record of
// process starts says what really started the process below it; with no
// record of that start, the chain is cut: whatever reads through it is
// counted with every such read of the account, as one stranger
// ("unknown:<account>", unknownWho), never as nobody's.

// uncut is chain (what started pid, created at ct; nearest first) where it
// reaches a process that takes over orphans (reparenter): as ABA's record
// saw the process below it start, when it was started by another; cut,
// with that one marked Unconfirmed, when the record never saw the start.
// A process the reparenter itself started (a launchd agent, a systemd
// unit) is left as it is.
func (e *Engine) uncut(pid uint32, ct int64, chain []procinfo.Ancestor) (out []procinfo.Ancestor, cut bool) {
	for i, a := range chain {
		if !reparenter(a) {
			continue
		}
		below := procinfo.Ancestor{PID: pid, CreateTime: ct}
		if i > 0 {
			below = chain[i-1]
		}
		if below.CreateTime == 0 {
			return chain, false // (not known which process it was)
		}
		rec := e.Ops.Lineage(below.PID, below.CreateTime)
		switch {
		case len(rec) == 0:
			out = append([]procinfo.Ancestor(nil), chain...)
			out[i].Unconfirmed = true
			return out, true
		case rec[0].PID != a.PID:
			return e.withCommandLines(e.fromRecordBy(append([]procinfo.Ancestor(nil), chain[:i]...), below.PID, below.CreateTime, e.Ops.Lineage)), false
		}
		return chain, false
	}
	return chain, false
}

// unknownStarter is the lineage of the reads whose starter ABA couldn't
// see: one for each account.
func unknownStarter(user string) budgetLine {
	return budgetLine{key: "unknown:" + user, who: unknownWho}
}
