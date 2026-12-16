package engine

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A coding agent's own broad search that reached a trap file outside a
// project (classify's agentsearch.go, round 3): the one search command is
// ended, never the agent, and the person is warned. Where the system lets
// ABA refuse an open before it's done (Linux's held opens; Windows' instant
// guard, which holds the opener's thread until it's decided), the trap
// file isn't read at all: the search is ended on the instant path, before
// its paused open returns, and on Linux the open is refused as well (the
// tool sees "permission denied"; the agent keeps running). On macOS, until
// ABA's native watcher ships, the read has completed by the time ABA hears
// of it: the search is ended after it.
//
// Counted per agent session, for the session's life: a second search that
// reaches a bait is critical, frozen like any reader, and so is a session
// whose own reads reached more than agentTrapLimit distinct trap files. A
// new agent session started by the same program within agentSearchWindow
// of its last such search carries the count on. (Not the second-bait
// rule's counting: one search going through the home folder reads several
// trap files, one folder after another, before it can be ended; they are
// one search.)

// agentSearchWindow: a new agent session started by the same program
// within this long of the last search of an earlier one carries on its
// count.
const agentSearchWindow = 10 * time.Minute

// agentSelfGap: reads by the agent's own process within this long of its
// first are one search (it has no command of its own to tell them apart).
// Counted from the first read, never the last: a chain of reads each a
// moment after the one before is still several searches.
const agentSelfGap = 5 * time.Second

// agentTrapLimit: more distinct trap files than this read by the agent's
// own process in one session is critical (its own reads have no command
// boundary; a search program counts by search instead).
const agentTrapLimit = 3

// The count's bounds: sessions not heard from for agentSessionIdle are
// forgotten (a session that long quiet has, for all practical purposes,
// ended), and at most agentSessionsMax are kept (the least recently heard
// from go first). Per session, agentHitsMax searches are kept: past the
// first, any other one is critical anyway.
const (
	agentSessionIdle = 12 * time.Hour
	agentSessionsMax = 256
	agentHitsMax     = 16
)

// agentSearchHit is one search (a command, or the agent's own reads close
// together) that reached a bait.
type agentSearchHit struct {
	pid      uint32
	ct       int64
	from, at time.Time
}

// agentSearchSession is what one agent session's searches reached.
type agentSearchSession struct {
	parent twiceKey // the program that started the agent session (0: not known)
	hits   []agentSearchHit
	baits  map[string]bool // the distinct trap files, by bait ID (or path)
	seen   time.Time       // its last search's read
}

// agentReader is one search program (or the agent's own process) by
// number and start: what the instant path ended or refused, for the event
// log's word of the same read.
type agentReader struct {
	pid uint32
	ct  int64
}

// agentDone is what the instant path did about an agent search's open.
type agentDone struct {
	ended, refused bool
	at             time.Time
}

// agentDoneKeep: how long what the instant path did is kept for the event
// log's word of the same read (it comes within seconds).
const agentDoneKeep = 2 * time.Minute

// agentParent is the program that started the agent session of v.
func (e *Engine) agentParent(v classify.Verdict) twiceKey {
	if anc := e.Ops.Ancestors(v.Session.PID); len(anc) > 0 && anc[0].PID != 0 {
		return twiceKey{anc[0].PID, anc[0].CreateTime}
	}
	return twiceKey{}
}

// agentSearchCount records a read of baitID with an AgentSearch verdict v
// by pid (started at ct) and returns v, or the critical verdict when the
// same agent session's other search reached a bait, or the agent's own
// reads have reached more than agentTrapLimit distinct trap files. Recording one read
// again (the instant path, then the event log) changes nothing.
func (e *Engine) agentSearchCount(v classify.Verdict, pid uint32, ct int64, baitID string, now time.Time) classify.Verdict {
	if v.AgentSearch == nil || v.Session.PID == 0 {
		return v
	}
	key := twiceKey{v.Session.PID, e.sessionCT(v)}
	self := pid == v.Session.PID || (v.NativeAgentPID != 0 && pid == v.NativeAgentPID)
	parent := e.agentParent(v)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.agentSearches == nil {
		e.agentSearches = map[twiceKey]*agentSearchSession{}
	}
	e.pruneAgentSearchesLocked(now)
	ss := e.agentSearches[key]
	if ss == nil {
		ss = &agentSearchSession{parent: parent, baits: map[string]bool{}}
		if parent != (twiceKey{}) {
			// A new session by the same program soon after another's
			// search: that one's count carries on.
			for k, o := range e.agentSearches {
				if k != key && o.parent == parent && now.Sub(o.seen) < agentSearchWindow {
					ss.hits = append(ss.hits, o.hits...)
					for b := range o.baits {
						ss.baits[b] = true
					}
				}
			}
		}
		e.agentSearches[key] = ss
	}
	ss.seen = now
	other := false
	mine := -1
	for i, h := range ss.hits {
		if h.pid == pid && h.ct == ct && (!self || now.Sub(h.from) < agentSelfGap) {
			mine = i
		} else {
			other = true
		}
	}
	if mine >= 0 {
		ss.hits[mine].at = now
	} else {
		ss.hits = append(ss.hits, agentSearchHit{pid: pid, ct: ct, from: now, at: now})
		if len(ss.hits) > agentHitsMax {
			ss.hits = append(ss.hits[:0:0], ss.hits[len(ss.hits)-agentHitsMax:]...)
		}
	}
	if self && baitID != "" && len(ss.baits) <= agentTrapLimit {
		// (Only the agent's own reads count by file: they have no command
		// to tell one search from another. A search program counts by
		// search, however many trap files it reached before it was ended:
		// on macOS it has read them all by then, and on Linux and Windows
		// its threads open several at once. The fourth re-check, F1.)
		ss.baits[baitID] = true
	}
	switch {
	case other:
		return agentSearchAgainVerdict(v, "reached ABA's trap files again, after an earlier search of the same agent session that ABA stopped")
	case len(ss.baits) > agentTrapLimit:
		return agentSearchAgainVerdict(v, fmt.Sprintf("made %s itself open more than %d of ABA's trap files", v.AgentSearch.Agent, agentTrapLimit))
	}
	return v
}

// pruneAgentSearchesLocked forgets sessions long quiet, and the least
// recently heard from past agentSessionsMax; and what the instant path did
// about opens long past. e.mu is held.
func (e *Engine) pruneAgentSearchesLocked(now time.Time) {
	for k, ss := range e.agentSearches {
		if now.Sub(ss.seen) >= agentSessionIdle {
			delete(e.agentSearches, k)
		}
	}
	if over := len(e.agentSearches) - agentSessionsMax; over >= 0 {
		keys := make([]twiceKey, 0, len(e.agentSearches))
		for k := range e.agentSearches {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return e.agentSearches[keys[i]].seen.Before(e.agentSearches[keys[j]].seen) })
		for _, k := range keys[:over+1] {
			delete(e.agentSearches, k)
		}
	}
	for r, d := range e.agentDone {
		if now.Sub(d.at) >= agentDoneKeep {
			delete(e.agentDone, r)
		}
	}
}

// agentSearchAgainVerdict: the agent session's search that went past what
// one search outside a project does (what), judged like any reader.
func agentSearchAgainVerdict(v classify.Verdict, what string) classify.Verdict {
	agent, tool := v.AgentSearch.Agent, v.AgentSearch.Tool
	out := v
	out.Tier = config.TierCritical
	out.Agent, out.NoStop, out.NativeAgentPID, out.AgentSearch = "", false, 0, nil
	rest := v.Reasons
	if len(rest) > 0 {
		rest = rest[1:] // (the agent-search warning's own words: not what happens now)
	}
	out.Reasons = append([]string{fmt.Sprintf("%s, a search by %s (a coding agent), %s: judged like any program reading a bait",
		tool, agent, what)}, rest...)
	return out
}

// agentSelf reports whether pid is the agent session's own process.
func agentSelf(v classify.Verdict, pid uint32) bool {
	return pid == v.Session.PID || (v.NativeAgentPID != 0 && pid == v.NativeAgentPID)
}

// endAgentSearch ends the search command pid (and what it started), never
// the agent's own process, and says so in v. Once is enough: one the
// instant path ended before its open returned isn't ended again.
func (e *Engine) endAgentSearch(v classify.Verdict, pid uint32) classify.Verdict {
	if v.AgentSearch == nil {
		return v
	}
	m := *v.AgentSearch
	r := agentReader{pid, e.Ops.CreateTime(pid)}
	e.mu.Lock()
	d := e.agentDone[r]
	e.mu.Unlock()
	switch {
	case d.ended:
		m.Ended = true
	case pid != 0 && !agentSelf(v, pid):
		if err := e.Ops.KillTree(pid); err != nil {
			e.Ops.Logf("agent search %s (pid %d) by %s: couldn't end it: %v", m.Tool, pid, m.Agent, err)
		} else {
			m.Ended = true
			e.Ops.Logf("agent search %s (pid %d) by %s reached a trap file outside a project: ended it", filepath.Base(m.Tool), pid, m.Agent)
			e.noteAgentDone(r, true, false)
		}
	}
	m.Refused = m.Refused || d.refused
	v.AgentSearch = &m
	if len(v.Reasons) > 0 {
		// What ABA did, said as it is (see classify's AgentSearchWords).
		v.Reasons = append([]string{classify.AgentSearchWords(m)}, v.Reasons[1:]...)
	}
	return v
}

// noteAgentDone records what was done about reader r's open.
func (e *Engine) noteAgentDone(r agentReader, ended, refused bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.agentDone == nil {
		e.agentDone = map[agentReader]agentDone{}
	}
	d := e.agentDone[r]
	d.ended, d.refused, d.at = d.ended || ended, d.refused || refused, time.Now()
	e.agentDone[r] = d
}

// The instant path's reasons for an agent search's open it let go of
// without a freeze, but that the watcher should refuse where it can (see
// RefusesOpen): the search was ended already, or the reader is the agent's
// own process (never ended: its open is only refused).
const (
	WhyAgentSearchEnded = " is a coding agent's search outside a project that reached a trap file: ended before it could read it; the open is refused"
	WhyAgentSearchSelf  = " is a coding agent reading a trap file outside a project: the open is refused, the agent keeps running"
)

// RefusesOpen reports whether an open let through for this reason (why,
// from DecideInstantOpWhy) should be refused by a watcher that can (Linux:
// the held open is answered "deny"; Windows: the agent's own handle to the
// bait is closed before its thread goes on). It isn't a freeze: the
// reader (the agent) runs on.
func RefusesOpen(why string) bool {
	return strings.HasSuffix(why, WhyAgentSearchEnded) || strings.HasSuffix(why, WhyAgentSearchSelf)
}

// NoteRefused records that the watcher refused pid's open (as RefusesOpen
// said), for the alert about it.
func (e *Engine) NoteRefused(pid uint32) {
	e.noteAgentDone(agentReader{pid, e.Ops.CreateTime(pid)}, false, true)
}

// refuseAgentSearch is the instant path's answer to an agent search's
// open of a trap file (v, by pid): a search program is ended there and
// then, before its open returns; the agent's own process is left running.
// Either way the open is let go of without a freeze, with the reason that
// tells the watcher to refuse it.
func (e *Engine) refuseAgentSearch(v classify.Verdict, pid uint32, image string) string {
	if agentSelf(v, pid) {
		return image + WhyAgentSearchSelf
	}
	if v = e.endAgentSearch(v, pid); v.AgentSearch != nil && v.AgentSearch.Ended {
		return image + WhyAgentSearchEnded
	}
	return image + WhyAgentSearchSelf // (couldn't be ended: refused, at least)
}

// openedAt is when a read the event log tells of was opened (its own time,
// when it has one and it isn't in the future), for counting it: the
// instant path counted the same read at its open, and a word of it that
// comes late is never a second search (the fourth re-check, F2).
func openedAt(opened, now time.Time) time.Time {
	if opened.IsZero() || opened.After(now) {
		return now
	}
	return opened
}

// twiceKey is a process by its number and start time (a coding agent's
// session). (From typedtwice.go, which the day's budget replaced: combine-e.)
type twiceKey struct {
	pid uint32
	ct  int64
}

// sessionCT is when v's session (the terminal or the coding agent) started.
func (e *Engine) sessionCT(v classify.Verdict) int64 {
	if v.Session.CreateTime != 0 {
		return v.Session.CreateTime
	}
	return e.Ops.CreateTime(v.Session.PID)
}
