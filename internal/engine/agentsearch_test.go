package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// killOps records what was ended.
type killOps struct {
	kindOps
	killed []uint32
}

func (k *killOps) KillTree(pid uint32) error { k.killed = append(k.killed, pid); return nil }
func (k *killOps) Logf(string, ...any)       {}

// Round 3 (an owner decision): a coding agent's own search that reaches a
// trap file outside a project ends that search, never the agent, with a
// warning; one search reading several trap files is still one; another
// search by the same agent session within agentSearchWindow is critical;
// and the agent's own process is never ended.
func TestAgentSearchEndsTheSearchNotTheAgent(t *testing.T) {
	ops := &killOps{kindOps: kindOps{images: map[uint32]string{}, parents: map[uint32][]procinfo.Ancestor{}}}
	e := New(ops, 1)
	e.cfg = config.Default()
	claude := procinfo.Ancestor{PID: 40, Image: "/Users/a/.local/bin/claude", CreateTime: 40}
	mild := classify.Verdict{Tier: config.TierWarn, Agent: "Claude Code", NoStop: true, Session: claude,
		AgentSearch: &classify.AgentSearchMark{Agent: "Claude Code", Tool: "rg"}, Reasons: []string{"Claude Code's search reached one of ABA's trap files outside a project"}}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	// The first search (rg, pid 41) reads the Desktop's and Documents' trap
	// files before it's ended: one search, a warning, never frozen.
	for i, at := range []time.Duration{0, 30 * time.Millisecond, 80 * time.Millisecond} {
		v := e.agentSearchCount(mild, 41, 41, []string{"desktop", "documents", "documents"}[i], now.Add(at))
		if v.Tier != config.TierWarn || v.AgentSearch == nil {
			t.Fatalf("read %d of the first search: %s", i, v.Tier)
		}
		if config.Has(keepGoing(e.cfg.ActionsFor(v.Tier), v), config.ActionFreeze) {
			t.Fatalf("read %d of the first search would freeze", i)
		}
	}
	v := e.endAgentSearch(e.agentSearchCount(mild, 41, 41, "documents", now), 41)
	if !v.AgentSearch.Ended || !slices.Equal(ops.killed, []uint32{41}) {
		t.Fatalf("the search wasn't ended alone: ended %v, killed %v", v.AgentSearch.Ended, ops.killed)
	}
	// The agent's own read is never ended.
	ops.killed = nil
	if v := e.endAgentSearch(mild, 40); v.AgentSearch.Ended || len(ops.killed) != 0 {
		t.Fatalf("the agent itself was ended: %v", ops.killed)
	}

	// Another search by the same session (grep, pid 42) a minute later:
	// critical, like any reader.
	v = e.agentSearchCount(mild, 42, 42, "desktop", now.Add(time.Minute))
	if v.Tier != config.TierCritical || v.NoStop || v.Agent != "" || v.AgentSearch != nil {
		t.Fatalf("the second search: %s noStop %v agent %q", v.Tier, v.NoStop, v.Agent)
	}
	if !config.Has(keepGoing(e.cfg.ActionsFor(v.Tier), v), config.ActionFreeze) {
		t.Fatal("the second search isn't frozen")
	}

	// Another agent session (started by another program) counts on its
	// own; the same session never starts over (round 4: it did after 10
	// quiet minutes).
	other := mild
	other.Session = procinfo.Ancestor{PID: 50, Image: "/Users/a/.local/bin/claude", CreateTime: 50}
	if v := e.agentSearchCount(other, 51, 51, "desktop", now.Add(2*time.Minute)); v.Tier != config.TierWarn {
		t.Fatalf("another session's first search: %s", v.Tier)
	}
	if v := e.agentSearchCount(mild, 43, 43, "desktop", now.Add(time.Minute+agentSearchWindow+time.Second)); v.Tier != config.TierCritical {
		t.Fatalf("a search 11 quiet minutes later: %s", v.Tier)
	}
	if v := e.agentSearchCount(mild, 44, 44, "desktop", now.Add(3*time.Hour)); v.Tier != config.TierCritical {
		t.Fatalf("a search 3 hours later: %s", v.Tier)
	}

	// The agent's own reads: close together, one search; again later
	// within the window, a second.
	self := mild
	self.Session = procinfo.Ancestor{PID: 60, Image: "/Users/a/.local/bin/claude", CreateTime: 60}
	if v := e.agentSearchCount(self, 60, 60, "desktop", now); v.Tier != config.TierWarn {
		t.Fatal("the agent's own first read")
	}
	if v := e.agentSearchCount(self, 60, 60, "documents", now.Add(time.Second)); v.Tier != config.TierWarn {
		t.Fatal("the agent's own reads a second apart: one search")
	}
	if v := e.agentSearchCount(self, 60, 60, "desktop", now.Add(time.Minute)); v.Tier != config.TierCritical {
		t.Fatalf("the agent's own second search a minute later: %s", v.Tier)
	}
	// The budget (which replaced the second-bait rule) leaves these to
	// agentsearch.go, a second search as the first (combine-e).
	for i := 0; i < 2; i++ {
		if v := e.budgetBait(nil, mild, 41, 41, "/usr/bin/rg", provenance.Result{}, "", "desktop", "/Users/a/Desktop/x", now.Add(time.Duration(i)*time.Second)); v.Budget != nil || v.Tier != mild.Tier {
			t.Fatalf("the budget counts an agent search too: %+v", v)
		}
	}
}

// The third re-check (A1): the agent's own reads, each a few seconds after
// the one before, were one search for ever (the gap slid with each read):
// 200 reads 4 s apart, never critical. A self-search lasts at most
// agentSelfGap from its first read, and more than agentTrapLimit distinct
// trap files reached by one session is critical, whoever read them.
func TestAgentSearchSelfReadsDontSlide(t *testing.T) {
	ops := &killOps{kindOps: kindOps{images: map[uint32]string{}, parents: map[uint32][]procinfo.Ancestor{}}}
	e := New(ops, 1)
	e.cfg = config.Default()
	agent := procinfo.Ancestor{PID: 70, Image: "/Users/a/.local/bin/claude", CreateTime: 70}
	mild := classify.Verdict{Tier: config.TierWarn, Agent: "Claude Code", NoStop: true, Session: agent,
		AgentSearch: &classify.AgentSearchMark{Agent: "Claude Code", Tool: "claude"}, Reasons: []string{"x"}}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	critical := -1
	for i := 0; i < 200; i++ {
		if v := e.agentSearchCount(mild, 70, 70, fmt.Sprint("trap-", i), now.Add(time.Duration(i)*4*time.Second)); v.Tier == config.TierCritical {
			critical = i
			break
		}
	}
	// Reads 1 and 2 (0 s, 4 s) are one search; read 3 (8 s) is past
	// agentSelfGap from that search's first read: a second search.
	if critical != 2 {
		t.Fatalf("the agent's own reads 4 s apart: first critical at read %d, want read 3 (the second search)", critical+1)
	}

	// The agent's own reads reaching more than agentTrapLimit trap files
	// within one self-search: critical at the one past the limit.
	e2 := New(ops, 1)
	e2.cfg = config.Default()
	for i := 0; i <= agentTrapLimit; i++ {
		v := e2.agentSearchCount(mild, 70, 70, fmt.Sprint("trap-", i), now.Add(time.Duration(i)*time.Millisecond))
		if want := i == agentTrapLimit; (v.Tier == config.TierCritical) != want {
			t.Fatalf("the agent's own read of trap file %d: %s", i+1, v.Tier)
		}
	}
	rg := mild
	rg.AgentSearch = &classify.AgentSearchMark{Agent: "Claude Code", Tool: "rg"}
	// The same file read again isn't another one.
	e3 := New(ops, 1)
	e3.cfg = config.Default()
	for i := 0; i < 10; i++ {
		if v := e3.agentSearchCount(rg, 72, 72, "trap-0", now.Add(time.Duration(i)*time.Millisecond)); v.Tier != config.TierWarn {
			t.Fatalf("one trap file read %d times: %s", i+1, v.Tier)
		}
	}
}

// Round 4 (the third re-check, A2): a new agent session started by the
// same program soon after another's search carries on its count; one by
// another program doesn't; and a search ended on the instant path (before
// its open returned) isn't ended again when the event log's word of the
// same read comes, and is said to be ended.
func TestAgentSearchCountCarriesOnAndEndsOnce(t *testing.T) {
	terminal := procinfo.Ancestor{PID: 10, Image: "/bin/zsh", CreateTime: 10}
	ops := &killOps{kindOps: kindOps{images: map[uint32]string{}, parents: map[uint32][]procinfo.Ancestor{
		40: {terminal}, 50: {terminal}, 60: {{PID: 11, Image: "/bin/bash", CreateTime: 11}},
	}}}
	e := New(ops, 1)
	e.cfg = config.Default()
	mark := &classify.AgentSearchMark{Agent: "Claude Code", Tool: "rg", Path: "/Users/a/Desktop/my passwords.txt"}
	session := func(pid uint32) classify.Verdict {
		return classify.Verdict{Tier: config.TierWarn, Agent: "Claude Code", NoStop: true, AgentSearch: mark, Reasons: []string{"x"},
			Session: procinfo.Ancestor{PID: pid, Image: "/Users/a/.local/bin/claude", CreateTime: int64(pid)}}
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	if v := e.agentSearchCount(session(40), 41, 41, "desktop", now); v.Tier != config.TierWarn {
		t.Fatalf("the first search: %s", v.Tier)
	}
	// The agent quit and was started again in the same terminal a moment
	// later: its first search is the count's second.
	if v := e.agentSearchCount(session(50), 51, 51, "desktop", now.Add(time.Minute)); v.Tier != config.TierCritical {
		t.Fatalf("a new session by the same terminal right after: %s", v.Tier)
	}
	// Started by another program: its own count.
	if v := e.agentSearchCount(session(60), 61, 61, "desktop", now.Add(time.Minute)); v.Tier != config.TierWarn {
		t.Fatalf("a session by another program: %s", v.Tier)
	}

	// Ended on the instant path, once.
	v := session(70)
	why := e.refuseAgentSearch(v, 71, "/opt/homebrew/bin/rg")
	if !RefusesOpen(why) || !strings.HasSuffix(why, WhyAgentSearchEnded) || !slices.Equal(ops.killed, []uint32{71}) {
		t.Fatalf("the search wasn't ended in its open: %q, killed %v", why, ops.killed)
	}
	if got := e.endAgentSearch(v, 71); !got.AgentSearch.Ended || len(ops.killed) != 1 || !strings.Contains(got.Reasons[0], "ABA stopped that search") {
		t.Fatalf("the event log's word: ended %v, killed %v, %q", got.AgentSearch.Ended, ops.killed, got.Reasons)
	}
	// The agent's own open: refused, never ended.
	if why := e.refuseAgentSearch(v, 70, "/Users/a/.local/bin/claude"); !strings.HasSuffix(why, WhyAgentSearchSelf) || len(ops.killed) != 1 {
		t.Fatalf("the agent itself: %q, killed %v", why, ops.killed)
	}
	e.NoteRefused(70)
	if got := e.endAgentSearch(v, 70); got.AgentSearch.Ended || !got.AgentSearch.Refused || strings.Contains(got.Reasons[0], "stopped") || !strings.Contains(got.Reasons[0], "refused") {
		t.Fatalf("the agent's own refused open: %+v", got.AgentSearch)
	}
	if RefusesOpen("x is warn, a coding agent at work (Claude Code): never frozen") {
		t.Fatal("an ordinary agent read is refused")
	}
}

// The fourth re-check (F1): one honest broad search reaching many trap
// documents at once (macOS reads them all before ABA hears; on Linux and
// Windows a multi-threaded rg opens several at once) is one search: a
// warning, and the agent's own later read isn't made critical by it. A
// second search is critical; the agent's own fourth distinct file is.
func TestAgentSearchOneSearchIsOneHit(t *testing.T) {
	ops := &killOps{kindOps: kindOps{images: map[uint32]string{}, parents: map[uint32][]procinfo.Ancestor{}}}
	e := New(ops, 1)
	e.cfg = config.Default()
	agent := procinfo.Ancestor{PID: 80, Image: "/Users/a/.local/bin/claude", CreateTime: 80}
	rg := classify.Verdict{Tier: config.TierWarn, Agent: "Claude Code", NoStop: true, Session: agent,
		AgentSearch: &classify.AgentSearchMark{Agent: "Claude Code", Tool: "rg"}, Reasons: []string{"x"}}
	self := rg
	self.AgentSearch = &classify.AgentSearchMark{Agent: "Claude Code", Tool: "claude", Self: true}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 10; i++ {
		if v := e.agentSearchCount(rg, 81, 81, fmt.Sprint("trap-", i), now.Add(time.Duration(i)*time.Millisecond)); v.Tier != config.TierWarn {
			t.Fatalf("one search, trap document %d: %s", i+1, v.Tier)
		}
	}
	// A second search: critical.
	if v := e.agentSearchCount(rg, 82, 82, "trap-0", now.Add(time.Minute)); v.Tier != config.TierCritical {
		t.Fatalf("a second search: %s", v.Tier)
	}

	// The agent's own reads count by file: its fourth distinct one, even
	// within one self-search, is critical.
	e2 := New(ops, 1)
	e2.cfg = config.Default()
	for i := 0; i <= agentTrapLimit; i++ {
		v := e2.agentSearchCount(self, 80, 80, fmt.Sprint("trap-", i), now.Add(time.Duration(i)*time.Second))
		if want := i == agentTrapLimit; (v.Tier == config.TierCritical) != want {
			t.Fatalf("the agent's own distinct file %d: %s", i+1, v.Tier)
		}
	}
}

// The fourth re-check (F2): the agent's own read, counted on the instant
// path as it was opened, and again when the event log's word of it comes 6
// or 30 s later, is one read: a warning, never a second search.
func TestAgentSearchLateWordIsTheSameRead(t *testing.T) {
	if !openedAt(time.Time{}, time.Unix(5, 0)).Equal(time.Unix(5, 0)) || !openedAt(time.Unix(9, 0), time.Unix(5, 0)).Equal(time.Unix(5, 0)) {
		t.Fatal("a read with no time, or one from the future, isn't counted as now")
	}
	for _, late := range []time.Duration{time.Second, 4900 * time.Millisecond, 6 * time.Second, 30 * time.Second} {
		ops := &killOps{kindOps: kindOps{images: map[uint32]string{}, parents: map[uint32][]procinfo.Ancestor{}}}
		e := New(ops, 1)
		e.cfg = config.Default()
		self := classify.Verdict{Tier: config.TierWarn, Agent: "Claude Code", NoStop: true,
			Session:     procinfo.Ancestor{PID: 100, Image: "/Users/a/.local/bin/claude", CreateTime: 100},
			AgentSearch: &classify.AgentSearchMark{Agent: "Claude Code", Tool: "claude", Self: true}, Reasons: []string{"x"}}
		opened := time.Now().Add(-late)
		e.agentSearchCount(self, 100, 100, "trap-0", opened) // the instant path, at the open
		// The event log's word, handled now, of the read opened then.
		v := e.agentSearchCount(self, 100, 100, "trap-0", openedAt(opened, time.Now()))
		if v.Tier != config.TierWarn {
			t.Errorf("the same read, its word %v late: %s", late, v.Tier)
		}
	}
}
