package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestKnownMalwareIsNeverLetGo(t *testing.T) {
	const sha = "8215579ae25e0000000000000000000000000000000000000000000000000000"
	e, o, p := strikeEngine(t, "balanced")
	o.hashes = map[string]string{p.python: sha}
	e.KnownMalware(strings.ToUpper(sha), "Team Cymru: 61% of antivirus engines")
	a := caughtBy(o)
	if a == nil {
		t.Fatalf("nothing caught; logs %v", o.logs)
	}
	if a.Verdict.Known == "" || !strings.Contains(strings.Join(a.Verdict.Reasons, " "), "known malware") {
		t.Fatalf("verdict %+v", a.Verdict)
	}
	if !hasPID(o.suspended, stReader) {
		t.Fatalf("the warned reader wasn't frozen: %v", o.suspended)
	}
	// Told twice: nothing new.
	n := len(o.suspended)
	e.KnownMalware(sha, "again")
	if len(o.suspended) != n {
		t.Fatalf("frozen again: %v", o.suspended)
	}
	// The same file, read anew: critical.
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if v := cls.Final(p.python, 77, classify.Bait{ID: "seed-phrase"}, o.Verify(p.python)); v.Tier != config.TierCritical || v.Known == "" {
		t.Fatalf("next read: %s %q", v.Tier, v.Reasons)
	}
	// Another file: untouched.
	if src, ok := e.known(p.curl); ok {
		t.Fatalf("an unknown file counted as known malware (%s)", src)
	}
}

func TestKnownMalwareYourRuleWins(t *testing.T) {
	const sha = "aa"
	e, o, p := strikeEngine(t, "balanced")
	if _, ok := e.known(p.python); ok {
		t.Fatal("known before anything was said")
	}
	o.hashes = map[string]string{p.python: sha}
	e.KnownMalware(sha, "CIRCL hashlookup")
	e.mu.Lock()
	cls := *e.classifier
	e.mu.Unlock()
	cls.Ignore = append(cls.Ignore, config.IgnoreRule{Path: p.python})
	if v := cls.Final(p.python, 77, classify.Bait{ID: "seed-phrase"}, o.Verify(p.python)); !v.Ignored {
		t.Fatalf("your rule didn't win: %s %q", v.Tier, v.Reasons)
	}
}
