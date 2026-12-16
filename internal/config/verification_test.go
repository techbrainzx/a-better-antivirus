package config

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestVerificationReadiness(t *testing.T) {
	now := time.Now()
	home, err := filepath.Abs("fixture-home")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{User: UserInfo{SID: "123", Profile: home}}
	target := filepath.Join(home, "fixture.txt")
	st := NewState()
	st.ServiceStarted, st.Heartbeat = now.Add(-time.Minute), now
	st.Health = []HealthItem{{Name: "Watching baits", OK: true}}
	b := &BaitState{ID: "home-passwords", Owner: "123", Kind: "file", Status: "ok", LastCheck: now, Files: []BaitFile{{Path: target, Created: true, Audit: true}}}
	st.Baits[b.ID] = b
	if got := st.VerificationTarget(cfg, now); got != target {
		t.Fatalf("ready bait %q", got)
	}
	for name, change := range map[string]func(*BaitState){
		"unhealthy":       func(b *BaitState) { b.Status = "error" },
		"before startup":  func(b *BaitState) { b.LastCheck = now.Add(-2 * time.Minute) },
		"different owner": func(b *BaitState) { b.Owner = "456" },
		"adopted":         func(b *BaitState) { b.Files[0].Created = false },
		"unwatched":       func(b *BaitState) { b.Files[0].Audit = false },
		"canary":          func(b *BaitState) { b.Kind = "canary" },
		"outside home":    func(b *BaitState) { b.Files[0].Path = filepath.Join(home, "..", "other.txt") },
	} {
		copy := *b
		copy.Files = []BaitFile{b.Files[0]}
		change(&copy)
		st.Baits[b.ID] = &copy
		if got := st.VerificationTarget(cfg, now); got != "" {
			t.Errorf("%s selected %q", name, got)
		}
	}
	st.Baits[b.ID] = b
	st.Health = []HealthItem{{Name: "File auditing", OK: true}, {Name: "Watching baits", OK: false}}
	if st.VerificationTarget(cfg, now) != "" {
		t.Fatal("ran with impaired watcher")
	}
}

func TestVerificationBusyOrInterrupted(t *testing.T) {
	now := time.Now()
	for _, st := range []*State{
		{Isolation: &Isolation{}}, {Pending: []FrozenProcess{{}}}, {Frozen: []FrozenProcess{{}}},
		{DisabledAdapters: []string{"fixture"}}, {TestStarted: now},
	} {
		st.ServiceVersion = "v1"
		if !errors.Is(st.BeginTest("v1", false, now), ErrTestBusy) || len(st.Verification) > 0 {
			t.Fatal("took busy slot")
		}
	}
	st := NewState()
	st.ServiceVersion = "v1"
	if err := st.BeginTest("", false, now); err != nil {
		t.Fatal(err)
	}
	if err := st.BeginTest("v1", false, now.Add(time.Second)); !errors.Is(err, ErrTestBusy) {
		t.Fatal("overlapped another trap")
	}
	later := now.Add(3 * time.Minute)
	if err := st.BeginTest("v1", false, later); err != nil {
		t.Fatal(err)
	}
	if err := st.EndTest("", now, later, TestPassed); !errors.Is(err, ErrTestBusy) || !st.Testing(later) {
		t.Fatal("stale owner cleared test")
	}
}

// E10: automatic verification takes only evidence Coverage accepts, and a
// run called off before release keeps the last pass and the retry budget.
func TestVerificationUsesCoverageEvidence(t *testing.T) {
	// One fixed time for the fixture and every check: each case differs from
	// the baseline only in the evidence E10 added (the old rule took all of
	// them), never in the clock.
	cases := map[string]func(*State, *Config, time.Time){
		"heartbeat from before the restart": func(s *State, _ *Config, now time.Time) {
			s.Heartbeat, s.ServiceStarted = now.Add(-2*time.Second), now.Add(-time.Second)
		},
		"account re-enrolled after the file check": func(s *State, c *Config, now time.Time) {
			a := s.Accounts[c.User.SID]
			a.AddedAt = now.Add(-time.Second / 4) // (the file check was at -1/2 s)
			s.Accounts[c.User.SID] = a
		},
		"account pending": func(s *State, c *Config, _ time.Time) {
			a := s.Accounts[c.User.SID]
			a.Pending = true
			s.Accounts[c.User.SID] = a
		},
	}
	for name, change := range cases {
		cfg, st, now, target := verificationFixture(t)
		if got := st.VerificationTarget(cfg, now); got != target {
			t.Fatalf("%s: baseline %q, want %q", name, got, target)
		}
		change(st, cfg, now)
		if got := st.VerificationTarget(cfg, now); got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
	_, st, now, _ := verificationFixture(t)

	// Deferred before release: recorded as interrupted, no retry used up
	// (a pass is never written by it either).
	st.ServiceVersion = "v1"
	st.Verification = map[string]ProtectionTest{"v1": {Attempts: 1, Attempted: now.Add(-time.Hour), Outcome: TestFailed}}
	if err := st.BeginTest("v1", true, now); err != nil {
		t.Fatal(err)
	}
	if err := st.EndTest("v1", now, now.Add(time.Second), TestDeferred); err != nil {
		t.Fatal(err)
	}
	r := st.Verification["v1"]
	if r.Outcome != TestInterrupted || !r.Passed.IsZero() || r.Attempts != 1 {
		t.Fatalf("deferred: %+v", r)
	}
}

func verificationFixture(t *testing.T) (*Config, *State, time.Time, string) {
	t.Helper()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	home, err := filepath.Abs("fixture-home")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{User: UserInfo{SID: "123", Profile: home}}
	target := filepath.Join(home, "fixture.txt")
	st := NewState()
	st.ServiceStarted, st.Heartbeat = now.Add(-time.Minute), now
	st.Health = []HealthItem{{Name: "Watching baits", OK: true}}
	st.Accounts = map[string]Account{"123": {AddedAt: now.Add(-time.Hour)}}
	st.Baits["home-passwords"] = &BaitState{ID: "home-passwords", Owner: "123", Kind: "file", Status: "ok", LastCheck: now.Add(-time.Second / 2), Files: []BaitFile{{Path: target, Created: true, Audit: true}}}
	return cfg, st, now, target
}
