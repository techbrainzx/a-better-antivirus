package engine

import (
	"slices"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

type verificationOps struct {
	*realOps
	request *TestRequest
}

func (o *verificationOps) PendingTest() *TestRequest { return o.request }

func TestVerificationSilentFreeze(t *testing.T) {
	for _, want := range []string{config.TestPassed, config.TestNotFrozen} {
		t.Run(want, func(t *testing.T) {
			p := strikePlaces()
			results := make(chan string, 1)
			req := &TestRequest{PID: 103, Created: 1030, Target: p.bait, Since: time.Now(), Result: results}
			o := &verificationOps{newRealOps(), req}
			o.noFreeze = want == config.TestNotFrozen
			o.images[req.PID] = p.curl
			cfg := config.Default()
			cfg.User = realUser()
			cfg.ApplyPreset("strict")
			o.state.Baits["seed-phrase"] = &config.BaitState{ID: "seed-phrase", Kind: "file", Status: "ok", Files: []config.BaitFile{{Path: p.bait, Audit: true, Created: true}}}
			e := New(o, 1)
			e.Configure(cfg, o.state)
			a := &detect.Access{PID: req.PID, Created: req.Created, Image: p.curl, Path: p.bait, Time: time.Now(), Op: detect.OpRead}
			e.HandleAccess(a)
			select {
			case got := <-results:
				if got != want {
					t.Fatalf("got %s, want %s", got, want)
				}
			default:
				t.Fatalf("no outcome, calls %v logs %v", o.calls, o.logs)
			}
			o.request = nil
			e.HandleAccess(a) // late duplicate
			for _, call := range []string{"NotifyDesktop", "SaveAlert", "BlockProgram", "Isolate", "DisableAdapters", "CutProcesses"} {
				if slices.Contains(o.calls, call) {
					t.Errorf("unexpected %s", call)
				}
			}
			if len(o.state.Frozen) != 0 {
				t.Fatal("test showed up as an incident")
			}
		})
	}
}

func TestVerificationEvidence(t *testing.T) {
	now := time.Now()
	req := TestRequest{PID: 42, Created: 420, Target: "bait.txt", Since: now}
	for name, change := range map[string]func(*alerts.Alert){
		"real":          func(a *alerts.Alert) { a.Test = false },
		"other trap":    func(a *alerts.Alert) { a.Kind = alerts.KindRead },
		"old event":     func(a *alerts.Alert) { a.Baits[0].Time = now.Add(-time.Second) },
		"older":         func(a *alerts.Alert) { a.Time = now.Add(-time.Second) },
		"other PID":     func(a *alerts.Alert) { a.Process.PID++ },
		"reused PID":    func(a *alerts.Alert) { a.Process.CreateTime++ },
		"wrong file":    func(a *alerts.Alert) { a.Baits[0].Path = "other.txt" },
		"not read":      func(a *alerts.Alert) { a.Baits[0].Access = "write" },
		"no freeze":     func(a *alerts.Alert) { a.Actions = nil },
		"failed freeze": func(a *alerts.Alert) { a.Actions[0].OK = false },
	} {
		a := &alerts.Alert{Test: true, Kind: alerts.KindTest, Time: now, Process: &alerts.Process{PID: 42, CreateTime: 420}, Baits: []alerts.BaitHit{{ID: "bait", Path: "bait.txt", Access: "read", Time: now}}}
		a.AddAction(config.ActionFreeze, nil, "")
		if req.Outcome(a) != config.TestPassed {
			t.Fatal("matching evidence rejected")
		}
		change(a)
		if req.Outcome(a) == config.TestPassed {
			t.Errorf("%s counted as success", name)
		}
	}
}

func TestVerificationEarlyOpenIdentity(t *testing.T) {
	now := time.Now()
	r := &TestRequest{PID: 42, Created: 420, Target: "fixture", Since: now}
	if !r.VerifiesOpen(42, 420, "fixture", detect.OpRead, now) {
		t.Fatal("didn't identify registered read")
	}
	if r.VerifiesOpen(42, 421, "fixture", detect.OpRead, now) ||
		r.VerifiesOpen(42, 420, "other", detect.OpRead, now) ||
		r.VerifiesOpen(42, 420, "fixture", detect.OpWrite, now) ||
		r.VerifiesOpen(42, 420, "fixture", detect.OpRead, now.Add(-time.Second)) ||
		(&TestRequest{PID: 42}).VerifiesOpen(42, 420, "fixture", detect.OpRead, now) ||
		(*TestRequest)(nil).VerifiesOpen(42, 420, "fixture", detect.OpRead, now) {
		t.Fatal("treated unrelated open as the test")
	}
}
