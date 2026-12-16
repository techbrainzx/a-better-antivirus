package engine

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

func verificationFixture() (*Engine, *verificationOps, *detect.Access) {
	p := strikePlaces()
	req := &TestRequest{PID: 103, Created: 1030, Target: p.bait, Since: time.Now(), Reserved: time.Now()}
	o := &verificationOps{newRealOps(), req}
	o.images[req.PID] = p.curl
	cfg := config.Default()
	cfg.User = realUser()
	cfg.ApplyPreset("strict")
	o.state.Baits["seed-phrase"] = &config.BaitState{ID: "seed-phrase", Kind: "file", Status: "ok", Files: []config.BaitFile{{Path: p.bait, Audit: true, Created: true}}}
	e := New(o, 1)
	e.Configure(cfg, o.state)
	a := &detect.Access{PID: req.PID, Created: req.Created, Image: p.curl, Path: p.bait, Time: time.Now(), Op: detect.OpRead}
	return e, o, a
}

func TestVerificationMismatchStaysReal(t *testing.T) {
	for name, change := range map[string]func(*TestRequest, *detect.Access){
		"earlier process": func(_ *TestRequest, a *detect.Access) { a.Created-- },
		"earlier event":   func(r *TestRequest, a *detect.Access) { a.Time = r.Since.Add(-time.Second) },
		"another file":    func(r *TestRequest, _ *detect.Access) { r.Target += ".other" },
		"write":           func(_ *TestRequest, a *detect.Access) { a.Op = detect.OpWrite },
	} {
		t.Run(name, func(t *testing.T) {
			e, o, a := verificationFixture()
			result := make(chan string, 1)
			o.request.Result = result
			change(o.request, a)
			e.HandleAccess(a)
			if len(result) != 0 {
				t.Fatal("ordinary event consumed by pending verification")
			}
			o.mu.Lock()
			defer o.mu.Unlock()
			if len(o.saved) == 0 {
				t.Fatal("ordinary alert missing")
			}
			for _, alert := range o.saved {
				if alert.Test || alert.Kind == alerts.KindTest {
					t.Fatal("ordinary event labeled as a test")
				}
			}
		})
	}
}

func TestVerificationManualFailure(t *testing.T) {
	e, o, a := verificationFixture()
	calls := 0
	o.request.OnFailure = func() { calls++ }
	o.noFreeze = true
	e.HandleAccess(a)
	e.HandleAccess(a)
	if calls != 1 || len(o.saved) != 0 {
		t.Fatalf("matching failure reported %d times, saved %d alerts", calls, len(o.saved))
	}
}

func TestVerificationOnlyReaderFreezeCounts(t *testing.T) {
	e, o, a := verificationFixture()
	result := make(chan string, 1)
	o.request.Result = result
	o.request.OnFailure = func() { t.Error("automatic result reached a manual callback") }
	e.HandleFrozenOpen(a, []uint32{a.PID + 1})
	select {
	case got := <-result:
		if got != config.TestNotFrozen {
			t.Fatalf("different process frozen, got %s", got)
		}
	default:
		t.Fatal("missing result")
	}
}

func TestVerificationRegistrationJSON(t *testing.T) {
	_, o, _ := verificationFixture()
	o.request.Result = make(chan string)
	o.request.OnFailure = func() {}
	data, err := json.Marshal(o.request)
	if err != nil {
		t.Fatal(err)
	}
	var saved TestRequest
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if !saved.Reserved.Equal(o.request.Reserved) || saved.OnFailure != nil || saved.Result != nil {
		t.Fatal("only the reservation and request fields should be persisted")
	}
}

func TestVerificationLegacyRequests(t *testing.T) {
	now := time.Now()
	a := &detect.Access{PID: 1, Time: now}
	for _, tc := range []struct {
		req TestRequest
		op  detect.Op
	}{
		{TestRequest{PID: 1, Since: now}, detect.OpRead},
	} {
		for _, op := range []detect.Op{detect.OpRead, detect.OpWrite, detect.OpSwap, detect.OpMine} {
			a.Op = op
			if tc.req.matchesAccess(a, 1) != (op == tc.op) {
				t.Errorf("request for %v, received %v", tc.op, op)
			}
		}
	}
}

func TestVerificationRejectsUnrelatedEvidence(t *testing.T) {
	_, o, a := verificationFixture()
	a.Real = &detect.RealStore{}
	if o.request.matchesAccess(a, a.Created) {
		t.Fatal("a real-store event matched the test reader")
	}
	a.Real = nil
	a.Time = time.Time{}
	if o.request.matchesAccess(a, a.Created) {
		t.Fatal("event without an observed time matched a test")
	}
}

func TestVerificationLateEventStaysReal(t *testing.T) {
	e, o, a := verificationFixture()
	o.request.Result = make(chan string, 1)
	e.HandleAccess(a)
	o.request = nil
	// A delayed event must not be folded into the silent test incident.
	other := *a
	other.Op = detect.OpWrite
	e.HandleAccess(&other)
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, alert := range o.saved {
		if !alert.Test && alert.Kind != alerts.KindTest {
			return
		}
	}
	t.Fatal("a subsequent ordinary event was absorbed into the test")
}
