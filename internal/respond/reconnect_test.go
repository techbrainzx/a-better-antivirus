package respond

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

const isolationID = "20261127-140207-7f3a"

func isolatedState() *config.State {
	return &config.State{
		Isolation:        &config.Isolation{Since: time.Unix(123, 456), AlertID: isolationID, Method: "wfp"},
		DisabledAdapters: []string{"one", "two"},
		Frozen:           []config.FrozenProcess{{PID: 10, CreateTime: 1, AlertID: "frozen"}},
		Blocked:          []config.BlockedProgram{{Path: "mail", AlertID: "cut-only"}, {Path: "other", AlertID: "frozen"}},
	}
}

func TestReconnectNetworkOnly(t *testing.T) {
	for _, owner := range []string{isolationID, "frozen", "cut-only"} {
		t.Run(owner, func(t *testing.T) {
			st := isolatedState()
			st.Isolation.AlertID = owner
			p := PreviewReconnect(st)
			if p == nil || p.Adapters != 2 || p.Owner.Frozen+p.Others.Frozen != 1 || p.Owner.Blocked+p.Others.Blocked != 2 ||
				(p.Owner.Frozen == 1) != (owner == "frozen") || (p.Owner.Blocked == 1) != (owner != isolationID) {
				t.Fatalf("wrong scope: %+v", p)
			}
			var calls []string
			r, err := reconnect(owner, p.Digest,
				func(f func(*config.State) error) error { return f(st) },
				func(names []string) error { calls = append(calls, names...); return nil },
				func() error { calls = append(calls, "firewall"); return nil })
			if err != nil || !r.Saved || r.Enabled != 2 || r.Firewall != "removed" || st.Isolation != nil || len(st.DisabledAdapters) != 0 ||
				!slices.Equal(calls, []string{"one", "two", "firewall"}) || !slices.Equal(st.Frozen, isolatedState().Frozen) || !slices.Equal(st.Blocked, isolatedState().Blocked) {
				t.Fatalf("reconnect: %+v, %v, calls %v, frozen %+v, blocked %+v", r, err, calls, st.Frozen, st.Blocked)
			}
		})
	}
}

func TestReconnectRequiresCurrentDecision(t *testing.T) {
	for name, change := range map[string]func(*config.State){
		"removed":       func(st *config.State) { st.Isolation = nil },
		"missing owner": func(st *config.State) { st.Isolation.AlertID = "" },
		"owner":         func(st *config.State) { st.Isolation.AlertID = "new" },
		"same ID later": func(st *config.State) { st.Isolation.Since = st.Isolation.Since.Add(time.Nanosecond) },
		"method":        func(st *config.State) { st.Isolation.Method = "adapters" },
		"adapters":      func(st *config.State) { st.DisabledAdapters[0] = "three" },
		"frozen":        func(st *config.State) { st.Frozen[0].CreateTime++ },
		"cut-only":      func(st *config.State) { st.Blocked[0].Path = "replacement" },
	} {
		t.Run(name, func(t *testing.T) {
			st := isolatedState()
			digest := PreviewReconnect(st).Digest
			r, err := reconnect(isolationID, digest, func(f func(*config.State) error) error {
				change(st) // changed after preview but before the locked read
				return f(st)
			}, nil, nil) // no adapter or firewall work allowed
			if !errors.Is(err, errIsolationChanged) || !r.Changed || r.Saved {
				t.Fatalf("stale decision: %+v, %v", r, err)
			}
		})
	}
}

func TestReconnectPartialRetry(t *testing.T) {
	st := isolatedState()
	st.Isolation.Method = "adapters"
	update := func(f func(*config.State) error) error { return f(st) }
	busy := errors.New("busy")
	first := PreviewReconnect(st).Digest
	r, err := reconnect(isolationID, first, update, func(names []string) error {
		if names[0] == "two" {
			return busy
		}
		return nil
	}, nil)
	if !errors.Is(err, busy) || !r.Saved || r.Enabled != 1 || r.Failed != 1 || r.Firewall != "pending" ||
		!slices.Equal(st.DisabledAdapters, []string{"two"}) || st.Isolation == nil {
		t.Fatalf("adapter failure: %+v, %v, pending %v", r, err, st.DisabledAdapters)
	}
	if _, err := reconnect(isolationID, first, update, nil, nil); !errors.Is(err, errIsolationChanged) {
		t.Fatal("replayed an old review")
	}
	r, err = reconnect(isolationID, PreviewReconnect(st).Digest, update, func(names []string) error {
		if !slices.Equal(names, []string{"two"}) {
			t.Fatal("retried a completed adapter")
		}
		return nil
	}, func() error { return busy })
	if !errors.Is(err, busy) || !r.Saved || r.Firewall != "failed" || len(st.DisabledAdapters) != 0 || st.Isolation == nil {
		t.Fatalf("firewall failure: %+v, %v", r, err)
	}
	r, err = reconnect(isolationID, PreviewReconnect(st).Digest, update, nil, func() error { return nil })
	if err != nil || !r.Saved || r.Firewall != "removed" || st.Isolation != nil || !slices.Equal(st.Blocked, isolatedState().Blocked) {
		t.Fatalf("retry: %+v, %v", r, err)
	}
}

func TestReconnectRecordFailure(t *testing.T) {
	st := isolatedState()
	digest := PreviewReconnect(st).Digest
	fail := errors.New("record unavailable")
	r, err := reconnect(isolationID, digest, func(func(*config.State) error) error { return fail }, nil, nil)
	if !errors.Is(err, fail) || r.Saved || r.Firewall != "pending" {
		t.Fatalf("read: %+v, %v", r, err)
	}
	r, err = reconnect(isolationID, digest, func(f func(*config.State) error) error {
		if err := f(isolatedState()); err != nil {
			t.Fatal(err)
		}
		return fail
	}, func([]string) error { return nil }, func() error { return nil })
	if !errors.Is(err, fail) || r.Saved || r.Firewall != "removed" {
		t.Fatalf("save: %+v, %v", r, err)
	}
}
