package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A browser installed after ABA gets its fake profile at a later check;
// one you didn't want (present but not chosen, or chosen and removed) never
// comes back; a check with nothing new changes nothing.
func TestBrowserInstalledAfterSetup(t *testing.T) {
	var browsers []string
	for _, s := range baits.Catalog {
		if s.Inside != nil && s.Default {
			browsers = append(browsers, s.ID)
		}
	}
	if len(browsers) < 2 {
		t.Skipf("fewer than two default browser profiles on this system: %v", browsers)
	}
	late, unwanted := browsers[0], browsers[1]
	installed := map[string]bool{unwanted: true} // (late: not yet)
	here := func(s baits.Spec) bool { return installed[s.ID] }
	cfg := &config.Config{}
	st := &config.State{Baits: map[string]*config.BaitState{}}
	now := time.Now()

	arrived, changed := awaitBrowsers(st, cfg, here, now)
	if len(arrived) != 0 || !changed {
		t.Fatalf("first check: arrived %v changed %v", arrived, changed)
	}
	if _, ok := st.Awaiting[late]; !ok {
		t.Fatalf("a missing browser's profile isn't awaited: %v", st.Awaiting)
	}
	if _, ok := st.Awaiting[unwanted]; ok {
		t.Fatalf("a present browser you didn't choose is awaited: %v", st.Awaiting)
	}

	if arrived, changed = awaitBrowsers(st, cfg, here, now); len(arrived) != 0 || changed {
		t.Fatalf("nothing new: arrived %v changed %v", arrived, changed)
	}

	installed[late] = true
	arrived, _ = awaitBrowsers(st, cfg, here, now)
	if len(arrived) != 1 || arrived[0] != late {
		t.Fatalf("installed browser: arrived %v, want [%s]", arrived, late)
	}

	// Planted: off the list, and removing it later never brings it back.
	cfg.Baits = append(cfg.Baits, config.BaitConfig{ID: late})
	if _, changed = awaitBrowsers(st, cfg, here, now); !changed {
		t.Fatal("chosen: the list didn't change")
	}
	if _, ok := st.Awaiting[late]; ok {
		t.Fatalf("chosen: still awaited %v", st.Awaiting)
	}
	cfg.Baits = nil
	installed[late], installed[unwanted] = false, false
	if arrived, changed = awaitBrowsers(st, cfg, here, now); len(arrived) != 0 || changed {
		t.Fatalf("after removal: arrived %v changed %v", arrived, changed)
	}
	if _, ok := st.Awaiting[late]; ok {
		t.Fatalf("after removal: awaited again %v", st.Awaiting)
	}
	installed[late], installed[unwanted] = true, true
	arrived, _ = awaitBrowsers(st, cfg, here, now)
	for _, id := range arrived {
		if id == late || id == unwanted {
			t.Fatalf("removed or unwanted profile came back: %v", arrived)
		}
	}
}
