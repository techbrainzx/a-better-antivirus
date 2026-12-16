package doctor

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Re-check 2: aba doctor says when the service last checked the
// tripwires, and warns when that's old.
func TestTripwiresChecked(t *testing.T) {
	now := time.Now()
	st := func(at ...time.Time) *config.State {
		s := &config.State{Baits: map[string]*config.BaitState{}}
		for i, a := range at {
			s.Baits[string(rune('a'+i))] = &config.BaitState{Status: "ok", LastCheck: a}
		}
		s.Baits["old"] = &config.BaitState{Status: "retired", LastCheck: now}
		return s
	}
	for _, c := range []struct {
		name  string
		st    *config.State
		level Level
		says  string
	}{
		{"fresh", st(now.Add(-3*time.Minute), now.Add(-20*time.Minute)), OK, "last checked by the service at"},
		{"old", st(now.Add(-40 * time.Minute)), Warning, "last checked 40m0s ago"},
		{"never", st(time.Time{}), Warning, "hasn't checked them yet"},
	} {
		r := tripwiresChecked(c.st, true, now)
		if r.Level != c.level || !strings.Contains(r.Detail, c.says) || r.Name != "Tripwires" {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	if r := tripwiresChecked(st(now.Add(-time.Hour)), false, now); !strings.Contains(r.Detail, "isn't running") {
		t.Errorf("stopped: %+v", r)
	}
}
