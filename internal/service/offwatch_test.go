package service

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestWatcherRepairWarning(t *testing.T) {
	now := time.Now()
	item := config.HealthItem{Name: "Watching baits", OK: true}
	st := &config.State{Off: &config.OffWatch{Watched: true}, Health: []config.HealthItem{item}}
	warning := recordWatchers(st, now, false, false)
	if !strings.Contains(warning, "Health check") || strings.Contains(warning, "back in place") {
		t.Fatalf("failed repair must give a next step: %q", warning)
	}
	if st.Off.Watched || !watcherFailed(st.Health) {
		t.Fatal("a failed repair must stay visible")
	}
	// The next general health check might finish before the repair.
	st.Health = watcherHealth([]config.HealthItem{item}, watcherFailed(st.Health))
	if got := recordWatchers(st, now.Add(time.Minute), false, false); got != "" || !watcherFailed(st.Health) || len(st.Health) != 2 {
		t.Fatalf("repeated failure must stay visible without alerting again: %q, %+v", got, st.Health)
	}
	if got := recordWatchers(st, now.Add(2*time.Minute), false, true); got != "" || !st.Off.Watched || len(st.Health) != 1 || st.Health[0] != item {
		t.Fatalf("retry should clear only its own warning: %q, %+v", got, st.Health)
	}
	if got := recordWatchers(st, now.Add(3*time.Minute), false, true); !strings.Contains(got, "back in place") || !st.Off.Watched {
		t.Fatalf("a new loss and verified repair should be reported: %q", got)
	}
}

func TestWatcherFirstInstallFailure(t *testing.T) {
	st := config.NewState()
	if got := recordWatchers(st, time.Now(), false, false); got != "" || !watcherFailed(st.Health) {
		t.Fatalf("missing on first install should need attention without claiming removal: %q", got)
	}
	if got := recordWatchers(st, time.Now(), true, true); got != "" || !st.Off.Watched || watcherFailed(st.Health) {
		t.Fatalf("external repair should clear the warning: %q", got)
	}
}
