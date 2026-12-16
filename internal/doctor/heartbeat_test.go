package doctor

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestRunningServiceNeedsHeartbeat(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		st    *config.State
		admin bool
		want  Level
	}{
		{nil, true, Warning},
		{nil, false, Note},
		{&config.State{}, true, Warning},
		{&config.State{Heartbeat: now.Add(time.Hour)}, true, Warning},
		{&config.State{Heartbeat: now.Add(-4 * time.Minute)}, true, Warning},
		{&config.State{Heartbeat: now.Add(-time.Minute)}, true, OK},
	} {
		if got := runningService(tc.st, "", now, tc.admin); got.Level != tc.want {
			t.Errorf("got %+v, want level %d", got, tc.want)
		}
	}
}
