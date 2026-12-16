package doctor

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestWatchingUsesCurrentSignal(t *testing.T) {
	for _, watching := range []bool{true, false} {
		for _, st := range []*config.State{nil, {Health: []config.HealthItem{{Name: "Watching baits", OK: !watching}}}} {
			count := 0
			detectionStatus(st, watching, func(level Level, name, detail, fix string) {
				count++
				if name != "Watching baits" || (level == OK) != watching {
					t.Fatalf("watching %v, got %s %v %q", watching, name, level, detail)
				}
			})
			if count != 1 {
				t.Fatalf("got %d results", count)
			}
		}
	}
}
