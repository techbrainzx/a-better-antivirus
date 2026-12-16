package ui

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

// The Reader's process line never says "(pid 0)": a program ABA knows only
// by its file (a starter that had quit) had exited (Linux night 2026-12-10).
func TestProcessLine(t *testing.T) {
	for _, c := range []struct {
		p    alerts.Process
		want string
	}{
		{alerts.Process{PID: 0, Exited: true}, "updater5 (had exited)"},
		{alerts.Process{PID: 0}, "updater5 (had exited)"},
		{alerts.Process{PID: 61295, Exited: true}, "updater5 (pid 61295, had exited)"},
		{alerts.Process{PID: 61295}, "updater5 (pid 61295)"},
	} {
		if got := processLine("updater5", &c.p); got != c.want {
			t.Errorf("%+v: %q, want %q", c.p, got, c.want)
		}
	}
}
