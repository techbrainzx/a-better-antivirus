package service

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// desktop-round-9: a command typed at a terminal that opened a bait (a
// warning, nothing frozen) opened the app over that terminal. A mild warning
// is a notification (and the open app, where it is); a catch still opens it.
func TestMildWarningDoesNotOpenTheApp(t *testing.T) {
	warn := func(kind string, acts ...config.Action) *alerts.Alert {
		a := &alerts.Alert{Kind: kind, Tier: config.TierWarn, Process: &alerts.Process{PID: 7, Image: "/usr/bin/cat"}}
		for _, act := range acts {
			a.Actions = append(a.Actions, alerts.ActionResult{Action: act, OK: true})
		}
		return a
	}
	cases := []struct {
		name string
		a    *alerts.Alert
		mild bool
	}{
		{"typed cat, a warning", warn(alerts.KindRead), true},
		{"a warning that changed a bait", warn(alerts.KindWrite), true},
		{"a browser it opened was left running", warn(alerts.KindRead, config.ActionLeftRunning), true},
		{"frozen", warn(alerts.KindRead, config.ActionFreeze), false},
		{"cut off", warn(alerts.KindRead, config.ActionBlockProgram), false},
		{"critical", &alerts.Alert{Kind: alerts.KindRead, Tier: config.TierCritical, Process: &alerts.Process{PID: 7}}, false},
		{"the safe test", &alerts.Alert{Kind: alerts.KindRead, Tier: config.TierWarn, Test: true, Process: &alerts.Process{PID: 7}}, false},
		{"no program (a tamper notice)", &alerts.Alert{Kind: alerts.KindRead, Tier: config.TierWarn}, false},
		{"a trap's warning", warn(alerts.KindPoolClient), false},
	}
	for _, c := range cases {
		if got := mildWarning(c.a); got != c.mild {
			t.Errorf("%s: mildWarning = %v, want %v", c.name, got, c.mild)
		}
	}
	// A failed freeze isn't one: it froze nothing.
	if a := warn(alerts.KindRead); true {
		a.Actions = append(a.Actions, alerts.ActionResult{Action: config.ActionFreeze, OK: false})
		if !mildWarning(a) {
			t.Error("a freeze that failed counted as done")
		}
	}
}
