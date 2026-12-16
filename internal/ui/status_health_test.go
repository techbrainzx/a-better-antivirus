package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

func TestStatusProtectionHealth(t *testing.T) {
	now := time.Now()
	const (
		protected = "● Protected"
		stopped   = "● Not protected"
		attention = "● Needs attention"
	)
	for _, tc := range []struct {
		name             string
		change           func(*StatusData)
		headline, detail string
	}{
		{"fresh", func(d *StatusData) {}, protected, "1 of 1 baits healthy"},
		{"at heartbeat limit", func(d *StatusData) {
			d.State.Heartbeat = now.Add(-5 * time.Minute)
		}, protected, "Service running"},
		{"past heartbeat limit", func(d *StatusData) {
			d.State.Heartbeat = now.Add(-5*time.Minute - time.Nanosecond)
		}, stopped, "no recent service check-in"},
		{"missing heartbeat", func(d *StatusData) {
			d.State.Heartbeat = time.Time{}
		}, stopped, "no recent service check-in"},
		{"no state", func(d *StatusData) { d.State = nil }, stopped, "no recent service check-in"},
		{"stopped", func(d *StatusData) { d.Service = svcctl.Stopped }, stopped, "the service isn't running"},
		{"failed check", func(d *StatusData) {
			d.State.Health = []config.HealthItem{{Name: "File auditing", Detail: "off"}}
		}, attention, "File auditing: off"},
		{"failed network check", func(d *StatusData) {
			d.State.Health = []config.HealthItem{{Name: "Network guard"}}
		}, attention, "Network guard"},
		{"failed bait check despite counts", func(d *StatusData) {
			d.State.Health = []config.HealthItem{{Name: "Baits", Detail: "pending"}}
		}, attention, "Baits: pending"},
		{"acknowledged issue", func(d *StatusData) {
			d.State.Health = []config.HealthItem{{Name: "File auditing", Known: true}}
		}, protected, "File auditing (you know)"},
		{"bad count", func(d *StatusData) {
			d.State.Baits["example"].Status = "error"
		}, attention, "0 of 1 baits healthy"},
		{"retired only", func(d *StatusData) {
			d.State.Baits["example"].Status = "retired"
		}, attention, "0 of 0 baits healthy"},
		{"active response", func(d *StatusData) {
			d.State.Frozen = []config.FrozenProcess{{}}
			d.State.Health = []config.HealthItem{{Name: "File auditing"}}
		}, "", "RESPONSE ACTIVE"},
		{"stale during response", func(d *StatusData) {
			d.State.Blocked = []config.BlockedProgram{{}}
			d.State.Heartbeat = time.Time{}
		}, stopped, "RESPONSE ACTIVE"},
		{"limited isolation", func(d *StatusData) {
			d.State.Isolation = &config.Isolation{Since: now}
		}, "", "cut off from the network"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := StatusData{At: now, Service: svcctl.Running, Cfg: config.Default(), State: config.NewState()}
			d.State.Heartbeat = now
			d.State.Baits["example"] = &config.BaitState{Status: "ok"}
			tc.change(&d)
			for _, limited := range []bool{false, true} {
				d.Limited = limited
				if limited {
					d.Cfg, d.State = config.MakePublic(d.Cfg, d.State, "test", 0, 0).View()
				}
				out := flatten(RenderStatus(d))
				for _, headline := range []string{protected, stopped, attention} {
					if strings.Contains(out, headline) != (tc.headline == headline) {
						t.Fatalf("limited=%t, want headline %q, got %s", limited, tc.headline, out)
					}
				}
				if !limited && !strings.Contains(out, tc.detail) {
					t.Fatalf("missing %q in %s", tc.detail, out)
				}
				if limited {
					for _, empty := range []string{"File auditing:", "Network guard:", "Baits:", "(alert )"} {
						if strings.Contains(out, empty) {
							t.Fatalf("unexpected %q after redaction in %s", empty, out)
						}
					}
				}
			}
		})
	}
}
