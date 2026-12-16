package engine

// The fake-password-window trap is macOS's, but what the engine does with
// it is the same everywhere: these run with the Windows test double.

import (
	"slices"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

const (
	osascript = `/usr/bin/osascript`
	amos      = `C:\Users\bob\Downloads\Installer.exe` // (UserWritable needs a Windows path in this double)
)

func passwordAccess(pid uint32, p *detect.Password, helpers ...uint32) *detect.Access {
	return &detect.Access{PID: pid, Image: osascript, Op: detect.OpPassword, Time: time.Now(), Helpers: helpers, Password: p}
}

// A stealer's window: frozen with the chain behind it (the stealer's own
// program cut off), critical whatever signed osascript, and never "trust".
func TestFakePasswordWindowIsFrozenWithItsStealer(t *testing.T) {
	e, f := setup("balanced")
	signed(f, osascript, "Software Signing")
	f.images[500] = osascript
	f.images[400] = amos
	e.cfg.Ignore = []config.IgnoreRule{{Path: osascript}} // a rule for osascript changes nothing
	e.HandleAccess(passwordAccess(500, &detect.Password{What: PasswordWindow, Tool: "osascript", Did: "a window asking for a password",
		Sure: true, Reasons: []string{amos + " has no valid signature"}}, 400))
	a := only(f)
	if a == nil {
		t.Fatal("no alert")
	}
	if a.Kind != alerts.KindPassword || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) {
		t.Fatalf("want a critical password alert that froze it: %+v", a)
	}
	if a.Title != "Fake password window frozen: don't type your password in it" {
		t.Errorf("title %q", a.Title)
	}
	if !slices.Contains(f.suspended, 500) || !slices.Contains(f.suspended, 400) {
		t.Errorf("frozen %v: want the window (500) and the stealer behind it (400)", f.suspended)
	}
	if !slices.Contains(f.blocked, amos) {
		t.Errorf("cut off %v: want the stealer's own program", f.blocked)
	}
	if len(a.Baits) != 1 || a.Baits[0].ID != PromptTrap || a.Baits[0].Access != "password" {
		t.Errorf("bait hit %+v", a.Baits)
	}
	f.state.Frozen = append(f.state.Frozen, config.FrozenProcess{PID: 500, CreateTime: 1, AlertID: a.ID})
	if got := alerts.Answers(a, f.state); slices.Contains(got, "trust") {
		t.Errorf("answers %v: never trust", got)
	}
}

// One from a terminal: said, not frozen (Balanced).
func TestTypedPasswordWindowIsOnlySaid(t *testing.T) {
	e, f := setup("balanced")
	signed(f, osascript, "Software Signing")
	f.images[500] = osascript
	e.HandleAccess(passwordAccess(500, &detect.Password{What: PasswordWindow, Tool: "osascript", Did: "a window asking for a password",
		Reasons: []string{"it was started from a terminal"}}))
	a := only(f)
	if a == nil || a.Tier != config.TierWarn || a.Did(config.ActionFreeze) || len(f.suspended) != 0 {
		t.Fatalf("want a warning that froze nothing: %+v (frozen %v)", a, f.suspended)
	}
	if a.Title != "A command opened a window asking for your password" {
		t.Errorf("title %q", a.Title)
	}
}

// A coding agent's chain: never frozen, even when the check follows a
// window.
func TestAgentPasswordCheckIsNeverFrozen(t *testing.T) {
	e, f := setup("balanced")
	f.images[500] = `/usr/bin/dscl`
	e.HandleAccess(&detect.Access{PID: 500, Image: `/usr/bin/dscl`, Op: detect.OpPassword, Time: time.Now(),
		Password: &detect.Password{What: PasswordCheck, Tool: "dscl", Did: "checked a password", Sure: true, Agent: "Claude Code", Window: "osascript (pid 499)"}})
	a := only(f)
	if a == nil || a.Did(config.ActionFreeze) || len(f.suspended) != 0 || len(f.blocked) != 0 {
		t.Fatalf("a coding agent's check was stopped: %+v (frozen %v, cut off %v)", a, f.suspended, f.blocked)
	}
}
