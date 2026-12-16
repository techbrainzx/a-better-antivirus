package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

func TestPasswordVerdictAndTitle(t *testing.T) {
	cases := []struct {
		p      detect.Password
		frozen bool
		tier   config.Tier
		title  string
		first  string // in the first reason (the alert's summary)
	}{
		{detect.Password{What: PasswordWindow, Sure: true, Reasons: []string{"x has no valid signature"}}, true,
			config.TierCritical, "Fake password window frozen: don't type your password in it", "this window asking for your password is fake: don't type your password in it"},
		{detect.Password{What: PasswordWindow, Sure: true}, false,
			config.TierCritical, "Fake password window: don't type your password in it", "is fake"},
		{detect.Password{What: PasswordCheck, Sure: true, Did: "checked whether a password is alice's with dscl -authonly", Window: "started by Installer (pid 30)"}, true,
			config.TierCritical, "Password stealer caught checking your Mac's password", "change it from another device"},
		{detect.Password{What: PasswordKeychain, Sure: true, Did: "dumped a keychain (security dump-keychain)"}, true,
			config.TierCritical, "Stealer caught going for your keychain", "dumped a keychain"},
		{detect.Password{What: PasswordWindow, Reasons: []string{"it was started from a terminal"}}, false,
			config.TierWarn, "A command opened a window asking for your password", "If it appeared after you opened a download or pasted something into Terminal, it's fake"},
	}
	for _, c := range cases {
		v := passwordVerdict(&c.p)
		if v.Tier != c.tier || v.NoStop {
			t.Errorf("%+v: tier %v nostop %v", c.p, v.Tier, v.NoStop)
		}
		if !strings.Contains(v.Reasons[0], c.first) {
			t.Errorf("%+v: first reason %q, want %q in it", c.p, v.Reasons[0], c.first)
		}
		if c.p.Window != "" && !strings.Contains(strings.Join(v.Reasons, "|"), c.p.Window) {
			t.Errorf("the window it follows isn't named: %q", v.Reasons)
		}
		a := &alerts.Alert{Kind: alerts.KindPassword, Baits: []alerts.BaitHit{{ID: PromptTrap, Name: PromptName(&c.p), Access: "password"}},
			Process: &alerts.Process{Image: "/usr/bin/osascript"}}
		if c.frozen {
			a.AddAction(config.ActionFreeze, nil, "")
		}
		if got := passwordTitle(a, v); got != c.title {
			t.Errorf("%+v: title %q, want %q", c.p, got, c.title)
		}
	}
	// A coding agent's: said, never stopped.
	if v := passwordVerdict(&detect.Password{What: PasswordWindow, Sure: true, Agent: "Claude Code"}); !v.NoStop || v.Agent != "Claude Code" {
		t.Errorf("a coding agent's window: %+v", v)
	}
}
