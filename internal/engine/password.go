package engine

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

const PromptTrap = "password"

// Names of what the trap guards, in an alert's list of what was touched:
// one per kind of alert.
const (
	passwordWindowName   = "Your Mac's password (a window asking for it)"
	passwordCheckName    = "Your Mac's password (checked)"
	passwordKeychainName = "Your keychain"
)

// PromptName names what a password alert is about (p.What).
func PromptName(p *detect.Password) string {
	switch {
	case p == nil || p.What == PasswordWindow:
		return passwordWindowName
	case p.What == PasswordCheck:
		return passwordCheckName
	}
	return passwordKeychainName
}

// What a password alert is about (detect.Password.What).
const (
	PasswordWindow   = "window"
	PasswordCheck    = "check"
	PasswordKeychain = "keychain"
)

// passwordVerdict: who is behind a password window, a check of the
// password or a use of the keychain was judged as the command started
// (classify.JudgePrompt): sure means a stealer's, critical whatever it is
// (the command itself is always the system's own osascript, dscl or
// security); otherwise it's said and never frozen. No rule makes it
// otherwise: trusting osascript would trust every stealer that uses it.
func passwordVerdict(p *detect.Password) classify.Verdict {
	if p == nil {
		p = &detect.Password{}
	}
	var reasons []string
	switch {
	case p.Sure && p.What == PasswordWindow:
		reasons = append(reasons, "this window asking for your password is fake: don't type your password in it. macOS asks for your password in its own windows, never through osascript; a stealer made this one look like them")
	case p.Sure && p.What == PasswordCheck:
		reasons = append(reasons, "it checked whether a password is your Mac's login password ("+p.Did+"): stealers do that with what their fake window got, before they open your keychain with it. If you typed your password into a window just before this, change it from another device")
	case p.Sure:
		reasons = append(reasons, "it went for your keychain, where your Mac keeps your passwords: it "+p.Did)
	case p.What == PasswordWindow:
		reasons = append(reasons, "a window asking for your password was opened by a command, not by macOS (macOS asks in its own windows, never through osascript). Fine if you started it yourself. If it appeared after you opened a download or pasted something into Terminal, it's fake: don't type your password")
	default:
		reasons = append(reasons, "it "+p.Did)
	}
	if p.Window != "" {
		reasons = append(reasons, "the same program showed a window asking for your password just before ("+p.Window+"): this is what it does with what you type")
	}
	reasons = append(reasons, p.Reasons...)
	if p.Sure && p.What == PasswordWindow {
		reasons = append(reasons, "the window stays on the screen while its program is frozen, but nothing you type reaches it; killing the program closes it")
	}
	v := classify.Verdict{Tier: config.TierWarn, Reasons: reasons}
	if p.Sure {
		v.Tier = config.TierCritical
	}
	if p.Agent != "" {
		// A coding agent at work: never frozen (see classify's agents.go).
		v.Agent, v.NoStop = p.Agent, true
	}
	return v
}

func passwordTitle(a *alerts.Alert, v classify.Verdict) string {
	what := PasswordKeychain
	if len(a.Baits) > 0 {
		switch a.Baits[0].Name {
		case passwordWindowName:
			what = PasswordWindow
		case passwordCheckName:
			what = PasswordCheck
		}
	}
	frozen := a.Did(config.ActionFreeze)
	switch {
	case v.Tier == config.TierCritical && what == PasswordWindow && frozen:
		return "Fake password window frozen: don't type your password in it"
	case v.Tier == config.TierCritical && what == PasswordWindow:
		return "Fake password window: don't type your password in it"
	case v.Tier == config.TierCritical && what == PasswordCheck:
		return "Password stealer caught checking your Mac's password"
	case v.Tier == config.TierCritical:
		return "Stealer caught going for your keychain"
	case what == PasswordWindow:
		return "A command opened a window asking for your password"
	}
	return a.ExeName() + " used your password"
}
