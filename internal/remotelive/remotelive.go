// Package remotelive is the one rule for "is someone still connected to
// this computer with the keyboard at the other end", which every answer
// that lets a caught program run again checks first (respond), and the
// engine's remote-session rule uses too (security review 2026-12-14, round
// 7: one function, so the two can't drift apart).
package remotelive

import (
	"fmt"

	"github.com/vulnix0x4/a-better-antivirus/internal/plainerr"
)

// Counts reports whether a session of this kind has the keyboard at the
// remote end: a remote-control tool or a remote desktop ("remote"),
// Windows' Remote Desktop ("rdp"). SSH ("ssh") doesn't: what is typed in it
// is judged by the typed-command rules.
//
// One ABA can't be sure of counts too, while it shows (round 7): a session
// whose sign-in can't be read (macOS Screen Sharing), and an always-on
// management agent seen sending a screen's worth with no connection in.
// Someone may be watching through it, and an intruder can use such a tool
// on purpose. It shows only during those bursts, so the answer waits only
// until it is idle; an agent that is installed but quiet never shows.
func Counts(kind string) bool { return kind == "remote" || kind == "rdp" }

// Live is who is counted as connected: through which tool, and whether
// it's an always-on agent seen sending (unsure, and not the system's own
// remote access) rather than a session seen connected.
type Live struct {
	Tool  string
	Agent bool
}

// Of is the Live for a session of this kind that counts (Counts): unsure
// and not hosted by the system is the always-on agent.
func Of(tool string, unsure, hosted bool) Live { return Live{Tool: tool, Agent: unsure && !hosted} }

// Refusal is the answer to "let it run" while l is connected: the same
// rule and words for every way of answering.
func Refusal(l Live) error {
	if l.Agent {
		return plainerr.New(plainerr.RemoteAgent, fmt.Sprintf("%s, a remote-support tool on this computer, is sending your screen right now, so someone may be watching through it: answer this once %s is idle or closed: at this computer, or from your phone", l.Tool, l.Tool))
	}
	return plainerr.New(plainerr.RemoteConnected, fmt.Sprintf("someone is still connected to this computer through %s: answer this when nobody is connected to this computer: at this computer once you have disconnected", l.Tool))
}
