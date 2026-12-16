package engine

// Untrusted folders on the instant path and the event-log path: a program
// from a marked folder is frozen at its first bait touch, even signed and
// running as admin (see untrusted.go).

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestUntrustedInstantFreezeBeatsSignedAdmin(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.InstantFreeze = true
	e.cfg.Untrusted = []config.UntrustedFolder{{Path: `D:\Games\Cracked`}}
	e.Configure(e.cfg, stateWithAll())
	tool := `d:\games\CRACKED\sub\Tool.exe`
	f.images[1101] = tool
	f.sigs[tool] = provenance.Result{Signed: true, Valid: true, Signer: "Tool Inc"}
	f.elevated[1101] = true
	if ok, why := e.DecideInstantWhy(1101, discordBait); !ok {
		t.Fatalf("a signed admin tool from a marked folder: frozen in the open, got %s", why)
	}
	// The same tool anywhere else: left alone, as before.
	other := `C:\Program Files\Tool\tool.exe`
	f.images[1102] = other
	f.sigs[other] = provenance.Result{Signed: true, Valid: true, Signer: "Tool Inc"}
	f.elevated[1102] = true
	if ok, why := e.DecideInstantWhy(1102, discordBait); ok {
		t.Fatalf("the same tool outside: not frozen, got %s", why)
	}
}

func TestUntrustedEventLogVerdict(t *testing.T) {
	e, f := setup("balanced")
	e.cfg.Untrusted = []config.UntrustedFolder{{Path: `D:\Games\Cracked`}}
	e.Configure(e.cfg, stateWithAll())
	tool := `D:\Games\Cracked\Game.exe`
	f.images[1103] = tool
	f.sigs[tool] = provenance.Result{Signed: true, Valid: true, Signer: "Game Studio"}
	e.HandleAccess(ev(1103, tool, desktopBait, 1))
	a := only(f)
	if a == nil || a.Verdict.Untrusted == nil || a.Tier != config.TierCritical {
		t.Fatalf("alert %+v", a)
	}
	if !a.Did(config.ActionFreeze) {
		t.Fatalf("actions %+v", a.Actions)
	}
}
