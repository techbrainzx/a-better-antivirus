package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// Writing into Discord's startup file and then making it so ABA can't read
// it (a second name, another owner) is hiding the code: critical.
func TestInjectVerdictHidden(t *testing.T) {
	v := injectVerdict(&detect.Inject{Client: "Discord", Hidden: "the file was given a second name (a hard link)"}, `C:\x\a.exe`, `C:\d\index.js`)
	if v.Tier != config.TierCritical || !strings.Contains(strings.Join(v.Reasons, " "), "and then the file was given a second name (a hard link), so that ABA can't look") {
		t.Fatalf("%+v", v)
	}
	if v := injectVerdict(&detect.Inject{Client: "Discord", Loads: []string{`C:\x.js`}}, "a.exe", "p"); v.Tier != config.TierWarn {
		t.Fatalf("a loader: %+v", v)
	}
}

// A wallet app changed: critical, and says to reinstall before opening it.
func TestInjectVerdictWallet(t *testing.T) {
	v := injectVerdict(&detect.Inject{Client: "Atomic Wallet", Wallet: true, Code: true, Site: "atomicwallet.io"}, "/tmp/x", "/Applications/Atomic Wallet.app")
	why := strings.Join(v.Reasons, " | ")
	if v.Tier != config.TierCritical || !strings.Contains(why, "don't open Atomic Wallet until you've reinstalled it") || !strings.Contains(why, "atomicwallet.io") ||
		!strings.Contains(why, "may still be changed") {
		t.Fatalf("%+v", v)
	}
	if walletName(WalletTrapName("Exodus")) != "Exodus" || walletName("Discord (the file it starts from)") != "a wallet app" {
		t.Error("walletName")
	}
}

// A plugin put into a client mod's plugin folder by a program people don't
// add plugins with: a warning (Strict freezes the writer) that names the
// plugin, says what to do if it was you, and is shown as a plugin catch.
func TestPluginVerdict(t *testing.T) {
	in := &detect.Inject{Client: "Discord", Plugin: "BetterDiscord", Loads: []string{`C:\p\x.plugin.js`}}
	v := injectVerdict(in, `C:\Temp\drop.exe`, `C:\p\x.plugin.js`)
	all := strings.Join(v.Reasons, " ")
	if v.Tier != config.TierWarn || !strings.Contains(all, "drop.exe put a plugin into BetterDiscord's plugin folder") ||
		!strings.Contains(all, "It's mine") || !strings.Contains(all, `C:\p\x.plugin.js`) {
		t.Fatalf("%s %q", v.Tier, v.Reasons)
	}
	if clientTrapName(in) != "BetterDiscord's plugin folder" || InjectAccess(in) != AccessInjectLoad {
		t.Fatalf("%q %q", clientTrapName(in), InjectAccess(in))
	}
}
