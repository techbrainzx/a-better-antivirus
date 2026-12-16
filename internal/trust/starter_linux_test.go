package trust

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// "It's mine" on cat that your script ran (Fedora re-check: peek.sh,
// make's Makefile, a timer's nightly.sh) keeps the script as its starter,
// that exact file; a cat with no script of yours above it, its command
// alone, as before.
func TestItsMineOnAScriptsCatKeepsTheScript(t *testing.T) {
	a := &alerts.Alert{ID: "x", Baits: []alerts.BaitHit{{ID: "electrum"}}, Process: &alerts.Process{Image: "/usr/bin/cat",
		CommandLine: "cat /home/tester/.electrum/wallets/default_wallet", Signature: provenance.Result{Signed: true, Valid: true, Signer: "coreutils"},
		Starter: "/home/tester/work/s1/peek.sh", StarterSHA256: "45d5ac342be9c9b0"}}
	r, why := Rule(a)
	if why != "" || r.Starter != a.Process.Starter || r.StarterSHA256 != "45d5ac342be9c9b0" || r.CommandLine != a.Process.CommandLine {
		t.Fatalf("rule %+v, %q", r, why)
	}
	a.Process.Starter, a.Process.StarterSHA256 = "", ""
	if r, _ := Rule(a); r.Starter != "" {
		t.Fatalf("no script above it: %+v", r)
	}
}
