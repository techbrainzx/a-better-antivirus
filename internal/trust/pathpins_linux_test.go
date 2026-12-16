package trust

import (
	"encoding/json"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// "It's mine" on a command keeps the programs a folder of yours on its PATH
// put before system ones at that run (pyenv's python3): the rule's
// PathPins. Rules saved before (none kept) still load, with none.
func TestItsMineKeepsThePathShadows(t *testing.T) {
	shims := []config.PathPin{{Path: "/home/u/.pyenv/shims/python3", ID: "66306:12", Size: 180, Changed: 100}}
	a := &alerts.Alert{ID: "x", Baits: []alerts.BaitHit{{ID: "electrum"}},
		Process: &alerts.Process{Image: "/usr/bin/cat", CommandLine: "cat /home/u/.electrum/wallets/default_wallet",
			Signature: provenance.Result{Signed: true, Valid: true, Signer: "coreutils"}, PathShadows: shims}}
	r, why := Rule(a)
	if why != "" || len(r.PathPins) != 1 || r.PathPins[0] != shims[0] {
		t.Fatalf("rule %+v, %q", r, why)
	}
	a.Process.PathShadows = nil
	if r, _ := Rule(a); r.PathPins != nil {
		t.Fatalf("pins with none seen: %+v", r.PathPins)
	}
	var old config.IgnoreRule
	if err := json.Unmarshal([]byte(`{"path":"/usr/bin/cat","signer":"coreutils","commandLine":"cat x","baits":["electrum"]}`), &old); err != nil || old.PathPins != nil || old.CommandLine != "cat x" {
		t.Fatalf("an older rule: %+v %v", old, err)
	}
}
