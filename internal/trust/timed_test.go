package trust

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestTimedTrustNarrowing(t *testing.T) {
	id := config.AccountID("a")
	a := &alerts.Alert{ID: "20261127-140207-7f3a", Status: "open", Kind: alerts.KindRead, Process: &alerts.Process{Image: filepath.Join(t.TempDir(), "example.exe"), SHA256: strings.Repeat("ab", 32)}, Baits: []alerts.BaitHit{{ID: config.AccountBaitID("a", "pw"), AccountID: id}}}
	r, err := TimedRule(a)
	base, why := Rule(a)
	if err != nil || why != "" || base.ID() != r.ID() || r.AccountID != id || !slices.Equal(r.Baits, []string{"pw"}) || r.Tricks {
		t.Fatal(r, err, why)
	}
	a.Verdict.Swept = []string{"one", "two"}
	if r, err := TimedRule(a); err != nil || r.CoversBait("other") || len(r.Folders) != 0 {
		t.Fatal("broader sweep", r, err)
	}
	for _, change := range []func(*alerts.Alert){
		func(b *alerts.Alert) { b.Process.SHA256 = "" },
		func(b *alerts.Alert) { b.Process = nil },
		func(b *alerts.Alert) { b.Kind = alerts.KindPoolClient },
		func(b *alerts.Alert) { b.Status = "resolved" },
		func(b *alerts.Alert) { b.Test = true },
		func(b *alerts.Alert) { b.Verdict.Host = true },
		func(b *alerts.Alert) { b.Verdict.Evasion = true },
		func(b *alerts.Alert) { b.Dispute = &alerts.Dispute{} },
		func(b *alerts.Alert) { b.Baits = nil },
		func(b *alerts.Alert) { b.Baits = []alerts.BaitHit{{ID: config.RealDataBait}} },
		func(b *alerts.Alert) { b.Process.Image = "wild*.exe" },
		func(b *alerts.Alert) {
			b.Baits = append(b.Baits, alerts.BaitHit{ID: "pw", AccountID: config.AccountID("b")})
		},
		func(b *alerts.Alert) {
			b.Baits = []alerts.BaitHit{{ID: config.AccountBaitID("b", "pw"), AccountID: id}}
		},
	} {
		b, p := *a, *a.Process
		b.Process = &p
		change(&b)
		if r, err := TimedRule(&b); err == nil || r.Path != "" {
			t.Fatal("ineligible catch", b)
		}
	}
}

func TestTimedTrustRetainsScriptPins(t *testing.T) {
	cmd, script, _, _ := scriptCmd()
	a := hostAlert(cmd, &alerts.Hosted{Kind: "script", Path: script, SHA256: strings.Repeat("ab", 32)})
	a.Status, a.Kind = "open", alerts.KindRead
	r, err := TimedRule(a)
	base, why := Rule(a)
	if err != nil || why != "" || r.ID() != base.ID() || r.ScriptSHA256 == "" || r.Script != script || r.CommandLine != cmd {
		t.Fatal(r, err, why)
	}
	a.Process.Hosted.SHA256 = ""
	if _, err := TimedRule(a); err == nil {
		t.Fatal("missing script pin")
	}
}
