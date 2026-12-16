package service

import (
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
)

// The Mac VM: bk2.sh was trusted (rule pinned to its fingerprint), then
// edited; the "has changed" alert must stay open when the settings reload,
// and close only once the edited script itself is trusted.
func TestEditedScriptAlertStaysOpenAfterReload(t *testing.T) {
	bash := filepath.Join(string(filepath.Separator), "bin", "bash")
	script := filepath.Join(string(filepath.Separator), "Users", "admin", "bk2.sh")
	cmd := "/bin/sh " + script
	a := &alerts.Alert{ID: "e1", Status: "open", Kind: alerts.KindRead, Tier: config.TierWarn,
		Baits: []alerts.BaitHit{{ID: "documents-passwords"}},
		Process: &alerts.Process{Image: bash, CommandLine: cmd,
			Hosted: &alerts.Hosted{Kind: hosted.KindScript, Path: script, SHA256: "EDITED"}}}
	rule := config.IgnoreRule{Path: bash, CommandLine: cmd, Script: script, ScriptSHA256: "before"}
	st := config.NewState()
	old := updateAlert
	updateAlert = func(string, func(*alerts.Alert)) (*alerts.Alert, error) { return nil, nil }
	defer func() { updateAlert = old }()

	if closed := closeTrusted(&config.Config{Ignore: []config.IgnoreRule{rule}}, st, []*alerts.Alert{a}); len(closed) != 0 {
		t.Fatalf("edited script: closed %v by the rule for the script as it was", closed)
	}
	a.Process.Hosted.Unchecked, a.Process.Hosted.SHA256 = true, ""
	if closed := closeTrusted(&config.Config{Ignore: []config.IgnoreRule{rule}}, st, []*alerts.Alert{a}); len(closed) != 0 {
		t.Fatalf("script not looked at: closed %v", closed)
	}
	a.Process.Hosted.Unchecked, a.Process.Hosted.SHA256 = false, "edited"
	rule.ScriptSHA256 = "edited"
	if closed := closeTrusted(&config.Config{Ignore: []config.IgnoreRule{rule}}, st, []*alerts.Alert{a}); len(closed) != 1 {
		t.Fatalf("edited script trusted: closed %v, want the alert", closed)
	}

	// Code pinned by the command's own fingerprint.
	code := "sh -c 'cat ~/Documents/*passwords*'"
	a.Process.Hosted, a.Process.CommandLine = nil, code
	rule = config.IgnoreRule{Path: bash, ScriptSHA256: classify.CodeSum(code)}
	if closed := closeTrusted(&config.Config{Ignore: []config.IgnoreRule{rule}}, st, []*alerts.Alert{a}); len(closed) != 1 {
		t.Fatalf("same code: closed %v, want the alert", closed)
	}
	a.Process.CommandLine = "sh -c 'cat ~/Documents/*password*'"
	if closed := closeTrusted(&config.Config{Ignore: []config.IgnoreRule{rule}}, st, []*alerts.Alert{a}); len(closed) != 0 {
		t.Fatalf("other code: closed %v", closed)
	}
	// An old rule without a pin is as before.
	rule.ScriptSHA256 = ""
	if closed := closeTrusted(&config.Config{Ignore: []config.IgnoreRule{rule}}, st, []*alerts.Alert{a}); len(closed) != 1 {
		t.Fatalf("unpinned rule: closed %v, want the alert", closed)
	}
}

// An alert closed by a rule made from another alert says so ("covered by
// what you later said was yours", test beta.19: a Let it run alert closed as
// "you trusted this program" by the It's mine said on the next one); one
// closed by its own rule keeps "you trusted this program". Both only while
// the pinned script is still that script.
func TestClosedByAnotherAlertsRuleSaysSo(t *testing.T) {
	ps := filepath.Join(string(filepath.Separator), "bin", "bash")
	script := filepath.Join(string(filepath.Separator), "Users", "admin", "backup.sh")
	cmd := "/bin/bash " + script
	mk := func(id string) *alerts.Alert {
		return &alerts.Alert{ID: id, Status: "open", Kind: alerts.KindRead, Tier: config.TierWarn,
			Baits: []alerts.BaitHit{{ID: "documents-passwords"}},
			Process: &alerts.Process{Image: ps, CommandLine: cmd,
				Hosted: &alerts.Hosted{Kind: hosted.KindScript, Path: script, SHA256: "pin"}}}
	}
	rule := config.IgnoreRule{Path: ps, CommandLine: cmd, Script: script, ScriptSHA256: "pin", Note: "trusted 2026-12-10 from alert a2"}
	notes := map[string]string{}
	old := updateAlert
	updateAlert = func(id string, fn func(*alerts.Alert)) (*alerts.Alert, error) {
		x := &alerts.Alert{ID: id, Status: "open"}
		fn(x)
		notes[id] = x.Note
		return x, nil
	}
	defer func() { updateAlert = old }()
	closed := closeTrusted(&config.Config{Ignore: []config.IgnoreRule{rule}}, config.NewState(), []*alerts.Alert{mk("a1"), mk("a2")})
	if len(closed) != 2 {
		t.Fatalf("closed %v", closed)
	}
	if notes["a1"] != CoveredLater+" (backup.sh)" || notes["a2"] != trustedNote {
		t.Fatalf("notes %q", notes)
	}
	// The script edited since: neither is closed by the rule for it as it was.
	e1, e2 := mk("a1"), mk("a2")
	e1.Process.Hosted.SHA256, e2.Process.Hosted.SHA256 = "edited", "edited"
	if closed := closeTrusted(&config.Config{Ignore: []config.IgnoreRule{rule}}, config.NewState(), []*alerts.Alert{e1, e2}); len(closed) != 0 {
		t.Fatalf("edited script: closed %v", closed)
	}
}
