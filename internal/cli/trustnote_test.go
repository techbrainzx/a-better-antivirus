package cli

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/remotelive"
	"github.com/vulnix0x4/a-better-antivirus/internal/respond"
)

// Final test phase, Fedora: after `aba trust <id>` the alert list said "let
// run again by you (nothing trusted)" though the rule was saved and worked.
// The words were saved in a second write after the resume, and the run's
// further reads, added to the alert in between, put the resume's own words
// back. What the alert says is now handed to the resume, one write.
func TestTrustSavesItsWordsWithTheResume(t *testing.T) {
	defer func(l func(string) (*alerts.Alert, error), s func(...config.IgnoreRule) error, r func(string, string) (*respond.Report, error), k func() (remotelive.Live, bool)) {
		loadAlert, saveIgnore, resumeAlert, respond.RemoteKeysLive = l, s, r, k
	}(loadAlert, saveIgnore, resumeAlert, respond.RemoteKeysLive)
	respond.RemoteKeysLive = func() (remotelive.Live, bool) { return remotelive.Live{}, false }
	a := &alerts.Alert{ID: "20261215-024149-b1ab", Process: &alerts.Process{Image: "/opt/tool/bin/tool", PID: 4593, SHA256: "2fbd817a"},
		Verdict: classify.Verdict{Tier: config.TierCritical}}
	loadAlert = func(string) (*alerts.Alert, error) { return a, nil }
	saved := 0
	saveIgnore = func(...config.IgnoreRule) error { saved++; return nil }
	said := ""
	resumeAlert = func(_, note string) (*respond.Report, error) { said = note; return &respond.Report{}, nil }
	if err := trustOne(a, false); err != nil {
		t.Fatal(err)
	}
	if saved != 1 || said != "you trusted this program" {
		t.Fatalf("trusted for good: saved %d, the alert says %q", saved, said)
	}
	saved, said = 0, ""
	if err := trustOne(a, true); err != nil {
		t.Fatal(err)
	}
	if saved != 0 || said != "you said it was yours (not trusted permanently)" {
		t.Fatalf("this once: saved %d, the alert says %q", saved, said)
	}
}
