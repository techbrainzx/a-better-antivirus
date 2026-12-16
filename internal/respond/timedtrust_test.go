package respond

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

func TestTimedTrustRetryChecksCatch(t *testing.T) {
	a := &alerts.Alert{ID: "20261127-140207-7f3a", Status: "open", Kind: alerts.KindRead,
		Process: &alerts.Process{Image: filepath.Join(t.TempDir(), "reader.exe"), SHA256: strings.Repeat("ab", 32)}, Baits: []alerts.BaitHit{{ID: "one"}}}
	r, err := trust.TimedRule(a)
	if err != nil {
		t.Fatal(err)
	}
	g := config.TimedTrust{AlertID: a.ID, Rule: r}
	if !sameTimedCatch(a, g) {
		t.Fatal("same catch rejected")
	}
	a.Baits = append(a.Baits, alerts.BaitHit{ID: "two"})
	if sameTimedCatch(a, g) {
		t.Fatal("widened scope")
	}
	a.Baits = a.Baits[:1]
	a.Process.SHA256 = strings.Repeat("cd", 32)
	if sameTimedCatch(a, g) {
		t.Fatal("changed identity")
	}
	a.Process.SHA256 = r.SHA256
	a.Status = "resolved"
	if sameTimedCatch(a, g) {
		t.Fatal("already resolved")
	}
}
