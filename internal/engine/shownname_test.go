package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

// A clipper that's a script behind a launcher (wl-paste --watch
// ~/Downloads/swap.sh, the KDE pass) is named by its script in the alert's
// title, not by the system's wl-paste.
func TestTitleNamesTheLaunchersScript(t *testing.T) {
	a := &alerts.Alert{Kind: alerts.KindClipper, Baits: []alerts.BaitHit{{ID: "clipboard", Access: "swap"}},
		Process: &alerts.Process{Image: "/usr/bin/wl-paste", CommandLine: "wl-paste --watch /home/sam/Downloads/swap.sh",
			Hosted: &alerts.Hosted{Kind: "script", Path: "/home/sam/Downloads/swap.sh", Unchecked: true}}}
	(&Engine{}).describe(a, classify.Verdict{})
	if a.Title != "Clipper caught: swap.sh swapped a wallet address on your clipboard" {
		t.Fatalf("title: %q", a.Title)
	}
	a.Process.Hosted = nil
	(&Engine{}).describe(a, classify.Verdict{})
	if !strings.Contains(a.Title, "wl-paste swapped") {
		t.Fatalf("no script: %q", a.Title)
	}
}
