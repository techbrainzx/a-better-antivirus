package engine

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// A script from Downloads that starts a hidden browser is named in the
// title, not the shell that ran it (seen on Ubuntu 2026-12-10: "dash ran
// your Chrome with no window").
func TestHiddenBrowserTitleNamesTheScript(t *testing.T) {
	old := deskScript
	defer func() { deskScript = old }()
	deskScript = func(pid uint32, image string) string {
		if pid == 4242 && image == "/usr/bin/dash" {
			return "/home/tester/Downloads/hv.sh"
		}
		return ""
	}
	a := &alerts.Alert{Process: &alerts.Process{PID: 4242, Image: "/usr/bin/dash"}}
	a.AddAction(config.ActionFreeze, nil, "")
	d := &detect.Desk{App: "Chromium", Kind: "headless", Where: "with no window (--headless=new)"}
	describeDesk(a, d, classify.Verdict{Tier: config.TierCritical})
	if !strings.HasPrefix(a.Title, "Suspicious program frozen: hv.sh ran Chromium") {
		t.Fatalf("title %q", a.Title)
	}

	// A program that isn't a shell running a script keeps its own name.
	b := &alerts.Alert{Process: &alerts.Process{PID: 7, Image: "/home/tester/Downloads/upd"}}
	describeDesk(b, d, classify.Verdict{Tier: config.TierWarn})
	if !strings.HasPrefix(b.Title, "upd ran Chromium") {
		t.Fatalf("title %q", b.Title)
	}
}

func TestDebugLaunchIsNotProofOfAccess(t *testing.T) {
	d := &detect.Desk{App: "Chrome", Kind: "debug", Where: "with a request for remote debugging", Sure: true,
		Opened: []string{"a request for remote debugging"}, AppPIDs: []uint32{123}, AppImage: "Chrome"}
	v := deskVerdict(d)
	a := &alerts.Alert{}
	describeDesk(a, d, v)
	text := strings.Join(append(v.Reasons, a.Title, a.Summary), " ")
	if !strings.Contains(text, "request for remote debugging") || strings.Contains(text, "had your logins") ||
		strings.Contains(text, "the hidden Chrome") || strings.Contains(text, "it opened") {
		t.Fatal(text)
	}
}
