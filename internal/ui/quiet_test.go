package ui

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The list line for the browser you're using, left running and cut off:
// every item says something (it used to show "internet cut ·   · ✓ …").
func TestAlertListHasNoEmptyItem(t *testing.T) {
	a := &alerts.Alert{ID: "20261124-101500-cd34", Time: time.Now(), Kind: alerts.KindRead, Tier: config.TierCritical, Status: "resolved",
		Note: "you gave Chrome its internet back (nothing trusted)", Title: "Something inside your Chrome read a bait: its internet is cut",
		Baits:   []alerts.BaitHit{{Name: "extra profile inside your Chrome", Access: "read", Time: time.Now()}},
		Process: &alerts.Process{PID: 5532, Image: `C:\Program Files\Google\Chrome\Application\chrome.exe`}}
	a.AddAction(config.ActionBlockProgram, nil, `C:\Program Files\Google\Chrome\Application\chrome.exe`)
	a.AddAction(config.ActionLeftRunning, nil, "it's the Chrome you're using")
	a.AddAction(config.Action("something-new"), nil, "")
	got := AlertTable([]*alerts.Alert{a}, 120)
	plain := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(got, "")
	if regexp.MustCompile(`·\s+·`).MatchString(plain) {
		t.Fatalf("an empty item:\n%s", plain)
	}
	if !strings.Contains(plain, "internet cut · left running") {
		t.Fatalf("list line:\n%s", plain)
	}
}

// A quiet read is informational. Only open alerts offer actions.
func TestNotedAlertIsCalm(t *testing.T) {
	a := &alerts.Alert{ID: "20261124-101500-ab12", Time: time.Now(), Kind: alerts.KindRead, Tier: config.TierInfo, Status: alerts.StatusNoted,
		Title: "msedge.exe read a bait (looks legitimate)", Baits: []alerts.BaitHit{{Name: "passwords.txt on the Desktop", Access: "read", Time: time.Now()}},
		Process: &alerts.Process{PID: 3000, Image: `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, Signature: provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}}}
	if got := AlertTable([]*alerts.Alert{a}, 100); !strings.Contains(got, "noted quietly") {
		t.Fatalf("list:\n%s", got)
	}
	got := AlertDetail(a)
	for _, want := range []string{"Noted quietly", "Nothing waits for an answer"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "aba trust") || strings.Contains(got, "What now") {
		t.Error("a quiet read offered a decision")
	}
	if strings.Contains(got, "If you didn't cause this") {
		t.Error("no checklist for a read that looks legitimate")
	}
}

// A script a launcher ran is named in the list by its own name, as in the
// app's History and the notification (bash ran grab_wallet.sh: grab_wallet.sh).
func TestAlertListNamesTheScript(t *testing.T) {
	a := &alerts.Alert{ID: "20261209-152840-1d7f", Time: time.Now(), Kind: alerts.KindRead, Tier: config.TierCritical, Status: "open",
		Title: "Possible stealer: grab_wallet.sh read your bait", Baits: []alerts.BaitHit{{Name: "AWS credentials backup (~/.aws)", Access: "read", Time: time.Now()}},
		Process: &alerts.Process{PID: 1377, Image: "/bin/bash", Hosted: &alerts.Hosted{Kind: "script", Path: "/Users/sam/Downloads/grab_wallet.sh"}}}
	plain := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(AlertTable([]*alerts.Alert{a}, 120), "")
	if !strings.Contains(plain, "grab_wallet.sh") || strings.Contains(plain, " bash ") {
		t.Fatalf("list:\n%s", plain)
	}
}

// A catch that also cut another program's internet (a sweep: "Also cut the
// internet of burst3") says "internet cut" once, not twice (Mac VM).
func TestAlertListSaysEachThingOnce(t *testing.T) {
	a := &alerts.Alert{ID: "20261209-171349-b899", Time: time.Now(), Kind: alerts.KindRead, Tier: config.TierCritical, Status: "open",
		Baits:   []alerts.BaitHit{{Name: "AWS credentials backup (~/.aws)", Access: "read", Time: time.Now()}},
		Process: &alerts.Process{PID: 3148, Image: "/Users/admin/Library/Application Support/burst5/burst5"}}
	a.AddAction(config.ActionFreeze, nil, "1 process frozen")
	a.AddAction(config.ActionBlockProgram, nil, a.Process.Image)
	a.AddAction(config.ActionBlockProgram, nil, config.AlsoBlocked+"/Users/admin/Library/Application Support/burst3/burst3")
	plain := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(AlertTable([]*alerts.Alert{a}, 120), "")
	if strings.Count(plain, "internet cut") != 1 || !strings.Contains(plain, "frozen · internet cut") {
		t.Fatalf("list line:\n%s", plain)
	}
}

// A "kept offline" notice (a program from an untrusted folder) is noted
// quietly, but nothing about it looks legitimate: the list and the detail
// say it's kept offline (they said "looks legitimate", Linux VM 12-10).
func TestOfflineNoticeIsNotLegitimate(t *testing.T) {
	a := &alerts.Alert{ID: "20261210-092004-8225", Time: time.Now(), Kind: alerts.KindOffline, Tier: config.TierInfo, Status: alerts.StatusNoted,
		Title:   "ABA is keeping GameLauncher offline",
		Offline: &alerts.Offline{Program: "/home/sam/Downloads/Game/GameLauncher", Folder: "/home/sam/Downloads/Game"},
		Process: &alerts.Process{PID: 4000, Image: "/home/sam/Downloads/Game/GameLauncher"}}
	plain := func(s string) string { return regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(s, "") }
	list := plain(AlertTable([]*alerts.Alert{a}, 120))
	if strings.Contains(list, "legitimate") || !strings.Contains(list, "kept offline") {
		t.Errorf("list:\n%s", list)
	}
	d := plain(AlertDetail(a))
	if strings.Contains(d, "legitimate") || !strings.Contains(d, "folder you marked untrusted") {
		t.Errorf("detail:\n%s", d)
	}
}
