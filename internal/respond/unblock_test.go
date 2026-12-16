package respond

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// After the program that put its code into the browser you're using was
// killed, giving the browser its internet back leaves that program's file
// cut off (it may come back from a Run key); other alerts' blocks stay.
func TestResumeAfterKillUnblocksOnlyTheBrowser(t *testing.T) {
	var undone []string
	was := unblockProgram
	unblockProgram = func(p string) error { undone = append(undone, p); return nil }
	defer func() { unblockProgram = was }()
	const chrome, ghost = `C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Users\bob\Downloads\ghost.exe`
	blocked := []config.BlockedProgram{{Path: chrome, AlertID: "a"}, {Path: ghost, AlertID: "a"}, {Path: `C:\x\other.exe`, AlertID: "b"}}
	left := unblockOnly(blocked, "a", `c:\program files\google\chrome\application\chrome.exe`, &Report{})
	if len(undone) != 1 || undone[0] != chrome {
		t.Fatalf("unblocked %v", undone)
	}
	if len(left) != 2 || left[0].Path != ghost || left[1].Path != `C:\x\other.exe` {
		t.Fatalf("left %+v", left)
	}
}

// A read by a program that had exited (Git's bash or cat, run by something
// else) blocks programs under that alert: "It's mine" gives every one of
// them its internet back, and no other alert's.
func TestItsMineLiftsAnExitedReadersBlocks(t *testing.T) {
	var undone []string
	was := unblockProgram
	unblockProgram = func(p string) error { undone = append(undone, p); return nil }
	defer func() { unblockProgram = was }()
	const bash, launcher = `C:\Program Files\Git\usr\bin\bash.exe`, `C:\Users\bob\AppData\Local\Programs\Tool\tool.exe`
	blocked := []config.BlockedProgram{{Path: bash, AlertID: "a"}, {Path: launcher, AlertID: "a"}, {Path: `C:\x\other.exe`, AlertID: "b"}}
	left := unblockWhere(blocked, "a", &Report{})
	if len(undone) != 2 || undone[0] != bash || undone[1] != launcher {
		t.Fatalf("unblocked %v", undone)
	}
	if len(left) != 1 || left[0].AlertID != "b" {
		t.Fatalf("left %+v", left)
	}
}

// A signed program that only ran someone's script (bash grab.sh, PowerShell
// with a .ps1, cat that grab.sh ran) gets its internet back when the alert
// is killed: that block cut off every copy of it. An unsigned program, one
// that ran nothing of anyone's, and the browser you use keep theirs.
func TestSharedBlockGoes(t *testing.T) {
	signed := provenance.Result{Signed: true, Valid: true, Signer: "Apple"}
	script := &alerts.Hosted{Kind: "script", Path: "/Users/sam/Downloads/grab.sh"}
	for _, c := range []struct {
		name string
		p    *alerts.Process
		keep bool
		want bool
	}{
		{"bash that ran grab.sh", &alerts.Process{Image: "/bin/bash", Signature: signed, Hosted: script}, false, true},
		{"cat that grab.sh ran", &alerts.Process{Image: "/bin/cat", Signature: signed, Hosted: &alerts.Hosted{Kind: "script", Path: script.Path, By: "/bin/bash"}}, false, true},
		{"an unsigned stealer", &alerts.Process{Image: "/Users/sam/Downloads/x", Hosted: nil}, false, false},
		{"an unsigned launcher with a script", &alerts.Process{Image: "/Users/sam/bin/node", Hosted: script}, false, false},
		{"a signed program on its own", &alerts.Process{Image: "/Applications/X.app/Contents/MacOS/X", Signature: signed}, false, false},
		{"the browser you use", &alerts.Process{Image: "/Applications/Chrome.app/Contents/MacOS/Google Chrome", Signature: signed, Hosted: script}, true, false},
		{"no program", nil, false, false},
	} {
		a := &alerts.Alert{Process: c.p}
		a.Verdict.KeepRunning = c.keep
		if got := sharedBlockGoes(a); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
