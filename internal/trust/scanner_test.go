package trust

import (
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// scanPlaces: a scanner installed for everyone (signed), its maker as the
// rule names it, and a place you can write to.
func scanPlaces() (installed, signer, maker, yours string) {
	switch runtime.GOOS {
	case "darwin":
		return "/Applications/Scan.app/Contents/MacOS/scan", "Example Scan Ltd (ABCDE12345)", "(ABCDE12345)", "/Users/a/Downloads/scan"
	case "windows":
		return `C:\Program Files\Scan\scan.exe`, "Example Scan Ltd", "Example Scan Ltd", `C:\Users\a\AppData\Local\Scan\scan.exe`
	}
	// (Linux: a package's program outside the system's tool folders, only
	// root's: one the test system has.)
	return "/usr/lib/apt/apt-helper", "apt", "apt", "/home/a/.local/bin/scan"
}

func needInstalled(t *testing.T, installed string) {
	t.Helper()
	if runtime.GOOS == "linux" {
		if _, err := os.Stat(installed); err != nil {
			t.Skip("no " + installed + " here")
		}
	}
}

// scanCatch is a catch of a sweep of reads by image: what a full scan
// and a stealer's first pass both look like.
func scanCatch(image string, sig provenance.Result, sha string) *alerts.Alert {
	a := &alerts.Alert{ID: "a1", Process: &alerts.Process{Image: image, Signature: sig, SHA256: sha}}
	a.Verdict.Swept = []string{"chrome", "firefox", "telegram"}
	a.Baits = []alerts.BaitHit{{ID: "chrome-cookies", Access: "read"}, {ID: "telegram", Access: "read"}}
	return a
}

// "This is my scanner" is offered on a sweep of reads only, never when
// anything points at a stealer: it sent something, did more than read,
// was started by something ABA doesn't vouch for, someone was connected
// remotely, it's a script host or the system's file tool.
func TestScannerOfferOnlyForAScan(t *testing.T) {
	installed, signer, _, yours := scanPlaces()
	needInstalled(t, installed)
	valid := provenance.Result{Signed: true, Valid: true, Signer: signer}
	tool := "/usr/bin/python3"
	if runtime.GOOS == "windows" {
		tool = `C:\Program Files\Python313\python.exe`
	}
	cases := []struct {
		name  string
		edit  func(a *alerts.Alert)
		offer bool
	}{
		{"a scan", func(*alerts.Alert) {}, true},
		{"not a sweep", func(a *alerts.Alert) { a.Verdict.Swept = nil }, false},
		{"it sent data out", func(a *alerts.Alert) { a.Process.SentTo = []string{"api.telegram.org"} }, false},
		{"it contacted a stealer's place", func(a *alerts.Alert) { a.Verdict.Strike = &classify.StrikeMark{Place: "discord.com"} }, false},
		{"it wrote a bait", func(a *alerts.Alert) { a.Baits[1].Access = "write" }, false},
		{"started by a program nobody vouches for", func(a *alerts.Alert) { a.Verdict.Starter = &procinfo.Ancestor{PID: 9, Image: "/tmp/x"} }, false},
		{"someone connected remotely", func(a *alerts.Alert) { a.Verdict.Remote = &classify.RemoteMark{Tool: "AnyDesk"} }, false},
		{"a trick", func(a *alerts.Alert) { a.Verdict.Evasion = true }, false},
		{"a script host", func(a *alerts.Alert) { a.Process.Image = tool }, false},
		{"your real data", func(a *alerts.Alert) { a.Verdict.RealData = &classify.RealMark{} }, false},
		{"no maker ABA can check (unsigned)", func(a *alerts.Alert) { a.Process.Signature = provenance.Result{Error: "not signed"} }, false},
		{"in a folder you can write to", func(a *alerts.Alert) { a.Process.Image = yours }, false},
	}
	if runtime.GOOS == "linux" {
		// (Ordinary file tools print what they read: never "your scanner",
		// whichever package owns them.)
		for _, p := range []string{"/usr/bin/rev", "/bin/zcat", "/usr/sbin/x", "/sbin/x"} {
			p := p
			cases = append(cases, struct {
				name  string
				edit  func(a *alerts.Alert)
				offer bool
			}{"the system's tool folder: " + p, func(a *alerts.Alert) { a.Process.Image = p }, false})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := scanCatch(installed, valid, "")
			tc.edit(a)
			if got := ScannerOffer(a); got != tc.offer {
				t.Fatalf("offered %v, want %v (%s)", got, tc.offer, scannerWhyNot(a))
			}
			if _, why, _ := ScannerRule(a); (why == "") != tc.offer {
				t.Fatalf("rule made %v, want %v (%s)", why == "", tc.offer, why)
			}
			// The terminal's "What now" offers the scanner answer exactly when
			// the app does (the 4h Mac look: it never listed it).
			a.Status, a.Kind = "open", alerts.KindRead
			listed := false
			for _, r := range alerts.NextSteps(a) {
				listed = listed || r[0] == "aba trust --scanner a1"
			}
			if listed != tc.offer {
				t.Fatalf("What now lists the scanner answer %v, want %v: %v", listed, tc.offer, alerts.NextSteps(a))
			}
		})
	}
}

// What it remembers is the program, never a name or a path alone: its
// exact path and maker (macOS: the Apple team; Windows: the exact
// publisher; Linux: the package). No maker ABA can check, or a folder you
// can write to: no rule (the fingerprint form is gone).
func TestScannerRuleRemembersTheProgram(t *testing.T) {
	installed, signer, maker, yours := scanPlaces()
	needInstalled(t, installed)
	valid := provenance.Result{Signed: true, Valid: true, Signer: signer}
	const sha = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"

	r, why, _ := ScannerRule(scanCatch(installed, valid, sha))
	if why != "" || !r.Scanner || r.Path != installed || r.Signer != maker || r.SHA256 != "" || len(r.Baits) != 0 || r.CommandLine != "" {
		t.Fatalf("signed: %+v (%s)", r, why)
	}
	for _, c := range []*alerts.Alert{scanCatch(installed, provenance.Result{Error: "not signed"}, sha), scanCatch(yours, valid, sha)} {
		if r, why, later := ScannerRule(c); why == "" || r.Scanner || r.SHA256 != "" || later {
			t.Fatalf("%s: a rule with no maker ABA can check: %+v (%s, later %v)", c.Process.Image, r, why, later)
		}
	}
	r, _, _ = ScannerRule(scanCatch(installed, valid, sha))
	if d := Describe(r, nil); !strings.Contains(d, "your scanner") || !strings.Contains(d, "only scans") || !strings.Contains(d, "connection to the internet") {
		t.Fatalf("Describe: %s", d)
	}
	// It's never the same rule as "It's mine" on the same program.
	mine := r
	mine.Scanner = false
	if r.SameProgram(mine) || r.ID() == mine.ID() {
		t.Fatal("a scanner's rule merges with another")
	}
}
