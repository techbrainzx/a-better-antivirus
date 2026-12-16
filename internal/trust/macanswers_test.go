package trust

import (
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The frozen popup's "It's mine" on a script, make or npm run trusts it
// for good, by the script's fingerprint, as the app does; it only let it
// go once (final Mac test: make asked and froze again after the answer).
// Never for a host whose code can't be pinned, or an unsigned program.
func TestThePopupTrustsAPinnedScriptForGood(t *testing.T) {
	apple := provenance.Result{Signed: true, Valid: true, Signer: "Software Signing"}
	script := func(img, cmd, path, sum string) *alerts.Alert {
		return &alerts.Alert{ID: "x", Baits: []alerts.BaitHit{{ID: "ssh"}}, Process: &alerts.Process{Image: img, CommandLine: cmd, Signature: apple,
			Hosted: &alerts.Hosted{Kind: hosted.KindScript, Path: path, SHA256: sum}}}
	}
	if a := script("/bin/bash", "/bin/bash /Users/admin/proj/deploy.sh", "/Users/admin/proj/deploy.sh", "e6fdc259"); !OneClick(a) {
		t.Errorf("deploy.sh: %v", ForGood(a))
	}
	if a := script("/usr/bin/make", "make peek", "/Users/admin/proj/Makefile", "5715fc9b"); !OneClick(a) {
		t.Errorf("make peek")
	}
	unchecked := script("/bin/bash", "/bin/bash /Users/admin/proj/deploy.sh", "/Users/admin/proj/deploy.sh", "")
	unchecked.Process.Hosted.Unchecked = true
	if !OneClick(unchecked) {
		t.Errorf("its fingerprint expected a moment after the alert")
	}
	// (Windows knows bash as bash.exe: its piped case is in
	// TestThePopupsOneClickForAScriptHostOnWindows.)
	piped := &alerts.Alert{ID: "y", Baits: []alerts.BaitHit{{ID: "ssh"}}, Process: &alerts.Process{Image: "/bin/bash", CommandLine: "bash", Signature: apple}}
	if runtime.GOOS != "windows" && OneClick(piped) {
		t.Errorf("code from its input")
	}
	unsigned := script("/bin/bash", "/bin/bash /Users/admin/proj/deploy.sh", "/Users/admin/proj/deploy.sh", "e6fdc259")
	unsigned.Process.Signature = provenance.Result{}
	if OneClick(unsigned) {
		t.Errorf("unsigned")
	}
}

// "It's mine" on one of VS Code's helpers covers its other helpers (same
// maker, same baits), not the rest of the disk.
func TestAnAppHelpersRuleCoversItsOtherHelpers(t *testing.T) {
	const app = "/Users/admin/Applications/Visual Studio Code.app"
	helper := app + "/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"
	a := &alerts.Alert{ID: "x", Baits: []alerts.BaitHit{{ID: "ssh"}}, Process: &alerts.Process{Image: helper,
		Signature: provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation (UBF8T346G9)"}}}
	r, why := Rule(a)
	if why != "" || r.Path != app+"/Contents/Frameworks/**" || r.Signer == "" || len(r.Baits) != 1 {
		t.Fatalf("rule %+v, %q", r, why)
	}
	for _, p := range []string{"/Applications/Slack.app/Contents/MacOS/Slack", app + "/Contents/MacOS/Code", "/opt/x/Code Helper"} {
		if got := appHelpers(p); got != p {
			t.Errorf("%s: %s", p, got)
		}
	}
	if !strings.HasSuffix(appHelpers(app+"/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"), "/Frameworks/**") {
		t.Error("Code Helper")
	}
}
