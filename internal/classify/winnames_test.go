package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
)

// Windows' lists, on every system: the lolbin rule asks what started a
// tool that reads whatever it's told (findstr, certutil, robocopy), and
// judges a host by the code it was given (PowerShell, wscript, mshta,
// rundll32). The guard it had (!ScriptHost) is false for every Windows
// lolbin, so the first half never ran there; this fails if it comes back.
func TestWindowsLolbinsAskTheirLauncher(t *testing.T) {
	payload := set("powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
		"mshta.exe", "rundll32.exe", "regsvr32.exe")
	for _, must := range []string{"findstr.exe", "certutil.exe", "robocopy.exe", "xcopy.exe", "esentutl.exe", "curl.exe", "tar.exe"} {
		if !winLolbins[must] {
			t.Fatalf("%s isn't a Windows lolbin any more: pick another example", must)
		}
	}
	for n := range winLolbins {
		img := `C:\Windows\System32\` + n
		if got := asksLauncher(img); got == payload[n] {
			t.Errorf("%s: asks its launcher first = %v, want %v", n, got, !payload[n])
		}
	}
	for n := range payload {
		if !winLolbins[n] || !hosted.Host(n) {
			t.Errorf("%s: a host judged by its payload must be a lolbin and one hosted.Find reads", n)
		}
	}
	// (The trap itself: ScriptHost, with Windows' lists, is true for
	// findstr, so "not a script host" can never stand in for this rule.)
	if !scriptHostIn(winLolbins, winRuntimes, "findstr.exe") || !asksLauncher(`C:\Windows\System32\findstr.exe`) {
		t.Error("findstr: a script host by Windows' lists, and still asks its launcher")
	}
	// Runtimes have a rule of their own (a script they run): never in the
	// lolbin list too, or that rule would never be reached.
	for n := range winRuntimes {
		if winLolbins[n] {
			t.Errorf("%s is both a runtime and a lolbin", n)
		}
	}
}
