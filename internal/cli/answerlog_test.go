package cli

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Every answer is one line in the service's log: what, on which alert,
// from where, and exactly what was remembered (a backup: the tool, its
// command, the script and its fingerprint, the folders).
func TestAnswerLine(t *testing.T) {
	var got []string
	old, oldJSON, oldPopup := answerLog, jsonMode, popupMode
	t.Cleanup(func() { answerLog, jsonMode, popupMode = old, oldJSON, oldPopup })
	answerLog = func(l string) { got = append(got, l) }
	r := config.IgnoreRule{Path: `C:\WINDOWS\system32\Robocopy.exe`, CommandLine: `"C:\WINDOWS\system32\Robocopy.exe" C:\Users\jake\Documents C:\Temp\b /E`,
		Starter: `C:\Users\jake\backup.ps1`, StarterSHA256: "abc123", Folders: []string{`C:\Users\jake\Documents`}, Baits: []string{"keepass"}}
	for _, c := range []struct {
		json, popup bool
		route       string
	}{{false, false, "the aba command"}, {true, false, "the app"}, {true, true, "the alert's popup"}, {false, true, "the alert's popup"}} {
		jsonMode, popupMode = c.json, c.popup
		logAnswer("It's mine", "a-0bab", "Robocopy.exe", remembered(r))
		l := got[len(got)-1]
		for _, want := range []string{"It's mine on alert a-0bab (Robocopy.exe), from " + c.route, "Robocopy.exe", "backup.ps1", "abc123", `C:\Users\jake\Documents`} {
			if !strings.Contains(l, want) {
				t.Errorf("%q lacks %q", l, want)
			}
		}
	}
}

// The answer line names the alert's program as its headline does: the
// script a tool ran for (R5 step 4: "Let it run on alert …cacc
// (Robocopy.exe)" when the alert was about backup.ps1).
func TestAnswerNameIsTheScript(t *testing.T) {
	a := &alerts.Alert{Process: &alerts.Process{Image: `C:\WINDOWS\system32\Robocopy.exe`,
		Hosted: &alerts.Hosted{Kind: "script", Path: `C:\Users\jake\backup.ps1`}}}
	if got := answerName(a); got != "backup.ps1 running Robocopy.exe" {
		t.Fatalf("answerName = %q", got)
	}
	a.Process.Hosted = nil
	if got := answerName(a); got != "Robocopy.exe" {
		t.Fatalf("no script: %q", got)
	}
}
