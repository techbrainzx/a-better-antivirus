package notify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestPopupTextReadsCleanly(t *testing.T) {
	a := &alerts.Alert{Summary: "unsigned program running from a user-writable folder",
		Baits:   []alerts.BaitHit{{Name: "passwords.txt on the Desktop", Path: `C:\Users\you\Desktop\passwords.txt`, Access: "read"}},
		Process: &alerts.Process{PID: 4242, Image: `C:\Users\you\Downloads\FreeRobux.exe`, Parents: []procinfo.Parent{{PID: 1, Image: `C:\Windows\explorer.exe`}}}}
	a.AddAction(config.ActionFreeze, nil, "2 processes frozen")
	a.AddAction(config.ActionBlockProgram, nil, `C:\Users\you\Downloads\FreeRobux.exe`)
	got := Details(a)
	for _, want := range []string{"Program: FreeRobux.exe (pid 4242)", "Started by: explorer.exe", "It read: passwords.txt on the Desktop",
		"What ABA did:", "✓ Froze it and 1 process it started", "✓ Cut its internet"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "   ") {
		t.Errorf("column padding left in popup text:\n%s", got)
	}
	if testing.Verbose() {
		t.Log("\n" + got)
	}
}

func TestPoolClientPopupSaysTheSignedFileWasHijacked(t *testing.T) {
	a := &alerts.Alert{Kind: alerts.KindPoolClient, Summary: "it tried to mine cryptocurrency on this PC",
		Mine: &alerts.Mine{Wallet: "43iNancbmDEMOkv43M"},
		Process: &alerts.Process{PID: 6892, Image: `C:\Windows\System32\conhost.exe`,
			Signature: provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows", Catalog: true}}}
	got := Details(a)
	for _, want := range []string{"It tried to mine cryptocurrency", "The file itself is genuine: the miner is hiding inside it", "Wallet it mines for: 43iNancbmDEMOkv43M"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	// Other alerts keep their signature line as it was.
	a.Kind = ""
	if got := Details(a); strings.Contains(got, "hiding inside") {
		t.Errorf("non-miner alert mentions a hidden miner:\n%s", got)
	}
}

func TestSentence(t *testing.T) {
	for in, want := range map[string]string{"": "", "it read": "It read", "Already": "Already", "écrit": "Écrit"} {
		if got := sentence(in); got != want {
			t.Errorf("sentence(%q) = %q, want %q", in, got, want)
		}
	}
}

// The notification's PowerShell command is the same plain text every time:
// no encoded command, and what the alert says only in the environment, as
// escaped XML.
func TestToastCommandIsPlain(t *testing.T) {
	w := Words{Style: StyleStopped, Head: `ABA: "x" & <y> '; Remove-Item C:\ -Recurse`, Body: "line one\nline two $(whoami)",
		Alert: "20261206-101010-abcd", Buttons: []Button{{ButtonMalware, "It's malware"}, {ButtonDetails, "Details"}}, Stay: true, Alarm: true}
	cmd := toastCmd(toastXML(w, toastLook{Buttons: true}), "20261206-101010-abcd", holdStay)
	for _, a := range cmd.Args {
		if strings.Contains(strings.ToLower(a), "encodedcommand") || strings.Contains(a, "whoami") || strings.Contains(a, "Remove-Item") {
			t.Errorf("alert text or an encoded command on the command line: %q", cmd.Args)
		}
	}
	for _, app := range []string{powershellAppID, paths.ToastAppID} {
		sc := toastScript(app)
		if strings.Contains(sc, `"`) || strings.Count(sc, "$env:") != 3 || !strings.Contains(sc, "$x.LoadXml($env:ABA_TOAST_XML)") ||
			!strings.Contains(sc, "$g = $env:ABA_TOAST_TAG; if ($g) { $t.Tag = $g; $t.Group = 'aba' }") {
			t.Errorf("the script has a double quote (Windows' quoting would mangle it) or takes more than the toast and its tag from outside: %s", sc)
		}
		// The banner is taken down by the toast's own sender (Hide on the
		// shown toast), told by an event named after the tag that only it
		// made ($c: never one someone else made first), and only while its
		// time lasts.
		for _, part := range []string{"$n.Show($t)", `('Local\ABA-toast-' + $g), [ref]$c)`, "if ($c -and $e.WaitOne(1000 * [int]$env:ABA_TOAST_HOLD)) { try { $n.Hide($t) } catch {} }"} {
			if !strings.Contains(sc, part) {
				t.Errorf("script lacks %q: %s", part, sc)
			}
		}
		ws := withdrawScript(app)
		if strings.Contains(ws, `"`) || strings.Count(ws, "$env:") != 1 || !strings.Contains(ws, "$h.Remove($t, 'aba', $id)") ||
			!strings.Contains(ws, "@($g, ($g + '-r'), ($g + '-f'))") || !strings.Contains(ws, "$id = '"+app+"'") {
			t.Errorf("withdraw script: %s", ws)
		}
	}
	if tag := cmd.Env[len(cmd.Env)-2]; tag != "ABA_TOAST_TAG=20261206-101010-abcd" {
		t.Errorf("tag not passed: %q", tag)
	}
	if hold := cmd.Env[len(cmd.Env)-3]; hold != "ABA_TOAST_HOLD=1800" {
		t.Errorf("a reminder's sender doesn't stay half an hour: %q", hold)
	}
	if hold := toastCmd("<toast/>", "20261206-101010-abcd", holdBanner).Env; hold[len(hold)-3] != "ABA_TOAST_HOLD=360" {
		t.Errorf("a banner's sender doesn't stay 6 minutes: %q", hold[len(hold)-3])
	}
	// Only an alert's ID (and its report's) is ever a tag.
	for _, bad := range []string{"x'; Remove-Item C:\\", "DEMO", "20261206-101010-abcd-x"} {
		for _, e := range toastCmd("<toast/>", bad, holdBanner).Env {
			if strings.HasPrefix(e, "ABA_TOAST_TAG=") || strings.HasPrefix(e, "ABA_TOAST_HOLD=") {
				t.Errorf("tag %q passed on", bad)
			}
		}
	}
	if c := toastCmd("<toast/>", "20261206-101010-abcd-r", holdBanner); c.Env[len(c.Env)-2] != "ABA_TOAST_TAG=20261206-101010-abcd-r" {
		t.Errorf("report tag not passed: %q", c.Env[len(c.Env)-2])
	}
	env := cmd.Env[len(cmd.Env)-1]
	if !strings.HasPrefix(env, "ABA_TOAST_XML=<toast") || strings.ContainsAny(env, "\r\n") ||
		!strings.Contains(env, "line one line two $(whoami)") || !strings.Contains(env, "&amp; &lt;y&gt;") {
		t.Errorf("toast not passed as escaped data: %q", env)
	}
	// Who it's from is a literal in the script, one of a fixed two.
	if app := toastAppID(); app != paths.ToastAppID && app != powershellAppID {
		t.Errorf("app ID %q", app)
	}
	if script := cmd.Args[len(cmd.Args)-1]; !strings.Contains(script, "$id = '"+toastAppID()+"'") {
		t.Errorf("app ID missing: %s", script)
	}
}
