package trust

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func alert(image string, sig provenance.Result, cmd string, baits ...string) *alerts.Alert {
	a := &alerts.Alert{ID: "a1", Process: &alerts.Process{Image: image, Signature: sig, CommandLine: cmd, SHA256: "ABCDEF0123456789"}}
	for _, b := range baits {
		a.Baits = append(a.Baits, alerts.BaitHit{ID: b})
	}
	return a
}

var signed = provenance.Result{Signed: true, Valid: true, Signer: "Anomaly Innovations, Inc."}

func TestSignedAppTrustedForWhatItRead(t *testing.T) {
	a := alert(`C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe`, signed, "", "aws", "aws")
	r, why := Rule(a)
	if why != "" || r.Signer != signed.Signer || r.Path != `C:\Users\bob\AppData\Local\Discord\app-*\Discord.exe` ||
		len(r.Baits) != 1 || r.Baits[0] != "aws" || r.SHA256 != "" {
		t.Fatalf("rule=%+v why=%q", r, why)
	}
	if !OneClick(a) {
		t.Fatal("signed app: one click")
	}
}

func TestUnsignedPinnedToFile(t *testing.T) {
	a := alert(`C:\Users\bob\Downloads\mytool.exe`, provenance.Result{}, "", "discord")
	r, why := Rule(a)
	if why != "" || r.SHA256 != "abcdef0123456789" || r.Path != a.Process.Image || r.Signer != "" {
		t.Fatalf("rule=%+v why=%q", r, why)
	}
	if OneClick(a) {
		t.Fatal("unsigned programs are never trusted from the frozen popup")
	}
}

func TestScriptHostPinnedToCommandLine(t *testing.T) {
	py := provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}
	a := alert(`C:\Python312\python.exe`, py, `python.exe C:\me\sync.py`, "aws")
	a.Process.Hosted = &alerts.Hosted{Kind: "script", Path: `C:\me\sync.py`, SHA256: "AB12"}
	r, why := Rule(a)
	if why != "" || r.CommandLine != `python.exe C:\me\sync.py` || r.Signer == "" || r.ScriptSHA256 != "ab12" {
		t.Fatalf("rule=%+v why=%q", r, why)
	}
	if OneClick(a) {
		t.Fatal("script hosts are never trusted from the frozen popup")
	}
	a.Process.CommandLine = ""
	if _, why := Rule(a); !strings.Contains(why, "every script") {
		t.Fatalf("no command line: why=%q", why)
	}
	m := alert(`C:\Windows\System32\mshta.exe`, provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}, `mshta.exe C:\me\a.hta`, "aws")
	if _, why := Rule(m); !strings.Contains(why, "never trusted") {
		t.Fatalf("mshta is never trusted: why=%q", why)
	}
}

func TestSweeps(t *testing.T) {
	a := alert(`C:\Program Files\Backblaze\bztransmit64.exe`, signed, "", "aws", "discord", "chrome")
	a.Verdict = classify.Verdict{Swept: []string{"aws", "chrome", "discord"}}
	r, why := Rule(a)
	if why != "" || len(r.Baits) != 0 {
		t.Fatalf("a program you say may read everything gets an all-bait rule: %+v %q", r, why)
	}
	w := alert(`C:\Windows\explorer.exe`, provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}, "", "aws", "discord", "chrome")
	w.Verdict = a.Verdict
	if _, why := Rule(w); why == "" {
		t.Fatal("a Windows program that swept baits must never be trusted permanently")
	}
}

// An unsigned program whose fingerprint the service hasn't read (held, too
// big, not yet) isn't fingerprinted here (the popup and the app call this:
// its file is the program's choice): it can't be trusted for good.
func TestRuleNeverReadsTheFile(t *testing.T) {
	a := &alerts.Alert{ID: "a2", Process: &alerts.Process{Image: `C:\Windows\System32\cmd.exe`}}
	if r, why := Rule(a); why == "" || r.SHA256 != "" {
		t.Fatalf("rule %+v, why %q: it read the file", r, why)
	}
	if OneClick(a) {
		t.Fatal("one-click trust without a fingerprint")
	}
}

// "It's mine" is worded "for good" exactly when it will be: a rule now, or
// an unsigned program whose fingerprint the service reads a moment after
// the alert (its file was read before it). One ABA couldn't read (held,
// too big) is let go once.
func TestForGood(t *testing.T) {
	img := `C:\Users\bob\AppData\Local\Temp\tool.exe`
	for name, c := range map[string]struct {
		p    alerts.Process
		want bool
	}{
		"signed":                    {alerts.Process{Image: img, Signature: provenance.Result{Signed: true, Valid: true, Signer: "X"}}, true},
		"unsigned, fingerprinted":   {alerts.Process{Image: img, SHA256: "ab"}, true},
		"unsigned, fingerprint due": {alerts.Process{Image: img}, true},
		"unsigned, held":            {alerts.Process{Image: img, Signature: provenance.Result{Error: "not checked: another program is holding it"}}, false},
		"too big":                   {alerts.Process{Image: img, Signature: provenance.Result{Unknown: true, Unchecked: provenance.UncheckedBig, Error: "not checked: too big to check before the alert"}}, false},
		"script host, no command":   {alerts.Process{Image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`}, false},
	} {
		p := c.p
		a := &alerts.Alert{ID: "f", Process: &p}
		if got := ForGood(a); got != c.want {
			_, why := Rule(a)
			t.Errorf("%s: ForGood %v (%s)", name, got, why)
		}
	}
	big := &alerts.Alert{ID: "b", Process: &alerts.Process{Image: img, Signature: provenance.Result{Unknown: true, Unchecked: provenance.UncheckedBig, Error: "not checked: too big to check before the alert"}}}
	if _, why := Rule(big); !strings.Contains(why, "too big for ABA to check before it runs") {
		t.Errorf("too big: %q", why)
	}
	// Checked after the alert and signed (shown so), or fingerprinted: still
	// let go once only (every run is judged unchecked).
	for _, p := range []alerts.Process{
		{Image: img, TooBig: true, Signature: provenance.Result{Signed: true, Valid: true, Signer: "Big Games Ltd"}},
		{Image: img, TooBig: true, SHA256: "ab"},
		{Image: img, TooBig: true},
	} {
		a := &alerts.Alert{ID: "b2", Process: &p}
		if r, why := Rule(a); why == "" || ForGood(a) {
			t.Errorf("too big, %+v: rule %+v, for good %v", p.Signature, r, ForGood(a))
		}
	}
}
