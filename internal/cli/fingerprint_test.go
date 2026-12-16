package cli

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// "It's mine" on an unsigned program right after its alert: the service's
// fingerprint, once it's saved (waited for); else one read now, the safe
// way. A signed program or a script host needs none; nothing read then.
func TestTrustGetsTheFingerprint(t *testing.T) {
	unsigned := &alerts.Alert{ID: "x1", Process: &alerts.Process{Image: `C:\Users\bob\AppData\Local\Temp\mytool.exe`}}
	saved := *unsigned
	sp := *unsigned.Process
	sp.SHA256 = "aa11"
	saved.Process = &sp
	loads := 0
	load := func(id string) (*alerts.Alert, error) {
		loads++
		if loads < 3 {
			return unsigned, nil // not saved yet
		}
		return &saved, nil
	}
	read := func(string) string { t.Fatal("read though the service's fingerprint came"); return "" }
	if got := fingerprinted(unsigned, load, read, 3*time.Second); got.Process.SHA256 != "aa11" {
		t.Fatalf("waited for the service: %+v", got.Process)
	}
	// Never saved: read here.
	never := func(string) (*alerts.Alert, error) { return unsigned, nil }
	start := time.Now()
	got := fingerprinted(unsigned, never, func(string) string { return "bb22" }, 300*time.Millisecond)
	if got.Process.SHA256 != "bb22" || unsigned.Process.SHA256 != "" || time.Since(start) > 2*time.Second {
		t.Fatalf("read here: %+v (the original changed: %q)", got.Process, unsigned.Process.SHA256)
	}
	// Nothing needed.
	noRead := func(string) string { t.Fatal("read for a program that needs no fingerprint"); return "" }
	host := ""
	for _, h := range []string{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "/usr/bin/python3", "/bin/bash", "/usr/bin/osascript"} {
		if classify.ScriptHost(h) {
			host = h
			break
		}
	}
	for _, a := range []*alerts.Alert{
		{ID: "s", Process: &alerts.Process{Image: `C:\Program Files\X\x.exe`, Signature: provenance.Result{Signed: true, Valid: true, Signer: "X"}}},
		{ID: "p", Process: &alerts.Process{Image: host}},
		{ID: "h", Process: &alerts.Process{Image: `C:\x.exe`, SHA256: "cc"}},
	} {
		if got := fingerprinted(a, never, noRead, time.Second); got != a {
			t.Errorf("%s: changed", a.ID)
		}
	}
}
