package trust

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The frozen popup's one click on Windows after the Mac's "It's mine
// lasts" fix (step 25): every script host is still let go only this once
// from the popup, as on candidate 4, whether or not its script or the code
// its command hands it is pinned by its fingerprint (the app and `aba
// trust` still trust it for good); a signed program that is no script host
// is still trusted in one click.
func TestThePopupsOneClickForAScriptHostOnWindows(t *testing.T) {
	ms := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	ps := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	py := `C:\Program Files\Python313\python.exe`
	pinned := alert(py, ms, `"`+py+`" C:\Users\bob\tools\sync.py`, "aws")
	pinned.Process.Hosted = &alerts.Hosted{Kind: hosted.KindScript, Path: `C:\Users\bob\tools\sync.py`, SHA256: "e6fdc259"}
	for name, a := range map[string]*alerts.Alert{
		"code on its command line":    alert(ps, ms, ps+` -Command "Get-Content $env:USERPROFILE\.aws\credentials"`, "aws"),
		"cmd /c":                      alert(`C:\Windows\System32\cmd.exe`, ms, `cmd.exe /c type %USERPROFILE%\.aws\credentials`, "aws"),
		"code from its input":         alert(ps, ms, ps+` -`, "aws"),
		"bash from its input":         alert(`C:\Program Files\Git\usr\bin\bash.exe`, ms, `bash.exe`, "aws"),
		"a script, not read yet":      alert(py, ms, `"`+py+`" C:\Users\bob\tools\sync.py`, "aws"),
		"rundll32":                    alert(`C:\Windows\System32\rundll32.exe`, ms, `rundll32.exe C:\Users\bob\x.dll,Run`, "aws"),
		"a script by its fingerprint": pinned,
	} {
		if OneClick(a) {
			r, why := Rule(a)
			t.Errorf("%s: trusted for good in one click (rule %+v, %q)", name, r, why)
		}
	}
	if r, why := Rule(pinned); why != "" || r.ScriptSHA256 != "e6fdc259" || !ForGood(pinned) {
		t.Errorf("the app's \"for good\" for a pinned script: %+v, %q", r, why)
	}
	if a := alert(`C:\Program Files\Foo\foo.exe`, ms, "", "aws"); !OneClick(a) {
		t.Error("a signed program: one click, as before")
	}
}
