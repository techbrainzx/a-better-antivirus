package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A stealer injected into (or hollowing) a small Windows program reads an
// app's data from inside it (PC test: Formbook in SysWOW64\rasdial.exe,
// AgentTesla in SysWOW64\nslookup.exe). Its very first bait is critical,
// so Balanced freezes it inside that open; the same program reading your
// own files, and every part of Windows with a reason to read, stays as it
// was.
func TestWindowsProgramWithNoBusinessInAppData(t *testing.T) {
	const I, W, C = config.TierInfo, config.TierWarn, config.TierCritical
	msWin := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	nslookup := `C:\Windows\SysWOW64\nslookup.exe`
	rasdial := `C:\Windows\SysWOW64\rasdial.exe`
	order := []string{SecretFiles, SecretDev, SecretBrowser, SecretChat, SecretWallet, SecretApp}
	cases := []struct {
		name     string
		image    string
		sig      provenance.Result
		session0 bool
		elevated bool
		tiers    []config.Tier // in order's order
	}{
		// The malware's shape: critical for every app's data, a warning as
		// before for your own files and developer logins.
		{"nslookup.exe (AgentTesla's host)", nslookup, msWin, false, false, []config.Tier{W, W, C, C, C, C}},
		{"rasdial.exe (Formbook's host)", rasdial, msWin, false, false, []config.Tier{W, W, C, C, C, C}},
		{"a System32 tool, signed Microsoft Corporation", `C:\Windows\System32\systeminfo.exe`, ms, false, false, []config.Tier{W, W, C, C, C, C}},
		// Ordinary Windows, as calm as before.
		{"the same program as a service (session 0)", nslookup, msWin, true, false, []config.Tier{I, I, I, I, I, I}},
		{"the same program run as administrator", nslookup, msWin, false, true, []config.Tier{W, W, W, W, W, W}},
		{"the preview pane", `C:\Windows\System32\prevhost.exe`, msWin, false, false, []config.Tier{I, I, I, I, I, I}},
		{"thumbnails and file properties (COM surrogate)", `C:\Windows\System32\dllhost.exe`, msWin, false, false, []config.Tier{W, W, W, W, W, W}},
		{"File Explorer (you copying your folders)", explorerExe, msWin, false, false, []config.Tier{W, W, W, W, W, W}},
		{"File History", `C:\Windows\System32\FileHistory.exe`, msWin, false, false, []config.Tier{W, W, W, W, W, W}},
		{"Windows Search", `C:\Windows\System32\SearchProtocolHost.exe`, msWin, false, false, []config.Tier{I, I, I, I, I, I}},
		{"Defender", `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe`, msWin, false, false, []config.Tier{I, I, I, I, I, I}},
		// Notepad is judged by what it's for (readers.go), as before.
		{"Notepad (Windows 10)", notepad10, msWin, false, false, []config.Tier{I, W, W, W, W, W}},
		// Only directly in System32 or SysWOW64, only Microsoft's.
		{"a Microsoft program deeper in the Windows folder", `C:\Windows\SystemApps\Some.App_cw5n1h2txyewy\App.exe`, msWin, false, false, []config.Tier{W, W, W, W, W, W}},
		{"someone else's program in System32", `C:\Windows\System32\vendortool.exe`, someoneSi, false, false, []config.Tier{W, W, W, W, W, W}},
	}
	for _, tc := range cases {
		c := &Classifier{Env: env,
			UserSession: func(uint32) bool { return !tc.session0 },
			Elevated:    func(uint32) bool { return tc.elevated }}
		for i, secret := range order {
			v := c.Final(tc.image, 100, winBaits[secret], tc.sig)
			if v.Tier != tc.tiers[i] {
				t.Errorf("%s reading %s: tier %s, want %s: %q", tc.name, secret, v.Tier, tc.tiers[i], v.Reasons)
			}
		}
	}

	// The words: plain, and saying what it opened.
	c := &Classifier{Env: env, UserSession: func(uint32) bool { return true }}
	v := c.Final(nslookup, 100, winBaits[SecretBrowser], msWin)
	if !v.Unusual || !strings.Contains(v.Reasons[0], "nslookup.exe is part of Windows, but it opened a browser's saved passwords and cookies") {
		t.Errorf("words: %+v", v)
	}
	// Before the signature is known it isn't Windows' own: judged as before.
	if v := c.Prelim(nslookup, 100, winBaits[SecretBrowser]); v.Tier == C && strings.Contains(v.Reasons[0], "part of Windows") {
		t.Errorf("prelim: %+v", v)
	}
	// Your own rule still covers it.
	c.Ignore = []config.IgnoreRule{{Path: nslookup}}
	if v := c.Final(nslookup, 100, winBaits[SecretBrowser], msWin); !v.Ignored {
		t.Errorf("your ignore rule: %+v", v)
	}
}

// You double-clicked an app's (fake) data in File Explorer and picked a
// Windows program to open it with: said, not frozen.
func TestWindowsProgramYouOpenedAppDataIn(t *testing.T) {
	msWin := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	paint := `C:\Windows\System32\mspaint.exe`
	b := winBaits[SecretBrowser]
	explorer := procinfo.Ancestor{PID: 4410, Image: explorerExe, CreateTime: 1}
	openWith := procinfo.Ancestor{PID: 71, Image: `C:\Windows\System32\OpenWith.exe`, CreateTime: 1}
	stealer := procinfo.Ancestor{PID: 66, Image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, CreateTime: 1}
	for _, tc := range []struct {
		name    string
		parents []procinfo.Ancestor
		cmdline string
		tier    config.Tier
	}{
		{"through Open with", []procinfo.Ancestor{openWith, explorer}, `"` + paint + `" "` + b.Path + `"`, config.TierWarn},
		{"straight from Explorer", []procinfo.Ancestor{explorer}, paint + ` ` + b.Path, config.TierWarn},
		{"the file on its command line, but started by PowerShell", []procinfo.Ancestor{stealer, explorer}, paint + ` ` + b.Path, config.TierCritical},
		{"started by Explorer, the file not on its command line", []procinfo.Ancestor{explorer}, paint, config.TierCritical},
	} {
		c := &Classifier{Env: env, UserSession: func(uint32) bool { return true },
			CommandLine: func(uint32) string { return tc.cmdline },
			Ancestors:   func(uint32) []procinfo.Ancestor { return tc.parents }}
		if v := c.Final(paint, 100, b, msWin); v.Tier != tc.tier {
			t.Errorf("%s: tier %s, want %s: %q", tc.name, v.Tier, tc.tier, v.Reasons)
		}
	}
}
