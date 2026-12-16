package classify

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A stealer that never opens a file itself has a trustworthy program do
// it: an archiver installed in Program Files, a tool of Windows', a tool
// of Defender's platform that uploads a file it's given. Such a reader of
// an app's data is judged by what started it, as macOS and Linux judge
// the whole chain. Your own files and developer logins handed to a tool by
// a program of your own, a browser, and anything started by something that
// vouches for itself stay as they were.
func TestReaderForAProgramNobodyVouchesFor(t *testing.T) {
	const (
		rar      = `C:\Program Files\WinRAR\Rar.exe`
		sevenZip = `C:\Program Files\7-Zip\7z.exe`
		compact  = `C:\Windows\System32\compact.exe`
		policy   = `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\ConfigSecurityPolicy.exe`
		docker   = `C:\Program Files\Docker\Docker\resources\bin\docker.exe`
		chrome   = `C:\Program Files\Google\Chrome\Application\chrome.exe`
		cmdExe   = `C:\Windows\System32\cmd.exe`
		explorer = `C:\Windows\explorer.exe`
		svchost  = `C:\Windows\System32\svchost.exe`
		stealer  = `C:\Users\bob\AppData\Local\Temp\x81\setup.exe`
		dl       = `C:\Users\bob\Downloads\Free Robux\Launcher.exe`
		backup   = `C:\Users\bob\Tools\mybackup.exe`
		devBuild = `C:\Users\bob\code\deploy\deploy.exe`
		trusted  = `C:\Users\bob\Tools\HomeTool.exe`
		freshZip = `C:\Program Files\7-Zip\7zg.exe` // put there minutes ago
	)
	sigs := map[string]provenance.Result{
		rar:      {Signed: true, Valid: true, Signer: "win.rar GmbH"},
		sevenZip: unsigned, freshZip: unsigned,
		compact: ms, cmdExe: ms, explorer: ms, svchost: ms, policy: ms,
		docker:  {Signed: true, Valid: true, Signer: "Docker Inc"},
		chrome:  {Signed: true, Valid: true, Signer: "Google LLC"},
		stealer: unsigned, dl: tampered, backup: unsigned, devBuild: unsigned, trusted: unsigned,
	}
	browser := Bait{ID: "chrome", Secret: SecretBrowser, Path: `C:\Users\bob\AppData\Local\Google\Chrome\User Data\Profile 23\Login Data`}
	wallet := Bait{ID: "exodus", Secret: SecretWallet, Path: `C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`}
	chat := Bait{ID: "discord", Secret: SecretChat, Path: `C:\Users\bob\AppData\Roaming\discord\Local Storage\leveldb\000005.ldb`}
	app := Bait{ID: "filezilla", Secret: SecretApp, Path: `C:\Users\bob\AppData\Roaming\FileZilla\recentservers.xml`}
	files := Bait{ID: "documents-passwords", Secret: SecretFiles, Path: `C:\Users\bob\Documents\passwords.txt`}
	dev := Bait{ID: "aws", Secret: SecretDev, Path: `C:\Users\bob\.aws\credentials`}
	edge := Bait{ID: "edge", Secret: SecretBrowser, Path: `C:\Users\bob\AppData\Local\Microsoft\Edge\User Data\Profile 31\Login Data`}

	cases := []struct {
		name  string
		chain []string // the reader, then what started it, parent first
		bait  Bait
		rules []config.IgnoreRule
		tier  config.Tier
		why   string
	}{
		// The attack's shape: frozen.
		{"WinRAR packing a browser's data for a stealer", []string{rar, stealer}, browser, nil, config.TierCritical, "rar.exe was started by setup.exe, an unsigned program in your Temp folder"},
		{"7-Zip packing Discord's login, through cmd.exe", []string{sevenZip, cmdExe, stealer}, chat, nil, config.TierCritical, "7z.exe was started by setup.exe (through cmd.exe)"},
		{"a Windows tool reading a wallet", []string{compact, dl}, wallet, nil, config.TierCritical, "a program whose signature doesn't check out in your Downloads folder"},
		{"a tool that uploads a file it's given", []string{policy, cmdExe, stealer}, app, nil, config.TierCritical, "configsecuritypolicy.exe was started by setup.exe"},
		{"a rule for another bait doesn't cover it", []string{rar, trusted}, chat, []config.IgnoreRule{{Path: trusted, Baits: []string{"chrome"}}}, config.TierCritical, "started by HomeTool.exe"},

		// Started by something that vouches for itself: as before.
		{"WinRAR from Explorer", []string{rar, explorer}, browser, nil, config.TierInfo, "installed program"},
		{"7-Zip from Explorer", []string{sevenZip, explorer}, chat, nil, config.TierWarn, "unsigned program in Program Files"},
		{"a scheduled task's archiver", []string{rar, svchost}, wallet, nil, config.TierInfo, "installed program"},
		{"a launcher you trusted", []string{rar, trusted}, browser, []config.IgnoreRule{{Path: trusted}}, config.TierInfo, "installed program"},
		{"its starter can't be told", []string{rar}, browser, nil, config.TierInfo, "installed program"},

		// Your own files and developer logins, handed to a tool by a
		// program of your own: as before.
		{"your backup tool packing Documents", []string{sevenZip, backup}, files, nil, config.TierWarn, "unsigned program in Program Files"},
		{"your build tool's docker login", []string{docker, devBuild}, dev, nil, config.TierInfo, "installed program"},

		// A copy that arrived minutes ago, started by a program nobody
		// vouches for: the installed-software rule (miss M1), whatever it read.
		{"a fresh unsigned copy in Program Files, started by the stealer", []string{freshZip, stealer}, files, nil, config.TierCritical, "it sits where installed software goes"},

		// A program ABA knows the kind of is weighed by what it touched.
		{"a browser started by an installer, importing", []string{chrome, dl}, edge, nil, config.TierInfo, "web browser"},
	}
	for _, tc := range cases {
		anc := map[uint32][]procinfo.Ancestor{}
		var all []procinfo.Ancestor
		for i, img := range tc.chain {
			if i > 0 {
				all = append(all, procinfo.Ancestor{PID: uint32(1000 + 10*i), Image: img, CreateTime: int64(100 - i)})
			}
		}
		for i := range tc.chain {
			anc[uint32(1000+10*i)] = all[min(i, len(all)):]
		}
		c := &Classifier{Env: env, Ignore: tc.rules,
			// (When each arrived, as the engine says: all installed long
			// ago but the fresh copy.)
			Born: func(p string) time.Time {
				if p == freshZip {
					return timeNow().Add(-10 * time.Minute)
				}
				return timeNow().Add(-400 * 24 * time.Hour)
			},
			UserSession: func(uint32) bool { return true },
			CommandLine: func(uint32) string { return "" },
			Ancestors:   func(pid uint32) []procinfo.Ancestor { return anc[pid] },
			Verify:      func(img string) provenance.Result { return sigs[img] },
		}
		reader := tc.chain[0]
		v := c.Final(reader, 1000, tc.bait, sigs[reader])
		if v.Tier != tc.tier || len(v.Reasons) == 0 || !strings.Contains(strings.Join(v.Reasons, " | "), tc.why) {
			t.Errorf("%s: got %s %q; want %s with %q", tc.name, v.Tier, v.Reasons, tc.tier, tc.why)
		}
		// Never before its signature is known: a browser or tool of yours
		// isn't paused for what started it.
		if pv := c.Prelim(reader, 1000, tc.bait); pv.Tier == config.TierCritical && !strings.Contains(strings.Join(pv.Reasons, " "), "user-writable") {
			t.Errorf("%s: critical before its signature was checked: %q", tc.name, pv.Reasons)
		}
	}
}
