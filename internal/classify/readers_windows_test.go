package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	notepad10   = `C:\Windows\System32\notepad.exe`
	notepad11   = `C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2410.21.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe`
	notepadPP   = `C:\Program Files\Notepad++\notepad++.exe`
	vsCodeUser  = `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`
	chromePF    = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	edgePF      = `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
	discordUser = `C:\Users\bob\AppData\Local\Discord\app-1.0.9172\Discord.exe`
	oneDrive    = `C:\Users\bob\AppData\Local\Microsoft\OneDrive\OneDrive.exe`
	backblaze   = `C:\Program Files (x86)\Backblaze\bzbui.exe`
	esetPF      = `C:\Program Files\ESET\ESET Security\ecmds.exe`
	explorerExe = `C:\Windows\explorer.exe`
	winDesktop  = `C:\Users\bob\Desktop\my passwords.txt`
)

var (
	google    = provenance.Result{Signed: true, Valid: true, Signer: "Google LLC"}
	npp       = provenance.Result{Signed: true, Valid: true, Signer: "Notepad++"}
	bzSig     = provenance.Result{Signed: true, Valid: true, Signer: "Backblaze, Inc."}
	esetSig   = provenance.Result{Signed: true, Valid: true, Signer: "ESET, spol. s r.o."}
	someoneSi = provenance.Result{Signed: true, Valid: true, Signer: "Someone Else Ltd"}
)

// winBaits are one bait of each kind, as the engine passes them (see
// engine's baitRef).
var winBaits = map[string]Bait{
	SecretFiles:   {ID: "desktop-passwords", Secret: SecretFiles, Path: winDesktop},
	SecretDev:     {ID: "aws", Secret: SecretDev, Path: `C:\Users\bob\.aws\credentials`},
	SecretBrowser: {ID: "brave", Secret: SecretBrowser, Path: `C:\Users\bob\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data`},
	SecretChat:    {ID: "telegram", Secret: SecretChat, Path: `C:\Users\bob\AppData\Roaming\Telegram Desktop\tdata\key_datas`},
	SecretWallet:  {ID: "exodus", Secret: SecretWallet, Path: `C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`},
	SecretApp:     {ID: "filezilla", Secret: SecretApp, Path: `C:\Users\bob\AppData\Roaming\FileZilla\sitemanager.xml`},
}

// Every kind of reader against every kind of bait, on Windows: what each
// was judged before (by who it is: a note for an installed program, a
// warning for one in your folders), and now.
func TestWindowsReaderKinds(t *testing.T) {
	c := &Classifier{Env: env, UserSession: func(uint32) bool { return true }}
	const I, W, C = config.TierInfo, config.TierWarn, config.TierCritical
	order := []string{SecretFiles, SecretDev, SecretBrowser, SecretChat, SecretWallet, SecretApp}
	cases := []struct {
		name    string
		image   string
		sig     provenance.Result
		tiers   []config.Tier // in order's order
		unusual []bool
		reader  string
	}{
		{"Notepad (Windows 11)", notepad11, ms, []config.Tier{I, I, W, W, W, I}, []bool{false, false, true, true, true, false}, "Notepad"},
		{"Notepad (Windows 10)", notepad10, ms, []config.Tier{I, W, W, W, W, W}, []bool{false, false, true, true, true, false}, "Notepad"},
		{"Notepad++", notepadPP, npp, []config.Tier{I, I, W, W, W, I}, []bool{false, false, true, true, true, false}, "Notepad++"},
		{"VS Code, installed for you", vsCodeUser, ms, []config.Tier{I, W, W, W, W, W}, []bool{false, false, true, true, true, false}, "VS Code"},
		{"Chrome", chromePF, google, []config.Tier{I, I, I, W, W, I}, []bool{false, false, false, true, true, false}, "Chrome"},
		{"Edge", edgePF, ms, []config.Tier{I, I, I, W, W, I}, []bool{false, false, false, true, true, false}, "Edge"},
		{"Discord", discordUser, discord, []config.Tier{W, W, W, W, W, W}, []bool{false, false, true, true, true, false}, "Discord"},
		{"OneDrive", oneDrive, ms, []config.Tier{I, I, W, W, W, W}, []bool{false, false, false, false, false, false}, "OneDrive"},
		{"Backblaze", backblaze, bzSig, []config.Tier{I, I, I, I, I, I}, []bool{false, false, false, false, false, false}, "Backblaze"},
		{"an antivirus", esetPF, esetSig, []config.Tier{I, I, I, I, I, I}, []bool{false, false, false, false, false, false}, "ESET"},
		// Not the genuine program: judged as before, whatever its name.
		{"an unsigned notepad.exe in Downloads", `C:\Users\bob\Downloads\notepad.exe`, unsigned, []config.Tier{C, C, C, C, C, C}, make([]bool, 6), ""},
		{"Microsoft's notepad.exe copied to Downloads", `C:\Users\bob\Downloads\notepad.exe`, ms, []config.Tier{W, W, W, W, W, W}, make([]bool, 6), ""},
		{"a chrome.exe signed by someone else", chromePF, someoneSi, []config.Tier{I, I, I, I, I, I}, make([]bool, 6), ""},
		{"a Discord.exe signed by someone else", discordUser, someoneSi, []config.Tier{W, W, W, W, W, W}, make([]bool, 6), ""},
		{"a program of no kind ABA knows", `C:\Program Files\Foo\foo.exe`, someoneSi, []config.Tier{I, I, I, I, I, I}, make([]bool, 6), ""},
	}
	for _, tc := range cases {
		for i, secret := range order {
			v := c.Final(tc.image, 100, winBaits[secret], tc.sig)
			if v.Tier != tc.tiers[i] || v.Unusual != tc.unusual[i] || v.Yours {
				t.Errorf("%s reading %s: tier %s unusual %v yours %v, want %s %v: %q", tc.name, secret, v.Tier, v.Unusual, v.Yours, tc.tiers[i], tc.unusual[i], v.Reasons)
			}
			if v.Tier != config.TierCritical && v.Reader != tc.reader && (tc.reader == "" || stanceOf(c.readerOf(tc.image, 100, &tc.sig).kind, secret) != asBefore) {
				t.Errorf("%s reading %s: reader %q, want %q", tc.name, secret, v.Reader, tc.reader)
			}
		}
	}
	// The words: plain, and saying why.
	v := c.Final(notepad11, 100, Bait{ID: "chrome-profile", Secret: SecretBrowser, Path: `C:\x\Login Data`}, ms)
	if !strings.Contains(v.Reasons[0], "Notepad opened a browser's saved passwords and cookies. Notepad has no reason to: this is often malware running inside a normal program") {
		t.Errorf("never: %q", v.Reasons)
	}
	v = c.Final(edgePF, 100, winBaits[SecretFiles], ms)
	if !strings.Contains(v.Reasons[0], "Edge reads what's there a minute after it starts") {
		t.Errorf("Edge on the Desktop (issue #35): %q", v.Reasons)
	}
	v = c.Final(chromePF, 100, winBaits[SecretBrowser], google)
	if !strings.Contains(v.Reasons[0], "bring over your passwords and bookmarks") {
		t.Errorf("an import: %q", v.Reasons)
	}
	// The real app and its own data stays the owner logic's.
	own := Bait{ID: "discord", Secret: SecretChat, Path: `C:\x`, OwnerExes: []string{"discord.exe"}, OwnerSigner: "Discord",
		OwnerDirs: []string{`C:\Users\bob\AppData\Local\Discord`}}
	if v := c.Final(discordUser, 100, own, discord); !v.DecoyOwner || v.Unusual {
		t.Errorf("Discord and its own decoy: %+v", v)
	}
	// Before the signature is known, nothing is excused (Prelim).
	if v := c.Prelim(notepad11, 100, winBaits[SecretWallet]); v.Unusual || v.Reader != "" {
		t.Errorf("prelim: %+v", v)
	}
}

// "What happens if I open my own bait?": you double-click it in File
// Explorer, it opens in Notepad, and the alert says so.
func TestWindowsOpenedByYou(t *testing.T) {
	vscodeUser := `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`
	explorer := procinfo.Ancestor{PID: 4410, Image: explorerExe, CreateTime: 1}
	stealer := procinfo.Ancestor{PID: 66, Image: `C:\Users\bob\Downloads\game.exe`, CreateTime: 1}
	stub := procinfo.Ancestor{PID: 70, Image: notepad10, CreateTime: 1, Exited: true}
	openWith := procinfo.Ancestor{PID: 71, Image: `C:\Windows\System32\OpenWith.exe`, CreateTime: 1}
	cases := []struct {
		name    string
		image   string
		sig     provenance.Result
		cmdline string
		parents []procinfo.Ancestor
		secret  string
		tier    config.Tier
		yours   bool
		reason  string
	}{
		{"Notepad from Explorer (unquoted, as Windows 10 starts it)", notepad10, ms, `C:\Windows\system32\NOTEPAD.EXE C:\Users\bob\Desktop\my passwords.txt`,
			[]procinfo.Ancestor{explorer}, SecretFiles, config.TierInfo, true,
			"You opened my passwords.txt in Notepad yourself (from File Explorer). That's fine: it's a fake file ABA keeps as a trap"},
		{"the Notepad app through Windows' stand-in", notepad11, ms, `"` + notepad11 + `" "C:\Users\bob\Desktop\my passwords.txt"`,
			[]procinfo.Ancestor{stub, explorer}, SecretFiles, config.TierInfo, true, "You opened my passwords.txt in Notepad yourself"},
		{"Notepad++ through Open with", notepadPP, npp, `"` + notepadPP + `" "C:\Users\bob\Desktop\my passwords.txt"`,
			[]procinfo.Ancestor{openWith, explorer}, SecretFiles, config.TierInfo, true, "in Notepad++ yourself"},
		{"a signed viewer of no kind ABA knows, in your folders", `C:\Users\bob\AppData\Local\Programs\Viewer\viewer.exe`, someoneSi,
			`viewer.exe "C:\Users\bob\Desktop\my passwords.txt"`, []procinfo.Ancestor{explorer}, SecretFiles, config.TierInfo, true, "in viewer.exe yourself"},
		{"Notepad started by a program in Downloads", notepad10, ms, `notepad.exe C:\Users\bob\Desktop\my passwords.txt`,
			[]procinfo.Ancestor{stealer, explorer}, SecretFiles, config.TierInfo, false, "Notepad is a text editor"},
		{"Notepad from Explorer, another file on its command line", notepad10, ms, `notepad.exe C:\Users\bob\Desktop\todo.txt`,
			[]procinfo.Ancestor{explorer}, SecretFiles, config.TierInfo, false, "Notepad is a text editor"},
		{"Notepad from Explorer, a wallet on its command line", notepad11, ms, `"` + notepad11 + `" C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`,
			[]procinfo.Ancestor{explorer}, SecretWallet, config.TierWarn, false,
			"it looks like you opened seed.seco yourself, in Notepad (from File Explorer): if you did, that's fine, it's one of ABA's fakes. But Notepad has no reason to open a crypto wallet"},
		{"an unsigned program from Explorer stays critical", `C:\Users\bob\Downloads\viewer.exe`, unsigned, `viewer.exe C:\Users\bob\Desktop\my passwords.txt`,
			[]procinfo.Ancestor{explorer}, SecretFiles, config.TierCritical, false, "unsigned program"},
		{"VS Code from Explorer with its debugger opened (final Windows run, line 8)", vscodeUser, ms,
			`"` + vscodeUser + `" --inspect=9229 "C:\Users\bob\Desktop\my passwords.txt"`, []procinfo.Ancestor{explorer}, SecretFiles, config.TierCritical, false,
			"Code.exe was started with --inspect=9229, which lets another program take it over and run its own code in it"},
		{"VS Code from Explorer", vscodeUser, ms, `"` + vscodeUser + `" "C:\Users\bob\Desktop\my passwords.txt"`,
			[]procinfo.Ancestor{explorer}, SecretFiles, config.TierInfo, true, "yourself (from File Explorer)"},
		{"an explorer.exe that isn't Windows' own", notepad10, ms, `notepad.exe C:\Users\bob\Desktop\my passwords.txt`,
			[]procinfo.Ancestor{{PID: 9, Image: `C:\Users\bob\AppData\Local\Temp\explorer.exe`, CreateTime: 1}}, SecretFiles, config.TierInfo, false, "Notepad is a text editor"},
	}
	for _, tc := range cases {
		c := &Classifier{Env: env, UserSession: func(uint32) bool { return true },
			CommandLine: func(uint32) string { return tc.cmdline },
			Ancestors:   func(uint32) []procinfo.Ancestor { return tc.parents }}
		b := winBaits[tc.secret]
		if tc.secret == SecretWallet {
			b.Path = `C:\Users\bob\AppData\Roaming\Exodus\exodus.wallet\seed.seco`
		}
		v := c.Final(tc.image, 100, b, tc.sig)
		if v.Tier != tc.tier || v.Yours != tc.yours || !strings.Contains(v.Reasons[0], tc.reason) {
			t.Errorf("%s: tier %s yours %v: %q", tc.name, v.Tier, v.Yours, v.Reasons)
		}
	}
}

// What counts in a sweep of kinds, and who may go through everything.
func TestWindowsSweepCountsAndExempt(t *testing.T) {
	c := &Classifier{Env: env}
	for _, x := range []struct {
		image  string
		sig    *provenance.Result
		secret string
		counts bool
	}{
		{notepad11, &ms, SecretFiles, false},
		{notepad11, &ms, SecretDev, true},
		{notepad11, &ms, SecretChat, true},
		{edgePF, &ms, SecretFiles, false},
		{edgePF, &ms, SecretBrowser, false},
		{edgePF, &ms, SecretWallet, true},
		{oneDrive, &ms, SecretDev, false},
		{oneDrive, &ms, SecretChat, true},
		{backblaze, &bzSig, SecretWallet, false},
		{notepad11, nil, SecretFiles, true}, // not checked yet
		{notepad11, &unsigned, SecretFiles, true},
		{notepad11, &ms, "", false},
	} {
		if got := c.SweepCounts(x.image, 1, x.sig, x.secret); got != x.counts {
			t.Errorf("%s, %q: counts %v", x.image, x.secret, got)
		}
	}
	for img, sig := range map[string]provenance.Result{backblaze: bzSig, esetPF: esetSig} {
		if !c.SweepExempt(img, 1, &sig) {
			t.Errorf("%s may go through everything", img)
		}
		if c.SweepExempt(img, 1, nil) {
			t.Errorf("%s: not before its signature is checked", img)
		}
	}
	for img, sig := range map[string]provenance.Result{
		oneDrive:  ms,        // a cloud drive: your folders, not apps' data
		chromePF:  google,    // a browser
		backblaze: someoneSi, // signed by someone else
		`C:\Users\bob\AppData\Local\Backblaze\bzbui.exe`: bzSig, // not where only an administrator can put it
	} {
		if c.SweepExempt(img, 1, &sig) {
			t.Errorf("%s (%s) may not go through everything", img, sig.Signer)
		}
	}
}

// The classifier side of the backup and cloud-drive rule (re-check 4: the
// engine's half had a test, this one none): only a cloud drive or a backup
// ABA knows, the genuine one, marks a read ReaderKeeps (its files are one
// unit to the budget); an editor, a browser, a look-alike never do.
func TestWindowsOnlySyncAndBackupKeep(t *testing.T) {
	c := &Classifier{Env: env, UserSession: func(uint32) bool { return true }}
	for _, x := range []struct {
		name  string
		image string
		sig   provenance.Result
		keeps bool
	}{
		{"OneDrive", oneDrive, ms, true},
		{"Backblaze", backblaze, bzSig, true},
		{"an antivirus", esetPF, esetSig, true},
		{"Notepad", notepad11, ms, false},
		{"Chrome", chromePF, google, false},
		{"Discord", discordUser, discord, false},
		{"a OneDrive.exe signed by someone else", oneDrive, someoneSi, false},
		{"an unsigned OneDrive.exe in Downloads", `C:\Users\bob\Downloads\OneDrive.exe`, unsigned, false},
	} {
		v := c.Final(x.image, 100, winBaits[SecretFiles], x.sig)
		if v.ReaderKeeps != x.keeps {
			t.Errorf("%s on your password list: ReaderKeeps %v, want %v (%q)", x.name, v.ReaderKeeps, x.keeps, v.Reasons)
		}
	}
}

// A developer debugging their own project with node --inspect is judged as
// node without the switch (the recheck of ac746a0c2, blocker 1); VS Code
// started with it is the driven app.
func TestWindowsInspectSwitchRuntimeVsApp(t *testing.T) {
	explorer := procinfo.Ancestor{PID: 4410, Image: explorerExe, CreateTime: 1}
	node := `C:\Program Files\nodejs\node.exe`
	nodeSig := provenance.Result{Signed: true, Valid: true, Signer: "OpenJS Foundation"}
	judge := func(image, cmd string, sig provenance.Result) Verdict {
		c := &Classifier{Env: env, UserSession: func(uint32) bool { return true },
			CommandLine: func(uint32) string { return cmd },
			Ancestors:   func(uint32) []procinfo.Ancestor { return []procinfo.Ancestor{explorer} }}
		return c.Final(image, 100, winBaits[SecretFiles], sig)
	}
	plain := judge(node, `"`+node+`" C:\Users\bob\proj\server.js`, nodeSig)
	debug := judge(node, `"`+node+`" --inspect=9229 C:\Users\bob\proj\server.js`, nodeSig)
	if debug.Tier != plain.Tier || debug.Tier == config.TierCritical || strings.Contains(strings.Join(debug.Reasons, " "), "take it over") {
		t.Errorf("node --inspect: %s %q, without the switch %s %q", debug.Tier, debug.Reasons, plain.Tier, plain.Reasons)
	}
	code := `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`
	if v := judge(code, `"`+code+`" --inspect=9229 "C:\Users\bob\Desktop\my passwords.txt"`, ms); v.Tier != config.TierCritical {
		t.Errorf("VS Code --inspect: %s %q", v.Tier, v.Reasons)
	}
}
