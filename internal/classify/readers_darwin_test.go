package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	textEdit     = "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit"
	macChrome    = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	chromeHelper = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
	macDiscord   = "/Applications/Discord.app/Contents/MacOS/Discord"
	macDropbox   = "/Applications/Dropbox.app/Contents/MacOS/Dropbox"
	desktopTxt   = "/Users/a/Desktop/passwords.txt"
)

// developers signs the apps in Applications by their makers' Developer
// IDs (on top of world's: Apple's for the system, ad hoc elsewhere).
func developers(t *testing.T) {
	t.Helper()
	base := view.Verify
	view.Verify = func(p string) provenance.Result {
		for app, signer := range map[string]string{
			"/Applications/Google Chrome.app/":   "Google LLC (EQHXZ8M8AV)",
			"/Applications/Discord.app/":         "Discord, Inc. (53Q6R32WPB)",
			"/Applications/Dropbox.app/":         "Dropbox, Inc. (G7HH3F8CAK)",
			"/Users/a/Applications/Discord.app/": "Discord Tools Ltd (ZZZZZ99999)", // someone else's, with "Discord" in it
			"/Applications/TextEdit.app/":        "Not Apple (ABCDE12345)",         // a look-alike with someone's Developer ID
		} {
			if strings.HasPrefix(p, app) {
				return provenance.Result{Signed: true, Valid: true, Signer: signer}
			}
		}
		return base(p)
	}
}

// What a program is for and what it touched, on macOS.
func TestDarwinReaderKinds(t *testing.T) {
	bait := func(secret, path string) Bait { return Bait{ID: "x", Secret: secret, Path: path} }
	wallet := bait(SecretWallet, "/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco")
	cases := []struct {
		name    string
		procs   map[uint32]proc // added to session()
		pid     uint32
		bait    Bait
		tier    config.Tier
		yours   bool
		unusual bool
		reason  string // in the first reason
	}{
		{name: "TextEdit opened from Finder, the password list",
			procs: map[uint32]proc{30: {parent: 1, image: textEdit, args: []string{textEdit}}},
			pid:   30, bait: bait(SecretFiles, desktopTxt), tier: config.TierInfo, yours: true,
			reason: "TextEdit opened passwords.txt (opened from Finder or the Dock): most likely you opened it yourself. That's fine"},
		{name: "TextEdit started by a program, the password list",
			procs: map[uint32]proc{30: {parent: 20, image: textEdit, args: []string{textEdit, desktopTxt}}},
			pid:   30, bait: bait(SecretFiles, desktopTxt), tier: config.TierInfo, reason: "TextEdit is a text editor"},
		{name: "TextEdit opened from Finder, a wallet",
			procs: map[uint32]proc{30: {parent: 1, image: textEdit, args: []string{textEdit}}},
			pid:   30, bait: wallet, tier: config.TierWarn, unusual: true, reason: "TextEdit opened a crypto wallet. TextEdit has no reason to"},
		{name: "TextEdit, a browser's passwords",
			procs: map[uint32]proc{30: {parent: 1, image: textEdit, args: []string{textEdit}}},
			pid:   30, bait: bait(SecretBrowser, "/Users/a/Library/Application Support/BraveSoftware/Brave-Browser/Default/Login Data"),
			tier: config.TierWarn, unusual: true, reason: "a browser's saved passwords"},
		{name: "TextEdit, your developer logins: as before",
			procs: map[uint32]proc{30: {parent: 1, image: textEdit, args: []string{textEdit}}},
			pid:   30, bait: bait(SecretDev, "/Users/a/.aws/credentials"), tier: config.TierInfo, reason: "part of macOS"},
		{name: "Chrome, the password list on the Desktop",
			procs: map[uint32]proc{40: {parent: 1, image: macChrome, args: []string{macChrome}}},
			pid:   40, bait: bait(SecretFiles, desktopTxt), tier: config.TierInfo, reason: "Chrome is a web browser"},
		{name: "Chrome, another browser's data (an import)",
			procs: map[uint32]proc{40: {parent: 1, image: macChrome, args: []string{macChrome}}},
			pid:   40, bait: bait(SecretBrowser, "/Users/a/Library/Application Support/BraveSoftware/Brave-Browser/Default/Login Data"),
			tier: config.TierInfo, reason: "another browser's data"},
		{name: "Chrome's helper, Discord's login",
			procs: map[uint32]proc{40: {parent: 1, image: macChrome, args: []string{macChrome}}, 41: {parent: 40, image: chromeHelper, args: []string{chromeHelper, "--type=utility"}}},
			pid:   41, bait: bait(SecretChat, "/Users/a/Library/Application Support/discord/Local Storage/leveldb/000005.ldb"),
			tier: config.TierWarn, unusual: true, reason: "Chrome opened a chat app's login. Chrome has no reason to"},
		{name: "Chrome, a wallet",
			procs: map[uint32]proc{40: {parent: 1, image: macChrome, args: []string{macChrome}}},
			pid:   40, bait: wallet, tier: config.TierWarn, unusual: true},
		{name: "Discord, the password list",
			procs: map[uint32]proc{50: {parent: 1, image: macDiscord, args: []string{macDiscord}}},
			pid:   50, bait: bait(SecretFiles, desktopTxt), tier: config.TierWarn, reason: "Discord is a chat app"},
		{name: "Discord, a wallet",
			procs: map[uint32]proc{50: {parent: 1, image: macDiscord, args: []string{macDiscord}}},
			pid:   50, bait: wallet, tier: config.TierWarn, unusual: true, reason: "Discord opened a crypto wallet"},
		{name: "Dropbox (a backup tool, judged by rules_darwin.go)",
			procs: map[uint32]proc{60: {parent: 1, image: macDropbox, args: []string{macDropbox}}},
			pid:   60, bait: wallet, tier: config.TierInfo, reason: "backup or sync tool"},
		{name: "a Discord look-alike signed by another developer with Discord in its name",
			procs: map[uint32]proc{72: {parent: 1, image: "/Users/a/Applications/Discord.app/Contents/MacOS/Discord", args: []string{"Discord"}}},
			pid:   72, bait: bait(SecretFiles, desktopTxt), tier: config.TierInfo, reason: "installed program"},
		{name: "a TextEdit look-alike with someone else's signature",
			procs: map[uint32]proc{70: {parent: 1, image: "/Applications/TextEdit.app/Contents/MacOS/TextEdit", args: []string{"TextEdit"}}},
			pid:   70, bait: wallet, tier: config.TierInfo, reason: "installed program"},
		{name: "an ad-hoc TextEdit in Downloads",
			procs: map[uint32]proc{71: {parent: 1, image: dl + "TextEdit.app/Contents/MacOS/TextEdit", args: []string{"TextEdit"}}},
			pid:   71, bait: bait(SecretFiles, desktopTxt), tier: config.TierCritical, reason: "no valid signature"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			procs := session()
			for k, v := range tc.procs {
				procs[k] = v
			}
			world(t, procs)
			developers(t)
			c := &Classifier{}
			img := procs[tc.pid].image
			v := c.Final(img, tc.pid, tc.bait, view.Verify(img))
			if v.Tier != tc.tier || v.Yours != tc.yours || v.Unusual != tc.unusual {
				t.Errorf("tier %s yours %v unusual %v, want %s %v %v: %q", v.Tier, v.Yours, v.Unusual, tc.tier, tc.yours, tc.unusual, v.Reasons)
			}
			if tc.reason != "" && (len(v.Reasons) == 0 || !strings.Contains(v.Reasons[0], tc.reason)) {
				t.Errorf("reason %q doesn't say %q", v.Reasons, tc.reason)
			}
		})
	}
}

// What a sweep of kinds counts: not what the program is for, and only
// once ABA knows it's the genuine one.
func TestDarwinSweepCounts(t *testing.T) {
	procs := session()
	procs[30] = proc{parent: 1, image: textEdit, args: []string{textEdit}}
	procs[40] = proc{parent: 1, image: macChrome, args: []string{macChrome}}
	world(t, procs)
	developers(t)
	c := &Classifier{}
	te, ch := view.Verify(textEdit), view.Verify(macChrome)
	for _, x := range []struct {
		image  string
		sig    *provenance.Result
		secret string
		counts bool
	}{
		{textEdit, &te, SecretFiles, false},
		{textEdit, &te, SecretDev, true},
		{textEdit, &te, SecretWallet, true},
		{macChrome, &ch, SecretFiles, false},
		{macChrome, &ch, SecretBrowser, false},
		{macChrome, &ch, SecretChat, true},
		{macChrome, nil, SecretFiles, true}, // not checked yet: nothing excused
		{macChrome, &ch, "", false},         // a bait of no kind ABA knows
	} {
		if got := c.SweepCounts(x.image, 1, x.sig, x.secret); got != x.counts {
			t.Errorf("%s, %q (signature known %v): counts %v", x.image, x.secret, x.sig != nil, got)
		}
	}
	if n := c.ReaderName(chromeHelper, 1, &ch); n != "Chrome" {
		t.Errorf("Chrome's helper is called %q", n)
	}
}

// Safari's lookups come from WebKit's network process, which isn't inside
// Safari.app: it's the browser for the honey-host and second-strike rules
// (test 2026-12-14: a honey host Safari was driven to during a Screen
// Sharing session was noted quietly). Only Apple's own, in the system.
func TestSafariNetworkProcessIsTheBrowser(t *testing.T) {
	procs := session()
	world(t, procs)
	c := &Classifier{}
	const net = "/System/Volumes/Preboot/Cryptexes/Incoming/OS/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
	apple := provenance.Result{Signed: true, Valid: true, Signer: provenance.AppleSigner}
	if !c.WebBrowser(net, 90, apple) {
		t.Error("Safari's network process isn't taken for the browser")
	}
	if c.WebBrowser("/Users/a/Library/WebKit.framework/x/com.apple.WebKit.Networking", 90, provenance.Result{Signed: true, Valid: true, Signer: "Someone (ABCDE12345)"}) {
		t.Error("a look-alike in the home folder is taken for the browser")
	}
	if c.WebBrowser(net, 90, provenance.Result{}) {
		t.Error("an unsigned copy is taken for the browser")
	}
	if c.WebBrowser("/usr/libexec/mdwrite", 90, apple) {
		t.Error("any Apple system program is taken for the browser")
	}
}

// TestRealSignersAreReaders: signers read off real apps on a Mac (codesign
// -dv, 2026-12-14) and the ones their makers publish pass their reader's
// rule; a lookalike name on another team does not.
func TestRealSignersAreReaders(t *testing.T) {
	real := map[string][]string{
		"Chrome":   {"Google LLC (EQHXZ8M8AV)"},
		"Brave":    {"Brave Software, Inc. (KL8N8XSYF4)"},
		"Firefox":  {"Mozilla Corporation (43AQ936H96)"},
		"Discord":  {"Discord, Inc. (53Q6R32WPB)"},
		"Telegram": {"TELEGRAM MESSENGER LLP (6N38VWS5BX)", "Telegram FZ-LLC (C67CF9S4VU)"},
		"Signal":   {"Signal Messenger, LLC (U68MSDN6DR)"},
		"Slack":    {"SLACK TECHNOLOGIES L.L.C. (BQR82RBBHL)", "Mac App Store app (BQR82RBBHL)"},
		"Edge":     {"Microsoft Corporation (UBF8T346G9)"},
		"Word":     {"Microsoft Corporation (UBF8T346G9)"},
		"VS Code":  {"Microsoft Corporation (UBF8T346G9)"},
		"BBEdit":   {"Bare Bones Software, Inc. (W52GZAXT98)"},
	}
	fake := map[string][]string{
		"Chrome":   {"Google LLC Tools (ZZZZZ99999)", "Evil (EQHXZ8M8AV) Ltd (ZZZZZ99999)"},
		"Discord":  {"Discord, Inc. Tools (ZZZZZ99999)"},
		"Telegram": {"Telegram FZ-LLC Ltd (ZZZZZ99999)"},
		"Slack":    {"SLACK TECHNOLOGIES L.L.C. EXTRA (ZZZZZ99999)"},
		"BBEdit":   {"Bare Bones Software, Inc. Plus (ZZZZZ99999)"},
	}
	rule := map[string]string{}
	for _, s := range readerSpecs {
		rule[s.name] = s.signer
	}
	for name, ss := range real {
		for _, s := range ss {
			if !provenance.SignedBy(s, rule[name]) {
				t.Errorf("%s: real signer %q doesn't pass %q", name, s, rule[name])
			}
		}
	}
	for name, ss := range fake {
		for _, s := range ss {
			if provenance.SignedBy(s, rule[name]) {
				t.Errorf("%s: lookalike %q passes %q", name, s, rule[name])
			}
		}
	}
}
