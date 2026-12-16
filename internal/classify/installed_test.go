package classify

import (
	"strings"
	"testing"
	"time"
)

// The rule for installed software nobody vouches for (installed.go), as
// the facts each system gathers make it decide: the stealer side and the
// honest side, on every system (the Windows glue's tests only compile
// here: installed_windows_test.go).
func TestJudgeInstall(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	minutes := func(n int) time.Time { return now.Add(-time.Duration(n) * time.Minute) }
	days := func(n int) time.Time { return now.Add(-time.Duration(n) * 24 * time.Hour) }
	const mozilla = `C:\Program Files (x86)\Mozilla Maintenance Service`
	cases := []struct {
		name string
		f    installFacts
		why  string // "" = keeps the gentle treatment
		has  string // in the sentence
	}{
		// The stealer side.
		{"M1: explorer.exe dropped into Mozilla's folder", installFacts{Folder: mozilla, Posed: "explorer.exe", Born: minutes(2)}, "posed", "named like explorer.exe"},
		{"svchost.exe name, old file", installFacts{Folder: `C:\Program Files\Common`, Posed: "svchost.exe", Born: days(400)}, "posed", "svchost.exe"},
		{"random name, started by the Downloads program", installFacts{Folder: `C:\Program Files\Upd`, Starter: "Discord_file.exe", StarterWhere: "downloads", StarterExited: true, Born: minutes(2), Vouched: "registered by X"},
			"started", "Discord_file.exe (which has exited since), a program nobody vouches for in your Downloads folder"},
		{"random name in Mozilla's folder after a restart", installFacts{Folder: mozilla, Owner: "Mozilla Corporation", Born: minutes(30), Vouched: "registered by Mozilla Maintenance Service"},
			"foreign", "signed by Mozilla Corporation"},
		{"own new folder, started by a scheduled task after a restart", installFacts{Folder: `C:\Program Files\Microsoft Update Health`, Born: now.Add(-5 * time.Hour)}, "new", "5 hours ago"},
		{"first start a few minutes after the drop", installFacts{Folder: `C:\Program Files\Sync Helper`, Born: minutes(4)}, "new", "4 minutes ago"},
		{"six days old, nothing vouches", installFacts{Folder: `/opt/x`, Born: days(6)}, "new", "6 days ago"},

		// When it arrived can't be read (unreadable, gone): just now, never
		// "installed long ago" for that.
		{"arrival not known", installFacts{Folder: `C:\Program Files\Old`}, "new", "ABA can't tell"},

		// The honest side.
		{"open-source tool installed last year", installFacts{Folder: `C:\Program Files\Tool`, Born: days(300)}, "", ""},
		{"portable app unpacked by hand a month ago", installFacts{Folder: `C:\Program Files\Portable`, Born: days(31)}, "", ""},
		{"installed today, registered by its installer", installFacts{Folder: `C:\Program Files\Backup`, Born: minutes(3), Vouched: "registered by Backup (Windows Installer)"}, "", ""},
		{"installed today, started by its signed installer", installFacts{Folder: `C:\Program Files\Sync`, Born: minutes(1), Vouched: "started by setup.exe (Sync Ltd)"}, "", ""},
		{"updater replaced its own program", installFacts{Folder: `C:\Program Files\Search`, Born: minutes(1), Vouched: "an update in its own product's folder"}, "", ""},
		{"no reader of arrival times", installFacts{Folder: `C:\Program Files\Old`, Ageless: true}, "", ""},
		{"a /usr/local build from last month", installFacts{Folder: "/usr/local/bin", Born: days(30)}, "", ""},
		{"exactly the age", installFacts{Folder: "/opt/x", Born: now.Add(-installAge)}, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, why, bad := judgeInstall(c.f, now)
			if c.why == "" {
				if bad {
					t.Fatalf("lost the gentle treatment: %s (%+v)", why, m)
				}
				return
			}
			if !bad || m == nil || m.Why != c.why {
				t.Fatalf("got bad=%v mark=%+v, want why %q", bad, m, c.why)
			}
			if !strings.Contains(why, c.has) {
				t.Fatalf("sentence %q lacks %q", why, c.has)
			}
			if m.Folder != c.f.Folder {
				t.Fatalf("folder %q, want %q", m.Folder, c.f.Folder)
			}
		})
	}
}

// settleFolder: whose folder a new program is in, going by what was there
// well before it.
func TestSettleFolder(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	old, older, same := now.Add(-200*24*time.Hour), now.Add(-900*24*time.Hour), now.Add(-10*time.Minute)
	mozilla := provSigned("Mozilla Corporation")
	ms := provSigned("Microsoft Corporation")
	cases := []struct {
		name    string
		arrived time.Time
		product string
		sibs    []siblingFact
		owner   string
		own     bool
		new     bool
	}{
		{"Mozilla Maintenance Service: all Mozilla's", now, "", []siblingFact{
			{Name: "maintenanceservice.exe", Born: old, Exe: true, Valid: true, Signer: mozilla, Product: "Mozilla Maintenance Service"},
			{Name: "Uninstall.exe", Born: old, Exe: true, Valid: true, Signer: mozilla}}, mozilla, false, false},
		{"Edge's Application folder", now, "", []siblingFact{
			{Name: "msedge.exe", Born: old, Exe: true, Valid: true, Signer: ms, Product: "Microsoft Edge"},
			{Name: "msedge_proxy.exe", Born: old, Exe: true, Valid: true, Signer: ms, Product: "Microsoft Edge"},
			{Name: "msedge.dll", Born: old, Product: "Microsoft Edge"}}, ms, false, false},
		// (Its product name is its own to write: Microsoft's signature on
		// the rest of the folder says it isn't Edge's.)
		{"a fake that copies the product name", now, "Microsoft Edge", []siblingFact{
			{Name: "msedge.exe", Born: old, Exe: true, Valid: true, Signer: ms, Product: "Microsoft Edge"}}, ms, false, false},
		{"a fake that copies Mozilla's product name, in its signed folder", now, "Mozilla Maintenance Service", []siblingFact{
			{Name: "maintenanceservice.exe", Born: old, Exe: true, Valid: true, Signer: mozilla, Product: "Mozilla Maintenance Service"},
			{Name: "Uninstall.exe", Born: old, Exe: true, Valid: true, Signer: mozilla}}, mozilla, false, false},
		{"old game and the DirectX setup, installed together", now, "", []siblingFact{
			{Name: "DXSETUP.exe", Born: now.Add(-20 * time.Minute), Exe: true, Valid: true, Signer: ms, Product: "Microsoft DirectX"}}, "", false, false},
		{"old game patched a year later (its launcher unsigned)", old, "", []siblingFact{
			{Name: "launcher.exe", Born: older, Exe: true},
			{Name: "DXSETUP.exe", Born: older, Exe: true, Valid: true, Signer: ms, Product: "Microsoft DirectX"}}, "", true, false},
		{"updater replacing its own program", now, "Everything", []siblingFact{
			{Name: "Everything-updater.exe", Born: old, Exe: true, Product: "Everything"},
			{Name: "vcruntime140.dll", Born: old, Product: "Microsoft Visual Studio"}}, "", true, false},
		{"unsigned product without version information", now, "", []siblingFact{
			{Name: "helper.exe", Born: old, Exe: true}, {Name: "core.dll", Born: old}}, "", true, false},
		{"drop into 7-Zip's folder", now, "", []siblingFact{
			{Name: "7z.exe", Born: old, Exe: true, Product: "7-Zip"}, {Name: "7zFM.exe", Born: old, Exe: true, Product: "7-Zip"}, {Name: "7z.dll", Born: old, Product: "7-Zip"}}, "", false, true},
		{"new folder: nothing there before", now, "", []siblingFact{
			{Name: "helper.exe", Born: same, Exe: true}}, "", false, false},
		// When it arrived can't be read: just now, so after the rest.
		{"arrival not known", time.Time{}, "", []siblingFact{
			{Name: "x.exe", Born: old, Exe: true, Valid: true, Signer: mozilla}}, mozilla, false, false},
		{"Linux: package's folder", now, "", []siblingFact{
			{Name: "chrome", Born: old, Exe: true, Valid: true, Signer: "google-chrome-stable"},
			{Name: "chrome_crashpad_handler", Born: old, Exe: true, Valid: true, Signer: "google-chrome-stable"}}, "google-chrome-stable", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			owner, own, newcomer := settleFolder(c.arrived, c.product, c.sibs)
			if owner != c.owner || own != c.own || newcomer != c.new {
				t.Fatalf("settleFolder = %q, %v, %v; want %q, %v, %v", owner, own, newcomer, c.owner, c.own, c.new)
			}
		})
	}
}

func provSigned(s string) string { return s }

func TestKindOfWhere(t *testing.T) {
	for p, want := range map[string]string{
		`C:\Users\bob\Downloads\Discord_file.exe`:            "downloads",
		`C:\Users\bob\AppData\Local\Temp\x.exe`:              "temp",
		`C:\Users\bob\AppData\Roaming\x\x.exe`:               "appdata",
		`C:\Users\bob\Desktop\x.exe`:                         "desktop",
		`D:\games\x.exe`:                                     "",
		"/home/bob/Downloads/grab":                           "downloads",
		"/private/var/folders/xy/T/AppTranslocation/x/a.app": "temp",
	} {
		sep := byte('/')
		if strings.Contains(p, `\`) {
			sep = '\\'
		}
		if got := kindOfWhere(p, sep); got != want {
			t.Errorf("kindOfWhere(%q) = %q, want %q", p, got, want)
		}
	}
}
