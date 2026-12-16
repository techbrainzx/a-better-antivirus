package classify

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Miss M1 (docs/test-runs/2026-12-10-pc-real-malware.md): a stealer given
// administrator rights copies itself into Program Files and was only
// warned about there. Now it's judged as one in Downloads is; honest
// installed software stays as it was (see installed.go).
func TestInstalledSoftwareWindows(t *testing.T) {
	const (
		mozDir    = `C:\Program Files (x86)\Mozilla Maintenance Service`
		mozSvc    = mozDir + `\maintenanceservice.exe`
		mozUninst = mozDir + `\Uninstall.exe`
		mozDrop   = mozDir + `\explorer.exe`
		mozRandom = mozDir + `\mmsupd.exe`
		mozNamed  = mozDir + `\mmshelper.exe` // (its version information says "Mozilla Maintenance Service")
		edgeDir   = `C:\Program Files (x86)\Microsoft\Edge\Application`
		edgeExe   = edgeDir + `\msedge.exe`
		edgeDrop  = edgeDir + `\explorer.exe`
		svcDrop   = `C:\Program Files\Common Files\Services\svchost.exe`
		ownDrop   = `C:\Program Files\Microsoft Update Health\uhssvc2.exe`
		dropper   = `C:\Users\bob\Downloads\Discord_file.exe`
		explorer  = `C:\Windows\explorer.exe`
		svchost   = `C:\Windows\System32\svchost.exe`
		msiexec   = `C:\Windows\System32\msiexec.exe`
		cmdExe    = `C:\Windows\System32\cmd.exe`
		oss       = `C:\Program Files\KeePassXC-ish\tool.exe`
		game      = `C:\Program Files (x86)\OldGame\game.exe`
		gameDX    = `C:\Program Files (x86)\OldGame\DXSETUP.exe`
		backup    = `C:\Program Files\BackupTool\backup.exe`
		indexer   = `C:\Program Files\FileSearch\indexer.exe`
		syncer    = `C:\Program Files\SyncClient\sync.exe`
		portable  = `C:\Program Files\PortableApp\app.exe`
		updDir    = `C:\Program Files\Everything`
		updMain   = updDir + `\Everything.exe`
		updater   = updDir + `\Updater.exe`
		freshMSI  = `C:\Program Files\NewBackup\nb.exe`
		freshSig  = `C:\Program Files\NewSync\ns.exe`
		setup     = `C:\Users\bob\Downloads\NewSync-setup.exe`
		devBuild  = `C:\Users\bob\source\repos\tool\bin\Debug\tool.exe`
		zipDir    = `C:\Program Files\7-Zip`
		zipFM     = zipDir + `\7zFM.exe`
		zipDrop   = zipDir + `\7zupd.exe`
		unread    = `C:\Program Files\Helper\helper.exe` // (when it arrived can't be read)
	)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	old := timeNow
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = old })
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	day := 24 * time.Hour
	born := map[string]time.Time{
		mozSvc: ago(200 * day), mozUninst: ago(200 * day), mozDrop: ago(2 * time.Minute), mozRandom: ago(30 * time.Minute), mozNamed: ago(30 * time.Minute),
		edgeExe: ago(9 * day), edgeDrop: ago(time.Minute), svcDrop: ago(5 * time.Minute), ownDrop: ago(5 * time.Hour),
		oss: ago(300 * day), game: ago(3000 * day), gameDX: ago(3000 * day), backup: ago(400 * day), indexer: ago(400 * day), syncer: ago(400 * day),
		portable: ago(31 * day), updMain: ago(time.Minute), updater: ago(200 * day), freshMSI: ago(3 * time.Minute), freshSig: ago(2 * time.Minute),
		devBuild: ago(time.Minute), zipFM: ago(500 * day), zipDrop: ago(time.Hour),
	}
	mozilla := provenance.Result{Signed: true, Valid: true, Signer: "Mozilla Corporation"}
	sigs := map[string]provenance.Result{
		mozSvc: mozilla, mozUninst: mozilla, edgeExe: ms, gameDX: ms, explorer: ms, svchost: ms, msiexec: ms, cmdExe: ms,
		setup: {Signed: true, Valid: true, Signer: "NewSync Ltd"},
	}
	products := map[string]string{mozSvc: "Mozilla Maintenance Service", mozNamed: "Mozilla Maintenance Service", edgeExe: "Microsoft Edge", updMain: "Everything", updater: "Everything", zipFM: "7-Zip"}
	dirs := map[string][]string{
		mozDir:                           {"maintenanceservice.exe", "Uninstall.exe", "explorer.exe", "mmsupd.exe", "mmshelper.exe", "logs"},
		edgeDir:                          {"msedge.exe", "explorer.exe"},
		`C:\Program Files (x86)\OldGame`: {"game.exe", "DXSETUP.exe"},
		updDir:                           {"Everything.exe", "Updater.exe"},
		zipDir:                           {"7zFM.exe", "7zupd.exe"}, // (what Windows lists there: 7zFM.exe came 500 days before)
	}
	registered := map[string]string{
		`C:\Program Files\NewBackup`: "NewBackup (Windows Installer)", mozDir: "Mozilla Maintenance Service",
		edgeDir: "Microsoft Edge", `C:\Program Files\BackupTool`: "BackupTool", zipDir: "7-Zip",
	}
	type step struct {
		image  string
		exited bool
	}
	cases := []struct {
		name  string
		chain []step // the reader first, then what started it, parent first
		tier  config.Tier
		why   string // the InstallMark's Why ("" = none)
		has   string
	}{
		// The stealer side.
		{"M1: explorer.exe in Mozilla's folder, started by the Downloads program", []step{{mozDrop, false}, {dropper, true}, {dropper, true}, {explorer, false}},
			config.TierCritical, "posed", "named like explorer.exe"},
		{"the same as svchost.exe in a folder of its own", []step{{svcDrop, false}, {dropper, true}, {explorer, false}}, config.TierCritical, "posed", "svchost.exe"},
		{"a random name, first run, started by the Downloads program", []step{{mozRandom, false}, {dropper, true}, {explorer, false}},
			config.TierCritical, "started", "Discord_file.exe (which has exited since), a program nobody vouches for in your Downloads folder"},
		{"the random name after a restart, from a scheduled task", []step{{mozRandom, false}, {svchost, false}}, config.TierCritical, "foreign", "Mozilla Corporation"},
		{"the same, its version information copying Mozilla's product name", []step{{mozNamed, false}, {svchost, false}}, config.TierCritical, "foreign", "Mozilla Corporation"},
		{"explorer.exe in Edge's folder", []step{{edgeDrop, false}, {mozDrop, false}}, config.TierCritical, "posed", "explorer.exe"},
		{"a random name in an unsigned product's registered folder, after a restart", []step{{zipDrop, false}, {svchost, false}}, config.TierCritical, "new", "60 minutes ago"},
		{"a folder of its own after a restart, lineage lost", []step{{ownDrop, false}, {svchost, false}}, config.TierCritical, "new", "5 hours ago"},
		{"a folder of its own, arrival can't be read", []step{{unread, false}, {explorer, false}}, config.TierCritical, "new", "ABA can't tell"},
		{"a folder of its own, started a few minutes after the drop", []step{{ownDrop, false}, {cmdExe, false}, {svchost, false}}, config.TierCritical, "new", ""},

		// The honest side: as today.
		{"open-source tool installed last year", []step{{oss, false}, {explorer, false}}, config.TierWarn, "", ""},
		{"old unsigned game", []step{{game, false}, {explorer, false}}, config.TierWarn, "", ""},
		{"backup tool from a scheduled task", []step{{backup, false}, {svchost, false}}, config.TierWarn, "", ""},
		{"file-search indexer", []step{{indexer, false}, {svchost, false}}, config.TierWarn, "", ""},
		{"sync client at sign-in", []step{{syncer, false}, {explorer, false}}, config.TierWarn, "", ""},
		{"portable app unpacked a month ago", []step{{portable, false}, {explorer, false}}, config.TierWarn, "", ""},
		{"updater replaced its own program", []step{{updMain, false}, {updater, true}, {svchost, false}}, config.TierWarn, "", ""},
		{"installed today by Windows Installer, started from the Start menu", []step{{freshMSI, false}, {explorer, false}}, config.TierWarn, "", ""},
		{"installed today by Windows Installer, started by it", []step{{freshMSI, false}, {msiexec, false}}, config.TierWarn, "", ""},
		{"installed today by a signed setup, started by it", []step{{freshSig, false}, {setup, false}}, config.TierWarn, "", ""},
		{"developer's own build (as today: critical, not this rule)", []step{{devBuild, false}, {explorer, false}}, config.TierCritical, "", "user-writable"},
	}
	for _, tc := range cases {
		var all []procinfo.Ancestor
		for i, s := range tc.chain[1:] {
			all = append(all, procinfo.Ancestor{PID: uint32(2000 + 10*i), Image: s.image, CreateTime: int64(100 - i), Exited: s.exited})
		}
		c := &Classifier{Env: env,
			CommandLine: func(uint32) string { return "" },
			Ancestors:   func(pid uint32) []procinfo.Ancestor { return all },
			Verify:      func(img string) provenance.Result { return sigs[img] },
			Product:     func(img string) string { return products[img] },
			Born:        func(p string) time.Time { return born[p] },
			Siblings:    func(dir string) []string { return dirs[dir] },
			Registered:  func(dir string) string { return registered[dir] },
		}
		reader := tc.chain[0].image
		v := c.Final(reader, 1000, Bait{ID: "chrome"}, sigs[reader])
		got := ""
		if v.Installed != nil {
			got = v.Installed.Why
		}
		if v.Tier != tc.tier || got != tc.why || tc.has != "" && !strings.Contains(v.Reasons[0], tc.has) {
			t.Errorf("%s: got %s %q mark %q; want %s %q with %q", tc.name, v.Tier, v.Reasons, got, tc.tier, tc.why, tc.has)
		}
	}
}
