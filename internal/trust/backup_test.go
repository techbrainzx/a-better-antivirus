package trust

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// "It's mine" on a backup a script of yours ran (R5: robocopy from a
// scheduled .ps1; tar from devlife.sh; rsync): the rule is the tool, its
// exact command, that script (that very file) and the folders the command
// names where baits were. Never refused as a script host; refused only
// when the command isn't known.
func TestItsMineOnABackup(t *testing.T) {
	home := t.TempDir()
	docs := filepath.Join(home, "Documents")
	tool, script := "/usr/bin/rsync", filepath.Join(home, "devlife.sh")
	if runtime.GOOS == "windows" {
		tool, script = `C:\WINDOWS\system32\Robocopy.exe`, filepath.Join(home, "backup.ps1")
	}
	cmd := `"` + tool + `" ` + docs + ` ` + filepath.Join(home, "backup") + ` /E /R:0`
	a := &alerts.Alert{ID: "a-0bab",
		Baits: []alerts.BaitHit{{ID: "documents-passwords", Path: filepath.Join(docs, "passwords.txt")}, {ID: "keepass", Path: filepath.Join(docs, "Passwords.kdbx")}},
		Process: &alerts.Process{Image: tool, CommandLine: cmd, Starter: script, StarterSHA256: "ABC123",
			Signature: provenance.Result{Signed: true, Valid: true, Signer: "the system"}}}
	r, why := Rule(a)
	if why != "" {
		t.Fatalf("refused: %s", why)
	}
	if r.Path != tool || r.CommandLine != cmd || r.Starter != script || r.StarterSHA256 != "ABC123" ||
		len(r.Folders) != 1 || r.Folders[0] != docs || len(r.Baits) != 2 || r.SHA256 != "" {
		t.Fatalf("rule %+v", r)
	}
	if d := Describe(r, nil); !strings.Contains(d, filepath.Base(script)) || !strings.Contains(d, docs) || !strings.Contains(d, "couldn't see how") ||
		strings.Contains(d, "exact command") || runtime.GOOS == "windows" && !strings.Contains(d, "copying to "+filepath.Join(home, "backup")) {
		t.Fatalf("Describe: %s", d)
	}
	// The run It's mine was said on is never marked on the rule: the rest
	// of it is the engine's to keep quiet (engine/answered.go).
	a.Process.PID, a.Process.CreateTime = 4242, 1337
	if r, _ := Rule(a); r.Run != nil {
		t.Fatalf("run marked on the rule: %+v", r.Run)
	}
	a.Process.PID, a.Process.CreateTime = 0, 0
	// How the script was started, and where the run connected (nowhere),
	// are remembered; a short command is shown, a long one isn't.
	way := "/bin/sh devlife.sh --nightly"
	a.Process.StarterCommandLine, a.Process.SentKnown = way, true
	r, _ = Rule(a)
	if r.StarterCommand != way || !r.HostsKnown || len(r.Hosts) != 0 {
		t.Fatalf("rule %+v", r)
	}
	if d := Describe(r, nil); !strings.Contains(d, "started with "+way) || !strings.Contains(d, "connected nowhere") {
		t.Fatalf("Describe: %s", d)
	}
	if ShortStarterCommand(r) != way {
		t.Fatal("short command not shown")
	}
	r.StarterCommand = way + strings.Repeat(" --x", 40)
	if d := Describe(r, nil); !strings.Contains(d, "started the same way") || ShortStarterCommand(r) != "" {
		t.Fatalf("long command: %s", d)
	}
	a.Process.SentTo = []string{"nas.local"}
	if r, _ := Rule(a); len(r.Hosts) != 1 || r.Hosts[0] != "nas.local" || !strings.Contains(Describe(r, nil), "connected to nas.local") {
		t.Fatalf("hosts: %+v", r)
	}
	a.Process.StarterCommandLine, a.Process.SentTo, a.Process.SentKnown = "", nil, false
	// Not known what started it: that one command, for what it read.
	a.Process.Starter, a.Process.StarterSHA256 = "", ""
	if r, why := Rule(a); why != "" || r.Starter != "" || len(r.Folders) != 0 || r.CommandLine != cmd {
		t.Fatalf("no starter: %+v %q", r, why)
	}
	// No command (it had finished before ABA saw it: R5 run 1 the slow way),
	// but its script is pinned and how the script was started was seen (a
	// scheduled task's command line): remembered without the tool's
	// command, for the baits it read.
	a.Process.CommandLine, a.Process.Starter, a.Process.StarterSHA256 = "", script, "ABC123"
	a.Process.StarterCommandLine = "powershell.exe -File " + script
	if r, why := Rule(a); why != "" || r.CommandLine != "" || r.Starter != script || r.StarterCommand != a.Process.StarterCommandLine || len(r.Baits) != 2 || len(r.Folders) != 0 {
		t.Fatalf("no command, pinned script: %+v %q", r, why)
	}
	a.Process.Starter, a.Process.StarterSHA256, a.Process.StarterCommandLine = "", "", ""
	// No command: refused, and not as a script host.
	a.Process.CommandLine = ""
	_, why = Rule(a)
	if why == "" || strings.Contains(why, "runs scripts") || !strings.Contains(why, "copies") {
		t.Fatalf("no command: %q", why)
	}
	// A real script host still is one.
	sh := &alerts.Alert{ID: "b", Baits: []alerts.BaitHit{{ID: "x"}}, Process: &alerts.Process{Image: "/bin/bash"}}
	if runtime.GOOS == "windows" {
		sh.Process.Image = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	}
	if _, why := Rule(sh); !strings.Contains(why, "runs scripts") {
		t.Fatalf("script host: %q", why)
	}
}

// A backup that went through several apps' data, its script pinned, is
// trusted over its folders on every system; without a known starter it
// isn't (except Linux's exact command in its folder).
func TestItsMineOnASweepingBackup(t *testing.T) {
	home := t.TempDir()
	docs := filepath.Join(home, "Documents")
	tool := "/usr/bin/tar"
	if runtime.GOOS == "windows" {
		tool = `C:\Windows\System32\tar.exe`
	}
	a := &alerts.Alert{ID: "c", Verdict: classify.Verdict{Swept: []string{"a", "b", "c"}},
		Baits: []alerts.BaitHit{{ID: "a", Path: filepath.Join(docs, "a.txt")}},
		Process: &alerts.Process{Image: tool, CommandLine: "tar czf /tmp/x.tgz " + docs, Dir: home,
			Starter: filepath.Join(home, "b.sh"), StarterSHA256: "ff", Signature: provenance.Result{Signed: true, Valid: true, Signer: "x"}}}
	r, why := Rule(a)
	if why != "" || r.Starter == "" || len(r.Folders) != 1 {
		t.Fatalf("pinned sweep: %+v %q", r, why)
	}
	a.Process.Starter, a.Process.StarterSHA256 = "", ""
	_, why = Rule(a)
	if classify.SweepTrustable(tool) != (why == "") {
		t.Fatalf("unpinned sweep: %q", why)
	}
}

// G1: borg installed as a Python script. It's mine on python3.13 running
// /app/bin/borg is a backup rule like any copy tool's (its command, what
// started it, the folders), with borg itself pinned as it is now; when
// borg couldn't be looked at, it's refused: trusting python for "a script
// called borg" would trust whatever that file holds next time.
func TestItsMineOnABackupScript(t *testing.T) {
	home := t.TempDir()
	docs := filepath.Join(home, "Documents")
	py, borg, starter := "/usr/bin/python3.13", "/app/bin/borg", filepath.Join(home, "nightly.sh")
	if runtime.GOOS == "windows" {
		py, borg, starter = `C:\Python313\python.exe`, `C:\app\bin\borg`, filepath.Join(home, "nightly.ps1")
	}
	cmd := py + " " + borg + " create " + filepath.Join(home, "repo") + "::docs-2026-12-10 " + docs
	a := &alerts.Alert{ID: "a-b0e9",
		Baits: []alerts.BaitHit{{ID: "documents-passwords", Path: filepath.Join(docs, "passwords.txt")}},
		Process: &alerts.Process{Image: py, CommandLine: cmd, Starter: starter, StarterSHA256: "AAA",
			Hosted:    &alerts.Hosted{Kind: "script", Path: borg, SHA256: "BBB"},
			Signature: provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}}}
	r, why := Rule(a)
	if why != "" {
		t.Fatalf("refused: %s", why)
	}
	if r.Path != py || r.CommandLine != cmd || r.Starter != starter || r.Script != borg || r.ScriptSHA256 != "bbb" ||
		len(r.Folders) != 1 || r.Folders[0] != docs || !classify.BackupRuleTool(r) {
		t.Fatalf("rule %+v", r)
	}
	a.Process.Starter, a.Process.StarterSHA256 = "", ""
	a.Process.SentKnown, a.Process.SentTo = true, []string{"backup.example"}
	if r, why := Rule(a); why != "" || !r.HostsKnown || len(r.Hosts) != 1 || r.Hosts[0] != "backup.example" {
		t.Fatalf("script-hosted borg should remember its destination: %+v %q", r, why)
	}
	a.Process.Hosted = &alerts.Hosted{Kind: "script", Path: borg}
	if _, why := Rule(a); !strings.Contains(why, "borg") || !strings.Contains(why, "this once") {
		t.Fatalf("borg not looked at: %q", why)
	}
	a.Process.Hosted = nil
	if _, why := Rule(a); !strings.Contains(why, "borg") {
		t.Fatalf("nothing known of borg: %q", why)
	}
}

func TestUserFlatpakTrust(t *testing.T) {
	id := "org.example.Backup"
	img := filepath.Join(t.TempDir(), ".local", "share", "flatpak", "app", id, "arm64", "stable", "abc", "files", "bin", "my-app")
	a := &alerts.Alert{ID: "x", Verdict: classify.Verdict{Flatpak: &classify.FlatpakMark{ID: id, File: "my-app"}, Swept: []string{"aws", "ssh"}},
		Baits:   []alerts.BaitHit{{ID: "aws"}, {ID: "ssh"}},
		Process: &alerts.Process{Image: img, SHA256: "AB12", Signature: provenance.Result{Valid: true, Signer: "pkg"}}}
	r, why := Rule(a)
	if why != "" || r.Path != img || r.SHA256 != "ab12" || len(r.Baits) != 2 || !strings.Contains(r.Note, "Flatpak "+id) || OneClick(a) {
		t.Fatalf("native Flatpak: %+v, %q", r, why)
	}
	a.Process.SHA256 = ""
	if _, why := Rule(a); why == "" {
		t.Fatal("trusted the deployment without its fingerprint")
	}
}

func TestUserFlatpakBackupPinsDeployment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux paths")
	}
	const id = "org.gnome.World.PikaBackup"
	const root = "/home/sam/.local/share/flatpak/app/" + id + "/x86_64/stable/abc/files/"
	const script = root + "bin/borg"
	const launcher = root + "bin/pika-backup"
	a := &alerts.Alert{ID: "a-pika", Verdict: classify.Verdict{Flatpak: &classify.FlatpakMark{ID: id, Via: "python3.13"}},
		Baits: []alerts.BaitHit{{ID: "documents-passwords", Path: "/home/sam/Documents/passwords.txt"}},
		Process: &alerts.Process{Image: "/usr/bin/python3.13", CommandLine: "python3.13 /app/bin/borg create /mnt/repo::docs-2026-12-10 /home/sam/Documents", Starter: launcher, StarterSHA256: "AAA",
			Hosted:    &alerts.Hosted{Kind: "script", Path: script, SHA256: "BBB"},
			Signature: provenance.Result{Signed: true, Valid: true, Signer: "pkg"}}}
	if r, why := Rule(a); why != "" || r.Script != script || r.Starter != launcher || r.ScriptSHA256 != "bbb" || r.StarterSHA256 != "AAA" {
		t.Fatalf("pins: %+v, %q", r, why)
	}
	for _, c := range []struct{ script, starter string }{
		{"/app/bin/borg", launcher}, {script, "/usr/bin/bwrap"},
		{script, strings.Replace(launcher, "/abc/", "/def/", 1)},
		{script, strings.Replace(launcher, "/sam/", "/kim/", 1)},
		{strings.Replace(script, "/bin/", "/other/", 1), launcher},
		{strings.Replace(script, id, "org.fake", 1), launcher},
	} {
		a.Process.Hosted.Path, a.Process.Starter = c.script, c.starter
		if _, why := Rule(a); why == "" {
			t.Errorf("trusted %q with %q", c.script, c.starter)
		}
	}
}

func TestBackupDestinationNeedsEvidenceBeforeApproval(t *testing.T) {
	a := &alerts.Alert{ID: "a-backup", Baits: []alerts.BaitHit{{ID: "pw", Path: "/home/sam/Documents/pw"}},
		Process: &alerts.Process{Image: "rsync", CommandLine: "rsync -a /home/sam/Documents nas:backup", Starter: "/home/sam/nightly", StarterSHA256: "abc", Signature: provenance.Result{Valid: true, Signer: "pkg"},
			Dest: &config.BackupDest{Kind: config.DestSSH}}}
	if _, why := Rule(a); why == "" || ForGood(a) {
		t.Fatalf("unresolved: %q", why)
	}
	a.Process.Dest.ID = "192.0.2.1:22"
	r, why := Rule(a)
	if why != "" || r.Dest == nil || !r.Dest.Same(*a.Process.Dest) {
		t.Fatalf("verified %+v %q", r, why)
	}
	a.Process.Dest.ID = "192.0.2.9:22"
	if r.Dest.Same(*a.Process.Dest) {
		t.Fatal("trusted a later mutation")
	}
	a.Process.Dest.Addrs = []string{"192.0.2.9:22", "192.0.2.3:22"}
	if _, why := Rule(a); why == "" {
		t.Fatal("an alert cannot supply unapproved alternate addresses")
	}
}
