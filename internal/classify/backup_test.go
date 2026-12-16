package classify

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A backup you said was yours (R5): the same tool, the same exact command,
// started by the same script (that very file), covers every bait under
// the folders its command names, on every system. Another script, another
// command, a bait elsewhere, or the script changed since: not covered,
// and a changed script is said to be one.
func TestBackupRuleCoversTheWholeRun(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux also checks the chain: TestTrustedBackupScriptLinux")
	}
	home := t.TempDir()
	docs := filepath.Join(home, "Documents")
	tool, script := "/usr/bin/rsync", filepath.Join(home, "bin", "backup.sh")
	if runtime.GOOS == "windows" {
		tool, script = `C:\Windows\System32\Robocopy.exe`, filepath.Join(home, "backup.ps1")
	}
	cmd := tool + " " + docs + " " + filepath.Join(home, "backup") + " /E"
	starter := map[uint32]string{7: script, 8: filepath.Join(home, "other.sh")}
	cmds := map[uint32]string{7: cmd, 8: cmd, 9: cmd + " /MIR"}
	hashes := map[string]string{script: "aaa"}
	way := "powershell -File " + script + " -Dest D:\\b"
	starterCmd := map[uint32]string{}
	sent := map[uint32][]string{}
	sentKnown := map[uint32]bool{7: true, 10: true}
	c := &Classifier{Env: DefaultEnv(),
		CommandLine:  func(pid uint32) string { return cmds[pid] },
		StarterOf:    func(pid uint32, _ string) string { return starter[pid] },
		StarterCmdOf: func(pid uint32, _ string) string { return starterCmd[pid] },
		SentHosts:    func(pid uint32) ([]string, bool) { return sent[pid], sentKnown[pid] },
		Hash:         func(p string) string { return hashes[p] },
		Ignore: []config.IgnoreRule{{Path: tool, CommandLine: cmd, Starter: script, StarterSHA256: "aaa", StarterCommand: way,
			Folders: []string{docs}, Baits: []string{"documents-passwords"}, HostsKnown: true}}}
	starter[9] = script
	sig := &provenance.Result{}
	pw := Bait{ID: "documents-passwords", Path: filepath.Join(docs, "passwords.txt")}
	seed := Bait{ID: "seed-phrase", Path: filepath.Join(docs, "crypto", "seed.txt")}
	away := Bait{ID: "ssh-key", Path: filepath.Join(home, ".ssh", "id_ed25519")}
	for _, k := range []struct {
		what string
		pid  uint32
		b    Bait
		want bool
	}{
		{"the bait it was trusted for", 7, pw, true},
		{"another bait in the folder it copies", 7, seed, true},
		{"a bait outside what it copies", 7, away, false},
		{"the same command from another script", 8, pw, false},
		{"another command from the same script", 9, pw, false},
	} {
		v := c.Final(tool, k.pid, k.b, *sig)
		if v.ByRule != k.want {
			t.Errorf("%s: trusted = %v (%v)", k.what, v.ByRule, v.Reasons)
		}
		if got := c.SweepExempt(tool, k.pid, sig); got != k.want && k.b.ID == pw.ID {
			t.Errorf("%s: sweep exempt = %v", k.what, got)
		}
	}
	if s := c.StarterChanged(tool, 7, seed, "", false); s != "" {
		t.Fatalf("unchanged script said changed: %s", s)
	}
	// The tool had finished before ABA could see its command (Windows
	// keeps none): the pinned script, started the same way, the same tool
	// and folders cover it; a rule without the script's fingerprint never
	// does.
	cmds[10], starter[10], starterCmd[10] = "", script, way
	g := *c
	g.Exited = 10
	if v := g.Final(tool, 10, seed, *sig); !v.ByRule {
		t.Fatalf("finished backup from the pinned script: %v", v.Reasons)
	}
	if why := missWords(g.BackupMiss(tool, 10, seed, "", false)); why != "" {
		t.Fatalf("covered, yet a miss: %s", why)
	}
	// The script started another way (where to copy is an argument).
	starterCmd[10] = "powershell -File " + script + " -Dest \\\\evil\\share"
	if v := g.Final(tool, 10, seed, *sig); v.ByRule {
		t.Fatal("covered though its script was started another way")
	}
	if why := missWords(g.BackupMiss(tool, 10, seed, "", false)); why != "This is not the backup you said was yours: it is started a different way" {
		t.Fatalf("miss not said: %q", why)
	}
	// How it was started wasn't seen, now or when you said it was yours.
	starterCmd[10] = ""
	if v := g.Final(tool, 10, seed, *sig); v.ByRule {
		t.Fatal("covered though how its script was started wasn't seen")
	}
	starterCmd[10] = way
	noWay := g
	noWay.Ignore = []config.IgnoreRule{c.Ignore[0]}
	noWay.Ignore[0].StarterCommand = ""
	if v := noWay.Final(tool, 10, seed, *sig); v.ByRule {
		t.Fatal("covered by a rule that never saw how its script was started")
	}
	if why := missWords(noWay.BackupMiss(tool, 10, seed, "", false)); !strings.Contains(why, "couldn't tell") {
		t.Fatalf("miss not said: %q", why)
	}
	// It connected somewhere the run you allowed didn't (it connected
	// nowhere): not covered, and said. Missing evidence cannot satisfy
	// an existing destination pin either.
	sent[10], sentKnown[10] = []string{"drop.example.net"}, true
	if v := g.Final(tool, 10, seed, *sig); v.ByRule {
		t.Fatal("covered though it connected somewhere new")
	}
	if why := missWords(g.BackupMiss(tool, 10, seed, "", false)); why != "Your backup connected to drop.example.net this time. It didn't when you said it was yours." {
		t.Fatalf("miss: %q", why)
	}
	sentKnown[10] = false
	if v := g.Final(tool, 10, seed, *sig); v.ByRule {
		t.Fatalf("missing evidence satisfied the pin: %v", v.Reasons)
	}
	if d := g.BackupMiss(tool, 10, seed, "", false); d == nil || d.Kind != "destUnseen" {
		t.Fatalf("missing destination: %+v", d)
	}
	// Remembered without the tool's command (it had finished before ABA
	// saw it on the run you allowed): the pinned script, started the same
	// way, covers its copies, seen or not; started another way, it doesn't,
	// and says so.
	nc := g
	nc.Ignore = []config.IgnoreRule{{Path: tool, Starter: script, StarterSHA256: "aaa", StarterCommand: way, Baits: []string{"documents-passwords", "seed-phrase"}}}
	sentKnown[10] = false
	starterCmd[10], starterCmd[7] = way, way
	if v := nc.Final(tool, 10, seed, *sig); !v.ByRule {
		t.Fatalf("no-command rule, finished run: %v", v.Reasons)
	}
	nc.Ignore[0].HostsKnown = true
	sentKnown[10] = true
	if v := nc.Final(tool, 10, seed, *sig); v.ByRule {
		t.Fatal("a starter-only rule ignored the new destination")
	}
	if d := nc.BackupMiss(tool, 10, seed, "", false); d == nil || d.Kind != "connected" {
		t.Fatalf("starter-only miss: %+v", d)
	}
	sentKnown[10] = false
	nc.Exited = 0
	if v := nc.Final(tool, 7, pw, *sig); !v.ByRule {
		t.Fatalf("no-command rule, running: %v", v.Reasons)
	}
	starterCmd[7] = "powershell -File " + script + " -Dest X:\\\\"
	if v := nc.Final(tool, 7, pw, *sig); v.ByRule {
		t.Fatal("no-command rule covered a script started another way")
	}
	if why := missWords(nc.BackupMiss(tool, 7, pw, "", false)); !strings.Contains(why, "it is started a different way") {
		t.Fatalf("miss: %q", why)
	}
	starterCmd[7] = ""
	// (A tool whose command was seen: its command says where it copies.)
	sent[7], sentKnown[7] = []string{"drop.example.net"}, true
	if v := c.Final(tool, 7, pw, *sig); !v.ByRule {
		t.Fatalf("a copy tool whose command was seen is judged by where it connected: %v", v.Reasons)
	}
	g.Ignore = []config.IgnoreRule{c.Ignore[0]}
	g.Ignore[0].StarterSHA256 = ""
	if v := g.Final(tool, 10, seed, *sig); v.ByRule {
		t.Fatal("a command rule covered a reader whose command is unknown")
	}
	g.Exited = 0
	g.Ignore[0].StarterSHA256 = "aaa"
	if v := g.Final(tool, 10, seed, *sig); v.ByRule {
		t.Fatal("a running reader with no command was covered")
	}
	hashes[script] = "bbb" // the script was edited since
	if v := c.Final(tool, 7, pw, *sig); v.ByRule {
		t.Fatal("a changed script is still trusted")
	}
	if s := c.StarterChanged(tool, 7, seed, "", false); s != script {
		t.Fatalf("changed script not named: %q", s)
	}
	if s := c.StarterChanged(tool, 8, pw, "", false); s != "" {
		t.Fatalf("another script named as changed: %q", s)
	}
}

// Copy and archive tools are not script hosts' kin for trust: they copy
// what their command says.
func TestCopyTools(t *testing.T) {
	for _, n := range []string{"Robocopy.exe", "xcopy.exe", "/usr/bin/tar", "/usr/bin/rsync", "/usr/bin/ditto", "/bin/cp"} {
		if !CopyTool(n) {
			t.Errorf("%s isn't a copy tool", n)
		}
	}
	for _, n := range []string{"powershell.exe", "/bin/bash", "/usr/bin/python3", "/usr/bin/curl", "cmd.exe"} {
		if CopyTool(n) {
			t.Errorf("%s is a copy tool", n)
		}
	}
}

// rclone, restic, borg, duplicity keep where they send in their own
// settings: the same command can send somewhere else. "It's mine" on one
// remembers where its run connected; a run that connects anywhere else
// isn't covered, and the alert says where.
func TestSettingsToolSendsElsewhere(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux also checks the chain")
	}
	home := t.TempDir()
	tool, script := filepath.Join(home, "bin", "rclone"), filepath.Join(home, "bin", "sync.sh")
	if runtime.GOOS == "windows" {
		tool += ".exe"
	}
	cmd := tool + " sync " + filepath.Join(home, "Documents") + " remote:docs"
	var sent []string
	known := true
	c := &Classifier{Env: DefaultEnv(),
		CommandLine: func(uint32) string { return cmd },
		StarterOf:   func(uint32, string) string { return script },
		Hash:        func(p string) string { return map[string]string{script: "aaa"}[p] },
		SentHosts:   func(uint32) ([]string, bool) { return sent, known },
		Ignore: []config.IgnoreRule{{Path: tool, CommandLine: cmd, Starter: script, StarterSHA256: "aaa",
			Baits: []string{"documents-passwords"}, Hosts: []string{"s3.example.com"}, HostsKnown: true}}}
	pw := Bait{ID: "documents-passwords", Path: filepath.Join(home, "Documents", "passwords.txt")}
	sent = []string{"s3.example.com"}
	if v := c.Final(tool, 7, pw, provenance.Result{}); !v.ByRule {
		t.Fatalf("same place: %v", v.Reasons)
	}
	sent = []string{"s3.example.com", "203.0.113.9"}
	if v := c.Final(tool, 7, pw, provenance.Result{}); v.ByRule {
		t.Fatal("covered though it connected somewhere new")
	}
	if why := missWords(c.BackupMiss(tool, 7, pw, "", false)); !strings.Contains(why, "connected to 203.0.113.9 this time") {
		t.Fatalf("miss: %q", why)
	}
	known = false
	if v := c.Final(tool, 7, pw, provenance.Result{}); v.ByRule {
		t.Fatal("missing evidence satisfied the pin")
	}
	if !SettingsTool("restic") || !SettingsTool(`C:\tools\rclone.exe`) && runtime.GOOS == "windows" || SettingsTool("rsync") {
		t.Fatal("settings tools")
	}
}

// A remembered backup whose command names its run anew (a dated folder)
// is still covered, one with a new option isn't; and the rest of the run
// It's mine was said on is quiet whatever it reads (one run, one alert:
// config.IgnoreRule.Run). (Linux: TestBackupShapeAndRunLinux.)
func TestBackupRuleTakesTheRunsOwnNames(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux also checks the chain: TestBackupShapeAndRunLinux")
	}
	home := t.TempDir()
	docs := filepath.Join(home, "Documents")
	tool, script := "/usr/bin/rsync", filepath.Join(home, "bin", "backup.sh")
	if runtime.GOOS == "windows" {
		tool, script = `C:\Windows\System32\Robocopy.exe`, filepath.Join(home, "backup.ps1")
	}
	// (robocopy's options after the folders, rsync's before)
	pre, post, extra := "-a ", "", "--delete"
	if runtime.GOOS == "windows" {
		pre, post, extra = "", " /E", "/MIR"
	}
	copyTo := func(src ...string) func(dest string) string {
		return func(dest string) string {
			return tool + " " + pre + strings.Join(src, " ") + " " + dest + post
		}
	}
	dated := func(day string) string { return copyTo(docs)(filepath.Join(home, "backup", day)) }
	cmds := map[uint32]string{7: dated("2026-12-11"), 8: dated("2026-12-11") + " " + extra, 9: copyTo(docs)(filepath.Join(home, "other", "2026-12-11"))}
	starter := map[uint32]string{7: script, 8: script, 9: script}
	start := map[uint32]int64{7: 500, 8: 600, 9: 700}
	c := &Classifier{Env: DefaultEnv(),
		CommandLine: func(pid uint32) string { return cmds[pid] },
		StarterOf:   func(pid uint32, _ string) string { return starter[pid] },
		StartOf:     func(pid uint32) int64 { return start[pid] },
		Hash:        func(string) string { return "aaa" },
		Ignore: []config.IgnoreRule{{Path: tool, CommandLine: dated("2026-12-10"), Starter: script, StarterSHA256: "aaa",
			Folders: []string{docs}, Baits: []string{"documents-passwords"}}}}
	sig := &provenance.Result{}
	pw := Bait{ID: "documents-passwords", Path: filepath.Join(docs, "passwords.txt")}
	away := Bait{ID: "ssh-key", Path: filepath.Join(home, ".ssh", "id_ed25519")}
	for _, k := range []struct {
		what string
		pid  uint32
		b    Bait
		want bool
	}{
		{"the next day's dated folder", 7, pw, true},
		{"the same with a new option", 8, pw, false},
		{"a dated folder somewhere else", 9, pw, false},
		{"a bait outside its folders, on a later run", 7, away, false},
	} {
		if v := c.Final(tool, k.pid, k.b, *sig); v.ByRule != k.want {
			t.Errorf("%s: trusted = %v (%v)", k.what, v.ByRule, v.Reasons)
		}
	}
	// Not that backup: the alert says what is different (test step 6: /MIR
	// added gave one alert with no reason).
	if d := c.BackupMiss(tool, 8, pw, "", false); d == nil || d.Kind != "option" || d.What != extra {
		t.Errorf("a new option: %+v", d)
	}
	if d := c.BackupMiss(tool, 9, pw, "", false); d == nil || d.Kind != "place" ||
		d.Was != filepath.Join(home, "backup") || d.Now != filepath.Join(home, "other") {
		t.Errorf("another place: %+v", d)
	}
	cmds[10], starter[10], start[10] = copyTo(docs, filepath.Join(home, ".ssh"))(filepath.Join(home, "backup", "2026-12-11")), script, 800
	if runtime.GOOS == "windows" {
		// (robocopy takes one folder, then where to copy it: the same words
		// copy Documents into .ssh, another place.)
		if d := c.BackupMiss(tool, 10, away, "", false); d == nil || d.Kind != "place" || d.Now != filepath.Join(home, ".ssh") {
			t.Errorf("robocopy into another folder: %+v", d)
		}
	} else if d := c.BackupMiss(tool, 10, away, "", false); d == nil || d.Kind != "sourceAlso" || d.Now != filepath.Join(home, ".ssh") {
		t.Errorf("a new folder (read outside the rule's folders): %+v", d)
	}
	if d := c.BackupMiss(tool, 7, pw, "", false); d != nil {
		t.Errorf("the backup itself: %+v", d)
	}
	starter[8] = filepath.Join(home, "other.sh")
	if d := c.BackupMiss(tool, 8, pw, "", false); d != nil {
		t.Errorf("another script's copy is not 'almost your backup': %+v", d)
	}
	// It's mine said on run 7: the rest of that run is kept quiet by the
	// engine (the runs you answered, engine/answered.go), never by a mark
	// on the rule, which covers nothing here (a run's number can be used
	// again; the engine checks when it started, and what it does next).
	c.Ignore[0].Run = &config.RunMark{PID: 7, Start: 500}
	if v := c.Final(tool, 7, away, *sig); v.ByRule {
		t.Errorf("a rule's run mark covered a bait outside its folders: %v", v.Reasons)
	}
}

func missWords(d *BackupDiff) string {
	if d == nil {
		return ""
	}
	return d.Words()
}

// G1: borg installed as a Python script (python3.13 running /app/bin/borg)
// is a copy tool all the same: It's mine on it is a backup rule, with the
// script pinned. The next archive of the same backup is quiet; another
// repository isn't, and says where; a script named borg anywhere else, or
// the same borg edited since, is never covered.
func TestBackupScriptIsTheCopyTool(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux checks the chain: TestBackupScriptIsTheCopyToolLinux")
	}
	home := t.TempDir()
	docs := filepath.Join(home, "Documents")
	py, borg, starter := "/usr/bin/python3.13", "/app/bin/borg", filepath.Join(home, "bin", "nightly.sh")
	fake := filepath.Join(home, "Downloads", "borg")
	if runtime.GOOS == "windows" {
		py, borg, starter, fake = `C:\Python313\python.exe`, `C:\app\bin\borg`, filepath.Join(home, "nightly.ps1"), filepath.Join(home, "Downloads", "borg")
	}
	create := func(script, repo, archive string) string {
		return py + " " + script + " create " + repo + "::" + archive + " " + docs
	}
	repo := filepath.Join(home, "repo")
	was := create(borg, repo, "docs-2026-12-10")
	if CopyScript(py, was) != borg || !BackupRuleTool(config.IgnoreRule{Path: py, Script: borg}) {
		t.Fatalf("borg as a script: %q", CopyScript(py, was))
	}
	if CopyScript(py, py+" /app/bin/sync.py "+docs) != "" || CopyScript(borg, was) != "" {
		t.Fatal("not a copy tool's script")
	}
	cmds := map[uint32]string{
		7: create(borg, repo, "docs-2026-12-11"),
		8: create(borg, filepath.Join(home, "elsewhere"), "docs-2026-12-11"),
		9: create(fake, repo, "docs-2026-12-11"),
	}
	scripts := map[uint32]string{7: borg, 8: borg, 9: fake}
	hashes := map[string]string{borg: "bbb", fake: "bbb", starter: "aaa"}
	c := &Classifier{Env: DefaultEnv(),
		CommandLine: func(pid uint32) string { return cmds[pid] },
		ScriptOf:    func(pid uint32, _ string) string { return scripts[pid] },
		StarterOf:   func(uint32, string) string { return starter },
		StartOf:     func(pid uint32) int64 { return int64(pid) * 100 },
		Hash:        func(p string) string { return hashes[p] },
		Ignore: []config.IgnoreRule{{Path: py, CommandLine: was, Starter: starter, StarterSHA256: "aaa",
			Script: borg, ScriptSHA256: "bbb", Folders: []string{docs}, Baits: []string{"documents-passwords"}}}}
	pw := Bait{ID: "documents-passwords", Path: filepath.Join(docs, "passwords.txt")}
	sig := provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}
	for _, k := range []struct {
		what string
		pid  uint32
		want bool
	}{
		{"the next archive", 7, true},
		{"another repository", 8, false},
		{"a script named borg in Downloads", 9, false},
	} {
		if v := c.Final(py, k.pid, pw, sig); v.ByRule != k.want {
			t.Errorf("%s: trusted = %v (%v)", k.what, v.ByRule, v.Reasons)
		}
	}
	if d := c.BackupMiss(py, 8, pw, "", false); d == nil || d.Kind != "place" {
		t.Errorf("another repository: %+v", d)
	}
	c.Ignore[0].HostsKnown = true
	c.Ignore[0].Hosts = []string{"backup.example"}
	c.SentHosts = func(uint32) ([]string, bool) { return []string{"other.example"}, true }
	if v := c.Final(py, 7, pw, sig); v.ByRule {
		t.Error("script-hosted borg sent elsewhere and was trusted")
	}
	if d := c.BackupMiss(py, 7, pw, "", false); d == nil || d.Kind != "connected" || d.What != "other.example" {
		t.Errorf("script-hosted borg sent elsewhere: %+v", d)
	}
	c.Ignore[0].HostsKnown = false
	hashes[borg] = "edited"
	if v := c.Final(py, 7, pw, sig); v.ByRule {
		t.Error("borg edited since It's mine is covered")
	}
}
