package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The Linux test's case (a): tar run by the person's own devlife.sh (a
// script nobody vouches for) over their Documents. Trusted from its
// catch with that script pinned, the whole run goes through: every bait
// under Documents, at once and as a sweep. The same words from another
// script, or the script changed, still don't.
func TestTrustedBackupScriptLinux(t *testing.T) {
	backup := []string{"tar", "czf", "/tmp/devlife.tgz", "/home/u/Documents"}
	procs := session()
	procs[30] = proc{parent: 20, image: "/usr/bin/bash", args: []string{"bash", "/home/u/devlife.sh"}, cwd: "/home/u", stdin: pts, tty: 34819}
	procs[31] = proc{parent: 30, image: "/usr/bin/tar", args: backup, cwd: "/home/u", tty: 34819}
	procs[40] = proc{parent: 20, image: "/usr/bin/bash", args: []string{"bash", "/home/u/evil.sh"}, cwd: "/home/u", stdin: pts, tty: 34819}
	procs[41] = proc{parent: 40, image: "/usr/bin/tar", args: backup, cwd: "/home/u", tty: 34819}
	world(t, procs)
	hashes := map[string]string{"/home/u/devlife.sh": "aaa", "/home/u/evil.sh": "eee"}
	starter := map[uint32]string{31: "/home/u/devlife.sh", 41: "/home/u/evil.sh"}
	rule := config.IgnoreRule{Path: "/usr/bin/tar", Signer: "pkg", CommandLine: joinArgs(backup), Dir: "/home/u",
		Starter: "/home/u/devlife.sh", StarterSHA256: "aaa", Folders: []string{"/home/u/Documents"}, Baits: []string{"documents-passwords"}}
	c := &Classifier{Ignore: []config.IgnoreRule{rule},
		CommandLine: func(pid uint32) string { return joinArgs(procs[pid].args) },
		StarterOf:   func(pid uint32, _ string) string { return starter[pid] },
		Hash:        func(p string) string { return hashes[p] }}
	check := func(pid uint32, b Bait, want bool, what string) {
		t.Helper()
		traceCache = map[uint32]traced{}
		img := procs[pid].image
		sig := view.Verify(img)
		v := c.Final(img, pid, b, sig)
		if v.ByRule != want || c.SweepExempt(img, pid, &sig) != want {
			t.Errorf("%s: trusted = %v, want %v (%v)", what, v.ByRule, want, v.Reasons)
		}
	}
	pw := Bait{ID: "documents-passwords", Path: "/home/u/Documents/passwords.txt"}
	keys := Bait{ID: "keepass", Path: "/home/u/Documents/Passwords.kdbx"}
	check(31, pw, true, "the backup it was trusted for")
	check(31, keys, true, "the next bait in the same run")
	check(41, pw, false, "the same words from another script")
	hashes["/home/u/devlife.sh"] = "bbb"
	check(31, keys, false, "the script changed since")
	if s := c.StarterChanged("/usr/bin/tar", 31, keys, "pkg", true); s != "/home/u/devlife.sh" {
		t.Errorf("changed script not named: %q", s)
	}
}

// A dated archive each run is still the backup you said was yours. After
// It's mine on a run, the rest of that same run is the engine's to keep
// quiet (engine/answered.go): a mark on the rule covers nothing here.
func TestBackupShapeAndRunLinux(t *testing.T) {
	was := []string{"tar", "czf", "/mnt/backup/docs-2026-12-10.tgz", "/home/u/Documents"}
	procs := session()
	procs[30] = proc{parent: 20, image: "/usr/bin/bash", args: []string{"bash", "/home/u/devlife.sh"}, cwd: "/home/u", stdin: pts, tty: 34819}
	procs[31] = proc{parent: 30, image: "/usr/bin/tar", args: []string{"tar", "czf", "/mnt/backup/docs-2026-12-11.tgz", "/home/u/Documents"}, cwd: "/home/u", tty: 34819}
	procs[32] = proc{parent: 30, image: "/usr/bin/tar", args: []string{"tar", "czf", "/media/usb/docs-2026-12-11.tgz", "/home/u/Documents"}, cwd: "/home/u", tty: 34819}
	world(t, procs)
	starter := map[uint32]string{31: "/home/u/devlife.sh", 32: "/home/u/devlife.sh"}
	start := map[uint32]int64{31: 500, 32: 600}
	rule := config.IgnoreRule{Path: "/usr/bin/tar", Signer: "pkg", CommandLine: joinArgs(was), Dir: "/home/u",
		Starter: "/home/u/devlife.sh", StarterSHA256: "aaa", Folders: []string{"/home/u/Documents"}, Baits: []string{"documents-passwords"}}
	c := &Classifier{Ignore: []config.IgnoreRule{rule},
		CommandLine: func(pid uint32) string { return joinArgs(procs[pid].args) },
		StarterOf:   func(pid uint32, _ string) string { return starter[pid] },
		StartOf:     func(pid uint32) int64 { return start[pid] },
		Hash:        func(string) string { return "aaa" }}
	check := func(pid uint32, b Bait, want bool, what string) {
		t.Helper()
		traceCache = map[uint32]traced{}
		img := procs[pid].image
		sig := view.Verify(img)
		if v := c.Final(img, pid, b, sig); v.ByRule != want {
			t.Errorf("%s: trusted = %v, want %v (%v)", what, v.ByRule, want, v.Reasons)
		}
	}
	pw := Bait{ID: "documents-passwords", Path: "/home/u/Documents/passwords.txt"}
	ssh := Bait{ID: "ssh-key", Path: "/home/u/.ssh/id_ed25519"}
	check(31, pw, true, "the next night's dated archive")
	check(32, pw, false, "a dated archive in another place")
	check(31, ssh, false, "a bait outside its folders, on a later run")
	c.Ignore[0].Run = &config.RunMark{PID: 31, Start: 500}
	check(31, ssh, false, "a rule's run mark")
}

// G1 on Linux, through the chain: borg as a Python script run by your
// script is the backup you said was yours; another repository, a script
// called borg in Downloads, or borg edited since, is not.
func TestBackupScriptIsTheCopyToolLinux(t *testing.T) {
	create := func(script, repo string) []string {
		return []string{"python3.13", script, "create", repo + "::docs-2026-12-11", "/home/u/Documents"}
	}
	procs := session()
	procs[30] = proc{parent: 20, image: "/usr/bin/bash", args: []string{"bash", "/home/u/nightly.sh"}, cwd: "/home/u", stdin: pts, tty: 34819}
	procs[31] = proc{parent: 30, image: "/usr/bin/python3.13", args: create("/app/bin/borg", "/mnt/repo"), cwd: "/home/u", tty: 34819}
	procs[32] = proc{parent: 30, image: "/usr/bin/python3.13", args: create("/app/bin/borg", "/mnt/elsewhere"), cwd: "/home/u", tty: 34819}
	procs[33] = proc{parent: 30, image: "/usr/bin/python3.13", args: create("/home/u/Downloads/borg", "/mnt/repo"), cwd: "/home/u", tty: 34819}
	world(t, procs)
	hashes := map[string]string{"/home/u/nightly.sh": "aaa", "/app/bin/borg": "bbb", "/home/u/Downloads/borg": "bbb"}
	was := []string{"python3.13", "/app/bin/borg", "create", "/mnt/repo::docs-2026-12-10", "/home/u/Documents"}
	rule := config.IgnoreRule{Path: "/usr/bin/python3.13", Signer: "pkg", CommandLine: joinArgs(was), Dir: "/home/u",
		Starter: "/home/u/nightly.sh", StarterSHA256: "aaa", Script: "/app/bin/borg", ScriptSHA256: "bbb",
		Folders: []string{"/home/u/Documents"}, Baits: []string{"documents-passwords"}}
	c := &Classifier{Ignore: []config.IgnoreRule{rule},
		CommandLine: func(pid uint32) string { return joinArgs(procs[pid].args) },
		ScriptOf:    func(pid uint32, _ string) string { return procs[pid].args[1] },
		StarterOf:   func(uint32, string) string { return "/home/u/nightly.sh" },
		Hash:        func(p string) string { return hashes[p] }}
	pw := Bait{ID: "documents-passwords", Path: "/home/u/Documents/passwords.txt"}
	check := func(pid uint32, want bool, what string) {
		t.Helper()
		traceCache = map[uint32]traced{}
		img := procs[pid].image
		if v := c.Final(img, pid, pw, view.Verify(img)); v.ByRule != want {
			t.Errorf("%s: trusted = %v, want %v (%v)", what, v.ByRule, want, v.Reasons)
		}
	}
	check(31, true, "the next archive")
	check(32, false, "another repository")
	check(33, false, "a script called borg in Downloads")
	c.Ignore[0].HostsKnown = true
	c.Ignore[0].Hosts = []string{"backup.example"}
	c.SentHosts = func(uint32) ([]string, bool) { return []string{"other.example"}, true }
	check(31, false, "different destination")
	c.Ignore[0].HostsKnown = false
	hashes["/app/bin/borg"] = "edited"
	check(31, false, "borg edited since")
}
