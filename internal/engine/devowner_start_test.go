package engine

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// anchorApp is an installed app (a third party's signed program where only
// an administrator puts programs) for tests to start owners from.
func anchorApp(t *testing.T, cls *classify.Classifier, ops *realOps) procinfo.Ancestor {
	t.Helper()
	for _, p := range map[string][]string{
		"darwin":  {"/Applications/Fork.app/Contents/MacOS/Fork"},
		"linux":   {"/usr/share/fork/fork", "/opt/fork/fork", "/usr/lib/fork/fork"},
		"windows": {`C:\Program Files\Fork\Fork.exe`},
	}[runtime.GOOS] {
		if cls != nil && !cls.UserWritable(p) && !cls.SystemBinary(p) {
			ops.sigs[p] = provenance.Result{Valid: true, Signer: "Fork Ltd"}
			return procinfo.Ancestor{PID: 990001, Image: p, CreateTime: 9900010}
		}
	}
	t.Skip("no folder only an administrator writes to, for an installed app, here")
	return procinfo.Ancestor{}
}

// startedBy says pid was started by chain (nearest first).
func startedBy(ops *realOps, pid uint32, chain ...procinfo.Ancestor) {
	ops.mu.Lock()
	defer ops.mu.Unlock()
	if ops.parents == nil {
		ops.parents = map[uint32][]procinfo.Ancestor{}
	}
	ops.parents[pid] = chain
}

// heldAt runs reads of kinds by reader pids (each started by chain) one
// after another, gap apart, and says at which read (from 1) the stranger
// stranger or that read's reader was first frozen (0: never), and how many
// alerts were made.
func heldAt(t *testing.T, e *Engine, ops *realOps, stranger uint32, readers []uint32, kinds []string, gap time.Duration) (int, int) {
	t.Helper()
	ds := devStores(t)
	t0 := time.Now()
	for i, k := range kinds {
		st, ok := ds[k]
		if !ok {
			t.Fatalf("no %s store", k)
		}
		pid := readers[i]
		e.HandleRealRead(devRead(st, pid, ops.images[pid], t0.Add(time.Duration(i)*gap)))
		if ops.frozen(stranger) || ops.frozen(pid) {
			return i + 1, len(ops.alerts())
		}
	}
	return 0, len(ops.alerts())
}

// Re-check 4, blocker 1 (proved, E4-2): six fake "Homebrew" owners with
// empty install records, started by one stealer, read six kinds of
// developer keys with no alert, where the stealer doing the same reads was
// frozen. Now an owner's read started by a program nothing vouches for is
// that program's own read, and a stranger's helpers are its lineage: the
// stealer is held at the very read where it would be held reading the
// stores itself. Both in the real Homebrew folder (a program running as
// you can write there, receipt and all) and in any folder merely named
// .linuxbrew (no longer Homebrew's at all).
func TestOneStrangerIsOneBoundAcrossOwners(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Homebrew layouts: macOS and Linux")
	}
	home := pkgDir(t)
	brew := filepath.Join(home, "fakebrew")
	old := brewPrefixes
	brewPrefixes = append([]string{brew}, old...)
	t.Cleanup(func() { brewPrefixes = old })
	tools := []struct{ formula, name, kind string }{
		{"gnupg", "gpg", "gpg"}, {"kubernetes-cli", "kubectl", "kube"}, {"awscli", "aws", "aws"},
		{"docker", "docker", "docker"}, {"git", "git", "git"}, {"rust", "cargo", "cargo"},
	}
	var files []string
	for _, x := range tools {
		files = append(files, "fakebrew/Cellar/"+x.formula+"/1.0/bin/"+x.name, "fakebrew/Cellar/"+x.formula+"/1.0/INSTALL_RECEIPT.json",
			".cache/z/.linuxbrew/Cellar/"+x.formula+"/1.0/bin/"+x.name, ".cache/z/.linuxbrew/Cellar/"+x.formula+"/1.0/INSTALL_RECEIPT.json")
	}
	pkgTree(t, home, append(files, ".cache/z/stealer")...)
	if got := pkgOwned(filepath.Join(home, ".cache/z/.linuxbrew/Cellar/gnupg/1.0/bin/gpg"), []string{home}); got != "" {
		t.Errorf("a folder merely named .linuxbrew is Homebrew's: %s", got)
	}
	stealer := procinfo.Ancestor{PID: 7999, Image: filepath.Join(home, ".cache/z/stealer"), CreateTime: 79990}
	var kinds []string
	for _, x := range tools {
		kinds = append(kinds, x.kind)
	}
	for _, gap := range []time.Duration{10 * time.Second, 10 * time.Minute} {
		// The stealer reading the six stores itself.
		e0, ops0, _ := realLevel(t, config.RealDataStandard)
		ops0.images[stealer.PID] = stealer.Image
		self := make([]uint32, len(kinds))
		for i := range self {
			self[i] = stealer.PID
		}
		want, _ := heldAt(t, e0, ops0, stealer.PID, self, kinds, gap)
		if want == 0 {
			t.Fatalf("gap %v: the stealer reading six kinds itself was never held", gap)
		}
		for _, where := range []string{"fakebrew", ".cache/z/.linuxbrew"} {
			e, ops, _ := realLevel(t, config.RealDataStandard)
			ops.images[stealer.PID] = stealer.Image
			var readers []uint32
			for i, x := range tools {
				pid := uint32(8100 + i)
				ops.images[pid] = filepath.Join(home, where, "Cellar", x.formula, "1.0/bin", x.name)
				startedBy(ops, pid, stealer)
				readers = append(readers, pid)
			}
			got, n := heldAt(t, e, ops, stealer.PID, readers, kinds, gap)
			if got != 0 && !ops.frozen(stealer.PID) {
				t.Logf("gap %v, owners in %s: held, the stealer itself not frozen", gap, where)
			}
			if got == 0 || got > want {
				t.Errorf("gap %v, owners in %s: the stealer held at read %d (reading itself: %d); %d alerts: %s", gap, where, got, want, n, alertWords(ops.alerts()))
			}
		}
	}
}

// Rule 2b, whom an owner's read is for: a typed session, a coding agent or
// an installed app with everything between vouched for: quiet; a program
// nothing vouches for between: that program's read; nothing vouched above
// it (a job, tmux new -d): judged as any reader.
func TestOwnerReadIsItsStartersRead(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	e.mu.Lock()
	cls := e.classifierLocked("")
	e.mu.Unlock()
	app := anchorApp(t, cls, ops)
	sys := map[string]string{"windows": `C:\Windows\System32\`, "darwin": "/bin/", "linux": "/usr/bin/"}[runtime.GOOS]
	shell := procinfo.Ancestor{PID: 500, Image: sys + map[string]string{"windows": "cmd.exe"}[runtime.GOOS] + map[string]string{"darwin": "zsh", "linux": "bash"}[runtime.GOOS], CreateTime: 5000}
	stranger := procinfo.Ancestor{PID: 501, Image: realUser().Profile + "/Downloads/x/helper", CreateTime: 5010}
	launchd := procinfo.Ancestor{PID: 1, Image: map[string]string{"windows": `C:\Windows\System32\svchost.exe`, "darwin": "/sbin/launchd", "linux": "/usr/lib/systemd/systemd"}[runtime.GOOS], CreateTime: 10}
	typed := classify.Verdict{Session: shell}
	// (A job's entry: its command; the record saw the system start it.)
	e.Ops = &devOps{realOps: ops, cmd: map[uint32]string{shell.PID: shell.Image + " -c 'git pull'"}, rec: map[uint32][]procinfo.Ancestor{shell.PID: {launchd}}}
	for _, c := range []struct {
		name  string
		v     classify.Verdict
		chain []procinfo.Ancestor
		quiet bool
		by    uint32
		ask   string // (round 6: something you set up, counted under it and asked about at its limit)
	}{
		{"typed in your terminal", typed, []procinfo.Ancestor{shell}, true, 0, ""},
		{"a stranger between it and your typed shell", typed, []procinfo.Ancestor{stranger, shell}, false, stranger.PID, ""},
		{"started from an installed app", classify.Verdict{}, []procinfo.Ancestor{app}, false, 0, askApp},
		{"a stranger the app started", classify.Verdict{}, []procinfo.Ancestor{stranger, app}, false, stranger.PID, ""},
		{"a coding agent's own process", classify.Verdict{Agent: "Claude Code", Session: app}, []procinfo.Ancestor{shell, app}, true, 0, ""},
		{"a shell the system started (a scheduled job)", classify.Verdict{}, []procinfo.Ancestor{shell, launchd}, false, 0, map[string]string{"darwin": askJob, "linux": askJob}[runtime.GOOS]},
		{"a stranger started by the system", classify.Verdict{}, []procinfo.Ancestor{stranger, launchd}, false, stranger.PID, ""},
	} {
		startedBy(ops, 600, c.chain...)
		ops.images[600] = sys + "git"
		cr := e.ownerStarter(cls, c.v, 600, ops.CreateTime(600), sys+"git", provenance.Result{}, "501")
		by := uint32(0)
		if cr.by != nil {
			by = cr.by.PID
		}
		ask := ""
		if cr.ask != nil {
			ask = cr.ask.kind
		}
		if cr.quiet != c.quiet || by != c.by || ask != c.ask {
			t.Errorf("%s: quiet %v, by %d, ask %q (%s)", c.name, cr.quiet, by, ask, cr.how)
		}
	}
}

// Re-check 4's false-alarm table, the rows that were red: Homebrew's ssh at
// git push, Homebrew's az (and az account get-access-token, which Azure's
// libraries and Terraform run all the time), gcloud from Google's own
// installer (and gcloud auth print-access-token), aws configure get region.
// Started from your terminal or an app: quiet. And owners known only by a
// record still count: three kinds in one burst are judged.
func TestHonestOwnersAreQuietFromYourTerminalOrApp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Homebrew and the home SDK: macOS and Linux")
	}
	home := pkgDir(t)
	brew := filepath.Join(home, "brew")
	old := brewPrefixes
	brewPrefixes = append([]string{brew}, old...)
	t.Cleanup(func() { brewPrefixes = old })
	pkgTree(t, home, "brew/Cellar/openssh/9.9/bin/ssh", "brew/Cellar/openssh/9.9/INSTALL_RECEIPT.json",
		"brew/Cellar/python@3.12/3.12.7/bin/python3.12", "brew/Cellar/python@3.12/3.12.7/INSTALL_RECEIPT.json",
		"brew/Cellar/azure-cli/2.68/INSTALL_RECEIPT.json",
		"brew/Cellar/gnupg/2.4/bin/gpg", "brew/Cellar/gnupg/2.4/INSTALL_RECEIPT.json",
		"brew/Cellar/kubernetes-cli/1.31/bin/kubectl", "brew/Cellar/kubernetes-cli/1.31/INSTALL_RECEIPT.json",
		"brew/Cellar/awscli/2.22/bin/aws", "brew/Cellar/awscli/2.22/INSTALL_RECEIPT.json",
		"google-cloud-sdk/lib/gcloud.py", "google-cloud-sdk/.install/core.manifest", "google-cloud-sdk/platform/bundledpythonunix/bin/python3")
	azPy := filepath.Join(brew, "Cellar/azure-cli/2.68/libexec/bin/python")
	pkgLink(t, filepath.Join(brew, "Cellar/python@3.12/3.12.7/bin/python3.12"), azPy)
	gpy := filepath.Join(home, "google-cloud-sdk/platform/bundledpythonunix/bin/python3")
	gcloud := filepath.Join(home, "google-cloud-sdk/lib/gcloud.py")

	e, ops, _ := realLevel(t, config.RealDataStandard)
	e.mu.Lock()
	cls := e.classifierLocked("")
	e.mu.Unlock()
	app := anchorApp(t, cls, ops)
	d := &devOps{realOps: ops, cmd: map[uint32]string{
		31: filepath.Join(brew, "Cellar/openssh/9.9/bin/ssh") + " git@github.com git-receive-pack 'me/x.git'",
		32: azPy + " -Im azure.cli account get-access-token",
		33: gpy + " " + gcloud + " auth print-access-token",
		34: filepath.Join(brew, "Cellar/awscli/2.22/bin/aws") + " configure get region",
		35: filepath.Join(brew, "Cellar/gnupg/2.4/bin/gpg") + " --sign x",
		36: filepath.Join(brew, "Cellar/kubernetes-cli/1.31/bin/kubectl") + " get pods",
	}}
	e.Ops = d
	ops.images[31], ops.images[32], ops.images[33] = filepath.Join(brew, "Cellar/openssh/9.9/bin/ssh"), azPy, gpy
	ops.images[34], ops.images[35] = filepath.Join(brew, "Cellar/awscli/2.22/bin/aws"), filepath.Join(brew, "Cellar/gnupg/2.4/bin/gpg")
	ops.images[36] = filepath.Join(brew, "Cellar/kubernetes-cli/1.31/bin/kubectl")
	ds := devStores(t)
	t0 := time.Now()
	for i, r := range []struct {
		pid  uint32
		kind string
	}{{31, "ssh"}, {32, "azure"}, {33, "gcloud"}, {34, "aws"}, {31, "ssh"}, {35, "gpg"}} {
		startedBy(ops, r.pid, app)
		// (Hours apart: a working day, not a burst.)
		e.HandleRealRead(devRead(ds[r.kind], r.pid, ops.images[r.pid], t0.Add(time.Duration(i)*time.Hour)))
		if len(ops.alerts()) != 0 || ops.frozen(r.pid) {
			t.Fatalf("read %d (%s by %s): %s", i+1, r.kind, baseName(ops.images[r.pid]), alertWords(ops.alerts()))
		}
	}
	// The same owners in one burst (within two minutes, from one app): three
	// kinds are still an editor's morning (git, the Kubernetes and Docker
	// extensions at its start); the fourth is its question (round 6, B2).
	e2, ops2, _ := realLevel(t, config.RealDataStandard)
	e2.Ops = &devOps{realOps: ops2, cmd: d.cmd}
	for pid, img := range ops.images {
		ops2.images[pid] = img
	}
	for k, v := range ops.sigs {
		ops2.sigs[k] = v
	}
	for i, r := range []struct {
		pid  uint32
		kind string
	}{{35, "gpg"}, {31, "ssh"}, {34, "aws"}, {36, "kube"}} {
		startedBy(ops2, r.pid, app)
		e2.HandleRealRead(devRead(ds[r.kind], r.pid, ops2.images[r.pid], t0.Add(time.Duration(i)*20*time.Second)))
		if i == 2 && len(ops2.alerts()) != 0 {
			t.Errorf("three kinds in one burst from an app: %s", alertWords(ops2.alerts()))
		}
	}
	if len(ops2.alerts()) == 0 {
		t.Errorf("four kinds in one burst by owners known only by a record: nothing\n%s", strings.Join(ops2.logs, "\n"))
	} else if b := ops2.alerts()[0].Verdict.Budget; b == nil || b.Ask != askApp || !b.AlwaysOffered() || strings.Contains(ops2.alerts()[0].Title, "stealer") {
		t.Errorf("four kinds from an app: not its question: %q %+v %q", ops2.alerts()[0].Title, b, ops2.alerts()[0].Verdict.Reasons)
	}
}

// Re-check 4: Scoop's ssh was held at every git push. A tool Scoop put in
// your scoop\apps folder (with Scoop's own install.json) is its kind's
// owner by record, like Homebrew's; a file named ssh.exe elsewhere isn't.
func TestScoopsSSHIsTheOwnerByRecord(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Scoop: Windows")
	}
	home := pkgDir(t)
	pkgTree(t, home, `scoop\apps\openssh\9.5\ssh.exe`, `scoop\apps\openssh\9.5\install.json`, `scoop\apps\fake\1.0\ssh.exe`)
	e, ops, _ := realLevel(t, config.RealDataStandard)
	e.mu.Lock()
	e.cfg.User.Profile = home
	cls := e.classifierLocked("")
	e.mu.Unlock()
	e.Ops = &devOps{realOps: ops, cmd: map[uint32]string{51: "ssh.exe git@github.com", 52: "ssh.exe git@github.com"}}
	if got := e.devOwner(cls, "ssh", 51, filepath.Join(home, `scoop\apps\openssh\9.5\ssh.exe`), provenance.Result{}); got == "" {
		t.Error("Scoop's ssh: not the owner")
	}
	if got := e.devOwner(cls, "ssh", 52, filepath.Join(home, `scoop\apps\fake\1.0\ssh.exe`), provenance.Result{}); got != "" {
		t.Errorf("an ssh.exe Scoop has no record of: %s", got)
	}
}
