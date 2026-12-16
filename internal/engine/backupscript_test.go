package engine

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// G1 through the engine (Linux VM, 2026-12-10: Fedora's /usr/bin/borg is a
// Python script; It's mine remembered only the exact command, archive name
// included, because the alert had no starter: the engine took only a copy
// tool's own program for one). borg run by its Python from a backup
// script: run 1 caught, It's mine remembers the backup with borg pinned;
// run 2, a new archive name, quiet; run 3, borg edited, caught again.
func TestBackupScriptToolThroughTheEngine(t *testing.T) {
	py, borg := "/usr/bin/python3.13", "/opt/g1/bin/borg"
	if runtime.GOOS == "windows" {
		py, borg = `C:\Python313\python.exe`, `C:\opt\g1\bin\borg`
	}
	t.Run("system python", func(t *testing.T) { backupScriptRuns(t, py, borg, true) })
	if runtime.GOOS == "darwin" {
		// Homebrew: /opt/homebrew/bin/borg is a link to borgbackup's
		// script, run by the Python in its own libexec (not signed by
		// anyone, in a folder the person owns).
		cellar := "/opt/homebrew/Cellar/borgbackup/1.4.1/"
		t.Run("Homebrew", func(t *testing.T) { backupScriptRuns(t, cellar+"libexec/bin/python", cellar+"bin/borg", false) })
	}
}

func backupScriptRuns(t *testing.T, py, borg string, signed bool) {
	_, o, own, _ := quitEngine(t)
	docs := realUser().Documents
	if signed {
		o.sigs[py] = provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}
	}
	o.hashes = map[string]string{own: "aaa", borg: "bbb"}
	o.cmds = map[uint32]string{}
	o.parents = map[uint32][]procinfo.Ancestor{}
	defer func(old func(*Engine, uint32, string) string) { hostScript = old }(hostScript)
	hostScript = func(e *Engine, pid uint32, image string) string {
		if strings.Contains(o.cmds[pid], borg) {
			return borg
		}
		return ""
	}
	e := New(o, 1)
	cfg := config.Default()
	cfg.User, cfg.RealDataGuard, cfg.InstantFreeze = realUser(), false, false
	st := config.NewState()
	var baits []string
	for _, id := range []string{"documents-passwords", "keepass"} {
		b := filepath.Join(docs, id+".txt")
		baits = append(baits, b)
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: b, Audit: true}}}
	}
	e.Configure(cfg, st)
	run := func(pid uint32, archive string) {
		// Seen running (noted: its command, its script), finished by the
		// time its reads are judged, as on the VM.
		o.gone[pid] = false
		o.images[pid] = py
		o.cmds[pid] = py + " " + borg + " create /srv/bk/g1::" + archive + " " + docs
		o.parents[pid] = []procinfo.Ancestor{{PID: 77, Image: own, CreateTime: 770}}
		o.images[77] = own
		o.cmds[77] = "/bin/sh docs-backup.sh"
		e.NoteReader(pid)
		o.gone[pid] = true
		delete(o.images, pid)
		for _, b := range baits {
			e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: b, PID: pid, Image: py, Created: int64(pid) * 10, Exited: true})
		}
	}
	run(6001, "g1a-212426")
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("run 1: %d alerts: %s", len(as), alertWords(as))
	}
	a := as[0]
	if runtime.GOOS == "linux" {
		return // (Linux checks the chain from /proc: classify's TestBackupScriptIsTheCopyToolLinux)
	}
	if a.Process.Starter != own || a.Process.StarterSHA256 != "aaa" || a.Process.CommandLine == "" {
		t.Fatalf("run 1, what It's mine needs (its starter): %+v", a.Process)
	}
	// (The service looks at borg a moment after the alert: pinScript.)
	a.Process.Hosted = &alerts.Hosted{Kind: "script", Path: borg, SHA256: "BBB"}
	rule, why := trust.Rule(a)
	if why != "" || rule.Starter != own || rule.Script != borg || rule.ScriptSHA256 != "bbb" || len(rule.Folders) == 0 {
		t.Fatalf("It's mine: %+v %q", rule, why)
	}
	cfg.Ignore = append(cfg.Ignore, rule)
	e.Configure(cfg, st)
	run(6002, "g1a-212511")
	if as := o.alerts(); len(as) != 1 {
		t.Fatalf("run 2, a new archive name: %s", alertWords(as[1:]))
	}
	o.hashes[borg] = "edited"
	run(6003, "g1a-212602")
	if as := o.alerts(); len(as) != 2 {
		t.Fatalf("run 3, borg edited: %d alerts: %s", len(as), alertWords(as))
	}
}
