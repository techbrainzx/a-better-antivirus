package engine

import (
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

// pinOps is quitOps with the service's script pin and record of command
// lines.
type pinOps struct {
	*quitOps
	pinMu    sync.Mutex
	pins     []string // rule command | script | sum
	recorded map[uint32]string
}

func (p *pinOps) PinScript(r config.IgnoreRule, script, sum string) error {
	p.pinMu.Lock()
	defer p.pinMu.Unlock()
	p.pins = append(p.pins, r.CommandLine+"|"+script+"|"+sum)
	return nil
}

func (p *pinOps) RecordedCommandLine(pid uint32, ct int64) string { return p.recorded[pid] }

func (p *pinOps) pinned() []string {
	p.pinMu.Lock()
	defer p.pinMu.Unlock()
	return append([]string(nil), p.pins...)
}

// scriptHostEngine: a script host (this system's) running a script of the
// person's own, and rules about it.
func scriptHostEngine(t *testing.T, rules ...config.IgnoreRule) (*Engine, *pinOps, string, string, string, string) {
	t.Helper()
	_, g, _, bait := quitEngine(t)
	o := &pinOps{quitOps: g, recorded: map[uint32]string{}}
	host, script := "/bin/bash", filepath.Join(t.TempDir(), "backup.sh")
	if runtime.GOOS == "windows" {
		host, script = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, filepath.Join(filepath.Dir(script), "backup.ps1")
	}
	cmd := host + " " + script
	o.sigs[host] = provenance.Result{Signed: true, Valid: true, Signer: "Software Signing"}
	o.cmds = map[uint32]string{}
	o.hashes = map[string]string{}
	e := New(o, 1)
	cfg := config.Default()
	cfg.User, cfg.RealDataGuard, cfg.InstantFreeze = realUser(), false, false
	for i := range rules {
		rules[i].Path, rules[i].CommandLine = host, cmd
		if rules[i].Script == "x" {
			rules[i].Script = script
		}
	}
	cfg.Ignore = rules
	st := config.NewState()
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "password list in Documents", Files: []config.BaitFile{{Path: bait, Audit: true}}}
	e.Configure(cfg, st)
	old := hostScript
	hostScript = func(_ *Engine, pid uint32, image string) string {
		if image == host {
			return script
		}
		return ""
	}
	t.Cleanup(func() { hostScript = old })
	return e, o, host, script, cmd, bait
}

func TestEditedScriptIsANewScript(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux: a rule pinned to a command also needs its process seen running the trusted way (classify/start_linux.go), which a made-up PID isn't; classify's scriptpin tests cover the pin there")
	}
	e, o, host, script, cmd, bait := scriptHostEngine(t, config.IgnoreRule{Baits: []string{"documents-passwords"}, Script: "x", ScriptSHA256: "aaa"})
	const pid = 7001
	o.images[pid], o.cmds[pid] = host, cmd

	o.hashes[script] = "aaa" // (as it was when you said it was yours)
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: host})
	if as := o.alerts(); len(as) != 0 {
		t.Fatalf("the script you said was yours, unchanged: %s", alertWords(as))
	}

	o.hashes[script] = "bbb" // (edited since)
	o.images[pid+1], o.cmds[pid+1] = host, cmd
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid + 1, Image: host})
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("an edited script: %d alerts: %s", len(as), alertWords(as))
	}
	d := as[0].Verdict.NotBackup
	name := filepath.Base(script)
	if d == nil || d.Kind != "scriptEdited" || d.What != name || !strings.Contains(strings.Join(as[0].Verdict.Reasons, " "), name+" has changed since you said it was yours") {
		t.Fatalf("said why: %+v %v", d, as[0].Verdict.Reasons)
	}
}

func TestOldScriptRulePinnedAtFirstUse(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("Linux: a rule pinned to a command also needs its process seen running the trusted way (classify/start_linux.go), which a made-up PID isn't; classify's scriptpin tests cover the pin there")
	}
	e, o, host, script, cmd, bait := scriptHostEngine(t, config.IgnoreRule{Baits: []string{"documents-passwords"}})
	const pid = 7101
	o.images[pid], o.cmds[pid] = host, cmd
	o.hashes[script] = "ccc"
	pinsAsked.Range(func(k, _ any) bool { pinsAsked.Delete(k); return true })
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: host})
	if as := o.alerts(); len(as) != 0 {
		t.Fatalf("an old rule still covers its run: %s", alertWords(as))
	}
	var pins []string
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until) && len(pins) == 0; time.Sleep(20 * time.Millisecond) {
		pins = o.pinned()
	}
	if len(pins) != 1 || pins[0] != cmd+"|"+script+"|ccc" {
		t.Fatalf("pinned to the script as it is at its first run: %v", pins)
	}
	o.logMu.Lock()
	logs := strings.Join(o.logs, "\n")
	o.logMu.Unlock()
	if !strings.Contains(logs, "rule from an older ABA for") {
		t.Fatalf("one line in the log: %s", logs)
	}
	// Once: the next run doesn't ask again.
	o.images[pid+1], o.cmds[pid+1] = host, cmd
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid + 1, Image: host})
	time.Sleep(100 * time.Millisecond)
	if len(o.pinned()) != 1 {
		t.Fatalf("asked again: %v", o.pinned())
	}
}

// A copy tool that quit before ABA looked: its command as the record kept
// it when it started, so It's mine makes the backup rule (tool, sources,
// destination).
func TestExitedCopyToolHasItsRecordedCommand(t *testing.T) {
	e, o, _, _, _, bait := scriptHostEngine(t)
	tool := "/usr/bin/rsync"
	if runtime.GOOS == "windows" {
		tool = `C:\Windows\System32\Robocopy.exe`
	}
	o.sigs[tool] = provenance.Result{Signed: true, Valid: true, Signer: "Software Signing"}
	docs := realUser().Documents
	const pid = 7201
	ct := int64(pid) * 10
	cmd := tool + " -a " + docs + " /Volumes/B"
	o.recorded[pid] = cmd
	o.gone[pid] = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: tool, Created: ct, Exited: true})
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s", len(as), alertWords(as))
	}
	if as[0].Process.CommandLine != cmd {
		t.Fatalf("its command, as recorded: %q", as[0].Process.CommandLine)
	}
	r, why := trust.Rule(as[0])
	if why != "" || r.CommandLine != cmd || r.Path != tool {
		t.Fatalf("It's mine makes the backup rule: %+v %q", r, why)
	}
}

// A script host that had exited (a script that finished at once): its
// command as the record kept it, and the script that names, so It's mine
// remembers that script.
func TestExitedScriptHostHasItsRecordedCommand(t *testing.T) {
	e, o, host, script, cmd, bait := scriptHostEngine(t)
	const pid = 7301
	o.recorded[pid] = cmd
	o.gone[pid] = true
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: host, Created: int64(pid) * 10, Exited: true})
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts: %s", len(as), alertWords(as))
	}
	p := as[0].Process
	if p.CommandLine != cmd || p.Hosted == nil || p.Hosted.Path != script {
		t.Fatalf("its command and script, as recorded: %q %+v", p.CommandLine, p.Hosted)
	}
}
