package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// The final Mac test's check 4: answers that didn't last.

// A script you said "It's mine" to that reads three apps' data: the
// rule names all three, so its third read is what you vouched for, not
// "3 different apps within 2 minutes" (deploy.sh, nightly.sh). A fourth
// app's data, which no rule names, is still a sweep.
func TestARuleCoversItsOwnThreeKinds(t *testing.T) {
	_, o, own, _ := quitEngine(t)
	e := New(o, 1)
	cfg := config.Default()
	cfg.User, cfg.RealDataGuard, cfg.InstantFreeze = realUser(), false, false
	dir := t.TempDir()
	st := config.NewState()
	ids := []string{"t-git", "t-aws", "t-ssh", "t-docker"}
	paths := map[string]string{}
	for _, id := range ids {
		p := filepath.Join(dir, id)
		paths[id] = p
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: p, Audit: true}}}
	}
	cfg.Ignore = []config.IgnoreRule{{Path: own, Baits: ids[:3], Note: "trusted from alert x"}}
	e.Configure(cfg, st)
	read := func(pid uint32, id string) {
		o.images[pid] = own
		e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: paths[id], PID: pid, Image: own})
	}
	for run := uint32(0); run < 3; run++ {
		pid := 8100 + run
		for _, id := range ids[:3] {
			read(pid, id)
		}
		if as := o.alerts(); len(as) != 0 {
			t.Fatalf("run %d: its three kinds, all in your answer: %s", run+1, alertWords(as))
		}
	}
	read(8100+2, "t-docker")
	as := o.alerts()
	if len(as) != 1 || len(as[0].Verdict.Swept) < sweepApps {
		t.Fatalf("a fourth app's data, no rule for it: %s", alertWords(as))
	}
}

// ./deploy.sh typed in ~/proj, bash gone before ABA looked: the script is
// ~/proj/deploy.sh (the folder it was started in), never "/deploy.sh";
// with no folder known, none is named.
func TestARelativeScriptIsNamedFromItsFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script: macOS and Linux")
	}
	old := recordedDir
	t.Cleanup(func() { recordedDir = old })
	recordedDir = func(pid uint32, ct int64) string {
		if pid == 4053 && ct == 40530 {
			return "/Users/admin/proj"
		}
		return ""
	}
	cls := &classify.Classifier{CommandLine: func(uint32) string { return "/bin/bash ./deploy.sh" }}
	p := &alerts.Process{}
	(&Engine{}).exitedHost(cls, p, 4053, 40530, "/bin/bash")
	if p.Hosted == nil || p.Hosted.Path != "/Users/admin/proj/deploy.sh" {
		t.Fatalf("named %+v", p.Hosted)
	}
	p = &alerts.Process{}
	(&Engine{}).exitedHost(cls, p, 4054, 40540, "/bin/bash")
	if p.Hosted != nil {
		t.Fatalf("no folder known, still named: %+v", p.Hosted)
	}
}

// npm run peek: node, gone, ran /usr/local/bin/npm, a link to npm-cli.js
// (what "It's mine" pinned). The script it ran is the link's file, so the
// pinned rule is matched; before, by the command's own words alone, it
// never was.
func TestAnEndedNodesScriptIsTheLinksFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("npm's link: macOS and Linux")
	}
	dir := t.TempDir()
	cli := filepath.Join(dir, "lib", "node_modules", "npm", "bin", "npm-cli.js")
	if err := os.MkdirAll(filepath.Dir(cli), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cli, []byte("// npm\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "bin", "npm")
	os.MkdirAll(filepath.Dir(link), 0o755)
	if err := os.Symlink("../lib/node_modules/npm/bin/npm-cli.js", link); err != nil {
		t.Fatal(err)
	}
	want, _ := filepath.EvalSymlinks(cli)
	_, g, _, _ := quitEngine(t)
	o := &pinOps{quitOps: g, recorded: map[uint32]string{6014: "node " + link + " run peek", 6015: "node ./tool.js"}}
	e := New(o, 1)
	cls := &classify.Classifier{ScriptOf: func(uint32, string) string { return "" }, CommandLine: func(uint32) string { return "" }}
	node := "/usr/local/bin/node"
	if got := e.exitedView(cls, 6014, 60140).ScriptOf(6014, node); got != want {
		t.Fatalf("npm's script: %q, want %q", got, want)
	}
	if got := e.exitedView(cls, 6015, 60150).ScriptOf(6015, node); got != "" {
		t.Fatalf("a relative script, no folder known: %q", got)
	}
}

// VS Code's own read that its coding-agent trust doesn't cover is still
// VS Code's: counted under VS Code, never under your terminals (its first
// key was held as "a second secret today" for commands typed earlier).
func TestAScopedAgentsReadIsItsOwn(t *testing.T) {
	e := New(newRealOps(), 1)
	v := classify.Verdict{AgentScoped: "VS Code"}
	v.Session.PID = 7917
	if l := e.lineageOf(nil, v, 7955, 79550, "/Users/admin/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper", provenance.Result{}, "501"); l.key != "agent:vs code" {
		t.Fatalf("counted under %q (%s)", l.key, l.who)
	}
}
