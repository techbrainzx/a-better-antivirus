package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// Mac night 2026-12-10: on a Mac a typed cat has ended before ABA hears of
// it, so its read is put down to the shell it was typed into; when that
// was a catch (the second of two typed cats), the shell was frozen as the
// reader, and the Terminal window took no keys until it was let go. A
// shell window you typed into is left running whatever the verdict (the
// catch is the command's); a shell that isn't one (a script's, one fed by a
// pipe, one a program opened) is frozen as before.
func TestReadPutDownToTypedWindowLeavesItRunning(t *testing.T) {
	for _, typed := range []bool{true, false} {
		e, g, own, bait := typedWindowEngine(t)
		const pid = 4031
		created := g.CreateTime(pid)
		g.images[pid] = own
		old := typedWindowOf
		typedWindowOf = func(_ *classify.Classifier, p uint32, _ string) (string, bool) {
			return "zsh in Terminal", typed && p == pid
		}
		e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: bait, PID: pid, Image: own, Created: created, Opener: "/bin/cat"})
		typedWindowOf = old
		as := g.alerts()
		if len(as) != 1 || as[0].Tier != config.TierCritical {
			t.Fatalf("typed %v: alerts %s", typed, alertWords(as))
		}
		a := as[0]
		if !typed {
			if !g.frozen(pid) || a.TypedWindow != nil {
				t.Fatalf("not a typed window: frozen %v, window %+v", g.frozen(pid), a.TypedWindow)
			}
			continue
		}
		if g.frozen(pid) {
			t.Fatal("the window you typed into was frozen")
		}
		if a.TypedWindow == nil || a.TypedWindow.PID != pid || a.TypedWindow.Where != "zsh in Terminal" {
			t.Fatalf("window %+v", a.TypedWindow)
		}
		for _, x := range a.Actions {
			if x.Action == config.ActionFreeze || x.Action == config.ActionKill || x.Action == config.ActionBlockProgram {
				t.Fatalf("done to the window: %+v", x)
			}
		}
	}
}

// typedWindowEngine: Balanced, one bait in Documents, instant freeze off,
// and a program of the person's own standing in for the shell.
func typedWindowEngine(t *testing.T) (*Engine, *realOps, string, string) {
	t.Helper()
	o := newRealOps()
	e := New(o, 1)
	cfg := config.Default()
	cfg.User = realUser()
	cfg.RealDataGuard = false
	cfg.InstantFreeze = false
	bait := filepath.Join(realUser().Documents, "passwords.txt")
	st := config.NewState()
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "password list in Documents", Files: []config.BaitFile{{Path: bait, Audit: true}}}
	e.Configure(cfg, st)
	own := filepath.Join(t.TempDir(), "zsh")
	if runtime.GOOS == "windows" {
		own += ".exe"
	}
	if err := os.WriteFile(own, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	return e, o, own, bait
}
