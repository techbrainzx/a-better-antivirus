package engine

import (
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// An administrator's tool is software that has been where only
// administrators put things for a day or more. A program whose arrival
// can't be read (unreadable, or gone as it runs) counts as having arrived
// just now: never an administrator's tool for that.
func TestAdminToolAgeNotKnownIsNew(t *testing.T) {
	img := "/bin/ls"
	if runtime.GOOS == "windows" {
		img = `C:\Program Files\Tool\tool.exe`
	}
	cls := &classify.Classifier{Env: classify.DefaultEnv()}
	if cls.UserWritable(img) {
		t.Skipf("%s is in a folder you can write to here", img)
	}
	sig := provenance.Result{Signed: true, Valid: true, Signer: "Tool Inc"}
	old := bornOf
	t.Cleanup(func() { bornOf = old })
	for _, c := range []struct {
		name string
		born time.Time
		want bool
	}{
		{"there for 40 days", time.Now().Add(-40 * 24 * time.Hour), true},
		{"arrived 2 minutes ago", time.Now().Add(-2 * time.Minute), false},
		{"arrival not known", time.Time{}, false},
	} {
		bornOf = func(string) time.Time { return c.born }
		if got := (&Engine{}).adminTool(cls, img, sig); got != c.want {
			t.Errorf("%s: adminTool = %v, want %v", c.name, got, c.want)
		}
	}
}

// The arrival the administrator's-tool rule reads is the file's own, on
// every system (macOS and Linux had no reader here: every program's age
// was "not known").
func TestFileBornReadsTheFile(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	if b := fileBorn(exe); b.IsZero() || b.After(time.Now().Add(time.Minute)) {
		t.Fatalf("fileBorn(%s) = %v", exe, b)
	}
	if b := fileBorn(exe + ".not-there"); !b.IsZero() {
		t.Fatalf("a file that isn't there: %v", b)
	}
}

// floorSeen is ABA's record of what it saw run, made up: by signer.
type floorSeen map[string]time.Time

func (f floorSeen) Unsigned(p string) time.Time { return f.Signed(p, "") }
func (f floorSeen) Signed(p, signer string) time.Time {
	if t, ok := f[p+"|"+signer]; ok {
		return t
	}
	return time.Now()
}

// A signed program (a stolen or bought certificate) copied, as
// administrator, where only administrators put things, its times set
// years back: no administrator's pass until ABA has seen a program its
// signer signs run there for a day. A signed app that updates itself in
// place keeps its pass (its signer's time there goes on).
func TestAdminToolFloor(t *testing.T) {
	img := "/bin/ls"
	if runtime.GOOS == "windows" {
		img = `C:\Program Files\Tool\tool.exe`
	}
	cls := &classify.Classifier{Env: classify.DefaultEnv()}
	if cls.UserWritable(img) {
		t.Skipf("%s is in a folder you can write to here", img)
	}
	sig := provenance.Result{Signed: true, Valid: true, Signer: "Tool Inc"}
	old := bornOf
	bornOf = func(string) time.Time { return time.Now().Add(-3 * 365 * 24 * time.Hour) }
	t.Cleanup(func() { bornOf = old })
	t.Cleanup(classify.SetFloor(nil))
	e := &Engine{}
	if !e.adminTool(cls, img, sig) {
		t.Fatal("no record: the file's times, as before")
	}
	classify.SetFloor(floorSeen{})
	if e.adminTool(cls, img, sig) {
		t.Fatal("back-dated, never seen run: an administrator's tool")
	}
	classify.SetFloor(floorSeen{img + "|Tool Inc": time.Now().Add(-30 * 24 * time.Hour)})
	if !e.adminTool(cls, img, sig) {
		t.Fatal("its signer's program seen run there for a month (self-updating): no pass")
	}
	classify.SetFloor(floorSeen{img + "|Other Co": time.Now().Add(-30 * 24 * time.Hour)})
	if e.adminTool(cls, img, sig) {
		t.Fatal("another signer's program was what ran there: a pass")
	}
}
