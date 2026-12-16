package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// answeredWorld: quitEngine with three more baits in Documents, an
// unsigned program of the person's own (own) and another (other).
func answeredWorld(t *testing.T) (e *Engine, o *quitOps, own, other string, baits []string) {
	t.Helper()
	e, o, own, bait := quitEngine(t)
	o.cmds = map[uint32]string{}
	o.parents = map[uint32][]procinfo.Ancestor{}
	o.hashes = map[string]string{}
	baits = []string{bait}
	e.mu.Lock()
	cfg, st := e.cfg, config.NewState()
	e.mu.Unlock()
	st.Baits["documents-passwords"] = &config.BaitState{ID: "documents-passwords", Name: "password list in Documents", Files: []config.BaitFile{{Path: bait, Audit: true}}}
	for _, id := range []string{"keepass", "seed-phrase", "backup-codes"} {
		b := filepath.Join(filepath.Dir(bait), id+".txt")
		baits = append(baits, b)
		st.Baits[id] = &config.BaitState{ID: id, Name: id, Files: []config.BaitFile{{Path: b, Audit: true}}}
	}
	e.Configure(cfg, st)
	other = filepath.Join(t.TempDir(), "helper9")
	if runtime.GOOS == "windows" {
		other += ".exe"
	}
	if err := os.WriteFile(other, []byte("y"), 0o755); err != nil {
		t.Fatal(err)
	}
	return e, o, own, other, baits
}

// sayMine writes the person's answer on alert a about the run pid (as
// respond's noteRun does, before the run is let go).
func sayMine(o *quitOps, a *alerts.Alert, pid uint32) {
	ct := o.CreateTime(pid)
	o.UpdateState(func(st *config.State) error {
		st.NoteLetRun(a.ID, []config.LetRun{{PID: pid, CreateTime: ct}}, time.Now())
		return nil
	})
}

func read(e *Engine, pid uint32, image, path string) {
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: path, PID: pid, Image: image})
}

// byID is the alerts on record, newest copy of each.
func byID(o *quitOps) map[string]*alerts.Alert {
	out := map[string]*alerts.Alert{}
	for _, a := range o.alerts() {
		out[a.ID] = a
	}
	return out
}

// F: after It's mine or Let it run, the rest of that run's bait reads join
// the alert you answered, quietly: no second alert, no second freeze, no
// second notification. What it does of another kind is one new alert that
// says so. The answer is read from the record (config.State.LetRun) the
// moment the run does anything, so its very next read is covered (G2:
// a reader opening its next bait the instant it is let go).
func TestAnsweredRunFoldsItsReadsAndSaysWhatsNew(t *testing.T) {
	e, o, own, _, baits := answeredWorld(t)
	e.RefreshAnswered() // (as the service starts: nothing answered yet)
	o.images[6001] = own
	read(e, 6001, own, baits[0])
	as := o.alerts()
	if len(as) != 1 {
		t.Fatalf("first read: %s", alertWords(as))
	}
	a := as[0]
	frozen, told := len(o.suspended), len(o.told)
	if frozen == 0 {
		t.Fatalf("the person's unsigned program wasn't frozen: %+v", a.Actions)
	}
	// It's mine: on record before it's let go; the engine isn't told.
	sayMine(o, a, 6001)
	read(e, 6001, own, baits[1])
	read(e, 6001, own, baits[2])
	got := byID(o)
	if len(got) != 1 || len(got[a.ID].Baits) != 3 {
		t.Fatalf("the rest of the run: %d alerts, %s", len(got), alertWords(o.alerts()))
	}
	if len(o.suspended) != frozen || len(o.told) != told {
		t.Fatalf("frozen again (%d, was %d) or told again (%d, was %d)", len(o.suspended), frozen, len(o.told), told)
	}
	// It goes on to change a bait: that's new, once, and says so.
	e.HandleAccess(&detect.Access{Time: time.Now(), Op: detect.OpWrite, Path: baits[3], PID: 6001, Image: own})
	got = byID(o)
	var fresh *alerts.Alert
	for id, x := range got {
		if id != a.ID {
			fresh = x
		}
	}
	if len(got) != 2 || fresh == nil || fresh.Verdict.LetRun == nil || fresh.Verdict.LetRun.Kind != "write" || fresh.Verdict.LetRun.Alert != a.ID {
		t.Fatalf("the write: %s", alertWords(o.alerts()))
	}
	if !strings.HasPrefix(fresh.Verdict.Reasons[0], "You let this run a moment ago") {
		t.Errorf("reasons %q", fresh.Verdict.Reasons)
	}
}

// What the answer covers is that run only: another run of the same
// program, and the same number used again by a later process, are new.
func TestAnsweredRunIsThatRunOnly(t *testing.T) {
	e, o, own, _, baits := answeredWorld(t)
	o.images[6001], o.images[6002] = own, own
	read(e, 6001, own, baits[0])
	a := o.alerts()[0]
	sayMine(o, a, 6001)
	e.RefreshAnswered()
	read(e, 6002, own, baits[1])
	if got := byID(o); len(got) != 2 {
		t.Fatalf("another run covered: %s", alertWords(o.alerts()))
	}
	o.created = map[uint32]int64{6001: 99999} // (its number now another process's)
	read(e, 6001, own, baits[2])
	if got := byID(o); len(got) != 3 {
		t.Fatalf("a number used again covered: %s", alertWords(o.alerts()))
	}
}

// A program the answered run starts: a system tool it ran for the same job
// is part of it (folded quietly); an unsigned program ABA hadn't seen is
// new ("joined"), and its alert names it.
func TestAnsweredRunWhatItStarts(t *testing.T) {
	e, o, own, other, baits := answeredWorld(t)
	tool := "/bin/cat"
	if runtime.GOOS == "windows" {
		tool = `C:\Windows\System32\findstr.exe`
	}
	o.images[6001] = own
	read(e, 6001, own, baits[0])
	a := o.alerts()[0]
	sayMine(o, a, 6001)
	e.RefreshAnswered()
	run := procinfo.Ancestor{PID: 6001, Image: own, CreateTime: o.CreateTime(6001)}
	o.images[6101], o.parents[6101] = tool, []procinfo.Ancestor{run}
	read(e, 6101, tool, baits[1])
	got := byID(o)
	if len(got) != 1 || len(got[a.ID].Baits) != 2 {
		t.Fatalf("its system tool: %s", alertWords(o.alerts()))
	}
	o.images[6102], o.parents[6102] = other, []procinfo.Ancestor{run}
	read(e, 6102, other, baits[2])
	got = byID(o)
	var fresh *alerts.Alert
	for id, x := range got {
		if id != a.ID {
			fresh = x
		}
	}
	if fresh == nil || fresh.Verdict.LetRun == nil || fresh.Verdict.LetRun.Kind != "joined" || fresh.Verdict.LetRun.What != filepath.Base(other) {
		t.Fatalf("a program it started that ABA hadn't seen: %s", alertWords(o.alerts()))
	}
}

// A warning (nothing frozen, the run kept running): its reads before the
// answer were the same alert already, and after it too, whether or not
// the engine was told (it reads the record when it needs to).
func TestAnsweredWarningKeepsOneAlert(t *testing.T) {
	e, o, _, _, baits := answeredWorld(t)
	tool := "/bin/cat"
	if runtime.GOOS == "windows" {
		// (Git's cat: a warning there, as cat is here. Not findstr: every
		// read by a Windows lolbin is critical, and frozen.)
		tool = `C:\Program Files\Git\usr\bin\cat.exe`
	}
	o.images[6201] = tool
	read(e, 6201, tool, baits[0])
	as := o.alerts()
	if len(as) != 1 || as[0].Did(config.ActionFreeze) {
		t.Fatalf("a system tool's read: %s", alertWords(as))
	}
	a := as[0]
	read(e, 6201, tool, baits[1])
	sayMine(o, a, 6201)
	read(e, 6201, tool, baits[2])
	e.RefreshAnswered()
	read(e, 6201, tool, baits[3])
	if got := byID(o); len(got) != 1 || len(got[a.ID].Baits) != 4 {
		t.Fatalf("%s", alertWords(o.alerts()))
	}
}

// What a run you answered does now, by kind: a bait read is part of it;
// a write, a delete, your real data, sending to a stealer's upload place,
// a connection, or a program it started ABA hadn't seen are new.
func TestLetRunKind(t *testing.T) {
	self, joined := &answeredRun{self: true}, &answeredRun{joined: true, image: "/tmp/x/helper9"}
	for _, c := range []struct {
		ar           *answeredRun
		access, want string
		oa           detect.Access
	}{
		{self, "read", "", detect.Access{}},
		{self, "write", "write", detect.Access{}},
		{self, "delete", "delete", detect.Access{}},
		{self, "read", "realData", detect.Access{Real: &detect.RealStore{Name: "Chrome passwords"}}},
		{self, "strike", "sends", detect.Access{Strike: &detect.Strike{Name: "Discord"}}},
		{joined, "read", "joined", detect.Access{}},
	} {
		if got, _ := letRunKind(c.ar, c.access, &c.oa); got != c.want {
			t.Errorf("%s %+v: %q, want %q", c.access, c.oa, got, c.want)
		}
	}
}
