package netrec

import (
	"testing"
	"time"
)

const (
	svchost  = `C:\Windows\System32\svchost.exe`
	wmiprvse = `C:\Windows\System32\wbem\WmiPrvSE.exe`
	stealer  = `C:\Users\Admin\AppData\Local\Temp\upd\upd.exe`
	pythonw  = `C:\Users\Admin\AppData\Local\Temp\upd\py\pythonw.exe`
	cmdExe   = `C:\Windows\System32\cmd.exe`
	ffLaunch = `C:\Program Files\Mozilla Firefox\firefox.exe`
)

// originRecord: Explorer (100) and the AppInfo service's svchost (200)
// running when the record began; then what each case starts.
func originRecord(t *testing.T) *Record {
	t.Helper()
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(100, 90, t0.Add(-time.Hour), explorer)
	r.Started(200, 80, t0.Add(-time.Hour), svchost)
	r.Started(210, 80, t0.Add(-time.Hour), wmiprvse)
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	return r
}

// The pairs of who made a process and who it was given as its parent, and
// whom the record goes by.
func TestLineageByRealStarter(t *testing.T) {
	cases := []struct {
		name    string
		start   func(r *Record) // ends with process 600 starting at at(12)
		want    []string        // its lineage
		claimed string          // the first forebear's Claimed
		unconf  bool            // the first forebear is Unconfirmed
	}{
		{"made by its parent, as usual", func(r *Record) {
			r.StartedFrom(600, 100, 100, at(12), cmdExe, 0, 0)
		}, []string{explorer}, "", false},
		{"a stealer names Explorer as its python's parent", func(r *Record) {
			r.StartedFrom(500, 100, 100, at(10), stealer, 0, 0)
			r.StartedFrom(600, 100, 500, at(12), pythonw, 0, 0)
		}, []string{stealer, explorer}, explorer, false},
		{"…and an interactive cmd's (a typed-looking shell)", func(r *Record) {
			r.StartedFrom(500, 100, 100, at(10), stealer, 0, 0)
			r.StartedFrom(600, 100, 500, at(12), cmdExe, 0, 0)
		}, []string{stealer, explorer}, explorer, false},
		{"the administrator prompt: AppInfo starts it for what asked", func(r *Record) {
			r.StartedFrom(500, 100, 100, at(10), stealer, 0, 0)
			r.StartedFrom(600, 500, 200, at(12), pythonw, 0, 0)
		}, []string{stealer, explorer}, "", false},
		{"Run as different user: Secondary Logon (svchost) starts it for the caller", func(r *Record) {
			r.StartedFrom(600, 100, 200, at(12), cmdExe, 0, 0)
		}, []string{explorer}, "", false},
		{"WMI starting it as its own child", func(r *Record) {
			r.StartedFrom(600, 210, 210, at(12), cmdExe, 0, 0)
		}, []string{wmiprvse}, "", false},
		{"WMI starting it for a caller it names", func(r *Record) {
			r.StartedFrom(600, 100, 210, at(12), cmdExe, 0, 0)
		}, []string{explorer}, "", false},
		{"a signed browser launcher that names Explorer for its browser", func(r *Record) {
			r.StartedFrom(500, 100, 100, at(10), ffLaunch, 0, 0)
			r.StartedFrom(600, 100, 500, at(12), ffLaunch, 0, 0)
		}, []string{ffLaunch, explorer}, explorer, false},
		{"made by a process the record can't name: no guess", func(r *Record) {
			r.StartedFrom(600, 100, 777, at(12), pythonw, 0, 0)
		}, nil, "", false},
		{"a report from the new process itself counts as none", func(r *Record) {
			r.StartedFrom(600, 100, 600, at(12), cmdExe, 0, 0)
		}, []string{explorer}, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := originRecord(t)
			c.start(r)
			kernelAgrees(r)
			got := r.Lineage(600, at(12), 6)
			if g := images(got); len(g) != len(c.want) || (len(g) > 0 && (g[0] != c.want[0] || g[len(g)-1] != c.want[len(c.want)-1])) {
				t.Fatalf("lineage %v, want %v", g, c.want)
			}
			if len(got) > 0 && (got[0].Claimed != c.claimed || got[0].Unconfirmed != c.unconf) {
				t.Errorf("first %+v: want claimed %q unconfirmed %v", got[0], c.claimed, c.unconf)
			}
		})
	}
}

// A process running before the record began: its parent is only the one
// it named (Unconfirmed), once the record hears who makes what.
func TestLineageUnconfirmed(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(90, 4, t0.Add(-2*time.Hour), `C:\Windows\System32\userinit.exe`)
	r.Started(100, 90, t0.Add(-time.Hour), explorer)
	r.Began(at(0), nil)
	r.now = func() time.Time { return at(30) }
	if got := r.Lineage(100, t0.Add(-time.Hour), 3); len(got) != 1 || got[0].Unconfirmed {
		t.Fatalf("no creators heard yet (or not Windows): %+v", got)
	}
	r.StartedFrom(600, 100, 100, at(12), cmdExe, 0, 0)
	if got := r.Lineage(100, t0.Add(-time.Hour), 3); len(got) != 1 || !got[0].Unconfirmed {
		t.Fatalf("running before the record began: %+v", got)
	}
}

// Origin is the same, asked about one process (the engine's live chain).
func TestOrigin(t *testing.T) {
	r := originRecord(t)
	r.StartedFrom(500, 100, 100, at(10), stealer, 0, 0)
	r.StartedFrom(600, 100, 500, at(12), pythonw, 0, 0)
	kernelAgrees(r)
	real, claimed, faked, confirmed, ok := r.Origin(600, at(12))
	if !ok || !faked || !confirmed || real.PID != 500 || real.Image != stealer || claimed != explorer {
		t.Fatalf("faked: %+v %q %v %v %v", real, claimed, faked, confirmed, ok)
	}
	if _, _, faked, confirmed, ok := r.Origin(500, at(10)); !ok || faked || !confirmed {
		t.Fatalf("its maker: %v %v %v", faked, confirmed, ok)
	}
	if _, _, faked, confirmed, ok := r.Origin(100, t0.Add(-time.Hour)); !ok || faked || confirmed {
		t.Fatalf("running before the record began: %v %v %v", faked, confirmed, ok)
	}
	if _, _, _, _, ok := r.Origin(999, at(12)); ok {
		t.Fatal("a process the record never had")
	}
	// A record never told who made what (macOS, Linux): its parents stand.
	u := New()
	u.Began(at(0), nil)
	u.Started(600, 100, at(12), "/usr/bin/cat")
	if _, _, faked, confirmed, ok := u.Origin(600, at(12)); !ok || faked || !confirmed {
		t.Fatalf("no creators: %v %v %v", faked, confirmed, ok)
	}
}

func TestServiceStarter(t *testing.T) {
	for p, want := range map[string]bool{
		svchost:                                    true,
		`c:\windows\syswow64\svchost.exe`:          true,
		`C:\Windows\System32\consent.exe`:          true,
		wmiprvse:                                   true,
		`D:\Windows\System32\svchost.exe`:          true,
		`C:\Windows\System32\rundll32.exe`:         false,
		`C:\Windows\System32\RuntimeBroker.exe`:    false,
		`C:\Windows\explorer.exe`:                  false,
		`C:\Windows\System32\drivers\svchost.exe`:  false,
		`C:\Users\Admin\svchost.exe`:               false,
		`C:\Windows\Temp\svchost.exe`:              false,
		`\\server\c$\Windows\System32\svchost.exe`: false,
		`svchost.exe`:                              false,
	} {
		if got := ServiceStarter(p); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

// Offspring says which parent a start event named when the record went by
// its creator instead (engine: the system's own view decides): none when
// they're the same.
func TestOffspringKeepsTheNamedParent(t *testing.T) {
	r := originRecord(t)
	r.StartedFrom(500, 100, 100, at(10), stealer, 0, 0)
	r.StartedFrom(600, 100, 500, at(12), pythonw, 0, 0) // given Explorer as its parent
	r.StartedFrom(610, 500, 500, at(13), cmdExe, 0, 0)
	got := map[uint32]Offspring{}
	for _, o := range r.Offspring(500, at(10), OffspringLimits{Depth: 3, Max: 10}) {
		got[o.PID] = o
	}
	if o := got[600]; o.PPID != 500 || o.NamedPPID != 100 {
		t.Errorf("600: %+v", o)
	}
	if o := got[610]; o.PPID != 500 || o.NamedPPID != 0 {
		t.Errorf("610: %+v", o)
	}
}

// A second start report for a process already heard never replaces the
// first (the person's PowerShell 700, made by Explorer 100, then a report
// for it "from" the stealer 500): nothing ties 700 to 500, and its origin
// stays Explorer's. The disagreement is kept (Contested).
func TestLaterStartReportNeverReplacesTheFirst(t *testing.T) {
	r := originRecord(t)
	r.StartedFrom(500, 100, 100, at(10), stealer, 0, 0)
	r.StartedFrom(700, 100, 100, at(12), `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, 0, 0)
	r.StartedFrom(700, 100, 500, at(12), `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, 0, 0)
	r.StartedFrom(700, 500, 500, at(12), `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, 0, 0)
	if got := r.Offspring(500, at(10), OffspringLimits{Depth: 3, Max: 10}); len(got) != 0 {
		t.Errorf("offspring of 500: %+v", got)
	}
	if _, _, faked, confirmed, ok := r.Origin(700, at(12)); !ok || faked || confirmed {
		t.Errorf("origin of 700: faked %v confirmed %v ok %v", faked, confirmed, ok)
	}
	if !r.Contested(700, at(12)) {
		t.Error("not marked contested")
	}
}

// Reports carry the time they were written: one written well after the
// process it names was created isn't the system's and is dropped (even for
// a process the record didn't know); of two timely ones the earlier stands,
// whichever arrived first.
func TestStartReportsByTheirOwnTime(t *testing.T) {
	r := originRecord(t)
	r.StartedFromAt(500, 100, 100, at(10), stealer, 0, 0, at(10))
	if r.StartedFromAt(800, 500, 500, at(5), cmdExe, 0, 0, at(15)) {
		t.Error("a late report was taken")
	}
	if r.Late() != 1 {
		t.Errorf("late %d", r.Late())
	}
	// 810 made by Explorer (written at once); a report "from" 500 arrives
	// first but was written later.
	r.StartedFromAt(810, 100, 500, at(12), cmdExe, 0, 0, at(12).Add(300*time.Millisecond))
	r.StartedFromAt(810, 100, 100, at(12), cmdExe, 0, 0, at(12).Add(time.Millisecond))
	for _, o := range r.Offspring(500, at(10), OffspringLimits{Depth: 3, Max: 10}) {
		t.Errorf("offspring of 500: %+v", o)
	}
	// The stealer's own child with a parent given on purpose, then a
	// report trying to undo it: still the stealer's.
	r.StartedFromAt(820, 100, 500, at(13), pythonw, 0, 0, at(13))
	r.StartedFromAt(820, 100, 100, at(13), pythonw, 0, 0, at(13).Add(200*time.Millisecond))
	got := r.Offspring(500, at(10), OffspringLimits{Depth: 3, Max: 10})
	if len(got) != 1 || got[0].PID != 820 || got[0].NamedPPID != 100 {
		t.Errorf("offspring of 500: %+v", got)
	}
}

// A stop report is evidence too: a process "stopped" by one still has what
// Windows' own numbers say it started after that.
func TestStopReportDoesNotCutOffChildren(t *testing.T) {
	r := originRecord(t)
	r.StartedFrom(500, 100, 100, at(10), stealer, 51, 11)
	r.StartedFrom(510, 500, 500, at(11), cmdExe, 52, 51)
	r.Exited(510, at(11), at(11.5)) // (a stop report while it runs on)
	r.StartedFrom(520, 510, 510, at(14), pythonw, 53, 52)
	var pids []uint32
	for _, o := range r.Offspring(500, at(10), OffspringLimits{Depth: 3, Max: 10}) {
		pids = append(pids, o.PID)
	}
	if len(pids) != 2 || pids[1] != 520 {
		t.Errorf("offspring of 500: %v", pids)
	}
}
