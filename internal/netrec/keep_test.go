package netrec

import (
	"bytes"
	"testing"
	"time"
)

const (
	terminal = `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21\WindowsTerminal.exe`
	pwsh     = `C:\Program Files\PowerShell\7\pwsh.exe`
	python   = `C:\Users\Admin\AppData\Local\Programs\Python\Python312\python.exe`
	robocopy = `C:\Windows\System32\Robocopy.exe`
)

// keptRun is a Windows record as it stood before the service stopped:
// Explorer running when it began, then a terminal (300) and its shell
// (400) opened, and a backup script (python, 450) that started a copy tool
// (460) and ended.
func keptRun(t *testing.T) *Record {
	t.Helper()
	r := New()
	r.now = func() time.Time { return at(0) }
	r.TellsCreators()
	r.Started(100, 90, t0.Add(-time.Hour), explorer)
	r.Began(at(0), nil)
	r.StartedFrom(300, 100, 100, at(5), terminal, 0, 0)
	r.StartedFrom(400, 300, 300, at(6), pwsh, 0, 0)
	r.StartedFrom(450, 400, 400, at(7), python, 0, 0)
	r.SawCommandLine(450, at(7), `python.exe C:\Users\Admin\backup.py`)
	r.StartedFrom(460, 450, 450, at(8), robocopy, 0, 0)
	r.Exited(450, at(7), at(9))
	kernelAgrees(r)
	r.now = func() time.Time { return at(60) }
	return r
}

// restarted is the record of the service's next run in the same boot, at
// at(120): what runs then (snap, the first look) is on it as it begins,
// with what old kept taken back (old nil: nothing kept).
func restarted(t *testing.T, old *Record, snap func(r *Record)) *Record {
	t.Helper()
	r := New()
	r.now = func() time.Time { return at(120) }
	r.TellsCreators()
	if old != nil {
		k, ok := old.Keep("boot-1")
		if !ok {
			t.Fatal("nothing to keep")
		}
		b, err := EncodeKept(k)
		if err != nil {
			t.Fatal(err)
		}
		back, err := DecodeKept(b, "boot-1")
		if err != nil {
			t.Fatalf("kept file not read back: %v", err)
		}
		r.RestoreAtBegin(back)
		if _, ok := r.Keep("boot-1"); ok {
			t.Error("written down again before what was kept was taken back")
		}
	}
	snap(r)
	r.Began(at(120), nil)
	return r
}

// stillRunning: the first look of the next run, with the terminal, its
// shell and the copy tool running still.
func stillRunning(r *Record) {
	r.Started(100, 90, t0.Add(-time.Hour), explorer)
	r.Started(300, 100, at(5), terminal)
	r.Started(400, 300, at(6), pwsh)
	r.Started(460, 450, at(8), robocopy)
}

func lineageOf(r *Record, pid uint32, start time.Time) (imgs []string, unconf []bool, cmd []string) {
	for _, f := range r.Lineage(pid, start, 8) {
		imgs = append(imgs, f.Image)
		unconf = append(unconf, f.Unconfirmed)
		cmd = append(cmd, f.CmdLine)
	}
	return
}

func TestKeptAcrossARestart(t *testing.T) {
	t.Run("a terminal open before the restart is still seen started by you", func(t *testing.T) {
		r := restarted(t, keptRun(t), stillRunning)
		r.StartedFrom(800, 400, 400, at(130), cmdExe, 0, 0) // typed after the restart
		r.Kernel().Began(at(120))
		r.Kernel().Started(800, 400, at(130))
		imgs, unconf, _ := lineageOf(r, 800, at(130))
		if want := []string{pwsh, terminal, explorer}; !same(imgs, want) {
			t.Fatalf("lineage %q, want %q", imgs, want)
		}
		for i, u := range unconf {
			if u {
				t.Errorf("%s: claimed, not seen, after the restart", imgs[i])
			}
		}
		if _, _, _, confirmed, ok := r.Origin(400, at(6)); !ok || !confirmed {
			t.Error("the shell's start isn't confirmed after the restart")
		}
		// (As it was without the kept record: the shell's parent only claimed.)
		cold := restarted(t, nil, stillRunning)
		cold.StartedFrom(800, 400, 400, at(130), cmdExe, 0, 0)
		if _, unconf, _ := lineageOf(cold, 800, at(130)); len(unconf) < 2 || !unconf[1] {
			t.Errorf("without the kept record the terminal should be claimed, not seen: %v", unconf)
		}
	})
	t.Run("the script that started a running tool and ended is named", func(t *testing.T) {
		r := restarted(t, keptRun(t), stillRunning)
		imgs, _, cmd := lineageOf(r, 460, at(8))
		if want := []string{python, pwsh, terminal, explorer}; !same(imgs, want) {
			t.Fatalf("lineage %q, want %q", imgs, want)
		}
		if cmd[0] != `python.exe C:\Users\Admin\backup.py` {
			t.Errorf("the script host's command line: %q", cmd[0])
		}
		cold := restarted(t, nil, stillRunning)
		if imgs, _, _ := lineageOf(cold, 460, at(8)); len(imgs) != 0 {
			t.Errorf("without the kept record nothing should be known: %q", imgs)
		}
	})
	t.Run("a PID used again inherits nothing", func(t *testing.T) {
		r := restarted(t, keptRun(t), func(r *Record) {
			r.Started(100, 90, t0.Add(-time.Hour), explorer)
			r.Started(300, 100, at(5), terminal)
			r.Started(400, 100, at(100), stealer) // the shell ended; its PID went to another
		})
		imgs, unconf, _ := lineageOf(r, 400, at(100))
		if want := []string{explorer}; !same(imgs, want) || !unconf[0] {
			t.Errorf("lineage %q (claimed, not seen: %v), want only Explorer, claimed", imgs, unconf)
		}
		if _, _, _, confirmed, _ := r.Origin(400, at(100)); confirmed {
			t.Error("the new process took the old one's confirmed start")
		}
	})
	t.Run("a process started while the service was stopped is not confirmed", func(t *testing.T) {
		r := restarted(t, keptRun(t), func(r *Record) {
			stillRunning(r)
			r.Started(700, 100, at(90), pythonw) // naming Explorer as its parent
		})
		if _, unconf, _ := lineageOf(r, 700, at(90)); len(unconf) != 1 || !unconf[0] {
			t.Errorf("its parent should be claimed, not seen: %v", unconf)
		}
		if _, _, _, confirmed, _ := r.Origin(700, at(90)); confirmed {
			t.Error("a start no one saw counts as confirmed")
		}
	})
	t.Run("one that ended while it was stopped is no one's parent after", func(t *testing.T) {
		r := restarted(t, keptRun(t), func(r *Record) {
			r.Started(100, 90, t0.Add(-time.Hour), explorer)
			r.Started(400, 300, at(6), pwsh)      // its terminal ended meanwhile
			r.Started(900, 300, at(100), pythonw) // and its PID names another
		})
		if imgs, _, _ := lineageOf(r, 900, at(100)); len(imgs) != 0 {
			t.Errorf("started after the record was written, put down to the ended terminal: %q", imgs)
		}
		if imgs, _, _ := lineageOf(r, 400, at(6)); len(imgs) == 0 || imgs[0] != terminal {
			t.Errorf("the shell, started while it ran, lost its terminal: %q", imgs)
		}
	})
}

// macOS and Linux: an orphan names launchd or init once the script that
// started it has ended; the kept record still knows the script.
func TestKeptOrphan(t *testing.T) {
	old := New()
	old.now = func() time.Time { return at(0) }
	old.Started(100, 1, t0.Add(-time.Hour), "/usr/bin/bash")
	old.Began(at(0), nil)
	old.Started(150, 100, at(5), "")
	old.Execed(150, at(5), "/usr/bin/python3", "python3 /home/bob/sync.py")
	old.Started(160, 150, at(6), "")
	old.Execed(160, at(6), "/usr/bin/curl", "")
	old.Exited(150, time.Time{}, at(7))
	old.now = func() time.Time { return at(60) }
	k, _ := old.Keep("boot-1")
	r := New()
	r.now = func() time.Time { return at(120) }
	r.RestoreAtBegin(k)
	r.Started(100, 1, t0.Add(-time.Hour), "/usr/bin/bash")
	r.Started(160, 1, at(6), "/usr/bin/curl") // handed to init
	r.Began(at(120), nil)
	imgs, _, cmd := lineageOf(r, 160, at(6))
	if want := []string{"/usr/bin/python3", "/usr/bin/bash"}; !same(imgs, want) || cmd[0] != "python3 /home/bob/sync.py" {
		t.Errorf("lineage %q (%q), want %q", imgs, cmd, want)
	}
}

// The file is believed whole or not at all.
func TestKeptFileSetAside(t *testing.T) {
	k, _ := keptRun(t).Keep("boot-1")
	good, err := EncodeKept(k)
	if err != nil {
		t.Fatal(err)
	}
	other := k
	other.Version = keptVersion + 1
	newer, _ := EncodeKept(other)
	cases := map[string]struct {
		b    []byte
		boot string
	}{
		"from before the computer last started": {good, "boot-2"},
		"no boot to compare":                    {good, ""},
		"edited by hand":                        {bytes.Replace(good, []byte(`"ppid":300`), []byte(`"ppid":100`), 1), "boot-1"},
		"cut short":                             {good[:len(good)/2], "boot-1"},
		"empty":                                 {nil, "boot-1"},
		"another version":                       {newer, "boot-1"},
	}
	for name, c := range cases {
		if _, err := DecodeKept(c.b, c.boot); err == nil {
			t.Errorf("%s: believed", name)
		}
	}
	if bytes.Equal(cases["edited by hand"].b, good) {
		t.Fatal("the edit didn't change anything")
	}
	if _, err := DecodeKept(good, "boot-1"); err != nil {
		t.Errorf("the file as written: %v", err)
	}
}

func same(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Linux: a process found running when the record begins has its start
// from /proc, in clock ticks (10 ms, rounded down), while the kept file has
// the start the kernel reported, to the nanosecond. tmux's server is forked
// twice within a millisecond of its client: rounded down, the server
// "started" before the fork that made it, which would then be no parent of
// it (VM, 2026-12-10: a tmux session typed into lost its typed pass at a
// restart of the service).
func TestKeptForkedWithinATick(t *testing.T) {
	tick := func(t time.Time) time.Time { return t.Truncate(10 * time.Millisecond) }
	client, fork, server := at(5).Add(157*time.Millisecond), at(5).Add(165421*time.Microsecond), at(5).Add(165793*time.Microsecond)
	old := New()
	old.now = func() time.Time { return at(0) }
	old.Started(100, 1, t0.Add(-time.Hour), "/usr/bin/bash")
	old.Began(at(0), nil)
	old.Started(150, 100, client, "")
	old.Execed(150, client, "/usr/bin/tmux", "")
	old.Started(151, 150, fork, "")
	old.Started(152, 151, server, "")
	old.Exited(151, time.Time{}, fork.Add(600*time.Microsecond))
	old.now = func() time.Time { return at(60) }
	k, _ := old.Keep("boot-1")
	r := New()
	r.now = func() time.Time { return at(120) }
	r.RestoreAtBegin(k)
	r.Started(100, 1, t0.Add(-time.Hour), "/usr/bin/bash")
	r.Started(150, 100, tick(client), "/usr/bin/tmux")
	r.Started(152, 1, tick(server), "/usr/bin/tmux") // handed to init
	r.Began(at(120), nil)
	imgs, _, _ := lineageOf(r, 152, tick(server))
	if want := []string{"/usr/bin/tmux", "/usr/bin/tmux", "/usr/bin/bash"}; !same(imgs, want) {
		t.Errorf("lineage %q, want %q", imgs, want)
	}
	// And kept so again: a second restart loses nothing more.
	if k2, ok := r.Keep("boot-1"); !ok || len(k2.Procs) < 4 {
		t.Errorf("kept again: %d processes, want the server, its fork, the client and the shell", len(k2.Procs))
	}
}

// macOS lists its kernel (kernel_task) as PID 0, running since boot. The
// file must still be read back: with it in, every start set the whole file
// aside as damaged (Mac test 2026-12-14), and who started what was lost
// across each restart of the service.
func TestKeptWithTheKernelRunning(t *testing.T) {
	r := New()
	r.now = func() time.Time { return at(0) }
	r.Started(0, 0, t0.Add(-2*time.Hour), "kernel_task")
	r.Started(1, 0, t0.Add(-2*time.Hour), "/sbin/launchd")
	r.Began(at(0), nil)
	r.StartedFrom(300, 1, 1, at(5), "/bin/zsh", 0, 0)
	r.StartedFrom(400, 300, 300, at(6), "/bin/sh", 0, 0)
	r.now = func() time.Time { return at(60) }
	k, ok := r.Keep("boot-1")
	if !ok {
		t.Fatal("nothing to keep")
	}
	for _, p := range k.Procs {
		if p.PID == 0 {
			t.Errorf("kept PID 0: %+v", p)
		}
	}
	b, err := EncodeKept(k)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeKept(b, "boot-1")
	if err != nil {
		t.Fatalf("set aside: %v", err)
	}
	var sh bool
	for _, p := range back.Procs {
		sh = sh || p.PID == 400 && p.PPID == 300
	}
	if !sh {
		t.Errorf("the shell and what started it weren't kept: %+v", back.Procs)
	}
}
