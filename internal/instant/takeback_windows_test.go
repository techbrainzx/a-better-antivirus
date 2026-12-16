package instant

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/loopback"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

// keptOpen keeps the helper's handle from being closed by the garbage
// collector while it sleeps.
var keptOpen *os.File

// shareOf is path through this PC's own admin share: \\localhost\C$\….
func shareOf(path string) string {
	return `\\localhost\` + strings.ToUpper(path[:1]) + `$` + path[2:]
}

// keepMapped maps a view of the file open as h and keeps it.
func keepMapped(h windows.Handle) bool {
	sec, err := windows.CreateFileMapping(h, nil, windows.PAGE_READONLY, 0, 0, nil)
	if err != nil {
		return false
	}
	_, err = windows.MapViewOfFile(sec, windows.FILE_MAP_READ, 0, 0, 0)
	windows.CloseHandle(sec)
	return err == nil
}

// serverRows logs the file server's opens of path (what NetFileEnum says),
// and returns them.
func serverRows(t *testing.T, when, path string) []loopback.ServerOpen {
	t.Helper()
	opens, err := loopback.ServerOpens(path)
	if err != nil {
		t.Logf("server's opens %s: can't be read: %v", when, err)
		return nil
	}
	t.Logf("server's opens %s: %d", when, len(opens))
	for _, o := range opens {
		t.Logf("  open %d %q by %q", o.ID, o.Path, o.User)
	}
	return opens
}

// takeFrom closes, in pid, its handles to the bait (by identity, or by a
// name through this PC's own share that is the bait: the service's rule,
// isBaitHandle), and logs every file handle it saw.
func takeFrom(t *testing.T, pid uint32, bait string) procinfo.Taken {
	t.Helper()
	id, idOK := safefile.BaitID(bait)
	t.Logf("the bait %s: identity %q (read: %v)", bait, id, idOK)
	hosts := loopback.Current()
	tk, err := procinfo.CloseFiles(pid, func(f procinfo.FileHandle) bool {
		if idOK && f.ID != "" && f.ID == id {
			return true
		}
		if l, _, ok := hosts.Local(f.Name); ok {
			return strings.EqualFold(l, bait)
		}
		return f.ID == "" && strings.EqualFold(f.Name, bait)
	})
	t.Logf("pid %d: %d file handle(s), %d other handle(s); closed %d, NUL in place of %d; err %v", pid, len(tk.Files), tk.Others, tk.Closed, tk.StandIns, err)
	for _, f := range tk.Files {
		t.Logf("  %v", f)
	}
	return tk
}

// armWithin tries the guard for up to d, and says how long it took.
func armWithin(d time.Duration, path string) (*Guard, time.Duration, error) {
	start := time.Now()
	for {
		g, err := Arm(path)
		if err == nil || time.Since(start) >= d {
			return g, time.Since(start), err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The test's rows (docs/test-runs/2026-12-10-realdata-fast.md, "A bait kept
// open after a catch"), on a real Windows: a program keeps a bait open (A,
// frozen after its read), and the guard can't be put back; taking the bait
// back (closing A's handle to it, a NUL stand-in in its place; for A
// reading through \\localhost\C$, A's handle to the share's name, and then
// whatever the file server still has open) lets the guard on again at
// once, so B reading the same bait is paused like A was. A view of the
// bait mapped into A's memory with its handle closed doesn't keep the
// guard off at all (the test's first run). Run with -v: every handle A has,
// and the server's list before and after, are logged.
func TestTakeBaitBack(t *testing.T) {
	for _, how := range []string{"hold-read", "hold-open", "hold-share", "hold-map"} {
		t.Run(how, func(t *testing.T) {
			dir := t.TempDir()
			bait := filepath.Join(dir, "Login Data")
			os.WriteFile(bait, []byte("SQLite format 3\x00 a fake profile's passwords"), 0o644)
			if how == "hold-share" {
				if f, err := os.Open(shareOf(bait)); err != nil {
					t.Skipf("no admin share here: %v", err)
				} else {
					f.Close()
				}
			}
			a := helper(t, how, bait)
			waitFile(t, bait+".ready")
			holders := Holders(bait)
			t.Logf("A is pid %d; programs with the bait open: %v", a.Process.Pid, holders)
			if g, err := Arm(bait); err == nil {
				if how != "hold-map" {
					g.Release()
					t.Fatal("the guard went on with A holding the bait")
				}
				// A mapped view only: nothing to take back.
				t.Log("a mapped view doesn't keep the guard off (no take-back needed)")
				g.Release()
			} else if !errors.Is(err, ErrNotGranted) {
				t.Fatal(err)
			} else if how == "hold-map" {
				t.Fatalf("a mapped view alone keeps the guard off here (%v; holders %v): the service would say Windows or a driver has it", err, holders)
			}
			switch how {
			case "hold-read", "hold-open":
				tk := takeFrom(t, uint32(a.Process.Pid), bait)
				if tk.Closed != 1 {
					t.Fatalf("closed %d of A's handles to the bait (holders %v)", tk.Closed, holders)
				}
			case "hold-share":
				before := serverRows(t, "before", bait)
				tk := takeFrom(t, uint32(a.Process.Pid), bait)
				if tk.Closed != 1 {
					t.Errorf("closed %d of A's handles to the bait through the share", tk.Closed)
				}
				// The share client may close its open on the server a
				// moment later: look for up to 2 s.
				var left []loopback.ServerOpen
				for i := 0; i < 20; i++ {
					if left, _ = loopback.ServerOpens(bait); len(left) == 0 {
						t.Logf("server's opens gone %d ms after A's handle was closed", i*100)
						break
					}
					time.Sleep(100 * time.Millisecond)
				}
				serverRows(t, "after A's handle was closed (2 s at most)", bait)
				hs := loopback.Holders(bait, left, loopback.Sessions(), loopback.Current(), strings.EqualFold)
				for _, h := range hs {
					err := loopback.CloseServerOpen(h.ID)
					t.Logf("NetFileClose %d (%+v): %v", h.ID, h, err)
				}
				time.Sleep(500 * time.Millisecond)
				serverRows(t, "500 ms after NetFileClose", bait)
				_ = before
			}
			g, took, err := armWithin(2*time.Second, bait)
			if err != nil {
				t.Logf("programs with the bait open now: %v", Holders(bait))
				serverRows(t, "now", bait)
				t.Fatalf("the guard didn't go back on within %v after the bait was taken back: %v", took, err)
			}
			t.Logf("guarded again %v after it was taken back", took)
			defer g.Release()
			// B reads the same bait: its open is paused (the guard's oplock breaks).
			b := helper(t, "hold-read", bait)
			r, _ := windows.WaitForSingleObject(g.Event(), 5000)
			if r != windows.WAIT_OBJECT_0 {
				t.Fatal("B's open of the bait didn't break the guard")
			}
			t.Logf("B (pid %d) paused in its open of the bait", b.Process.Pid)
		})
	}
}

// Bait-cover: a bait held open by another program is told as unguarded
// (down) about heldAfter on, once, and as guarded again (up) when the
// program lets go; the service has the fast watch cover it meanwhile.
func TestUnguardedIsToldInPairs(t *testing.T) {
	bait := newBait(t)
	type note struct {
		down bool
		at   time.Time
	}
	ch := make(chan note, 8)
	w := &Watcher{Self: uint32(os.Getpid()), OnUnguarded: func(p string, down bool) {
		if p != bait {
			t.Errorf("told about %s", p)
		}
		ch <- note{down, time.Now()}
	}}
	c := helper(t, "hold-open", bait)
	waitFile(t, bait+".ready")
	start := time.Now()
	w.Sync([]string{bait})
	defer w.Stop()
	select {
	case n := <-ch:
		if !n.down {
			t.Fatal("told up first")
		}
		t.Logf("told unguarded %v after the watch began", n.at.Sub(start))
	case <-time.After(5 * time.Second):
		t.Fatal("never told the bait has no guard")
	}
	c.Process.Kill()
	c.Wait()
	let := time.Now()
	select {
	case n := <-ch:
		if n.down {
			t.Fatal("told down twice")
		}
		t.Logf("told guarded again %v after the holder ended", n.at.Sub(let))
	case <-time.After(5 * time.Second):
		t.Fatal("never told the guard is back")
	}
	select {
	case n := <-ch:
		t.Fatalf("told again: %+v", n)
	case <-time.After(300 * time.Millisecond):
	}
}
