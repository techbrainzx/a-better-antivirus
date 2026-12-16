package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// treeOps is detOps with the system's running tree (anc).
type treeOps struct {
	*detOps
	anc map[uint32][]procinfo.Ancestor
}

func (o *treeOps) Ancestors(pid uint32) []procinfo.Ancestor { return o.anc[pid] }

// reparenting makes the engine walk as on a system that hands a program
// whose parent exited to another (on: macOS, Linux) or not (Windows),
// whichever system the test runs on.
func reparenting(t *testing.T, on bool) {
	old := systemReparents
	systemReparents = func() bool { return on }
	t.Cleanup(func() { systemReparents = old })
}

// macOS and Linux: an app starts a hidden helper and quits; the system
// hands the helper to launchd (init on Linux), and the running tree names
// that. ABA's record (the system's own word there) remembers the app: it
// is followed, whether the bait reader is the helper itself (still
// running) or a tool the helper ran that has finished.
func TestDaemonizedHelperLauncherFollowed(t *testing.T) {
	reparenting(t, true)
	const (
		app     = "/Users/bob/Downloads/Evil.app/Contents/MacOS/Evil"
		sh      = "/bin/sh"
		cat     = "/bin/cat"
		launchd = "/sbin/launchd"
	)
	for _, root := range []procinfo.Ancestor{{PID: 1, Image: launchd, CreateTime: 1}, {PID: 1, Image: "/sbin/init", CreateTime: 1}} {
		e, ops := detEngine()
		ops.run(1, 1, root.Image)
		ops.run(10, 5, sh) // the helper, still running
		o := &treeOps{detOps: ops, anc: map[uint32][]procinfo.Ancestor{10: {root}}}
		e.Ops = o
		lineage := func(pid uint32, _ int64) []procinfo.Ancestor {
			switch pid {
			case 40: // the reader, finished
				return []procinfo.Ancestor{{PID: 10, Image: sh, CreateTime: 5}, {PID: 11, Image: app, CreateTime: 4, Exited: true}}
			case 10:
				return []procinfo.Ancestor{{PID: 11, Image: app, CreateTime: 4, Exited: true}}
			}
			return nil
		}
		out := e.fromRecordBy(nil, 40, 9, lineage)
		if len(out) != 2 || out[0].PID != 10 || out[1].Image != app {
			t.Fatalf("%s: the finished reader's chain %+v, want the helper then the app", root.Image, out)
		}
		out = e.chainBy(10, ancestorDepth, lineage)
		if len(out) != 1 || out[0].Image != app {
			t.Fatalf("%s: the running helper's chain %+v, want the app", root.Image, out)
		}
	}
}

// Linux desktops (GNOME, KDE): an app's helper whose app quit is handed to
// the person's own systemd --user (a child subreaper), not to process 1.
// ABA's record remembers the app: it is followed, whatever the subreaper
// is called. A program systemd --user really started (a user service) has
// that same starter in the record: it stays systemd's.
func TestSubreaperHelperLauncherFollowed(t *testing.T) {
	reparenting(t, true)
	const (
		app     = "/home/bob/Downloads/evil"
		sh      = "/bin/sh"
		sysd    = "/usr/lib/systemd/systemd"
		service = "/usr/libexec/tracker-miner-fs-3"
	)
	root := procinfo.Ancestor{PID: 1, Image: sysd, CreateTime: 1}
	user := procinfo.Ancestor{PID: 1500, Image: sysd, CreateTime: 15} // systemd --user
	for _, shape := range []struct {
		name  string
		above []procinfo.Ancestor // what started the app, running
	}{
		{"GNOME", []procinfo.Ancestor{{PID: 1600, Image: "/usr/bin/gnome-shell", CreateTime: 16}, user, root}},
		{"KDE", []procinfo.Ancestor{{PID: 1700, Image: "/usr/bin/plasmashell", CreateTime: 17}, user, root}},
		{"terminal", []procinfo.Ancestor{{PID: 1800, Image: "/usr/bin/bash", CreateTime: 18}, {PID: 1790, Image: "/usr/libexec/gnome-terminal-server", CreateTime: 17}, user, root}},
	} {
		e, ops := detEngine()
		ops.run(1, 1, sysd)
		ops.run(1500, 15, sysd)
		for _, a := range shape.above {
			ops.run(a.PID, a.CreateTime, a.Image)
		}
		ops.run(2100, 21, sh)      // the helper, still running
		ops.run(2200, 22, service) // a user service
		o := &treeOps{detOps: ops, anc: map[uint32][]procinfo.Ancestor{
			2100: {user, root},
			2200: {user, root},
		}}
		e.Ops = o
		appLink := procinfo.Ancestor{PID: 2000, Image: app, CreateTime: 20, Exited: true}
		lineage := func(pid uint32, _ int64) []procinfo.Ancestor {
			switch pid {
			case 2100:
				return append([]procinfo.Ancestor{appLink}, shape.above...)
			case 2200:
				return []procinfo.Ancestor{user, root}
			case 2300: // a reader the helper ran, finished
				return append([]procinfo.Ancestor{{PID: 2100, Image: sh, CreateTime: 21}, appLink}, shape.above...)
			}
			return nil
		}
		out := e.chainBy(2100, ancestorDepth, lineage)
		if len(out) == 0 || out[0].Image != app {
			t.Errorf("%s: the running helper's chain %+v, want the app first", shape.name, out)
		}
		out = e.fromRecordBy(nil, 2300, 23, lineage)
		if len(out) < 2 || out[0].PID != 2100 || out[1].Image != app {
			t.Errorf("%s: the finished reader's chain %+v, want the helper then the app", shape.name, out)
		}
		out = e.chainBy(2200, ancestorDepth, lineage)
		if len(out) == 0 || out[0].PID != 1500 {
			t.Errorf("%s: the user service's chain %+v, want systemd --user", shape.name, out)
		}
	}
}

// Windows keeps a program's parent number when the parent exits: where
// ABA's record names another starter than the running tree, that is no
// hand-over, and the running tree's parent stays.
func TestNoHandOverOnWindows(t *testing.T) {
	reparenting(t, false)
	e, ops := detEngine()
	ops.run(2300, 1, `C:\java\java.exe`)
	ops.run(2400, 2, `C:\java\javaw.exe`)
	e.Ops = &treeOps{detOps: ops, anc: map[uint32][]procinfo.Ancestor{2400: {{PID: 2300, Image: `C:\java\java.exe`, CreateTime: 1}}}}
	lineage := func(pid uint32, _ int64) []procinfo.Ancestor {
		if pid == 2400 {
			return []procinfo.Ancestor{{PID: 9999, Image: `C:\Temp\wrong.exe`, CreateTime: 3, Exited: true}}
		}
		return nil
	}
	if out := e.chainBy(2400, ancestorDepth, lineage); len(out) == 0 || out[0].PID != 2300 {
		t.Fatalf("chain %+v, want the running parent", out)
	}
}
