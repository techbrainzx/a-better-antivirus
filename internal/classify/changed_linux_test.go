package classify

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A program whose file /proc names isn't the one it started running (see
// procinfo.ExeChanged) is vouched for by nothing, whatever that file is.
func TestProgramThatIsNoLongerWhatItStartedAs(t *testing.T) {
	procs := session()
	procs[30] = proc{parent: 20, image: "/usr/bin/yes", args: []string{"yes"}, tty: 34819}
	world(t, procs)
	view.Changed = func(pid uint32) string {
		if pid == 30 {
			return "the program it shows (/usr/bin/yes) isn't the one it was started as (/var/tmp/x)"
		}
		return ""
	}
	v, _ := verdict(30, "/usr/bin/yes")
	if v.Tier != config.TierCritical || !strings.Contains(strings.Join(v.Reasons, " "), "isn't the one it was started as") {
		t.Fatalf("%v %q", v.Tier, v.Reasons)
	}
	view.Changed = func(uint32) string { return "" }
	traceCache = map[uint32]traced{}
	if v, _ := verdict(30, "/usr/bin/yes"); v.Tier == config.TierCritical {
		t.Fatalf("honest: the same program typed at a terminal: %v %q", v.Tier, v.Reasons)
	}
}

// liveScriptHost starts args in dir and waits until ready(pid) holds.
func liveScriptHost(t *testing.T, dir string, ready func(pid int) bool, args ...string) int {
	t.Helper()
	c := exec.Command(args[0], args[1:]...)
	c.Dir = dir
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { c.Process.Kill(); c.Wait() })
	deadline := time.Now().Add(5 * time.Second)
	for !ready(c.Process.Pid) {
		if time.Now().After(deadline) {
			t.Skip("the test program didn't get ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return c.Process.Pid
}

// withRecord makes rec what ABA's record saw of pid (nil: nothing) for the
// test's length.
func withRecord(t *testing.T, pid int, rec *procinfo.Exec) {
	procinfo.SetExecRecord(func(p uint32, _ int64) (procinfo.Exec, bool) {
		if rec == nil || int(p) != pid {
			return procinfo.Exec{}, false
		}
		return *rec, true
	})
	t.Cleanup(func() { procinfo.SetExecRecord(nil) })
}

// Live, with a helper from outside the repository (ABA_TEST_REPOINT: a
// program that makes /proc name another file as its program, then waits;
// container only): it is vouched for by nothing.
func TestProgramRepointedLive(t *testing.T) {
	helper := os.Getenv("ABA_TEST_REPOINT")
	if helper == "" {
		t.Skip("ABA_TEST_REPOINT not set")
	}
	pid := liveScriptHost(t, "/", func(pid int) bool {
		l, _ := os.Readlink("/proc/" + itoaPid(pid) + "/exe")
		return l == "/usr/bin/yes"
	}, helper)
	withRecord(t, pid, nil)
	l := inspect(uint32(pid), view.Image(uint32(pid)))
	if l.sig.Valid || l.rootOnly {
		t.Fatalf("named %s and vouched for (signed %v, root-only %v)", l.image, l.sig.Valid, l.rootOnly)
	}
}

func itoaPid(n int) string { return strconv.Itoa(n) }

// Re-check 4: a terminal or shell already running when ABA's service
// started, then replaced by a routine update, is still vouched for (here:
// root-only, no package in the container) and named by its name: what it
// starts touching a bait isn't critical for it.
func TestUpgradedWithoutAnOnTimeRecordLive(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root (container only)")
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	b, _ := os.ReadFile(sleep)
	p := "/usr/local/bin/aba-test-terminal"
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.Remove(p) })
	pid := liveScriptHost(t, "/", func(pid int) bool {
		l, _ := os.Readlink("/proc/" + itoaPid(pid) + "/exe")
		return l == p
	}, p, "30")
	withRecord(t, pid, nil)
	procinfo.NoteRunningAtName() // ABA's service starts
	os.WriteFile(p+".new", b, 0o755)
	os.Rename(p+".new", p) // the update
	traceCache = map[uint32]traced{}
	l := inspect(uint32(pid), view.Image(uint32(pid)))
	if l.image != p || !l.rootOnly || l.changed != "" {
		t.Fatalf("named %q, root-only %v, changed %q: want %s, vouched", l.image, l.rootOnly, l.changed, p)
	}
}
