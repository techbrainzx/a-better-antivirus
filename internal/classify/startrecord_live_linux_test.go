package classify

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Live (root, as in the container): what a running shell or interpreter is
// judged to run, against what ABA's record of process starts saw (rec, as
// the record would have it; nil: no record).

// rootScript writes a root-only file at p for the test's length.
func rootScript(t *testing.T, p, body string) {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("needs root (container only)")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Skip(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(filepath.Dir(p)) })
}

func ownDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/var/tmp", "aba-own-")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func cwdOf(pid int) string { return procinfo.Cwd(uint32(pid)) }

// A script of its own named like a root-only one relative to its folder,
// which then moves to the root-only folder and holds that file open: its
// own script, never the root-only one.
func TestScriptOfItsOwnThatMovedFoldersLive(t *testing.T) {
	rootScript(t, "/usr/share/aba-test/tool.sh", "sleep 30\n")
	dir := ownDir(t)
	mine := filepath.Join(dir, "usr/share/aba-test/tool.sh")
	os.MkdirAll(filepath.Dir(mine), 0o755)
	os.WriteFile(mine, []byte("cd /\nexec 9</usr/share/aba-test/tool.sh\nsleep 30\n"), 0o644)
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	pid := liveScriptHost(t, dir, func(pid int) bool { return cwdOf(pid) == "/" }, bash, "usr/share/aba-test/tool.sh")
	for _, rec := range []*procinfo.Exec{nil, {Image: bash, Args: []string{"bash", "usr/share/aba-test/tool.sh"}, HasArgs: true, Cwd: dir}} {
		withRecord(t, pid, rec)
		l := inspect(uint32(pid), view.Image(uint32(pid)))
		if l.scriptRO || l.scriptOK {
			t.Errorf("record %v: its own script passed as the root-only one: %q", rec != nil, l.script)
		}
	}
}

// A script of its own whose command line it rewrote since to name a
// root-only one: its own.
func TestScriptWhoseCommandLineWasRewrittenLive(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	rootScript(t, "/usr/share/aba-test/tool.py", "import time\ntime.sleep(30)\n")
	dir := ownDir(t)
	mine := filepath.Join(dir, strings.Repeat("a", 60)+".py")
	os.WriteFile(mine, []byte(`import time
st = open('/proc/self/stat').read().rsplit(')', 1)[1].split()
a, e = int(st[45]), int(st[46])
new = b'python3\0/usr/share/aba-test/tool.py\0'
with open('/proc/self/mem', 'r+b') as m:
    m.seek(a)
    m.write(new + b'\0' * (e - a - len(new)))
time.sleep(30)
`), 0o644)
	pid := liveScriptHost(t, dir, func(pid int) bool {
		a, _ := procinfo.Args(uint32(pid))
		return len(a) == 2 && a[1] == "/usr/share/aba-test/tool.py"
	}, py, mine)
	for _, rec := range []*procinfo.Exec{nil, {Image: py, Args: []string{"python3", mine}, HasArgs: true, Cwd: dir}} {
		withRecord(t, pid, rec)
		l := inspect(uint32(pid), view.Image(uint32(pid)))
		if l.scriptRO || l.scriptOK {
			t.Errorf("record %v: a rewritten command line passed as the root-only script: %q", rec != nil, l.script)
		}
	}
}

// Honest: `cd /usr/share/aba-test && python3 tool.py` (python doesn't keep
// its script open) and `bash ./tool.sh`: root-only scripts, as started.
func TestRootOnlyScriptRunByItsRelativeNameLive(t *testing.T) {
	py, err1 := exec.LookPath("python3")
	bash, err2 := exec.LookPath("bash")
	if err1 != nil || err2 != nil {
		t.Skip("no python3 or bash")
	}
	rootScript(t, "/usr/share/aba-test/tool.py", "import time\ntime.sleep(30)\n")
	os.WriteFile("/usr/share/aba-test/tool.sh", []byte("sleep 30\n"), 0o644)
	for _, args := range [][]string{{py, "tool.py"}, {bash, "./tool.sh"}} {
		pid := liveScriptHost(t, "/usr/share/aba-test", func(int) bool { return true }, args...)
		time.Sleep(100 * time.Millisecond)
		withRecord(t, pid, &procinfo.Exec{Image: args[0], Args: append([]string{filepath.Base(args[0])}, args[1:]...), HasArgs: true, Cwd: "/usr/share/aba-test"})
		l := inspect(uint32(pid), view.Image(uint32(pid)))
		if !l.scriptRO {
			t.Errorf("%q in /usr/share/aba-test: script %q not taken as root-only", args, l.script)
		}
	}
}
