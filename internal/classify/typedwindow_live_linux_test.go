package classify

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// TestTypedWindowLive runs real shells on a real pseudo-terminal (script(1))
// and asks TypedWindow about them through the same look at processes the
// service uses (args, standard input, controlling terminal, parent). Only
// the test program itself, standing in for the terminal app, is taken as
// installed. ABA_LIVE_TYPED=1 (Linux in Docker: see the memory notes).
func TestTypedWindowLive(t *testing.T) {
	if os.Getenv("ABA_LIVE_TYPED") == "" {
		t.Skip("ABA_LIVE_TYPED=1 runs it")
	}
	for _, need := range []string{"script", "bash", "sleep"} {
		if _, err := exec.LookPath(need); err != nil {
			t.Skip(need + " isn't here")
		}
	}
	self, _ := os.Executable()
	old := view
	t.Cleanup(func() { view = old; traceCache = map[uint32]traced{} })
	real := view.Verify
	view.Verify = func(p string) provenance.Result {
		if p == self {
			return provenance.Result{Signed: true, Valid: true, Signer: "pkg"}
		}
		return real(p)
	}
	foreign := view.Foreign
	me := uint32(os.Getpid())
	view.Foreign = func(pid uint32) (string, bool) {
		if pid == me {
			return "", false
		}
		return foreign(pid)
	}
	dir := t.TempDir()
	grab := filepath.Join(dir, "grab.sh")
	if err := os.WriteFile(grab, []byte("sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		cmd   *exec.Cmd
		feed  string // typed into the terminal
		typed bool
	}{
		{name: "interactive bash on a terminal, a program typed into it",
			cmd: exec.Command("script", "-qfec", "bash --norc --noprofile -i", "/dev/null"), feed: "sleep 30\n", typed: true},
		{name: "bash grab.sh on a terminal",
			cmd: exec.Command("script", "-qfec", "bash "+grab, "/dev/null")},
		{name: "bash fed through a pipe, no terminal",
			cmd: exec.Command("bash"), feed: "sleep 30\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			traceCache = map[uint32]traced{}
			c.cmd.Env = append(os.Environ(), "SHELL=/bin/bash", "PS1=$ ")
			in, err := c.cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			c.cmd.Stdout, c.cmd.Stderr = io.Discard, io.Discard
			if err := c.cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { in.Close(); killTree(uint32(c.cmd.Process.Pid)); c.cmd.Wait() }()
			if c.feed != "" {
				time.Sleep(300 * time.Millisecond)
				io.WriteString(in, c.feed)
			}
			// The shell is the parent of the sleep.
			var shell uint32
			for end := time.Now().Add(5 * time.Second); shell == 0 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				for _, p := range descendants(uint32(c.cmd.Process.Pid)) {
					if filepath.Base(view.Image(p)) == "sleep" {
						shell = view.Parent(p)
					}
				}
			}
			if shell == 0 {
				t.Fatal("no sleep started")
			}
			where, typed := (&Classifier{}).TypedWindow(shell, view.Image(shell))
			t.Logf("shell pid %d %q: args %q stdin %q tty %d -> %v %q", shell, view.Image(shell), view.Args(shell), view.Stdin(shell), view.TTY(shell), typed, where)
			for _, l := range chain(shell, view.Image(shell)) {
				t.Logf("  link %d %s kind %d code %d term %q tty %d sig %v", l.pid, l.image, l.kind, l.code, l.terminal, l.tty, l.sig.Valid)
			}
			t.Logf("  judge %+v", judge(chain(shell, view.Image(shell)), false))
			if typed != c.typed {
				t.Fatalf("typed window %v, want %v", typed, c.typed)
			}
		})
	}
}

// descendants lists every process below pid (from /proc).
func descendants(pid uint32) []uint32 {
	ents, _ := os.ReadDir("/proc")
	kids := map[uint32][]uint32{}
	for _, e := range ents {
		n, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if pp := view.Parent(uint32(n)); pp != 0 {
			kids[pp] = append(kids[pp], uint32(n))
		}
	}
	var out []uint32
	var walk func(uint32)
	walk = func(p uint32) {
		for _, k := range kids[p] {
			out = append(out, k)
			walk(k)
		}
	}
	walk(pid)
	return out
}

func killTree(pid uint32) {
	for _, p := range descendants(pid) {
		if pr, err := os.FindProcess(int(p)); err == nil {
			pr.Kill()
		}
	}
	if pr, err := os.FindProcess(int(pid)); err == nil {
		pr.Kill()
	}
}
